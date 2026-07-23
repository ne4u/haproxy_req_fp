#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH Commons-Clause
# Copyright (c) 2026 Austin Kauffman
#
# haproxy_req_fp - HAProxy SPOE agent that computes the same 17-field
# request fingerprint as the Lua action and sets it as the transaction
# variable txn.<prefix>.req_fp.

import argparse
import asyncio
import gzip
import json
import logging
import re
import sys
import time
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote_plus

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None

from haproxyspoa.payloads.ack import AckPayload
from haproxyspoa.spoa_server import SpoaServer

try:
    import aiohttp
except ImportError:  # pragma: no cover
    aiohttp = None  # only required when --http-endpoint is used

logger = logging.getLogger(__name__)

MAX_PARAMS = 32
PATH_MAX = 2048
B62_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

VER_MAP = {
    "0.9": "09", "1.0": "10", "1.1": "11",
    "2": "20", "2.0": "20",
    "3": "30", "3.0": "30",
}


def base62_encode(s: str) -> str:
    """Encode the bytes of *s* as a big-endian integer in base62."""
    if not s:
        return "0"
    s = s[:PATH_MAX]
    b = s.encode("utf-8", errors="ignore")
    if not b:
        return "0"
    n = int.from_bytes(b, "big")
    if n == 0:
        return "0"
    out = []
    while n:
        n, r = divmod(n, 62)
        out.append(B62_CHARS[r])
    return "".join(reversed(out))


def url_decode(s: str) -> str:
    return unquote_plus(s)


def detect_type(v: str) -> str:
    if len(v) == 0:
        return "e"
    if v.startswith("{"):
        return "o"
    if v.startswith("["):
        return "l"
    lv = v.lower()
    if lv in ("true", "false"):
        return "b"
    if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", v):
        if re.search(r"[Zz]$", v) or re.search(r"[\+\-]\d{2}:?\d{2}$", v):
            return "z"
    if re.match(r"^\d{4}-\d{2}-\d{2}$", v):
        return "d"
    if re.match(r"^\d{2}:\d{2}:\d{2}", v):
        return "t"
    if re.match(r"^-?\d+$", v):
        return "i"
    if re.match(r"^-?\d*\.\d+$", v):
        return "f"
    if len(v) == 1:
        return "c"
    return "s"


def parse_params(qs: str) -> List[Dict[str, str]]:
    if not qs:
        return []
    params = []
    for kv in qs.split("&"):
        if not kv or len(params) >= MAX_PARAMS:
            continue
        if "=" in kv:
            k, v = kv.split("=", 1)
        else:
            k, v = kv, ""
        k = url_decode(k)
        v = url_decode(v)
        if k:
            params.append({"name": k, "value": v})
    params.sort(key=lambda p: p["name"])
    return params


def http_ver_code(ver: str) -> str:
    return VER_MAP.get(ver, "11")


def get_path_depth(path: str) -> int:
    return min(path.count("/"), 99)


def get_req_ctype(req_hdrs: Dict[str, List[str]]) -> str:
    ct = req_hdrs.get("content-type")
    if not ct:
        return "0000"
    val = ct[0]
    subtype = re.split(r"/", val, maxsplit=1)[1] if "/" in val else val
    subtype = subtype.split(";", 1)[0]
    out = []
    for c in subtype:
        if c.isalpha():
            out.append(c.lower())
            if len(out) == 4:
                break
    while len(out) < 4:
        out.append("0")
    return "".join(out)


def get_accept_lang(req_hdrs: Dict[str, List[str]]) -> str:
    al = req_hdrs.get("accept-language")
    if not al:
        return "0000"
    out = []
    for c in al[0]:
        if c in (",", ";"):
            break
        if c.isalpha():
            out.append(c.lower())
            if len(out) == 4:
                break
    while len(out) < 4:
        out.append("0")
    return "".join(out)


def get_auth_type(req_hdrs: Dict[str, List[str]]) -> str:
    auth = req_hdrs.get("authorization")
    if not auth:
        return "n"
    v = auth[0].lower()
    if v.startswith("basic"):
        return "b"
    if v.startswith("bearer"):
        return "t"
    if v.startswith("digest"):
        return "d"
    return "o"


def normalize_host(h: str) -> str:
    return re.sub(r":\d+$", "", h.lower())


def get_referer_flag(req_hdrs: Dict[str, List[str]]) -> str:
    ref = req_hdrs.get("referer")
    if not ref:
        return "n"
    host_hdr = req_hdrs.get("host")
    if not host_hdr:
        return "x"
    srv_host = normalize_host(host_hdr[0])
    m = re.match(r"^https?://([^/?#]+)", ref[0].lower())
    if not m:
        return "x"
    ref_host = normalize_host(m.group(1))
    return "s" if ref_host == srv_host else "x"


def get_header_list(req_hdrs: Dict[str, List[str]]) -> str:
    chars = []
    for name in req_hdrs:
        if name and len(chars) < MAX_PARAMS:
            chars.append(name[0])
    if not chars:
        return "nil"
    chars.sort()
    return "".join(chars)


def get_cookie_fields(req_hdrs: Dict[str, List[str]]) -> str:
    cookies = req_hdrs.get("cookie")
    if not cookies:
        return "nil"
    chars = []
    for hdr in cookies:
        for pair in hdr.split(";"):
            m = re.match(r"^\s*([^=\s]+)", pair)
            if m:
                chars.append(m.group(1)[0].lower())
                if len(chars) >= MAX_PARAMS:
                    break
        if len(chars) >= MAX_PARAMS:
            break
    if not chars:
        return "nil"
    chars.sort()
    return "".join(chars)


def get_header_count(req_hdrs: Dict[str, List[str]]) -> int:
    count = sum(len(v) for v in req_hdrs.values())
    return min(count, 99)


def parse_hdrs(hdrs: str) -> Dict[str, List[str]]:
    """Parse the raw header block returned by HAProxy's req.hdrs / res.hdrs."""
    parsed: Dict[str, List[str]] = {}
    if not hdrs:
        return parsed
    for line in hdrs.splitlines():
        line = line.rstrip("\r")
        if not line or ":" not in line:
            continue
        name, val = line.split(":", 1)
        name = name.strip()
        val = val.strip()
        if not name:
            continue
        parsed.setdefault(name.lower(), []).append(val)
    return parsed


def build_fingerprint(
    path: str,
    method: str,
    ver: str,
    query: str,
    status,
    req_hdrs: str,
    res_cl: Optional[str],
) -> str:
    path = path or "/"
    method = method or "GET"
    ver = ver or "1.1"
    query = query or ""
    status = str(status) if status is not None else "0"

    req = parse_hdrs(req_hdrs)
    parts = []

    parts.append(base62_encode(path))
    parts.append(method[:2].lower())
    parts.append(http_ver_code(ver))
    parts.append(f"{get_path_depth(path):02d}")

    params = parse_params(query)
    if not params:
        parts.extend(["nil", "nil", "0"])
    else:
        keys, types, lens = [], [], []
        for p in params:
            keys.append(p["name"][:1])
            types.append(detect_type(p["value"]))
            lens.append(str(len(p["value"])))
        parts.append("".join(keys))
        parts.append("".join(types))
        parts.append("-".join(lens))

    parts.append(get_req_ctype(req))
    parts.append(f"{get_header_count(req):02d}")
    parts.append(get_header_list(req))
    parts.append(get_accept_lang(req))
    parts.append(get_auth_type(req))
    parts.append("c" if req.get("cookie") else "n")
    parts.append(get_cookie_fields(req))
    parts.append(get_referer_flag(req))
    parts.append(status)

    bytes_ = 0
    if res_cl:
        try:
            bytes_ = int(res_cl)
        except (TypeError, ValueError):
            bytes_ = 0
    parts.append(str(bytes_))

    return "_".join(parts)


def _to_ip_str(ip: Any) -> Optional[str]:
    """Normalize an HAProxy IP sample into a dotted string."""
    if ip is None:
        return None
    if isinstance(ip, (IPv4Address, IPv6Address)):
        return str(ip)
    s = str(ip).strip()
    return s or None


class BatchHttpSender:
    """
    Non-blocking, batched JSON/HTTPS sender with gzip compression.

    Records are buffered in an ``asyncio.Queue`` and flushed when either
    ``batch_size`` records have accumulated or ``max_age_ms`` has elapsed,
    keeping delivery near real-time without blocking HAProxy SPOE processing.
    """

    def __init__(
        self,
        endpoint: str,
        batch_size: int = 100,
        max_age_ms: float = 100.0,
        timeout_s: float = 5.0,
        verify_ssl: bool = True,
        extra_headers: Optional[Dict[str, str]] = None,
    ):
        if aiohttp is None:
            raise RuntimeError(
                "aiohttp is required for --http-endpoint. "
                "Install it with: python3 -m pip install aiohttp"
            )
        self.endpoint = endpoint
        self.batch_size = max(1, batch_size)
        self.max_age = max(0.001, max_age_ms) / 1000.0
        self.timeout = aiohttp.ClientTimeout(total=timeout_s)
        self.ssl = None if verify_ssl else False
        self.extra_headers = extra_headers or {}
        # Bound memory to ~10 batches when the endpoint is slow.
        self.queue: asyncio.Queue = asyncio.Queue(
            maxsize=max(self.batch_size * 10, 1000)
        )
        self.flush_event = asyncio.Event()
        self._stop = False
        self.task: Optional[asyncio.Task] = None
        self.session: Optional[Any] = None

    async def start(self):
        connector = aiohttp.TCPConnector(
            limit=100,
            limit_per_host=20,
            ssl=self.ssl,
        )
        self.session = aiohttp.ClientSession(
            timeout=self.timeout,
            connector=connector,
            headers=self.extra_headers,
        )
        self.task = asyncio.create_task(self._worker())

    async def stop(self):
        self._stop = True
        self.flush_event.set()
        if self.task:
            try:
                await self.task
            except asyncio.CancelledError:
                pass
        if self.session:
            await self.session.close()

    def enqueue(self, record: Dict[str, Any]):
        try:
            self.queue.put_nowait(record)
        except asyncio.QueueFull:
            # Keep the most recent data and bound memory.
            try:
                self.queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                self.queue.put_nowait(record)
            except asyncio.QueueFull:
                pass
        if self.queue.qsize() >= self.batch_size:
            self.flush_event.set()

    async def _worker(self):
        while not self._stop or not self.queue.empty():
            if self.queue.qsize() >= self.batch_size:
                await self._flush()
                continue

            if self._stop:
                await self._flush()
                break

            deadline = time.monotonic() + self.max_age
            wait = deadline - time.monotonic()
            if wait <= 0:
                await self._flush()
                continue

            try:
                await asyncio.wait_for(self.flush_event.wait(), timeout=wait)
            except asyncio.TimeoutError:
                pass
            finally:
                self.flush_event.clear()

            if not self.queue.empty():
                await self._flush()

    async def _flush(self):
        batch: List[Dict[str, Any]] = []
        while not self.queue.empty() and len(batch) < self.batch_size:
            batch.append(self.queue.get_nowait())
        if not batch:
            return

        try:
            payload = json.dumps(
                batch,
                separators=(",", ":"),
                ensure_ascii=False,
                default=str,
            ).encode("utf-8")
            compressed = await asyncio.get_running_loop().run_in_executor(
                None, gzip.compress, payload
            )
            headers = {
                "Content-Type": "application/json",
                "Content-Encoding": "gzip",
            }
            async with self.session.post(
                self.endpoint,
                data=compressed,
                headers=headers,
            ) as resp:
                if resp.status >= 400:
                    logger.warning(
                        "HTTP endpoint %s returned %s for batch of %s records",
                        self.endpoint,
                        resp.status,
                        len(batch),
                    )
                else:
                    logger.debug(
                        "Sent %s records to %s", len(batch), self.endpoint
                    )
        except Exception:
            logger.exception("Failed to send batch to %s", self.endpoint)


class ReqFpAgent(SpoaServer):
    def __init__(self):
        super().__init__()
        self.sender: Optional[BatchHttpSender] = None

    async def _run_with_sender(self, host: str, port: int):
        if self.sender:
            await self.sender.start()
        server = await asyncio.start_server(
            self.handle_connection,
            host=host,
            port=port,
        )
        logger.info("HAProxy SPO Agent listening at %s:%s", host, port)
        try:
            await server.serve_forever()
        finally:
            if self.sender:
                await self.sender.stop()
            server.close()
            await server.wait_closed()

    def run(self, host: str, port: int):
        asyncio.run(self._run_with_sender(host, port))


agent = ReqFpAgent()


@agent.handler("req-fp")
async def handle_req_fp(
    path: str = "/",
    method: str = "GET",
    ver: str = "1.1",
    query: str = "",
    status=0,
    req_hdrs: str = "",
    res_cl: Optional[str] = None,
    req_fp: Optional[str] = None,
    **fields: Any,
):
    if req_fp:
        fp = req_fp
    else:
        try:
            fp = build_fingerprint(path, method, ver, query, status, req_hdrs, res_cl)
        except Exception:
            logger.exception("Failed to build request fingerprint")
            fp = "err"

    if agent.sender is not None:
        record: Dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "req_fp": fp,
        }
        for key, value in fields.items():
            if isinstance(value, (IPv4Address, IPv6Address)):
                value = str(value)
            elif key == "client_ip" or key.endswith("_ip"):
                value = _to_ip_str(value)
            elif isinstance(value, bytes):
                value = value.decode("utf-8", errors="replace")
            record[key] = value
        agent.sender.enqueue(record)

    return AckPayload().set_txn_var("req_fp", fp)


def _parse_header(header: str) -> Tuple[str, str]:
    if ":" not in header:
        raise argparse.ArgumentTypeError(
            f"Invalid --http-header value {header!r}, expected 'Name: Value'"
        )
    name, value = header.split(":", 1)
    return name.strip(), value.strip()


def _normalize_headers(value: Any) -> List[str]:
    """Convert a config header value into a list of 'Name: Value' strings."""
    if value is None:
        return []
    if isinstance(value, dict):
        return [f"{name}: {val}" for name, val in value.items()]
    if isinstance(value, list):
        return [str(item) for item in value]
    if isinstance(value, str):
        return [value]
    raise argparse.ArgumentTypeError(
        f"http_header must be a dict, list, or string, got {type(value).__name__}"
    )


def _load_config(path: str) -> Dict[str, Any]:
    """Load a JSON or TOML config file and flatten it into argparse defaults."""
    p = Path(path)
    if not p.is_file():
        raise SystemExit(f"Config file not found: {path}")

    text = p.read_text(encoding="utf-8")
    suffix = p.suffix.lower()

    if suffix == ".json":
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"Failed to parse JSON config {path}: {exc}") from None
    else:
        if tomllib is None:
            raise SystemExit(
                "TOML config files require tomllib (Python 3.11+) or tomli"
            )
        try:
            raw = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise SystemExit(f"Failed to parse TOML config {path}: {exc}") from None

    if not isinstance(raw, dict):
        raise SystemExit(f"Config file {path} must contain a top-level mapping")

    cfg: Dict[str, Any] = {}

    # Flatten [http] section into http_* keys.
    http_cfg = raw.pop("http", None)
    if isinstance(http_cfg, dict):
        for key, val in http_cfg.items():
            cfg[f"http_{key}"] = val

    # Top-level keys override nested values.
    for key, val in raw.items():
        cfg[key] = val

    # Normalize header list/dict into argparse-compatible strings.
    if "http_headers" in cfg:
        cfg["http_header"] = _normalize_headers(cfg.pop("http_headers"))
    if "http_header" in cfg:
        cfg["http_header"] = _normalize_headers(cfg["http_header"])

    return cfg


def main() -> int:
    # Two-pass parse: pick up --config first so it can supply argument defaults.
    pre_parser = argparse.ArgumentParser(add_help=False)
    pre_parser.add_argument(
        "--config",
        help="Path to configuration file (JSON or TOML). CLI values override config values.",
    )
    pre_args, _ = pre_parser.parse_known_args()

    config_defaults: Dict[str, Any] = {}
    if pre_args.config:
        config_defaults = _load_config(pre_args.config)

    parser = argparse.ArgumentParser(
        description="HAProxy SPOE agent for request fingerprinting"
    )
    parser.add_argument(
        "--config",
        help="Path to configuration file (JSON or TOML). CLI values override config values.",
    )
    parser.add_argument(
        "--host",
        default="0.0.0.0",
        help="Address to bind the SPOA (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=9002,
        help="Port to listen on (default: 9002)",
    )
    parser.add_argument(
        "--http-endpoint",
        default=None,
        help="JSON endpoint URL to POST request fingerprints to (enables HTTP sender)",
    )
    parser.add_argument(
        "--http-batch-size",
        type=int,
        default=100,
        help="Max records per HTTP batch (default: 100)",
    )
    parser.add_argument(
        "--http-max-age-ms",
        type=float,
        default=100.0,
        help="Max milliseconds to buffer records before flushing (default: 100)",
    )
    parser.add_argument(
        "--http-timeout",
        type=float,
        default=5.0,
        help="HTTP request timeout in seconds (default: 5.0)",
    )
    parser.add_argument(
        "--http-insecure",
        action=argparse.BooleanOptionalAction,
        help="Disable TLS certificate verification for the HTTP endpoint",
    )
    parser.add_argument(
        "--http-header",
        action="append",
        default=[],
        metavar="HEADER",
        help="Extra HTTP header in 'Name: Value' format (repeatable)",
    )

    # Config file supplies defaults; CLI arguments override them.
    defaults: Dict[str, Any] = {"http_insecure": False, "http_header": []}
    defaults.update(config_defaults)
    parser.set_defaults(**defaults)

    args = parser.parse_args()

    if args.http_endpoint:
        headers = {}
        for header in args.http_header:
            name, value = _parse_header(header)
            headers[name] = value
        agent.sender = BatchHttpSender(
            endpoint=args.http_endpoint,
            batch_size=args.http_batch_size,
            max_age_ms=args.http_max_age_ms,
            timeout_s=args.http_timeout,
            verify_ssl=not args.http_insecure,
            extra_headers=headers,
        )

    agent.run(host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
