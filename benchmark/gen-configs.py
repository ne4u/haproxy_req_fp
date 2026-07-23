#!/usr/bin/env python3
"""Generate benchmark HAProxy and SPOE config files."""

import argparse
from pathlib import Path

SPOE_CONF = """\
[req-fp]

spoe-agent req-fp-agent
    messages req-fp
    option var-prefix reqfp
    register-var-names req_fp
    max-frame-size 16380
    timeout hello 2s
    timeout idle 2m
    timeout processing 100ms
    use-backend {spoa_backend}

spoe-message req-fp
    event on-frontend-http-request
    args path=path method=method ver=req.ver query=query req_hdrs=req.hdrs
"""

HAPROXY_CFG = """\
global
    log stdout format raw local0
    nbthread {threads}
    tune.lua.bool-sample-conversion normal
{lua_load}

defaults
    mode    http
    timeout connect 5s
    timeout client  30s
    timeout server  30s
    log     global

# ---------------------------------------------------------------------------
# Baseline: no fingerprint
# ---------------------------------------------------------------------------
frontend http-baseline
    bind 127.0.0.1:{port_baseline}
    default_backend app

# ---------------------------------------------------------------------------
# Fingerprint computed in HAProxy Lua
# ---------------------------------------------------------------------------
frontend http-lua
    bind 127.0.0.1:{port_lua}
    http-response lua.req_fp
    http-response set-header X-Req-FP %[var(txn.req_fp)]
    default_backend app

# ---------------------------------------------------------------------------
# Fingerprint computed by the Python SPOA
# ---------------------------------------------------------------------------
frontend http-python
    bind 127.0.0.1:{port_python}
    filter spoe engine req-fp config {spoe_python}
    http-response set-header X-Req-FP %[var(txn.reqfp.req_fp)]
    default_backend app

# ---------------------------------------------------------------------------
# Fingerprint computed by the Rust SPOA
# ---------------------------------------------------------------------------
frontend http-rust
    bind 127.0.0.1:{port_rust}
    filter spoe engine req-fp config {spoe_rust}
    http-response set-header X-Req-FP %[var(txn.reqfp.req_fp)]
    default_backend app

backend app
    http-request return status 200 content-type "text/plain" lf-string "OK"

backend spoa-python
    mode tcp
    server spoa-py 127.0.0.1:9002

backend spoa-rust
    mode tcp
    server spoa-rs 127.0.0.1:9003
"""


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--threads", type=int, default=1)
    parser.add_argument("--base-port", type=int, default=8000)
    args = parser.parse_args()

    benchmark_dir = Path(__file__).resolve().parent
    root_dir = benchmark_dir.parent
    configs_dir = benchmark_dir / "configs"
    configs_dir.mkdir(exist_ok=True)

    lua_script = root_dir / "haproxy_req_fp.lua"
    if not lua_script.exists():
        raise FileNotFoundError(f"Lua script not found: {lua_script}")

    lua_load = (
        f"    lua-load-per-thread {lua_script}\n"
        if args.threads > 1
        else f"    lua-load {lua_script}\n"
    )

    spoe_python = configs_dir / "spoe-python.conf"
    spoe_rust = configs_dir / "spoe-rust.conf"
    spoe_python.write_text(SPOE_CONF.format(spoa_backend="spoa-python"))
    spoe_rust.write_text(SPOE_CONF.format(spoa_backend="spoa-rust"))

    haproxy_cfg = configs_dir / f"haproxy-{args.threads}.cfg"
    haproxy_cfg.write_text(
        HAPROXY_CFG.format(
            threads=args.threads,
            lua_load=lua_load,
            port_baseline=args.base_port,
            port_lua=args.base_port + 1,
            port_python=args.base_port + 2,
            port_rust=args.base_port + 3,
            spoe_python=spoe_python,
            spoe_rust=spoe_rust,
        )
    )

    print(f"Generated {haproxy_cfg}")
    print(f"Generated {spoe_python}")
    print(f"Generated {spoe_rust}")


if __name__ == "__main__":
    main()
