# haproxy_req_fp_spoa (Rust)

A Rust port of the Python SPOA agent in `haproxy_req_fp_spoa.py`.
It speaks HAProxy's Stream Processing Offload Protocol (SPOE/SPOE), computes the
same 17-field request fingerprint, and can batch/POST fingerprints and dynamic
fields to an HTTP endpoint as gzipped JSON.

## Build

```bash
cargo build --release
```

The binary is `target/release/haproxy_req_fp_spoa`.

## Run

```bash
./target/release/haproxy_req_fp_spoa --http-endpoint https://siem.example.com/ingest
```

## CLI options

```text
--host                Bind address (default: 0.0.0.0)
--port                Port (default: 9002)
--config              TOML config file
--http-endpoint       JSON endpoint URL (enables HTTP sender)
--http-batch-size     Max records per batch (default: 100)
--http-max-age-ms     Max ms to buffer before flush (default: 100)
--http-timeout        HTTP request timeout in seconds (default: 5)
--http-insecure       Disable TLS verification
--http-header         Extra header in 'Name: Value' format (repeatable)
```

## Config file

CLI options override values from the config file.

```toml
host = "0.0.0.0"
port = 9002

[http]
endpoint = "https://siem.example.com/ingest"
batch_size = 100
max_age_ms = 100
timeout = 5
insecure = false

[http.headers]
# Replace with a real value only in a local config file; do not commit secrets.
Authorization = "Bearer <your-token>"
```

## HAProxy setup

The Rust agent uses the same SPOE config as the Python version. See
`haproxy_req_fp.spoe.conf` and `haproxy.cfg.example` in the parent project.

The default SPOE message sends the fingerprint pieces to the agent:

```text
args path=path method=method ver=req.ver query=query status=status req_hdrs=req.hdrs res_cl=res.hdr(Content-Length) client_ip=src ja4=var(txn.ja4)
```

For higher performance, compute the fingerprint in HAProxy Lua first and send
only the result:

```haproxy
global
    lua-load /etc/haproxy/haproxy_req_fp.lua

frontend https-in
    bind *:443 ssl crt /etc/haproxy/cert.pem
    http-response lua.req_fp
    filter spoe engine req-fp config /etc/haproxy/haproxy_req_fp.spoe.conf
```

with the matching SPOE args:

```text
args req_fp=var(txn.req_fp) client_ip=src ja4=var(txn.ja4)
```

The Rust agent will use a supplied `req_fp` value when present and otherwise
compute the fingerprint itself.

## Dynamic fields

Any extra argument you pass in the SPOE `args` line is included in the JSON
payload automatically. For example, adding `h2_fingerprint=var(txn.h2_fingerprint)`
to the `args` line adds `"h2_fingerprint": "..."` to each record.

## Notes

- This implementation uses the [`spop`](https://crates.io/crates/spop) crate for
  SPOE frame parsing/serialization.
- The HTTP sender uses `reqwest` with `rustls`, `flate2` for gzip, and a
  `crossbeam` bounded queue for backpressure.
- Ctrl-C triggers a graceful shutdown and flushes the current HTTP batch.
