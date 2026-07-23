# Benchmarks

A `k6` benchmark harness that compares the performance of computing the
`req_fp` fingerprint in HAProxy Lua, the Python SPOA, and the Rust SPOA.

It mirrors the methodology used by
[FriendlyCaptcha/ja4-haproxy](https://github.com/FriendlyCaptcha/ja4-haproxy):
for each mode it runs a throughput test and a fixed-rate latency test.

## Files

- `run.sh` — orchestrates the whole benchmark
- `benchmark.js` — k6 script
- `gen-configs.py` — generates HAProxy and SPOE configs
- `haproxy` — local HAProxy 3.4.2 binary built with Lua 5.4 support
- `results/` — k6 JSON summaries and per-run logs
- `configs/` — generated HAProxy and SPOE configs

## Requirements

- `k6`
- `jq`
- `python3`
- `lua` / `lua@5.4` (for building HAProxy with Lua support)
- Rust toolchain (for rebuilding the Rust SPOA)
- Python `.venv` with the dependencies from `requirements.txt`

## Run

```bash
cd benchmark
./run.sh              # nbthread 1
THREADS=8 ./run.sh    # nbthread 8
```

Environment variables:

| Variable | Default | Description |
|---|---|---|
| `THREADS` | `1` | HAProxy `nbthread` |
| `ITERATIONS` | `50000` | iterations for throughput test |
| `THROUGHPUT_VUS` | `50` | VUs for throughput test |
| `LATENCY_DURATION` | `30s` | duration for latency test |
| `HAPROXY` | `./haproxy` | HAProxy binary to use |
| `PYTHON_SPOA` | `../haproxy_req_fp_spoa.py` | Python SPOA script |
| `RUST_SPOA` | `../haproxy_req_fp_spoa_rust/target/release/haproxy_req_fp_spoa` | Rust SPOA binary |

## Rebuilding HAProxy with Lua

The `haproxy` binary in this directory was built from HAProxy 3.4.2 source
with Lua 5.4 support to enable the Lua benchmark mode:

```bash
brew install lua@5.4 openssl@3 pcre2

curl -LO https://www.haproxy.org/download/3.4/src/haproxy-3.4.2.tar.gz
tar xzf haproxy-3.4.2.tar.gz
cd haproxy-3.4.2
make -j$(sysctl -n hw.ncpu) TARGET=osx \
  USE_OPENSSL=1 USE_PCRE2=1 USE_ZLIB=1 USE_LUA=1 \
  LUA_INC="$(brew --prefix lua@5.4)/include/lua5.4" \
  LUA_LIB="$(brew --prefix lua@5.4)/lib" \
  LUA_LIB_NAME=lua5.4 \
  SSL_INC="$(brew --prefix openssl@3)/include" \
  SSL_LIB="$(brew --prefix openssl@3)/lib"
cp haproxy ../benchmark/haproxy
```

## Results

Example results on macOS (Apple Silicon), HAProxy 3.4.2, Python 3.14,
Rust 1.97:

### Single-thread (`nbthread 1`)

| Test      | reqs/sec | % baseline | avg (ms) | p95 (ms) | p99 (ms) |
|-----------|----------|------------|----------|----------|----------|
| Baseline  | 67 815   | 100        | 0.06     | 0.09     | 0.14     |
| Lua       | 66 309   | 97         | 0.05     | 0.09     | 0.14     |
| Python    | 12 425   | 18         | 0.30     | 0.43     | 0.71     |
| Rust      | 39 027   | 57         | 0.10     | 0.14     | 0.22     |

### Multi-thread (`nbthread 8`)

| Test      | reqs/sec | % baseline | avg (ms) | p95 (ms) | p99 (ms) |
|-----------|----------|------------|----------|----------|----------|
| Baseline  | 63 389   | 100        | 0.07     | 0.10     | 0.14     |
| Lua       | 65 157   | 102        | 0.08     | 0.10     | 0.14     |
| Python    | 12 189   | 19         | 0.31     | 0.42     | 0.66     |
| Rust      | 44 992   | 70         | 0.10     | 0.15     | 0.21     |
