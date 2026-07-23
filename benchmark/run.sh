#!/usr/bin/env bash
#
# Benchmark runner for haproxy_req_fp SPOA agents.
# Compares request fingerprint overhead in HAProxy Lua, Python SPOA, and Rust SPOA.
#
# Usage:
#   cd benchmark
#   THREADS=1 ./run.sh
#
# Environment variables:
#   THREADS          - HAProxy nbthread (default: 1)
#   ITERATIONS       - throughput iterations per scenario (default: 50000)
#   THROUGHPUT_VUS   - VUs for throughput test (default: 50)
#   LATENCY_DURATION - duration for latency test (default: 30s)
#   PYTHON_SPOA      - path to Python SPOA script (default: ../haproxy_req_fp_spoa.py)
#   RUST_SPOA        - path to Rust SPOA binary (default: ../haproxy_req_fp_spoa_rust/target/release/haproxy_req_fp_spoa)
#   HAPROXY          - path to HAProxy binary (default: ./haproxy)
#

set -uo pipefail
cd "$(dirname "$0")"

THREADS="${THREADS:-1}"
ITERATIONS="${ITERATIONS:-50000}"
THROUGHPUT_VUS="${THROUGHPUT_VUS:-50}"
LATENCY_DURATION="${LATENCY_DURATION:-30s}"

PYTHON_SPOA="${PYTHON_SPOA:-../haproxy_req_fp_spoa.py}"
RUST_SPOA="${RUST_SPOA:-../haproxy_req_fp_spoa_rust/target/release/haproxy_req_fp_spoa}"
HAPROXY="${HAPROXY:-$(cd "$(dirname "$0")" && pwd)/haproxy}"

BASE_PORT=8000

mkdir -p results configs

for cmd in "$HAPROXY" "$PYTHON_SPOA" "$RUST_SPOA" k6 jq python3; do
    if [ ! -f "$cmd" ] && ! command -v "$cmd" &>/dev/null; then
        echo "ERROR: required command not found: $cmd" >&2
        exit 1
    fi
done

# ---------------------------------------------------------------------------
# Generate configs for the requested thread count
# ---------------------------------------------------------------------------
python3 gen-configs.py --threads "$THREADS" --base-port "$BASE_PORT"
HAPROXY_CFG="configs/haproxy-${THREADS}.cfg"

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------
PY_PID=""
RS_PID=""
HA_PID=""

cleanup() {
    [ -n "$HA_PID" ] && kill "$HA_PID" 2>/dev/null || true
    [ -n "$PY_PID" ] && kill "$PY_PID" 2>/dev/null || true
    [ -n "$RS_PID" ] && kill "$RS_PID" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT

wait_for_port() {
    local port=$1
    python3 - <<PY
import socket, sys, time
for _ in range(40):
    try:
        s = socket.create_connection(("127.0.0.1", $port), timeout=0.5)
        s.close()
        sys.exit(0)
    except OSError:
        time.sleep(0.25)
sys.exit(1)
PY
}

wait_for_http() {
    local url=$1
    python3 - <<PY
import urllib.request, sys, time
for _ in range(40):
    try:
        with urllib.request.urlopen("$url", timeout=1) as r:
            if r.status == 200:
                sys.exit(0)
    except Exception:
        pass
    time.sleep(0.25)
sys.exit(1)
PY
}

run_k6() {
    local url=$1 out=$2 type=$3 extra_env=$4
    local -a env_args=()
    if [ -n "$extra_env" ]; then
        # extra_env format: NAME=VALUE;NAME=VALUE
        IFS=';' read -ra PAIRS <<< "$extra_env"
        for pair in "${PAIRS[@]}"; do
            env_args+=("-e" "$pair")
        done
    fi

    echo "  -> k6 $type $url -> $out"
    set +e
    k6 run \
        -e "TARGET_URL=$url" \
        -e "OUTPUT_FILE=$out" \
        -e "TEST_TYPE=$type" \
        -e "ITERATIONS=$ITERATIONS" \
        -e "THROUGHPUT_VUS=$THROUGHPUT_VUS" \
        -e "LATENCY_DURATION=$LATENCY_DURATION" \
        ${env_args:+"${env_args[@]}"} \
        benchmark.js >"$out.log" 2>&1
    local rc=$?
    set -e
    if [ $rc -ne 0 ]; then
        echo "     k6 exited with rc=$rc (see $out.log)" >&2
    fi
    return $rc
}

metric() {
    local file=$1 path=$2
    jq -r "$path // empty" "$file" 2>/dev/null || echo "0"
}

fmt_num() {
    printf '%.0f' "$1" 2>/dev/null || echo "$1"
}

fmt_ms() {
    printf '%.2f' "$1" 2>/dev/null || echo "$1"
}

# ---------------------------------------------------------------------------
# Start the agents and HAProxy
# ---------------------------------------------------------------------------
echo "Starting Python SPOA on port 9002..."
../.venv/bin/python "$PYTHON_SPOA" --port 9002 > results/python.log 2>&1 &
PY_PID=$!

wait_for_port 9002

echo "Starting Rust SPOA on port 9003..."
"$RUST_SPOA" --port 9003 > results/rust.log 2>&1 &
RS_PID=$!

wait_for_port 9003

echo "Starting HAProxy with $HAPROXY_CFG..."
"$HAPROXY" -f "$HAPROXY_CFG" > results/haproxy.log 2>&1 &
HA_PID=$!

for port in $((BASE_PORT)) $((BASE_PORT+1)) $((BASE_PORT+2)) $((BASE_PORT+3)); do
    wait_for_http "http://127.0.0.1:${port}/"
    echo "  port $port ready"
done

# ---------------------------------------------------------------------------
# Warm up each target briefly
# ---------------------------------------------------------------------------
echo "Warming up..."
for port in $((BASE_PORT)) $((BASE_PORT+1)) $((BASE_PORT+2)) $((BASE_PORT+3)); do
    k6 run \
        -e "TARGET_URL=http://127.0.0.1:${port}/" \
        -e "OUTPUT_FILE=/dev/null" \
        -e "TEST_TYPE=throughput" \
        -e "ITERATIONS=5000" \
        -e "THROUGHPUT_VUS=20" \
        benchmark.js >/dev/null 2>&1 || true
done

# ---------------------------------------------------------------------------
# Throughput tests
# ---------------------------------------------------------------------------
echo "Running throughput tests..."
TP_B="results/${THREADS}-baseline-throughput.json"
TP_L="results/${THREADS}-lua-throughput.json"
TP_P="results/${THREADS}-python-throughput.json"
TP_R="results/${THREADS}-rust-throughput.json"

run_k6 "http://127.0.0.1:$((BASE_PORT))/"   "$TP_B" throughput ""
run_k6 "http://127.0.0.1:$((BASE_PORT+1))/" "$TP_L" throughput ""
run_k6 "http://127.0.0.1:$((BASE_PORT+2))/" "$TP_P" throughput ""
run_k6 "http://127.0.0.1:$((BASE_PORT+3))/" "$TP_R" throughput ""

# Compute a safe fixed arrival rate for latency tests.
rps_b=$(metric "$TP_B" '.metrics.http_reqs.values.rate')
rps_b_int=$(fmt_num "$rps_b")
if [ "$rps_b_int" -lt 1 ]; then
    rps_b_int=1
fi
arrival_rate=$(( rps_b_int / 16 ))
if [ "$arrival_rate" -lt 100 ]; then
    arrival_rate=100
fi
min_vus=$(( (arrival_rate / 100 + 1) * 2 ))
max_vus=$(( (arrival_rate / 100 + 1) * 3 ))

# ---------------------------------------------------------------------------
# Latency tests
# ---------------------------------------------------------------------------
echo "Running latency tests at arrival_rate=$arrival_rate req/s..."
LAT_B="results/${THREADS}-baseline-latency.json"
LAT_L="results/${THREADS}-lua-latency.json"
LAT_P="results/${THREADS}-python-latency.json"
LAT_R="results/${THREADS}-rust-latency.json"

latency_env="ARRIVAL_RATE=$arrival_rate;PREALLOCATED_VUS=$min_vus;MAX_VUS=$max_vus"

run_k6 "http://127.0.0.1:$((BASE_PORT))/"   "$LAT_B" latency "$latency_env"
run_k6 "http://127.0.0.1:$((BASE_PORT+1))/" "$LAT_L" latency "$latency_env"
run_k6 "http://127.0.0.1:$((BASE_PORT+2))/" "$LAT_P" latency "$latency_env"
run_k6 "http://127.0.0.1:$((BASE_PORT+3))/" "$LAT_R" latency "$latency_env"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
print_summary() {
    local label=$1 throughput=$2 latency=$3
    local rps avg p95 p99 pct
    rps=$(fmt_num "$(metric "$throughput" '.metrics.http_reqs.values.rate')")
    avg=$(fmt_ms "$(metric "$latency" '.metrics.http_req_duration.values.avg')")
    p95=$(fmt_ms "$(metric "$latency" '.metrics.http_req_duration.values["p(95)"]')")
    p99=$(fmt_ms "$(metric "$latency" '.metrics.http_req_duration.values["p(99)"]')")
    if [ "$rps_b_int" -gt 0 ] && [ -n "$rps" ]; then
        pct=$(echo "scale=0; $rps * 100 / $rps_b_int" | bc 2>/dev/null || echo "-")
    else
        pct="-"
    fi
    printf '%-10s %10s %13s %10s %10s %10s\n' "$label" "$rps" "$pct" "$avg" "$p95" "$p99"
}

echo ""
echo "--------------------------------------------------------------------"
printf '%-10s %10s %13s %10s %10s %10s\n' "Test" "reqs/sec" "% baseline" "avg (ms)" "p95 (ms)" "p99 (ms)"
echo "--------------------------------------------------------------------"
print_summary "Baseline"  "$TP_B" "$LAT_B"
print_summary "Lua"       "$TP_L" "$LAT_L"
print_summary "Python"    "$TP_P" "$LAT_P"
print_summary "Rust"      "$TP_R" "$LAT_R"
echo "--------------------------------------------------------------------"
