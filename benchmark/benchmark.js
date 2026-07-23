/**
 * k6 benchmark script for comparing req_fp calculation in HAProxy Lua,
 * Python SPOA, and Rust SPOA.
 *
 * Env vars:
 *   TARGET_URL       - endpoint URL (e.g. http://127.0.0.1:5001/)
 *   TEST_TYPE        - "throughput" or "latency" (default: throughput)
 *   ITERATIONS       - number of shared iterations for throughput test (default: 50000)
 *   THROUGHPUT_VUS   - VUs for throughput test (default: 50)
 *   LATENCY_DURATION - duration for latency test (default: 30s)
 *   ARRIVAL_RATE     - requests/sec for latency test (default: 1000)
 *   PREALLOCATED_VUS - VUs pool for latency test (default: 50)
 *   MAX_VUS          - max VUs for latency test (default: 100)
 *   OUTPUT_FILE      - JSON file to write the full k6 summary (default: /dev/null)
 */

import http from "k6/http";
import { check } from "k6";

const TEST_TYPE = __ENV.TEST_TYPE || "throughput";
const ARRIVAL_RATE = parseInt(__ENV.ARRIVAL_RATE) || 1000;
const ITERATIONS = parseInt(__ENV.ITERATIONS) || 50000;
const LATENCY_DURATION = __ENV.LATENCY_DURATION || "30s";
const PREALLOCATED_VUS = parseInt(__ENV.PREALLOCATED_VUS) || 50;
const MAX_VUS = parseInt(__ENV.MAX_VUS) || 100;
const THROUGHPUT_VUS = parseInt(__ENV.THROUGHPUT_VUS) || 50;
const OUTPUT_FILE = __ENV.OUTPUT_FILE || "/dev/null";

function getScenarios() {
  if (TEST_TYPE === "latency") {
    return {
      latency: {
        executor: "constant-arrival-rate",
        rate: ARRIVAL_RATE,
        timeUnit: "1s",
        duration: LATENCY_DURATION,
        preAllocatedVUs: PREALLOCATED_VUS,
        maxVUs: MAX_VUS,
        gracefulStop: "5s",
      },
    };
  }
  return {
    throughput: {
      executor: "shared-iterations",
      vus: THROUGHPUT_VUS,
      iterations: ITERATIONS,
      maxDuration: "10m",
      gracefulStop: "5s",
    },
  };
}

export const options = {
  discardResponseBodies: true,
  scenarios: getScenarios(),
  summaryTrendStats: ["avg", "max", "p(95)", "p(99)"],
  thresholds: {
    checks: ["rate==1.0"],
    http_req_failed: ["rate==0"],
  },
};

export default function () {
  const url = __ENV.TARGET_URL || "http://127.0.0.1:8000/";
  const res = http.get(url);
  check(res, { "status is 200": (r) => r.status === 200 });
}

export function handleSummary(data) {
  const output = {};
  output[OUTPUT_FILE] = JSON.stringify(data, null, 2);
  return output;
}
