// Slide 15: automated performance test (runs in CI/CD or via `make loadtest`).
// Ramps past MAX_INFLIGHT so load shedding + the circuit breaker are exercised, and
// asserts that the service degrades gracefully (fast 503s) instead of timing out.
import http from 'k6/http';
import { check, sleep } from 'k6';

const TARGET = __ENV.TARGET || 'http://demo-app:8080';
export const options = {
  stages: [
    { duration: '20s', target: 20 },
    { duration: '40s', target: 150 },   // overload phase
    { duration: '20s', target: 0 },
  ],
  thresholds: {
    'http_req_duration{expected_response:true}': ['p(95)<800'],  // served requests stay fast
    http_req_failed: ['rate<0.30'],                              // shed requests allowed, not meltdown
    checks: ['rate>0.99'],
  },
};
export default function () {
  const r = http.get(`${TARGET}/checkout`);
  check(r, { 'served or shed (200/503), never hung': (res) => res.status === 200 || res.status === 503 });
  sleep(0.05);
}
