# DeployShield SSL and observation logging audit

Commands below were run in the local workspace with Node 22 (`/usr/local/bin/node`) because the default Homebrew Node 26 binary cannot start: its `libsimdjson.37.dylib` dependency is missing. Dependencies were installed from the existing lockfiles with `npm ci`; no lockfile changes were made.

## Part A — database SSL

| Item | Status | Evidence |
|---|---|---|
| A1 | DONE | `api-server/src/db.ts` exports `buildPoolConfig`, and still exports `pool` and `runMigrations`. `api-server` TypeScript build passed. |
| A2 | DONE | SSL selection is independent of `NODE_ENV`, supports explicit override and URL rules, and has optional certificate verification. Compose passes both SSL settings. Verified by the 7 `db-config.test.ts` cases in `npm test` (including false override, verify opt-in, and production plain URL). |
| A3 | DONE | `api-server` test run: 2 suites passed, 30 tests passed. Includes the requested SSL configuration cases. |
| A4 | DONE | Added public `/health/ready` `SELECT 1` handler and explicit all-migrations-failed logging. API tests cover the ready response through a mocked pool. |
| A5 | NOT VERIFIED | (a) Compiled real `dist/src/db.js` against a local TCP PostgreSQL protocol mock. Plain production URL output: `probe error: Connection terminated unexpectedly` and `PASS: plain production URL did not attempt SSL`. Forced SSL control output: `probe error: The server does not support SSL connections` and `PASS: forced SSL reproduces non-SSL Postgres rejection`. This validates SSL negotiation behavior with a protocol mock, not a real Postgres server. (b) NOT VERIFIED: `docker info` failed because `/Users/sohamzinjad/.docker/run/docker.sock` is absent, so Compose, readiness against Postgres, login, and `/api/apps` were not exercised. |

## Part B — observation detections

| Item | Status | Evidence |
|---|---|---|
| B1 | DONE | API validates `BLOCKED`, `WOULD_BLOCK`, `CLASSIFIER_UNAVAILABLE`, defaults missing action to `BLOCKED`, bounds path/type, and coerces/clamps confidence. API mock tests cover these behaviors. |
| B2 | DONE | Added the action/timestamp index without changing `app_stats`. `diff -s db/init.sql api-server/init.sql` output: `Files ... are identical`. |
| B3 | DONE | Stats query separately aggregates `WOULD_BLOCK`; mocked API test checks `totalObserved`, `observedByType`, and the existing total blocked result. |
| B4 | DONE | Gateway logs observed detections asynchronously with the internal token and 1,000 ms timeout, enforces the per-process cap, rate-limits classifier outage events, and exposes `observed_dropped`. Added the public `mlMode` config field and compose/env setting. Gateway tests cover forwarding despite failed/hanging log writes, log cap, outage dedupe, and enforce behavior. |
| B5 | DONE | Added mode banner, observed count, observed and classifier-unavailable styling/details, and observe-mode simulator copy. Frontend production build passed: Vite transformed 1,455 modules and completed the build. |
| B6 | DONE | API mock tests: 30 passed. Gateway `npm test`: 3 tests passed, 0 failed, covering observe forwarding/logging, cap, and enforce 403/503. These use fetch mocks and local upstream HTTP servers, not Docker or Postgres. |
| B7 | DONE | Updated `README.md`, `docs/project-status.md`, and `docs/architecture.md` with action meanings, mode behavior, the per-process cap, and the two requested risks. |
| B8 | NOT VERIFIED | All four requested end-to-end scenarios require Docker Compose. Docker CLI exists, but the daemon socket is absent; no real app, API database, classifier outage, or unreachable API integration was exercised. |

## Test counts

| Suite | Baseline | Final |
|---|---:|---:|
| API server | 20 passed | 30 passed |
| Gateway | 1 passed | 3 passed |

The API tests use a mocked `pg` pool. Gateway tests use a mocked classifier/API `fetch` and local HTTP upstreams. The SSL probe uses a TCP protocol mock. No real Postgres or Docker checks ran.

## Commit and push

Changes were applied to a fresh checkout of the current `main` branch after confirming the earlier local checkouts were behind. Part A and Part B are committed separately and pushed to `origin/main`; no history was rewritten or force-pushed.
