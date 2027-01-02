# DeployShield Architecture & Data Flow

DeployShield is a lightweight application deployment gateway with an integrated machine-learning-based runtime security layer (WAF).

## System Overview

```
                          [ Client Request ]
                                   │
                                   ▼
                         ┌───────────────────┐
                         │   /gateway        │
                         │ (Express Proxy)   │
                         └─────────┬─────────┘
                                   │
                    1. POST /classify (Request metadata)
                                   │
                                   ▼
                         ┌───────────────────┐
                         │   /ml-service     │
                         │ (FastAPI + ML)    │
                         └─────────┬─────────┘
                                   │
                    2. Classification Verdict
                       (Benign / Malicious + Score)
                                   │
                 ┌─────────────────┴─────────────────┐
                 │                                   │
         [ IF MALICIOUS ]                     [ IF BENIGN ]
                 │                                   │
                 ▼                                   ▼
     Observe: log WOULD_BLOCK, forward      Forward request to
     & Log to API Server                   Target Container
                                                     │
                                                     ▼
                                           ┌───────────────────┐
                                           │   Deployed App    │
                                           │ (Docker Container)│
                                           └───────────────────┘
```

## Data Flow Details

1. **Client Request**: An incoming HTTP request arrives at the Gateway (`http://localhost:8000/apps/:appId/*`).
2. **ML Classification**: Prior to proxying the request, the Gateway extracts request metadata (`method`, `url`, `headers`, `body`) and calls `POST http://ml-service:8000/classify` on the `ml-service`.
3. **Verdict Evaluation**:
   - **Malicious**: If `is_malicious` is `true` (and confidence >= the calibrated threshold, default `0.30` from `ml-service/threshold_sweep.py`, runtime-adjustable via `POST /config`), the Gateway aborts proxying, returns an HTTP `403 Forbidden` response to the client, and posts the security violation log to `api-server` (`POST /api/logs`).
   - **Benign**: If `is_malicious` is `false`, the Gateway queries `api-server` for the target container address of `:appId` and proxies the request to the container.
4. **Deploy Lifecycle**:
   - `build-service`: Accepts git URLs (or local template paths), clones the code, builds Docker container images locally, runs container instances on `deployshield-net`, and registers the container endpoints with `api-server`.
   - `api-server`: Central control plane API for app registration (`POST /api/apps/register`), deployment triggers (`POST /api/apps/deploy`), app listing (`GET /api/apps`), and security logs (`GET /api/logs`).
   - `frontend`: React dashboard for viewing real-time security telemetry, deployment controls, and live threat event logs.

## Routing Strategy Decision: Path Prefix vs. Subdomain Routing

DeployShield uses **Path Prefix Routing** (`/apps/:appId/*`) instead of Subdomain Routing (`:appId.localhost`).

### Rationale:
1. **Zero Configuration**: Path prefix routing works out-of-the-box in local environments, Docker Compose, standard browsers, and `curl` without requiring `/etc/hosts` edits, local DNS resolvers (like `dnsmasq`), or wildcard SSL/proxy configurations.
2. **Deterministic Proxying**: The Gateway can cleanly parse the target application identifier directly from `req.params.appId` and strip the `/apps/:appId` prefix before forwarding the inner URL to the container.
3. **Simplicity for Viva / Defense Demonstrations**: Allows testing multiple applications side-by-side using straightforward URLs (e.g., `http://localhost:8000/apps/app-1/` and `http://localhost:8000/apps/app-2/`).

---

## Mode-dependent failure behavior

`ML_MODE=observe` is the default. Detections are stored as `WOULD_BLOCK` and forwarded. A classifier outage returns traffic to the upstream unchecked and emits a `CLASSIFIER_UNAVAILABLE` log at most once every 30 seconds per gateway process. `ML_MODE=enforce` fails closed: detections return 403 and classifier failures return 503. See the observation logging and per-process cap details below.

---

## Known Security Limitation: Docker Socket Access in build-service

`build-service` mounts the Docker daemon socket (`/var/run/docker.sock`) to build images from user-supplied git repositories:

```yaml
volumes:
  - /var/run/docker.sock:/var/run/docker.sock
```

**Risk**: This is effectively root on the host. A malicious repository could include a `Dockerfile` or `postinstall` script that escapes the container and accesses the host filesystem or network.

**Mitigations considered**:
- The build-service port is **not published** to the host network — it is only reachable from within `deployshield-net`. This limits the attack surface to authenticated users who can trigger a deploy.
- Future hardening options: rootless Docker (Podman), `gVisor` (runsc), or moving builds to an isolated VM / CI runner that has no socket access to the production host.

This is a deliberate trade-off documented here so that examiners and future contributors can assess the risk clearly.

---

## Latency Instrumentation

Every request classified by `ml-service` is timed inside the gateway using `Date.now()` before and after the HTTP call. Samples (up to the last 1,000) are kept in memory, and the **p50 and p95 classification latency** are exposed at:

```
GET /api/stats
→ { "p50_ms": 32, "p95_ms": 36, "request_count": 340, "confidence_threshold": 0.3 }
```

Example values above are from a live run (340 requests against a deployed sample app, threshold 0.30): p50 = 32 ms, p95 = 36 ms. This answers the viva question _"what latency overhead does your inline WAF add?"_ with a measured, reproducible number rather than an estimate.


## Observation and enforcement behavior

The gateway defaults to `ML_MODE=observe`. Above-threshold detections are recorded with action `WOULD_BLOCK` and forwarded to the target. An unavailable, timed-out, or invalid classifier response is recorded with action `CLASSIFIER_UNAVAILABLE` at most once per 30 seconds per gateway process; the request is forwarded unchecked. In `ML_MODE=enforce`, detections retain the 403 plus `BLOCKED` log behavior and classifier failures return 503. The Security dashboard mode banner reflects the public `/config` value.

Observation logging is fire-and-forget with a one-second request timeout. `OBSERVE_LOG_MAX_PER_MINUTE` defaults to 600 writes per gateway process per minute; excess detection logs are dropped and counted at `GET /api/stats` as `observed_dropped`. This cap is not shared across replicas. Paths are attacker-controlled and are stored without PII or secret redaction.

API database SSL is selected from explicit `DATABASE_SSL` (`true`/`false`) or the database URL (`sslmode=require`, `verify-ca`, `verify-full`, or a `neon.tech` hostname). `NODE_ENV` does not enable SSL. Certificate verification remains off by default for compatibility; this allows man-in-the-middle attacks. `DATABASE_SSL_REJECT_UNAUTHORIZED=true` opts into certificate verification.
