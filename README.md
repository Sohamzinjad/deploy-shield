# DeployShield

DeployShield is a single-host deployment demo with a security gateway. A user deploys a Git repository from the React dashboard; the control-plane API asks the internal build service to build and run it; the gateway scores requests with the ML classifier before proxying them.

It is a learning/demo project, not a production deployment platform. Its classifier uses lightweight request features and should complement—not replace—application security controls, rate limiting, and a maintained WAF.

## Run locally

Docker Desktop must be running because the build service creates application containers through the Docker socket.

```sh
cp .env.example .env
# Edit .env: replace POSTGRES_PASSWORD, JWT_SECRET, and INTERNAL_SERVICE_TOKEN.
docker compose up --build
```

Open `http://localhost:3000` and sign in with the `ADMIN_USER` and `ADMIN_PASSWORD` configured in your `.env` file. The public endpoints are the dashboard (3000), API (5003), and protected gateway (8081). The database, classifier, and Docker-socket build service stay on the internal Docker network.

## Request flow

```
Browser → gateway → ML classifier → deployed container
   │          └─ observe mode: log would-block decisions
   └→ API → internal build service → Docker engine
```

The API authenticates dashboard calls with JWTs. Gateway configuration requires an administrator JWT; gateway and build-service calls to the API require `INTERNAL_SERVICE_TOKEN`.

`ML_MODE=observe` is the default: classifier failures and timeouts generate an `[ML ALERT]` log and requests continue. Monitor those logs with your logging/alerting system; the application does not send external alerts. `ML_MODE=enforce` blocks above-threshold classifications and returns 503 if classification fails. `ML_TIMEOUT_MS` defaults to 2000. This mode concerns the ML classifier only; it is not a substitute for a WAF or isolation. See [benchmark instructions](evaluation/README.md).

For grouped training, validation, and held-out testing, see [ML training](docs/ml-training.md). The gateway buffers bodies up to a configurable maximum (10 MiB by default) and inspects at most 64 KiB. Binary and compressed bodies are forwarded without ML body inspection; truncated or compressed text inspection produces an alert log.

## Development checks

```sh
npm ci --prefix api-server && npm test --prefix api-server -- --runInBand
npm run build --prefix api-server
npm run build --prefix gateway
npm run build --prefix build-service
npm run build --prefix frontend
```

## Important constraints

- Only HTTP(S) repository URLs without embedded credentials are accepted.
- Deployed containers are not published directly to host ports; access them through `/apps/:appId/` on the gateway.
- Building untrusted repositories is inherently risky. Run this stack only on an isolated development machine and do not expose the Docker socket or build service to the internet.


## Observation and enforcement details

`ML_MODE=observe` is the default. Above-threshold detections are recorded as `WOULD_BLOCK` and forwarded. Classifier outages, timeouts, and invalid responses are recorded as `CLASSIFIER_UNAVAILABLE` at most once per 30 seconds per gateway process; traffic continues unchecked. The Security tab shows the active mode and separate observed counts. `ML_MODE=enforce` keeps the 403 plus `BLOCKED` log behavior and returns 503 when classification fails.

Observation writes use `OBSERVE_LOG_MAX_PER_MINUTE` (default 600) per gateway process. Excess writes are dropped and counted as `observed_dropped` in gateway `GET /api/stats`; forwarding is unaffected. This cap is per process, not shared across replicas. Request paths are attacker-controlled and are stored without PII or secret redaction.

Database SSL does not depend on `NODE_ENV`. `DATABASE_SSL=true` or `false` overrides URL detection. Otherwise SSL is enabled for `sslmode=require`, `verify-ca`, `verify-full`, or a `neon.tech` host. Certificate verification is off by default for compatibility, which permits man-in-the-middle attacks; set `DATABASE_SSL_REJECT_UNAUTHORIZED=true` to enable certificate verification.
