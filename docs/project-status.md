# DeployShield project status

This inventory is based on the repository, not a live production audit. DeployShield is currently a single-host learning/demo system. It is not ready to host applications from unknown users safely.

## Implemented in the repository

- React dashboard with admin login, deployment and deletion controls, application listing, logs and statistics.
- Express control-plane API with JWT authentication, an internal-service token, deployment/registration and log/telemetry endpoints, and PostgreSQL storage.
- Docker build service that clones HTTP(S) repositories, uses a supplied Dockerfile or some generated templates, builds images, starts containers and registers app routes. Application ports are not directly published to the host.
- Gateway with path-based application proxying, request-body limits, bounded text inspection, basic latency counters, and classifier scoring. Observation mode is the Compose default: detections are logged as `WOULD_BLOCK` and forwarded; classifier failures are logged as `CLASSIFIER_UNAVAILABLE` and forwarded unchecked. Enforce mode is optional: detections return 403 and classifier errors return 503. Observation logs are capped per gateway process by `OBSERVE_LOG_MAX_PER_MINUTE` (default 600 per minute), with dropped writes exposed in gateway stats.
- FastAPI classifier, feature extraction, model health endpoint, training/evaluation scripts, grouped split workflows, an external CSIC benchmark interface, and a small pinned OWASP CRS regression suite. The local baseline model has unestablished training provenance according to `evaluation/README.md`.
- Experimental offline ensemble and bounded SQL/XSS/other rule signals, paired score reports, source manifests, overlap checks, and dataset import tools. These experiments are not the model used by the running ML service; experimental decision policies are rejected by the live service.
- Docker Compose local stack and automated unit/regression tests for parts of the API, gateway, evaluation and ML pipeline. Test passing does not demonstrate complete end-to-end deployment or production security.

## Work left before hosting unknown users

1. **Isolate builds and applications.** The build service mounts the host Docker socket and app containers join the shared platform network. `docker run` currently supplies no CPU, memory or process limits, non-root requirement, capability drops, or read-only root filesystem. Design and implement a stronger isolation boundary for untrusted builds and workloads, separate per-app networks, controlled egress, quotas, cleanup and abuse testing. A socket proxy alone is not a substitute for an isolation boundary.
2. **Make the data and detection decision defensible.** Obtain consented, independently reviewed website and API traffic with benign and attack labels, separate sources/times/families, lock holdouts, verify licenses, assess drift and calibration, and establish a false-positive budget. Current external results are weak and public datasets have provenance/overlap limits. The offline experimental rules are not deployed and need explicit evaluation and integration before any deployment decision.
3. **Complete gateway and security controls.** Assess and test TLS termination, trusted proxy handling, authentication and authorization across tenants, rate limiting, request and response handling, header privacy, logging redaction, compressed/binary/XML body behavior, SSRF and repository/network abuse. Add a maintained WAF where appropriate. Validate usability for websites and APIs, including WebSockets, large uploads and routing compatibility as product requirements dictate.
4. **Complete deployment lifecycle and operations.** Add robust build queues and cancellation, image provenance/scanning, per-tenant credentials and secret handling, health/readiness, rollback, durable external alerts, metrics, backups/recovery, resource monitoring and incident procedures. Validate upgrades and clean failure handling.
5. **Complete product and quality work.** Define tenant onboarding, ownership and quotas; review access control and dashboard workflows; expand integration and real end-to-end tests; add CI, security dependency checks and load/resilience testing; document reproducible setup and deployment. Verify all of these against the actual target environment.

The old architecture sketch describes hardening goals that have not been implemented. The mode default in source/Compose does not prove a particular running deployment's configuration; verify the running environment separately.
