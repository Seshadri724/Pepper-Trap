# PepperTrap

PepperTrap is a defensive honeytoken system. A sender on a protected computer
registers a send record with a detector, then submits a fake credential over
plain HTTP to a decoy. If that credential is used outside an expected send, the
detector raises an alert.

**What it does not do:** it does not detect sniffing, stop an attacker, capture
packets, spoof ARP, or protect real data. Silence does not prove safety. An
alert does not prove sniffing. A source address does not prove identity. Use
this only on networks you own or are authorized to test.

The repository contains all five delivery phases: services and tests, containers
and the local demo, CI and security checks, monitoring, and Ansible deployment
with rollback.

## Components

| Component | Role |
|---|---|
| Sender | Registers each send, then submits the bait login. Never sends if registration fails and never retries a bait under the same record. Sends a heartbeat every 60 seconds. |
| Decoy | Generic fake login and admin pages. Compares submitted values with HMACs in constant time. Queues events on disk in a bounded, oldest-first queue. |
| Detector | TLS API, SQLite persistence, event classification, alert state, metrics on a separate port, CLI for listing and acknowledging alerts. |
| Monitoring | Prometheus, Alertmanager, Grafana, Loki and Grafana Alloy on the decoy host. |

## Detection rules

The detector evaluates the time the decoy **received** the request, not when the
event arrived.

| Result | Condition | Severity |
|---|---|---|
| `expected` | Both values match, source equals the configured sender IP, and an unused record covers the receive time (2 s early tolerance). The record is consumed atomically. | Info |
| `bait_misuse` | Either value matches and not all expected conditions hold. | Critical |
| `probe` | Neither value matches. | Info |
| `bait_missing` | A record has no expected login 60 s after expiry. A delayed valid event clears it. | Warning |

Events are deduplicated by `event_id`. Page views do not consume records.
Misuse alerts remain active until acknowledged and survive restarts.

## Quick start (local demo)

Requirements: Python 3.12 or 3.13 and Docker with the Compose plugin.

```sh
python -m pip install -e ".[dev]"
make demo
```

`make demo` generates random tokens, bait values, HMAC keys and a development
certificate into ignored files, starts the stack, and runs the demo client. The
demo client submits the bait from a non-sender address and waits for a
`bait_misuse` alert.

Inspect the alert:

```sh
docker compose exec -T detector python -m services.detector.cli list --status active
```

Stop everything:

```sh
make demo-down
```

See [docs/demo.md](docs/demo.md) for the other demo modes.

## Local development

```sh
python -m pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
```

Services run as modules:

```sh
python -m services.detector
python -m services.decoy
python -m services.sender
```

The detector requires a TLS certificate and key. The sender and decoy verify the
detector certificate with a CA bundle. See `.env.example` for every setting. Do
not use the placeholder values in a real deployment; `scripts/bootstrap_demo.py`
generates development secrets and certificates into ignored files.

### Detector API

| Method | Path | Token |
|---|---|---|
| POST | `/v1/records` | sender |
| POST | `/v1/heartbeat` | sender |
| GET | `/v1/alerts` | sender |
| POST | `/v1/events` | decoy |
| GET | `/healthz` | none |
| GET | `/metrics` | none, separate internal metrics app/port |

Sender and decoy tokens are separate and do not work on each other's endpoints.
Clients verify TLS certificates. The decoy and detector ignore forwarded-for
headers and use the connection peer address.

### Alert CLI

```sh
python -m services.detector.cli list --status active
python -m services.detector.cli ack <alert-id>
python -m services.detector.cli ack --all-active --kind bait_misuse
```

The CLI reads `PEPPERTRAP_DETECTOR_DB_PATH` or accepts `--db`.

## Tests

The test suite uses a controllable clock instead of long sleeps. It covers the
required misuse cases (reuse, no active record, wrong source, username only,
password only), expected login, probe, registration failure, detector outage and
recovery, duplicate delivery, delayed delivery, missing bait, concurrent use of
one record, restart persistence, token separation, oversized requests and the
absence of secrets in logs.

```sh
pytest tests/unit
pytest tests/integration
PEPPERTRAP_E2E=1 pytest -m e2e
```

## Security notes

- No real credentials or real data are used. The decoy files are invented.
- Submitted passwords are never stored or logged. The decoy forwards only match
  booleans and, when allowed, a truncated username.
- Source IPs and usernames are not used as metric labels.
- Rate limits, request-size limits and bounded on-disk queues are in place.
- JSON logs are bounded when a log file is configured; container and Loki
  retention are configured (default target: 14 days).
- Docker published ports can bypass host firewall rules. Firewall handling and
  real client-IP verification are documented in [docs/firewall.md](docs/firewall.md).
- Containers run as non-root, without privileged mode or the Docker socket.
  Unneeded capabilities are dropped and read-only filesystems are used where
  practical.

## Monitoring

Start the monitoring profile:

```sh
make monitoring-up
```

Grafana is available on `http://127.0.0.1:3000`. Prometheus on
`http://127.0.0.1:9090`. Alertmanager on `http://127.0.0.1:9093`. Loki on
`http://127.0.0.1:3100`.

Alerts: bait misuse, bait missing, stale sender heartbeat (over 3 minutes),
sender heartbeat never seen, service down, log shipping failure, queue backlog
and queue overflow. See [docs/monitoring.md](docs/monitoring.md) and
[docs/alert-runbook.md](docs/alert-runbook.md).

Validate Prometheus rules:

```sh
docker run --rm -v "$(pwd)/monitoring/prometheus:/etc/prometheus" \
  prom/prometheus:v2.55.1 \
  promtool test rules /etc/prometheus/tests/peppertrap_test.yml
```

## Deployment

Ansible deploys versioned images after an explicit approval prompt:

```sh
cd deploy/ansible
ansible-playbook deploy.yml --ask-vault-pass
```

Repeated runs are idempotent. A failed health check restores the previous
version without deleting data. See [docs/deployment.md](docs/deployment.md) and
[docs/rollback.md](docs/rollback.md).

## Backup and restore

```sh
cd deploy/ansible
ansible-playbook backup.yml
ansible-playbook restore.yml -e restore_from=/path/to/detector.sqlite3 -e confirm_restore=true
```

## CI and security

GitHub Actions runs Ruff, pytest with coverage, Gitleaks, Trivy on the
filesystem and the built image, and a Compose smoke test on pull requests.
Branch protection is documented in
[docs/branch-protection.md](docs/branch-protection.md).

## Repository layout

```
services/common/       shared clock, logging, limits, auth and HTTP helpers
services/sender/       sender client and worker
services/decoy/        fake pages, HMAC checks, queue, delivery, metrics
services/detector/     SQLite store, rules, API, metrics, CLI
scripts/               bootstrap, demo, backup, restore, alert sink
monitoring/            Prometheus, Alertmanager, Grafana, Loki, Alloy
deploy/ansible/        deployment, rollback, backup, restore, firewall
docs/                  architecture, demo, security, operations
tests/unit/            rules, queue, rate limit, HMAC and settings tests
tests/integration/     API, decoy, sender, TLS, restart and logging tests
tests/e2e/             Compose smoke test (opt-in)
.github/workflows/     CI
```

## Roadmap

1. Services and tests (this phase).
2. Containers and one-command local demo.
3. CI with Gitleaks, Trivy and image builds.
4. Prometheus, Alertmanager, Grafana, Loki and Alloy.
5. Ansible deployment, rollback and final documentation.
