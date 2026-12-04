# PepperTrap

[![CI](https://github.com/Seshadri724/Pepper-Trap/actions/workflows/ci.yml/badge.svg)](https://github.com/Seshadri724/Pepper-Trap/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f.svg)](https://opensource.org/licenses/MIT)
[![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776ab?logo=python&logoColor=white)](https://www.python.org/)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

**PepperTrap is a defensive honeytoken system.** It plants a fake credential on
a decoy login page, tracks the send that was supposed to use it, and raises an
alert when the bait is used somewhere unexpected.

Three cooperating services — sender, decoy, and detector — plus a full
monitoring stack. The whole system is packaged as containers, covered by an
automated quality, security and smoke-test pipeline, deployed with Ansible, and
demoed with one command.

> [!WARNING]
> **Scope matters.** PepperTrap does not detect sniffing itself, stop an attacker,
> capture packets, spoof ARP, or protect real data. Silence does not prove safety,
> an alert does not prove sniffing, and a source address does not prove identity.
> Use this only on networks you own or are authorized to test.

## Demo

The complete loop runs locally with Docker Compose:

```sh
python -m pip install -e ".[dev]"
make demo
```

`make demo` generates random tokens, bait values, HMAC keys and a development
certificate into git-ignored files, starts the stack, and runs the demo client.
The demo client submits the bait from a non-sender address and waits for the
resulting `bait_misuse` alert.

Inspect the alert:

```sh
docker compose exec -T detector python -m services.detector.cli list --status active
```

```
<alert-id>  2026-11-29T12:41:02.118456  critical    bait_misuse  active    Bait credential used outside an expected send.
    record: <record-id>
    event:  <event-id>
    source: 172.28.0.20
```

Stop everything:

```sh
make demo-down
```

Other demo modes (expected login, reuse, no-record, wrong-password, wrong-username,
probe) are documented in [docs/demo.md](docs/demo.md).

## How it works

```mermaid
flowchart LR
    S["Sender<br/>protected host"] -->|"1. send record (TLS)"| D["Detector<br/>TLS API + SQLite"]
    S -->|"2. bait login (plain HTTP)"| N["Decoy<br/>fake login pages"]
    N -->|"3. login and page events (TLS)"| D
    D -->|"metrics and alerts"| M["Monitoring<br/>Prometheus / Alertmanager / Grafana / Loki / Alloy"]
```

1. The **sender** registers a send record with the detector over TLS, then submits
   a fake credential over plain HTTP to the decoy.
2. The **decoy** compares the submitted values against HMACs in constant time and
   forwards the outcome to the detector.
3. The **detector** classifies the event against the send record and stores or
   raises the alert.
4. The **monitoring** stack collects metrics, logs and alerts.

See [docs/architecture.md](docs/architecture.md).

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

## Features

- **Registration-first sending** — the sender only submits a bait after a record
  is accepted, never retries a bait under the same record, and sends heartbeats.
- **Constant-time verification** — the decoy compares username and password with
  HMACs in constant time and forwards only match booleans plus a truncated
  username when allowed.
- **Receiver-time evaluation** — event classification uses when the decoy
  received the request, with atomic record consumption and a delayed-event
  escape hatch for clock skew.
- **Durable, bounded delivery** — undelivered events queue on disk and deliver
  oldest-first; overflow is counted.
- **Alert lifecycle** — misuse alerts stay active until acknowledged and survive
  restarts; deduplication by `event_id`.
- **Abuse resistance** — request-size limits, rate limits, bounded logs and
  queues, escaped output.
- **API security** — TLS with certificate verification, separate sender and decoy
  tokens, forwarded-for headers ignored.
- **Container hardening** — non-root containers, dropped capabilities, read-only
  filesystems where practical.

## Tech stack

| Area | Technology |
|---|---|
| Language | Python 3.12 / 3.13 |
| Services | FastAPI, Uvicorn, Pydantic, httpx, prometheus-client, SQLite |
| Crypto | HMAC (hashlib/hmac), `cryptography` for TLS and CA bundles |
| Containers | Docker, Docker Compose |
| Infrastructure | Ansible (deploy, rollback, backup, restore, firewall) |
| Observability | Prometheus, Alertmanager, Grafana, Loki, Grafana Alloy, promtool |
| Quality and security | GitHub Actions, Ruff, pytest + pytest-cov, Gitleaks, Trivy, SBOM, BuildKit provenance |
| License | MIT |

## Quick start (local demo)

Requirements: Python 3.12 or 3.13, Docker with the Compose plugin, and Linux, macOS, or Windows via WSL2 for `make` and Ansible workflows.

```sh
python -m pip install -e ".[dev]"
make demo
```

See [Demo](#demo) for inspecting the alert.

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
detector certificate with a CA bundle. See [`.env.example`](.env.example) for every
setting. Do not use the placeholder values in a real deployment;
`scripts/bootstrap_demo.py` generates development secrets and certificates into
ignored files.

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

## Tests and CI

The test suite uses a controllable clock instead of long sleeps and covers the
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

GitHub Actions runs Ruff, pytest with coverage, Gitleaks, Trivy on the
filesystem and the built image, and a Compose smoke test on pull requests and
pushes to `main`, and publishes versioned container images to GHCR on `main`.

## Monitoring

Start the monitoring profile:

```sh
make monitoring-up
```

Grafana is available on `http://127.0.0.1:3000`. Prometheus on `http://127.0.0.1:9090`.
Alertmanager on `http://127.0.0.1:9093`. Loki on `http://127.0.0.1:3100`.

Alerts: bait misuse, bait missing, stale sender heartbeat (over 3 minutes),
sender heartbeat never seen, service down, log shipping failure, queue backlog and
queue overflow. See [docs/monitoring.md](docs/monitoring.md) and
[docs/alert-runbook.md](docs/alert-runbook.md).

Validate Prometheus rules:

```sh
docker run --rm -v "$(pwd)/monitoring/prometheus:/etc/prometheus" \
  prom/prometheus:v2.55.1 \
  promtool test rules /etc/prometheus/tests/peppertrap_test.yml
```

## Security and safety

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

## Deployment and rollback

Ansible deploys versioned images after an explicit approval prompt. Prepare
`certs/` and `vars/secrets.yml` first as described in
[docs/deployment.md](docs/deployment.md), and pass `-i <inventory>` (for
example, `-i inventory.yml`; `deploy/ansible/ansible.cfg` defaults to
`inventory.example.yml`):

```sh
cd deploy/ansible
ansible-playbook -i <inventory> deploy.yml -e @vars/secrets.yml --ask-vault-pass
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

## Documentation

- [docs/architecture.md](docs/architecture.md) — components and data flow
- [docs/demo.md](docs/demo.md) — demo modes and recording a demo
- [docs/monitoring.md](docs/monitoring.md) — dashboards and alerts
- [docs/alert-runbook.md](docs/alert-runbook.md) — alert handling
- [docs/security.md](docs/security.md) — security notes
- [docs/deployment.md](docs/deployment.md) — deploy playbook
- [docs/rollback.md](docs/rollback.md) — rollback procedure
- [docs/backup-restore.md](docs/backup-restore.md) — database backup and restore
- [docs/firewall.md](docs/firewall.md) — firewall and client-IP handling
- [docs/branch-protection.md](docs/branch-protection.md) — branch protection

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

## Delivery phases and roadmap

1. Services and tests (this phase).
2. Containers and one-command local demo.
3. CI with Gitleaks, Trivy and image builds.
4. Prometheus, Alertmanager, Grafana, Loki and Alloy.
5. Ansible deployment, rollback and final documentation.

Completed in the current codebase; see the [product requirements
document](prd.md) for goals, non-goals and future work.

## License

Released under the [MIT License](LICENSE).
