# PepperTrap: Product Requirements Document

**Status:** Draft v1.0
**Date:** November 27, 2026
**Type:** Defensive security and DevOps portfolio project

## 1. Problem

Someone who passively captures network traffic is usually hard to detect. If they capture a credential and then use it, that use can be detected. PepperTrap sends a fake credential over unencrypted HTTP to a decoy service and raises an alert when the credential is used outside its expected sends.

PepperTrap does not detect or block sniffing itself, and it does not protect real data. Real traffic must still use encryption such as HTTPS or SSH.

## 2. Users

| User | Need |
|---|---|
| Owner/operator | Know quickly when the bait is used, and when the trap is broken |
| DevOps learner | Practice testing, securing, deploying and monitoring a multi-service system |
| Reviewer | Run a safe demo and understand what it proves |

### User stories
- As an operator, I want an alert when the bait is misused so that I can investigate.
- As an operator, I want a warning when a component stops so that a broken trap does not look like a quiet one.
- As an operator, I want to see what happened after a bait login so that I know what the visitor opened.
- As an operator, I want a rollback so that a bad release does not leave the trap offline.
- As a reviewer, I want a one-command local demo so that I can evaluate the project without extra hardware.

## 3. Goals and success targets

These are targets to test, not measured results.

| Goal | Target |
|---|---|
| Detect scripted misuse | All misuse cases in section 7 raise an alert |
| Avoid false alarms | No misuse alerts in a 24-hour run with only legitimate bait traffic on a healthy setup |
| Alert quickly | Test receiver gets the alert within 60 seconds when all services are healthy |
| Easy local start | One documented command starts the demo after configuration is generated |
| Fast feedback | CI finishes within 10 minutes |
| Recoverable releases | Rollback finishes within 5 minutes with previous images available |

## 4. Non-goals

- **No offensive action:** no hack-back, packet crafting to crash or exploit sniffers, or scanning of visitors.
- **No traffic interception:** no packet capture, ARP spoofing or man-in-the-middle behavior.
- **No attribution:** a source address does not identify a person.
- **No endpoint protection:** malware detection is out of scope.
- **No public or shared-network deployment:** use only networks you own or are authorized to test.
- **No Kubernetes in v1:** the system is too small to need it.

## 5. Architecture

| Component | Runs on | Role |
|---|---|---|
| Sender | Protected computer | Registers each send, then submits the bait login |
| Decoy | Decoy host | Fake login and admin pages |
| Detector | Decoy host in v1 | Matches events to send records and stores results |
| Monitoring | Decoy host or management machine | Prometheus, Alertmanager, Grafana, Loki, Grafana Alloy |

```
Sender --(1) send record, TLS--------------> Detector
Sender --(2) bait login, plain HTTP--------> Decoy
Decoy  --(3) login and page events, TLS----> Detector
Detector --> metrics and logs --> dashboards and alerts
```

| Port | Service | Exposure |
|---|---|---|
| 8080 | Decoy HTTP | Monitored network |
| 8443 | Detector API (TLS) | Sender and decoy only |
| 9100 | Detector metrics | Internal monitoring network only |
| 3000 | Grafana | Loopback only; use an SSH tunnel remotely |
| 9090, 9093, 3100 | Prometheus, Alertmanager, Loki | Loopback or internal network only |

A decoy and detector on one host is a v1 tradeoff: compromise of that host can affect both. This layout assumes monitoring also runs on the decoy host. A separate monitoring machine needs its own secured connections.

## 6. Detection rules

1. Before each bait login, the sender requests a send record. The detector sets `created_at` and `expires_at` (default: 10 seconds later).
2. If registration fails, the sender **must not** send the bait.
3. The sender never retries a bait request under the same record. A new attempt needs a new record.
4. The decoy compares submitted values with keyed hashes (HMAC) and forwards only `username_match` and `password_match`.
5. The detector evaluates the time the decoy **received** the request, not the time the event reached the detector.

| Result | Condition | Severity |
|---|---|---|
| `expected` | Both values match, source is the configured sender IP, and an unused record covers the receive time (2 seconds early tolerance for clock differences). The record is then used up. | Info |
| `bait_misuse` | Either value matches and the `expected` conditions are not all met | Critical |
| `probe` | Neither value matches | Info |
| `bait_missing` | A record has no expected login 60 seconds after it expires | Warning |

- Events are deduplicated by `event_id`, so delivery retries do not create alerts.
- The decoy stores undelivered events on disk and delivers them oldest first.
- A delayed valid event may clear an earlier `bait_missing` result.
- Clocks on the decoy and detector must be synchronized.
- Misuse alerts stay active until the operator acknowledges them.

## 7. Requirements

### P0: Must have

| ID | Requirement | Acceptance criteria |
|---|---|---|
| F1 | Bait sender | Sends at random intervals (default 10 to 30 minutes), follows rules 1 to 3, and sends a heartbeat every 60 seconds |
| F2 | Decoy | Valid bait opens a fake admin page with invented files; other logins fail; no real data or command execution |
| F3 | Detector | Implements section 6; records, events and alert state survive restarts |
| F4 | Session logging | Page views after a bait login are linked to that login. Scheduled sender requests do not follow into the admin page |
| F5 | Secret handling | No secrets in Git, images or logs; submitted passwords are never stored |
| F6 | Abuse resistance | Request size limits, rate limits, bounded log and queue storage, escaped output. Rate-limited requests and queue overflow are counted |
| F7 | API security | TLS with certificate verification; separate sender and decoy tokens |
| F8 | Local demo | Docker Compose runs the system; a demo client manually submits the bait and triggers an alert |
| F9 | CI | Lint, tests, image build, Gitleaks and Trivy run on pull requests. Branch protection blocks merging on failure; High and Critical findings fail unless a documented, expiring exception exists |
| F10 | Monitoring | Dashboard plus alerts for misuse, missing bait, stale sender heartbeat (over 3 minutes), service down, log shipping failure, queue backlog and queue overflow |
| F11 | Deployment | Ansible deploys versioned images after manual approval; repeated runs make no unintended changes |
| F12 | Rollback | A failed health check restores the previous version without deleting data |

**Required misuse tests:**
- Bait reused after the legitimate login used up the record
- Bait submitted with no active record
- Bait submitted from a non-sender address during an active window
- Correct username with wrong password
- Correct password with wrong username

**Required reliability tests:** detector unavailable, duplicate event delivery, delayed event delivery, expected login that never arrives, service restart.

### P1: Should have
- Canary files or links in the fake admin area
- Email and chat notification templates
- Backup and restore for the detector database
- Software bill of materials and signed images

### P2: Later
- External check that alerts if the whole monitoring host stops
- Separate detector and monitoring host
- Multiple decoys
- Terraform for an optional cloud lab

## 8. Security and safety

- Bait credentials must be unique, randomly generated and valid nowhere else.
- Containers run as non-root, without privileged mode or the Docker socket. Drop unneeded capabilities and use read-only filesystems where practical.
- Docker published ports can bypass `ufw` rules. Enforce and test firewall rules that apply to Docker traffic, such as in the `DOCKER-USER` chain when using iptables.
- Verify that the decoy sees real client addresses. Some Docker setups replace them with an internal address.
- Isolate the decoy host from valuable systems and block unneeded outbound traffic.
- Untrusted pull requests must never run on a runner that has deployment access.
- Define log retention (default: 14 days). Logs can contain network addresses and submitted usernames.

## 9. Delivery phases

| Phase | Work | Done when |
|---|---|---|
| 1 | Sender, decoy, detector (F1 to F7) | Misuse and reliability tests pass |
| 2 | Containers and demo (F8) | A clean checkout can run the demo |
| 3 | CI and security checks (F9) | A deliberately failing check blocks a merge |
| 4 | Monitoring (F10) | Each alert is triggered once in testing |
| 5 | Deployment and rollback (F11, F12) | Deploy, repeat run and forced rollback are verified |

## 10. Risks and limits

| Risk or limit | Response |
|---|---|
| Attacker only watches or ignores the bait | State clearly that silence is not proof of safety |
| Attacker recognizes the bait pattern, including the detector connection just before each send | Randomize timing; accept as a v1 limit |
| Attacker blocks the real bait and submits a copy during the window while spoofing the sender | May appear expected; document as a limit |
| Bait leaks from an endpoint or the decoy | Treat an alert as a reason to investigate, not proof of sniffing |
| Network switching prevents the attacker from seeing the bait | Document network placement; the trap only works if traffic can be observed |
| Sender computer sleeps or changes address | Reserve its IP address; investigate heartbeat and missing-bait warnings |
| Docker demo is mistaken for real-world proof | Label it as simulated credential misuse |
| Whole monitoring host stops | v1 cannot alert on this; see P2 |

## 11. Open questions (owner to answer)

These do not block phases 1 to 4.

| Question | Working assumption |
|---|---|
| What OS does the protected computer run? | Anything that can run the sender in Docker; its networking must be tested |
| What is the decoy hardware? | A Linux VM or Raspberry Pi with a 64-bit OS; 4 GB or more RAM suggested for the monitoring stack, to be measured |
| Which alert channel? | Generic webhook, with a local test receiver |
| Is there a deadline? | None; progress is based on phase completion |
