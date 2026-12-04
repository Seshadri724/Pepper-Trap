# Architecture

PepperTrap has four runtime components:

* **Sender** runs on the protected computer. It requests a send record, then
  submits the bait login. If registration fails, no bait is sent. It sends a
  heartbeat every 60 seconds.
* **Decoy** serves invented fake login and admin pages. It compares submitted
  values with keyed hashes in constant time, queues events on disk, and delivers
  them to the detector.
* **Detector** is the TLS API and SQLite store. It classifies events and stores
  alerts.
* **Monitoring** runs on the decoy host (or a management machine) and collects
  metrics and logs.

```mermaid
flowchart LR
    S["Sender<br/>protected host"] -->|"1. send record (TLS)"| D["Detector<br/>TLS API + SQLite"]
    S -->|"2. bait login (plain HTTP)"| N["Decoy<br/>fake login pages"]
    N -->|"3. login and page events (TLS)"| D
    D -->|"metrics and alerts"| M["Monitoring<br/>Prometheus / Alertmanager / Grafana / Loki / Alloy"]
```

```
Sender --(1) send record, TLS--------------> Detector
Sender --(2) bait login, plain HTTP------> Decoy
Decoy  --(3) login and page events, TLS--> Detector
Detector --> metrics and logs --> dashboards and alerts
```

Ports: 8080 decoy HTTP, 8443 detector API (TLS), 9100 detector metrics,
9101 decoy metrics, 3000 Grafana, 9090 Prometheus, 9093 Alertmanager,
3100 Loki. Grafana is loopback only; use an SSH tunnel remotely.
