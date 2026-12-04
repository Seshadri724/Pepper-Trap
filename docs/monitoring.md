# Monitoring

Start the monitoring profile:

```sh
make monitoring-up
```

Grafana is available on `http://127.0.0.1:3000`. Prometheus on
`http://127.0.0.1:9090`. Alertmanager on `http://127.0.0.1:9093`. Loki on
`http://127.0.0.1:3100`.

Alerts:

* Bait misuse: `peppertrap_detector_alerts{kind="bait_misuse",status="active"} > 0`
* Bait missing: `peppertrap_detector_alerts{kind="bait_missing",status="active"} > 0`
* Stale sender heartbeat: over 180 seconds since the last heartbeat
* Sender heartbeat never seen: 5 minutes after startup
* Service down: Prometheus cannot scrape a target
* Log shipping failure: Alloy drops entries or is down
* Queue backlog: more than 100 events for 5 minutes
* Queue overflow: any overflow in the last 5 minutes

Prometheus rules are tested with `promtool test rules`. See
`monitoring/prometheus/tests/peppertrap_test.yml`.
