# Alert runbook

* **Bait misuse**: treat as a possible credential capture. Investigate the source
  address, session and page views. Acknowledge only after investigation.
* **Bait missing**: the sender may be asleep, broken or blocked. Check the
  sender host and its network.
* **Stale sender heartbeat**: the sender or its network is down. Check the
  sender process and connectivity to the detector.
* **Service down**: check container status and logs. Restart the affected
  service.
* **Log shipping failure**: check Alloy and Loki. Logs are still written to disk.
* **Queue backlog/overflow**: the detector may be down or slow. Check delivery
  and detector health. Increase queue limits only after investigation.
