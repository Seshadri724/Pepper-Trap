# Operations

* Logs: `/var/log/peppertrap` on the host, shipped by Grafana Alloy to Loki.
* Detector database: `/opt/peppertrap/data/detector/detector.sqlite3`.
* Backups: `ansible-playbook backup.yml` writes a timestamped SQLite backup.
* Restore: `ansible-playbook restore.yml -e restore_from=/path/to/file -e confirm_restore=true`.
* Acknowledge alerts: `python -m services.detector.cli ack --all-active --kind bait_misuse`.
* Firewall changes are opt-in and documented in [firewall.md](firewall.md).
