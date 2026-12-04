# Security notes

* Bait credentials are generated randomly and are valid nowhere else.
* Submitted passwords are never stored or logged. The decoy forwards only
  `username_match` and `password_match`.
* Sender and decoy tokens are separate and never interchangeable.
* TLS is required for detector traffic and certificates are verified.
* Forwarded-for headers are ignored; the connection peer address is used.
* Request size and rate limits are enforced. Oversized requests return 413.
* On-disk queues are bounded and oldest-first. Overflow is counted.
* Output is escaped. Usernames are truncated and only stored when configured.
* Containers run as UID 10001, without privileged mode or the Docker socket.
  Capabilities are dropped and read-only filesystems are used where practical.
* Gitleaks and Trivy run in CI. High and Critical findings fail the build
  unless a documented, expiring exception exists in `.trivyignore`.
* Log retention defaults to 14 days. Logs can contain addresses and usernames.
