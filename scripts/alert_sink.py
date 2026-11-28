"""Small Alertmanager webhook receiver used by the local monitoring stack.

It only logs the alert name, severity and status.  It never stores alert
payloads that may contain credentials or other submitted values.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] == "/healthz":
            self._respond(200, {"status": "ok"})
            return
        self._respond(404, {"detail": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = {}
        alerts = payload.get("alerts", [])
        for alert in alerts:
            labels = alert.get("labels", {})
            print(
                json.dumps(
                    {
                        "received": "alert",
                        "status": alert.get("status"),
                        "name": labels.get("alertname"),
                        "severity": labels.get("severity"),
                        "instance": labels.get("instance"),
                    },
                    separators=(",", ":"),
                ),
                flush=True,
            )
        self._respond(200, {"status": "received"})

    def _respond(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", 8080), _Handler)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
