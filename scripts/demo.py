"""Local demo client for PepperTrap.

The client never stores or prints bait passwords.  It triggers a documented
misuse case by default and waits for the detector alert to appear.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx

from services.common.http import ssl_context_for_ca

DEFAULT_CA = Path("certs/ca.crt")


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        return default
    return value


def _client(detector_url: str, ca: Path) -> httpx.Client:
    return httpx.Client(
        verify=ssl_context_for_ca(ca),
        timeout=10.0,
        follow_redirects=False,
    )


def _register(detector: httpx.Client, detector_url: str, token: str) -> str | None:
    response = detector.post(
        f"{detector_url}/v1/records",
        headers={"Authorization": f"Bearer {token}"},
        json={},
    )
    if response.status_code != 201:
        return None
    try:
        return str(response.json()["record_id"])
    except (KeyError, TypeError, ValueError):
        return None


def _login(decoy_url: str, username: str, password: str) -> int:
    with httpx.Client(timeout=10.0, follow_redirects=False) as client:
        response = client.post(
            f"{decoy_url}/login",
            data={"username": username, "password": password},
        )
        return response.status_code


def _misuse_alert_count(detector: httpx.Client, detector_url: str, token: str) -> int:
    response = detector.get(
        f"{detector_url}/v1/alerts?kind=bait_misuse&status=active&limit=1000",
        headers={"Authorization": f"Bearer {token}"},
    )
    if response.status_code != 200:
        return 0
    try:
        return len(response.json())
    except ValueError:
        return 0


def _run_mode(
    args: argparse.Namespace,
    detector_url: str,
    decoy_url: str,
    ca: Path,
    token: str,
    username: str,
    password: str,
) -> dict:
    detector = _client(detector_url, ca)
    try:
        initial = _misuse_alert_count(detector, detector_url, token)
        registered = False
        record_id = None
        logins: list[int] = []

        if args.mode in {"misuse", "expected", "reuse", "wrong-password", "wrong-username"}:
            record_id = _register(detector, detector_url, token)
            registered = record_id is not None

        if args.mode in {"misuse", "expected"}:
            if registered:
                logins.append(_login(decoy_url, username, password))
        elif args.mode == "reuse":
            if registered:
                logins.append(_login(decoy_url, username, password))
                logins.append(_login(decoy_url, username, password))
        elif args.mode == "no-record":
            logins.append(_login(decoy_url, username, password))
        elif args.mode == "wrong-password":
            if registered:
                logins.append(_login(decoy_url, username, "definitely-not-the-bait"))
        elif args.mode == "wrong-username":
            if registered:
                logins.append(_login(decoy_url, "not-the-bait-user", password))
        elif args.mode == "probe":
            logins.append(_login(decoy_url, "probe-user", "probe-password"))

        expected_increase = (
            1
            if args.mode in {"misuse", "reuse", "no-record", "wrong-password", "wrong-username"}
            else 0
        )

        deadline = time.monotonic() + args.wait_seconds
        final = initial
        while time.monotonic() < deadline:
            final = _misuse_alert_count(detector, detector_url, token)
            if final - initial >= expected_increase:
                break
            time.sleep(0.5)

        delta = final - initial
        success = delta == expected_increase
        return {
            "mode": args.mode,
            "detector_url": detector_url,
            "registered_record": registered,
            "record_id": record_id,
            "login_statuses": logins,
            "misuse_alerts_before": initial,
            "misuse_alerts_after": final,
            "alert_delta": delta,
            "expected_delta": expected_increase,
            "success": success,
        }
    finally:
        detector.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=[
            "misuse",
            "expected",
            "reuse",
            "no-record",
            "wrong-password",
            "wrong-username",
            "probe",
        ],
        default="misuse",
        help="Misuse case to trigger (default: misuse).",
    )
    parser.add_argument(
        "--detector-url", default=_env("PEPPERTRAP_DETECTOR_URL", "https://localhost:8443")
    )
    parser.add_argument(
        "--decoy-url", default=_env("PEPPERTRAP_DECOY_URL", "http://localhost:8080")
    )
    parser.add_argument("--ca", default=_env("PEPPERTRAP_DETECTOR_CA", "certs/ca.crt"))
    parser.add_argument("--wait-seconds", type=float, default=10.0)
    args = parser.parse_args(argv)

    token = _env("PEPPERTRAP_SENDER_TOKEN")
    username = _env("PEPPERTRAP_BAIT_USERNAME")
    password = _env("PEPPERTRAP_BAIT_PASSWORD")
    if not token or not username or not password:
        print(
            "PEPPERTRAP_SENDER_TOKEN, PEPPERTRAP_BAIT_USERNAME and "
            "PEPPERTRAP_BAIT_PASSWORD are required",
            file=sys.stderr,
        )
        return 2

    ca = Path(args.ca)
    result = _run_mode(args, args.detector_url, args.decoy_url, ca, token, username, password)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
