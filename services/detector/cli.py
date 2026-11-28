from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from services.common.clock import SystemClock
from services.detector.db import DetectorStore


def _db_path() -> Path:
    return Path(os.environ.get("PEPPERTRAP_DETECTOR_DB_PATH", "data/detector.sqlite3"))


def _print_alerts(store: DetectorStore, args: argparse.Namespace) -> int:
    alerts = store.list_alerts(status=args.status, kind=args.kind, limit=args.limit)
    if args.json:
        print(json.dumps([asdict(alert) for alert in alerts], indent=2))
        return 0
    if not alerts:
        print("No alerts.")
        return 0
    for alert in alerts:
        print(
            f"{alert.alert_id}  {alert.created_at}  {alert.severity:<8} "
            f"{alert.kind:<13} {alert.status:<12} {alert.message}"
        )
        if alert.record_id:
            print(f"    record: {alert.record_id}")
        if alert.event_id:
            print(f"    event:  {alert.event_id}")
        if alert.source_ip:
            print(f"    source: {alert.source_ip}")
        if alert.acknowledged_at:
            print(f"    acked:  {alert.acknowledged_at}")
        if alert.cleared_at:
            print(f"    cleared:{alert.cleared_at}")
    return 0


def _ack(store: DetectorStore, args: argparse.Namespace) -> int:
    clock = SystemClock()
    if args.all_active:
        count = store.acknowledge_all_active(now=clock.now(), kind=args.kind)
        print(f"Acknowledged {count} active alert(s).")
        return 0
    if not args.alert_id:
        print("Provide an alert id or --all-active.", file=sys.stderr)
        return 2
    status = store.acknowledge_alert(args.alert_id, now=clock.now())
    if status == "not_found":
        print(f"Alert not found: {args.alert_id}", file=sys.stderr)
        return 1
    print(f"Alert {args.alert_id}: {status}.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="peppertrap-detector",
        description="List and acknowledge PepperTrap detector alerts.",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="SQLite path (default: PEPPERTRAP_DETECTOR_DB_PATH or data/detector.sqlite3)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list", help="List stored alerts.")
    list_parser.add_argument(
        "--status", choices=("active", "acknowledged", "cleared"), default=None
    )
    list_parser.add_argument("--kind", choices=("bait_misuse", "bait_missing"), default=None)
    list_parser.add_argument("--limit", type=int, default=100)
    list_parser.add_argument("--json", action="store_true")

    ack_parser = subparsers.add_parser("ack", help="Acknowledge one alert.")
    ack_parser.add_argument("alert_id", nargs="?")
    ack_parser.add_argument("--all-active", action="store_true")
    ack_parser.add_argument("--kind", choices=("bait_misuse", "bait_missing"), default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    store = DetectorStore(args.db or _db_path())
    store.initialize()
    if args.command == "list":
        return _print_alerts(store, args)
    if args.command == "ack":
        return _ack(store, args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
