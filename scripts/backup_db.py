"""Back up the detector SQLite database using the SQLite backup API.

Usage:
    python -m scripts.backup_db /data/detector.sqlite3 /backup/detector-20260101.sqlite3
"""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path


def backup(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    source_conn = sqlite3.connect(str(source))
    destination_conn = sqlite3.connect(str(destination))
    try:
        source_conn.backup(destination_conn)
    finally:
        destination_conn.close()
        source_conn.close()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print("usage: backup_db.py SOURCE DESTINATION", file=sys.stderr)
        return 2
    source = Path(args[0])
    destination = Path(args[1])
    if not source.is_file():
        print(f"source not found: {source}", file=sys.stderr)
        return 1
    backup(source, destination)
    print(f"backup written: {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
