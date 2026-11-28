"""Restore a detector SQLite backup.

The destination is replaced atomically.  Stop the detector before restoring.
"""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path


def restore(source: Path, destination: Path) -> None:
    if not source.is_file():
        raise FileNotFoundError(source)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".restore")
    if temporary.exists():
        temporary.unlink()
    source_connection = sqlite3.connect(str(source))
    destination_connection = sqlite3.connect(str(temporary))
    try:
        source_connection.backup(destination_connection)
    finally:
        destination_connection.close()
        source_connection.close()
    if destination.exists():
        destination.unlink()
    temporary.replace(destination)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print("usage: restore_db.py SOURCE DESTINATION", file=sys.stderr)
        return 2
    try:
        restore(Path(args[0]), Path(args[1]))
    except Exception as exc:  # noqa: BLE001
        print(f"restore failed: {exc}", file=sys.stderr)
        return 1
    print("restore complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
