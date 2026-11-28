"""Bounded on-disk event queue.

Events are written atomically to individual JSON files.  Filenames sort in
arrival order, so the delivery worker always sends the oldest event first.  The
queue is bounded by both event count and total bytes; when it is full the oldest
events are discarded and the overflow counter is incremented.
"""

from __future__ import annotations

import contextlib
import json
import os
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class QueueItem:
    path: Path
    event: dict[str, Any]


class DiskEventQueue:
    def __init__(self, directory: Path, *, max_events: int, max_bytes: int) -> None:
        if max_events <= 0:
            raise ValueError("max_events must be positive")
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.directory = Path(directory)
        self.max_events = max_events
        self.max_bytes = max_bytes
        self.directory.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._names: list[str] = []
        self._sizes: dict[str, int] = {}
        self._bytes = 0
        self._last_seq = 0
        self.overflow_total = 0
        self.enqueued_total = 0
        self.corrupt_total = 0
        self._scan()

    def _scan(self) -> None:
        for stale in self.directory.glob(".tmp-*"):
            with contextlib.suppress(OSError):
                stale.unlink()
        names = sorted(path.name for path in self.directory.glob("*.json") if path.is_file())
        for name in names:
            path = self.directory / name
            try:
                size = path.stat().st_size
            except OSError:
                continue
            self._names.append(name)
            self._sizes[name] = size
            self._bytes += size
            prefix = name.split("-", 1)[0]
            if prefix.isdigit():
                self._last_seq = max(self._last_seq, int(prefix))
        while self._names and (len(self._names) > self.max_events or self._bytes > self.max_bytes):
            self._drop_oldest_locked()

    def enqueue(self, event: dict[str, Any]) -> bool:
        payload = json.dumps(
            event, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        if len(payload) > self.max_bytes:
            with self._lock:
                self.overflow_total += 1
            return False

        with self._lock:
            while self._names and (
                len(self._names) >= self.max_events or self._bytes + len(payload) > self.max_bytes
            ):
                self._drop_oldest_locked()

            self._last_seq = max(time.time_ns(), self._last_seq + 1)
            name = f"{self._last_seq:020d}-{uuid.uuid4().hex}.json"
            tmp_path = self.directory / f".tmp-{uuid.uuid4().hex}"
            final_path = self.directory / name
            try:
                with open(tmp_path, "wb") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                with contextlib.suppress(OSError):
                    os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, final_path)
            except OSError:
                with contextlib.suppress(OSError):
                    tmp_path.unlink()
                self.overflow_total += 1
                return False

            self._names.append(name)
            self._sizes[name] = len(payload)
            self._bytes += len(payload)
            self.enqueued_total += 1
            return True

    def oldest(self) -> QueueItem | None:
        with self._lock:
            while self._names:
                name = self._names[0]
                path = self.directory / name
                try:
                    raw = path.read_bytes()
                except FileNotFoundError:
                    self._forget_locked(name)
                    continue
                except OSError:
                    return None
                try:
                    event = json.loads(raw)
                except (ValueError, UnicodeDecodeError):
                    self._forget_locked(name)
                    self.corrupt_total += 1
                    continue
                if not isinstance(event, dict):
                    self._forget_locked(name)
                    self.corrupt_total += 1
                    continue
                return QueueItem(path=path, event=event)
            return None

    def ack(self, path: Path) -> None:
        name = path.name
        with self._lock:
            with contextlib.suppress(FileNotFoundError):
                path.unlink()
            self._forget_locked(name)

    def discard(self, path: Path) -> None:
        self.ack(path)

    def _drop_oldest_locked(self) -> None:
        if not self._names:
            return
        name = self._names[0]
        path = self.directory / name
        with contextlib.suppress(OSError):
            path.unlink()
        self._forget_locked(name)
        self.overflow_total += 1

    def _forget_locked(self, name: str) -> None:
        if name in self._sizes:
            self._bytes = max(0, self._bytes - self._sizes.pop(name))
        with contextlib.suppress(ValueError):
            self._names.remove(name)

    @property
    def depth(self) -> int:
        with self._lock:
            return len(self._names)

    @property
    def size_bytes(self) -> int:
        with self._lock:
            return self._bytes
