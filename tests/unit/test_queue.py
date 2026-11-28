from __future__ import annotations

from pathlib import Path

from services.decoy.queue import DiskEventQueue


def _drain(queue: DiskEventQueue) -> list[int]:
    values: list[int] = []
    while True:
        item = queue.oldest()
        if item is None:
            return values
        values.append(item.event["n"])
        queue.ack(item.path)


def test_queue_is_fifo_and_ack_removes(tmp_path: Path) -> None:
    queue = DiskEventQueue(tmp_path / "queue", max_events=10, max_bytes=10_000)
    assert queue.enqueue({"n": 1})
    assert queue.enqueue({"n": 2})
    first = queue.oldest()
    assert first is not None and first.event["n"] == 1
    queue.ack(first.path)
    assert queue.depth == 1
    assert _drain(queue) == [2]


def test_queue_count_overflow_drops_oldest(tmp_path: Path) -> None:
    queue = DiskEventQueue(tmp_path / "queue", max_events=2, max_bytes=10_000)
    for value in (1, 2, 3):
        assert queue.enqueue({"n": value})
    assert queue.depth == 2
    assert queue.overflow_total == 1
    assert _drain(queue) == [2, 3]


def test_queue_byte_overflow_drops_oldest(tmp_path: Path) -> None:
    queue = DiskEventQueue(tmp_path / "queue", max_events=10, max_bytes=90)
    assert queue.enqueue({"n": 1, "pad": "x" * 40})
    assert queue.enqueue({"n": 2, "pad": "x" * 40})
    assert queue.depth == 1
    assert queue.overflow_total == 1
    assert _drain(queue) == [2]


def test_queue_rejects_event_larger_than_limit(tmp_path: Path) -> None:
    queue = DiskEventQueue(tmp_path / "queue", max_events=10, max_bytes=10)
    assert not queue.enqueue({"n": 1, "pad": "x" * 100})
    assert queue.depth == 0
    assert queue.overflow_total == 1


def test_queue_persists_and_recovers_corrupt_files(tmp_path: Path) -> None:
    directory = tmp_path / "queue"
    first = DiskEventQueue(directory, max_events=10, max_bytes=10_000)
    assert first.enqueue({"n": 1})
    assert first.enqueue({"n": 2})
    (directory / "99999999999999999999-corrupt.json").write_text("{not json", encoding="utf-8")

    second = DiskEventQueue(directory, max_events=10, max_bytes=10_000)
    assert second.depth == 3
    assert _drain(second) == [1, 2]
    assert second.corrupt_total == 1
    assert second.depth == 0
