"""Request bodies held only by reference cycles are freed after large uploads, not only when Python's cycle
collector happens to run.

Measured on Windows with Python 3.14: after bursts of 500 KB uploads from 100 clients the proxy held about
2.1 GB; `gc.collect()` brought it back to about 100 MB, while compacting the heap alone changed nothing.
"""

from __future__ import annotations

import gc
import sys
import weakref
from pathlib import Path

import pytest
from mitmproxy.test import tflow

from egressguard.addon import EgressGuard
from egressguard.eventlog import EventLog
from egressguard.memory import MemoryReleaser, release_memory
from egressguard.policy import Policy
from egressguard.rules import Scanner


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_releases_after_the_threshold_and_not_more_often_than_the_interval() -> None:
    calls: list[float] = []
    clock = Clock()
    heap = MemoryReleaser(threshold=1000, interval=5.0, release=lambda: calls.append(clock.now), clock=clock)
    assert not heap.add(999)
    assert heap.add(1)  # threshold reached
    assert calls == [0.0]
    clock.now = 1.0
    assert not heap.add(5000)  # over the threshold again, but within the interval
    clock.now = 6.0
    assert heap.add(0)  # the bytes counted during the interval still count
    assert calls == [0.0, 6.0]
    assert not heap.add(999)


def test_a_failing_release_is_not_raised() -> None:
    def boom() -> None:
        raise OSError("no")

    heap = MemoryReleaser(threshold=1, interval=0.0, release=boom, clock=Clock())
    assert heap.add(1) is False  # nothing was released, and the proxy goes on


class Holder:
    """Stands in for a finished flow: a large body kept alive only by a reference cycle."""

    def __init__(self) -> None:
        self.body = b"x" * 20_000_000
        self.me = self


def test_release_memory_frees_a_body_held_by_a_reference_cycle() -> None:
    gc.disable()  # as if the cycle collector had not come round yet
    try:
        ref = weakref.ref(Holder())
        assert ref() is not None  # unreachable, but not freed: only the cycle collector can free it
        release_memory()
        assert ref() is None
    finally:
        gc.enable()


def test_release_memory_never_raises() -> None:
    release_memory()
    assert sys.platform  # reached


class Recorder(MemoryReleaser):
    def __init__(self) -> None:
        super().__init__(release=lambda: None)
        self.sizes: list[int] = []

    def add(self, nbytes: int) -> bool:
        self.sizes.append(nbytes)
        return False


@pytest.mark.parametrize("blocked", [False, True])
def test_the_addon_counts_each_request_body(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, blocked: bool
) -> None:
    monkeypatch.setenv("EGRESSGUARD_HOME", str(tmp_path))
    heap = Recorder()
    addon = EgressGuard(
        Policy.default(), Scanner(), EventLog(tmp_path / "l.jsonl", "t"), resolve={}, memory=heap
    )
    f = tflow.tflow()
    f.request.method = "POST"
    f.request.content = b"x" * 100_000 + (b" AKIAIOSFODNN7EXAMPLE" if blocked else b"")
    addon.request(f)
    assert (f.response is not None) is blocked
    assert heap.sizes == [len(f.request.raw_content or b"")]
