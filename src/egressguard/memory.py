"""Free finished request and response bodies that only Python's cycle collector can free.

mitmproxy's flow objects sit in reference cycles, so a finished flow and its bodies are freed only when the
cycle collector runs. Its schedule counts new objects, not bytes, so a few large bodies can pile up long
before it comes round. Measured on Windows with Python 3.14, after bursts of 1,500 uploads of 500 KB from 100
clients: the proxy held about 1.1 GB after the first burst and settled near 2.1 GB; `gc.collect()` brought it
back to about 105 MB (about 100,000 objects freed, in about 0.2 s), while compacting the heap alone changed
nothing. On Linux with Python 3.12 it settled near 410 MB.

So egressguard runs a full collection after every 64 MB of request bodies, at most once every 5 seconds, and
on glibc also hands the freed heap back to the OS.
"""

from __future__ import annotations

import contextlib
import ctypes
import ctypes.util
import gc
import sys
import time
from collections.abc import Callable

DEFAULT_THRESHOLD = 64 * 1024 * 1024  # bytes of request bodies between collections
DEFAULT_INTERVAL = 5.0  # seconds; a full collection walks every object, so not more often than this


def _malloc_trim() -> None:
    name = ctypes.util.find_library("c")
    trim = getattr(ctypes.CDLL(name), "malloc_trim", None) if name else None  # glibc only; musl has none
    if trim is not None:
        trim.argtypes = [ctypes.c_size_t]
        trim(0)


def release_memory() -> int:
    """Run a full cycle collection, then return free heap to the OS where possible. Never raises.

    Returns the number of unreachable objects found.
    """
    found = gc.collect()
    if sys.platform.startswith("linux"):
        with contextlib.suppress(OSError, AttributeError):
            _malloc_trim()
    return found


class MemoryReleaser:
    """Calls `release` once `threshold` bytes of bodies were seen, at most once per `interval` seconds."""

    def __init__(
        self,
        threshold: int = DEFAULT_THRESHOLD,
        interval: float = DEFAULT_INTERVAL,
        release: Callable[[], object] = release_memory,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.threshold = threshold
        self.interval = interval
        self._release = release
        self._clock = clock
        self._pending = 0
        self._last = float("-inf")

    def add(self, nbytes: int) -> bool:
        """Count a body; release when due. True if a release ran."""
        self._pending += nbytes
        now = self._clock()
        if self._pending < self.threshold or now - self._last < self.interval:
            return False
        self._pending = 0
        self._last = now
        try:
            self._release()
        except Exception:  # noqa: BLE001 - memory housekeeping must never break the proxy
            return False
        return True
