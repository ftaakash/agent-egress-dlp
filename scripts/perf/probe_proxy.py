"""The egressguard proxy with a memory probe, for memory_test.py.

A plain-HTTP request to http://mem.test/now through the proxy answers with the proxy's own memory; /gc runs a
full cycle collection first and reports memory before and after. MEM_MODE=plain turns the add-on's inspection
into a no-op, to compare with mitmproxy alone.

usage: python probe_proxy.py <session.json>
"""

from __future__ import annotations

import ctypes
import gc
import json
import os
import sys
import time
from typing import Any

from mitmproxy import http

import egressguard.addon as addon
import egressguard.proxy as proxy

MODE = os.environ.get("MEM_MODE", "eg")


def memory_mb() -> dict[str, int]:
    """Working set and private (committed, not shared) memory of this process, in MB."""
    if sys.platform == "win32":
        from ctypes import wintypes

        names = (
            "PeakWorkingSetSize",
            "WorkingSetSize",
            "QuotaPeakPagedPoolUsage",
            "QuotaPagedPoolUsage",
            "QuotaPeakNonPagedPoolUsage",
            "QuotaNonPagedPoolUsage",
            "PagefileUsage",
            "PeakPagefileUsage",
            "PrivateUsage",
        )

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (n, ctypes.c_size_t) for n in names
            ]

        c = Counters()
        c.cb = ctypes.sizeof(c)
        kernel32 = ctypes.WinDLL("kernel32")
        psapi = ctypes.WinDLL("psapi")
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(c), c.cb)
        return {"rss_mb": c.WorkingSetSize >> 20, "private_mb": c.PrivateUsage >> 20}
    values: dict[str, int] = {}
    with open("/proc/self/status", encoding="ascii") as f:
        for line in f:
            key, _, rest = line.partition(":")
            if key in ("VmRSS", "RssAnon"):
                values[key] = int(rest.split()[0]) >> 10
    return {"rss_mb": values.get("VmRSS", 0), "private_mb": values.get("RssAnon", 0)}


_inspect_request = addon.EgressGuard.request


def request(self: addon.EgressGuard, flow: http.HTTPFlow) -> None:
    if flow.request.host == "mem.test":
        out: dict[str, Any] = {"mode": MODE}
        if flow.request.path.startswith("/gc"):
            out["before"] = memory_mb()
            t0 = time.perf_counter()
            out["collected"] = gc.collect()
            out["gc_ms"] = round((time.perf_counter() - t0) * 1000)
        out["now"] = memory_mb()
        flow.response = http.Response.make(
            200, json.dumps(out).encode(), {"Content-Type": "application/json"}
        )
        return
    if MODE == "eg":
        _inspect_request(self, flow)


addon.EgressGuard.request = request  # type: ignore[method-assign]
if MODE == "plain":
    addon.EgressGuard.response = lambda self, flow: None  # type: ignore[method-assign]

sys.exit(proxy.main())
