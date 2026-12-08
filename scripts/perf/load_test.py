"""Mixed load through the real proxy: checks every outcome and every leak (README, Performance).

    python scripts/perf/load_test.py --requests 6000 --clients 100

Each request opens a new CONNECT tunnel and TLS session to a local fake server. The mix: clean requests, an
AWS key in the body (blocked), an email in a header (redacted), a .env token in the URL (blocked), 500 KB
uploads with and without a key. Prints one JSON summary. All values are fake; nothing leaves the machine.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import random
import ssl
import statistics
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from egressguard.fakes import FakeUpstream, make_fake_pki
from egressguard.runner import start_proxy
from egressguard.session import SessionConfig

TOOLS, MODEL = "tools.example.test", "api.model.test"
AWS, EMAIL, TOKEN = "AKIAIOSFODNN7EXAMPLE", "dev.user@example.com", "fake-service-token-4242"
EXPECT = {
    "clean": 200,
    "key_body": 403,
    "email_header": 200,
    "token_url": 403,
    "big_clean": 200,
    "key_big": 403,
}


def rss_mb(pid: int) -> int:
    """Working set (Windows) or resident set (Linux) of another process, in MB; 0 if unknown."""
    if sys.platform == "win32":
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
            ] + [(f"_{i}", ctypes.c_size_t) for i in range(6)]

        kernel32 = ctypes.WinDLL("kernel32")
        psapi = ctypes.WinDLL("psapi")
        kernel32.OpenProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        handle = kernel32.OpenProcess(0x1000 | 0x0010, False, pid)  # QUERY_LIMITED_INFORMATION | VM_READ
        if not handle:
            return 0
        try:
            c = Counters()
            c.cb = ctypes.sizeof(c)
            psapi.GetProcessMemoryInfo(handle, ctypes.byref(c), c.cb)
            return int(c.WorkingSetSize) >> 20
        finally:
            kernel32.CloseHandle(handle)
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="ascii").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) >> 10
    except OSError:
        pass
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--requests", type=int, default=2000)
    ap.add_argument("--clients", type=int, default=50)
    args = ap.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="egload-"))
    os.environ["EGRESSGUARD_HOME"] = str(tmp / "home")
    make_fake_pki(tmp / "pki", (TOOLS, MODEL))
    up = FakeUpstream(tmp / "pki", (TOOLS, MODEL)).start()
    work = tmp / "work"
    work.mkdir()
    (work / ".env").write_text(f"SERVICE_TOKEN={TOKEN}\n", encoding="utf-8")
    cfg = SessionConfig.new(
        cwd=work,
        policy_path=None,
        log_path=tmp / "egress.jsonl",
        resolve=up.resolve_map(),
        extra_ca=[tmp / "pki" / "upstream-ca.pem"],
        session_dir=tmp / "session",
    )
    proc = start_proxy(cfg)
    try:
        pid = int(json.loads(cfg.ready_file.read_text(encoding="utf-8"))["pid"])
        trust = tmp / "trust.pem"
        trust.write_text(
            proc.ca_cert.read_text(encoding="utf-8")
            + (tmp / "pki" / "upstream-ca.pem").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        ctx = ssl.create_default_context(cafile=str(trust))
        proxy_url = f"http://127.0.0.1:{proc.port}"
        local = threading.local()
        rnd = random.Random(7)  # the same mix on every run
        plan = [rnd.choice(list(EXPECT)) for _ in range(args.requests)]
        filler = b"x" * 512_000

        def one(item: tuple[int, str]) -> tuple[str, int, float, str]:
            i, kind = item
            if not hasattr(local, "opener"):
                local.opener = urllib.request.build_opener(
                    urllib.request.HTTPSHandler(context=ctx),
                    urllib.request.ProxyHandler({"https": proxy_url}),
                )
            url, data, headers = f"https://{TOOLS}/r{i}", None, {}
            if kind == "key_body":
                data = f"id={i}&k={AWS}".encode()
            elif kind == "email_header":
                headers["User-Agent"] = f"agent/{i} ({EMAIL})"
            elif kind == "token_url":
                url += f"?t={TOKEN}"
            elif kind == "big_clean":
                data = filler
            elif kind == "key_big":
                data = filler + AWS.encode()
            t0 = time.perf_counter()
            try:
                with local.opener.open(
                    urllib.request.Request(url, data=data, headers=headers), timeout=60
                ) as r:
                    code, notice = r.status, r.headers.get("X-Egressguard", "")
                    r.read()
            except urllib.error.HTTPError as e:
                code, notice = e.code, e.headers.get("X-Egressguard", "")
                e.read()
                e.close()
            except (urllib.error.URLError, OSError) as e:
                code, notice = -1, type(e).__name__
            return kind, code, time.perf_counter() - t0, notice

        rss_idle = rss_mb(pid)
        t0 = time.perf_counter()
        with ThreadPoolExecutor(args.clients) as ex:
            results = list(ex.map(one, enumerate(plan)))
        wall = time.perf_counter() - t0
        rss_after = rss_mb(pid)

        wrong = [(k, c, n) for k, c, _, n in results if c != EXPECT[k]]
        lat = sorted(d for _, _, d, _ in results)
        received = up.requests_to(TOOLS)
        leaks = sum(AWS in r["body"] or TOKEN in r["path"] or EMAIL in str(r["headers"]) for r in received)
        print(
            json.dumps(
                {
                    "platform": sys.platform,
                    "python": sys.version.split()[0],
                    "requests": args.requests,
                    "clients": args.clients,
                    "wall_s": round(wall, 1),
                    "req_per_s": round(args.requests / wall, 1),
                    "p50_ms": round(statistics.median(lat) * 1000),
                    "p95_ms": round(lat[int(len(lat) * 0.95)] * 1000),
                    "max_ms": round(lat[-1] * 1000),
                    "unexpected_outcomes": len(wrong),
                    "examples": wrong[:5],
                    "leaks_upstream": leaks,
                    "emails_redacted_with_notice": sum(
                        1 for k, _, _, n in results if k == "email_header" and "redacted" in n
                    ),
                    "emails_sent": plan.count("email_header"),
                    "forwarded": len(received),
                    "expected_forwarded": sum(1 for k in plan if EXPECT[k] == 200),
                    "proxy_rss_mb_idle_after": [rss_idle, rss_after],
                },
                indent=1,
            ),
            flush=True,
        )
    finally:
        proc.stop()
        up.stop()


if __name__ == "__main__":
    main()
