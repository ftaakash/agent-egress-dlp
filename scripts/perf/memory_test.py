"""Proxy memory under sustained large uploads (README, Performance).

Starts probe_proxy.py in front of local fake TLS servers, sends rounds of uploads (a new CONNECT tunnel
and TLS session per request), and prints the proxy's memory after each round as one JSON line.

    python scripts/perf/memory_test.py --rounds 15 --per-round 1500 --size-kb 500 --clients 100

--gc also runs a full cycle collection after each round and prints memory before and after it.
--plain turns egressguard's inspection off, to compare with mitmproxy alone.
All values are fake; nothing leaves the machine.
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from egressguard.fakes import FakeUpstream, make_fake_pki
from egressguard.proxy import ca_dir
from egressguard.runner import kill_tree
from egressguard.session import SessionConfig

TOOLS, MODEL = "tools.example.test", "api.model.test"
HERE = Path(__file__).resolve().parent


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--per-round", type=int, default=1500)
    ap.add_argument("--size-kb", type=int, default=500)
    ap.add_argument("--clients", type=int, default=100)
    ap.add_argument("--gc", action="store_true", help="collect after each round and show the difference")
    ap.add_argument("--plain", action="store_true", help="turn inspection off (mitmproxy alone)")
    args = ap.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="egmem-"))
    os.environ["EGRESSGUARD_HOME"] = str(tmp / "home")
    make_fake_pki(tmp / "pki", (TOOLS, MODEL))
    up = FakeUpstream(tmp / "pki", (TOOLS, MODEL)).start()
    work = tmp / "work"
    work.mkdir()
    cfg = SessionConfig.new(
        cwd=work,
        log_path=tmp / "egress.jsonl",
        resolve=up.resolve_map(),
        extra_ca=[tmp / "pki" / "upstream-ca.pem"],
        session_dir=tmp / "session",
    )
    path = cfg.save()
    env = dict(os.environ, MEM_MODE="plain" if args.plain else "eg")
    with open(tmp / "proxy.log", "wb") as log:
        proc = subprocess.Popen(
            [sys.executable, str(HERE / "probe_proxy.py"), str(path)],
            cwd=cfg.session_dir,
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            env=env,
        )
    try:
        for _ in range(300):
            if cfg.ready_file.exists():
                break
            time.sleep(0.1)
        port = json.loads(cfg.ready_file.read_text(encoding="utf-8"))["port"]
        trust = tmp / "trust.pem"
        trust.write_text(
            (ca_dir() / "mitmproxy-ca-cert.pem").read_text(encoding="utf-8")
            + (tmp / "pki" / "upstream-ca.pem").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        ctx = ssl.create_default_context(cafile=str(trust))
        proxy_url = f"http://127.0.0.1:{port}"
        local = threading.local()
        body = b"x" * (args.size_kb * 1000)
        errors = 0
        lock = threading.Lock()

        def one(i: int) -> None:
            nonlocal errors
            if not hasattr(local, "opener"):
                local.opener = urllib.request.build_opener(
                    urllib.request.HTTPSHandler(context=ctx),
                    urllib.request.ProxyHandler({"https": proxy_url}),
                )
            try:
                with local.opener.open(
                    urllib.request.Request(f"https://{TOOLS}/r{i}", data=body), timeout=120
                ) as r:
                    r.read()
            except (urllib.error.URLError, OSError):
                with lock:
                    errors += 1

        plain = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url}))

        def probe(action: str) -> dict[str, Any]:
            with plain.open(f"http://mem.test/{action}", timeout=60) as r:
                result: dict[str, Any] = json.loads(r.read())
                return result

        print(
            json.dumps(
                {
                    "platform": sys.platform,
                    "python": sys.version.split()[0],
                    **vars(args),
                    "idle": probe("now")["now"],
                }
            ),
            flush=True,
        )
        for rnd in range(1, args.rounds + 1):
            t0 = time.perf_counter()
            with ThreadPoolExecutor(args.clients) as ex:
                list(ex.map(one, range(args.per_round)))
            wall = time.perf_counter() - t0
            with up.lock:
                up.requests.clear()  # the fake server keeps every request; only the proxy is measured
            time.sleep(2)
            p = probe("gc" if args.gc else "now")
            line: dict[str, Any] = {
                "round": rnd,
                "req_per_s": round(args.per_round / wall, 1),
                "errors": errors,
            }
            line["memory"] = p.get("before", p["now"])
            if args.gc:
                line["after_gc"] = p["now"]
                line["collected"] = p["collected"]
            print(json.dumps(line), flush=True)
    finally:
        kill_tree(proc)
        up.stop()
        print(json.dumps({"proxy_stopped": proc.poll() is not None}), flush=True)


if __name__ == "__main__":
    main()
