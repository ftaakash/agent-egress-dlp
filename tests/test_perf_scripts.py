"""The performance scripts behind the README numbers still run, on a small load (full runs take minutes)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts" / "perf"


def run(script: str, *args: str, tmp_path: Path) -> str:
    out = subprocess.run(
        [sys.executable, str(SCRIPTS / script), *args],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=tmp_path,
        env={**os.environ, "EGRESSGUARD_HOME": str(tmp_path / "home")},
    )
    assert out.returncode == 0, out.stderr[-2000:]
    return out.stdout


def test_load_test_runs_and_finds_no_leak(tmp_path: Path) -> None:
    summary = json.loads(run("load_test.py", "--requests", "60", "--clients", "6", tmp_path=tmp_path))
    assert summary["requests"] == 60
    assert summary["unexpected_outcomes"] == 0
    assert summary["leaks_upstream"] == 0
    assert summary["forwarded"] == summary["expected_forwarded"]
    assert summary["emails_redacted_with_notice"] == summary["emails_sent"]
    assert all(mb > 0 for mb in summary["proxy_rss_mb_idle_after"])


@pytest.mark.parametrize("extra", [[], ["--gc"]], ids=["plain-rounds", "gc"])
def test_memory_test_reports_each_round(tmp_path: Path, extra: list[str]) -> None:
    out = run(
        "memory_test.py",
        "--rounds",
        "2",
        "--per-round",
        "10",
        "--size-kb",
        "50",
        "--clients",
        "4",
        *extra,
        tmp_path=tmp_path,
    )
    lines = [json.loads(line) for line in out.splitlines()]
    assert lines[0]["idle"]["private_mb"] > 0
    rounds = [line for line in lines if "round" in line]
    assert [r["round"] for r in rounds] == [1, 2]
    assert all(r["errors"] == 0 and r["memory"]["private_mb"] > 0 for r in rounds)
    if extra:
        assert all("after_gc" in r for r in rounds)
    assert lines[-1] == {"proxy_stopped": True}


def test_fake_upstream_accepts_bursts_of_connections() -> None:
    # socketserver's default listen backlog is 5: with 100 clients connecting at once, Windows dropped a
    # connection attempt and the load test saw a 502 after 22 s of SYN retries (a harness fault, not a leak).
    from egressguard.fakes import _Server

    assert _Server.request_queue_size >= 128
