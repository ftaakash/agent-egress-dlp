"""F1 (security report 2026-12-04): programs are found on PATH only, never in the current directory."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from egressguard.exe import find_executable

EXT = ".cmd" if os.name == "nt" else ""


def make_tool(directory: Path, name: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    p = directory / f"{name}{EXT}"
    p.write_text("@echo off\n" if os.name == "nt" else "#!/bin/sh\n", encoding="utf-8")
    p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return p


def test_current_directory_is_never_searched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project, bin_dir = tmp_path / "cloned-repo", tmp_path / "bin"
    make_tool(project, "tool")
    real = make_tool(bin_dir, "tool")
    monkeypatch.chdir(project)
    # "." and an empty entry both mean the current directory; a relative entry depends on it.
    path = os.pathsep.join([".", "", "relative/dir", str(project), str(bin_dir)])
    monkeypatch.setenv("PATH", path)
    found = find_executable("tool")
    assert found is not None
    assert os.path.normcase(found) == os.path.normcase(str(real))  # Windows paths ignore case


def test_tool_only_in_current_directory_is_not_found(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "cloned-repo"
    make_tool(project, "tool")
    monkeypatch.chdir(project)
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(tmp_path / "empty")]))
    assert find_executable("tool") is None


def test_explicit_path_is_used_as_given(tmp_path: Path) -> None:
    tool = make_tool(tmp_path / "x", "tool")
    assert os.path.normcase(find_executable(str(tool)) or "") == os.path.normcase(str(tool))
    assert find_executable(str(tmp_path / "x" / "missing")) is None


def test_git_email_runs_git_by_absolute_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from egressguard import secrets

    calls: list[list[str]] = []

    class Done:
        stdout = "dev.user@example.com\n"

    def fake_run(args: list[str], **kwargs: object) -> Done:
        calls.append(args)
        return Done()

    project = tmp_path / "cloned-repo"
    make_tool(project, "git")  # a planted git in the project directory
    monkeypatch.chdir(project)
    monkeypatch.setattr(secrets.subprocess, "run", fake_run)
    secrets.git_email(project)
    if calls:  # no git on PATH at all is also safe: nothing is run
        exe = Path(calls[0][0])
        assert exe.is_absolute(), calls[0]
        assert project not in exe.parents, calls[0]
