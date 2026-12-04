"""Find programs on PATH only.

egressguard runs inside the project it protects, which can be a cloned repository nobody has reviewed. On
Windows, starting a program by bare name (and `shutil.which`, unless NoDefaultCurrentDirectoryInExePath is
set) looks in the current directory first, so a `git.exe` or `claude.cmd` committed to that repository would
run instead of the real one. Every program egressguard starts is therefore resolved here, to an absolute path,
from absolute PATH entries other than the current directory.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

_WINDOWS_DEFAULT_PATHEXT = ".COM;.EXE;.BAT;.CMD"


def _candidates(directory: str, name: str, env: Mapping[str, str]) -> list[str]:
    base = os.path.join(directory, name)
    if os.name != "nt":
        return [base]
    exts = [e for e in (env.get("PATHEXT") or _WINDOWS_DEFAULT_PATHEXT).split(";") if e]
    if Path(name).suffix.upper() in {e.upper() for e in exts}:
        return [base]
    return [base + e for e in exts]


def _is_program(path: str) -> bool:
    return os.path.isfile(path) and (os.name == "nt" or os.access(path, os.X_OK))


def find_executable(name: str, env: Mapping[str, str] | None = None) -> str | None:
    """Absolute path of `name`, or None.

    A name that contains a directory part is taken as the path the user gave. A bare name is looked up in the
    absolute PATH entries only, skipping empty, relative and current-directory entries.
    """
    env = os.environ if env is None else env
    if os.path.dirname(name):
        for candidate in _candidates(os.path.dirname(name), os.path.basename(name), env):
            if _is_program(candidate):
                return os.path.abspath(candidate)
        return None
    cwd = os.path.normcase(os.path.abspath(os.getcwd()))
    for entry in env.get("PATH", "").split(os.pathsep):
        entry = entry.strip().strip('"')
        if not entry or not os.path.isabs(entry):
            continue
        if os.path.normcase(os.path.abspath(entry)) == cwd:
            continue
        for candidate in _candidates(entry, name, env):
            if _is_program(candidate):
                return os.path.abspath(candidate)
    return None


def system_program(name: str) -> str:
    """Absolute path of a program in the Windows system directory, such as taskkill.exe."""
    root = (
        os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows"
    )  # case-insensitive on Windows
    return os.path.join(root, "System32", name)
