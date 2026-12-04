# Security reviews

Reports are kept as generated; this page records what happened to each finding. To report a vulnerability,
see [SECURITY.md](../../SECURITY.md).

## 2026-12-04: scan of v0.3.1 (commit 030748a)

Scoped, low-effort scan of `src/egressguard/addon.py`, `rules.py` and `secrets.py`, with each finding confirmed
by two verifiers. Report: [2026-12-04-v0.3.1-scan/CLAUDE-SECURITY-RESULTS.md](2026-12-04-v0.3.1-scan/CLAUDE-SECURITY-RESULTS.md).

| Finding | Severity | Status |
|---|---|---|
| F1: on Windows, `git` run by bare name could resolve to a `git.exe` planted in the project folder | HIGH | Fixed in `dda8f2d` |
| F2: a value allowed for a host and placed in the URL path was logged in clear | LOW | Fixed in `35ac0dc` |

The F1 fix also covers two related cases found while fixing it, each with its own test:

- the proxy was started with `python -m` from the project folder, which put that folder first on Python's import
  path on every OS, so a planted `egressguard/` package ran inside the proxy;
- the agent command was found with `shutil.which`, which on Windows also looks in the current folder first.

Both fixes are on `main` and not yet in a release; versions up to and including 0.3.1 are affected.

The rest of the repository was not covered by this scan: an earlier whole-repository scan of the same commit
stopped at a usage limit before its candidate findings were verified.
