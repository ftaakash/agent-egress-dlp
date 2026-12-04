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

Both fixes are in 0.4.0; versions up to and including 0.3.1 are affected, so upgrade.

The rest of the repository was not covered by this scan: an earlier whole-repository scan of the same commit
stopped at a usage limit before its candidate findings were verified.

## Dependency audit

CI runs `pip-audit` on the runtime dependencies of a clean install, and Bandit at medium severity and above,
on every push; CodeQL (security-extended queries) runs on every push and weekly.

Accepted exceptions, each reviewed on 2026-12-05:

| Package | Advisories | Why accepted |
|---|---|---|
| tornado 6.5.10 | CVE-2026-116577, CVE-2026-115927 (denial of service in its HTTP server), CVE-2026-116578, CVE-2026-126347 (open redirect in `RedirectHandler`) | mitmproxy 12.3.1, the latest, pins `tornado<=6.5.10`, so it cannot be upgraded yet. tornado is mitmproxy's web UI: egressguard never imports it (checked in the proxy process), so none of these is reachable through egressguard. Remove the exception when mitmproxy allows tornado 6.6.1 or later. |

Bandit's remaining findings are low severity: `subprocess` calls (all with argument lists and no shell, the
programs resolved to absolute paths) and rule names such as `"block"` read as possible passwords.
