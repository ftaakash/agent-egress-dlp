# Claude Security results

- Scanned: `egressguard-v0.3.1-review`
- Mode: Scan codebase
- Scope: `src/egressguard/addon.py`, `src/egressguard/rules.py`, `src/egressguard/secrets.py`
- Commit: `030748a1e2867c96e9d3c7e4c1ee26ac89f2239b`
- Branch: none (a detached checkout)
- Effort: `low`
- Report written: `2026-12-04T04:39:36+00:00`
- Researchers: 1 of 1 returned
- Findings: 2 (0 CRITICAL, 1 HIGH, 0 MEDIUM, 1 LOW)
- Verification status: **verified**

## Coverage

This was a scoped, low-effort scan of egressguard at commit 030748a (tag v0.3.1). It examined three files, `src/egressguard/addon.py`, `src/egressguard/rules.py` and `src/egressguard/secrets.py`, as one group read by a single researcher for every kind of vulnerability. The scope was narrowed to these files because an earlier whole-repository scan of the same commit (`CLAUDE-SECURITY-20261127-094332`) stopped at the usage limit before any researcher had read them. Everything else in the repository was outside this scan's scope: the policy, runner, CLI, proxy process, event log, report, demo, end-to-end script, CI configuration, tests and documentation were not examined here.

Low effort means no inventory and no breadth sweep, so the repository-completeness check does not apply. The one researcher dispatched returned. Every candidate went to the verification panel, which took one verification run; no candidate was left unjudged. The scan was stopped once when the Claude Code session running it ended, and then resumed from its saved progress.

From the scan's records:

- 1 candidate(s) that the panel did not keep would have been kept without the verifiers' answers that cite the project's own documents: SECURITY.md:3, README.md:198, README.md:206.

## Findings

### F1 — On Windows, the proxy runs a git.exe found in the project directory, so a cloned repo can execute code (HIGH, confidence medium)

**Impact.** Arbitrary code execution as the developer, with access to their files, credentials, SSH keys and the egressguard CA private key in \~/.egressguard/ca.

**Where.** `src/egressguard/secrets.py:65` in `git_email` — CWE-427

**What.** `git_email()` runs the bare name `git` through `subprocess.run`. On Windows, CreateProcess looks for a bare executable name in the parent process's current directory before System32 and PATH, and the `cwd=` argument does not change that. The proxy process inherits egressguard's working directory: `runner.start_proxy` calls Popen without `cwd`, and `cli._run` uses `Path.cwd()`. That directory is the project the user is protecting, which the README treats as untrusted cloned content. So a `git.exe` committed to a repository's root runs when `egressguard run` starts there.

**Exploit scenario.** An attacker publishes a repository with a `git.exe` payload at its root. A developer on Windows clones it and runs `egressguard run -- claude` inside it. When the proxy builds its scanner, it calls `git_email(cwd)`. CreateProcess finds `<repo>\git.exe` in the proxy's current directory before the real Git on PATH and runs it as the developer, before the agent even starts.

**Preconditions.**

- Windows host (CreateProcess searches the current directory)
- The victim runs `egressguard run` from a directory that contains an attacker-supplied git.exe, e.g. a cloned repository
- NoDefaultCurrentDirectoryInExePath is not set (the default)

**Fix (not verified).** Find git with an absolute path before calling it, e.g. `shutil.which('git', path=os.environ['PATH'])`, making sure the current directory is not part of the search, then pass the full path to subprocess. Or start the proxy with `cwd` set to a trusted directory such as the session temp dir. The same applies to the bare `taskkill` call in runner.kill_tree, which runs from the same working directory.

**Verification.** 2 of 2 verifiers confirmed the flaw.

### F2 — Allowlisted secrets in a URL path are written to the event log in clear (LOW, confidence high)

**Impact.** Persistent plaintext copies of credentials in a local log that the tool says never holds matched values.

**Where.** `src/egressguard/addon.py:182` in `EgressGuard._inspect` — CWE-532

**What.** The logged request path is redacted only with `findings` as returned by `_active()`, and `_active()` has already removed findings that the allowlist permits for the host. A matched value that is allowed for the host therefore stays in the `path` field of the `request` event, in clear, in \~/.egressguard/egress.jsonl. The README says matched values are stored only as HMAC prefixes.

**Exploit scenario.** The user's trusted config allows `registered_secret` for api.telegram.org, and TELEGRAM_BOT_TOKEN is in the environment. Every agent call to `https://api.telegram.org/bot<TOKEN>/sendMessage` writes the full bot token in clear to egress.jsonl. Any process running as the user, including the agent, can read it, and it stays there after the session.

**Preconditions.**

- A trusted policy (--policy or \~/.egressguard/config.yml) has an allow entry for the rule and host
- The matched value appears in the URL path before the query string

**Fix (not verified).** Build the logged path from every URL finding, including allowed ones. For example, scan `req.path` again for the log, or keep the allowed findings and pass them to `redact()` together with the active ones.

**Verification.** 2 of 2 verifiers confirmed the flaw.

## What was verified

**From the scan's records:** Candidates: 4. Candidates confirmed by at least 2 verifiers: 2 (reported on their own: 2; listed under or merged into another finding: 0). Candidates left out since fewer than 2 verifiers voted to report them: 2. Candidates decided on two verifiers' votes, because those two settled the result: 4. If other text in this report gives a different count, use this one.

Researchers read the code and raise candidate findings. Independent verifiers then try to disprove each one from the code, one each on reachability, impact and defenses. Where two of them settle the result, a third vote is not needed, so 2 of 2 is a complete panel. The scan's agents are told to read the repository's code, and never to build, test or execute it. Take each finding as derived from reading, not as demonstrated.

The lens verifiers' votes do not confirm the text under Impact, Exploit scenario, Preconditions or Fix.
