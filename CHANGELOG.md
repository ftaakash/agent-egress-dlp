# Changelog

## 0.4.5 - 2027-01-02

Values sent with their case changed or split into parts are now caught.

- **Changed case is caught** (security): registered values match in any case, and AWS key IDs also in lower case.
- **Split values are caught** (security): a registered value whose parts sit in several fields of a request, or in
  several requests, blocks the request that would complete it, whatever the order or host. Known key formats
  split over consecutive fields of one request are caught too, and AWS key IDs and classic GitHub tokens also when
  split in two across requests. Parts are kept in memory only. To keep ordinary traffic flowing, this covers
  registered values of 12 or more characters with a random-looking run; what remains open is listed in
  `docs/security/bypass-tests.md`.
- The split check adds 2 to 40 ms per 500 KB body, depending on how many fields it has (`docs/performance.md`).

## 0.4.4 - 2026-12-09

Faster, much lower memory under large uploads, and values hidden in common encodings are now caught. Measured
results and the scripts behind them: `docs/performance.md`.

- **Encoded values are caught** (security): besides the text as sent, the URL, header values and body are
  scanned with up to three layers of percent-encoding undone (in any body, not only forms), JSON `\uXXXX`
  escapes undone, UTF-7 undone, and each base64 or URL-safe base64 run that decodes to text. A value found only
  in a decoded copy blocks the request; a `%40` email is still redacted in place, and a second, encoded value next
  to a redacted one is no longer hidden by that redaction. Closes three documented gaps (base64, double
  URL-encoding, JSON escapes); two remain by design (a value split across fields, a registered value with its case
  changed).
- **Memory**: finished requests sit in reference cycles and waited for Python's cycle collector, which counts
  objects, not bytes; with 500 KB uploads from 100 clients the proxy settled near 2.1 GB on Windows (Python 3.14).
  A full collection now runs after every 64 MB of bodies (at most once every 5 s), and on glibc the freed heap is
  returned to the OS: 119 to 305 MB over 22,500 uploads.
- **Speed**: a text body was scanned twice (as text and as bytes); the byte view is now used only when decoding
  changed ASCII on the wire. Mixed traffic from 100 clients: 37 to 64 requests/s on Windows.
- **Performance scripts** in `scripts/perf/` (load, memory, scan cost), with a smoke test in CI; README section
  "Performance".
- Test servers accept bursts of connections (listen backlog 128 instead of 5).

## 0.4.3 - 2026-12-09

Security: four bypasses found by sending raw HTTP/1.1 and HTTP/2 through the proxy. Upgrade from 0.4.2 or
earlier. Each was fixed with the test written first (`tests/test_bypass.py`, table in
`docs/security/bypass-tests.md`); a value in any of these parts now blocks the request:

- a value in a header **name** (HTTP/1.1 and HTTP/2), or in an HTTP/2 request **trailer**;
- a value as the HTTP **method**;
- a **percent-encoded** value in the URL, a header value or a form body (`%41KIA...`); a decoded copy is now
  scanned too, and a `%40` email is still redacted in place;
- a value as the **host name** the proxy connects to, with a harmless `Host` header: the request was forwarded
  and the proxy's DNS lookup sent the value out. It is now blocked before any lookup; only blocking rules apply
  to host names.

## 0.4.2 - 2026-12-08

- Releases are published to PyPI by GitHub Actions (`.github/workflows/publish.yml`) through trusted
  publishing: publishing a GitHub release tests, builds and uploads the package, then attaches the files and
  `SHA256SUMS` to the release.
- README and PyPI page rewritten around features.

## 0.4.1 - 2026-12-08

- Published on PyPI as **`agent-egress-dlp`**: PyPI refused the name `egressguard` as too similar to an existing
  project. Install with `pip install agent-egress-dlp`; the command, the import name and everything else stay
  `egressguard`. No code changes from 0.4.0.

## 0.4.0 - 2026-12-05

- Bypass suite (`tests/test_bypass.py`, table in `docs/security/bypass-tests.md`). It found, and these fixes close:
  - a client claiming a model host's name in TLS (SNI) got an uninspected tunnel to any host, because
    mitmproxy's `ignore_hosts` also matches the SNI and the Host header; passthrough is now decided from the
    connection address only;
  - bodies in a `Content-Encoding` egressguard cannot decode (unknown, or stacked like `gzip, gzip`) were
    forwarded uninspected; they are now blocked;
  - a byte-order mark could make a body decode as UTF-16 and hide ASCII values; the bytes are now scanned too;
  - matching many registered values was slow (2.2 s for 1,000 values on 1 MB); they now match as a prefix
    tree (0.2 s).
- CI: dependency audit (pip-audit), Bandit and CodeQL. Accepted exception with reasons: tornado's advisories
  (`docs/security/README.md`).

- Security fix (F1 in `docs/security/2026-12-04-v0.3.1-scan/`, HIGH): egressguard ran programs that a cloned
  repository could plant in its own folder. On Windows, `git` (used to read your git email) and `taskkill` were
  started by bare name, and the agent command was found with `shutil.which`; both can pick a file from the
  current folder. On every OS, the proxy was started with `python -m` from the project folder, which put that
  folder first on Python's import path. Programs are now found on absolute PATH entries only (`taskkill` by its
  system path), and the proxy starts from the session folder with `-P`.
- Security fix (F2 in the same report, LOW): a value allowed for a host and placed in the URL path was written
  to the event log in clear. The logged path is now redacted with every match, allowed ones included; the
  request itself still carries the allowed value to its host.
- `egressguard report` is now an after-session digest: `--last` or `--session ID` shows what left the machine
  per host (forwarded, redacted, blocked, methods, paths), what was blocked or redacted per rule and where, and
  the passthrough hosts; without either it lists sessions, newest first, then the totals. `--format markdown`
  gives the same as Markdown tables. No matched values appear in it.
- `docs/spec.md` records the scope of 0.2, 0.3 and this change.
- `PYPI.md`: a page written for PyPI (absolute links only), now the package's long description; package
  metadata gains classifiers (tested Python versions and platforms) and Changelog, Issues and Security links.

## 0.3.1 - 2026-11-27

Documentation only; no code changes.

- Licence review of all 42 runtime dependencies in `docs/licences.md`, summarised in the README: all
  permissive except four LGPL packages and MPL-2.0 files, none GPL-only. `mitmproxy_rs` and `mitmproxy-linux`,
  whose wheels declare no licence, are MIT upstream. This closes the licence question left open in 0.1.0.

## 0.3.0 - 2026-11-27

- Responses to redacted requests now carry `X-Egressguard: redacted; rules=...` (blocked ones carry
  `blocked; rules=...`), so an agent that reads headers can tell a value was removed. Found in the end-to-end
  run with Claude Code, where the agent took a redacted request's plain 200 to mean nothing was caught.
- `egressguard run` prints a live line in your terminal for every block and redaction (`--quiet` turns it off).
- `scripts/claude_code_e2e.py`: contained end-to-end check with a real Claude Code CLI.

## 0.2.0 - 2026-11-26

- A `.egressguard.yml` in the project directory may now only tighten the policy: weaker actions, allowlist
  entries, extra passthrough hosts, `.env` files outside the project and `secrets.environment: false` from it
  are ignored and named at start. Loosening comes only from `--policy FILE` or `~/.egressguard/config.yml`.
  Breaking: a project file that loosened the defaults in 0.1.0 must move to one of those two places.

## 0.1.0 - 2026-11-17

First release.

- `egressguard run -- <command>`: local intercepting proxy (mitmproxy) for one command and its children, with
  proxy and CA trust passed only through that process's environment (Python, curl incl. Windows Schannel, Node 24,
  git). Model-API hosts are tunnelled without decryption.
- Content rules: private keys, AWS, GitHub, Anthropic, OpenAI and Stripe key formats; registered secrets from
  `.env` and the environment; git email, any email, OS username. Checked in URL, headers and body.
- Actions `block` (403 naming the rule), `redact`, `log`; per-host allowlist; fails closed on inspection errors.
- Outbound WebSocket messages and non-HTTP data in intercepted connections are checked too; allowlist and
  passthrough decisions use the connection target, never the `Host` header.
- `.egressguard.yml` policy file with validation; settings that weaken the defaults are announced at start.
- JSONL event log with HMAC-hashed values; `egressguard report`.
- `egressguard demo`: the whole flow on local fake servers with fake values.
