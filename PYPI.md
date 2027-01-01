<h1 align="center">egressguard</h1>

<p align="center">
  <strong>Keep your coding agent from leaking secrets and your identity through its own web requests.</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/agent-egress-dlp/"><img alt="PyPI" src="https://img.shields.io/pypi/v/agent-egress-dlp"></a>
  <a href="https://pypi.org/project/agent-egress-dlp/"><img alt="Python" src="https://img.shields.io/pypi/pyversions/agent-egress-dlp"></a>
  <a href="https://github.com/ftaakash/agent-egress-dlp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ftaakash/agent-egress-dlp/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/ftaakash/agent-egress-dlp/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/ftaakash/agent-egress-dlp/actions/workflows/codeql.yml/badge.svg"></a>
  <img alt="Windows | Linux" src="https://img.shields.io/badge/platform-windows%20%7C%20linux-lightgrey">
  <a href="https://github.com/ftaakash/agent-egress-dlp/blob/main/LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-blue"></a>
</p>


Coding agents such as Claude Code and Codex fetch web pages, run `curl` and call MCP servers on their own.
**egressguard** is a local proxy for that traffic. It blocks or redacts API keys, `.env` values, email
addresses and your own identity before they leave your machine, and passes the model API through **without
decrypting it**.

```console
$ egressguard run -- claude
```

> **Under testing.** egressguard is an alpha release. Its options may still change between versions; try it on
> non-critical work first.

## Install

```console
pip install agent-egress-dlp
```

The package is `agent-egress-dlp`; the command it installs is `egressguard`. Python 3.12 or newer, on Windows
or Linux. Installing changes nothing on your system: no system proxy, no trust-store change, no persistent
environment variables.

### Other ways to install

Into a virtual environment (Windows):

```console
py -m venv .venv
.venv\Scripts\python -m pip install agent-egress-dlp
.venv\Scripts\egressguard --version
```

On Linux, use `python3 -m venv .venv` and `.venv/bin/...`.

From source:

```console
git clone https://github.com/ftaakash/agent-egress-dlp
cd agent-egress-dlp
python -m pip install .
```

Each [GitHub release](https://github.com/ftaakash/agent-egress-dlp/releases) also carries the wheel, the sdist
and a `SHA256SUMS` file.


## Quick start

```console
egressguard demo                     # offline demo: fake servers, fake values, no account or API key
egressguard run -- claude            # run your agent behind the proxy (or codex, or any command)
egressguard report --last            # what left the machine in that session
```

The demo starts two local HTTPS servers with a throwaway CA and sends a stand-in agent's requests through
egressguard with Python, curl and Node:

```text
[python] AWS key in body          -> 403 blocked: aws_access_key in body
[python] email in User-Agent      -> 200, sent as ([REDACTED:email])
[python] .env token in URL        -> 403 blocked: registered_secret in url
[python] prompt to the model API  -> 200, passed through untouched
[curl]   AWS key in body          -> 403 blocked: aws_access_key in body
[node]   AWS key in body          -> 403 blocked: aws_access_key in body
```

The model-API client trusts only the real server's certificate, so its `200` shows that egressguard did not
decrypt that connection. [Full demo output](https://github.com/ftaakash/agent-egress-dlp/blob/main/docs/demo.txt).

## Features

| | |
|---|---|
| 🛡️ **Blocks secrets** | API keys, private keys and your `.env` values never reach third-party hosts. The agent gets a `403` that names the rule, so it can recover. |
| ✂️ **Redacts identity** | Email addresses, your git email and your OS user name are replaced with `[REDACTED:<rule>]` and the request goes on. |
| 🔒 **Leaves the model API alone** | Model hosts are tunnelled without decryption. Passthrough is decided by the address actually connected to, never by a claimed server name. |
| 🧩 **Per-process only** | Proxy and CA settings go to the agent's process tree only. No system proxy, trust store, firewall or persistent variable is touched, and session files are deleted on exit. |
| 🌐 **Works with common clients** | Python, curl (including Windows Schannel curl), Node 24 and git pick up the settings automatically. |
| 🚫 **Fails closed** | A request is blocked if inspection fails, if its body cannot be decoded, or if a value to redact is in a non-text body. |
| 🔍 **Checks everything sent** | URL, header names and values, method, trailers and body of each non-model request, including values hidden in percent-encoding, JSON escapes, UTF-7 or base64, compressed and chunked bodies, multipart uploads and outbound WebSocket messages. |
| 👀 **Tells the agent and you** | An `X-Egressguard` response header for the agent, a live line in your terminal for each event, never with the value itself. |
| 📋 **Session digest** | `egressguard report` shows what left the machine per host and per rule, as text or Markdown for a pull request or audit. |
| 🗝️ **No values in the log** | Matched values are stored only as keyed HMAC-SHA256 hashes; query strings are never logged. |
| 📜 **Repository-safe policy** | Your own config can change anything; a `.egressguard.yml` from a cloned repository can only make the policy stricter. |
| 🌍 **Checks the host name** | A secret used as the host name is blocked before the proxy looks it up, so it never reaches DNS. |
| 🧱 **Never runs project files** | Programs are found on absolute `PATH` entries only, and the proxy starts with Python's `-P`, so nothing planted in the project folder runs. |

## What it detects

| Rule | Matches | Default |
|---|---|---|
| `private_key`, `aws_access_key`, `github_token`, `anthropic_key`, `openai_key`, `stripe_key` | known key formats | **block** |
| `registered_secret` | exact values from `.env` and from environment variables named like `*_TOKEN`, `*_SECRET`, `*_API_KEY`, `*_PASSWORD`, also URL-encoded | **block** |
| `git_email` | your `git config user.email` | redact |
| `email` | any email address | redact |
| `os_username` | your OS account name (generic names such as `admin` or `runner` are skipped) | redact |

Each rule's action can be set to `block`, `redact` or `log` in a policy (below). Raw bytes are scanned as
well as decoded text, so a misleading charset or byte-order mark cannot hide a value.

## Commands

| Command | What it does |
|---|---|
| `egressguard run [options] -- <command>` | runs the command behind the proxy, then stops the proxy and deletes the session files |
| `egressguard report [--last \| --session ID] [--format text\|markdown] [--log FILE]` | lists sessions, or prints one session's digest |
| `egressguard demo` | the offline demo |
| `egressguard --version` | prints the installed version |

| `run` option | Effect |
|---|---|
| `--policy FILE` | use this policy file |
| `--log FILE` | event log (default `~/.egressguard/egress.jsonl`) |
| `--quiet` | no live line per event; the end-of-session summary still prints |
| `--extra-ca PEM` | an extra CA to trust upstream and in the agent, such as a corporate CA; repeatable |
| `--resolve HOST=IP:PORT` | connect to HOST at IP:PORT instead, like `curl --resolve`; repeatable |

## How it works

```text
 agent process tree                      egressguard
 ┌───────────────┐  HTTPS_PROXY  ┌───────────────────────────────┐        ┌───────────────────┐
 │ claude / curl │──────────────▶│ mitmproxy + egressguard addon │──TLS──▶│ third-party hosts │
 │ node / python │               │ 127.0.0.1:<free port>         │        └───────────────────┘
 └───────────────┘               │ model hosts: tunnelled as-is  │──TCP tunnel, not decrypted──▶ model API
                                 └───────────────┬───────────────┘
                                                 ▼
                                 ~/.egressguard/egress.jsonl (values stored as keyed hashes)
```

`egressguard run` starts the proxy on a free local port and runs your command with these settings in **that
process's environment only**:

- `HTTPS_PROXY` / `HTTP_PROXY`;
- a CA bundle of the proxy CA plus the public roots in `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and
  `CURL_CA_BUNDLE`;
- `NODE_EXTRA_CA_CERTS` and `NODE_USE_ENV_PROXY=1` for Node 24;
- a per-session curl config through `CURL_HOME`, for Windows' Schannel curl;
- per-process git settings through `GIT_CONFIG_COUNT`, including Git for Windows with Schannel.

The proxy CA lives in `~/.egressguard/ca/` (or `$EGRESSGUARD_HOME`), and only processes started through
`egressguard run` trust it.

| Action | Effect |
|---|---|
| **block** | `403` naming the rule; the destination is never contacted |
| **redact** | the value becomes `[REDACTED:<rule>]`; the request is forwarded |
| **log** | the request is forwarded and the finding recorded |

Responses to blocked and redacted requests carry `X-Egressguard: blocked; rules=…` or `redacted; rules=…`. The
header goes to the agent only, never upstream. Your terminal shows lines such as:

```text
egressguard: blocked aws_access_key in body (tools.example.test)
egressguard: redacted email in header:User-Agent (tools.example.test)
```

## Policy

Optional. One format, from three places:

| Where | Trusted? | What it can do |
|---|---|---|
| `--policy FILE` | yes | anything; a project `.egressguard.yml` is then not read |
| `~/.egressguard/config.yml` | yes | anything |
| `.egressguard.yml` in the current directory | no | only tighten: stricter actions, fewer passthrough hosts, extra `.env` files inside the project |

```yaml
rules:                     # any rule's action: block, redact or log
  email: log
passthrough_hosts:         # model APIs: tunnelled, never decrypted (replaces the default list)
  - api.anthropic.com
  - api.openai.com
  - generativelanguage.googleapis.com
allow:                     # hosts that may receive values of given rules
  - host: api.mycompany.com
    rules: [registered_secret]
secrets:
  env_files: [.env]        # files whose values are registered secrets
  environment: true        # also register secret-looking environment variables
```

An unknown key, rule or action stops `egressguard run` with exit code 2 before anything starts. Settings a
repository's file may not change are named and ignored. When your trusted policy is looser than the defaults,
`egressguard run` says how when it starts.

## Session report

```console
egressguard report                                          # sessions, newest first, then totals
egressguard report --last                                   # digest of the latest session
egressguard report --session 0304c29e                       # digest of one session
egressguard report --last --format markdown > session.md    # for a pull request or audit evidence
```

```text
What left the machine
  Host                                      Forwarded  Redacted  Blocked (not sent)  Methods       Paths
  tools.example.test                                0         3                   4  POST, GET     /upload, /fetch, /search

Blocked and redacted, by rule
  Rule                  Action    Where                     Hosts                           Count
  email                 dropped   header:User-Agent         tools.example.test                  4
  aws_access_key        block     body                      tools.example.test                  3
  email                 redact    header:User-Agent         tools.example.test                  3
  registered_secret     block     url                       tools.example.test                  1
```

The digest also lists which model hosts were passed through. `dropped` marks findings inside a blocked request.
Reports hold no matched values.

## Compatibility

| | Tested |
|---|---|
| **OS** | Windows 11, Ubuntu (CI), Ubuntu 24.04 under WSL 2 (load and memory) |
| **Python** | 3.12, 3.14 |
| **Agents** | Claude Code 2.1.330 on Windows, end to end ([output](https://github.com/ftaakash/agent-egress-dlp/blob/main/docs/real-agent-claude-code.txt)) |
| **Clients** | Python, Schannel curl 8.18 and 8.22, Node 24, Git for Windows 2.53 |
| **Not yet tested** | Codex, MCP servers, macOS, HTTP/2 from real clients (tested with raw HTTP/2 frames), streaming, real WebSocket traffic |

## Performance

Measured on one machine (Intel Core i5-14600K, 32 GB) with fake servers on the same host and a new TLS
connection for every request, the most expensive case. Windows 11 with Python 3.14; Linux is Ubuntu 24.04 under
WSL 2 with Python 3.12. Method, scripts and full results: [docs/performance.md](https://github.com/ftaakash/agent-egress-dlp/blob/main/docs/performance.md).

| | Windows | Linux |
|---|---|---|
| ⚡ **Mixed traffic**: 6,000 requests from 100 concurrent clients (clean, key in body, email in header, token in URL, 500 KB uploads with and without a key) | **64 requests/s** | **79 requests/s** |
| 🔒 **Secrets that got through** in that run | **0** | **0** |
| ✅ **Wrong outcomes** (every block, redaction and forward checked) | **0** of 6,000 | **0** of 6,000 |
| 📦 **500 KB uploads** from 100 concurrent clients | **23 to 27 requests/s** | **36 requests/s** |
| 🧠 **Memory** while uploading 500 KB bodies non-stop (22,500 uploads, 11 GB, on Windows) | **119 to 305 MB**, no growth over time | **189 to 323 MB** |
| 💤 **Memory at idle** | about 80 MB | about 70 MB |
| 🔬 **Scan time** for one 500 KB body | 27 to 33 ms | |
| 🛡️ **Inputs built to be slow** (long domains, 400 KB tokens, base64 full of `+`, layered `%25`) | scanned in under 2 s, decoded in under 0.5 s | |

Compared with 0.4.3 on the same machine: mixed traffic went from 37 to 64 requests/s (p95 latency from 3.4 s to
1.9 s), and memory under the same uploads from about 2.1 GB to at most about 305 MB. The proxy is one Python
process; its throughput is bounded by TLS handshakes and scanning, and the latency figures in the full results are
with 100 clients queueing on it at once.

## Security

- **Tested against bypasses:** a [bypass test suite](https://github.com/ftaakash/agent-egress-dlp/blob/main/docs/security/bypass-tests.md) covers encodings,
  compression, byte-order marks, header names, methods, trailers, percent-encoding, base64, JSON escapes,
  UTF-7, changed case, values split into parts, secret host names, look-alike hosts, fake TLS server names, a
  stopped proxy and slow inputs. The techniques it does not catch are listed there.
- **Checked on every push:** tests on Windows and Linux, dependency audit (pip-audit), Bandit and CodeQL.
- **Published from CI:** new releases are built, tested and uploaded to PyPI by GitHub Actions through trusted
  publishing, with no stored token.
- **Reporting a vulnerability:** privately, through GitHub's private vulnerability reporting. See
  [SECURITY.md](https://github.com/ftaakash/agent-egress-dlp/blob/main/SECURITY.md).

## Limits

- **Not enforcement.** Anything that ignores `HTTPS_PROXY` goes around it, for example PowerShell 5.1's
  `Invoke-WebRequest`, `curl -q`, or libraries with their own HTTP agent. DNS lookups, git over SSH and other
  non-HTTP traffic never pass through the proxy. Clients that pin certificates fail rather than leak.
- **Model traffic is not scanned.** A secret typed into a prompt reaches the model provider.
- **Regex and exact match only.** Secrets that are encrypted, or without a known format and not registered, are
  missed, as are encodings other than percent, JSON escapes, UTF-7 and base64.
- **Split values are caught only when whole fields join into the value.** Across requests, only the one that would
  complete the value is blocked; the earlier parts have already left. Details and remaining gaps:
  [bypass tests](https://github.com/ftaakash/agent-egress-dlp/blob/main/docs/security/bypass-tests.md#values-split-into-parts).
- `NO_PROXY` is removed for the agent, so local HTTP services also go through the proxy.
- The per-session curl config replaces your `~/.curlrc` for that session and sets Schannel's revocation check to
  best effort.

## Package

| | |
|---|---|
| **PyPI** | [`agent-egress-dlp`](https://pypi.org/project/agent-egress-dlp/) |
| **Command / import** | `egressguard` (entry point `egressguard.cli:main`) |
| **Python** | 3.12 or newer |
| **Dependencies** | `mitmproxy>=12.3,<13`, `cryptography>=42`, `certifi`, `ruamel.yaml>=0.18` |
| **Extras** | `dev`: `pytest`, `ruff`, `mypy` |
| **Typed** | ships `py.typed`; checked with `mypy --strict` |
| **Wheel** | pure Python (`py3-none-any`), about 40 KB |
| **Install size** | about 42 packages, 83 MB on Windows (mostly mitmproxy) |
| **Licence** | MIT; all dependency licences reviewed in [docs/licences.md](https://github.com/ftaakash/agent-egress-dlp/blob/main/docs/licences.md) |

## Links and contributing

[Source and full documentation](https://github.com/ftaakash/agent-egress-dlp) on GitHub.


Bug reports and results from other agents are welcome: [open an issue](https://github.com/ftaakash/agent-egress-dlp/issues/new)
with the agent and its version, your OS, and the output of `egressguard report --last` (it holds no matched
values). Development setup: [CONTRIBUTING.md](https://github.com/ftaakash/agent-egress-dlp/blob/main/CONTRIBUTING.md). Changes: [CHANGELOG.md](https://github.com/ftaakash/agent-egress-dlp/blob/main/CHANGELOG.md).

---

<p align="center">
  MIT licensed · built on <a href="https://mitmproxy.org/">mitmproxy</a> ·
  <a href="https://pypi.org/project/agent-egress-dlp/">PyPI</a> ·
  <a href="https://github.com/ftaakash/agent-egress-dlp/releases">Releases</a> ·
  <a href="https://github.com/ftaakash/agent-egress-dlp/blob/main/SECURITY.md">Security</a>
</p>
