<h1 align="center">egressguard</h1>

<p align="center">
  <strong>Keep your coding agent from leaking secrets and your identity through its own web requests.</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/agent-egress-dlp/"><img alt="PyPI" src="https://img.shields.io/pypi/v/agent-egress-dlp"></a>
  <a href="https://pypi.org/project/agent-egress-dlp/"><img alt="Python" src="https://img.shields.io/pypi/pyversions/agent-egress-dlp"></a>
  <a href="https://github.com/ftaakash/agent-egress-dlp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ftaakash/agent-egress-dlp/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/ftaakash/agent-egress-dlp/blob/main/LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-blue"></a>
</p>

Coding agents such as Claude Code and Codex fetch web pages, run `curl` and call MCP servers on their own.
Model-side redaction never sees that traffic. **egressguard** is a local proxy for exactly that traffic: it
blocks or redacts API keys, `.env` values, email addresses and your own identity before they leave your
machine, and passes the model API through **without decrypting it**.

```console
$ egressguard run -- claude
```

> **Under testing.** egressguard is an early (alpha) release. It is tested in CI on Windows and Linux and
> end to end with Claude Code on Windows, but not yet with Codex, MCP servers or on macOS, and its options
> may still change between versions. Try it on non-critical work first, and please
> [report what you find](https://github.com/ftaakash/agent-egress-dlp/issues).

---

## Install

```console
$ pip install agent-egress-dlp
```

The package is named `agent-egress-dlp` on PyPI; the command it installs is `egressguard`.

Python 3.12 or newer. Tested on Windows and Linux; nothing on your system is changed (no system proxy, no
trust-store install, no persistent environment variables).

## Try it in one minute

No account, no API key, no network: the demo starts two local HTTPS servers with a throwaway CA and sends a
stand-in agent's requests through egressguard with Python, curl and Node.

```console
$ egressguard demo
```

Abridged output:

```text
[python] AWS key in body          -> 403 blocked: aws_access_key in body
[python] email in User-Agent      -> 200, sent as ([REDACTED:email])
[python] .env token in URL        -> 403 blocked: registered_secret in url
[python] prompt to the model API  -> 200, passed through untouched
[curl]   AWS key in body          -> 403 blocked: aws_access_key in body
[node]   AWS key in body          -> 403 blocked: aws_access_key in body
```

The model-API request is the proof that model traffic is never decrypted: that client trusts only the real
server's certificate, so a `200` means egressguard did not put itself in the middle. All values are fake.
[Full demo output](https://github.com/ftaakash/agent-egress-dlp/blob/main/docs/demo.txt).

## Use it

```console
$ egressguard run -- claude                # or codex, or any command
$ egressguard report --last                # what left the machine in that session
$ egressguard report --last --format markdown > session.md
```

While the agent runs, your terminal gets one line per event, never with the value itself:

```text
egressguard: blocked aws_access_key in body (tools.example.test)
egressguard: redacted email in header:User-Agent (tools.example.test)
```

The agent sees a `403` that names the rule when something is blocked, and an
`X-Egressguard: redacted; rules=email` response header when something is redacted.

## What it catches

| Rule | Matches | Default |
|---|---|---|
| `aws_access_key`, `github_token`, `anthropic_key`, `openai_key`, `stripe_key`, `private_key` | known key formats | **block** |
| `registered_secret` | exact values from `.env` and from secret-named environment variables, also URL-encoded | **block** |
| `git_email` | your `git config user.email` | redact |
| `email` | any email address | redact |
| `os_username` | your OS account name (generic names like `admin` are skipped) | redact |

Checked in the URL, every header and the body of each non-model request, plus outbound WebSocket messages.
If inspection itself fails, the request is blocked.

## How it works

```text
  your agent (claude, curl, node, python)
        │   HTTPS_PROXY, for this process tree only
        ▼
  egressguard on 127.0.0.1 ── inspected, blocked or redacted ──▶ web, curl, MCP hosts
        │
        ├── TCP tunnel, never decrypted ──────────────────────▶ model API
        ▼
  ~/.egressguard/egress.jsonl   (values kept only as keyed hashes)
```

`egressguard run` gives the proxy settings and a per-session CA **to that command's processes only**: Python,
curl (including Windows Schannel curl), Node 24 and git all pick them up. When the command exits, the proxy
stops and the session files are deleted.

## Tested with a real agent

Claude Code 2.1.330 on Windows 11, allowed to run only `curl` against a local test server:

| The agent sent | egressguard | The server received |
|---|---|---|
| an AWS example key in the body | blocked (403 naming the rule) | nothing |
| a fake email in `User-Agent` | redacted | `agent-test/1.0 ([REDACTED:email])` |
| a `.env` token in the URL | blocked (403 naming the rule) | nothing |

Meanwhile Claude Code's own model traffic passed through undecrypted.
[Full output](https://github.com/ftaakash/agent-egress-dlp/blob/main/docs/real-agent-claude-code.txt).

## Policy

Optional. Your own `~/.egressguard/config.yml` (or `--policy FILE`) can change anything; a
`.egressguard.yml` that comes with a cloned repository can only make the policy **stricter**.

```yaml
rules:
  email: log                 # block, redact or log
passthrough_hosts:           # model APIs: tunnelled, never decrypted
  - api.anthropic.com
  - api.openai.com
allow:                       # hosts that may receive certain values
  - host: api.mycompany.com
    rules: [registered_secret]
```

## What it does not do

- **It is not enforcement.** Anything that ignores `HTTPS_PROXY` goes around it (for example PowerShell 5.1's
  `Invoke-WebRequest`). Clients that pin certificates fail rather than leak.
- It does not scan model traffic: a secret typed into a prompt still reaches the model provider.
- Detection is regex and exact match; encoded or split secrets can slip through.
- Not yet tested with Codex, MCP servers or on macOS.

## Links

[Source and full README](https://github.com/ftaakash/agent-egress-dlp) ·
[Changelog](https://github.com/ftaakash/agent-egress-dlp/blob/main/CHANGELOG.md) ·
[Dependency licences](https://github.com/ftaakash/agent-egress-dlp/blob/main/docs/licences.md) ·
[Security policy](https://github.com/ftaakash/agent-egress-dlp/blob/main/SECURITY.md) ·
[Report an issue](https://github.com/ftaakash/agent-egress-dlp/issues)

MIT licensed. Built on [mitmproxy](https://mitmproxy.org/).
