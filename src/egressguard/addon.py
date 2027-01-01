"""mitmproxy addon: inspect non-model requests and apply block / redact / log. Fails closed."""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
from pathlib import Path
from urllib.parse import unquote_plus

from mitmproxy import ctx, http, tcp, tls
from mitmproxy.proxy.server_hooks import ServerConnectionHookData

from .eventlog import EventLog
from .memory import MemoryReleaser
from .policy import Policy
from .rules import Finding, Scanner, redact
from .split import WHERE as SPLIT
from .split import SplitDetector, request_fields

# Response header that tells the client what egressguard did to its request. Never sent upstream.
NOTICE_HEADER = "X-Egressguard"
BLOCK_HEADER = NOTICE_HEADER  # name kept for compatibility
_REDACTED_KEY = "egressguard_redacted"


_FIXED_PLACES = (
    "method",
    "host",
    "header-name:",
    "trailer",
    "url-decoded",
    "header-decoded:",
    "body-decoded",
    SPLIT,
)


def _fixed_place(where: str) -> bool:
    """A request part whose value cannot be redacted in place."""
    return where.startswith(_FIXED_PLACES)


# Decoded copies scanned besides the text as sent. An agent sending to a server its attacker controls can
# encode a value any way that server will undo, so these go beyond what a standard server would decode.
_PERCENT_ROUNDS = 3  # `%2541` -> `%41` -> `A`
_JSON_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")
# A UTF-7 shift starts with `+` and a base64 character (`+AEA-` is `@`). Only the start is matched: a
# pattern for the whole shift backtracks quadratically on base64 data full of `+`; the codec is linear.
_UTF7_SHIFT = re.compile(r"\+[A-Za-z0-9/]")
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_PRINTABLE = bytes(range(32, 127)) + b"\t\n\r"


def _base64_text(run: str) -> str | None:
    """`run` decoded as standard or URL-safe base64 if the result is text; None for binary or invalid data."""
    data = run.rstrip("=").replace("-", "+").replace("_", "/")
    if len(data) % 4 == 1:
        data = data[:-1]
    try:
        raw = base64.b64decode(data + "=" * (-len(data) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    # Text only: images and other binary data decode to bytes that cannot hold a readable value, and random
    # identifiers (hashes, IDs) that happen to be valid base64 decode to binary too.
    if not raw or len(raw.translate(None, _PRINTABLE)) > len(raw) // 10:
        return None
    return raw.decode("latin-1")


def _decoded_views(text: str) -> list[str]:
    """Copies of `text` with percent-encoding (up to 3 layers), JSON escapes, UTF-7 and base64 undone."""
    views: list[str] = []
    current = text
    for _ in range(_PERCENT_ROUNDS):
        if "%" not in current:
            break
        plain = unquote_plus(current)
        if plain == current:
            break
        views.append(plain)
        current = plain
    if "\\u" in text:
        views.append(_JSON_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text))
    if "-" in text and _UTF7_SHIFT.search(text):
        views.append(text.encode("utf-8").decode("utf-7", errors="replace"))
    pieces = [p for m in _BASE64_RUN.finditer(text) if (p := _base64_text(m.group())) is not None]
    if pieces:
        views.append("\n".join(pieces))
    return views


def _same_as_bytes(content: bytes, text: str) -> bool:
    """True when `text` is `content` read as UTF-8 or Latin-1.

    Both keep every ASCII byte as the same character, so scanning the bytes again could find nothing the text
    scan did not. Any other decoding (a UTF-16 byte-order mark, a misleading charset) may turn ASCII on the
    wire into other characters, and then the bytes must be scanned too.
    """
    try:
        return content.decode("utf-8") == text
    except UnicodeDecodeError:
        return content.decode("latin-1") == text


def _block(flow: http.HTTPFlow, text: str, notice: str = "blocked") -> None:
    flow.response = http.Response.make(
        403,
        text.encode("utf-8"),
        {"Content-Type": "text/plain; charset=utf-8", NOTICE_HEADER: notice},
    )


class EgressGuard:
    def __init__(
        self,
        policy: Policy,
        scanner: Scanner,
        log: EventLog,
        resolve: dict[str, tuple[str, int]],
        ready_file: Path | None = None,
        memory: MemoryReleaser | None = None,
    ) -> None:
        self.policy = policy
        self.scanner = scanner
        self.split = SplitDetector(scanner.registered)
        self.log = log
        self.resolve = {k.lower(): v for k, v in resolve.items()}
        self._unresolve = {v: k for k, v in self.resolve.items()}
        self.ready_file = ready_file
        self.memory = memory if memory is not None else MemoryReleaser()

    def target_host(self, flow: http.HTTPFlow | tcp.TCPFlow) -> str:
        """The host the connection really goes to. Never the Host header, which the client controls."""
        addr = flow.server_conn.address
        if addr:
            key = (str(addr[0]), int(addr[1]))
            return self._unresolve.get(key, key[0]).lower()
        if isinstance(flow, http.HTTPFlow):
            return flow.request.host.lower()
        return ""

    # mitmproxy hooks -------------------------------------------------------------------------------------

    def running(self) -> None:
        if self.ready_file is None:
            return
        ps = ctx.master.addons.get("proxyserver")
        addrs = ps.listen_addrs() if ps else []
        port = int(addrs[0][1]) if addrs else 0
        tmp = self.ready_file.with_suffix(".tmp")
        tmp.write_text(json.dumps({"port": port, "pid": os.getpid()}), encoding="utf-8")
        os.replace(tmp, self.ready_file)
        self.log.write("proxy_start", port=port, passthrough=list(self.policy.passthrough_hosts))

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        """Passthrough (tunnel, never decrypt) only when the address the client connects to is a model host.

        The TLS server name the client claims (SNI) is not trusted for this: a client could connect to any
        host while claiming a model host's name. Such a connection is intercepted and inspected like any
        other.
        """
        addr = data.context.server.address
        if addr and self.policy.is_passthrough(str(addr[0]).lower()):
            data.ignore_connection = True

    def server_connect(self, data: ServerConnectionHookData) -> None:
        addr = data.server.address
        if not addr:
            return
        host, port = str(addr[0]).lower(), int(addr[1])
        if self.policy.is_passthrough(host):
            # Passthrough hosts never reach `request`; this is the only place they can be seen.
            self.log.write("passthrough", host=host, port=port)
        if host in self.resolve:
            data.server.address = self.resolve[host]

    def request(self, flow: http.HTTPFlow) -> None:
        try:
            self._inspect(flow)
        except Exception as e:  # fail closed: never forward a request we could not inspect
            self.log.write("addon_error", host=flow.request.host, error=type(e).__name__)
            _block(
                flow, "egressguard: internal error, request blocked (fail closed)\n", "blocked; reason=error"
            )
        # Finished flows and their bodies sit in reference cycles; free them after large bodies, not only
        # when the cycle collector comes round (egressguard.memory).
        self.memory.add(len(flow.request.raw_content or b""))

    def response(self, flow: http.HTTPFlow) -> None:
        """Tell the client a request was redacted: a 200 alone would look as if nothing happened."""
        rules = flow.metadata.get(_REDACTED_KEY)
        if rules and flow.response is not None:
            flow.response.headers[NOTICE_HEADER] = f"redacted; rules={','.join(rules)}"

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        """Outbound WebSocket messages: block drops the message, redact rewrites a text message."""
        if (
            flow.websocket is None or not flow.websocket.messages
        ):  # an explicit check: asserts vanish under -O
            return
        msg = flow.websocket.messages[-1]
        if not msg.from_client:
            return
        try:
            host = self.target_host(flow)
            if self.policy.is_passthrough(host):
                return
            text = msg.text if msg.is_text else msg.content.decode("latin-1")
            findings = self._active(host, self.scanner.scan(text, "websocket"))
            act = self.policy.actions
            for f in findings:
                self._log_finding(f, act[f.rule], host, "WS")
            if any(act[f.rule] == "block" for f in findings):
                msg.drop()
            elif any(act[f.rule] == "redact" for f in findings):
                if msg.is_text:
                    msg.text = redact(text, [f for f in findings if act[f.rule] == "redact"])
                else:
                    msg.drop()
        except Exception as e:  # fail closed
            self.log.write("addon_error", host=flow.request.host, error=type(e).__name__)
            msg.drop()

    def tcp_message(self, flow: tcp.TCPFlow) -> None:
        """Non-HTTP data inside an intercepted connection. A raw stream cannot be rewritten safely, so any
        block or redact finding kills the connection."""
        msg = flow.messages[-1]
        if not msg.from_client:
            return
        host = ""
        try:
            host = self.target_host(flow)
            if self.policy.is_passthrough(host):
                return
            findings = self._active(host, self.scanner.scan(msg.content.decode("latin-1"), "tcp"))
            act = self.policy.actions
            for f in findings:
                self._log_finding(f, act[f.rule], host, "TCP")
            if any(act[f.rule] in ("block", "redact") for f in findings):
                self.log.write("tcp_blocked", host=host)
                flow.kill()
        except Exception as e:  # fail closed
            self.log.write("addon_error", host=host, error=type(e).__name__)
            if flow.killable:
                flow.kill()

    # inspection ------------------------------------------------------------------------------------------

    def _active(self, host: str, findings: list[Finding]) -> list[Finding]:
        out = []
        for f in findings:
            if self.policy.allowed(host, f.rule):
                self._log_finding(f, "allow", host)
            else:
                out.append(f)
        return out

    def _log_finding(self, f: Finding, action: str, host: str, method: str = "") -> None:
        self.log.write(
            "finding",
            rule=f.rule,
            action=action,
            where=f.where,
            host=host,
            method=method,
            value=self.log.hash_value(f.value),
        )

    def _inspect(self, flow: http.HTTPFlow) -> None:
        req = flow.request
        host = self.target_host(flow)
        method = req.method
        try:
            req.get_content(strict=True)  # undo Content-Encoding (gzip, br, ...)
        except ValueError:
            # An encoding egressguard cannot undo (unknown, stacked like "gzip, gzip", or corrupt) leaves a
            # body it cannot inspect: fail closed instead of scanning the still-encoded bytes and sending
            # them on.
            log_path = redact(req.path, self.scanner.scan(req.path, "url")).split("?", 1)[0]
            self.log.write("request", host=host, method=method, path=log_path, outcome="blocked")
            _block(
                flow,
                f"egressguard: blocked request to {host}: its body uses a Content-Encoding that egressguard "
                "cannot decode, so it could not be inspected. "
                "Send it uncompressed or as gzip, deflate, br or zstd.\n",
                "blocked; reason=undecodable-body",
            )
            return
        text_ok = True
        try:
            body = req.get_text(strict=True) or ""
        except ValueError:
            text_ok = False
            body = (req.raw_content or b"").decode("latin-1")

        headers = list(req.headers.items(multi=True))
        all_findings = self.scanner.scan_request(req.path, headers, body)
        all_findings += self._fixed_place_findings(flow, host, headers, body, all_findings)
        content = req.get_content(strict=True) or b""
        if text_ok and content and not _same_as_bytes(content, body):
            # A misleading charset or byte-order mark can decode ASCII on the wire into other characters. Scan
            # the bytes too (Latin-1 maps each byte to one character); values only they show are judged from
            # the bytes, and such a body is never redacted in place.
            seen = {f.value for f in all_findings if f.where == "body"}
            byte_view = content.decode("latin-1")
            hidden = [f for f in self.scanner.scan(byte_view, "body") if f.value not in seen]
            if hidden:
                all_findings += hidden
                text_ok = False
        # Values that only appear when fields are put together, here or with parts sent earlier.
        trailers = list(req.trailers.items(multi=True)) if req.trailers else []
        split = self.split.check(request_fields(req.path, headers + trailers, body))
        all_findings += split.findings
        findings = self._active(host, all_findings)
        act = self.policy.actions

        # The logged path is redacted with every match, allowed ones included: an allowed value may be sent to
        # its host, but it is never written to the log in clear (security report F2).
        url_findings = [f for f in all_findings if f.where == "url"]
        log_path = redact(req.path, url_findings).split("?", 1)[0]
        if split.findings:  # the path may hold some of the parts
            log_path = f"/[REDACTED:{SPLIT}]"

        blocking = [f for f in findings if act[f.rule] == "block"]
        redacting = [f for f in findings if act[f.rule] == "redact"]
        # A value that would be redacted, but sits where it cannot be rewritten (a body that is not text, a
        # header name, the method, a trailer, a percent-decoded view), blocks the request instead.
        unredactable = [f for f in redacting if (f.where == "body" and not text_ok) or _fixed_place(f.where)]

        if blocking or unredactable:
            # Nothing of a blocked request is sent: findings that would only be redacted or logged are
            # recorded as "dropped" so the report does not count them as redactions.
            for f in findings:
                action = act[f.rule] if f in blocking else "dropped"
                if not blocking and f in unredactable:
                    action = "block"
                self._log_finding(f, action, host, method)
            first = blocking[0] if blocking else unredactable[0]
            if blocking:
                reason = f"{first.rule} in {first.where}"
            elif first.where == "body":
                reason = f"{first.rule} in a body that is not text and cannot be redacted"
            else:
                reason = f"{first.rule} in {first.where}, which cannot be redacted"
            self.log.write("request", host=host, method=method, path=log_path, outcome="blocked")
            _block(
                flow,
                f"egressguard: blocked request to {host}: {reason}. The value was not sent. "
                "Remove it from the request, or allow it for this host in .egressguard.yml.\n",
                f"blocked; rules={','.join(sorted({f.rule for f in blocking} or {first.rule}))}",
            )
            return

        self.split.remember(split, [rule for rule in act if self.policy.allowed(host, rule)])
        for f in findings:
            self._log_finding(f, act[f.rule], host, method)
        if redacting:
            self._apply_redactions(flow, redacting, body)
            flow.metadata[_REDACTED_KEY] = sorted({f.rule for f in redacting})
        outcome = "redacted" if redacting else "forwarded"
        self.log.write("request", host=host, method=method, path=log_path, outcome=outcome)

    def _fixed_place_findings(
        self,
        flow: http.HTTPFlow,
        host: str,
        headers: list[tuple[str, str]],
        body: str,
        raw: list[Finding],
    ) -> list[Finding]:
        """Findings in parts of the request that cannot be rewritten in place.

        The method, header names, trailers, the host name the proxy would connect to, and decoded copies of
        the URL, header values and body (percent-encoding, JSON escapes, UTF-7, base64: a server can undo any
        of them). A value found in the text as sent keeps that finding, so a `%40` email is still redacted in
        place.
        """
        req = flow.request
        scan = self.scanner.scan
        out = scan(req.method, "method")
        for name, _ in headers:
            out += scan(name, f"header-name:{name}")
        for name, value in req.trailers.items(multi=True) if req.trailers else []:
            out += scan(name, f"trailer-name:{name}") + scan(value, f"trailer:{name}")

        def decoded(text: str, found: list[Finding], where: str) -> None:
            # Values already found in the text as sent are taken out first: they are handled there (a `%40`
            # email is redacted in place). Anything a decoded copy still shows could not be redacted.
            if not _decoded_views(text):
                return
            if found:
                text = redact(text, found)
            seen: set[tuple[str, str]] = set()
            for view in _decoded_views(text):
                for f in scan(view, where):
                    if (f.rule, f.value) not in seen:
                        seen.add((f.rule, f.value))
                        out.append(f)

        decoded(req.path, [f for f in raw if f.where == "url"], "url-decoded")
        for name, value in headers:
            decoded(value, scan(value, f"header:{name}"), f"header-decoded:{name}")
        decoded(body, [f for f in raw if f.where == "body"], "body-decoded")

        # The host name: a value there would be sent out by the DNS lookup before any connection. Only
        # blocking rules apply; a redact rule (such as the OS user name) cannot be removed from a host name,
        # and blocking every site that contains it would break normal browsing.
        for name in dict.fromkeys((host, req.host.lower())):
            for f in scan(name, "host"):
                if self.policy.actions[f.rule] == "block":
                    out.append(f)
        return out

    def _apply_redactions(self, flow: http.HTTPFlow, redacting: list[Finding], body: str) -> None:
        req = flow.request
        host = self.target_host(flow)
        url_f = [f for f in redacting if f.where == "url"]
        if url_f:
            req.path = redact(req.path, url_f)
        if any(f.where.startswith("header:") for f in redacting):
            for name in dict.fromkeys(k for k, _ in req.headers.items(multi=True)):
                values = req.headers.get_all(name)
                new_values = [self._redact_header(host, name, v) for v in values]
                if new_values != values:
                    req.headers.set_all(name, new_values)
        body_f = [f for f in redacting if f.where == "body"]
        if body_f:
            req.set_text(redact(body, body_f))

    def _redact_header(self, host: str, name: str, value: str) -> str:
        fs = [
            f
            for f in self.scanner.scan(value, f"header:{name}")
            if self.policy.actions[f.rule] == "redact" and not self.policy.allowed(host, f.rule)
        ]
        return redact(value, fs) if fs else value
