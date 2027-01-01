"""Values split across the fields of a request, or across requests.

A scan of each field on its own never sees such a value whole. Joining everything blindly would block ordinary
traffic (`"production"` next to `"2024"`), so a match needs whole fields that fit together exactly:

- A registered value: fields that, in any order, join into the whole value. Parts already sent in earlier
  requests count too, whichever host they went to.
- A known key format: consecutive fields that join into a complete key. AWS key IDs and classic GitHub tokens
  have a fixed length, so for these two a second part is also recognised later on.

No mitmproxy import. Parts are kept in memory only and never logged.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from itertools import accumulate
from urllib.parse import unquote, unquote_plus

from .rules import Finding, fold

WHERE = "several-fields"

MIN_PART = 4  # shorter parts are everywhere ("id", "42"); one of them may complete a value, no more
MIN_SPLIT_LEN = 12  # shorter registered values are too easily assembled by chance
MAX_PARTS = 256  # per registered value
MAX_KEY_STARTS = 64

_SEPARATORS = r"""\s:;,=|"'&<>()\[\]{}?\\"""
_TOKEN = re.compile(rf"[^{_SEPARATORS}]+")
# A JSON string; an unterminated one runs to the end, so that a body full of quotes stays linear. Group 2 is
# set for an object key.
_JSON_STRING = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)(?:"|\\?\Z)(\s*:)?', re.DOTALL)
_JSON_UNICODE = re.compile(r"\\u([0-9a-fA-F]{4})")
_JSON_CHAR = re.compile(r'\\(["\\/])')

_PLAIN_URL = re.compile(r"[a-z][a-z0-9+.-]*://[^@]*", re.IGNORECASE)
_PATH = re.compile(r"(?:[A-Za-z]:|~|\.{1,2})?(?:[/\\][A-Z]?[a-z0-9._ -]*)+")

# Complete keys, stricter than the whole-value rules: joined neighbours such as `"sk-SK", "0123..."` must not
# match.
_KEY = re.compile(
    r"(?P<aws_access_key>(?:AKIA|ASIA)(?=[A-Z]{0,15}[2-7])[A-Z2-7]{16})"
    r"|(?P<github_token>gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})"
    r"|(?P<anthropic_key>sk-ant-[A-Za-z0-9_-]{90,})"
    r"|(?P<openai_key>sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}"
    r"|sk-[A-Za-z0-9_-]{10,200}T3BlbkFJ[A-Za-z0-9_-]{10,})"
    r"|(?P<stripe_key>[sr]k_(?:live|test)_[A-Za-z0-9]{24,})"
)
_KEY_EDGE = 256  # only this much of a field's start and end can belong to a split key
# The start of a fixed-length key at the end of a field (fields joined by newlines).
_KEY_START = re.compile(
    r"(?<![A-Za-z0-9_])(?:AKIA[A-Z2-7]{0,15}|ASIA[A-Z2-7]{1,15}|gh[pousr]_[A-Za-z0-9]{1,35})(?![^\n])"
)


@dataclass(frozen=True)
class RequestFields:
    values: list[str]  # decoded field values, in order
    texts: list[str]  # the same parts of the request as plain text, for tokens inside a field


@dataclass(frozen=True)
class SplitCheck:
    findings: list[Finding] = field(default_factory=list)
    parts: dict[str, set[str]] = field(default_factory=dict)  # registered value -> parts of it seen
    key_starts: list[str] = field(default_factory=list)


def _json_unescape(text: str) -> str:
    if "\\" not in text:
        return text
    return _JSON_CHAR.sub(r"\1", _JSON_UNICODE.sub(lambda m: chr(int(m.group(1), 16)), text))


def _form_values(text: str) -> list[str]:
    values = [item.partition("=")[2] or item for item in text.split("&")]
    if "%" in text or "+" in text:  # decoded in one call: far faster than one call per value
        values = unquote_plus("\0".join(values)).split("\0")
    return values


def _body_values(body: str) -> list[str]:
    start = body[:200].lstrip()
    if start[:1] in ("{", "[", '"'):
        return [_json_unescape(v) for v, key in _JSON_STRING.findall(body) if not key]
    if start.startswith("--"):  # multipart
        boundary = start.split("\n", 1)[0].strip()
        parts = body.split(boundary)[1:]
        return [p.replace("\r\n", "\n").partition("\n\n")[2].strip("\n") for p in parts]
    if "=" in body and not re.search(r"\s", body):
        return _form_values(body)
    return [line.strip() for line in body.splitlines()]


def request_fields(path: str, headers: Sequence[tuple[str, str]], body: str) -> RequestFields:
    """The values a server would read from this request: path segments, query, headers, cookies and body."""
    route, _, query = path.partition("?")
    values = [unquote(s) for s in route.split("/")] + _form_values(query)
    for name, value in headers:
        if name.lower() == "cookie":
            values += [unquote(c.partition("=")[2].strip()) for c in value.split(";")]
        else:
            values.append(value)
    values += _body_values(body)
    return RequestFields([v for v in values if v], [path, *(v for _, v in headers), body])


def _mixed(part: str) -> bool:
    """Neither a word nor a number: "production" and "2024" alone say nothing about a secret."""
    return not part.isalpha() and not part.isdigit()


def _splittable(value: str) -> bool:
    """Registered values that ordinary fields would not assemble by chance.

    A `.env` file also holds values made of words (`utf-8-sig-default`, `BSD-3-Clause-License`), and over a
    long session their parts all turn up. So a value needs a random-looking run: at least 8 letters and
    digits, with both present.
    """
    return (
        len(value) >= MIN_SPLIT_LEN
        and any(len(run) >= 8 and _mixed(run) for run in re.findall(r"[^\W_]+", value))
        and not _PLAIN_URL.fullmatch(value)
        and not _PATH.fullmatch(value)
    )


def _joins(value: str, parts: Iterable[str], short: set[str]) -> bool:
    """True when `parts`, plus at most one of `short`, laid end to end give exactly `value`."""
    pieces = [(p, False, _mixed(p)) for p in parts]
    pieces += [(p, True, False) for p in short if p in value]
    todo = [(0, False, False)]
    seen = set(todo)
    while todo:
        at, used_short, mixed = todo.pop()
        for p, is_short, is_mixed in pieces:
            if (is_short and used_short) or not value.startswith(p, at):
                continue
            state = (at + len(p), used_short or is_short, mixed or is_mixed)
            if state[0] == len(value):
                if state[2]:
                    return True
            elif state not in seen:
                seen.add(state)
                todo.append(state)
    return False


class SplitDetector:
    def __init__(self, registered: Iterable[str] = ()) -> None:
        self._starts: dict[str, set[str]] = {}  # 4 characters -> the registered values that contain them
        for v in registered:
            if _splittable(v):
                f = fold(v)
                for i in range(len(f) - MIN_PART + 1):
                    self._starts.setdefault(f[i : i + MIN_PART], set()).add(f)
        self._sent: dict[str, set[str]] = {}
        self._key_starts: dict[str, None] = {}  # insertion-ordered

    def check(self, request: RequestFields) -> SplitCheck:
        """Look for split values. Only `remember`, called for a request that is sent, keeps anything."""
        found, parts = self._registered(request) if self._starts else ([], {})
        keys, key_starts = self._keys(request.values)
        return SplitCheck(found + keys, parts, key_starts)

    def remember(self, check: SplitCheck, allowed: Iterable[str] = ()) -> None:
        """Keep the parts of a request that was sent, except for rules allowed for its host."""
        skip = set(allowed)
        if "registered_secret" not in skip:
            for value, parts in check.parts.items():
                sent = self._sent.setdefault(value, set())
                sent |= {p for p in parts if _mixed(p)}
                if len(sent) > MAX_PARTS:
                    self._sent[value] = set(sorted(sent, key=len)[-MAX_PARTS:])
        for start in check.key_starts:
            rule = "github_token" if start.startswith("gh") else "aws_access_key"
            if rule not in skip:
                self._key_starts[start] = None
        while len(self._key_starts) > MAX_KEY_STARTS:
            del self._key_starts[next(iter(self._key_starts))]

    def _registered(self, request: RequestFields) -> tuple[list[Finding], dict[str, set[str]]]:
        fields = set(fold("\0".join(request.values)).split("\0"))  # one call: many times faster than one each
        for text in request.texts:
            fields.update(_TOKEN.findall(fold(text)))
        parts: dict[str, set[str]] = {}
        for part in fields:
            for value in self._starts.get(part[:MIN_PART], ()):
                if len(part) < len(value) and part in value:
                    parts.setdefault(value, set()).add(part)
        if not parts:
            return [], parts
        short = {p for p in fields if 0 < len(p) < MIN_PART}
        found = []
        for value, now in parts.items():
            pieces = now | self._sent.get(value, set())
            if len(pieces) > MAX_PARTS:
                pieces = set(sorted(pieces, key=len)[-MAX_PARTS:])
            if _joins(value, pieces, short):
                found.append(Finding("registered_secret", WHERE, 0, 0, value))
        return found, parts

    def _keys(self, values: list[str]) -> tuple[list[Finding], list[str]]:
        edge = _KEY_EDGE
        clipped = values
        if max(map(len, values), default=0) > 2 * edge:
            clipped = [v if len(v) <= 2 * edge else f"{v[:edge]}\n{v[-edge:]}" for v in values]
        joined = "".join(clipped)
        matches = list(_KEY.finditer(joined))
        starts = [0, *accumulate(map(len, clipped))] if matches else []
        found: dict[tuple[str, str], Finding] = {}

        def add(m: re.Match[str]) -> None:
            rule = m.lastgroup or ""
            found[rule, m.group()] = Finding(rule, WHERE, 0, 0, m.group())

        for m in matches:
            at = bisect_right(starts, m.start())
            first_end = starts[at]  # where the field the key starts in ends
            if m.end() <= first_end or _KEY.match(joined, m.start(), first_end):
                continue  # whole inside one field: the ordinary scan reports it
            before = joined[m.start() - 1] if m.start() != starts[at - 1] else ""
            last = bisect_right(starts, m.end() - 1)
            after = joined[m.end()] if m.end() != starts[last] else ""
            if not before.isalnum() and not after.isalnum():
                add(m)

        key_starts = list(dict.fromkeys(_KEY_START.findall("\n".join(clipped))))[-MAX_KEY_STARTS:]
        known = {**self._key_starts, **dict.fromkeys(key_starts)}
        if known:
            by_length: dict[int, set[str]] = {}
            for v in values:
                if len(v) < 40:
                    by_length.setdefault(len(v), set()).add(v)
            for start in known:
                missing = (40 if start.startswith("gh") else 20) - len(start)
                for rest in by_length.get(missing, ()):
                    if whole := _KEY.fullmatch(start + rest):
                        add(whole)
        return list(found.values()), key_starts
