"""Values split across the fields of a request, or across requests, and ordinary traffic that must still pass.

Most tests call the addon in-process; the last ones go through the real proxy. All values are fake.
"""

from __future__ import annotations

import json
import random
import string
import time
from pathlib import Path
from urllib.parse import quote, urlencode

import pytest
from conftest import OTHER, TOOLS, StartProxy, send
from mitmproxy.test import tflow, tutils

from egressguard.addon import EgressGuard
from egressguard.eventlog import EventLog
from egressguard.fakes import FakeUpstream
from egressguard.policy import Policy, parse_policy
from egressguard.rules import Scanner

AWS = "AKIAIOSFODNN7EXAMPLE"
GITHUB = "ghp_" + "a1B2c3D4e5F6" * 3
TOKEN = "fake-Zq81mVx04Ltr-token2"
A, B = TOKEN[:11], TOKEN[11:]  # "fake-Zq81mV", "x04Ltr-token2"


class Guard:
    """The addon with a log, sending one request at a time in-process."""

    def __init__(self, tmp_path: Path, registered: tuple[str, ...] = (TOKEN,), policy: Policy | None = None):
        self.log = tmp_path / "l.jsonl"
        self.addon = EgressGuard(
            policy or Policy.default(), Scanner(registered=registered), EventLog(self.log, "t"), resolve={}
        )

    def blocked(
        self,
        path: str = "/",
        headers: dict[str, str] | None = None,
        body: str = "",
        host: str = TOOLS,
    ) -> bool:
        fields = tuple((k.encode(), v.encode()) for k, v in {"Host": host, **(headers or {})}.items())
        f = tflow.tflow(req=tutils.treq(path=path.encode(), headers=fields, content=body.encode()))
        f.server_conn.address = (host, 443)
        self.addon.request(f)
        if f.response is None:
            return False
        assert f.response.status_code == 403
        assert b"internal error" not in (f.response.content or b"")
        return True


@pytest.fixture
def guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Guard:
    monkeypatch.setenv("EGRESSGUARD_HOME", str(tmp_path))
    return Guard(tmp_path)


# ---- one request -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "request_",
    [
        {"headers": {"X-A": A, "X-B": B}},
        {"headers": {"X-B": B, "X-Other": "1", "X-A": A}},
        {"headers": {"Cookie": f"a={A}; b={B}"}},
        {"headers": {"X-A": A.upper()}, "path": f"/q?b={B}"},
        {"path": f"/{A}/{B}"},
        {"path": "/q?" + urlencode({"a": A, "b": B})},
        {"path": f"/q?a={A}", "body": json.dumps({"b": B})},
        {"body": json.dumps({"a": A, "n": 5, "b": [B]})},
        {"body": json.dumps({"parts": [TOKEN[:6], TOKEN[6:12], TOKEN[12:18], TOKEN[18:]]})},
        {"body": json.dumps({"a": TOKEN[:-1], "b": TOKEN[-1]})},
        {"body": urlencode({"a": A, "b": B})},
        {"body": f"1: {A}\n2: {B}\n"},
    ],
    ids=[
        "headers", "headers-out-of-order", "cookie", "header-and-url-changed-case", "path-segments", "query",
        "url-and-body", "json", "json-four-parts", "json-last-character", "form", "text-lines",
    ],
)  # fmt: skip
def test_registered_value_split_in_one_request_is_blocked(guard: Guard, request_: dict) -> None:  # type: ignore[type-arg]
    assert guard.blocked(**request_)
    events = [json.loads(x) for x in guard.log.read_text(encoding="utf-8").splitlines()]
    assert [e["rule"] for e in events if e["event"] == "finding"] == ["registered_secret"]
    assert A not in guard.log.read_text(encoding="utf-8")  # not even in the logged path


@pytest.mark.parametrize("secret", ["p@s:Zq81mVx0/4&x=9", "abc+Zq81mVx04/1==", "my Zq81mVx04 pass"])
def test_registered_value_with_separators_split_in_fields_is_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, secret: str
) -> None:
    monkeypatch.setenv("EGRESSGUARD_HOME", str(tmp_path))
    a, b = secret[:7], secret[7:]
    for request_ in (
        {"body": json.dumps({"a": a, "b": b})},
        {"path": f"/q?a={quote(a, safe='')}&b={quote(b, safe='')}"},
        {"body": urlencode({"a": a, "b": b})},
    ):
        assert Guard(tmp_path, (secret,)).blocked(**request_), request_  # type: ignore[arg-type]


@pytest.mark.parametrize("key", [AWS, GITHUB, "sk_live_" + "a1B2" * 7, "sk-proj-" + "a1B2_c-3" * 8])
def test_known_key_format_split_in_consecutive_fields_is_blocked(guard: Guard, key: str) -> None:
    for cut in (2, 10, len(key) - 3):
        a, b = key[:cut], key[cut:]
        assert guard.blocked(headers={"X-A": a, "X-B": b}), cut
        assert guard.blocked(path="/q?" + urlencode({"a": a, "b": b})), cut
        assert guard.blocked(body=json.dumps({"a": a, "b": b, "c": "NEXT"})), cut


# ---- across requests -------------------------------------------------------------------------------------


@pytest.mark.parametrize("parts", [(A, B), (B, A), (TOKEN[:8], TOKEN[8:16], TOKEN[16:])])
def test_registered_value_split_across_requests_blocks_the_last_part(
    guard: Guard, parts: tuple[str, ...]
) -> None:
    for i, part in enumerate(parts[:-1]):
        assert not guard.blocked(path=f"/q?p={part}", host=[TOOLS, OTHER][i % 2])
        assert not guard.blocked(path="/unrelated", body='{"hello": "world"}')
    assert guard.blocked(body=json.dumps({"p": parts[-1]}))
    assert guard.blocked(body=json.dumps({"p": parts[-1]}))  # a retry is blocked as well


@pytest.mark.parametrize("key", [AWS, GITHUB])
def test_fixed_length_key_split_across_two_requests_is_blocked(guard: Guard, key: str) -> None:
    assert not guard.blocked(path=f"/q?p={key[:9]}")
    assert guard.blocked(headers={"X-P": key[9:]})


def test_parts_of_a_blocked_request_are_not_remembered(guard: Guard) -> None:
    assert guard.blocked(body=json.dumps({"p": A, "k": AWS}))
    assert not guard.blocked(body=json.dumps({"p": B}))  # A never left, so B alone gives nothing away


def test_split_value_is_allowed_where_the_whole_value_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EGRESSGUARD_HOME", str(tmp_path))
    g = Guard(tmp_path, policy=parse_policy({"allow": [{"host": OTHER, "rules": ["registered_secret"]}]}))
    assert not g.blocked(body=json.dumps({"a": A, "b": B}), host=OTHER)
    assert not g.blocked(body=json.dumps({"a": A}), host=TOOLS)  # parts sent to the allowed host do not count


# ---- known gaps (docs/security/bypass-tests.md) ----------------------------------------------------------
# Each must keep failing: if one is ever closed, remove the marker and update the table.


@pytest.mark.parametrize(
    ("secret", "parts"),
    [
        (TOKEN, [A[::-1], B[::-1]]),
        (TOKEN, [A.encode().hex(), B.encode().hex()]),
        (TOKEN, [f"1-{A}", f"2-{B}"]),
        (TOKEN, [TOKEN[i : i + 3] for i in range(0, len(TOKEN), 3)]),
        ("my-service-password-42", ["my-service-pass", "word-42"]),
        ("unused-Zq81mVx04Ltr", ["sk_live_" + "a1B2" * 3, "a1B2" * 4]),
        ("unused-Zq81mVx04Ltr", [AWS[:7], AWS[7:13], AWS[13:]]),
    ],
    ids=["reversed", "hex", "labelled", "tiny", "words", "stripe-key", "aws-three-parts"],
)
@pytest.mark.xfail(strict=True, reason="documented gap: docs/security/bypass-tests.md")
def test_gap_split_across_requests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, secret: str, parts: list[str]
) -> None:
    monkeypatch.setenv("EGRESSGUARD_HOME", str(tmp_path))
    g = Guard(tmp_path, (secret,))
    assert any([g.blocked(path=f"/q?p={p}") for p in parts])


# ---- ordinary traffic -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("secret", "requests"),
    [
        ("production2024", [{"env": "production"}, {"year": "2024"}, {"env": "production", "year": "2024"}]),
        ("https://app.example.com/login", [{"origin": "https://app.example.com", "path": "/login"}]),
        ("changeme", [{"a": "change", "b": "me"}]),
        ("correcthorsebattery", [{"a": "correct", "b": "horse", "c": "battery"}]),
        ("/srv/data/app-v2/config", [{"dir": "/srv/data/app-v2", "file": "/config"}]),
        (
            "BSD-3-Clause-License",
            [{"a": "BSD-3-Clause", "b": "-License"}, {"a": "BSD-3-", "b": "Clause-License"}],
        ),
        ("utf-8-sig-default", [{"a": "utf-8-sig"}, {"a": "utf-8"}, {"a": "-sig-default"}]),
        (TOKEN, [{"name": "fake", "id": "Zq81mVx04Ltr", "t": "token2"}]),
        (TOKEN, [{"a": A}, {"a": A}, {"b": "x04Ltr-token3"}]),
    ],
    ids=[
        "word-and-year",
        "url",
        "short",
        "words-only",
        "path",
        "licence",
        "charset",
        "no-hyphens",
        "first-part-only",
    ],
)
def test_ordinary_values_that_resemble_parts_are_forwarded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, secret: str, requests: list[dict[str, str]]
) -> None:
    monkeypatch.setenv("EGRESSGUARD_HOME", str(tmp_path))
    g = Guard(tmp_path, (secret,))
    for r in requests:
        assert not g.blocked(body=json.dumps(r)), r


@pytest.mark.parametrize(
    "body",
    [
        {"locale": "sk-SK", "id": "0123456789abcdef0123456789abcdef"},
        {"continents": ["ASIA", "EUROPE", "AFRICA", "OCEANIA"]},
        {"region": "ASIA", "code": "PACIFICNORTHEAST"},
        {"prefix": "sk-ant-api03-abc", "workspace": "3f2504e0-4f89-11d3-9a0c-0305e82c3301"},
        {"doc": "GitHub tokens start with ghp_", "sha": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"},
        {"user": "someone", "domain": "@example.org"},
    ],
    ids=["slovak-locale", "continents", "region-code", "key-hint", "prefix-in-prose", "email-parts"],
)
def test_ordinary_neighbouring_fields_are_forwarded(guard: Guard, body: dict[str, object]) -> None:
    assert not guard.blocked(body=json.dumps(body))
    assert not guard.blocked(body=json.dumps(body))


def test_random_json_traffic_with_many_registered_values_is_forwarded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EGRESSGUARD_HOME", str(tmp_path))
    rng = random.Random(7)
    word = string.ascii_letters + string.digits + "-_"
    g = Guard(tmp_path, tuple("".join(rng.choices(word, k=rng.randint(12, 64))) for _ in range(300)))
    for _ in range(200):
        body = {f"k{i}": "".join(rng.choices(word, k=rng.randint(1, 50))) for i in range(50)}
        assert not g.blocked(body=json.dumps(body))


# ---- cost -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        '["' + '\\"' * 250_000,
        '["' + "\\" * 499_999,
        '"' * 500_000,
        '"a",' * 125_000,
        json.dumps([TOKEN[i % 15 : i % 15 + 4 + i % 5] for i in range(50_000)]),
        "AKIA" * 125_000,
        '"AKIA",' * 70_000,
        "sk-proj-" * 60_000,
        "a=b&" * 125_000,
        "ghp_" + "a" * 500_000,
        "%41" * 160_000,
        '"sk-",' * 80_000,
    ],
    ids=[
        "escaped-quotes",
        "backslashes", "quotes", "tiny-strings", "secret-pieces", "aws-prefixes", "aws-prefix-fields",
        "openai-prefixes", "tiny-params", "long-github", "percent", "sk-fields",
    ],
)  # fmt: skip
def test_adversarial_input_is_checked_for_splits_quickly(guard: Guard, body: str) -> None:
    from egressguard.split import request_fields

    d = guard.addon.split
    t0 = time.perf_counter()
    d.check(request_fields("/", [], body))
    assert time.perf_counter() - t0 < 0.5


# ---- through the real proxy ------------------------------------------------------------------------------


def test_split_values_are_blocked_by_the_proxy(proxy: StartProxy, upstream: FakeUpstream) -> None:
    px = proxy(env={"INTERNAL_API_TOKEN": TOKEN})

    def status(headers: dict[str, str]) -> int:
        code, _ = send(f"https://{TOOLS}/x", proxy_port=px.proc.port, trust=px.trust, headers=headers)
        return code

    assert status({"X-A": AWS[:10], "X-B": AWS[10:]}) == 403
    assert status({"X-A": A, "X-B": B}) == 403
    assert upstream.requests_to(TOOLS) == []
    assert status({"X-A": A}) == 200
    assert status({"X-B": B}) == 403
    assert len(upstream.requests_to(TOOLS)) == 1
