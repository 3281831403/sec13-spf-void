"""Public tests for SPF lookup and void budgets."""

from __future__ import annotations

import hashlib

import pytest

from spfvoid import (
    MAX_LOOKUPS,
    STAGES,
    canonical_policy,
    digest_of,
    expand_terms,
    judge_policy,
    parse_policy,
    plan_terms,
    profile,
    run_policy,
)


def term(q="+", mech="all", value=""):
    return {"q": q, "mech": mech, "value": value}


def entry(status="ok", addresses=None, result="pass"):
    return {"status": status, "addresses": list(addresses or []), "result": result}


def document(record=None, resolver=None, client="203.0.113.7", domain="example.com"):
    if record is None:
        record = [term("+", "a", "mail.example.com"), term("-", "all")]
    if resolver is None:
        resolver = {"mail.example.com": entry("ok", ["203.0.113.7"])}
    return {
        "domain": domain,
        "record": list(record),
        "resolver": dict(resolver),
        "client_ip": client,
    }


def flood(count, mech="a"):
    terms = [term("+", mech, "h%d.example.net" % index) for index in range(count)]
    terms.append(term("-", "all"))
    resolver = {"h%d.example.net" % index: entry("ok", [], "none") for index in range(count)}
    return document(record=terms, resolver=resolver)


def expanded(raw):
    return expand_terms(plan_terms(parse_policy(raw)))


def test_profile_canonical_bytes_and_digest():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["max_lookups"] == MAX_LOOKUPS
    assert front["max_void"] == 2
    assert front["mechs"][0] == "all"
    assert canonical_policy({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    parsed = parse_policy(document())
    assert parsed["state"] == "record" and parsed["stages"] == ["record"]
    assert digest_of(document()) == hashlib.sha256(canonical_policy(document())).hexdigest()
    with pytest.raises(ValueError):
        profile("lax")


def test_record_shape_and_address_terms():
    with pytest.raises(ValueError):
        parse_policy(document(record=[term("x", "all")]))
    with pytest.raises(ValueError):
        parse_policy(document(record=[term("+", "redirect", "example.net")]))
    with pytest.raises(ValueError):
        parse_policy(document(record=[term("+", "all"), term("-", "all")]))
    with pytest.raises(ValueError):
        parse_policy(document(record=[term("+", "all", "x"), term("-", "all")]))
    with pytest.raises(ValueError):
        parse_policy(document(record=[term("-", "all"), term("+", "all")]))
    with pytest.raises(ValueError):
        parse_policy(document(domain="Example.com"))
    with pytest.raises(ValueError):
        parse_policy(document(client="203.0.113"))
    with pytest.raises(ValueError):
        plan_terms(parse_policy(document(record=[term("+", "ip4", "198.51.100.0/33"), term("-", "all")])))

    ip6 = document(client="2001:db8::7", record=[term("+", "ip6", "2001:db8::7/128"), term("-", "all")])
    kept = plan_terms(parse_policy(ip6))
    assert kept["family"] == "ip6" and kept["stages"] == list(STAGES[:2])


def test_lookup_and_void_budgets():
    ten = flood(10)
    planned = plan_terms(parse_policy(ten))
    assert planned["lookups"] == 10
    assert run_policy(ten, "relaxed")["state"] == "evaluated"

    out = run_policy(flood(11), "relaxed")
    assert out["stage"] == "budget" and out["stages"] == list(STAGES[:2])

    two = document(
        record=[
            term("+", "exists", "nx.example.net"),
            term("+", "exists", "empty.example.net"),
            term("-", "all"),
        ],
        resolver={
            "nx.example.net": entry("nxdomain", [], "none"),
            "empty.example.net": entry("empty", [], "none"),
        },
    )
    assert expanded(two)["voids"] == 2

    three = document(
        record=[
            term("+", "exists", "nx.example.net"),
            term("+", "exists", "empty.example.net"),
            term("+", "exists", "empty2.example.net"),
            term("-", "all"),
        ],
        resolver={
            "nx.example.net": entry("nxdomain", [], "none"),
            "empty.example.net": entry("empty", [], "none"),
            "empty2.example.net": entry("empty", [], "none"),
        },
    )
    out = run_policy(three, "relaxed")
    assert out["stage"] == "expand" and out["stages"] == list(STAGES[:3])


def test_term_matching_results():
    ip4 = document(record=[term("+", "ip4", "203.0.113.0/24"), term("-", "all")])
    assert run_policy(ip4, "relaxed")["result"] == "pass"

    rejected = run_policy(document(record=[term("-", "all")]), "relaxed")
    assert rejected["result"] == "fail" and rejected["matched"] == "all:"

    neutral = run_policy(document(record=[term("?", "all")]), "relaxed")
    assert neutral["result"] == "neutral"

    skipped = document(
        record=[term("+", "include", "spf.example.net"), term("-", "all")],
        resolver={"spf.example.net": entry("ok", [], "none")},
    )
    out = run_policy(skipped, "relaxed")
    assert out["result"] == "fail" and out["matched"] == "all:"

    hit = document(
        record=[term("+", "include", "spf.example.net"), term("-", "all")],
        resolver={"spf.example.net": entry("ok", [], "pass")},
    )
    assert run_policy(hit, "relaxed")["matched"] == "include:spf.example.net"


def test_policy_and_verdict_paths():
    bare = document(record=[term("+", "a", "mail.example.com")])
    with pytest.raises(ValueError):
        judge_policy(expanded(bare), "strict")
    loose = run_policy(bare, "relaxed")
    assert loose["state"] == "evaluated" and loose["weak"] is False
    assert loose["stages"] == list(STAGES)

    legacy = document(
        record=[term("~", "ptr", "mail.example.com"), term("-", "all")],
        resolver={"mail.example.com": entry("ok", ["203.0.113.7"])},
    )
    judged = run_policy(legacy, "relaxed")
    assert judged["weak"] is True and judged["result"] == "softfail"

    out = run_policy(document(record=[term("x", "all")]), "relaxed")
    assert out["stage"] == "record" and out["stages"] == ["record"]
    assert out["result"] == "" and out["matched"] == ""

    out = run_policy(flood(11), "strict")
    assert out["stage"] == "budget"

    good = run_policy(document(), "strict")
    assert good["state"] == "evaluated" and good["result"] == "pass"
    assert good["matched"] == "a:mail.example.com"
    assert good["lookups"] == 1