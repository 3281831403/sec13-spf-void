"""SPF evaluation: mechanism planning, lookup budgets, void lookups and policy."""

from __future__ import annotations

import hashlib
import json

ERROR = "spf refused"
STAGES = ("record", "budget", "expand", "policy", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
MECHS = ("all", "include", "a", "mx", "ip4", "ip6", "exists", "ptr")
LOOKUP_MECHS = ("include", "a", "mx", "exists", "ptr")
ADDRESS_MECHS = ("a", "mx", "exists", "ptr")
QUALIFIERS = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}
STATUSES = ("ok", "nxdomain", "empty")
INCLUDE_RESULTS = ("pass", "none")
MAX_LOOKUPS = 10
MAX_VOID = 2
MAX_TERMS = 12


def _text(value, limit, allow_empty=False):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not value and not allow_empty:
        raise ValueError(ERROR)
    if len(value) > limit:
        raise ValueError(ERROR)
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _ip4(value):
    parts = value.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    total = 0
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part[0] == "0"):
            raise ValueError(ERROR)
        number = int(part)
        if not 0 <= number <= 255:
            raise ValueError(ERROR)
        total = total * 256 + number
    return total


def _ip6(value):
    text = value if isinstance(value, str) else ""
    if not text:
        raise ValueError(ERROR)
    if "::" in text:
        if text.count("::") != 1:
            raise ValueError(ERROR)
        left, _, right = text.partition("::")
        left_groups = left.split(":") if left else []
        right_groups = right.split(":") if right else []
        if len(left_groups) + len(right_groups) > 7:
            raise ValueError(ERROR)
        groups = (
            left_groups
            + ["0"] * (8 - len(left_groups) - len(right_groups))
            + right_groups
        )
    else:
        groups = text.split(":")
        if len(groups) != 8:
            raise ValueError(ERROR)
    total = 0
    for group in groups:
        if not group or len(group) > 4:
            raise ValueError(ERROR)
        if any(char not in "0123456789abcdefABCDEF" for char in group):
            raise ValueError(ERROR)
        number = int(group, 16)
        if not 0 <= number <= 0xFFFF:
            raise ValueError(ERROR)
        total = (total << 16) | number
    return total


def _cidr_contains(address, target, prefix, bits):
    """True when ``address`` lies inside the ``target/prefix`` network."""
    mask = ((1 << prefix) - 1) << (bits - prefix)
    return (address & mask) == (target & mask)


def _address(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    if "." in value:
        return ("ip4", _ip4(value))
    return ("ip6", _ip6(value))


def canonical_policy(raw):
    """Serialize an SPF input into the bytes a mirror compares."""
    return json.dumps(
        raw, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def digest_of(raw):
    """Derive the lowercase hexadecimal digest of an SPF input."""
    return hashlib.sha256(canonical_policy(raw)).hexdigest()


def profile(policy=DEFAULT_POLICY):
    """Report the SPF vocabulary and the lookup budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "mechs": list(MECHS),
        "qualifiers": sorted(QUALIFIERS),
        "lookup_mechs": list(LOOKUP_MECHS),
        "max_lookups": MAX_LOOKUPS,
        "max_void": MAX_VOID,
        "max_terms": MAX_TERMS,
        "stages": list(STAGES),
    }


def parse_policy(raw):
    """Validate the envelope, the client address and the term list."""
    if not isinstance(raw, dict) or set(raw) != {"domain", "record", "resolver", "client_ip"}:
        raise ValueError(ERROR)
    domain = _text(raw["domain"], 64)
    if domain.count(".") < 1 or domain != domain.lower():
        raise ValueError(ERROR)
    family, address = _address(raw["client_ip"])
    record = raw["record"]
    if not isinstance(record, list) or not 1 <= len(record) <= MAX_TERMS:
        raise ValueError(ERROR)
    terms = []
    for item in record:
        if not isinstance(item, dict) or set(item) != {"q", "mech", "value"}:
            raise ValueError(ERROR)
        qualifier = _text(item["q"], 1)
        if qualifier not in QUALIFIERS:
            raise ValueError(ERROR)
        mech = _text(item["mech"], 8)
        if mech not in MECHS:
            raise ValueError(ERROR)
        value = _text(item["value"], 64, allow_empty=mech == "all")
        if mech == "all" and value:
            raise ValueError(ERROR)
        if mech != "all" and not value:
            raise ValueError(ERROR)
        terms.append({"q": qualifier, "mech": mech, "value": value})
    seen_all = 0
    for index, term in enumerate(terms):
        if term["mech"] == "all":
            seen_all += 1
            if index != len(terms) - 1:
                raise ValueError(ERROR)
    if seen_all > 1:
        raise ValueError(ERROR)
    resolver = raw["resolver"]
    if not isinstance(resolver, dict):
        raise ValueError(ERROR)
    for name, entry in resolver.items():
        _text(name, 64)
        if not isinstance(entry, dict) or set(entry) != {"status", "addresses", "result"}:
            raise ValueError(ERROR)
        if entry["status"] not in STATUSES:
            raise ValueError(ERROR)
        if not isinstance(entry["addresses"], list) or len(entry["addresses"]) > 8:
            raise ValueError(ERROR)
        for item in entry["addresses"]:
            _address(item)
        if entry["result"] not in INCLUDE_RESULTS:
            raise ValueError(ERROR)
    return {
        "state": "record",
        "stage": "record",
        "stages": list(STAGES[:1]),
        "domain": domain,
        "family": family,
        "client": address,
        "terms": terms,
        "resolver": resolver,
        "source": raw,
        "lookups": 0,
        "voids": 0,
        "matched": "",
        "result": "",
        "weak": False,
        "policy": DEFAULT_POLICY,
    }


def plan_terms(state):
    """Check the static lookup budget and the address term syntax."""
    if state.get("state") != "record":
        return state
    lookups = 0
    for term in state["terms"]:
        if term["mech"] in LOOKUP_MECHS:
            lookups += 1
        if term["mech"] == "ip4":
            _check_cidr(term["value"], 32)
        if term["mech"] == "ip6":
            _check_cidr(term["value"], 128)
    if lookups > MAX_LOOKUPS:
        raise ValueError(ERROR)
    out = dict(state)
    out["lookups"] = lookups
    out["state"] = "budget"
    out["stage"] = "budget"
    out["stages"] = list(STAGES[:2])
    return out


def _check_cidr(value, bits):
    if not isinstance(value, str) or "/" not in value:
        raise ValueError(ERROR)
    body, _, length = value.partition("/")
    if not length.isdigit():
        raise ValueError(ERROR)
    prefix = int(length)
    if not 0 <= prefix <= bits:
        raise ValueError(ERROR)
    if bits == 32:
        _ip4(body)
    else:
        _ip6(body)
    return body, prefix


def expand_terms(state):
    """Walk the terms, count lookups and void answers, and match."""
    if state.get("state") != "budget":
        return state
    lookups = 0
    voids = 0
    for term in state["terms"]:
        mech = term["mech"]
        if mech in LOOKUP_MECHS:
            lookups += 1
            if lookups > MAX_LOOKUPS:
                raise ValueError(ERROR)
        if mech == "ip4":
            if state["family"] == "ip4":
                body, prefix = _check_cidr(term["value"], 32)
                target = _ip4(body)
                if _cidr_contains(state["client"], target, prefix, 32):
                    return _match(state, term, lookups, voids)
            continue
        if mech == "ip6":
            if state["family"] == "ip6":
                body, prefix = _check_cidr(term["value"], 128)
                target = _ip6(body)
                if _cidr_contains(state["client"], target, prefix, 128):
                    return _match(state, term, lookups, voids)
            continue
        if mech == "all":
            return _match(state, term, lookups, voids)
        entry = state["resolver"].get(term["value"])
        if not isinstance(entry, dict):
            raise ValueError(ERROR)
        if entry["status"] in ("nxdomain", "empty"):
            voids += 1
            if voids > MAX_VOID:
                raise ValueError(ERROR)
        if mech == "include":
            if entry["status"] == "ok" and entry["result"] == "pass":
                return _match(state, term, lookups, voids)
            continue
        if mech == "exists" or mech == "ptr":
            if entry["status"] == "ok" and entry["addresses"]:
                return _match(state, term, lookups, voids)
            continue
        if entry["status"] == "ok" and state["source"]["client_ip"] in entry["addresses"]:
            return _match(state, term, lookups, voids)
    out = dict(state)
    out["lookups"] = lookups
    out["voids"] = voids
    out["matched"] = "none"
    out["result"] = "neutral"
    out["state"] = "expanded"
    out["stage"] = "expand"
    out["stages"] = list(STAGES[:3])
    return out


def _match(state, term, lookups, voids):
    out = dict(state)
    out["lookups"] = lookups
    out["voids"] = voids
    out["matched"] = "%s:%s" % (term["mech"], term["value"])
    out["result"] = QUALIFIERS[term["q"]]
    out["state"] = "expanded"
    out["stage"] = "expand"
    out["stages"] = list(STAGES[:3])
    return out


def judge_policy(state, policy=DEFAULT_POLICY):
    """Judge the explicit all term and the legacy mechanisms."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "expanded":
        return state
    mechs = [term["mech"] for term in state["terms"]]
    if policy == "strict" and (not mechs or mechs[-1] != "all"):
        raise ValueError(ERROR)
    weak = "ptr" in mechs or any(term["q"] == "?" for term in state["terms"])
    out = dict(state)
    out["weak"] = weak
    out["policy"] = policy
    out["state"] = "judged"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:4])
    return out


def _refuse(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "domain": "",
        "result": "",
        "matched": "",
        "lookups": 0,
        "voids": 0,
        "weak": False,
    }


def run_policy(raw, policy=DEFAULT_POLICY):
    """Walk record, budget, expand, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_policy(raw)
    except ValueError:
        return _refuse("record", "record_malformed")
    try:
        planned = plan_terms(parsed)
    except ValueError:
        return _refuse("budget", "lookup_limit")
    try:
        expanded = expand_terms(planned)
    except ValueError:
        return _refuse("expand", "term_refused")
    try:
        judged = judge_policy(expanded, policy)
    except ValueError:
        return _refuse("policy", "policy_denied")
    return {
        "state": "evaluated",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "domain": judged["domain"],
        "result": judged["result"],
        "matched": judged["matched"],
        "lookups": judged["lookups"],
        "voids": judged["voids"],
        "weak": judged["weak"],
        "policy": policy,
    }