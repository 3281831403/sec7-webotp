"""WebOTP: SMS message binding, one-time verification and lockout.

One verification walks four ordered stages: the SMS body and the relying-party
request are parsed, the message origin and code length are bound to the
request, a short-lived challenge is created, and the code is checked under a
three-attempt budget before the challenge is consumed.  Refusals never mutate
the state except for a failed attempt counter.
"""

from __future__ import annotations

import hashlib
import hmac

MIN_CODE = 4
MAX_CODE = 8
MAX_ATTEMPTS = 3
CHALLENGE_TTL = 300
MAX_TTL = 600
STATUSES = ("pending", "verified", "expired", "locked")
REQUEST_PARAMS = ("len", "ttl")


def _valid_host(host):
    if not host or len(host) > 253:
        return False
    for label in host.split("."):
        if not label or len(label) > 63:
            return False
        if any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789-" for ch in label):
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
    return True


def _origin_host(value):
    if not isinstance(value, str):
        raise ValueError("invalid origin")
    scheme, sep, rest = value.strip().partition("://")
    if not sep or scheme.lower() != "https" or not rest:
        raise ValueError("invalid origin")
    if "?" in rest or "#" in rest:
        raise ValueError("invalid origin")
    authority = rest.split("/", 1)[0]
    if "@" in authority:
        raise ValueError("invalid origin")
    host, colon, port = authority.partition(":")
    host = host.strip(".").lower()
    if not _valid_host(host):
        raise ValueError("invalid origin")
    if colon and not (port.isascii() and port.isdigit() and 0 < int(port) < 65536):
        raise ValueError("invalid origin")
    return host


def parse_message(raw):
    """Parse ``... @host #123456`` into an origin/code pair."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid message")
    host = ""
    codes = []
    for token in raw.split():
        if token.startswith("@"):
            host = token[1:].lower().rstrip(".")
        elif token.startswith("#"):
            codes.append(token[1:])
    if not host or not codes:
        raise ValueError("invalid message")
    if not _valid_host(host):
        raise ValueError("invalid message")
    warnings = []
    if len(codes) > 1:
        warnings.append("multiple-codes")
    code = codes[0]
    if not (code.isascii() and code.isdigit()) or not MIN_CODE <= len(code) <= MAX_CODE:
        raise ValueError("invalid message")
    return {"origin": host, "code": code, "warnings": sorted(set(warnings))}


def parse_request(raw):
    """Parse ``<https origin>|len=<4..8>|ttl=<1..600>``."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid request")
    parts = raw.split("|")
    if len(parts) < 2:
        raise ValueError("invalid request")
    origin = _origin_host(parts[0])
    seen = {}
    warnings = []
    for part in parts[1:]:
        part = part.strip()
        if not part:
            continue
        field, sep, value = part.partition("=")
        field = field.strip().lower()
        if not sep or not field:
            raise ValueError("invalid request")
        if field not in REQUEST_PARAMS:
            warnings.append("unknown:" + field)
            continue
        if field in seen:
            warnings.append("duplicate:" + field)
            continue
        seen[field] = value.strip()
    if "len" not in seen:
        raise ValueError("invalid request")
    text = seen["len"]
    if not (text.isascii() and text.isdigit() and MIN_CODE <= int(text) <= MAX_CODE):
        raise ValueError("invalid request")
    length = int(text)
    ttl = CHALLENGE_TTL
    if "ttl" in seen:
        text = seen["ttl"]
        if text.isascii() and text.isdigit() and 1 <= int(text) <= MAX_TTL:
            ttl = int(text)
        else:
            warnings.append("ttl-invalid")
    return {"origin": origin, "length": length, "ttl": ttl, "warnings": sorted(set(warnings))}


def _is_stale(deadline, now):
    return now > deadline


def _check_state(state):
    if not isinstance(state, dict) or not isinstance(state.get("challenges"), dict):
        raise ValueError("invalid state")
    for challenge in state["challenges"].values():
        if not isinstance(challenge, dict) or challenge.get("status") not in STATUSES:
            raise ValueError("invalid state")


def _copy(state):
    return {"challenges": {key: dict(value) for key, value in state["challenges"].items()}}


def bind(state, message, request, now):
    """Bind one SMS message to one relying-party request."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    parsed_message = parse_message(message) if isinstance(message, str) else dict(message)
    parsed_request = parse_request(request) if isinstance(request, str) else dict(request)
    if parsed_message["origin"] != parsed_request["origin"]:
        return {"state": _copy(state), "codes": ["origin-mismatch"], "token": ""}
    if len(parsed_message["code"]) != parsed_request["length"]:
        return {"state": _copy(state), "codes": ["length-mismatch"], "token": ""}
    waiting = [
        row
        for row in state["challenges"].values()
        if row["origin"] == parsed_request["origin"] and row["status"] == "pending"
    ]
    if len(waiting) >= 3:
        return {"state": _copy(state), "codes": ["too-many-challenges"], "token": ""}
    digest = hashlib.sha256(
        (
            parsed_request["origin"]
            + "|"
            + parsed_message["code"]
            + "|"
            + str(now)
        ).encode("utf-8")
    ).hexdigest()
    token_id = digest[:16]
    new = _copy(state)
    new["challenges"][token_id] = {
        "origin": parsed_request["origin"],
        "code": parsed_message["code"],
        "status": "pending",
        "expires_at": now + parsed_request["ttl"],
        "attempts": 0,
    }
    return {"state": new, "codes": [], "token": token_id}


def verify(state, token_id, code, now):
    """Check one submitted code against the challenge budget."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    challenge = state["challenges"].get(token_id)
    if challenge is None:
        return {"state": _copy(state), "codes": ["unknown-challenge"]}
    if challenge["status"] == "verified":
        return {"state": _copy(state), "codes": ["already-verified"]}
    if challenge["status"] == "locked":
        return {"state": _copy(state), "codes": ["too-many-attempts"]}
    if challenge["status"] == "expired" or challenge["expires_at"] < now:
        new = _copy(state)
        new["challenges"][token_id]["status"] = "expired"
        return {"state": new, "codes": ["challenge-expired"]}
    if hmac.compare_digest(str(code), challenge["code"]):
        new = _copy(state)
        new["challenges"][token_id]["status"] = "verified"
        return {"state": new, "codes": []}
    new = _copy(state)
    entry = new["challenges"][token_id]
    entry["attempts"] += 1
    if entry["attempts"] >= MAX_ATTEMPTS:
        entry["status"] = "locked"
        return {"state": new, "codes": ["invalid-code", "too-many-attempts"]}
    return {"state": new, "codes": ["invalid-code"]}


def advance(state, now):
    """Expire pending challenges past their deadline; repeats are inert."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    new = _copy(state)
    expired = []
    for token_id in sorted(new["challenges"]):
        challenge = new["challenges"][token_id]
        if challenge["status"] == "pending" and _is_stale(challenge["expires_at"], now):
            challenge["status"] = "expired"
            expired.append(token_id)
    return {"state": new, "expired": tuple(expired)}


def summary(state):
    """Count challenges by status and total failed attempts."""
    _check_state(state)
    by_status = {name: 0 for name in STATUSES}
    attempts = 0
    for challenge in state["challenges"].values():
        by_status[challenge["status"]] += 1
        attempts += challenge["attempts"]
    return {"challenges": sum(by_status.values()), "by_status": by_status, "attempts": attempts}