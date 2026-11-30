"""Public smoke tests for the WebOTP verification flow."""

from __future__ import annotations

import pytest

from wotp import advance, bind, parse_message, parse_request, summary, verify

MSG = "Your code is @shop.example #123456"
REQ = "https://shop.example|len=6"


def _state():
    return {"challenges": {}}


def _bound(now=1000):
    started = bind(_state(), MSG, REQ, now)
    return started["state"], started["token"]


def test_message_grammar_and_origin_folding() -> None:
    parsed = parse_message("Your code is @SHOP.Example #123456")
    assert parsed == {"origin": "shop.example", "code": "123456", "warnings": []}
    multi = parse_message("Codes @shop.example #123456 and #654321")
    assert multi["code"] == "123456"
    assert multi["warnings"] == ["multiple-codes"]
    with pytest.raises(ValueError):
        parse_message("Your code is @shop.example")
    with pytest.raises(ValueError):
        parse_message("Your code is #123456")
    with pytest.raises(ValueError):
        parse_message("Your code is @shop.example #123")


def test_request_grammar_and_ttl_default() -> None:
    request = parse_request("HTTPS://Shop.Example:443|len=6|ttl=120")
    assert request == {"origin": "shop.example", "length": 6, "ttl": 120, "warnings": []}
    slow = parse_request("https://shop.example|len=4|ttl=9999")
    assert slow["ttl"] == 300
    assert slow["warnings"] == ["ttl-invalid"]
    duplicate = parse_request("https://shop.example|len=4|len=6")
    assert duplicate["length"] == 4
    assert duplicate["warnings"] == ["duplicate:len"]
    with pytest.raises(ValueError):
        parse_request("https://shop.example|len=12")
    with pytest.raises(ValueError):
        parse_request("https://shop.example")


def test_bind_checks_origin_and_length() -> None:
    state = _state()
    wrong = bind(state, "Your code is @other.example #123456", REQ, 1000)
    assert wrong["codes"] == ["origin-mismatch"]
    assert wrong["state"] == state
    short = bind(state, "Your code is @shop.example #1234", REQ, 1000)
    assert short["codes"] == ["length-mismatch"]
    assert short["state"] == state
    started = bind(state, MSG, REQ, 1000)
    assert started["codes"] == []
    stored = started["state"]["challenges"][started["token"]]
    assert stored["status"] == "pending"
    assert stored["attempts"] == 0
    assert stored["expires_at"] == 1300


def test_verify_enforces_the_attempt_budget_and_reuse() -> None:
    state, token = _bound()
    first = verify(state, token, "000000", 1010)
    assert first["codes"] == ["invalid-code"]
    assert first["state"]["challenges"][token]["attempts"] == 1
    second = verify(first["state"], token, "000000", 1011)
    third = verify(second["state"], token, "000000", 1012)
    assert third["codes"] == ["invalid-code", "too-many-attempts"]
    assert third["state"]["challenges"][token]["status"] == "locked"
    assert verify(third["state"], token, "123456", 1013)["codes"] == ["too-many-attempts"]
    good = verify(state, token, "123456", 1010)
    assert good["codes"] == []
    assert good["state"]["challenges"][token]["status"] == "verified"
    assert verify(good["state"], token, "123456", 1011)["codes"] == ["already-verified"]
    assert verify(state, token, "123456", 1301)["codes"] == ["challenge-expired"]


def test_advance_and_summary_cover_the_expiry_boundary() -> None:
    state, token = _bound()
    assert verify(state, token, "123456", 1300)["codes"] == []
    assert advance(state, 1300)["expired"] == ()
    moved = advance(state, 1301)
    assert moved["expired"] == (token,)
    assert moved["state"]["challenges"][token]["status"] == "expired"
    assert advance(moved["state"], 1400)["expired"] == ()
    failed = verify(state, token, "000000", 1010)["state"]
    report = summary(failed)
    assert report["challenges"] == 1
    assert report["by_status"]["pending"] == 1
    assert report["attempts"] == 1
    assert summary(moved["state"]) == {
        "challenges": 1,
        "by_status": {"pending": 0, "verified": 0, "expired": 1, "locked": 0},
        "attempts": 0,
    }