"""Public smoke tests for the ATA security exercise."""

from __future__ import annotations

import hashlib

import pytest

from atasec import (
    STAGES,
    parse_state,
    profile,
    run_command,
)

USER = hashlib.sha256(b"ata-user").hexdigest()[:32]
MASTER = hashlib.sha256(b"ata-master").hexdigest()[:32]
NEW = hashlib.sha256(b"ata-new").hexdigest()[:32]


def device(enabled=True, locked=True, frozen=False, level="high", user=USER, master=MASTER):
    return {
        "enabled": enabled,
        "locked": locked,
        "frozen": frozen,
        "level": level,
        "user": user,
        "master": master,
    }


def request(command="unlock", role="user", password=USER, confirmation="", **kwargs):
    return {
        "device": device(**kwargs),
        "command": command,
        "role": role,
        "password": password,
        "confirmation": confirmation,
    }


def test_profile_and_state_fields():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["commands"] == ["disable", "erase_unit", "freeze", "set_password", "unlock"]
    folded = parse_state(device())
    assert folded["enabled"] is True and folded["locked"] is True
    assert folded["level"] == "high"
    with pytest.raises(ValueError):
        parse_state(device(level="low"))
    with pytest.raises(ValueError):
        parse_state(device(user="0" * 32))
    with pytest.raises(ValueError):
        parse_state(device(enabled=False))
    with pytest.raises(ValueError):
        parse_state(dict(device(), extra=1))


def test_password_must_match_exactly():
    assert run_command(request())["state"] == "done"
    wrong = request(password=MASTER)
    assert run_command(wrong)["stage"] == "password"
    upper = request(password=USER.upper())
    assert run_command(upper)["stage"] == "password"


def test_frozen_and_locked_matrix():
    frozen = request(frozen=True)
    out = run_command(frozen)
    assert out["stage"] == "permission" and out["state"] == "rejected"
    locked_disable = request(command="disable")
    assert run_command(locked_disable)["stage"] == "permission"
    unlocked_disable = request(command="disable", locked=False)
    assert run_command(unlocked_disable)["state"] == "done"


def test_erase_clears_the_drive():
    payload = request(command="erase_unit", locked=False)
    out = run_command(payload)
    assert out["state"] == "done" and out["enabled"] is False
    assert out["locked"] is False
    assert out["device"]["user"] == "" and out["device"]["master"] == ""
    maximum = request(command="disable", locked=False, level="maximum")
    assert run_command(maximum)["stage"] == "permission"


def test_set_password_needs_confirmation():
    off = dict(enabled=False, locked=False, user="", master="")
    payload = request(
        command="set_password",
        role="user",
        password=NEW,
        confirmation=USER,
        **off,
    )
    out = run_command(payload)
    assert out["stage"] == "commit" and out["confirmed"] is False
    assert out["enabled"] is False
    fresh = request(
        command="set_password",
        role="user",
        password=NEW,
        confirmation=NEW,
        enabled=False,
        locked=False,
        user="",
        master="",
    )
    out = run_command(fresh)
    assert out["state"] == "done" and out["device"]["user"] == NEW
    assert out["stages"] == list(STAGES)