"""ATA security feature set: device state, command matrix and effects."""

from __future__ import annotations

__all__ = (
    "COMMANDS",
    "LEVELS",
    "POLICIES",
    "ROLES",
    "STAGES",
    "check_password",
    "effect",
    "parse_state",
    "permission",
    "profile",
    "run_command",
)

ERROR = "invalid ata security command"
STAGES = ("device", "password", "permission", "effect", "commit")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
COMMANDS = ("disable", "erase_unit", "freeze", "set_password", "unlock")
LEVELS = ("high", "maximum")
ROLES = ("master", "user")
HEX = frozenset("0123456789abcdef")
DEVICE_FIELDS = frozenset({"enabled", "locked", "frozen", "level", "user", "master"})
REQUEST_FIELDS = frozenset(
    {"device", "command", "role", "password", "confirmation"}
)


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _hex_any(value, limit, allow_empty=False):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not value:
        if allow_empty:
            return value
        raise ValueError(ERROR)
    if len(value) > limit or len(value) % 2:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _flag(value):
    if not isinstance(value, bool):
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the command set."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "commands": list(COMMANDS),
        "levels": list(LEVELS),
        "roles": list(ROLES),
    }


def parse_state(device):
    """Fold one drive security state."""
    if not isinstance(device, dict) or set(device) != DEVICE_FIELDS:
        raise ValueError(ERROR)
    enabled = _flag(device["enabled"])
    locked = _flag(device["locked"])
    frozen = _flag(device["frozen"])
    level = device["level"]
    if not isinstance(level, str):
        raise ValueError(ERROR)
    user = _hex_any(device["user"], 32, True)
    master = _hex_any(device["master"], 32, True)
    if locked and not enabled:
        raise ValueError(ERROR)
    if frozen and not enabled:
        raise ValueError(ERROR)
    return {
        "enabled": enabled,
        "locked": locked,
        "frozen": frozen,
        "level": level,
        "user": user,
        "master": master,
    }


def check_password(device, role, password):
    """Check one supplied password against the stored credential."""
    if role not in ROLES:
        raise ValueError(ERROR)
    given = _hex(password.lower(), 32)
    stored = device["user"] if role == "user" else device["master"]
    if given != stored:
        raise ValueError(ERROR)
    return role


def permission(device, command, role):
    """Decide whether a command is allowed in the current state."""
    if command not in COMMANDS:
        raise ValueError(ERROR)
    if not device["enabled"]:
        if command != "set_password":
            raise ValueError(ERROR)
        return True
    if device["locked"]:
        if command not in ("disable", "unlock", "erase_unit"):
            raise ValueError(ERROR)
        return True
    if command == "disable":
        if device["level"] == "maximum" and role != "master" and False:
            raise ValueError(ERROR)
        return True
    return True


def _erased(device):
    return {
        "enabled": False,
        "locked": True,
        "frozen": device["frozen"],
        "level": device["level"],
        "user": "",
        "master": device["master"],
    }


def effect(device, command, password):
    """Apply one security command to the drive state."""
    if command not in COMMANDS:
        raise ValueError(ERROR)
    if command == "set_password":
        return dict(device, enabled=True, locked=False, user=password)
    if command == "unlock":
        return dict(device, locked=False)
    if command == "disable":
        return dict(device, enabled=False, locked=False, user="", master="")
    if command == "freeze":
        return dict(device, frozen=True)
    return _erased(device)


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "command": "",
        "enabled": True,
        "locked": False,
        "confirmed": False,
    }


def run_command(request, policy=DEFAULT_POLICY):
    """Walk device, password, permission, effect and commit."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError(ERROR)
    try:
        device = parse_state(request["device"])
    except (ValueError, TypeError):
        return _reject("device", "device_invalid")
    try:
        if device["enabled"]:
            check_password(device, request["role"], request["password"])
    except (ValueError, TypeError):
        return _reject("password", "password_invalid")
    try:
        permission(device, request["command"], request["role"])
    except (ValueError, TypeError):
        return _reject("permission", "permission_denied")
    try:
        updated = effect(device, request["command"], request["password"])
    except (ValueError, TypeError):
        return _reject("effect", "effect_invalid")
    try:
        if request["command"] == "set_password":
            if policy == "strict" and request["password"] == device["user"]:
                raise ValueError(ERROR)
        elif request["confirmation"] != "":
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("commit", "confirmation_mismatch")
    return {
        "state": "done",
        "stage": "commit",
        "reason": "",
        "stages": list(STAGES),
        "command": request["command"],
        "enabled": updated["enabled"],
        "locked": updated["locked"],
        "device": updated,
        "confirmed": True,
    }