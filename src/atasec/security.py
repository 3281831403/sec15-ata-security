"""ATA security feature set: device state, command matrix and effects.

Every request is executed through five stages in fixed order:

    device -> password -> permission -> effect -> commit

A failure stops the pipeline and returns a rejection envelope whose summary
fields are cleared (``command == ""`` and ``enabled``/``locked``/
``confirmed`` are all false).  The request and the device mapping passed by
the caller are never mutated; the pipeline is pure, so repeating the same
request yields an equal result.
"""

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
PASSWORD_LENGTH = 32
ZERO_PASSWORD = "0" * PASSWORD_LENGTH
DEVICE_FIELDS = frozenset({"enabled", "locked", "frozen", "level", "user", "master"})
REQUEST_FIELDS = frozenset(
    {"device", "command", "role", "password", "confirmation"}
)


def _flag(value):
    """A security flag must be a real ``bool`` (not ``0``/``1``)."""
    if not isinstance(value, bool):
        raise ValueError(ERROR)
    return value


def _password(value, *, allow_empty):
    """Validate one stored/requested password.

    Passwords are exactly 32 lowercase hexadecimal characters.  The master
    password may be empty to mean "not set"; the user password may only be
    empty on a disabled drive, which the state invariant checks separately.
    """
    if not isinstance(value, str):
        raise ValueError(ERROR)
    if value == "":
        if allow_empty:
            return value
        raise ValueError(ERROR)
    if len(value) != PASSWORD_LENGTH or any(char not in HEX for char in value):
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
    """Validate and fold one drive security state.

    The returned mapping is a fresh dict with exactly the six state fields.
    """
    if not isinstance(device, dict) or set(device) != DEVICE_FIELDS:
        raise ValueError(ERROR)
    enabled = _flag(device["enabled"])
    locked = _flag(device["locked"])
    frozen = _flag(device["frozen"])
    level = device["level"]
    if level not in LEVELS:
        raise ValueError(ERROR)
    user = _password(device["user"], allow_empty=True)
    master = _password(device["master"], allow_empty=True)
    # An enabled drive must carry a usable user credential.
    if enabled and (user == "" or user == ZERO_PASSWORD):
        raise ValueError(ERROR)
    # Lock and freeze are only meaningful on an enabled drive.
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
    """Compare a supplied password with the stored credential for ``role``.

    Comparison is character by character and case sensitive: an uppercase
    variant of a lowercase-hex password fails.  No normalization is applied.
    """
    if role not in ROLES:
        raise ValueError(ERROR)
    if not isinstance(password, str):
        raise ValueError(ERROR)
    stored = device["user"] if role == "user" else device["master"]
    # An unset master password (empty) is no credential and can never match.
    if not stored:
        raise ValueError(ERROR)
    if len(password) != len(stored):
        raise ValueError(ERROR)
    for given_char, stored_char in zip(password, stored):
        if given_char != stored_char:
            raise ValueError(ERROR)
    return role


def permission(device, command, role):
    """Decide whether ``command`` with ``role`` is allowed in the state."""
    if command not in COMMANDS:
        raise ValueError(ERROR)
    if role not in ROLES:
        raise ValueError(ERROR)
    if not device["enabled"]:
        # An unprovisioned (disabled) drive only accepts set_password; the
        # supplied password is the new credential and no old one is checked.
        if command != "set_password":
            raise ValueError(ERROR)
        return True
    # A frozen drive rejects every security command.
    if device["frozen"]:
        raise ValueError(ERROR)
    # A locked drive only accepts unlock and erase_unit; in particular
    # disable must not be possible while the drive is locked.
    if device["locked"]:
        if command not in ("unlock", "erase_unit"):
            raise ValueError(ERROR)
        return True
    # Unlocked, enabled and not frozen: every command is available, except
    # disabling a maximum-security drive requires the master identity.
    if command == "disable" and device["level"] == "maximum" and role != "master":
        raise ValueError(ERROR)
    return True


def effect(device, command, password):
    """Compute the prospective state after applying one command.

    The input mapping is never mutated; a fresh mapping is returned.
    """
    if command not in COMMANDS:
        raise ValueError(ERROR)
    if command == "set_password":
        # Provision (or replace) the user credential: enabling also clears
        # the lock and stores the new password.
        return dict(device, enabled=True, locked=False, user=password)
    if command == "unlock":
        # Unlock clears only the lock flag.
        return dict(device, locked=False)
    if command == "disable":
        # Turn the security feature off and wipe both credentials.
        return dict(device, enabled=False, locked=False, user="", master="")
    if command == "freeze":
        # Freeze sets the freeze flag and leaves everything else untouched.
        return dict(device, frozen=True)
    # erase_unit: clear enable/lock and wipe both passwords.  The security
    # level and the freeze flag are intentionally preserved.
    return dict(device, enabled=False, locked=False, user="", master="")


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "command": "",
        "enabled": False,
        "locked": False,
        "confirmed": False,
    }


def run_command(request, policy=DEFAULT_POLICY):
    """Walk device, password, permission, effect and commit.

    Returns a done envelope with the resulting state on success, or a
    rejected envelope naming the stage that stopped the pipeline.  The
    caller's ``request`` and ``request["device"]`` mappings are never
    modified.
    """
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError(ERROR)

    # Stage 1 — device: validate the drive state before anything else.
    try:
        device = parse_state(request["device"])
    except (ValueError, TypeError):
        return _reject("device", "device_invalid")

    # Stage 2 — password: character-by-character, case-sensitive check.
    # Disabled drives skip the old-credential check; set_password carries
    # the new password directly.
    try:
        if device["enabled"]:
            check_password(device, request["role"], request["password"])
    except (ValueError, TypeError):
        return _reject("password", "password_invalid")

    # Stage 3 — permission: state/command/identity matrix.
    try:
        permission(device, request["command"], request["role"])
    except (ValueError, TypeError):
        return _reject("permission", "permission_denied")

    # Stage 4 — effect: compute the prospective new state (pure).
    try:
        updated = effect(device, request["command"], request["password"])
    except (ValueError, TypeError):
        return _reject("effect", "effect_invalid")

    # Stage 5 — commit: confirmation and password-reuse policy.
    try:
        if request["command"] == "set_password":
            # The confirmation must repeat the new password exactly.
            if request["confirmation"] != request["password"]:
                raise ValueError(ERROR)
            # Strict policy forbids reusing the previous user password.
            if policy == "strict" and request["password"] == device["user"]:
                raise ValueError(ERROR)
        elif request["confirmation"] != "":
            # Every other command carries no confirmation value.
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
