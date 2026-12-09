"""Validation helpers for user-supplied values."""

from __future__ import annotations

import ipaddress

MAX_DURATION_SECONDS = 365 * 24 * 3600


class ValidationError(ValueError):
    """Raised when a user-supplied value is invalid."""


def normalize_ip(value: object) -> str:
    """Return the canonical form of an IP address.

    IPv6 zone identifiers (``fe80::1%eth0``) are removed.

    Raises:
        ValidationError: If ``value`` is not an IP address.
    """
    if not isinstance(value, str):
        raise ValidationError("IP address must be a string")
    text = value.strip().split("%", 1)[0]
    if not text or len(text) > 64:
        raise ValidationError(f"{value!r} is not a valid IP address")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise ValidationError(f"{value!r} is not a valid IP address") from None


def is_ip_address(value: object) -> bool:
    """Return True if ``value`` is a valid IP address."""
    try:
        normalize_ip(value)
    except ValidationError:
        return False
    return True


def parse_duration(value: object, default: int | None = None) -> int | None:
    """Parse a duration in seconds.

    Args:
        value: ``None`` or ``""`` to use ``default``, otherwise a number of
            seconds.  ``0`` means "no expiry".
        default: Value used when ``value`` is missing.

    Returns:
        The duration in seconds, or ``None`` for no expiry.

    Raises:
        ValidationError: If the value is not a non-negative number.
    """
    if value is None or value == "":
        seconds = default
    elif isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValidationError("Duration must be a number of seconds")
    else:
        try:
            seconds = int(value)
        except ValueError:
            raise ValidationError(f"Duration {value!r} is not a number of seconds") from None
    if seconds is None or seconds == 0:
        return None
    if seconds < 0 or seconds > MAX_DURATION_SECONDS:
        raise ValidationError(f"Duration must be between 0 and {MAX_DURATION_SECONDS} seconds")
    return seconds
