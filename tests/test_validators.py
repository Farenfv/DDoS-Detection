"""Validation helpers."""

import pytest

from ddos_detection.utils.validators import (
    ValidationError,
    is_ip_address,
    normalize_ip,
    parse_duration,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("192.168.1.1", "192.168.1.1"),
        (" 8.8.8.8 ", "8.8.8.8"),
        ("::1", "::1"),
        ("2001:db8::1%eth0", "2001:db8::1"),
        ("0000:0000::1", "::1"),
    ],
)
def test_normalize_ip_valid(value, expected):
    assert normalize_ip(value) == expected


@pytest.mark.parametrize(
    "value", [None, 42, "", "999.1.1.1", "example.com", "1.2.3.4/24", "x" * 100]
)
def test_normalize_ip_invalid(value):
    with pytest.raises(ValidationError):
        normalize_ip(value)


@pytest.mark.parametrize("value", ["1.2.3.4", "::1", "fe80::1"])
def test_is_ip_address_true(value):
    assert is_ip_address(value)


@pytest.mark.parametrize("value", ["nope", "", None, 5])
def test_is_ip_address_false(value):
    assert not is_ip_address(value)


def test_parse_duration_defaults():
    assert parse_duration(None, default=30) == 30
    assert parse_duration("", default=30) == 30
    assert parse_duration("0") is None  # 0 means "no expiry"


def test_parse_duration_values():
    assert parse_duration("45") == 45
    assert parse_duration(120) == 120
    assert parse_duration(12.0) == 12


@pytest.mark.parametrize("value", ["-5", "abc", 1e12, True, []])
def test_parse_duration_invalid(value):
    with pytest.raises(ValidationError):
        parse_duration(value)
