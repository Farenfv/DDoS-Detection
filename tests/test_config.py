"""Configuration parsing and validation."""

from pathlib import Path

import pytest

from ddos_detection.config import _ENV_VARS, BASE_DIR, Config, ConfigError


def test_env_table_covers_all_fields():
    from dataclasses import fields

    field_names = {f.name.upper() for f in fields(Config)}
    assert field_names == set(_ENV_VARS), "Config fields and _ENV_VARS are out of sync"


def test_defaults():
    config = Config()
    assert config.web_port == 5000
    assert config.monitor_mode == "auto"
    assert config.time_window <= config.history_window
    assert config.secret_key
    assert config.log_file == BASE_DIR / "logs" / "ddos_detection.log"
    config.validate()


def test_from_env_parses_types():
    config = Config.from_env(
        {
            "WEB_PORT": "8080",
            "RATE_THRESHOLD": "55.5",
            "AUTO_BLOCK": "true",
            "IGNORE_PRIVATE_SOURCES": "no",
            "ALLOWED_HOSTS": "a.example, b.example",
            "LOCAL_ADDRESSES": "192.168.1.50, 10.0.0.0/24",
            "LOG_FILE": str(Path("logs") / "x.log"),
        }
    )
    assert config.web_port == 8080
    assert config.rate_threshold == 55.5
    assert config.auto_block is True
    assert config.ignore_private_sources is False
    assert config.allowed_hosts == ("a.example", "b.example")
    assert config.local_addresses == ("192.168.1.50", "10.0.0.0/24")
    assert isinstance(config.log_file, Path)


def test_from_env_ignores_empty_values():
    config = Config.from_env({"WEB_PORT": "", "LOG_LEVEL": "  "})
    assert config.web_port == 5000


def test_from_env_rejects_bad_values():
    with pytest.raises(ConfigError, match="WEB_PORT"):
        Config.from_env({"WEB_PORT": "abc"})
    with pytest.raises(ConfigError, match="AUTO_BLOCK"):
        Config.from_env({"AUTO_BLOCK": "maybe"})
    with pytest.raises(ConfigError, match="CORS_ORIGINS"):
        Config.from_env({"CORS_ORIGINS": "http://a, nota/origin"})


def test_validation_collects_all_errors():
    config = Config(web_port=0, rate_threshold=-1, monitor_mode="telepathy")
    with pytest.raises(ConfigError) as exc_info:
        config.validate()
    message = str(exc_info.value)
    assert "WEB_PORT" in message
    assert "RATE_THRESHOLD" in message
    assert "MONITOR_MODE" in message


def test_time_window_must_not_exceed_history():
    with pytest.raises(ConfigError, match="TIME_WINDOW"):
        Config(time_window=100, history_window=10).validate()


def test_demo_mode_is_valid():
    """Regression: 'demo' was missing from MONITOR_MODES, so --demo and
    MONITOR_MODE=demo (and the GUI's demo flag) all failed validation."""
    Config(monitor_mode="demo").validate()
    config = Config.from_env({"MONITOR_MODE": "demo"})
    assert config.monitor_mode == "demo"


def test_pcap_mode_requires_existing_file(tmp_path):
    missing = tmp_path / "missing.pcap"
    with pytest.raises(ConfigError, match="PCAP_FILE"):
        Config(monitor_mode="pcap", pcap_file=str(missing)).validate()
    capture = tmp_path / "real.pcap"
    capture.write_bytes(b"")
    Config(monitor_mode="pcap", pcap_file=str(capture)).validate()


def test_allowed_hosts_shape():
    with pytest.raises(ConfigError, match="ALLOWED_HOSTS"):
        Config(allowed_hosts=("http://evil",)).validate()
    Config(allowed_hosts=("myhost.example",)).validate()
