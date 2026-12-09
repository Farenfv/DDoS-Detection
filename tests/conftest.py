"""Shared fixtures."""

import pytest

from ddos_detection.config import Config
from ddos_detection.core.service import DetectionService


@pytest.fixture()
def config():
    """Small, fast configuration used by most tests."""
    return Config(
        time_window=1,
        history_window=60,
        rate_threshold=10.0,
        global_rate_threshold=50.0,
        global_source_threshold=5,
        alert_cooldown=60,
        log_to_file=False,
        enable_prometheus=False,
        ml_enabled=False,
    )


@pytest.fixture()
def service(config):
    """Detection service without a monitor; tests drive it directly."""
    service = DetectionService(config)
    service.tracker.add_local_network("192.168.1.50")
    return service


@pytest.fixture()
def app_and_socketio(config, service):
    from ddos_detection.web.app import create_app

    return create_app(config, service=service, start_service=False)


@pytest.fixture()
def app(app_and_socketio):
    return app_and_socketio[0]


@pytest.fixture()
def socketio(app_and_socketio):
    return app_and_socketio[1]


@pytest.fixture()
def client(app):
    return app.test_client()
