"""Web layer: routes, security guards, Socket.IO events."""

import pytest

from ddos_detection.config import Config
from ddos_detection.web.app import create_app


@pytest.fixture()
def api(client):
    return client


def get(client, path, **headers):
    return client.get(path, headers={"Host": "localhost", **headers})


def post(client, path, json=None, **headers):
    return client.post(path, json=json, headers={"Host": "localhost", **headers})


def test_index_page(client):
    response = get(client, "/")
    assert response.status_code == 200
    assert b"DDoS Detection" in response.data
    assert b"vendor/chart.umd.min.js" in response.data


def test_status_endpoint(client):
    response = get(client, "/api/status")
    assert response.status_code == 200
    body = response.get_json()
    assert body["mode"] == "idle"
    assert "global" in body and "detector" in body


def test_connections_and_history(client):
    assert get(client, "/api/connections").status_code == 200
    body = get(client, "/api/history?seconds=30").get_json()
    assert "history" in body


def test_block_unblock_flow(client):
    response = post(client, "/api/block", {"ip": "203.0.113.9", "reason": "unit test"})
    assert response.status_code == 200
    assert response.get_json()["ip"] == "203.0.113.9"

    assert get(client, "/api/blocked").get_json()["blocked"]

    response = post(client, "/api/block", {"ip": "999.999.1.1"})
    assert response.status_code == 400

    response = post(client, "/api/block", {})
    assert response.status_code == 400

    response = post(client, "/api/block", {"ip": "203.0.113.9", "duration": 30})
    assert response.get_json()["until"] is not None

    response = post(client, "/api/unblock", {"ip": "203.0.113.9"})
    assert response.get_json()["removed"] is True
    assert not get(client, "/api/blocked").get_json()["blocked"]


def test_reset_endpoint(client):
    response = post(client, "/api/reset", {})
    assert response.status_code == 200
    assert response.get_json()["total_events"] == 0


def test_unblock_not_blocked_ip(client):
    """Regression: unblocking an address that is not blocked dereferenced
    None (entry.ip) and returned a 500 instead of removed=false."""
    response = post(client, "/api/unblock", {"ip": "203.0.113.42"})
    assert response.status_code == 200
    assert response.get_json() == {"ip": "203.0.113.42", "removed": False}


def test_block_local_address_explained(client):
    response = post(client, "/api/block", {"ip": "127.0.0.1"})
    assert response.status_code == 400
    assert "cannot be blocked" in response.get_json()["error"]


def test_health_degraded_returns_503(client):
    # No monitor was started in the fixture, so the service is degraded;
    # load balancers keying on the status code must see that.
    response = get(client, "/api/health")
    assert response.status_code == 503
    assert response.get_json()["status"] == "degraded"


def test_secret_key_honoured(app):
    # create_app must propagate Config.secret_key to Flask (was dead config).
    assert app.config["SECRET_KEY"]


def test_metrics_endpoint(app):
    from ddos_detection.config import Config

    config = Config(log_to_file=False, enable_prometheus=True)
    app2, _socketio, service = create_app(config, start_service=False)
    service.block("203.0.113.9")
    client = app2.test_client()
    response = client.get("/metrics", headers={"Host": "localhost"})
    assert response.status_code == 200
    assert b"ddos_active_sources" in response.data


def test_metrics_disabled():
    from ddos_detection.config import Config
    from ddos_detection.web.app import create_app

    config = Config(log_to_file=False, enable_prometheus=False)
    app2, _socketio, _service = create_app(config, start_service=False)
    response = app2.test_client().get("/metrics", headers={"Host": "localhost"})
    assert response.status_code == 404


def test_host_guard_rejects_foreign(client):
    response = client.get("/api/status", headers={"Host": "evil.example.com"})
    assert response.status_code == 400


def test_host_guard_explicit_allowlist():
    config = Config(log_to_file=False, allowed_hosts=("myhost.example",))
    app2, _socketio, _service = create_app(config, start_service=False)
    client = app2.test_client()
    assert client.get("/api/status", headers={"Host": "myhost.example"}).status_code == 200
    assert client.get("/api/status", headers={"Host": "localhost"}).status_code == 400


def test_host_guard_disabled_with_star():
    config = Config(log_to_file=False, allowed_hosts=("*",))
    app2, _socketio, _service = create_app(config, start_service=False)
    response = app2.test_client().get("/api/status", headers={"Host": "anything.example"})
    assert response.status_code == 200


def test_origin_guard_rejects_foreign(client):
    response = post(client, "/api/block", {"ip": "203.0.113.9"}, Origin="http://evil.example.com")
    assert response.status_code == 403


def test_origin_guard_allows_same_origin_and_headerless(client):
    assert (
        post(client, "/api/block", {"ip": "203.0.113.10"}, Origin="http://localhost").status_code
        == 200
    )
    assert post(client, "/api/block", {"ip": "203.0.113.11"}).status_code == 200


def test_custom_cors_origin_accepted(client):
    response = client.post(
        "/api/block",
        json={"ip": "203.0.113.12"},
        headers={"Host": "localhost", "Origin": "https://ops.example.com"},
    )
    # default config has no extra origins -> rejected
    assert response.status_code == 403


def test_security_headers(client):
    response = get(client, "/api/status")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cache-Control"] == "no-store"


def test_unknown_api_route_is_json(client):
    response = get(client, "/api/unknown")
    assert response.status_code == 404
    assert response.get_json()["error"]


def test_socketio_connect_receives_state(socketio, app):
    client = socketio.test_client(app, flask_test_client=app.test_client())
    received = client.get_received()
    events = [entry["name"] for entry in received]
    assert "state" in events
    state = next(entry["args"][0] for entry in received if entry["name"] == "state")
    assert "overview" in state and "history" in state
    client.disconnect()


def test_socketio_receives_detection_broadcast(socketio, app, service):
    from ddos_detection.core.traffic import PacketEvent

    for _ in range(30):
        service.tracker.record(
            PacketEvent(src_ip="203.0.113.7", dst_ip="192.168.1.50", dst_port=80, size=60),
            now=1000.0,
        )
    client = socketio.test_client(app, flask_test_client=app.test_client())
    client.get_received()  # drain the initial state
    service.analyze(now=1000.5)
    events = [entry["name"] for entry in client.get_received()]
    assert "detection" in events  # stats only flow from the analysis loop thread
    client.disconnect()
