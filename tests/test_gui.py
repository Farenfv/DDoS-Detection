"""Desktop GUI: construction, detection wiring, settings, lifecycle.

Skipped automatically when PyQt6 is not installed (``pip install -e .[gui]``).
Runs headless through Qt's offscreen platform plugin.
"""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PyQt6")

from PyQt6.QtWidgets import QApplication

from ddos_detection.core.traffic import PacketEvent
from ddos_detection.gui.main_window import MainWindow


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app


@pytest.fixture()
def window(qapp, config, service):
    # Freeze the service clock at the tests' feed time (1000.x) so that
    # window refreshes snapshot the same window the feeds were recorded in,
    # instead of racing the real wall clock and the 1s test time_window.
    service._clock = lambda: 1000.5
    win = MainWindow(config, service, None)
    yield win
    win.shutdown()
    win.hide()
    win.deleteLater()
    qapp.processEvents()


def feed(service, ip, rate, now):
    for _ in range(rate):
        service.tracker.record(
            PacketEvent(src_ip=ip, dst_ip="192.168.1.50", dst_port=80, size=60, flags="S"),
            now=now,
        )


def test_gui_package_lazy_exports():
    """Regression: gui/__init__ declared run_app in __all__ but never imported it."""
    import ddos_detection.gui as gui

    assert callable(gui.run_app)
    assert callable(gui.main)


def test_window_builds_and_refreshes(window, service):
    feed(service, "203.0.113.7", 5, now=1000.0)
    window._refresh_sources()
    assert window._sources_table.rowCount() == 1
    assert window._sources_table.item(0, 0).text() == "203.0.113.7"


def test_detection_event_reaches_window(window, service, qapp):
    """Regression: detections were broadcast only to Socket.IO, so the GUI
    Detections tab stayed empty forever.  The service listener must deliver."""
    feed(service, "203.0.113.7", 30, now=1000.0)
    service.analyze(now=1000.5)
    qapp.processEvents()
    assert len(window._detections) == 1
    assert window._detections[0]["ip"] == "203.0.113.7"
    # Alert widgets were actually added to the (scrollable) list layout.
    assert window._detections_list_layout.count() >= 1


def test_settings_apply_writes_live_config(window, config, service):
    """Regression: the Settings controls were connected to nothing."""
    window._threshold_spin.setValue(42)
    window._auto_block_combo.setCurrentIndex(1)
    window._apply_settings()
    assert config.rate_threshold == 42
    assert config.auto_block is True
    # The detector reads this same config object on every tick.
    assert service.detector.config.rate_threshold == 42


def test_block_unblock_selected(window, service):
    feed(service, "203.0.113.7", 5, now=1000.0)
    window._refresh_sources()
    window._sources_table.selectRow(0)
    window._block_selected()
    assert service.is_blocked("203.0.113.7")

    window._sources_table.selectRow(0)
    window._unblock_selected()
    assert not service.is_blocked("203.0.113.7")


def test_block_with_no_selection_does_not_crash(window):
    # Used to do nothing user-visible; must at least not raise.
    window._block_selected()
    window._unblock_selected()


def test_open_browser_button_disabled_without_web(qapp, config, service):
    win = MainWindow(config, service, None)
    try:
        assert not win._open_browser_btn.isEnabled()
    finally:
        win.shutdown()
        win.deleteLater()
    win2 = MainWindow(config, service, lambda: None)
    try:
        assert win2._open_browser_btn.isEnabled()
    finally:
        win2.shutdown()
        win2.deleteLater()


def test_quit_path_cleans_up(window, service, qapp):
    """Regression: tray Quit called close(), whose handler hid the tray
    icon and accepted -- the app could never actually quit."""
    window._quit_app()
    qapp.processEvents()
    assert window._quitting is True
    assert window._cleaned_up is True
    # Listener removed: later detections no longer reach this window.
    feed(service, "203.0.113.9", 30, now=2000.0)
    service.analyze(now=2000.5)
    qapp.processEvents()
    assert len(window._detections) == 0


def test_close_behaviour_matches_tray_availability(window, qapp):
    window.show()
    qapp.processEvents()
    window.close()
    qapp.processEvents()
    if window._tray_available:
        # Minimise-to-tray: hidden window, tray still reachable to quit from.
        assert not window.isVisible()
        assert not window._quitting
    else:
        # No tray (e.g. headless/offscreen): close means quit, with cleanup.
        assert window._cleaned_up is True
