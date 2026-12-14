"""Standalone desktop application entry point."""

from __future__ import annotations

import argparse
import sys
import webbrowser
from threading import Thread


def _check_gui_available() -> bool:
    """True when PyQt6 imports; otherwise tell the user how to install it."""
    try:
        import PyQt6  # noqa: F401
    except ImportError:
        print(
            "error: PyQt6 is not installed, so the desktop GUI cannot start.\n"
            "Install it with one of:\n"
            "    pip install -e .[gui]\n"
            "    pip install PyQt6\n"
            "(the web dashboard does not need PyQt6: python -m ddos_detection)",
            file=sys.stderr,
        )
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    """Run the desktop GUI application."""
    parser = argparse.ArgumentParser(
        prog="ddos-detection-gui",
        description="DDoS Detection System - Desktop Application",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run in demo mode with simulated traffic",
    )
    parser.add_argument("--no-web", action="store_true", help="Don't start the web dashboard")
    parser.add_argument("--host", help="interface to serve the dashboard on (WEB_HOST)")
    parser.add_argument("--port", type=int, help="port to serve the dashboard on (WEB_PORT)")
    args = parser.parse_args(argv)

    # Fail fast with instructions instead of starting the service and web
    # server and then crashing with a raw ImportError traceback.
    if not _check_gui_available():
        return 2

    from ddos_detection.config import Config, ConfigError
    from ddos_detection.core.monitor import MonitorError
    from ddos_detection.core.service import DetectionService
    from ddos_detection.utils.logger import get_logger, setup_logging

    try:
        config = Config.from_env()
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2

    if args.demo:
        config.monitor_mode = "demo"
    if args.host:
        config.web_host = args.host
    if args.port:
        config.web_port = args.port

    try:
        config.validate()
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2

    setup_logging(config.log_level, config.log_file if config.log_to_file else None)
    logger = get_logger(__name__)

    service = DetectionService(config)

    def open_browser() -> None:
        webbrowser.open(f"http://{config.web_host}:{config.web_port}")

    # Attach Socket.IO to the service *before* starting it: otherwise
    # detections raised during startup are broadcast to nobody.
    web_thread: Thread | None = None
    if not args.no_web:
        from ddos_detection.web.app import create_app

        app, socketio, _ = create_app(config, service=service, start_service=False)
        logger.info("Web dashboard available at http://%s:%s", config.web_host, config.web_port)

        def run_web() -> None:
            try:
                socketio.run(
                    app,
                    host=config.web_host,
                    port=config.web_port,
                    debug=False,
                    use_reloader=False,
                    allow_unsafe_werkzeug=True,
                    log_output=False,
                )
            except Exception:
                # A bind failure (port in use, ...) in this daemon thread is
                # otherwise invisible -- fatal in the windowed executable.
                logger.exception("Web dashboard server failed")

        web_thread = Thread(target=run_web, daemon=True)
        web_thread.start()

    try:
        service.start()
    except (MonitorError, ValueError) as exc:
        logger.error("Could not start monitoring: %s", exc)
        print(f"error: could not start monitoring: {exc}", file=sys.stderr)
        service.stop()
        return 2
    logger.info("Detection service started (mode=%s)", service.mode)

    try:
        from ddos_detection.gui.main_window import run_app

        return run_app(config, service, open_browser if not args.no_web else None)
    finally:
        service.stop()
        logger.info("Detection service stopped")


if __name__ == "__main__":
    sys.exit(main())
