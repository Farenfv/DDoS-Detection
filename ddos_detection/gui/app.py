"""Standalone desktop application entry point."""

from __future__ import annotations

import argparse
import sys
import webbrowser


def main(argv: list[str] | None = None) -> int:
    """Run the desktop GUI application."""
    parser = argparse.ArgumentParser(
        prog="ddos-detection-gui",
        description="DDoS Detection System - Desktop Application",
    )
    parser.add_argument("--demo", action="store_true", help="Run in demo mode with simulated traffic")
    parser.add_argument("--no-web", action="store_true", help="Don't start the web dashboard")
    args = parser.parse_args(argv)

    from ddos_detection.config import Config, ConfigError
    from ddos_detection.utils.logger import get_logger, setup_logging

    try:
        config = Config.from_env()
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2

    if args.demo:
        config.monitor_mode = "demo"

    setup_logging(config.log_level, config.log_file if config.log_to_file else None)
    logger = get_logger(__name__)

    # Start the detection service
    from ddos_detection.core.service import DetectionService

    service = DetectionService(config)
    service.start()
    logger.info("Detection service started (mode=%s)", service.mode)

    # Open browser helper
    def open_browser():
        url = f"http://{config.web_host}:{config.web_port}"
        webbrowser.open(url)

    # Start web server in background if not disabled
    web_thread = None
    if not args.no_web:
        from threading import Thread

        from flask_socketio import SocketIO

        from ddos_detection.web.app import create_app

        app, socketio, _ = create_app(config, service=service, start_service=False)
        logger.info("Web dashboard available at http://%s:%s", config.web_host, config.web_port)

        def run_web():
            socketio.run(
                app,
                host=config.web_host,
                port=config.web_port,
                debug=False,
                use_reloader=False,
                allow_unsafe_werkzeug=True,
                log_output=False,
            )

        web_thread = Thread(target=run_web, daemon=True)
        web_thread.start()

    # Run the GUI
    try:
        from ddos_detection.gui.main_window import run_app
        return run_app(config, service, open_browser if not args.no_web else None)
    finally:
        service.stop()
        logger.info("Detection service stopped")


if __name__ == "__main__":
    sys.exit(main())
