"""Command line entry point: ``python -m ddos_detection``."""

from __future__ import annotations

import argparse
import sys

from ddos_detection import __version__
from ddos_detection.config import MONITOR_MODES, Config, ConfigError
from ddos_detection.utils.logger import get_logger, setup_logging


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ddos-detection",
        description="Host-based DDoS detection with a real-time web dashboard.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--host", help="interface to serve the dashboard on (WEB_HOST)")
    parser.add_argument("--port", type=int, help="port to serve the dashboard on (WEB_PORT)")
    parser.add_argument(
        "--mode",
        choices=MONITOR_MODES,
        help="monitoring back end (MONITOR_MODE); default: capture when possible, else connections",
    )
    parser.add_argument(
        "--interface", help="capture on this interface instead of the default (INTERFACE)"
    )
    parser.add_argument(
        "--pcap",
        metavar="FILE",
        help="replay a pcap capture file instead of live monitoring (implies --mode pcap)",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="replay generated sample traffic in a loop (implies --mode demo)",
    )
    parser.add_argument("--no-log-file", action="store_true", help="do not write a log file")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        config = Config.from_env()
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2

    if args.host:
        config.web_host = args.host
    if args.port:
        config.web_port = args.port
    if args.mode:
        config.monitor_mode = args.mode
    if args.interface:
        config.interface = args.interface
    if args.pcap:
        config.monitor_mode = "pcap"
        config.pcap_file = args.pcap
    if args.demo:
        config.monitor_mode = "demo"
    if args.no_log_file:
        config.log_to_file = False

    try:
        config.validate()
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2

    setup_logging(config.log_level, config.log_file if config.log_to_file else None)
    logger = get_logger(__name__)

    from ddos_detection.core.monitor import MonitorError
    from ddos_detection.web.app import create_app

    try:
        app, socketio, service = create_app(config)
    except (MonitorError, ValueError) as exc:
        logger.error("Could not start monitoring: %s", exc)
        print(f"error: could not start monitoring: {exc}", file=sys.stderr)
        return 2
    logger.info("Dashboard: http://%s:%s", config.web_host, config.web_port)
    logger.info("Press Ctrl+C to stop")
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
    except KeyboardInterrupt:
        logger.info("Interrupted")
    finally:
        service.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
