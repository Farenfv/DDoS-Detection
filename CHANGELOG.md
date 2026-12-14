# Changelog

All notable changes to the DDoS Detection System will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.1.0] - 2026-12-13

### Fixed
- **Desktop GUI was effectively broken** and is now wired up end to end:
  detections are delivered to the window (service event listeners → Qt signals),
  so the Detections tab and tray notifications actually fire; the Settings tab
  now applies rate-threshold/auto-block changes to the live detector; closing
  the window minimises to the tray *without hiding the tray icon*, and tray
  Quit really quits (previously the app became unreachable except via Task
  Manager); detections are in a scroll area; table selection survives refreshes;
  "Open in Browser" is disabled under `--no-web`; `from ddos_detection.gui import
  run_app` works (lazy import); missing PyQt6 now prints install instructions
  instead of a traceback; Socket.IO is attached before the service starts.
- **Demo mode never alerted on Windows**: `--demo` / `MONITOR_MODE=demo` failed
  config validation (`demo` missing from `MONITOR_MODES`), the CLI `--mode`
  flag was parsed but never applied, and per-packet `Event.wait()` pacing
  throttled pcap/demo replay to ~1/8 speed under the Windows scheduler quantum,
  diluting flood rates below the detection threshold. Replay now uses
  monotonic-deadline pacing.
- **Web API**: `POST /api/unblock` for a non-blocked IP returned 500
  (`None.ip`) instead of `removed: false`; block errors now distinguish invalid
  syntax from refused local/loopback addresses; `SECRET_KEY` is propagated to
  Flask; `/api/health` returns 503 when degraded; Prometheus detection counts
  use a monotonic total (reset/cap no longer corrupts the counter) and are
  lock-guarded against concurrent scrapes; IPv6 origins are bracketed correctly.
- **Core/service**: `overview()` copied the protocol counter without the
  tracker lock (could raise `RuntimeError` mid-flood) and the GUI polled two
  inconsistent snapshots; restarting a service with a dead monitor could spawn
  duplicate analysis threads; `analyze()` claimed to return only alerted
  detections; alert-cooldown and blocklist state grew without bound; negative
  block durations silently became permanent; `ConnectionMonitor.poll()` assumed
  `laddr` present; packet-capture start could report success before its first
  attempt; demo capture used one shared temp file raced by concurrent processes.
- **Logger names**: `get_logger(__name__)` collapsed modules to their last
  component (`web.app` and `gui.app` shared a logger); full names are used now.
- **Lint/CI**: `ruff check` and `ruff format --check` pass (they failed on the
  GUI/web files before); CI installs the `gui` extra and runs new headless GUI
  tests (`tests/test_gui.py`).
- **Packaging**: `requirements.txt` synced with `pyproject.toml` (dropped
  unused pandas/plotly/eventlet/etc.); PyInstaller moved from the `gui` extra
  to a `build` extra; Dockerfile simplified to a single honest install stage;
  Compose sets `ALLOWED_HOSTS` so Prometheus scrapes are not rejected by the
  Host guard, Grafana password is env-overridable, and the missing
  `docs/grafana-dashboard.json` was added; `build_exe.py --clean` no longer
  deletes the tracked spec file, `--onefile` paths are reported correctly, and
  the release workflow's macOS step zips the actual onefile binary; and
  `build_exe.py` status prints are ASCII-only (an emoji print crashed the
  Windows release build on its cp1252 console *after* PyInstaller succeeded,
  which is why the first v2.1.0 tag never published a release).

### Added
- `DetectionService.add_event_listener()` / `remove_event_listener()` and
  `recent_alerts()`, `blocked_addresses()`, `overview_and_sources()` for
  consistent single-snapshot polling.
- Tests: GUI suite, demo-mode config regression, service listener/cooldown
  semantics, unblock-unknown-IP, health 503, secret-key propagation, replay
  pacing, and a non-degenerate anomaly-model training test.

## [1.0.0] - 2024-08-23

### 🎉 Initial Release

#### Added
- **Professional DDoS Detection Engine**
  - Machine learning-based anomaly detection using Isolation Forest
  - Statistical analysis with adaptive baseline learning
  - Multi-dimensional traffic feature extraction
  - 4-level threat classification (low/medium/high/critical)

- **Advanced Network Monitoring**
  - Raw packet capture with Scapy integration
  - System connection monitoring fallback
  - Cross-platform support (Windows/Linux/macOS)
  - Automatic privilege detection and graceful degradation

- **Real-time Web Dashboard**
  - WebSocket-powered live updates
  - Interactive traffic visualization with Chart.js
  - Responsive design with Bootstrap
  - Real-time statistics and metrics

- **Enterprise Features**
  - Professional logging with rotation and structured output
  - Prometheus metrics integration
  - Environment-based configuration management
  - Input validation and security hardening
  - Rate limiting and CORS protection

- **Security & Validation**
  - Comprehensive input validation
  - IP address and port validation
  - Configuration validation with error handling
  - Security headers and sanitization

- **Developer Experience**
  - Complete test suite with pytest
  - Code quality tools (Black, Flake8, MyPy)
  - Pre-commit hooks configuration
  - Comprehensive documentation

#### Technical Details
- **Languages**: Python 3.8+
- **Frameworks**: Flask, Flask-SocketIO
- **ML Libraries**: scikit-learn, NumPy, SciPy
- **Monitoring**: Prometheus, structured logging
- **Security**: Input validation, rate limiting, CORS

#### Documentation
- Professional README with badges and detailed setup
- Contributing guidelines with development workflow
- Security policy with vulnerability reporting
- MIT License for open source usage
- Environment configuration examples

### 🔧 Configuration
- Environment variable support with `.env` files
- Configurable detection thresholds and parameters
- Flexible logging levels and output formats
- Network interface selection and monitoring options

### 🛡️ Security
- No hardcoded secrets or credentials
- Secure default configurations
- Input sanitization and validation
- Rate limiting for API endpoints
- CORS protection for web interface

### 📊 Monitoring
- Real-time traffic statistics
- System health monitoring
- Performance metrics collection
- Prometheus integration ready
- Structured logging for analysis

---

## Future Releases

### Planned Features
- Database integration for historical data
- Advanced alerting system (email/SMS)
- Plugin architecture for extensibility
- Enhanced ML models and algorithms
- Mobile-optimized interface
- Docker and Kubernetes deployment configs

### Under Consideration
- Multi-tenant support
- API authentication and authorization
- Advanced reporting and analytics
- Integration with SIEM systems
- Custom rule engine
- Automated response actions

---

**Note**: This changelog will be updated with each release. For detailed commit history, see the [GitHub repository](https://github.com/yourusername/ddos-detection-system).
