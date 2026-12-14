# 🛡️ DDoS Detection System

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](https://www.docker.com/)
[![CI](https://github.com/Farenfv/DDoS-Detection/actions/workflows/ci.yml/badge.svg)](https://github.com/Farenfv/DDoS-Detection/actions/workflows/ci.yml)

Host-based DDoS detection with a real-time web dashboard **and** a native
desktop GUI. The detector watches traffic to this host (raw packet capture
where available, established-connection polling otherwise), classifies
contacts you initiated separately from unsolicited traffic, and raises
per-source and global flood alerts with an Isolation Forest as a secondary
signal.

**Current release: [v2.1.0](https://github.com/Farenfv/DDoS-Detection/releases/tag/v2.1.0)**

## 🚀 Key Features

### 🔍 **Advanced Detection Engine**
- **Machine Learning**: Isolation Forest algorithm with adaptive thresholding
- **Statistical Analysis**: Multi-layered anomaly detection with baseline learning
- **Real-time Processing**: Analysis tick every second (`MONITORING_INTERVAL`)
- **Behavioral Analysis**: Per-source rates, SYN ratios, unique ports, peer classification

### 📊 **Web Dashboard**
- **Real-time Updates**: WebSocket-powered live monitoring (Socket.IO)
- **Interactive Visualizations**: Dynamic charts with Chart.js
- **Dark/Light Themes**: Toggle between themes with automatic system detection
- **Responsive Design**: Modern UI optimized for all devices
- **Export Functionality**: Download detections and traffic data as JSON

### 🖥️ **Desktop Application**
- Native PyQt6 GUI with live cards, sources table, and a detections feed
- System tray: closing the window minimises to the tray; use the tray menu to quit
- Live settings (rate threshold, auto-block), block/unblock from the GUI
- Optional embedded web dashboard (same service, `--no-web` to disable)

### 🔧 **Operational Features**
- **Multi-method Monitoring**: Raw packet capture + system connection fallback
- **Automatic IP Blocking**: Blocklist (note: records blocks; it does not install firewall rules)
- **Prometheus Integration**: Enterprise monitoring and alerting via `/metrics`
- **Docker Support**: Containerized deployment with Docker Compose (image on GHCR, see below)
- **Health Check API**: `/api/health` returns 200 (healthy) or 503 (monitor degraded)
- **Professional Logging**: Structured logging with rotation and levels

---

## 📋 Prerequisites

- **Python 3.10+** with pip package manager
- **PyQt6** — only for the desktop GUI (`pip install -e .[gui]`); not needed for the web dashboard
- **Administrator/root privileges + Npcap/libpcap** — only for live *packet-capture* mode.
  Connection monitoring, demo mode, and pcap replay need no privileges.
- **Modern web browser** (Chrome, Firefox, Safari, Edge) for the dashboard
- **Docker** (optional, for containerized deployment)

---

## ⚡ Quick Start

### 🖥️ **Desktop Application (prebuilt executables)**

Download the standalone executable for your platform from
[**GitHub Releases**](https://github.com/Farenfv/DDoS-Detection/releases):

| Platform | Download |
|----------|----------|
| Windows | `DDoS-Detection-Windows.exe` |
| macOS | `DDoS-Detection-macOS.zip` (contains `DDoS-Detection.app`) |
| Linux | `DDoS-Detection-Linux` |

```bash
# Windows
DDoS-Detection-Windows.exe --demo

# macOS (unzip first, then either open the app or run the binary inside it)
open DDoS-Detection.app
./DDoS-Detection.app/Contents/MacOS/DDoS-Detection --demo

# Linux
chmod +x DDoS-Detection-Linux
./DDoS-Detection-Linux --demo
```

The GUI starts monitoring immediately and also serves the web dashboard at
[http://localhost:5000](http://localhost:5000) (pass `--no-web` to disable).
`--demo` replays generated sample traffic in a loop — the simulated SYN/UDP
flood starts ~8 seconds in and raises detections you can watch live — which
is the fastest way to see the detection engine, GUI, and dashboard work.
Close the window to minimise to the system tray; choose **Quit** in the
tray menu to exit.

### 🐳 **Docker**

```bash
# Build and run locally
git clone https://github.com/Farenfv/DDoS-Detection.git
cd DDoS-Detection
docker compose up -d

# …or pull the published image instead of building
docker pull ghcr.io/farenfv/ddos-detection:latest
docker run -d -p 5000:5000 --name ddos-detection ghcr.io/farenfv/ddos-detection:latest

# Access the dashboard
# Open http://localhost:5000 in your browser
```

### 🪟 **Windows (PowerShell, from source)**

```powershell
# Right-click PowerShell as Administrator (only needed for packet-capture mode)
cd path\to\DDoS-Detection
.\start.ps1          # or: .\start.ps1 --mode demo
```

If script execution is blocked, run
`powershell -ExecutionPolicy Bypass -File .\start.ps1`.

### 🐧 **Linux/macOS (from source)**

```bash
# Demo mode needs no privileges:
python -m ddos_detection --demo

# Live packet capture needs root:
sudo python3 -m ddos_detection
```

### 🔧 **Manual Installation**

```bash
# Clone repository
git clone https://github.com/Farenfv/DDoS-Detection.git
cd DDoS-Detection

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/macOS
# or
venv\Scripts\activate     # Windows

# Web dashboard only:
pip install -e .

# Web dashboard + desktop GUI:
pip install -e .[gui]

# Start the web dashboard:
python -m ddos_detection            # installs console script: ddos-detection

# Start the desktop GUI:
ddos-detection-gui                  # console script, equivalent to python -m ddos_detection.gui.app
ddos-detection-gui --demo           # demo traffic
ddos-detection-gui --no-web         # GUI only, no web dashboard
ddos-detection-gui --host 127.0.0.1 --port 5000
```

### 🌐 **Access Dashboard**
Open [http://localhost:5000](http://localhost:5000) in your browser.

---

## 🐳 Docker Deployment

### Basic Deployment

```bash
# Build and run
docker compose up -d

# View logs
docker compose logs -f

# Stop
docker compose down
```

### With Prometheus & Grafana

```bash
# Start with monitoring stack
docker compose --profile monitoring up -d

# Access:
# - Dashboard: http://localhost:5000
# - Prometheus: http://localhost:9090
# - Grafana: http://localhost:3000 (admin / $GF_ADMIN_PASSWORD, default: ddos-admin)
```

Compose sets `ALLOWED_HOSTS=ddos-detection,localhost`, which is what lets
Prometheus scrape the app by its Compose service name despite the Host-header
guard. Override the Grafana password with the `GF_ADMIN_PASSWORD`
environment variable.

### Live Packet Capture Mode

For live packet capture, the container needs network privileges:

```yaml
# Uncomment in docker-compose.yml:
cap_add:
  - NET_RAW
  - NET_ADMIN
network_mode: host
```

---

## 🛠️ Configuration

### Environment Variables

Create a `.env` file (see [`.env.example`](.env.example)) or set environment variables:

```bash
# Web Interface
WEB_HOST=127.0.0.1
WEB_PORT=5000
SECRET_KEY=your-secret-key-here

# Monitoring
MONITOR_MODE=auto          # auto, capture, connections, pcap, demo
INTERFACE=eth0             # Network interface for capture
TRAFFIC_DIRECTION=inbound  # inbound or all

# Detection Parameters
RATE_THRESHOLD=100              # Events/s per source threshold
GLOBAL_RATE_THRESHOLD=2000      # Global events/s threshold
GLOBAL_SOURCE_THRESHOLD=250     # Max unsolicited sources
ML_ENABLED=true                 # Enable ML detection
AUTO_BLOCK=false                # Auto-block detected threats
BLOCK_DURATION=300              # Block duration in seconds

# Logging
LOG_LEVEL=INFO
LOG_FILE=logs/ddos_detection.log
ENABLE_PROMETHEUS=true
```

CLI flags (`ddos-detection --help`) mirror the main settings: `--host`,
`--port`, `--mode`, `--interface`, `--pcap FILE`, `--demo`, `--no-log-file`.
Explicit flags such as `--pcap`/`--demo` take precedence over `--mode`.

---

## 📡 API Reference

### Status & Monitoring

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/status` | GET | System overview and metrics |
| `/api/health` | GET | Health check (200 healthy / 503 degraded) for load balancers |
| `/api/connections` | GET | Active traffic sources |
| `/api/history` | GET | Traffic history (last 60s by default; `?seconds=N`) |
| `/api/detections` | GET | Recent detections |

### Actions

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/block` | POST | Block an IP address |
| `/api/unblock` | POST | Unblock an IP address (`removed: false` if it wasn't blocked) |
| `/api/blocked` | GET | List blocked addresses |
| `/api/reset` | POST | Reset counters and alerts |

### Export

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/export/detections` | GET | Download detections as JSON |
| `/api/export/traffic` | GET | Download traffic history as JSON |

### Prometheus Metrics

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/metrics` | GET | Prometheus-compatible metrics |

---

## 🧪 Testing

```bash
# Run all tests (GUI tests included when PyQt6 is installed)
pip install -e .[dev,gui]
python -m pytest tests/ -v

# Run with coverage
python -m pytest --cov=ddos_detection tests/

# Run specific test file
python -m pytest tests/test_detector.py -v
```

GUI tests run headless through Qt's offscreen platform; on a headless
machine set `QT_QPA_PLATFORM=offscreen` first. They are skipped
automatically when PyQt6 is not installed.

---

## 📁 Project Structure

```
DDoS-Detection/
├── ddos_detection/           # Main package
│   ├── core/                 # Detection engine
│   │   ├── detector.py       # ML-based detection
│   │   ├── monitor.py        # Network monitoring
│   │   ├── service.py        # Detection service
│   │   └── traffic.py        # Traffic tracking
│   ├── gui/                  # Desktop GUI
│   │   ├── app.py            # GUI entry point
│   │   └── main_window.py    # Main window
│   ├── web/                  # Web interface
│   │   ├── app.py            # Flask application
│   │   ├── events.py         # WebSocket events
│   │   └── security.py       # Security middleware
│   ├── utils/                # Utilities
│   ├── config.py             # Configuration
│   └── __main__.py           # Entry point
├── tests/                    # Test suite (including tests/test_gui.py)
├── docs/                     # Prometheus config + Grafana dashboard
├── Dockerfile                # Docker image (also published to GHCR)
├── docker-compose.yml        # Docker Compose config
├── build_exe.py              # Build script for executables
├── pyproject.toml            # Project metadata (authoritative dependencies)
└── requirements.txt          # Flat runtime dependency list (mirrors pyproject)
```

---

## 🖥️ Desktop Application

The desktop application provides a native GUI with:

- **System tray integration** - Close minimises to the tray; Quit from the tray menu exits cleanly
- **Real-time dashboard** - Live traffic statistics, sources table, and a detections feed
- **Source management** - Block/unblock IP addresses with one click
- **Live settings** - Rate threshold and auto-block apply to the running detector immediately
- **Native notifications** - Tray alerts for high/critical detections

### Running from Source

```bash
# Install with GUI support (PyQt6 only; PyInstaller is *not* needed to run the GUI)
pip install -e .[gui]

# Run the desktop application
ddos-detection-gui

# Run with demo traffic
ddos-detection-gui --demo

# GUI only (no web dashboard), custom web bind address
ddos-detection-gui --no-web --host 127.0.0.1 --port 5000
```

If PyQt6 is missing the GUI entry point exits with install instructions
instead of a traceback; the web dashboard works without it
(`python -m ddos_detection`).

### Building Executables

```bash
# Install build dependencies (PyQt6 + PyInstaller, pulled in automatically)
python build_exe.py

# Build single executable file
python build_exe.py --onefile

# Clean and rebuild (does not delete the tracked ddos_detection.spec)
python build_exe.py --clean --onefile
```

Output lands in `dist/` (`DDoS-Detection.exe` on Windows,
`DDoS-Detection.app` bundle / binary on macOS, `DDoS-Detection` on Linux).
Pushing a `v*` tag runs the release workflow, which builds all three
platforms and attaches them to a GitHub Release.

---

## 📦 Releases & Packages

### GitHub Releases

Every `v*` tag publishes a
[GitHub Release](https://github.com/Farenfv/DDoS-Detection/releases) with:

| Platform | Asset |
|----------|-------|
| Windows | `DDoS-Detection-Windows.exe` |
| macOS | `DDoS-Detection-macOS.zip` (contains `DDoS-Detection.app`) |
| Linux | `DDoS-Detection-Linux` |

See the [changelog](CHANGELOG.md) for what changed in each version.

### Container image (GitHub Packages / GHCR)

The Docker image is published to the GitHub Container Registry on every
push to `main` and every `v*` tag:

```bash
docker pull ghcr.io/farenfv/ddos-detection:latest   # moving tag
docker pull ghcr.io/farenfv/ddos-detection:2.1.0    # exact release
docker pull ghcr.io/farenfv/ddos-detection:2.1      # newest 2.1.x patch
```

The image is available from the repository's **Packages** sidebar on GitHub.

### Python package

Install from source (this repository is the distribution channel; there is
no PyPI publish step):

```bash
pip install -e .          # web dashboard
pip install -e .[gui]     # + desktop GUI
pip install -e .[build]   # + PyInstaller (executable builds only)
pip install -e .[dev]     # + test/lint tooling
```

---

## 🤝 Contributing & Security

- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md)
- Reporting vulnerabilities: see [SECURITY.md](SECURITY.md) — please do not
  open a public issue for security problems
- Setup problems: see [TROUBLESHOOTING.md](TROUBLESHOOTING.md)

## 📄 License

MIT — see [LICENSE](LICENSE).
