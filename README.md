# 🛡️ Professional DDoS Detection System

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Code Style: Black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](https://www.docker.com/)

A **production-ready**, enterprise-grade DDoS (Distributed Denial of Service) detection system with advanced machine learning capabilities, real-time monitoring, and professional web dashboard.

## 🚀 Key Features

### 🔍 **Advanced Detection Engine**
- **Machine Learning**: Isolation Forest algorithm with adaptive thresholding
- **Statistical Analysis**: Multi-layered anomaly detection with baseline learning
- **Real-time Processing**: Sub-second detection and response capabilities
- **Behavioral Analysis**: Traffic pattern recognition and burst detection

### 📊 **Professional Dashboard**
- **Real-time Updates**: WebSocket-powered live monitoring
- **Interactive Visualizations**: Dynamic charts with Chart.js
- **Dark/Light Themes**: Toggle between themes with automatic system detection
- **Responsive Design**: Modern UI optimized for all devices
- **Export Functionality**: Download detections and traffic data as JSON

### 🔧 **Enterprise Features**
- **Multi-method Monitoring**: Raw packet capture + system connection fallback
- **Automatic IP Blocking**: Intelligent threat mitigation
- **Prometheus Integration**: Enterprise monitoring and alerting
- **Docker Support**: Containerized deployment with Docker Compose
- **Health Check API**: Endpoint for load balancers and monitoring systems
- **Professional Logging**: Structured logging with rotation and levels

---

## 📋 Prerequisites

- **Python 3.10+** with pip package manager
- **Administrator/root privileges** (required for network packet capture)
- **Network interface access** for traffic monitoring
- **Modern web browser** (Chrome, Firefox, Safari, Edge)
- **Docker** (optional, for containerized deployment)

---

## ⚡ Quick Start

### 🖥️ **Desktop Application (Recommended)**

Download the standalone executable for your platform:

| Platform | Download |
|----------|----------|
| Windows | `DDoS-Detection-Windows.exe` |
| macOS | `DDoS-Detection-macOS.zip` |
| Linux | `DDoS-Detection-Linux` |

See [Releases](https://github.com/Farenfv/DDoS-Detection/releases) for downloads.

```bash
# Windows
DDoS-Detection-Windows.exe --demo

# macOS
./DDoS-Detection --demo

# Linux
./DDoS-Detection-Linux --demo
```

### 🐳 **Docker (Recommended)**

```bash
# Clone the repository
git clone https://github.com/Farenfv/DDoS-Detection.git
cd DDoS-Detection

# Run with Docker Compose
docker compose up -d

# Access the dashboard
# Open http://localhost:5000 in your browser
```

### 🪟 **Windows (PowerShell)**

```powershell
# Right-click PowerShell as Administrator
cd path\to\DDoS-Detection
.\start.ps1
```

### 🐧 **Linux/macOS**

```bash
# Run with sudo for packet capture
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

# Install dependencies
pip install -r requirements.txt

# Start application
python -m ddos_detection
```

### 🌐 **Access Dashboard**
Open [http://localhost:5000](http://localhost:5000) in your browser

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
# - Grafana: http://localhost:3000 (admin/ddos-admin)
```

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

Create a `.env` file or set environment variables:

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

---

## 📡 API Reference

### Status & Monitoring

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/status` | GET | System overview and metrics |
| `/api/health` | GET | Health check for load balancers |
| `/api/connections` | GET | Active traffic sources |
| `/api/history` | GET | Traffic history (last 60s) |
| `/api/detections` | GET | Recent detections |

### Actions

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/block` | POST | Block an IP address |
| `/api/unblock` | POST | Unblock an IP address |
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
# Run all tests
python -m pytest tests/ -v

# Run with coverage
python -m pytest --cov=ddos_detection tests/

# Run specific test file
python -m pytest tests/test_detector.py -v
```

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
├── tests/                    # Test suite
├── docs/                     # Documentation
├── Dockerfile                # Docker image
├── docker-compose.yml        # Docker Compose config
├── build_exe.py              # Build script for executables
├── pyproject.toml            # Project metadata
└── requirements.txt          # Dependencies
```

---

## 🖥️ Desktop Application

The desktop application provides a native GUI with:

- **System tray integration** - Minimize to tray, background monitoring
- **Real-time dashboard** - Live traffic statistics and detection alerts
- **Source management** - Block/unblock IP addresses with one click
- **Native notifications** - Desktop alerts for detections

### Running from Source

```bash
# Install with GUI support
pip install -e .[gui]

# Run the desktop application
ddos-detection-gui

# Run with demo traffic
ddos-detection-gui --demo
```

### Building Executables

```bash
# Build for current platform
python build_exe.py

# Build single executable file
python build_exe.py --onefile

# Clean and rebuild
python build_exe.py --clean --onefile
```

---
