"""Main application window with real-time monitoring dashboard."""

from __future__ import annotations

import sys
import threading
from collections import deque
from datetime import datetime
from typing import TYPE_CHECKING

from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QAction, QFont, QIcon, QPalette, QColor
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QStatusBar,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

if TYPE_CHECKING:
    from ddos_detection.config import Config
    from ddos_detection.core.service import DetectionService


class ThemeColors:
    """Color palette matching the web dashboard."""

    # Dark theme
    DARK_BG = "#0b1220"
    DARK_PANEL = "#111a2c"
    DARK_RAISED = "#17233a"
    DARK_BORDER = "#22304d"
    DARK_TEXT = "#e2e8f0"
    DARK_MUTED = "#8fa1bb"

    # Accent colors
    ACCENT = "#60a5fa"
    DANGER = "#f87171"
    WARN = "#fbbf24"
    OK = "#34d399"


class StatusCard(QWidget):
    """A card displaying a single metric."""

    def __init__(self, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._setup_ui(title)

    def _setup_ui(self, title: str) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)

        self._title_label = QLabel(title.upper())
        self._title_label.setStyleSheet(f"color: {ThemeColors.DARK_MUTED}; font-size: 11px; font-weight: 600;")
        layout.addWidget(self._title_label)

        self._value_label = QLabel("0")
        self._value_label.setStyleSheet(f"color: {ThemeColors.DARK_TEXT}; font-size: 24px; font-weight: 600;")
        layout.addWidget(self._value_label)

        self._sub_label = QLabel("")
        self._sub_label.setStyleSheet(f"color: {ThemeColors.DARK_MUTED}; font-size: 11px;")
        layout.addWidget(self._sub_label)

        self.setStyleSheet(f"""
            StatusCard {{
                background-color: {ThemeColors.DARK_PANEL};
                border: 1px solid {ThemeColors.DARK_BORDER};
                border-radius: 8px;
            }}
        """)

    def set_value(self, value: str, sub: str = "", danger: bool = False) -> None:
        self._value_label.setText(value)
        self._sub_label.setText(sub)
        if danger:
            self._value_label.setStyleSheet(f"color: {ThemeColors.DANGER}; font-size: 24px; font-weight: 600;")
        else:
            self._value_label.setStyleSheet(f"color: {ThemeColors.DARK_TEXT}; font-size: 24px; font-weight: 600;")


class DetectionAlert(QWidget):
    """Widget for displaying a single detection alert."""

    def __init__(self, detection: dict, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._setup_ui(detection)

    def _setup_ui(self, detection: dict) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)

        header_layout = QHBoxLayout()
        threat_level = detection.get("threat_level", "low")

        colors = {
            "low": ThemeColors.ACCENT,
            "medium": ThemeColors.WARN,
            "high": ThemeColors.DANGER,
            "critical": ThemeColors.DANGER,
        }
        color = colors.get(threat_level, ThemeColors.DARK_MUTED)

        if detection.get("scope") == "global":
            title = "Traffic Flood Detected"
        else:
            title = f"Suspicious Source: {detection.get('ip', 'Unknown')}"

        title_label = QLabel(title)
        title_label.setStyleSheet(f"color: {ThemeColors.DARK_TEXT}; font-weight: 600;")
        header_layout.addWidget(title_label)

        level_label = QLabel(threat_level.upper())
        level_label.setStyleSheet(f"color: {color}; font-size: 11px; font-weight: 600;")
        header_layout.addWidget(level_label, alignment=Qt.AlignmentFlag.AlignRight)

        layout.addLayout(header_layout)

        confidence = detection.get("confidence", 0)
        timestamp = detection.get("timestamp", 0)
        time_str = datetime.fromtimestamp(timestamp).strftime("%H:%M:%S") if timestamp else ""

        details = QLabel(f"{int(confidence * 100)}% confidence · {time_str}")
        details.setStyleSheet(f"color: {ThemeColors.DARK_MUTED}; font-size: 11px;")
        layout.addWidget(details)

        reasons = detection.get("reasons", [])
        if reasons:
            reasons_label = QLabel("; ".join(reasons[:2]))
            reasons_label.setStyleSheet(f"color: {ThemeColors.DARK_MUTED}; font-size: 11px;")
            reasons_label.setWordWrap(True)
            layout.addWidget(reasons_label)

        border_color = color
        self.setStyleSheet(f"""
            DetectionAlert {{
                background-color: {ThemeColors.DARK_RAISED};
                border-left: 3px solid {border_color};
                border-radius: 4px;
            }}
        """)


class SourcesTable(QTableWidget):
    """Table displaying active traffic sources."""

    HEADERS = ["Source IP", "Type", "Events/s", "Peak", "Ports", "SYN%", "Status"]

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._setup_ui()

    def _setup_ui(self) -> None:
        self.setColumnCount(len(self.HEADERS))
        self.setHorizontalHeaderLabels(self.HEADERS)
        self.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.setAlternatingRowColors(True)
        self.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)

        self.setStyleSheet(f"""
            QTableWidget {{
                background-color: {ThemeColors.DARK_PANEL};
                color: {ThemeColors.DARK_TEXT};
                gridline-color: {ThemeColors.DARK_BORDER};
                border: 1px solid {ThemeColors.DARK_BORDER};
                border-radius: 4px;
            }}
            QTableWidget::item {{
                padding: 4px;
            }}
            QTableWidget::item:selected {{
                background-color: {ThemeColors.DARK_RAISED};
            }}
            QHeaderView::section {{
                background-color: {ThemeColors.DARK_RAISED};
                color: {ThemeColors.DARK_MUTED};
                padding: 6px;
                border: none;
                border-bottom: 1px solid {ThemeColors.DARK_BORDER};
                font-weight: 600;
                text-transform: uppercase;
                font-size: 11px;
            }}
        """)

    def update_sources(self, sources: list[dict]) -> None:
        self.setRowCount(len(sources))
        for row, source in enumerate(sources):
            self.setItem(row, 0, QTableWidgetItem(str(source.get("ip", ""))))

            if source.get("blocked"):
                type_text = "Blocked"
                type_color = ThemeColors.DANGER
            elif source.get("peer"):
                type_text = "Peer"
                type_color = ThemeColors.ACCENT
            else:
                type_text = "Unsolicited"
                type_color = ThemeColors.WARN

            type_item = QTableWidgetItem(type_text)
            type_item.setForeground(QColor(type_color))
            self.setItem(row, 1, type_item)

            self.setItem(row, 2, QTableWidgetItem(f"{source.get('unsolicited_rate', 0):.1f}"))
            self.setItem(row, 3, QTableWidgetItem(str(source.get("peak_rate", 0))))
            self.setItem(row, 4, QTableWidgetItem(str(source.get("unique_ports", 0))))
            self.setItem(row, 5, QTableWidgetItem(f"{int(source.get('syn_ratio', 0) * 100)}%"))

            status = "Blocked" if source.get("blocked") else "Active"
            status_item = QTableWidgetItem(status)
            if source.get("blocked"):
                status_item.setForeground(QColor(ThemeColors.DANGER))
            else:
                status_item.setForeground(QColor(ThemeColors.OK))
            self.setItem(row, 6, status_item)


class MainWindow(QMainWindow):
    """Main application window."""

    detection_received = pyqtSignal(dict)
    stats_updated = pyqtSignal(dict)

    def __init__(
        self,
        config: Config,
        service: DetectionService,
        open_browser: callable = None,
    ) -> None:
        super().__init__()
        self._config = config
        self._service = service
        self._open_browser = open_browser
        self._detections: deque[dict] = deque(maxlen=50)
        self._setup_ui()
        self._setup_tray()
        self._connect_signals()
        self._start_updates()

    def _setup_ui(self) -> None:
        self.setWindowTitle("DDoS Detection System")
        self.setMinimumSize(1000, 700)
        self.resize(1200, 800)

        # Apply dark theme
        self.setStyleSheet(f"""
            QMainWindow {{
                background-color: {ThemeColors.DARK_BG};
            }}
            QLabel {{
                color: {ThemeColors.DARK_TEXT};
            }}
            QGroupBox {{
                color: {ThemeColors.DARK_MUTED};
                font-weight: 600;
                text-transform: uppercase;
                font-size: 11px;
                border: 1px solid {ThemeColors.DARK_BORDER};
                border-radius: 6px;
                margin-top: 12px;
                padding-top: 8px;
            }}
            QGroupBox::title {{
                subcontrol-origin: margin;
                left: 12px;
                padding: 0 6px;
            }}
            QPushButton {{
                background-color: {ThemeColors.DARK_RAISED};
                color: {ThemeColors.DARK_TEXT};
                border: 1px solid {ThemeColors.DARK_BORDER};
                border-radius: 6px;
                padding: 8px 16px;
                font-size: 13px;
            }}
            QPushButton:hover {{
                border-color: {ThemeColors.ACCENT};
            }}
            QPushButton:pressed {{
                background-color: {ThemeColors.DARK_PANEL};
            }}
            QPushButton.danger {{
                color: {ThemeColors.DANGER};
                border-color: rgba(248, 113, 113, 0.4);
            }}
            QPushButton.danger:hover {{
                border-color: {ThemeColors.DANGER};
            }}
            QComboBox {{
                background-color: {ThemeColors.DARK_RAISED};
                color: {ThemeColors.DARK_TEXT};
                border: 1px solid {ThemeColors.DARK_BORDER};
                border-radius: 4px;
                padding: 6px 12px;
            }}
            QComboBox::drop-down {{
                border: none;
            }}
            QSpinBox {{
                background-color: {ThemeColors.DARK_RAISED};
                color: {ThemeColors.DARK_TEXT};
                border: 1px solid {ThemeColors.DARK_BORDER};
                border-radius: 4px;
                padding: 6px 12px;
            }}
            QTabWidget::pane {{
                border: 1px solid {ThemeColors.DARK_BORDER};
                border-radius: 6px;
                background-color: {ThemeColors.DARK_PANEL};
            }}
            QTabBar::tab {{
                background-color: {ThemeColors.DARK_RAISED};
                color: {ThemeColors.DARK_MUTED};
                padding: 10px 20px;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
            }}
            QTabBar::tab:selected {{
                background-color: {ThemeColors.DARK_PANEL};
                color: {ThemeColors.DARK_TEXT};
            }}
            QStatusBar {{
                background-color: {ThemeColors.DARK_PANEL};
                color: {ThemeColors.DARK_MUTED};
                border-top: 1px solid {ThemeColors.DARK_BORDER};
            }}
        """)

        # Central widget with tabs
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        # Header
        header_layout = QHBoxLayout()
        title = QLabel("🛡️ DDoS Detection")
        title.setStyleSheet(f"color: {ThemeColors.DARK_TEXT}; font-size: 20px; font-weight: 600;")
        header_layout.addWidget(title)

        self._status_badge = QLabel("STARTING")
        self._status_badge.setStyleSheet(f"""
            color: {ThemeColors.WARN};
            background-color: rgba(251, 191, 36, 0.15);
            border: 1px solid {ThemeColors.WARN};
            border-radius: 999px;
            padding: 2px 12px;
            font-size: 11px;
            font-weight: 600;
        """)
        header_layout.addWidget(self._status_badge)
        header_layout.addStretch()

        self._open_browser_btn = QPushButton("Open in Browser")
        self._open_browser_btn.clicked.connect(self._on_open_browser)
        header_layout.addWidget(self._open_browser_btn)

        layout.addLayout(header_layout)

        # Status cards
        cards_layout = QHBoxLayout()
        cards_layout.setSpacing(12)

        self._total_card = StatusCard("Total Events")
        cards_layout.addWidget(self._total_card)

        self._rate_card = StatusCard("Events/s")
        cards_layout.addWidget(self._rate_card)

        self._unsolicited_card = StatusCard("Unsolicited/s")
        cards_layout.addWidget(self._unsolicited_card)

        self._sources_card = StatusCard("Active Sources")
        cards_layout.addWidget(self._sources_card)

        self._blocked_card = StatusCard("Blocked")
        cards_layout.addWidget(self._blocked_card)

        self._detections_card = StatusCard("Detections")
        cards_layout.addWidget(self._detections_card)

        layout.addLayout(cards_layout)

        # Tabs
        tabs = QTabWidget()
        layout.addWidget(tabs)

        # Overview tab
        overview_widget = QWidget()
        overview_layout = QVBoxLayout(overview_widget)
        tabs.addTab(overview_widget, "Overview")

        # Sources table
        sources_group = QGroupBox("Traffic Sources")
        sources_layout = QVBoxLayout(sources_group)
        self._sources_table = SourcesTable()
        sources_layout.addWidget(self._sources_table)

        # Action buttons
        actions_layout = QHBoxLayout()
        self._refresh_btn = QPushButton("Refresh")
        self._refresh_btn.clicked.connect(self._refresh_sources)
        actions_layout.addWidget(self._refresh_btn)

        self._block_btn = QPushButton("Block Selected")
        self._block_btn.clicked.connect(self._block_selected)
        actions_layout.addWidget(self._block_btn)

        self._unblock_btn = QPushButton("Unblock Selected")
        self._unblock_btn.clicked.connect(self._unblock_selected)
        actions_layout.addWidget(self._unblock_btn)

        actions_layout.addStretch()
        self._reset_btn = QPushButton("Reset Counters")
        self._reset_btn.setProperty("class", "danger")
        self._reset_btn.clicked.connect(self._reset_counters)
        actions_layout.addWidget(self._reset_btn)

        sources_layout.addLayout(actions_layout)
        overview_layout.addWidget(sources_group)

        # Detections tab
        detections_widget = QWidget()
        detections_layout = QVBoxLayout(detections_widget)
        tabs.addTab(detections_widget, "Detections")

        detections_group = QGroupBox("Recent Detections")
        detections_inner = QVBoxLayout(detections_group)
        self._detections_list = QWidget()
        self._detections_list_layout = QVBoxLayout(self._detections_list)
        self._detections_list_layout.setSpacing(8)
        self._detections_list_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        detections_inner.addWidget(self._detections_list)
        detections_layout.addWidget(detections_group)

        # Settings tab
        settings_widget = QWidget()
        settings_layout = QVBoxLayout(settings_widget)
        tabs.addTab(settings_widget, "Settings")

        # Detection settings
        detection_group = QGroupBox("Detection Settings")
        detection_layout = QVBoxLayout(detection_group)

        threshold_layout = QHBoxLayout()
        threshold_layout.addWidget(QLabel("Rate Threshold:"))
        self._threshold_spin = QSpinBox()
        self._threshold_spin.setRange(1, 10000)
        self._threshold_spin.setValue(int(self._config.rate_threshold))
        threshold_layout.addWidget(self._threshold_spin)
        threshold_layout.addWidget(QLabel("events/s"))
        threshold_layout.addStretch()
        detection_layout.addLayout(threshold_layout)

        auto_block_layout = QHBoxLayout()
        auto_block_layout.addWidget(QLabel("Auto-block:"))
        self._auto_block_combo = QComboBox()
        self._auto_block_combo.addItems(["Disabled", "Enabled"])
        self._auto_block_combo.setCurrentIndex(1 if self._config.auto_block else 0)
        auto_block_layout.addWidget(self._auto_block_combo)
        auto_block_layout.addStretch()
        detection_layout.addLayout(auto_block_layout)

        settings_layout.addWidget(detection_group)
        settings_layout.addStretch()

        # Status bar
        self._status_bar = QStatusBar()
        self.setStatusBar(self._status_bar)
        self._status_bar.showMessage(f"Monitoring mode: {self._service.mode}")

    def _setup_tray(self) -> None:
        """Set up system tray icon."""
        self._tray_icon = QSystemTrayIcon(self)
        # Use a simple shield emoji as icon
        self._tray_icon.setToolTip("DDoS Detection System")

        tray_menu = QMenu()

        show_action = QAction("Show Dashboard", self)
        show_action.triggered.connect(self.show)
        tray_menu.addAction(show_action)

        browser_action = QAction("Open in Browser", self)
        browser_action.triggered.connect(self._on_open_browser)
        tray_menu.addAction(browser_action)

        tray_menu.addSeparator()

        quit_action = QAction("Quit", self)
        quit_action.triggered.connect(self.close)
        tray_menu.addAction(quit_action)

        self._tray_icon.setContextMenu(tray_menu)
        self._tray_icon.activated.connect(self._on_tray_activated)
        self._tray_icon.show()

    def _connect_signals(self) -> None:
        """Connect signals for thread-safe UI updates."""
        self.detection_received.connect(self._add_detection)
        self.stats_updated.connect(self._update_stats)

    def _start_updates(self) -> None:
        """Start periodic UI updates."""
        self._update_timer = QTimer()
        self._update_timer.timeout.connect(self._refresh_sources)
        self._update_timer.start(2000)  # Update every 2 seconds

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason == QSystemTrayIcon.ActivationReason.DoubleClick:
            self.show()

    def _on_open_browser(self) -> None:
        if self._open_browser:
            self._open_browser()

    def _refresh_sources(self) -> None:
        """Refresh sources table and stats from the service."""
        try:
            overview = self._service.overview()
            self._update_stats(overview)

            sources, _ = self._service.snapshot()
            sources_data = [
                {
                    "ip": s.ip,
                    "events": s.events,
                    "unsolicited_rate": s.unsolicited_rate,
                    "peak_rate": s.peak_rate,
                    "unique_ports": s.unique_ports,
                    "syn_ratio": s.syn_ratio,
                    "peer": s.peer,
                    "blocked": self._service.is_blocked(s.ip),
                }
                for s in sources
            ]
            self._sources_table.update_sources(sources_data)

            # Update mode badge
            mode = overview.get("mode", "idle")
            if mode in ("capture", "connections"):
                self._status_badge.setText(mode.upper())
                self._status_badge.setStyleSheet(f"""
                    color: {ThemeColors.OK};
                    background-color: rgba(52, 211, 153, 0.15);
                    border: 1px solid {ThemeColors.OK};
                    border-radius: 999px;
                    padding: 2px 12px;
                    font-size: 11px;
                    font-weight: 600;
                """)
            elif mode in ("demo", "pcap"):
                self._status_badge.setText(mode.upper())
                self._status_badge.setStyleSheet(f"""
                    color: {ThemeColors.WARN};
                    background-color: rgba(251, 191, 36, 0.15);
                    border: 1px solid {ThemeColors.WARN};
                    border-radius: 999px;
                    padding: 2px 12px;
                    font-size: 11px;
                    font-weight: 600;
                """)
            else:
                self._status_badge.setText(mode.upper())
                self._status_badge.setStyleSheet(f"""
                    color: {ThemeColors.DARK_MUTED};
                    background-color: rgba(143, 161, 187, 0.15);
                    border: 1px solid {ThemeColors.DARK_MUTED};
                    border-radius: 999px;
                    padding: 2px 12px;
                    font-size: 11px;
                    font-weight: 600;
                """)

            # Update status bar
            if overview.get("monitor_error"):
                self._status_bar.showMessage(f"Error: {overview['monitor_error']}")
            else:
                self._status_bar.showMessage(f"Mode: {mode} | Uptime: {int(overview.get('uptime', 0))}s")

        except Exception as e:
            self._status_bar.showMessage(f"Error refreshing: {e}")

    def _update_stats(self, overview: dict) -> None:
        """Update status cards."""
        total_events = overview.get("total_events", 0)
        total_bytes = overview.get("total_bytes", 0)
        self._total_card.set_value(f"{total_events:,}", self._format_bytes(total_bytes))

        global_data = overview.get("global", {})
        rate = global_data.get("rate", 0)
        self._rate_card.set_value(f"{rate:.1f}/s")

        unsolicited = global_data.get("unsolicited_rate", 0)
        self._unsolicited_card.set_value(f"{unsolicited:.1f}/s")

        self._sources_card.set_value(str(overview.get("active_sources", 0)))
        self._blocked_card.set_value(str(overview.get("blocked_count", 0)), danger=overview.get("blocked_count", 0) > 0)
        self._detections_card.set_value(str(overview.get("alerts_count", 0)))

    def _format_bytes(self, bytes_val: int) -> str:
        """Format bytes to human readable."""
        for unit in ["B", "KB", "MB", "GB", "TB"]:
            if bytes_val < 1024:
                return f"{bytes_val:.1f} {unit}"
            bytes_val /= 1024
        return f"{bytes_val:.1f} PB"

    def _add_detection(self, detection: dict) -> None:
        """Add a detection alert to the list."""
        self._detections.appendleft(detection)
        self._refresh_detections()

    def _refresh_detections(self) -> None:
        """Refresh the detections list."""
        # Clear existing widgets
        while self._detections_list_layout.count():
            item = self._detections_list_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        # Add detection widgets
        for detection in list(self._detections)[:20]:
            widget = DetectionAlert(detection)
            self._detections_list_layout.addWidget(widget)

        # Update count
        self._detections_card.set_value(str(len(self._detections)))

    def _block_selected(self) -> None:
        """Block selected IP addresses."""
        rows = self._sources_table.selectionModel().selectedRows()
        for index in rows:
            ip_item = self._sources_table.item(index.row(), 0)
            if ip_item:
                self._service.block(ip_item.text(), reason="manual block from GUI")
        self._refresh_sources()

    def _unblock_selected(self) -> None:
        """Unblock selected IP addresses."""
        rows = self._sources_table.selectionModel().selectedRows()
        for index in rows:
            ip_item = self._sources_table.item(index.row(), 0)
            if ip_item:
                self._service.unblock(ip_item.text())
        self._refresh_sources()

    def _reset_counters(self) -> None:
        """Reset traffic counters."""
        reply = QMessageBox.question(
            self,
            "Reset Counters",
            "This will clear all traffic counters and detections. Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self._service.reset()
            self._detections.clear()
            self._refresh_detections()
            self._refresh_sources()

    def closeEvent(self, event) -> None:
        """Handle window close - minimize to tray."""
        event.accept()
        self._tray_icon.hide()


def run_app(config: Config, service: DetectionService, open_browser: callable = None) -> int:
    """Run the desktop application."""
    app = QApplication(sys.argv)
    app.setApplicationName("DDoS Detection")
    app.setQuitOnLastWindowClosed(False)

    window = MainWindow(config, service, open_browser)
    window.show()

    return app.exec()
