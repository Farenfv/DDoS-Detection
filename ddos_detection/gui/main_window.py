"""Main application window with real-time monitoring dashboard."""

from __future__ import annotations

import contextlib
import sys
from collections import deque
from collections.abc import Callable
from datetime import datetime
from typing import TYPE_CHECKING, ClassVar

from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QAction, QCloseEvent, QColor, QIcon
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QStatusBar,
    QStyle,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ddos_detection.utils.validators import ValidationError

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
        self._title_label.setStyleSheet(
            f"color: {ThemeColors.DARK_MUTED}; font-size: 11px; font-weight: 600;"
        )
        layout.addWidget(self._title_label)

        self._value_label = QLabel("0")
        self._value_label.setStyleSheet(
            f"color: {ThemeColors.DARK_TEXT}; font-size: 24px; font-weight: 600;"
        )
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
        color = ThemeColors.DANGER if danger else ThemeColors.DARK_TEXT
        self._value_label.setStyleSheet(f"color: {color}; font-size: 24px; font-weight: 600;")


def _as_float(value: object) -> float:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.0


class DetectionAlert(QWidget):
    """Widget for displaying a single detection alert."""

    def __init__(self, detection: dict, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._setup_ui(detection)

    def _setup_ui(self, detection: dict) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)

        header_layout = QHBoxLayout()
        threat_level = str(detection.get("threat_level") or "low").lower()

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
            title = f"Suspicious Source: {detection.get('ip') or 'Unknown'}"

        title_label = QLabel(title)
        title_label.setStyleSheet(f"color: {ThemeColors.DARK_TEXT}; font-weight: 600;")
        header_layout.addWidget(title_label)

        level_label = QLabel(threat_level.upper())
        level_label.setStyleSheet(f"color: {color}; font-size: 11px; font-weight: 600;")
        header_layout.addWidget(level_label, alignment=Qt.AlignmentFlag.AlignRight)

        layout.addLayout(header_layout)

        confidence = _as_float(detection.get("confidence"))
        timestamp = _as_float(detection.get("timestamp"))
        try:
            time_str = datetime.fromtimestamp(timestamp).strftime("%H:%M:%S") if timestamp else ""
        except (OSError, OverflowError, ValueError):
            time_str = ""

        details = QLabel(f"{int(confidence * 100)}% confidence · {time_str}")
        details.setStyleSheet(f"color: {ThemeColors.DARK_MUTED}; font-size: 11px;")
        layout.addWidget(details)

        reasons = detection.get("reasons") or []
        if isinstance(reasons, str):
            reasons = [reasons]
        if reasons:
            reasons_label = QLabel("; ".join(str(r) for r in list(reasons)[:2]))
            reasons_label.setStyleSheet(f"color: {ThemeColors.DARK_MUTED}; font-size: 11px;")
            reasons_label.setWordWrap(True)
            layout.addWidget(reasons_label)

        self.setStyleSheet(f"""
            DetectionAlert {{
                background-color: {ThemeColors.DARK_RAISED};
                border-left: 3px solid {color};
                border-radius: 4px;
            }}
        """)


class SourcesTable(QTableWidget):
    """Table displaying active traffic sources."""

    HEADERS: ClassVar[tuple[str, ...]] = (
        "Source IP",
        "Type",
        "Events/s",
        "Peak",
        "Ports",
        "SYN%",
        "Status",
    )

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._setup_ui()

    def _setup_ui(self) -> None:
        self.setColumnCount(len(self.HEADERS))
        self.setHorizontalHeaderLabels(list(self.HEADERS))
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

    def selected_ips(self) -> list[str]:
        """IPs in the currently selected rows (empty when nothing selected)."""
        model = self.selectionModel()
        if model is None:
            return []
        ips: list[str] = []
        for index in model.selectedRows():
            item = self.item(index.row(), 0)
            if item is not None and item.text():
                ips.append(item.text())
        return ips

    def update_sources(self, sources: list[dict]) -> None:
        # The table is rebuilt every refresh; remember the selection by IP
        # so a user's selection (e.g. before clicking Block) survives the
        # next timer tick instead of vanishing every two seconds.
        keep_selected = set(self.selected_ips())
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

            unsolicited = _as_float(source.get("unsolicited_rate"))
            self.setItem(row, 2, QTableWidgetItem(f"{unsolicited:.1f}"))
            self.setItem(row, 3, QTableWidgetItem(str(int(_as_float(source.get("peak_rate"))))))
            self.setItem(row, 4, QTableWidgetItem(str(int(_as_float(source.get("unique_ports"))))))
            syn_pct = int(_as_float(source.get("syn_ratio")) * 100)
            self.setItem(row, 5, QTableWidgetItem(f"{syn_pct}%"))

            status = "Blocked" if source.get("blocked") else "Active"
            status_item = QTableWidgetItem(status)
            status_item.setForeground(
                QColor(ThemeColors.DANGER if source.get("blocked") else ThemeColors.OK)
            )
            self.setItem(row, 6, status_item)

            ip_item = self.item(row, 0)
            if ip_item is not None and str(source.get("ip", "")) in keep_selected:
                ip_item.setSelected(True)


class MainWindow(QMainWindow):
    """Main application window."""

    detection_received = pyqtSignal(dict)
    blocklist_changed = pyqtSignal()

    def __init__(
        self,
        config: Config,
        service: DetectionService,
        open_browser: Callable[[], None] | None = None,
    ) -> None:
        super().__init__()
        self._config = config
        self._service = service
        self._open_browser = open_browser
        self._quitting = False
        self._cleaned_up = False
        self._tray_hint_shown = False
        self._tray_available = False
        # Keep one stable reference to the bound method: service listener
        # removal matches it by identity/equality.
        self._service_listener = self._on_service_event
        self._detections: deque[dict] = deque(maxlen=50)
        # Seed with alerts raised before the window opened; the deque is
        # newest-first (appendleft), matching _add_detection.
        for alert in service.recent_alerts():
            self._detections.appendleft(alert)
        self._setup_ui()
        self._setup_tray()
        self._connect_signals()
        # This wiring was missing entirely: the service broadcast detections
        # only to Socket.IO, so the Detections tab stayed empty forever.
        self._service.add_event_listener(self._service_listener)
        self._start_updates()
        self._refresh_detections()
        self._refresh_sources()

    # -- service events (called from the analysis thread) ---------------------

    def _on_service_event(self, event: str, payload: object) -> None:
        """Forward service events to Qt signals (thread-safe queued delivery)."""
        if event == "detection" and isinstance(payload, dict):
            self.detection_received.emit(payload)
        elif event in {"ip_blocked", "ip_unblocked"}:
            self.blocklist_changed.emit()

    # -- setup ------------------------------------------------------------------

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
            QPushButton:disabled {{
                color: {ThemeColors.DARK_MUTED};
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
        if self._open_browser is None:
            # --no-web: a dead button that silently does nothing reads as broken.
            self._open_browser_btn.setEnabled(False)
            self._open_browser_btn.setToolTip("Web dashboard disabled (--no-web)")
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

        # Detections tab -- inside a scroll area: a plain layout of up to 50
        # alert widgets would blow out the window height.
        detections_widget = QWidget()
        detections_layout = QVBoxLayout(detections_widget)
        tabs.addTab(detections_widget, "Detections")

        detections_group = QGroupBox("Recent Detections")
        detections_inner = QVBoxLayout(detections_group)
        self._detections_list = QWidget()
        self._detections_list_layout = QVBoxLayout(self._detections_list)
        self._detections_list_layout.setSpacing(8)
        self._detections_list_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(self._detections_list)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        detections_inner.addWidget(scroll)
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

        # Previously these controls were connected to nothing: changing them
        # had no effect at all.  Apply writes through to the live config
        # (the detector reads it on every tick).
        self._apply_settings_btn = QPushButton("Apply Settings")
        self._apply_settings_btn.setEnabled(False)
        self._apply_settings_btn.clicked.connect(self._apply_settings)
        self._threshold_spin.valueChanged.connect(self._settings_changed)
        self._auto_block_combo.currentIndexChanged.connect(self._settings_changed)
        detection_layout.addWidget(self._apply_settings_btn)

        settings_layout.addWidget(detection_group)
        settings_layout.addStretch()

        # Status bar
        self._status_bar = QStatusBar()
        self.setStatusBar(self._status_bar)
        self._status_bar.showMessage(f"Monitoring mode: {self._service.mode}")

    def _make_icon(self) -> QIcon:
        try:
            icon = self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon)
            if not icon.isNull():
                return icon
        except Exception:  # a tray/window icon is cosmetic; never fatal
            pass
        return QIcon()

    def _setup_tray(self) -> None:
        """Set up system tray icon."""
        self._tray_icon = QSystemTrayIcon(self)
        # A QSystemTrayIcon with no icon is invisible on Windows -- one of
        # the reasons the old "minimise to tray" felt like the app vanished.
        icon = self._make_icon()
        if not icon.isNull():
            self._tray_icon.setIcon(icon)
            self.setWindowIcon(icon)
        self._tray_icon.setToolTip("DDoS Detection System")

        tray_menu = QMenu()

        show_action = QAction("Show Dashboard", self)
        show_action.triggered.connect(self._show_window)
        tray_menu.addAction(show_action)

        browser_action = QAction("Open in Browser", self)
        browser_action.triggered.connect(self._on_open_browser)
        browser_action.setEnabled(self._open_browser is not None)
        tray_menu.addAction(browser_action)

        tray_menu.addSeparator()

        quit_action = QAction("Quit", self)
        # Connecting this to close() could never quit: closeEvent hid the
        # tray icon and accepted the close.
        quit_action.triggered.connect(self._quit_app)
        tray_menu.addAction(quit_action)

        self._tray_icon.setContextMenu(tray_menu)
        self._tray_icon.activated.connect(self._on_tray_activated)
        self._tray_available = QSystemTrayIcon.isSystemTrayAvailable()
        if self._tray_available:
            self._tray_icon.show()

    def _connect_signals(self) -> None:
        """Connect signals for thread-safe UI updates."""
        self.detection_received.connect(self._add_detection)
        self.blocklist_changed.connect(self._refresh_sources)

    def _start_updates(self) -> None:
        """Start periodic UI updates."""
        self._update_timer = QTimer(self)
        self._update_timer.timeout.connect(self._refresh_sources)
        self._update_timer.start(2000)  # Update every 2 seconds

    # -- tray / window lifecycle ------------------------------------------------

    def _show_window(self) -> None:
        self.show()
        self.raise_()
        self.activateWindow()

    def _quit_app(self) -> None:
        """Really quit (tray Quit, or close when no tray is available)."""
        self._quitting = True
        self.close()
        QApplication.quit()

    def shutdown(self) -> None:
        """Detach from the service and stop timers. Safe to call repeatedly."""
        if self._cleaned_up:
            return
        self._cleaned_up = True
        with contextlib.suppress(Exception):
            self._service.remove_event_listener(self._service_listener)
        timer = getattr(self, "_update_timer", None)
        if timer is not None:
            timer.stop()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason == QSystemTrayIcon.ActivationReason.DoubleClick:
            self._show_window()

    def _on_open_browser(self) -> None:
        if self._open_browser is not None:
            self._open_browser()

    # -- settings ---------------------------------------------------------------

    def _settings_changed(self, *_args: object) -> None:
        self._apply_settings_btn.setEnabled(True)

    def _apply_settings(self) -> None:
        """Write the Settings tab values into the live configuration."""
        threshold = float(self._threshold_spin.value())
        auto_block = self._auto_block_combo.currentIndex() == 1
        # The detector holds the service's config object; normally this is
        # the same object as ours, but set both so either topology works.
        for cfg in {
            id(self._config): self._config,
            id(self._service.config): self._service.config,
        }.values():
            cfg.rate_threshold = threshold
            cfg.auto_block = auto_block
        self._apply_settings_btn.setEnabled(False)
        self._status_bar.showMessage(
            f"Settings applied: rate threshold {threshold:.0f} events/s, "
            f"auto-block {'enabled' if auto_block else 'disabled'}"
        )

    # -- refresh / stats ----------------------------------------------------------

    def _refresh_sources(self) -> None:
        """Refresh sources table and stats from the service."""
        try:
            # One snapshot for cards + table, and one blocklist set for all
            # rows (was: overview() + snapshot() + is_blocked() per source,
            # each re-snapshotting/re-locking on the UI thread).
            overview, sources = self._service.overview_and_sources()
            self._update_stats(overview)
            blocked = self._service.blocked_addresses()
            sources_data = [
                {
                    "ip": s.ip,
                    "events": s.events,
                    "unsolicited_rate": s.unsolicited_rate,
                    "peak_rate": s.peak_rate,
                    "unique_ports": s.unique_ports,
                    "syn_ratio": s.syn_ratio,
                    "peer": s.peer,
                    "blocked": s.ip in blocked,
                }
                for s in sources
            ]
            self._sources_table.update_sources(sources_data)

            # Update mode badge
            mode = overview.get("mode", "idle")
            if mode in ("capture", "connections"):
                badge_color = ThemeColors.OK
                badge_bg = "rgba(52, 211, 153, 0.15)"
            elif mode in ("demo", "pcap"):
                badge_color = ThemeColors.WARN
                badge_bg = "rgba(251, 191, 36, 0.15)"
            else:
                badge_color = ThemeColors.DARK_MUTED
                badge_bg = "rgba(143, 161, 187, 0.15)"
            self._status_badge.setText(str(mode).upper())
            self._status_badge.setStyleSheet(f"""
                color: {badge_color};
                background-color: {badge_bg};
                border: 1px solid {badge_color};
                border-radius: 999px;
                padding: 2px 12px;
                font-size: 11px;
                font-weight: 600;
            """)

            # Update status bar
            if overview.get("monitor_error"):
                self._status_bar.showMessage(f"Error: {overview['monitor_error']}")
            else:
                self._status_bar.showMessage(
                    f"Mode: {mode} | Uptime: {int(_as_float(overview.get('uptime')))}s"
                )

        except Exception as e:
            self._status_bar.showMessage(f"Error refreshing: {e}")

    def _update_stats(self, overview: dict) -> None:
        """Update status cards."""
        total_events = int(_as_float(overview.get("total_events")))
        total_bytes = int(_as_float(overview.get("total_bytes")))
        self._total_card.set_value(f"{total_events:,}", self._format_bytes(total_bytes))

        global_data = overview.get("global") or {}
        self._rate_card.set_value(f"{_as_float(global_data.get('rate')):.1f}/s")
        self._unsolicited_card.set_value(f"{_as_float(global_data.get('unsolicited_rate')):.1f}/s")

        self._sources_card.set_value(str(int(_as_float(overview.get("active_sources")))))
        blocked = int(_as_float(overview.get("blocked_count")))
        self._blocked_card.set_value(str(blocked), danger=blocked > 0)
        self._detections_card.set_value(str(int(_as_float(overview.get("alerts_count")))))

    @staticmethod
    def _format_bytes(bytes_val: int) -> str:
        """Format bytes to human readable."""
        value = max(_as_float(bytes_val), 0.0)
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if value < 1024:
                return f"{value:.1f} {unit}"
            value /= 1024
        return f"{value:.1f} PB"

    # -- detections ---------------------------------------------------------------

    def _add_detection(self, detection: dict) -> None:
        """Add a detection alert to the list."""
        self._detections.appendleft(detection)
        self._refresh_detections()
        threat = str(detection.get("threat_level") or "").lower()
        if threat in {"high", "critical"} and self._tray_available:
            what = (
                "Traffic flood detected"
                if detection.get("scope") == "global"
                else f"Suspicious source {detection.get('ip') or 'unknown'}"
            )
            reasons = detection.get("reasons") or []
            body = "; ".join(str(r) for r in reasons) if not isinstance(reasons, str) else reasons
            self._tray_icon.showMessage(
                "DDoS Detection", f"{what}: {body}"[:160], QSystemTrayIcon.MessageIcon.Warning
            )

    def _refresh_detections(self) -> None:
        """Refresh the detections list."""
        # Clear existing widgets
        while self._detections_list_layout.count():
            item = self._detections_list_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

        if not self._detections:
            empty = QLabel("No detections yet")
            empty.setStyleSheet(f"color: {ThemeColors.DARK_MUTED};")
            self._detections_list_layout.addWidget(empty)
            return

        # Add detection widgets (the Detections card count is owned by
        # _update_stats from service.overview(); overwriting it here with
        # len(local deque) made the two disagree.)
        for detection in list(self._detections)[:20]:
            widget = DetectionAlert(detection)
            self._detections_list_layout.addWidget(widget)

    # -- actions --------------------------------------------------------------------

    def _block_selected(self) -> None:
        """Block selected IP addresses."""
        ips = self._sources_table.selected_ips()
        if not ips:
            self._status_bar.showMessage("Select a source row first, then Block Selected")
            return
        refused: list[str] = []
        blocked: list[str] = []
        for ip in ips:
            entry = self._service.block(ip, reason="manual block from GUI")
            (blocked if entry is not None else refused).append(ip)
        if refused:
            self._status_bar.showMessage(
                f"Refused to block {', '.join(refused)} (invalid, local or loopback address)"
            )
        elif blocked:
            self._status_bar.showMessage(f"Blocked {', '.join(blocked)}")
        self._refresh_sources()

    def _unblock_selected(self) -> None:
        """Unblock selected IP addresses."""
        ips = self._sources_table.selected_ips()
        if not ips:
            self._status_bar.showMessage("Select a source row first, then Unblock Selected")
            return
        removed: list[str] = []
        failed: list[str] = []
        for ip in ips:
            try:
                entry = self._service.unblock(ip)
            except ValidationError:
                failed.append(ip)
                continue
            if entry is not None:
                removed.append(ip)
        if failed:
            self._status_bar.showMessage(
                f"Could not unblock invalid address(es): {', '.join(failed)}"
            )
        elif removed:
            self._status_bar.showMessage(f"Unblocked {', '.join(removed)}")
        else:
            self._status_bar.showMessage("Selected address(es) were not blocked")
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

    def closeEvent(self, event: QCloseEvent) -> None:
        """Handle window close: minimise to tray when a tray exists, else quit.

        The old handler hid *both* the window and the tray icon while
        accepting the close, and the tray Quit action called close() -- so
        once closed, the process was unreachable except via Task Manager.
        """
        if self._quitting or not self._tray_available:
            self.shutdown()
            if self._tray_icon is not None:
                self._tray_icon.hide()
            event.accept()
            return
        event.ignore()
        self.hide()
        if not self._tray_hint_shown:
            self._tray_hint_shown = True
            self._tray_icon.showMessage(
                "DDoS Detection",
                "Still monitoring in the background. "
                "Double-click the tray icon to open, or use Quit in the tray menu to exit.",
                QSystemTrayIcon.MessageIcon.Information,
            )


def run_app(
    config: Config,
    service: DetectionService,
    open_browser: Callable[[], None] | None = None,
) -> int:
    """Run the desktop application."""
    # Pass only argv[0]: sys.argv may contain app-level flags (--demo,
    # --no-web) that Qt's own argument parser does not understand.
    app = QApplication.instance() or QApplication(
        [sys.argv[0] if sys.argv else "ddos-detection-gui"]
    )
    app.setApplicationName("DDoS Detection")
    app.setQuitOnLastWindowClosed(False)

    window = MainWindow(config, service, open_browser)
    window.show()

    try:
        return app.exec()
    finally:
        window.shutdown()
