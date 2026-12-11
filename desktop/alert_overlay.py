"""
CyberGuard Desktop - Bottom-Right Desktop Threat Alert Notification
Displays non-intrusive, non-focus-stealing floating cards in the bottom-right corner
of the active display with localized severity headlines, auto-dismiss, and multi-monitor support.
"""

from typing import Optional
from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QFrame
)
from PySide6.QtCore import Qt, Signal, QTimer
from PySide6.QtGui import QCursor, QGuiApplication
from config import APP_CONFIG
from utils.i18n import (
    NOTIFICATION_SEVERITY_HEADLINES,
    notif_lang_to_ui_lang,
    tr,
)
from utils.privacy import redact_sensitive_info


def compute_bottom_right_position(
    overlay_width: int,
    overlay_height: int,
    monitor_id: Optional[int] = None,
    margin_x: int = 24,
    margin_y: int = 24,
):
    """
    Determine bottom-right (x, y) coordinates on the target monitor's availableGeometry
    (respecting Windows taskbar and multi-monitor layouts).
    """
    screens = QGuiApplication.screens()
    target_screen = None

    if monitor_id is not None and 1 <= monitor_id <= len(screens):
        target_screen = screens[monitor_id - 1]
    if target_screen is None:
        target_screen = QGuiApplication.screenAt(QCursor.pos())
    if target_screen is None:
        target_screen = QGuiApplication.primaryScreen()

    if target_screen is None:
        return 100, 100

    avail = target_screen.availableGeometry()
    x = avail.x() + avail.width() - overlay_width - margin_x
    y = avail.y() + avail.height() - overlay_height - margin_y
    return x, y


class ThreatAlertOverlay(QDialog):
    """
    Floating desktop alert notification card.
    Non-focus-stealing (WA_ShowWithoutActivating + WindowDoesNotAcceptFocus),
    consistent with CyberGuard's circular HUD dark theme.
    """
    view_details_requested = Signal(dict)
    report_requested = Signal(dict)

    def __init__(
        self,
        threat_data: dict,
        parent=None,
        ui_language: Optional[str] = None,
        notification_language: Optional[str] = None,
        duration_sec: Optional[float] = None,
    ):
        super().__init__(parent)
        self.threat_data = threat_data
        self.notification_language = notification_language or getattr(
            APP_CONFIG, "notification_language", "en-IN"
        )
        self.ui_language = ui_language or notif_lang_to_ui_lang(self.notification_language)
        self.duration_sec = (
            duration_sec
            if duration_sec is not None
            else float(getattr(APP_CONFIG, "notification_duration_sec", 8.0))
        )

        self.setWindowTitle("CyberGuard Security Alert")
        self.setWindowFlags(
            Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.Tool
            | Qt.WindowType.WindowDoesNotAcceptFocus
        )
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, False)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setFixedSize(460, 260)

        self._auto_close_timer = QTimer(self)
        self._auto_close_timer.setSingleShot(True)
        self._auto_close_timer.timeout.connect(self.close)

        self._init_ui()
        if self.duration_sec > 0:
            self._auto_close_timer.start(int(self.duration_sec * 1000))

    def _init_ui(self):
        score = self.threat_data.get("score", 0)
        raw_sev = str(self.threat_data.get("severity", "Suspicious")).capitalize()
        severity = raw_sev.upper()
        categories = self.threat_data.get("categories", [])
        reasons = self.threat_data.get("reasons", [])

        if severity == "CRITICAL":
            accent_color = "#EF4444"
            bg_accent = "#450A0A"
        elif severity == "HIGH":
            accent_color = "#F59E0B"
            bg_accent = "#451A03"
        else:
            accent_color = "#0EA5E9"
            bg_accent = "#082F49"

        self.setStyleSheet(f"""
            QDialog {{
                background-color: #0B1120;
                border: 1.5px solid {accent_color};
                border-radius: 12px;
                color: #F8FAFC;
                font-family: 'Segoe UI', sans-serif;
            }}
            QLabel {{
                color: #F8FAFC;
            }}
            QPushButton {{
                background-color: #131E32;
                color: #F8FAFC;
                border: 1px solid #334155;
                border-radius: 8px;
                padding: 6px 14px;
                font-size: 11px;
                font-weight: 600;
            }}
            QPushButton:hover {{
                background-color: #1E293B;
            }}
            QPushButton#actionBtn {{
                background-color: {accent_color};
                color: #FFFFFF;
                font-weight: 700;
                border: none;
            }}
            QPushButton#actionBtn:hover {{
                background-color: {accent_color};
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        # Top row: Shield + Brand + Severity Pill
        header = QHBoxLayout()
        icon_lbl = QLabel("🛡️")
        icon_lbl.setStyleSheet("font-size: 20px;")
        header.addWidget(icon_lbl)

        title_vbox = QVBoxLayout()
        title_vbox.setSpacing(2)
        brand_lbl = QLabel(
            self.threat_data.get("title_override") or "CYBERGUARD SECURITY ALERT"
        )
        brand_lbl.setStyleSheet(
            "font-size: 10px; font-weight: 800; letter-spacing: 1.1px; color: #94A3B8;"
        )

        lang_headlines = NOTIFICATION_SEVERITY_HEADLINES.get(
            self.notification_language,
            NOTIFICATION_SEVERITY_HEADLINES["en-IN"],
        )
        headline_text = (
            self.threat_data.get("visual_headline")
            or lang_headlines.get(raw_sev, f"{severity} THREAT DETECTED")
        )
        if self.threat_data.get("is_data_loss"):
            headline_text = tr("data_loss_alert", self.ui_language)

        headline_lbl = QLabel(headline_text)
        headline_lbl.setStyleSheet(f"font-size: 14px; font-weight: 800; color: {accent_color};")
        title_vbox.addWidget(brand_lbl)
        title_vbox.addWidget(headline_lbl)
        header.addLayout(title_vbox)
        header.addStretch()

        pill_lbl = QLabel(f"{severity} · {score}/100")
        pill_lbl.setStyleSheet(f"""
            background-color: {bg_accent};
            color: {accent_color};
            border: 1px solid {accent_color};
            border-radius: 6px;
            font-size: 11px;
            font-weight: 800;
            padding: 3px 8px;
            font-family: monospace;
        """)
        header.addWidget(pill_lbl)
        layout.addLayout(header)

        divider = QFrame()
        divider.setFrameShape(QFrame.Shape.HLine)
        divider.setStyleSheet("color: #1E293B;")
        layout.addWidget(divider)

        cats_text = ", ".join(categories) if categories else "Suspicious Signals"
        cat_lbl = QLabel(f"<b>Categories:</b> {cats_text}")
        cat_lbl.setStyleSheet("font-size: 11px; color: #38BDF8;")
        cat_lbl.setWordWrap(True)
        layout.addWidget(cat_lbl)

        # Short sanitized explanation (no raw secrets)
        if self.threat_data.get("visual_body"):
            sanitized_reasons = [redact_sensitive_info(str(self.threat_data["visual_body"]))]
        elif reasons:
            sanitized_reasons = [redact_sensitive_info(str(r)) for r in reasons[:2]]
        else:
            sanitized_reasons = ["Suspicious phishing or social engineering pattern detected on screen."]
        reason_box = QLabel("\n• ".join([sanitized_reasons[0]] + sanitized_reasons[1:]))
        reason_box.setText(f"• {chr(10).join(sanitized_reasons)}")
        reason_box.setWordWrap(True)
        reason_box.setStyleSheet("""
            background-color: #131E32;
            border: 1px solid #1E293B;
            border-radius: 8px;
            padding: 8px 10px;
            font-size: 11px;
            color: #E2E8F0;
        """)
        layout.addWidget(reason_box, stretch=1)

        btn_row = QHBoxLayout()
        privacy_note = QLabel("Local Analysis • Non-blocking")
        privacy_note.setStyleSheet("font-size: 10px; color: #64748B;")
        btn_row.addWidget(privacy_note)
        btn_row.addStretch()

        report_btn = QPushButton(tr("btn_report", self.ui_language))
        report_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        report_btn.clicked.connect(self._on_report_requested)
        btn_row.addWidget(report_btn)

        details_btn = QPushButton(tr("btn_details", self.ui_language))
        details_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        details_btn.clicked.connect(self._on_view_details)
        btn_row.addWidget(details_btn)

        dismiss_btn = QPushButton(tr("btn_dismiss", self.ui_language))
        dismiss_btn.setObjectName("actionBtn")
        dismiss_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        dismiss_btn.clicked.connect(self.close)
        btn_row.addWidget(dismiss_btn)

        layout.addLayout(btn_row)

    def position_bottom_right(self, monitor_id: Optional[int] = None) -> None:
        x, y = compute_bottom_right_position(
            self.width(),
            self.height(),
            monitor_id=monitor_id or self.threat_data.get("monitor_id"),
        )
        self.move(x, y)

    def _on_view_details(self):
        self._auto_close_timer.stop()
        self.view_details_requested.emit(self.threat_data)
        self.close()

    def _on_report_requested(self):
        self._auto_close_timer.stop()
        self.report_requested.emit(self.threat_data)
        self.close()
