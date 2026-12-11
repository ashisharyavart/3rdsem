"""
CyberGuard Desktop - Official Cyber Crime Reporting Guidance Dialog
Provides immediate safe steps, Helpline 1930 guidance, a user-initiated
link to https://cybercrime.gov.in/, and sanitized incident summary export.
"""

from typing import Dict, Any, Optional
from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QTextEdit
)
from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QGuiApplication

from config import APP_CONFIG
from detection.threat_taxonomy import THREAT_CATEGORIES
from utils.i18n import tr
from utils.privacy import redact_sensitive_info


CYBERCRIME_PORTAL_URL = "https://cybercrime.gov.in/"
CYBERCRIME_HELPLINE = "1930"


def build_sanitized_incident_summary(threat_data: Dict[str, Any]) -> str:
    """
    Build a plain-text, credential-redacted incident summary suitable for
    pasting into an official cybercrime report form.
    """
    ts = threat_data.get("timestamp", "N/A")
    score = threat_data.get("score", 0)
    severity = threat_data.get("severity", "Unknown")
    cat_id = threat_data.get("threat_category", "GENERAL_SCAM")
    cat_label = threat_data.get("category_label") or THREAT_CATEGORIES.get(cat_id, {}).get("label", cat_id)
    domain = threat_data.get("domain") or "None extracted"
    indicators = threat_data.get("sanitized_indicators") or threat_data.get("reasons") or []

    safe_lines = [redact_sensitive_info(str(item)) for item in indicators[:5]]
    indicators_block = "\n".join(f"- {ln}" for ln in safe_lines) if safe_lines else "- Suspicious pattern flagged on screen."

    summary = (
        f"CyberGuard Desktop Incident Summary\n"
        f"Timestamp: {ts}\n"
        f"Threat Category: {cat_label} ({cat_id})\n"
        f"Risk Score: {score}/100 ({severity})\n"
        f"Suspicious Domain: {redact_sensitive_info(str(domain))}\n"
        f"Observed Indicators:\n{indicators_block}\n"
    )
    return redact_sensitive_info(summary)


class ReportingGuidanceDialog(QDialog):
    """
    Official Cyber Crime Portal (cybercrime.gov.in) & Helpline 1930 guidance dialog.
    Never automatically opens external URLs or submits user data.
    """
    def __init__(
        self,
        threat_data: Optional[Dict[str, Any]] = None,
        parent=None,
        ui_language: Optional[str] = None,
    ):
        super().__init__(parent)
        self.threat_data = threat_data or {}
        self.ui_language = ui_language or getattr(APP_CONFIG, "ui_language", "en")
        self.setWindowTitle("CyberGuard // Cyber Crime Reporting Guidance (1930)")
        self.setMinimumSize(580, 480)
        self.setModal(True)
        self._init_ui()

    def _init_ui(self):
        self.setStyleSheet("""
            QDialog {
                background-color: #0B1120;
                color: #F8FAFC;
                font-family: 'Segoe UI', -apple-system, sans-serif;
            }
            QLabel {
                color: #E2E8F0;
                font-size: 12px;
            }
            QTextEdit {
                background-color: #131E32;
                border: 1px solid #1E293B;
                border-radius: 8px;
                color: #E2E8F0;
                font-family: 'Consolas', monospace;
                font-size: 11px;
                padding: 8px;
            }
            QPushButton {
                background-color: #1E293B;
                color: #F8FAFC;
                border: 1px solid #334155;
                border-radius: 6px;
                padding: 8px 16px;
                font-size: 12px;
                font-weight: 600;
            }
            QPushButton:hover {
                background-color: #334155;
            }
            QPushButton#portalBtn {
                background-color: #0EA5E9;
                color: #FFFFFF;
                border: none;
            }
            QPushButton#portalBtn:hover {
                background-color: #0284C7;
            }
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(12)

        # Header
        hdr = QLabel(tr("report_title", self.ui_language))
        hdr.setStyleSheet("font-size: 13px; font-weight: 800; letter-spacing: 0.8px; color: #38BDF8;")
        layout.addWidget(hdr)

        # Helpline 1930 Callout Card
        helpline_card = QFrame()
        helpline_card.setStyleSheet("""
            background-color: #450A0A;
            border: 1.5px solid #EF4444;
            border-radius: 8px;
            padding: 10px;
        """)
        hl_layout = QVBoxLayout(helpline_card)
        hl_layout.setSpacing(4)
        hl_title = QLabel(tr("report_helpline", self.ui_language))
        hl_title.setStyleSheet("font-size: 14px; font-weight: 800; color: #FCA5A5;")
        hl_sub = QLabel(
            "If money was transferred or an OTP/UPI request was approved, call 1930 immediately "
            "and freeze your bank card or UPI account."
        )
        hl_sub.setWordWrap(True)
        hl_sub.setStyleSheet("font-size: 11px; color: #FECACA;")
        hl_layout.addWidget(hl_title)
        hl_layout.addWidget(hl_sub)
        layout.addWidget(helpline_card)

        # Recommended Safe Next Steps
        cat_id = self.threat_data.get("threat_category", "GENERAL_SCAM")
        action = (
            self.threat_data.get("recommended_user_action")
            or THREAT_CATEGORIES.get(cat_id, {}).get("action")
            or "Do not share OTPs, PINs, or transfer funds."
        )
        steps_card = QFrame()
        steps_card.setStyleSheet("background-color: #131E32; border: 1px solid #1E293B; border-radius: 8px; padding: 10px;")
        steps_layout = QVBoxLayout(steps_card)
        steps_layout.setSpacing(4)
        steps_hdr = QLabel("RECOMMENDED SAFE NEXT STEPS")
        steps_hdr.setStyleSheet("font-size: 10px; font-weight: 800; color: #94A3B8; letter-spacing: 0.8px;")
        steps_body = QLabel(
            f"• {action}\n"
            "• Do not call phone numbers listed inside suspicious popups.\n"
            "• Take note of the transaction ID or sender details before reporting on the official portal."
        )
        steps_body.setWordWrap(True)
        steps_layout.addWidget(steps_hdr)
        steps_layout.addWidget(steps_body)
        layout.addWidget(steps_card)

        # Sanitized Summary Preview
        sum_lbl = QLabel("Sanitized Incident Summary (secrets automatically redacted):")
        sum_lbl.setStyleSheet("font-size: 11px; color: #94A3B8;")
        layout.addWidget(sum_lbl)

        self.summary_box = QTextEdit()
        self.summary_box.setReadOnly(True)
        self.summary_box.setPlainText(build_sanitized_incident_summary(self.threat_data))
        layout.addWidget(self.summary_box, stretch=1)

        self.copy_status_lbl = QLabel("")
        self.copy_status_lbl.setStyleSheet("font-size: 11px; color: #10B981;")
        layout.addWidget(self.copy_status_lbl)

        # Action Buttons
        btn_row = QHBoxLayout()
        self.copy_btn = QPushButton(tr("report_copy_btn", self.ui_language))
        self.copy_btn.clicked.connect(self.copy_summary)
        btn_row.addWidget(self.copy_btn)

        self.portal_btn = QPushButton(tr("report_portal_btn", self.ui_language))
        self.portal_btn.setObjectName("portalBtn")
        self.portal_btn.clicked.connect(self.open_portal)
        btn_row.addWidget(self.portal_btn)

        btn_row.addStretch()
        self.close_btn = QPushButton("Close")
        self.close_btn.clicked.connect(self.accept)
        btn_row.addWidget(self.close_btn)
        layout.addLayout(btn_row)

    def copy_summary(self) -> None:
        clipboard = QGuiApplication.clipboard()
        if clipboard:
            clipboard.setText(self.summary_box.toPlainText())
        self.copy_status_lbl.setText(tr("report_copied_msg", self.ui_language))

    def open_portal(self) -> None:
        QDesktopServices.openUrl(QUrl(CYBERCRIME_PORTAL_URL))

