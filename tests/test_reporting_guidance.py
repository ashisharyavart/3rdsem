"""
CyberGuard Desktop - Cyber Crime Portal (1930) Reporting Guidance Tests
Verifies sanitized incident summary redaction, clipboard copy, explicit user-only
portal launch, and Alert Overlay / ThreatDetailsDialog integration.
"""

import sys
from PySide6.QtCore import QUrl
from PySide6.QtWidgets import QApplication, QPushButton

from desktop.alert_overlay import ThreatAlertOverlay
from desktop.reporting_dialog import (
    CYBERCRIME_PORTAL_URL,
    ReportingGuidanceDialog,
    build_sanitized_incident_summary,
)


def test_sanitized_incident_summary_redacts_secrets():
    threat = {
        "timestamp": "2026-12-11 08:25:00",
        "score": 88,
        "severity": "Critical",
        "threat_category": "OTP_THEFT",
        "domain": "192.168.1.45",
        "sanitized_indicators": [
            "OTP: 482910 requested",
            "password: DemoSecret123",
        ],
    }
    summary = build_sanitized_incident_summary(threat)
    assert "482910" not in summary
    assert "DemoSecret123" not in summary
    assert "[REDACTED]" in summary
    assert "[REDACTED-PWD]" in summary
    assert "OTP_THEFT" in summary
    assert "88/100" in summary


def test_reporting_dialog_copy_and_explicit_portal_open(monkeypatch):
    app = QApplication.instance() or QApplication(sys.argv)
    opened_urls = []
    monkeypatch.setattr(
        "desktop.reporting_dialog.QDesktopServices.openUrl",
        lambda url: opened_urls.append(url.toString()) or True,
    )

    threat = {
        "timestamp": "2026-12-11 08:25:00",
        "score": 88,
        "severity": "Critical",
        "threat_category": "OTP_THEFT",
        "domain": "192.168.1.45",
        "sanitized_indicators": ["Message requests an OTP or verification code"],
    }
    dlg = ReportingGuidanceDialog(threat, ui_language="en")
    try:
        # Must NEVER auto-open URL on dialog creation
        assert opened_urls == []

        dlg.copy_summary()
        assert "OTP_THEFT" in QApplication.clipboard().text()
        assert "copied" in dlg.copy_status_lbl.text().lower()

        dlg.open_portal()
        assert opened_urls == [CYBERCRIME_PORTAL_URL]
    finally:
        dlg.close()


def test_alert_overlay_emits_report_requested():
    app = QApplication.instance() or QApplication(sys.argv)
    threat = {
        "score": 85,
        "severity": "Critical",
        "categories": ["Credential Theft"],
        "threat_category": "OTP_THEFT",
        "reasons": ["Message requests an OTP"],
    }
    overlay = ThreatAlertOverlay(threat, duration_sec=0)
    emitted = []
    overlay.report_requested.connect(emitted.append)
    try:
        report_btns = [b for b in overlay.findChildren(QPushButton) if "1930" in b.text()]
        assert len(report_btns) == 1
        report_btns[0].click()
        assert len(emitted) == 1
        assert emitted[0]["threat_category"] == "OTP_THEFT"
    finally:
        overlay.close()

