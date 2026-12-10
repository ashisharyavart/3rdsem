"""
CyberGuard Desktop - Context-Aware Multilingual Voice Intelligence Tests
Verifies 13-category taxonomy mapping, 4-language x 3-severity distinct phrasing,
category-group speaker selection, cache key structure, visual+voice sync,
no sensitive leakage, offline fallback, and API failure resilience.
"""

import sys
import wave
from pathlib import Path
import pytest
from PySide6.QtWidgets import QApplication, QLabel

from config import CyberGuardConfig
from detection.scam_rules import ScamRuleEngine
from detection.url_analyzer import URLAnalyzer
from detection.risk_engine import RiskEngine
from detection.threat_taxonomy import THREAT_CATEGORIES, classify_threat
from desktop.main_window import MainWindow
from desktop.voice_message_engine import (
    MESSAGE_LIBRARY,
    TEMPLATE_VERSION,
    ThreatVoiceContext,
    VoiceMessageEngine,
)
from desktop.voice_notifier import VoiceNotifier, _generate_offline_chime_wav


CATEGORY_SAMPLES = [
    ("OTP_THEFT", "URGENT: Enter your OTP 482910 to verify your account immediately."),
    ("UPI_FRAUD", "Approve the UPI request or scan this QR to receive ₹5000 immediately."),
    ("BANK_IMPERSONATION", "Dear customer, State Bank security verification team requires confirmation now."),
    ("FAKE_KYC", "Dear customer, your KYC verification has expired today. Click here to update."),
    ("PHISHING_URL", "Login at http://paypal.com.account-verify-security.xyz/login"),
    ("CREDENTIAL_THEFT", "Urgent: Verify your password and ATM PIN to unlock your card."),
    ("FAKE_JOB", "Guaranteed employment! Pay registration fee of $99 for starter kit to get the job."),
    ("COURIER_SCAM", "FedEx courier delivery: parcel pending customs fee payment right now."),
    ("REMOTE_ACCESS", "Tech support alert: Install AnyDesk and share your screen code immediately."),
    ("ELECTRICITY_SCAM", "Final notice: Your electricity supply will be disconnected tonight. Pay bill now."),
    ("MALWARE_DOWNLOAD", "Urgent update required: Download update_patch.apk and install immediately."),
    ("INVESTMENT_SCAM", "Guaranteed returns of 25% daily! 100% risk-free crypto investment scheme."),
    ("GENERAL_SCAM", "Final notice! You have won a prize award, act right now without delay."),
]


@pytest.mark.parametrize("expected_cat,sample_text", CATEGORY_SAMPLES)
def test_taxonomy_maps_all_13_categories(expected_cat, sample_text):
    rules = ScamRuleEngine()
    urls = URLAnalyzer()
    risk = RiskEngine()

    r_res = rules.analyze(sample_text)
    u_res = urls.analyze_all(sample_text)
    k_res = risk.calculate_risk(r_res, u_res)
    classified = classify_threat(r_res, u_res, k_res)

    assert classified.primary_category == expected_cat
    assert classified.recommended_user_action
    assert 0.0 < classified.confidence <= 1.0


def test_all_categories_languages_severities_distinct_and_safe():
    engine = VoiceMessageEngine()
    languages = ["en-IN", "hi-IN", "kn-IN", "te-IN"]
    severities = ["Suspicious", "High", "Critical"]

    for lang in languages:
        seen_by_cat = set()
        for cat_id in THREAT_CATEGORIES:
            sev_texts = []
            for sev in severities:
                msg = engine.build_alert_message(
                    ThreatVoiceContext(
                        threat_category=cat_id,
                        severity=sev,
                        confidence=0.9,
                        detected_risk_indicators=["Safe indicator"],
                        selected_language=lang,
                    )
                )
                assert msg.spoken_text.strip()
                assert "http://" not in msg.spoken_text.lower()
                assert "482910" not in msg.spoken_text
                sev_texts.append(msg.spoken_text)

            # All 3 severities must produce distinct wording
            assert len(set(sev_texts)) == 3, f"{cat_id}/{lang} repeated severity wording"
            seen_by_cat.add(sev_texts[1])  # High severity text

        # Unrelated categories must not collapse into identical generic messages
        assert len(seen_by_cat) == len(THREAT_CATEGORIES)


def test_distinct_category_group_speakers_and_cache_key(tmp_path):
    app = QApplication.instance() or QApplication(sys.argv)
    engine = VoiceMessageEngine()
    notifier = VoiceNotifier(config=CyberGuardConfig(notification_language="en-IN"), cache_dir=tmp_path)
    try:
        otp_msg = engine.build_alert_message(ThreatVoiceContext("OTP_THEFT", "Critical", selected_language="en-IN"))
        upi_msg = engine.build_alert_message(ThreatVoiceContext("UPI_FRAUD", "High", selected_language="en-IN"))
        job_msg = engine.build_alert_message(ThreatVoiceContext("FAKE_JOB", "Suspicious", selected_language="en-IN"))

        # Distinct category groups receive distinct speakers
        assert otp_msg.speaker != upi_msg.speaker
        assert upi_msg.speaker != job_msg.speaker

        # Cache key includes category + severity + language + speaker + template_version
        c_path = notifier.get_cached_clip_path(
            language_code=otp_msg.language_code,
            speaker=otp_msg.speaker,
            severity=otp_msg.severity,
            category_id=otp_msg.category_id,
            template_version=otp_msg.template_version,
        )
        assert c_path.name == f"OTP_THEFT__Critical__en-IN__{otp_msg.speaker}__{TEMPLATE_VERSION}.wav"

        _generate_offline_chime_wav(c_path, "Critical")
        resolved, is_cached = notifier.resolve_audio_file(
            language_code=otp_msg.language_code,
            speaker=otp_msg.speaker,
            severity=otp_msg.severity,
            category_id=otp_msg.category_id,
            spoken_text=otp_msg.spoken_text,
            template_version=otp_msg.template_version,
        )
        assert is_cached is True
        assert resolved == c_path
    finally:
        notifier.stop()


def test_visual_and_voice_notification_synchronized(tmp_path):
    app = QApplication.instance() or QApplication(sys.argv)
    cfg = CyberGuardConfig(
        notification_language="en-IN",
        enable_desktop_notifications=True,
        enable_alert_overlay=True,
        enable_voice_notifications=True,
    )
    win = MainWindow(config=cfg)
    win.voice_notifier = VoiceNotifier(config=cfg, cache_dir=tmp_path)
    try:
        threat_payload = {
            "score": 88,
            "severity": "Critical",
            "categories": ["Credential Theft"],
            "threat_category": "OTP_THEFT",
            "sanitized_indicators": ["Message requests an OTP or verification code"],
            "reasons": ["OTP: 991122 requested"],
            "monitor_id": 1,
        }
        played = []
        win.voice_notifier.playback_started.connect(lambda l, s: played.append((l, s)))
        win.notify_threat(threat_payload)

        assert win.active_alert is not None
        labels_text = " ".join(lbl.text() for lbl in win.active_alert.findChildren(QLabel))
        assert "OTP THEFT" in labels_text
        assert "991122" not in labels_text
        assert played == [("en-IN", "Critical")]
    finally:
        if win.active_alert:
            win.active_alert.close()
        win.voice_notifier.stop()
        win.tray.hide()
        win.close()


def test_api_failure_gracefully_uses_offline_fallback(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication(sys.argv)
    monkeypatch.setenv("SARVAM_API_KEY", "invalid_test_key")

    # Simulate SarvamAI SDK failure
    import sarvamai
    monkeypatch.setattr(sarvamai, "SarvamAI", lambda **kw: (_ for _ in ()).throw(RuntimeError("network down")))

    cfg = CyberGuardConfig(notification_language="hi-IN", enable_voice_notifications=True)
    notifier = VoiceNotifier(config=cfg, cache_dir=tmp_path)
    try:
        played = []
        notifier.playback_started.connect(lambda l, s: played.append((l, s)))
        ok = notifier.enqueue_alert("High", threat_signature="api_fail_test", threat_category="UPI_FRAUD")
        assert ok is True
        assert played == [("hi-IN", "High")]
        fb = notifier.get_offline_fallback_path("High")
        with wave.open(str(fb), "rb") as wf:
            assert wf.getnframes() > 0
    finally:
        notifier.stop()

