"""
CyberGuard Desktop - Multilingual Voice Alerts & Desktop Notification Tests
Covers all 4 languages (en-IN, hi-IN, kn-IN, te-IN), bottom-right multi-monitor
non-focus-stealing notification cards, alert queue/priority/dedup/cooldown,
offline/missing-key/missing-cache fallbacks, and Settings Save visibility.
"""

import os
import sys
import time
import wave
from pathlib import Path
import pytest
from PySide6.QtCore import QRect, Qt
from PySide6.QtWidgets import QApplication, QLabel

from config import CyberGuardConfig
from desktop.alert_overlay import ThreatAlertOverlay, compute_bottom_right_position
from desktop.main_window import MainWindow
from desktop.settings import SettingsDialog
from desktop.voice_notifier import VoiceNotifier, _generate_offline_chime_wav
from utils.i18n import get_default_speaker, get_voice_message, SARVAM_SPEAKERS


def _write_dummy_wav(path: Path):
    _generate_offline_chime_wav(path, "High")


@pytest.mark.parametrize("lang_code,severity,expected_snippet", [
    ("en-IN", "Suspicious", "suspicious activity"),
    ("hi-IN", "High", "उच्च जोखिम"),
    ("kn-IN", "Critical", "ಗಂಭೀರ ಭದ್ರತಾ ಎಚ್ಚರಿಕೆ"),
    ("te-IN", "Critical", "తీవ్రమైన భద్రతా హెచ్చరిక"),
])
def test_four_languages_cached_voice_playback(tmp_path, lang_code, severity, expected_snippet):
    app = QApplication.instance() or QApplication(sys.argv)
    speaker = get_default_speaker(lang_code)
    assert speaker in [s[0] for s in SARVAM_SPEAKERS[lang_code]]

    msg = get_voice_message(lang_code, severity)
    assert expected_snippet in msg
    # Privacy check: generic scripts must not contain OTPs or URLs
    assert "http" not in msg.lower()

    cfg = CyberGuardConfig(
        notification_language=lang_code,
        voice_speaker=speaker,
        enable_voice_notifications=True,
        voice_volume=80,
    )
    notifier = VoiceNotifier(config=cfg, cache_dir=tmp_path)

    # Pre-populate cached wav for this language + speaker + severity
    cached_wav = notifier.get_cached_clip_path(lang_code, speaker, severity)
    _write_dummy_wav(cached_wav)
    assert cached_wav.is_file()

    played = []
    notifier.playback_started.connect(lambda l, s: played.append((l, s)))

    ok = notifier.enqueue_alert(severity=severity, threat_signature=f"sig_{lang_code}_{severity}")
    assert ok is True
    assert played == [(lang_code, severity)]
    notifier.stop()


def test_desktop_notification_placement_and_non_focus_stealing():
    app = QApplication.instance() or QApplication(sys.argv)
    threat = {
        "score": 88,
        "severity": "Critical",
        "categories": ["Urgency", "Credential Theft"],
        "reasons": ["OTP: 482910 requested on http://evil.xyz/login"],
        "monitor_id": 1,
    }
    overlay = ThreatAlertOverlay(threat, notification_language="en-IN", duration_sec=5.0)
    overlay.position_bottom_right(monitor_id=1)

    assert overlay.testAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating) is True
    assert bool(overlay.windowFlags() & Qt.WindowType.WindowDoesNotAcceptFocus) is True

    # Verify bottom-right placement inside primary screen availableGeometry
    avail = app.primaryScreen().availableGeometry()
    assert overlay.x() + overlay.width() <= avail.x() + avail.width()
    assert overlay.y() + overlay.height() <= avail.y() + avail.height()

    # Verify raw OTP is redacted inside card text
    labels_text = " ".join(lbl.text() for lbl in overlay.findChildren(QLabel))
    assert "482910" not in labels_text
    overlay.close()


def test_voice_and_visual_independent_toggles(tmp_path):
    app = QApplication.instance() or QApplication(sys.argv)

    # 1. Visual OFF, Voice ON
    cfg1 = CyberGuardConfig(
        enable_desktop_notifications=False,
        enable_alert_overlay=False,
        enable_voice_notifications=True,
    )
    win1 = MainWindow(config=cfg1)
    win1.voice_notifier = VoiceNotifier(config=cfg1, cache_dir=tmp_path)
    try:
        win1.notify_threat({"score": 75, "severity": "High", "categories": ["Urgency"], "reasons": ["Test"]})
        assert win1.active_alert is None
        assert win1.voice_notifier._last_voice_time > 0
    finally:
        win1.voice_notifier.stop()
        win1.tray.hide()
        win1.close()

    # 2. Visual ON, Voice OFF
    cfg2 = CyberGuardConfig(
        enable_desktop_notifications=True,
        enable_alert_overlay=True,
        enable_voice_notifications=False,
    )
    win2 = MainWindow(config=cfg2)
    win2.voice_notifier = VoiceNotifier(config=cfg2, cache_dir=tmp_path)
    try:
        win2.notify_threat({"score": 75, "severity": "High", "categories": ["Urgency"], "reasons": ["Test"]})
        assert win2.active_alert is not None
        assert win2.voice_notifier._last_voice_time == 0.0
    finally:
        if win2.active_alert:
            win2.active_alert.close()
        win2.voice_notifier.stop()
        win2.tray.hide()
        win2.close()


def test_alert_queue_priority_dedup_and_cooldown(tmp_path):
    app = QApplication.instance() or QApplication(sys.argv)
    cfg = CyberGuardConfig(
        enable_voice_notifications=True,
        enable_repeated_alerts=False,
        voice_cooldown_sec=30,
    )
    notifier = VoiceNotifier(config=cfg, cache_dir=tmp_path)
    try:
        # Simulate currently playing alert so new alerts queue without overlapping
        notifier._is_playing = True
        notifier._last_voice_time = time.time()

        # Cooldown blocks non-critical alert while inside 30s window
        assert notifier.enqueue_alert("High", threat_signature="sig_high_1") is False

        # Critical alert bypasses cooldown and is prioritized at front of queue
        assert notifier.enqueue_alert("Critical", threat_signature="sig_crit_1") is True
        assert len(notifier._queue) == 1
        assert notifier._queue[0]["severity"] == "Critical"

        # Repeated identical Critical threat suppressed when enable_repeated_alerts=False
        assert notifier.enqueue_alert("Critical", threat_signature="sig_crit_1") is False
    finally:
        notifier.stop()


def test_offline_missing_api_key_and_missing_cache_fallback(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication(sys.argv)
    monkeypatch.delenv("SARVAM_API_KEY", raising=False)

    cfg = CyberGuardConfig(notification_language="kn-IN", enable_voice_notifications=True)
    notifier = VoiceNotifier(config=cfg, cache_dir=tmp_path)
    try:
        # No Sarvam cache exists and no SARVAM_API_KEY is set -> must resolve valid offline fallback WAV
        audio_path, is_cached_speech = notifier.resolve_audio_file("kn-IN", get_default_speaker("kn-IN"), "Critical")
        assert is_cached_speech is False
        assert audio_path.is_file()
        with wave.open(str(audio_path), "rb") as wf:
            assert wf.getnframes() > 0

        # Missing internet / failed SDK call must also fall back cleanly without blocking
        played = []
        notifier.playback_started.connect(lambda l, s: played.append((l, s)))
        assert notifier.enqueue_alert("Critical", threat_signature="offline_test") is True
        assert played == [("kn-IN", "Critical")]
    finally:
        notifier.stop()


def test_settings_save_button_visible_and_language_change(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication(sys.argv)
    cfg = CyberGuardConfig(notification_language="en-IN", voice_volume=70)
    monkeypatch.setattr(cfg, "save", lambda *a, **kw: True)

    dlg = SettingsDialog(config=cfg)
    dlg.show()
    app.processEvents()

    # Save button must be visible inside dialog geometry (not clipped off-screen)
    assert dlg.save_btn.isVisible() is True
    assert dlg.save_btn.geometry().bottom() <= dlg.height()

    # Switch notification language to Telugu and save
    idx_te = dlg.notif_lang_combo.findData("te-IN")
    assert idx_te >= 0
    dlg.notif_lang_combo.setCurrentIndex(idx_te)
    dlg.volume_slider.setValue(90)
    dlg._save_settings()

    assert cfg.notification_language == "te-IN"
    assert cfg.voice_volume == 90
    assert cfg.voice_speaker == ""
    dlg.close()


def test_multi_monitor_notification_placement(monkeypatch):
    app = QApplication.instance() or QApplication(sys.argv)

    class FakeScreen:
        def __init__(self, rect):
            self._rect = rect
        def availableGeometry(self):
            return self._rect

    s1 = FakeScreen(QRect(0, 0, 1920, 1040))
    s2 = FakeScreen(QRect(1920, 0, 2560, 1400))
    monkeypatch.setattr("desktop.alert_overlay.QGuiApplication.screens", lambda: [s1, s2])

    x1, y1 = compute_bottom_right_position(460, 260, monitor_id=1)
    x2, y2 = compute_bottom_right_position(460, 260, monitor_id=2)

    assert 0 <= x1 < 1920
    assert x2 >= 1920 and x2 + 460 <= 1920 + 2560
    assert y2 + 260 <= 1400

