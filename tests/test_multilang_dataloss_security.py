"""
CyberGuard Desktop - Multilingual UI/OCR, Data-Loss Tracking & DLP Security Tests
Verifies atomic config persistence, SQLite error & retention pruning callbacks,
on-screen sensitive exposure (DLP) detection/redaction, Indic scam rules (kn/hi/te),
OCR language pack fallback, and UI retranslation.
"""

import os
import sys
import numpy as np
import pytest
from PySide6.QtWidgets import QApplication

from config import CyberGuardConfig
from database.database import DatabaseManager
from database.history import ThreatHistoryRepository
from detection.scam_rules import ScamRuleEngine
from detection.url_analyzer import URLAnalyzer
from detection.risk_engine import RiskEngine
from monitoring.ocr_engine import OCREngine, OCRResult
from monitoring.monitor_worker import MonitorWorker
from desktop.main_window import MainWindow
from utils.privacy import detect_sensitive_exposure, redact_sensitive_info


def test_storage_data_loss_notifications(tmp_path):
    db_file = tmp_path / "test_history.db"
    events = []

    repo = ThreatHistoryRepository(
        db_manager=DatabaseManager(db_path=str(db_file), on_data_loss=events.append),
        max_entries=2,
        on_data_loss=events.append,
    )

    repo.insert_threat(50, "Suspicious", ["Urgency"], "Event 1")
    repo.insert_threat(60, "High", ["Urgency"], "Event 2")
    repo.insert_threat(75, "High", ["Impersonation"], "Event 3")

    # Exceeding max_entries=2 must trigger retention_prune
    prune_events = [e for e in events if e["loss_type"] == "retention_prune"]
    assert len(prune_events) == 1
    assert prune_events[0]["pruned_count"] == 1
    assert len(repo.get_recent_threats(limit=10)) == 2

    # Simulate SQLite write failure via broken db path
    broken_repo = ThreatHistoryRepository(
        db_manager=DatabaseManager(db_path=str(tmp_path / "missing_dir" / "bad.db"), on_data_loss=events.append),
        on_data_loss=events.append,
    )
    # Remove file/replace with directory so sqlite connect/insert fails
    bad_path = tmp_path / "dir_as_db"
    bad_path.mkdir()
    broken_repo.db.db_path = str(bad_path)
    res = broken_repo.insert_threat(80, "Critical", ["Credential Theft"], "Should fail")
    assert res is None
    assert any(e["loss_type"] == "storage_write" for e in events)


def test_config_atomic_save_and_corrupt_load(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.json"

    cfg = CyberGuardConfig(ui_language="kn", ocr_language="eng+kan", alert_threshold=55)
    assert cfg.save(cfg_path) is True
    assert cfg.last_error is None
    assert cfg_path.is_file()
    # Ensure no leftover temp files
    assert [p for p in tmp_path.iterdir() if p.suffix == ".tmp"] == []

    loaded = CyberGuardConfig.load(cfg_path)
    assert loaded.last_error is None
    assert loaded.ui_language == "kn"
    assert loaded.ocr_language == "eng+kan"
    assert loaded.alert_threshold == 55

    # Corrupt JSON triggers last_error and restores defaults
    cfg_path.write_text("{corrupt json", encoding="utf-8")
    corrupt_loaded = CyberGuardConfig.load(cfg_path)
    assert corrupt_loaded.last_error is not None
    assert "config.json" in corrupt_loaded.last_error
    assert corrupt_loaded.ui_language == "en"

    # Simulate atomic save failure
    def fail_replace(src, dst):
        raise PermissionError("disk locked")

    monkeypatch.setattr("config.os.replace", fail_replace)
    assert cfg.save(cfg_path) is False
    assert cfg.last_error is not None
    assert [p for p in tmp_path.iterdir() if p.suffix == ".tmp"] == []


def test_sensitive_exposure_dlp_and_payload_redaction(monkeypatch):
    raw_secret_text = "OTP: 482910 password: DemoPassword123 sk-1234567890abcdef1234"
    dlp = detect_sensitive_exposure(raw_secret_text)
    assert dlp["has_exposure"] is True
    assert "OTP / PIN" in dlp["categories"]
    assert "Plaintext Password" in dlp["categories"]
    assert "API / Bearer Token" in dlp["categories"]

    # Ensure raw secrets are NEVER included in DLP summary or redacted output
    assert "482910" not in dlp["summary"]
    assert "DemoPassword123" not in dlp["summary"]
    assert "sk-1234567890abcdef1234" not in dlp["summary"]

    redacted = redact_sensitive_info(raw_secret_text)
    assert "482910" not in redacted
    assert "DemoPassword123" not in redacted
    assert "sk-1234567890abcdef1234" not in redacted
    assert "[REDACTED]" in redacted
    assert "[REDACTED-PWD]" in redacted
    assert "[REDACTED-API-KEY]" in redacted

    # End-to-end MonitorWorker sensitive_exposure signal redaction
    app = QApplication.instance() or QApplication(sys.argv)
    monkeypatch.setattr("monitoring.monitor_worker.get_own_process_window_rects", lambda: [])
    monkeypatch.setattr("monitoring.monitor_worker.is_active_window_excluded", lambda *a, **kw: False)

    cfg = CyberGuardConfig(duplicate_alert_suppression_sec=1)
    worker = MonitorWorker(config=cfg)
    dummy_img = np.zeros((200, 400, 3), dtype=np.uint8)
    worker.capture_mgr = type(
        "StubCap",
        (),
        {
            "capture_all_monitors": lambda self: [
                {"monitor_id": 1, "rect": {"left": 0, "top": 0, "width": 400, "height": 200}, "image_bgr": dummy_img}
            ],
            "close": lambda self: None,
        },
    )()
    monkeypatch.setattr(
        worker.ocr_engine,
        "extract_text",
        lambda img, timeout_sec=6.0: OCRResult(text=raw_secret_text, is_available=True, duration_sec=0.05),
    )

    dlp_events = []
    worker.sensitive_exposure.connect(dlp_events.append)
    worker._perform_scan_cycle(force_ocr=True)

    assert len(dlp_events) == 1
    payload_str = str(dlp_events[0])
    assert "482910" not in payload_str
    assert "DemoPassword123" not in payload_str
    assert "sk-1234567890abcdef1234" not in payload_str


@pytest.mark.parametrize("lang,sample", [
    ("kn", "ತುರ್ತು: ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ. ಕೆವೈಸಿ ನವೀಕರಿಸಿ ಮತ್ತು ಒಟಿಪಿ ಹಂಚಿಕೊಳ್ಳಿ. ಹಣ ಕಳುಹಿಸಿ http://192.168.1.45/sbi/verify"),
    ("hi", "अति आवश्यक: आपका बैंक खाता बंद हो जाएगा। तुरंत केवाईसी अपडेट करें और ओटीपी दर्ज करें। पैसे भेजें http://192.168.1.45/sbi/verify"),
    ("te", "అత్యవసరం: మీ బ్యాంక్ ఖಾతా బ్లాక్ అవుతుంది. తక్షణమే కేవైసీ అప్డేట్ చేసి ఓటీపీ నమోదు చేయండి. డబ్బు పంపండి http://192.168.1.45/sbi/verify"),
])
def test_multilingual_scam_rules(lang, sample):
    rules = ScamRuleEngine()
    urls = URLAnalyzer()
    risk = RiskEngine()

    rule_res = rules.analyze(sample)
    url_res = urls.analyze_all(sample)
    eval_res = risk.calculate_risk(rule_res, url_res)

    assert eval_res.score >= 80, f"{lang} sample scored {eval_res.score}"
    assert eval_res.severity == "Critical"
    assert "Urgency" in eval_res.detected_categories
    assert "Credential Theft" in eval_res.detected_categories
    assert "Suspicious URL" in eval_res.detected_categories


def test_ocr_language_fallback(monkeypatch):
    engine = OCREngine(language="eng+kan+hin+tel")
    monkeypatch.setattr(engine, "is_tesseract_available", lambda: True)
    monkeypatch.setattr(engine, "get_available_languages", lambda: ["eng", "osd"])

    resolved, warning = engine.resolve_ocr_language("eng+kan+hin+tel")
    assert resolved == "eng"
    assert warning is not None
    assert "kan" in warning and "hin" in warning and "tel" in warning


def test_ui_retranslation():
    app = QApplication.instance() or QApplication(sys.argv)
    win = MainWindow(config=CyberGuardConfig(ui_language="en"))
    try:
        win.retranslate_ui("kn")
        assert "ಸೈಬರ್‌ಗಾರ್ಡ್" in win.title_lbl.text()
        assert "ಪ್ರಾರಂಭಿಸಿ" in win.start_btn.text()

        win.retranslate_ui("hi")
        assert "साइबरगार्ड" in win.title_lbl.text()

        win.retranslate_ui("te")
        assert "సైబర్‌గార్డ్" in win.title_lbl.text()
    finally:
        win.tray.hide()
        win.close()

