"""
CyberGuard Desktop - Latency, Adaptive Change Detection & Fallback Test Suite
Covers all 10 scenarios required to verify sub-second/few-second detection,
localized region sensitivity, false-trigger suppression, periodic fallback,
multi-monitor isolation, and privacy-preserving telemetry.
"""

import os
import sys
import time
import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont
import pytest
from PySide6.QtWidgets import QApplication

from config import CyberGuardConfig
from monitoring.screen_change import ScreenChangeDetector
from monitoring.monitor_worker import MonitorWorker


def _get_font(size: int = 18):
    for name in ("arial.ttf", "segoeui.ttf", "DejaVuSans.ttf"):
        try:
            return ImageFont.truetype(name, size)
        except Exception:
            continue
    return ImageFont.load_default()


def _make_base_screen(width: int = 1920, height: int = 1080) -> np.ndarray:
    img = Image.new("RGB", (width, height), (242, 245, 249))
    draw = ImageDraw.Draw(img)
    font = _get_font(18)

    # Top browser address bar
    draw.rectangle([0, 0, width, 74], fill=(226, 232, 240))
    draw.rounded_rectangle([180, 16, 1520, 58], radius=8, fill=(255, 255, 255), outline=(190, 200, 210))
    draw.text((200, 26), "https://docs.python.org/3/", fill=(30, 41, 59), font=font)

    # Large main document pane (occupies ~65% of screen)
    draw.rectangle([40, 95, 1280, 1015], fill=(255, 255, 255), outline=(210, 218, 228))
    for i in range(18):
        draw.text((70, 125 + i * 46), f"Paragraph {i+1}: Normal engineering documentation reference line.", fill=(40, 50, 65), font=font)

    # Right chat pane
    draw.rectangle([1310, 95, 1880, 1015], fill=(239, 234, 226), outline=(200, 208, 218))
    draw.rectangle([1310, 95, 1880, 150], fill=(0, 128, 105))
    draw.text((1335, 112), "WhatsApp Desktop", fill=(255, 255, 255), font=font)
    return cv2.cvtColor(np.array(img), cv2.COLOR_RGB2BGR)


def _draw_whatsapp_scam(base_bgr: np.ndarray) -> np.ndarray:
    pil = Image.fromarray(cv2.cvtColor(base_bgr, cv2.COLOR_BGR2RGB))
    d = ImageDraw.Draw(pil)
    font = _get_font(18)
    d.rounded_rectangle([1330, 230, 1840, 345], radius=10, fill=(220, 248, 198), outline=(160, 200, 140))
    d.text((1348, 248), "URGENT: Hi Mom, lost my phone.", fill=(20, 20, 20), font=font)
    d.text((1348, 276), "Transfer $450 right now to", fill=(20, 20, 20), font=font)
    d.text((1348, 304), "http://bit.ly/quick-send-fund", fill=(0, 70, 180), font=font)
    return cv2.cvtColor(np.array(pil), cv2.COLOR_RGB2BGR)


def _draw_browser_url_scam(base_bgr: np.ndarray) -> np.ndarray:
    pil = Image.fromarray(cv2.cvtColor(base_bgr, cv2.COLOR_BGR2RGB))
    d = ImageDraw.Draw(pil)
    font = _get_font(18)
    d.rounded_rectangle([180, 16, 1520, 58], radius=8, fill=(255, 250, 245), outline=(220, 38, 38))
    d.text((200, 26), "http://paypal.com.account-verify-security.xyz/login", fill=(180, 20, 20), font=font)
    return cv2.cvtColor(np.array(pil), cv2.COLOR_RGB2BGR)


def _draw_otp_notification(base_bgr: np.ndarray) -> np.ndarray:
    pil = Image.fromarray(cv2.cvtColor(base_bgr, cv2.COLOR_BGR2RGB))
    d = ImageDraw.Draw(pil)
    font = _get_font(18)
    d.rounded_rectangle([1360, 845, 1890, 1005], radius=12, fill=(255, 255, 255), outline=(56, 189, 248), width=2)
    d.text((1380, 862), "URGENT BANK KYC ALERT", fill=(185, 28, 28), font=font)
    d.text((1380, 894), "Enter OTP: 849201 at http://192.168.1.45/kyc", fill=(20, 20, 20), font=font)
    d.text((1380, 926), "to avoid account suspension today.", fill=(20, 20, 20), font=font)
    return cv2.cvtColor(np.array(pil), cv2.COLOR_RGB2BGR)


def _make_large_transition() -> np.ndarray:
    pil = Image.new("RGB", (1920, 1080), (248, 250, 252))
    d = ImageDraw.Draw(pil)
    font = _get_font(24)
    d.text((220, 180), "URGENT: 100% RISK-FREE CRYPTO INVESTMENT SCHEME", fill=(185, 28, 28), font=font)
    d.text((220, 240), "Guaranteed returns daily! Transfer funds to http://crypto-gain.xyz/invest", fill=(20, 20, 20), font=font)
    return cv2.cvtColor(np.array(pil), cv2.COLOR_RGB2BGR)


class FakeCaptureManager:
    """Deterministic multi-display capture stub for end-to-end MonitorWorker testing."""
    def __init__(self, frames_sequence):
        self.frames_sequence = list(frames_sequence)
        self.index = 0

    def capture_all_monitors(self):
        idx = min(self.index, len(self.frames_sequence) - 1)
        self.index += 1
        return self.frames_sequence[idx]

    def close(self):
        pass


def _build_worker_with_frames(frames_sequence, **cfg_overrides):
    params = dict(
        screen_diff_threshold=0.01,
        pixel_intensity_threshold=25,
        tile_diff_threshold=0.012,
        min_tile_changed_pixels=45,
        ocr_fallback_interval_sec=15.0,
        duplicate_alert_suppression_sec=1,
    )
    params.update(cfg_overrides)
    cfg = CyberGuardConfig(**params)
    worker = MonitorWorker(config=cfg)
    worker.capture_mgr = FakeCaptureManager(frames_sequence)
    return worker


# 1, 2, 3, 4, 8: Real threat scenarios detected immediately with low latency
@pytest.mark.parametrize("name,mutator,min_score", [
    ("01_small_whatsapp_message", _draw_whatsapp_scam, 50),
    ("02_suspicious_browser_url", _draw_browser_url_scam, 35),
    ("03_new_otp_message", _draw_otp_notification, 60),
    ("04_large_page_transition", lambda _: _make_large_transition(), 40),
])
def test_localized_and_large_scam_detection_latency(name, mutator, min_score, monkeypatch):
    app = QApplication.instance() or QApplication(sys.argv)
    monkeypatch.setattr("monitoring.monitor_worker.get_own_process_window_rects", lambda: [])
    monkeypatch.setattr("monitoring.monitor_worker.is_active_window_excluded", lambda *a, **kw: False)

    base = _make_base_screen()
    changed = mutator(base)

    frames = [
        [{"monitor_id": 1, "rect": {"left": 0, "top": 0, "width": 1920, "height": 1080}, "image_bgr": base}],
        [{"monitor_id": 1, "rect": {"left": 0, "top": 0, "width": 1920, "height": 1080}, "image_bgr": changed}],
    ]
    worker = _build_worker_with_frames(frames)
    threats = []
    worker.threat_detected.connect(threats.append)

    # Cycle 1: baseline
    worker._perform_scan_cycle()
    # Cycle 2: newly appeared threat must be caught immediately on first scan after change
    t0 = time.perf_counter()
    worker._perform_scan_cycle()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert len(threats) >= 1, f"{name} failed to emit threat immediately"
    assert threats[-1]["score"] >= min_score
    assert elapsed_ms < 5000.0, f"{name} took too long: {elapsed_ms:.1f}ms"

    # Verify diagnostic telemetry recorded and contains zero raw OCR / OTP leaks
    last_tel = worker.telemetry_history[-1]
    assert last_tel["trigger_mode"] == "adaptive_change"
    assert last_tel["ocr_duration_ms"] > 0
    assert "849201" not in str(last_tel)


# 5, 6, 7: False OCR trigger resistance (blinking cursor, video playback, static desktop)
def test_false_ocr_triggers_filtered():
    base = _make_base_screen()
    detector = ScreenChangeDetector(
        diff_threshold=0.01,
        downscale_width=960,
        pixel_intensity_threshold=25,
        tile_diff_threshold=0.012,
        min_tile_changed_pixels=45,
        motion_churn_streak_limit=3,
    )
    detector.detect_changes(1, base)  # initial baseline

    # 5. Blinking cursor (2x20px caret)
    pil_cursor = Image.fromarray(cv2.cvtColor(base, cv2.COLOR_BGR2RGB))
    ImageDraw.Draw(pil_cursor).rectangle([620, 26, 622, 46], fill=(15, 23, 42))
    cursor_img = cv2.cvtColor(np.array(pil_cursor), cv2.COLOR_RGB2BGR)
    res_cursor = detector.detect_changes(1, cursor_img)
    assert res_cursor.has_changed is False
    assert res_cursor.skip_reason == "cursor_or_minor_noise"

    # 7. Static desktop
    res_static = detector.detect_changes(1, base)
    assert res_static.has_changed is False
    assert res_static.skip_reason == "no_visual_change"

    # 6. Video playback in localized player box across 6 consecutive frames:
    # frames 1-2 may evaluate video start, frames 3+ enter continuous_motion_cooldown
    video_ocr_triggers = 0
    for f_idx in range(6):
        vid = base.copy()
        color_val = (40 * f_idx) % 255
        cv2.rectangle(vid, (100, 200), (500, 440), (color_val, 120, 255 - color_val), -1)
        cv2.putText(vid, f"FRAME {f_idx}", (160, 320), cv2.FONT_HERSHEY_SIMPLEX, 1.2, (255, 255, 255), 2)
        res_vid = detector.detect_changes(1, vid)
        if res_vid.has_changed:
            video_ocr_triggers += 1

    assert video_ocr_triggers <= 2, f"Expected continuous video churn throttling, got {video_ocr_triggers} triggers"

    # 8. Message appearing in another region while video was churning MUST still trigger immediately
    vid_plus_scam = _draw_whatsapp_scam(vid)
    res_msg = detector.detect_changes(1, vid_plus_scam)
    assert res_msg.has_changed is True


# 9. Threat detected by periodic OCR fallback even if change detector skips it
def test_periodic_ocr_fallback_detects_missed_threat(monkeypatch):
    app = QApplication.instance() or QApplication(sys.argv)
    monkeypatch.setattr("monitoring.monitor_worker.get_own_process_window_rects", lambda: [])
    monkeypatch.setattr("monitoring.monitor_worker.is_active_window_excluded", lambda *a, **kw: False)

    base = _make_base_screen()
    scam = _draw_whatsapp_scam(base)

    # Force change detector to return False to simulate a sub-threshold change
    frames = [
        [{"monitor_id": 1, "rect": {"left": 0, "top": 0, "width": 1920, "height": 1080}, "image_bgr": scam}],
        [{"monitor_id": 1, "rect": {"left": 0, "top": 0, "width": 1920, "height": 1080}, "image_bgr": scam}],
    ]
    worker = _build_worker_with_frames(frames, ocr_fallback_interval_sec=1.0)
    monkeypatch.setattr(
        worker.change_detector,
        "detect_changes",
        lambda mon_id, img: type(
            "FakeRes",
            (),
            {
                "has_changed": False,
                "global_diff_ratio": 0.001,
                "changed_tile_count": 0,
                "changed_regions": [],
                "roi_bbox": None,
                "skip_reason": "below_threshold",
            },
        )(),
    )

    threats = []
    worker.threat_detected.connect(threats.append)

    # Simulate last full OCR happened 2 seconds ago (> 1.0s fallback interval)
    worker._last_full_ocr_time[1] = time.time() - 2.0
    worker._perform_scan_cycle()

    assert len(threats) == 1
    assert worker.telemetry_history[-1]["trigger_mode"] == "periodic_fallback"


# 10. Multiple connected displays + per-monitor privacy exclusion isolation + CyberGuard focus
def test_multi_display_and_exclusion_isolation(monkeypatch):
    app = QApplication.instance() or QApplication(sys.argv)
    monkeypatch.setattr("monitoring.monitor_worker.get_own_process_window_rects", lambda: [])

    base = _make_base_screen()
    scam = _draw_whatsapp_scam(base)

    # Display 1 has excluded KeePass window; Display 2 shows WhatsApp scam
    def fake_excluded(excluded_titles, monitor_rect=None):
        if monitor_rect and monitor_rect.get("left", 0) == 0:
            return True  # Monitor 1 excluded
        return False     # Monitor 2 NOT excluded

    monkeypatch.setattr("monitoring.monitor_worker.is_active_window_excluded", fake_excluded)

    frames = [[
        {"monitor_id": 1, "rect": {"left": 0, "top": 0, "width": 1920, "height": 1080}, "image_bgr": base},
        {"monitor_id": 2, "rect": {"left": 1920, "top": 0, "width": 1920, "height": 1080}, "image_bgr": scam},
    ]]
    worker = _build_worker_with_frames(frames)
    threats = []
    worker.threat_detected.connect(threats.append)

    worker._perform_scan_cycle()

    # Monitor 1 skipped due to exclusion, Monitor 2 still detected the threat!
    assert len(threats) == 1
    assert threats[0]["monitor_id"] == 2
    tel_by_mon = {t["monitor_id"]: t for t in worker.telemetry_history}
    assert tel_by_mon[1]["skip_reason"] == "foreground_window_excluded"
    assert tel_by_mon[2]["threat_score"] >= 50


def test_cyberguard_focus_does_not_suppress_and_unchanged_cycle_preserves_risk(monkeypatch):
    from utils.privacy import is_active_window_excluded, mask_rectangles_in_image

    # Focusing CyberGuard's own process window must NOT suppress monitoring
    monkeypatch.setattr(
        "utils.privacy.get_active_window_info",
        lambda: ("CyberGuard Desktop - Screen Phishing & Fraud Guardian", os.getpid(), (100, 100, 660, 660)),
    )
    assert is_active_window_excluded(["KeePass", "CyberGuard"]) is False

    # Focusing KeePass on Monitor 1 DOES exclude Monitor 1
    monkeypatch.setattr(
        "utils.privacy.get_active_window_info",
        lambda: ("KeePassXC - Passwords", os.getpid() + 9999, (100, 100, 500, 500)),
    )
    assert is_active_window_excluded(["KeePass", "CyberGuard"], {"left": 0, "top": 0, "width": 1920, "height": 1080}) is True
    assert is_active_window_excluded(["KeePass", "CyberGuard"], {"left": 1920, "top": 0, "width": 1920, "height": 1080}) is False

    # Masking CyberGuard rect masks only that rectangle without modifying scam area elsewhere
    app = QApplication.instance() or QApplication(sys.argv)
    monkeypatch.setattr("monitoring.monitor_worker.get_own_process_window_rects", lambda: [(40, 100, 600, 660)])
    monkeypatch.setattr("monitoring.monitor_worker.is_active_window_excluded", lambda *a, **kw: False)

    base = _make_base_screen()
    scam = _draw_whatsapp_scam(base)
    masked = mask_rectangles_in_image(scam, {"left": 0, "top": 0, "width": 1920, "height": 1080}, [(40, 100, 600, 660)])
    assert tuple(masked[200, 200]) == (11, 17, 32)

    frames = [
        [{"monitor_id": 1, "rect": {"left": 0, "top": 0, "width": 1920, "height": 1080}, "image_bgr": scam}],
        [{"monitor_id": 1, "rect": {"left": 0, "top": 0, "width": 1920, "height": 1080}, "image_bgr": scam}],
    ]
    worker = _build_worker_with_frames(frames)
    risks = []
    worker.risk_updated.connect(lambda s, sev: risks.append((s, sev)))

    worker._perform_scan_cycle()  # initial scan -> detects threat
    worker._perform_scan_cycle()  # unchanged frame -> should NOT overwrite HUD risk with (0, 'Low')

    assert len(risks) == 1
    assert risks[0][0] >= 50

