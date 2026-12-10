"""
CyberGuard Desktop - Screen Monitoring Background Worker
Runs multi-display capture, adaptive region change detection, periodic full-screen
OCR fallback, ROI-optimized OCR extraction, threat analysis, and privacy-preserving
diagnostic telemetry in an asynchronous QThread.
"""

import time
import hashlib
from collections import deque
from typing import Deque, Dict, Any, List, Optional, Tuple
from PySide6.QtCore import QThread, Signal, QMutex, QMutexLocker

from config import APP_CONFIG, CyberGuardConfig
from monitoring.screen_capture import ScreenCaptureManager
from monitoring.screen_change import ScreenChangeDetector
from monitoring.ocr_engine import OCREngine
from utils.text_cleaner import clean_ocr_text
from utils.privacy import (
    is_active_window_excluded,
    get_own_process_window_rects,
    mask_rectangles_in_image,
    detect_sensitive_exposure,
    redact_sensitive_info,
)
from detection.scam_rules import ScamRuleEngine
from detection.url_analyzer import URLAnalyzer
from detection.risk_engine import RiskEngine
from detection.event_correlation import EventCorrelationEngine
from detection.threat_taxonomy import classify_threat
from utils.logger import logger


class MonitorWorker(QThread):
    """
    Background worker thread orchestrating continuous multi-monitor security checks.
    """
    # Signals emitted to UI
    status_changed = Signal(bool, bool)      # is_monitoring, is_paused
    scan_completed = Signal(int, int)        # total_scans, active_monitors
    threat_detected = Signal(dict)           # threat_data dictionary
    risk_updated = Signal(int, str)          # current_score, severity
    error_occurred = Signal(str)             # human-readable error description
    ocr_status = Signal(bool, str)           # is_available, message
    telemetry_updated = Signal(dict)         # privacy-preserving per-monitor telemetry
    data_loss_detected = Signal(dict)        # capture/OCR/lang pipeline data-loss alerts
    sensitive_exposure = Signal(dict)        # on-screen DLP sensitive exposure alerts

    def __init__(self, config: CyberGuardConfig = APP_CONFIG, parent=None):
        super().__init__(parent)
        self.config = config
        self._mutex = QMutex()
        self._running = False
        self._paused = False
        self._immediate_scan_flag = False

        self.capture_mgr = ScreenCaptureManager()
        self.change_detector = self._build_change_detector()
        self.ocr_engine = OCREngine(
            tesseract_cmd=self.config.tesseract_cmd,
            language=self.config.ocr_language
        )
        self.scam_rules = ScamRuleEngine()
        self.url_analyzer = URLAnalyzer()
        self.risk_engine = RiskEngine(config=self.config)
        self.correlation_engine = EventCorrelationEngine(
            window_sec=self.config.correlation_window_sec,
            bonus_multiplier=self.config.correlation_bonus_multiplier
        )

        self.total_scans = 0
        self._recent_signatures: Dict[str, float] = {}
        self._recent_data_loss: Dict[str, float] = {}
        self._last_full_ocr_time: Dict[int, float] = {}
        self._monitor_latest_risk: Dict[int, Tuple[int, str]] = {}
        self.telemetry_history: Deque[Dict[str, Any]] = deque(maxlen=200)

    def _build_change_detector(self) -> ScreenChangeDetector:
        return ScreenChangeDetector(
            diff_threshold=self.config.screen_diff_threshold,
            downscale_width=self.config.screen_downscale_width,
            pixel_intensity_threshold=self.config.pixel_intensity_threshold,
            grid_rows=self.config.tile_grid_rows,
            grid_cols=self.config.tile_grid_cols,
            tile_diff_threshold=self.config.tile_diff_threshold,
            min_tile_changed_pixels=self.config.min_tile_changed_pixels,
        )

    def reload_config(self):
        """Synchronize worker thresholds and OCR binary path with live config."""
        self.change_detector.diff_threshold = self.config.screen_diff_threshold
        self.change_detector.downscale_width = self.config.screen_downscale_width
        self.change_detector.pixel_intensity_threshold = self.config.pixel_intensity_threshold
        self.change_detector.tile_diff_threshold = self.config.tile_diff_threshold
        self.change_detector.min_tile_changed_pixels = self.config.min_tile_changed_pixels
        self.ocr_engine.update_tesseract_path(self.config.tesseract_cmd)
        self.ocr_engine.language = self.config.ocr_language

    def run(self):
        """Main worker execution loop."""
        with QMutexLocker(self._mutex):
            self._running = True
            self._paused = False

        self.status_changed.emit(True, False)
        logger.info("MonitorWorker started background execution loop.")

        ocr_available = self.ocr_engine.is_tesseract_available()
        if not ocr_available:
            self.ocr_status.emit(False, "Tesseract OCR binary not found.")
            logger.warning("MonitorWorker: Tesseract OCR is not installed or configured.")

        while True:
            with QMutexLocker(self._mutex):
                if not self._running:
                    break
                paused = self._paused
                immediate = self._immediate_scan_flag
                self._immediate_scan_flag = False

            if paused and not immediate:
                self.msleep(200)
                continue

            try:
                self._perform_scan_cycle(force_ocr=immediate)
            except Exception as e:
                logger.error(f"Error during scan cycle: {e}")
                self.error_occurred.emit(f"Monitoring error: {str(e)}")

            sleep_ms = max(200, int(self.config.capture_interval_sec * 1000))
            step_ms = 100
            for _ in range(0, sleep_ms, step_ms):
                with QMutexLocker(self._mutex):
                    if not self._running or self._immediate_scan_flag:
                        break
                self.msleep(step_ms)

        self.capture_mgr.close()
        self.status_changed.emit(False, False)
        logger.info("MonitorWorker finished.")

    def _record_telemetry(self, entry: Dict[str, Any]):
        self.telemetry_history.append(entry)
        self.telemetry_updated.emit(entry)
        if self.config.enable_diagnostic_telemetry:
            logger.info(
                "Telemetry | mon=%s mode=%s diff=%.3f%% tiles=%s ocr=%.1fms chars=%d det=%.2fms score=%d skip=%s",
                entry["monitor_id"],
                entry["trigger_mode"],
                entry["change_percentage"],
                len(entry["changed_regions"]),
                entry["ocr_duration_ms"],
                entry["extracted_char_count"],
                entry["detection_duration_ms"],
                entry["threat_score"],
                entry["skip_reason"] or "none",
            ) if hasattr(logger, "info") else None

    def _emit_data_loss(self, loss_type: str, message: str, severity: str = "High", monitor_id: int = 0):
        """Emit pipeline data-loss alert with duplicate suppression."""
        now = time.time()
        key = f"{loss_type}:{monitor_id}"
        last = self._recent_data_loss.get(key, 0.0)
        if (now - last) < self.config.duplicate_alert_suppression_sec:
            return
        self._recent_data_loss[key] = now
        self.data_loss_detected.emit({
            "loss_type": loss_type,
            "message": message,
            "severity": severity,
            "monitor_id": monitor_id,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        })

    def _perform_scan_cycle(self, force_ocr: bool = False):
        """Captures all monitors, runs adaptive change + periodic fallback OCR, and scores threats."""
        self.reload_config()

        displays = self.capture_mgr.capture_all_monitors()
        if not displays:
            self._emit_data_loss(
                "capture_loss",
                "Screen capture returned no display frames. Monitoring cannot inspect displays.",
                severity="High",
                monitor_id=0,
            )
            return

        self.total_scans += 1
        monitor_count = len(displays)
        self.scan_completed.emit(self.total_scans, monitor_count)

        own_rects = get_own_process_window_rects()
        now = time.time()
        fallback_interval = max(1.0, float(self.config.ocr_fallback_interval_sec))
        any_detection_ran = False

        for display in displays:
            mon_id = display["monitor_id"]
            mon_rect = display.get("rect")
            raw_img = display["image_bgr"]
            capture_ts = time.time()

            # Privacy guard: only skip monitors displaying excluded third-party windows
            if is_active_window_excluded(self.config.excluded_window_titles, monitor_rect=mon_rect):
                self._record_telemetry({
                    "capture_timestamp": capture_ts,
                    "monitor_id": mon_id,
                    "change_percentage": 0.0,
                    "changed_regions": [],
                    "ocr_start_timestamp": 0.0,
                    "ocr_end_timestamp": 0.0,
                    "ocr_duration_ms": 0.0,
                    "extracted_char_count": 0,
                    "detection_duration_ms": 0.0,
                    "threat_score": self._monitor_latest_risk.get(mon_id, (0, "Low"))[0],
                    "skip_reason": "foreground_window_excluded",
                    "trigger_mode": "skipped",
                })
                continue

            # Mask out CyberGuard's own windows so HUD/History/Overlay never self-trigger
            img = mask_rectangles_in_image(raw_img, mon_rect, own_rects)

            change_res = self.change_detector.detect_changes(mon_id, img)
            last_full = self._last_full_ocr_time.get(mon_id, 0.0)
            fallback_due = (now - last_full) >= fallback_interval

            if force_ocr:
                trigger_mode = "manual_scan"
            elif change_res.has_changed:
                trigger_mode = "initial" if change_res.global_diff_ratio >= 0.99 and last_full == 0.0 else "adaptive_change"
            elif fallback_due:
                trigger_mode = "periodic_fallback"
            else:
                self._record_telemetry({
                    "capture_timestamp": capture_ts,
                    "monitor_id": mon_id,
                    "change_percentage": round(change_res.global_diff_ratio * 100.0, 4),
                    "changed_regions": change_res.changed_regions,
                    "ocr_start_timestamp": 0.0,
                    "ocr_end_timestamp": 0.0,
                    "ocr_duration_ms": 0.0,
                    "extracted_char_count": 0,
                    "detection_duration_ms": 0.0,
                    "threat_score": self._monitor_latest_risk.get(mon_id, (0, "Low"))[0],
                    "skip_reason": change_res.skip_reason or "below_threshold",
                    "trigger_mode": "skipped",
                })
                continue

            # Choose ROI vs Full-screen OCR image
            full_h, full_w = img.shape[:2]
            full_area = max(1, full_h * full_w)
            use_full_frame = force_ocr or fallback_due or change_res.roi_bbox is None

            if not use_full_frame and change_res.roi_bbox is not None:
                x1, y1, x2, y2 = change_res.roi_bbox
                roi_area = max(1, (x2 - x1) * (y2 - y1))
                if (roi_area / float(full_area)) <= self.config.roi_ocr_max_area_ratio:
                    ocr_input = img[y1:y2, x1:x2]
                else:
                    ocr_input = img
                    use_full_frame = True
            else:
                ocr_input = img
                use_full_frame = True

            if use_full_frame:
                self._last_full_ocr_time[mon_id] = now
                self.change_detector.force_update(mon_id, img)

            ocr_res = self.ocr_engine.extract_text(ocr_input, timeout_sec=self.config.ocr_timeout_sec)

            if not ocr_res.is_available:
                self.ocr_status.emit(False, ocr_res.error_message or "OCR unavailable")
                self._record_telemetry({
                    "capture_timestamp": capture_ts,
                    "monitor_id": mon_id,
                    "change_percentage": round(change_res.global_diff_ratio * 100.0, 4),
                    "changed_regions": change_res.changed_regions,
                    "ocr_start_timestamp": ocr_res.start_timestamp,
                    "ocr_end_timestamp": ocr_res.end_timestamp,
                    "ocr_duration_ms": round(ocr_res.duration_sec * 1000.0, 2),
                    "extracted_char_count": 0,
                    "detection_duration_ms": 0.0,
                    "threat_score": 0,
                    "skip_reason": "ocr_unavailable",
                    "trigger_mode": trigger_mode,
                })
                continue

            if ocr_res.language_fallback_warning:
                self._emit_data_loss(
                    "ocr_lang_loss",
                    ocr_res.language_fallback_warning,
                    severity="Suspicious",
                    monitor_id=mon_id,
                )

            if ocr_res.timed_out or (ocr_res.error_message and not ocr_res.text):
                self._emit_data_loss(
                    "ocr_loss",
                    f"OCR {'timed out' if ocr_res.timed_out else 'failed'} on Display {mon_id}: {ocr_res.error_message or 'No text extracted.'}",
                    severity="Suspicious",
                    monitor_id=mon_id,
                )
                self._record_telemetry({
                    "capture_timestamp": capture_ts,
                    "monitor_id": mon_id,
                    "change_percentage": round(change_res.global_diff_ratio * 100.0, 4),
                    "changed_regions": change_res.changed_regions,
                    "ocr_start_timestamp": ocr_res.start_timestamp,
                    "ocr_end_timestamp": ocr_res.end_timestamp,
                    "ocr_duration_ms": round(ocr_res.duration_sec * 1000.0, 2),
                    "extracted_char_count": 0,
                    "detection_duration_ms": 0.0,
                    "threat_score": self._monitor_latest_risk.get(mon_id, (0, "Low"))[0],
                    "skip_reason": "ocr_timeout" if ocr_res.timed_out else "ocr_error",
                    "trigger_mode": trigger_mode,
                })
                continue

            raw_text = ocr_res.text
            if not raw_text or len(raw_text) < self.config.min_ocr_text_length:
                any_detection_ran = True
                self._monitor_latest_risk[mon_id] = (0, "Low")
                self._record_telemetry({
                    "capture_timestamp": capture_ts,
                    "monitor_id": mon_id,
                    "change_percentage": round(change_res.global_diff_ratio * 100.0, 4),
                    "changed_regions": change_res.changed_regions,
                    "ocr_start_timestamp": ocr_res.start_timestamp,
                    "ocr_end_timestamp": ocr_res.end_timestamp,
                    "ocr_duration_ms": round(ocr_res.duration_sec * 1000.0, 2),
                    "extracted_char_count": len(raw_text or ""),
                    "detection_duration_ms": 0.0,
                    "threat_score": 0,
                    "skip_reason": "empty_or_short_ocr_text",
                    "trigger_mode": trigger_mode,
                })
                continue

            cleaned_text = clean_ocr_text(raw_text)
            if not cleaned_text:
                any_detection_ran = True
                self._monitor_latest_risk[mon_id] = (0, "Low")
                continue

            # DLP: check for unmasked sensitive credentials/PII visible on screen
            dlp_res = detect_sensitive_exposure(cleaned_text)
            if dlp_res["has_exposure"]:
                dlp_sig = f"dlp:{mon_id}:{'-'.join(sorted(dlp_res['categories']))}"
                now_dlp = time.time()
                if (now_dlp - self._recent_data_loss.get(dlp_sig, 0.0)) >= self.config.duplicate_alert_suppression_sec:
                    self._recent_data_loss[dlp_sig] = now_dlp
                    self.sensitive_exposure.emit({
                        "loss_type": "sensitive_exposure",
                        "categories": dlp_res["categories"],
                        "count": dlp_res["count"],
                        "message": dlp_res["summary"],
                        "severity": "High",
                        "monitor_id": mon_id,
                        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    })

            det_t0 = time.perf_counter()
            rule_res = self.scam_rules.analyze(cleaned_text)
            url_res = self.url_analyzer.analyze_all(cleaned_text)
            risk_res = self.risk_engine.calculate_risk(rule_res, url_res)

            if risk_res.score >= 20:
                corr_score, corr_insights = self.correlation_engine.add_event(
                    categories=risk_res.detected_categories,
                    score=risk_res.score,
                    severity=risk_res.severity,
                    reasons=risk_res.reasons,
                    domain=risk_res.extracted_domain
                )
                if corr_insights:
                    risk_res.reasons.extend(corr_insights)
                    risk_res.score = corr_score
                    if risk_res.score >= 80:
                        risk_res.severity = "Critical"
                    elif risk_res.score >= 60:
                        risk_res.severity = "High"
            det_ms = (time.perf_counter() - det_t0) * 1000.0

            any_detection_ran = True
            self._monitor_latest_risk[mon_id] = (risk_res.score, risk_res.severity)

            self._record_telemetry({
                "capture_timestamp": capture_ts,
                "monitor_id": mon_id,
                "change_percentage": round(change_res.global_diff_ratio * 100.0, 4),
                "changed_regions": change_res.changed_regions,
                "ocr_start_timestamp": ocr_res.start_timestamp,
                "ocr_end_timestamp": ocr_res.end_timestamp,
                "ocr_duration_ms": round(ocr_res.duration_sec * 1000.0, 2),
                "extracted_char_count": len(cleaned_text),
                "detection_duration_ms": round(det_ms, 2),
                "threat_score": risk_res.score,
                "skip_reason": "",
                "trigger_mode": trigger_mode,
            })

            if risk_res.score >= 30:
                self._dispatch_threat(risk_res, mon_id, rule_res=rule_res, url_res=url_res)

        # Only update the HUD risk indicator when at least one display was actually analyzed,
        # preventing skipped/unchanged cycles from wiping a live risk score back to 0/Low.
        if any_detection_ran and self._monitor_latest_risk:
            max_score, max_sev = max(self._monitor_latest_risk.values(), key=lambda x: x[0])
            self.risk_updated.emit(max_score, max_sev)

    def _dispatch_threat(self, risk_res, monitor_id: int, rule_res=None, url_res=None):
        """Constructs and emits a threat event with taxonomy classification, suppressing duplicates."""
        classification = classify_threat(rule_res, url_res, risk_res)
        cats_str = "-".join(sorted(risk_res.detected_categories))
        domain_str = risk_res.extracted_domain or "none"
        sig_str = f"{classification.primary_category}_{cats_str}_{domain_str}_{risk_res.severity}"
        sig_hash = hashlib.md5(sig_str.encode("utf-8")).hexdigest()

        now = time.time()
        last_seen = self._recent_signatures.get(sig_hash, 0.0)
        if (now - last_seen) < self.config.duplicate_alert_suppression_sec:
            return

        self._recent_signatures[sig_hash] = now

        cutoff = now - (self.config.duplicate_alert_suppression_sec * 2)
        self._recent_signatures = {k: v for k, v in self._recent_signatures.items() if v >= cutoff}

        redacted_reasons = [
            redact_sensitive_info(r) if self.config.mask_sensitive_preview else r
            for r in risk_res.reasons
        ]
        threat_payload = {
            "score": risk_res.score,
            "severity": risk_res.severity,
            "categories": risk_res.detected_categories,
            "threat_category": classification.primary_category,
            "category_label": classification.category_label,
            "category_group": classification.category_group,
            "secondary_categories": classification.secondary_categories,
            "confidence": classification.confidence,
            "sanitized_indicators": classification.detected_risk_indicators,
            "recommended_user_action": classification.recommended_user_action,
            "explanation": "\n".join(redacted_reasons),
            "reasons": redacted_reasons,
            "domain": risk_res.extracted_domain,
            "monitor_id": monitor_id,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        }

        self.threat_detected.emit(threat_payload)

    # Control methods invoked from UI thread
    def start_monitoring(self):
        with QMutexLocker(self._mutex):
            if self._running:
                if self._paused:
                    self._paused = False
                    self.status_changed.emit(True, False)
                return
            self._running = True
            self._paused = False

        if not self.isRunning():
            self.start()
        else:
            self.status_changed.emit(True, False)

    def pause_monitoring(self):
        with QMutexLocker(self._mutex):
            if not self._running:
                return
            self._paused = True
        self.status_changed.emit(True, True)

    def stop_monitoring(self):
        with QMutexLocker(self._mutex):
            if not self._running and not self.isRunning():
                return
            self._running = False
            self._paused = False
            self._immediate_scan_flag = False

        if self.isRunning():
            self.wait(3000)
            if self.isRunning():
                logger.warning("MonitorWorker did not terminate within timeout; terminating thread.")
                self.terminate()
                self.wait(1000)

        self.change_detector.reset()
        self._last_full_ocr_time.clear()
        self._monitor_latest_risk.clear()
        self.status_changed.emit(False, False)

    def request_scan_now(self):
        with QMutexLocker(self._mutex):
            self._immediate_scan_flag = True
