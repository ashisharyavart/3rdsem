"""
CyberGuard Desktop - Settings & Preferences Dialog
Scrollable precision hardware/security instrument configuration panel with
pinned Save/Cancel bar, Notifications & Multilingual Voice settings,
periodic OCR fallback controls, and privacy-preserving latency diagnostics.
"""

from pathlib import Path
from typing import List, Dict, Any, Optional
import time

from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QSpinBox, QDoubleSpinBox, QPushButton, QFileDialog,
    QGroupBox, QListWidget, QCheckBox, QTableWidget, QTableWidgetItem,
    QHeaderView, QComboBox, QMessageBox, QScrollArea, QWidget, QSlider
)
from PySide6.QtCore import Qt
from config import APP_CONFIG, CyberGuardConfig
from desktop.voice_message_engine import CATEGORY_GROUP_LABELS
from utils.i18n import (
    SUPPORTED_LANGUAGES,
    OCR_LANGUAGE_PRESETS,
    NOTIFICATION_LANGUAGES,
    SARVAM_SPEAKERS,
    get_default_speaker,
    tr,
)


class DiagnosticTelemetryDialog(QDialog):
    """Read-only privacy-preserving diagnostic telemetry viewer (no screenshots or raw OCR)."""
    def __init__(self, telemetry_records: List[Dict[str, Any]], parent=None):
        super().__init__(parent)
        self.setWindowTitle("CyberGuard // Latency & OCR Telemetry Diagnostics")
        self.setMinimumSize(780, 420)
        self.setStyleSheet("""
            QDialog {
                background-color: #0B1120;
                color: #F8FAFC;
                font-family: 'Segoe UI', sans-serif;
            }
            QTableWidget {
                background-color: #131E32;
                border: 1px solid #1E293B;
                color: #E2E8F0;
                font-size: 11px;
                gridline-color: #1E293B;
            }
            QHeaderView::section {
                background-color: #0F172A;
                color: #38BDF8;
                padding: 6px;
                border: 1px solid #1E293B;
                font-weight: bold;
            }
            QPushButton {
                background-color: #1E293B;
                color: #F8FAFC;
                border: 1px solid #334155;
                border-radius: 6px;
                padding: 6px 16px;
            }
        """)
        layout = QVBoxLayout(self)
        info = QLabel(
            "Privacy-preserving latency log (zero screenshots, zero raw OCR text, zero credentials stored):"
        )
        info.setStyleSheet("color: #94A3B8; font-size: 11px;")
        layout.addWidget(info)

        table = QTableWidget()
        headers = [
            "Time", "Mon", "Mode", "Diff %", "Tiles",
            "OCR (ms)", "Chars", "Detect (ms)", "Score", "Skip Reason"
        ]
        table.setColumnCount(len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setStretchLastSection(True)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)

        rows = list(reversed(telemetry_records))
        table.setRowCount(len(rows))
        for idx, rec in enumerate(rows):
            ts_str = time.strftime("%H:%M:%S", time.localtime(rec.get("capture_timestamp", 0)))
            vals = [
                ts_str,
                str(rec.get("monitor_id", "")),
                str(rec.get("trigger_mode", "")),
                f"{rec.get('change_percentage', 0.0):.3f}%",
                str(len(rec.get("changed_regions", []))),
                f"{rec.get('ocr_duration_ms', 0.0):.1f}",
                str(rec.get('extracted_char_count', 0)),
                f"{rec.get('detection_duration_ms', 0.0):.2f}",
                str(rec.get("threat_score", 0)),
                str(rec.get("skip_reason") or "-"),
            ]
            for c_idx, val in enumerate(vals):
                table.setItem(idx, c_idx, QTableWidgetItem(val))

        layout.addWidget(table)
        btn_row = QHBoxLayout()
        btn_row.addStretch()
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)


class SettingsDialog(QDialog):
    def __init__(
        self,
        parent=None,
        config: CyberGuardConfig = APP_CONFIG,
        telemetry_records: Optional[List[Dict[str, Any]]] = None,
        voice_notifier=None,
    ):
        super().__init__(parent)
        self.config = config
        self.telemetry_records = telemetry_records if telemetry_records is not None else []
        self.voice_notifier = voice_notifier
        self.setWindowTitle("CyberGuard // Settings & Configuration")
        self.setMinimumSize(600, 520)
        self.resize(650, 680)
        self.setModal(True)
        self._init_ui()
        self._load_values()

    def _init_ui(self):
        self.setStyleSheet("""
            QDialog {
                background-color: #0B1120;
                color: #F8FAFC;
                font-family: 'Segoe UI', -apple-system, sans-serif;
            }
            QScrollArea {
                border: none;
                background-color: transparent;
            }
            QScrollBar:vertical {
                background: #0B1120;
                width: 8px;
                margin: 0;
            }
            QScrollBar::handle:vertical {
                background: #1E293B;
                min-height: 24px;
                border-radius: 4px;
            }
            QScrollBar::handle:vertical:hover {
                background: #334155;
            }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
                height: 0px;
            }
            QGroupBox {
                background-color: #131E32;
                border: 1px solid #1E293B;
                border-radius: 8px;
                margin-top: 14px;
                padding-top: 16px;
                font-size: 11px;
                font-weight: 800;
                letter-spacing: 0.5px;
                color: #38BDF8;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 12px;
                padding: 0 6px;
                background-color: #131E32;
            }
            QLabel {
                color: #E2E8F0;
                font-size: 12px;
            }
            QLineEdit, QSpinBox, QDoubleSpinBox, QListWidget, QComboBox {
                background-color: #0B1120;
                border: 1px solid #1E293B;
                border-radius: 6px;
                color: #F8FAFC;
                padding: 6px 10px;
                font-size: 12px;
                font-family: 'Segoe UI', monospace;
            }
            QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus, QComboBox:focus {
                border: 1px solid #0EA5E9;
            }
            QPushButton {
                background-color: #1E293B;
                color: #F8FAFC;
                border: 1px solid #334155;
                border-radius: 6px;
                padding: 7px 16px;
                font-size: 12px;
                font-weight: 600;
            }
            QPushButton:hover {
                background-color: #334155;
            }
            QPushButton#primaryBtn {
                background-color: #0EA5E9;
                color: #FFFFFF;
                border: none;
            }
            QPushButton#primaryBtn:hover {
                background-color: #0284C7;
            }
            QCheckBox {
                color: #CBD5E1;
                font-size: 12px;
                spacing: 8px;
            }
            QCheckBox::indicator {
                width: 16px;
                height: 16px;
                border: 1px solid #334155;
                border-radius: 4px;
                background-color: #0B1120;
            }
            QCheckBox::indicator:checked {
                background-color: #0EA5E9;
                border-color: #0EA5E9;
            }
        """)

        outer_layout = QVBoxLayout(self)
        outer_layout.setSpacing(10)
        outer_layout.setContentsMargins(20, 16, 20, 16)

        # Pinned Header Bar
        title_row = QHBoxLayout()
        shield_icon = QLabel("⚙")
        shield_icon.setStyleSheet("font-size: 16px; color: #38BDF8;")
        title_row.addWidget(shield_icon)

        title = QLabel(tr("settings_title", getattr(self.config, "ui_language", "en")))
        title.setStyleSheet("font-size: 13px; font-weight: 800; letter-spacing: 0.8px; color: #F8FAFC;")
        title_row.addWidget(title)
        title_row.addStretch()

        self.diag_btn = QPushButton("Latency Diagnostics")
        self.diag_btn.clicked.connect(self._open_diagnostics)
        title_row.addWidget(self.diag_btn)
        outer_layout.addLayout(title_row)

        # Scrollable Content Container
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content_widget = QWidget()
        content_widget.setStyleSheet("background-color: transparent;")
        layout = QVBoxLayout(content_widget)
        layout.setSpacing(12)
        layout.setContentsMargins(0, 0, 8, 0)

        # 1. Language & Multi-Script OCR
        ocr_group = QGroupBox("SECTION 1: LANGUAGE & MULTI-SCRIPT OCR")
        ocr_layout = QVBoxLayout(ocr_group)
        ocr_layout.setContentsMargins(14, 14, 14, 14)
        ocr_layout.setSpacing(8)

        lang_row = QHBoxLayout()
        lang_row.addWidget(QLabel("Interface Language:"))
        self.ui_lang_combo = QComboBox()
        for code, label in SUPPORTED_LANGUAGES:
            self.ui_lang_combo.addItem(label, code)
        lang_row.addWidget(self.ui_lang_combo)
        ocr_layout.addLayout(lang_row)

        ocr_lang_row = QHBoxLayout()
        ocr_lang_row.addWidget(QLabel("OCR Recognition Languages:"))
        self.ocr_lang_combo = QComboBox()
        for code, label in OCR_LANGUAGE_PRESETS:
            self.ocr_lang_combo.addItem(label, code)
        ocr_lang_row.addWidget(self.ocr_lang_combo)
        ocr_layout.addLayout(ocr_lang_row)

        tess_lbl = QLabel("Tesseract Executable Binary Path:")
        ocr_layout.addWidget(tess_lbl)

        tess_row = QHBoxLayout()
        self.tess_path_input = QLineEdit()
        self.tess_browse_btn = QPushButton("Browse...")
        self.tess_browse_btn.clicked.connect(self._browse_tesseract)
        tess_row.addWidget(self.tess_path_input)
        tess_row.addWidget(self.tess_browse_btn)
        ocr_layout.addLayout(tess_row)

        self.tess_status_lbl = QLabel()
        ocr_layout.addWidget(self.tess_status_lbl)
        layout.addWidget(ocr_group)

        # 2. Notifications & Multilingual Voice
        voice_group = QGroupBox("SECTION 2: NOTIFICATIONS & MULTILINGUAL VOICE ALERTS")
        voice_layout = QVBoxLayout(voice_group)
        voice_layout.setContentsMargins(14, 14, 14, 14)
        voice_layout.setSpacing(8)

        self.desktop_notif_check = QCheckBox("Enable bottom-right desktop notifications")
        voice_layout.addWidget(self.desktop_notif_check)

        self.voice_notif_check = QCheckBox("Enable spoken voice alerts (Sarvam Bulbul v4 Flash + offline fallback)")
        voice_layout.addWidget(self.voice_notif_check)

        nlang_row = QHBoxLayout()
        nlang_row.addWidget(QLabel("Notification & Voice Language:"))
        self.notif_lang_combo = QComboBox()
        for code, label in NOTIFICATION_LANGUAGES:
            self.notif_lang_combo.addItem(label, code)
        self.notif_lang_combo.currentIndexChanged.connect(self._on_notif_lang_changed)
        nlang_row.addWidget(self.notif_lang_combo)
        voice_layout.addLayout(nlang_row)

        spk_row = QHBoxLayout()
        spk_row.addWidget(QLabel("Voice Speaker:"))
        self.speaker_combo = QComboBox()
        spk_row.addWidget(self.speaker_combo)
        voice_layout.addLayout(spk_row)

        vol_row = QHBoxLayout()
        vol_row.addWidget(QLabel("Voice Volume:"))
        self.volume_slider = QSlider(Qt.Orientation.Horizontal)
        self.volume_slider.setRange(0, 100)
        self.volume_val_lbl = QLabel("85%")
        self.volume_val_lbl.setFixedWidth(40)
        self.volume_slider.valueChanged.connect(lambda v: self.volume_val_lbl.setText(f"{v}%"))
        vol_row.addWidget(self.volume_slider)
        vol_row.addWidget(self.volume_val_lbl)

        self.test_voice_btn = QPushButton("🔊 Test Voice")
        self.test_voice_btn.clicked.connect(self._on_test_voice)
        vol_row.addWidget(self.test_voice_btn)
        voice_layout.addLayout(vol_row)

        dur_row = QHBoxLayout()
        dur_row.addWidget(QLabel("Desktop Notification Duration (seconds):"))
        self.notif_duration_spin = QDoubleSpinBox()
        self.notif_duration_spin.setRange(3.0, 30.0)
        self.notif_duration_spin.setSingleStep(1.0)
        dur_row.addWidget(self.notif_duration_spin)
        voice_layout.addLayout(dur_row)

        min_sev_row = QHBoxLayout()
        min_sev_row.addWidget(QLabel("Minimum Risk Severity for Notifications:"))
        self.min_sev_combo = QComboBox()
        for sev in ("Suspicious", "High", "Critical"):
            self.min_sev_combo.addItem(sev, sev)
        min_sev_row.addWidget(self.min_sev_combo)
        voice_layout.addLayout(min_sev_row)

        self.repeated_alerts_check = QCheckBox("Allow repeated alerts for the same unchanged threat after cooldown")
        voice_layout.addWidget(self.repeated_alerts_check)

        cd_row = QHBoxLayout()
        cd_row.addWidget(QLabel("Voice Alert Cooldown (seconds):"))
        self.voice_cooldown_spin = QSpinBox()
        self.voice_cooldown_spin.setRange(5, 300)
        self.voice_cooldown_spin.setSingleStep(5)
        cd_row.addWidget(self.voice_cooldown_spin)
        voice_layout.addLayout(cd_row)

        cat_hdr = QLabel("Category-Specific Voice Preferences:")
        cat_hdr.setStyleSheet("font-size: 11px; font-weight: bold; color: #94A3B8; margin-top: 4px;")
        voice_layout.addWidget(cat_hdr)

        self.cat_speaker_combos: Dict[str, QComboBox] = {}
        for grp_id, grp_label in CATEGORY_GROUP_LABELS.items():
            grp_row = QHBoxLayout()
            grp_row.addWidget(QLabel(f"  {grp_label}:"))
            cb = QComboBox()
            self.cat_speaker_combos[grp_id] = cb
            grp_row.addWidget(cb)
            voice_layout.addLayout(grp_row)

        layout.addWidget(voice_group)

        # 3. Monitoring Timing & Sensitivity
        mon_group = QGroupBox("SECTION 3: SCREEN SAMPLING & ADAPTIVE ANALYSIS")
        mon_layout = QVBoxLayout(mon_group)
        mon_layout.setContentsMargins(14, 14, 14, 14)
        mon_layout.setSpacing(8)

        row1 = QHBoxLayout()
        row1.addWidget(QLabel("Frame Capture Interval (seconds):"))
        self.interval_spin = QDoubleSpinBox()
        self.interval_spin.setRange(1.0, 15.0)
        self.interval_spin.setSingleStep(0.5)
        row1.addWidget(self.interval_spin)
        mon_layout.addLayout(row1)

        row2 = QHBoxLayout()
        row2.addWidget(QLabel("Global Diff Threshold (%):"))
        self.diff_spin = QDoubleSpinBox()
        self.diff_spin.setRange(0.1, 10.0)
        self.diff_spin.setSingleStep(0.25)
        row2.addWidget(self.diff_spin)
        mon_layout.addLayout(row2)

        row3 = QHBoxLayout()
        row3.addWidget(QLabel("Localized Tile Change Threshold (%):"))
        self.tile_diff_spin = QDoubleSpinBox()
        self.tile_diff_spin.setRange(0.5, 10.0)
        self.tile_diff_spin.setSingleStep(0.2)
        row3.addWidget(self.tile_diff_spin)
        mon_layout.addLayout(row3)

        row4 = QHBoxLayout()
        row4.addWidget(QLabel("Periodic Full-Screen OCR Fallback (seconds):"))
        self.fallback_spin = QDoubleSpinBox()
        self.fallback_spin.setRange(5.0, 120.0)
        self.fallback_spin.setSingleStep(1.0)
        row4.addWidget(self.fallback_spin)
        mon_layout.addLayout(row4)

        layout.addWidget(mon_group)

        # 4. Detection & System Behavior
        alert_group = QGroupBox("SECTION 4: RISK THRESHOLD & SYSTEM BEHAVIOR")
        alert_layout = QVBoxLayout(alert_group)
        alert_layout.setContentsMargins(14, 14, 14, 14)
        alert_layout.setSpacing(8)

        row_alert = QHBoxLayout()
        row_alert.addWidget(QLabel("Risk Trigger Alert Threshold (Score 0-100):"))
        self.alert_spin = QSpinBox()
        self.alert_spin.setRange(20, 95)
        row_alert.addWidget(self.alert_spin)
        alert_layout.addLayout(row_alert)

        self.tray_close_check = QCheckBox("Minimize to Windows System Tray on window close (Default: Exit cleanly)")
        alert_layout.addWidget(self.tray_close_check)

        layout.addWidget(alert_group)

        # 5. Excluded Applications
        excl_group = QGroupBox("SECTION 5: PRIVACY FILTERING (WINDOW TITLE EXCLUSIONS)")
        excl_layout = QVBoxLayout(excl_group)
        excl_layout.setContentsMargins(14, 14, 14, 14)
        excl_layout.setSpacing(8)

        desc = QLabel("Displays showing matching window titles will be skipped from capture and OCR:")
        desc.setStyleSheet("font-size: 11px; color: #94A3B8;")
        excl_layout.addWidget(desc)

        self.excl_list = QListWidget()
        self.excl_list.setFixedHeight(70)
        excl_layout.addWidget(self.excl_list)

        excl_btn_row = QHBoxLayout()
        self.excl_input = QLineEdit()
        self.excl_input.setPlaceholderText("e.g. PasswordSafe, Bitwarden, KeePass, Banking...")
        self.add_excl_btn = QPushButton("+ Add Keyword")
        self.add_excl_btn.clicked.connect(self._add_exclusion)
        self.del_excl_btn = QPushButton("Remove Selected")
        self.del_excl_btn.clicked.connect(self._remove_exclusion)
        excl_btn_row.addWidget(self.excl_input)
        excl_btn_row.addWidget(self.add_excl_btn)
        excl_btn_row.addWidget(self.del_excl_btn)
        excl_layout.addLayout(excl_btn_row)

        layout.addWidget(excl_group)
        layout.addStretch()

        scroll.setWidget(content_widget)
        outer_layout.addWidget(scroll, stretch=1)

        # Pinned Bottom Save / Cancel Bar (Always visible regardless of screen height)
        btn_layout = QHBoxLayout()
        btn_layout.setContentsMargins(0, 6, 0, 0)
        btn_layout.addStretch()

        ui_lang = getattr(self.config, "ui_language", "en")
        self.cancel_btn = QPushButton(tr("settings_cancel", ui_lang))
        self.cancel_btn.clicked.connect(self.reject)
        btn_layout.addWidget(self.cancel_btn)

        self.save_btn = QPushButton(tr("settings_save", ui_lang))
        self.save_btn.setObjectName("primaryBtn")
        self.save_btn.clicked.connect(self._save_settings)
        btn_layout.addWidget(self.save_btn)

        outer_layout.addLayout(btn_layout)

    def _populate_speakers(
        self,
        lang_code: str,
        selected_speaker: str = "",
        cat_overrides: Optional[Dict[str, str]] = None,
    ):
        self.speaker_combo.clear()
        self.speaker_combo.addItem("Auto (Distinct Voice per Threat Category)", "")
        speakers = SARVAM_SPEAKERS.get(lang_code, SARVAM_SPEAKERS["en-IN"])
        for spk_id, spk_label in speakers:
            self.speaker_combo.addItem(spk_label, spk_id)
        target = selected_speaker or ""
        idx = self.speaker_combo.findData(target)
        self.speaker_combo.setCurrentIndex(idx if idx >= 0 else 0)

        overrides = cat_overrides if cat_overrides is not None else getattr(self.config, "voice_category_speakers", {})
        for grp_id, cb in self.cat_speaker_combos.items():
            cb.clear()
            cb.addItem("Default for Category", "")
            for spk_id, spk_label in speakers:
                cb.addItem(spk_label, spk_id)
            grp_target = (overrides or {}).get(grp_id, "")
            g_idx = cb.findData(grp_target)
            cb.setCurrentIndex(g_idx if g_idx >= 0 else 0)

    def _on_notif_lang_changed(self):
        lang_code = self.notif_lang_combo.currentData() or "en-IN"
        self._populate_speakers(lang_code, "", {})

    def _load_values(self):
        ui_lang = getattr(self.config, "ui_language", "en")
        idx_ui = self.ui_lang_combo.findData(ui_lang)
        if idx_ui >= 0:
            self.ui_lang_combo.setCurrentIndex(idx_ui)

        ocr_lang = getattr(self.config, "ocr_language", "eng")
        idx_ocr = self.ocr_lang_combo.findData(ocr_lang)
        if idx_ocr >= 0:
            self.ocr_lang_combo.setCurrentIndex(idx_ocr)
        else:
            self.ocr_lang_combo.addItem(ocr_lang, ocr_lang)
            self.ocr_lang_combo.setCurrentIndex(self.ocr_lang_combo.count() - 1)

        self.tess_path_input.setText(self.config.tesseract_cmd or "")
        self._update_tess_status(self.config.tesseract_cmd)
        self.tess_path_input.textChanged.connect(self._update_tess_status)

        # Notifications & Voice
        self.desktop_notif_check.setChecked(
            getattr(self.config, "enable_desktop_notifications", self.config.enable_alert_overlay)
        )
        self.voice_notif_check.setChecked(getattr(self.config, "enable_voice_notifications", True))

        notif_lang = getattr(self.config, "notification_language", "en-IN")
        idx_nl = self.notif_lang_combo.findData(notif_lang)
        self.notif_lang_combo.setCurrentIndex(idx_nl if idx_nl >= 0 else 0)
        self._populate_speakers(
            notif_lang,
            getattr(self.config, "voice_speaker", ""),
            getattr(self.config, "voice_category_speakers", {}),
        )

        vol = int(getattr(self.config, "voice_volume", 85))
        self.volume_slider.setValue(vol)
        self.volume_val_lbl.setText(f"{vol}%")

        self.notif_duration_spin.setValue(float(getattr(self.config, "notification_duration_sec", 8.0)))
        min_sev = getattr(self.config, "min_notification_severity", "Suspicious")
        idx_ms = self.min_sev_combo.findData(min_sev)
        self.min_sev_combo.setCurrentIndex(idx_ms if idx_ms >= 0 else 0)

        self.repeated_alerts_check.setChecked(getattr(self.config, "enable_repeated_alerts", False))
        self.voice_cooldown_spin.setValue(int(getattr(self.config, "voice_cooldown_sec", 30)))

        # Sampling & Adaptive Analysis
        self.interval_spin.setValue(self.config.capture_interval_sec)
        self.diff_spin.setValue(self.config.screen_diff_threshold * 100.0)
        self.tile_diff_spin.setValue(getattr(self.config, "tile_diff_threshold", 0.012) * 100.0)
        self.fallback_spin.setValue(getattr(self.config, "ocr_fallback_interval_sec", 15.0))
        self.alert_spin.setValue(self.config.alert_threshold)
        self.tray_close_check.setChecked(getattr(self.config, "minimize_to_tray_on_close", False))

        self.excl_list.clear()
        for item in self.config.excluded_window_titles:
            self.excl_list.addItem(item)

    def _on_test_voice(self):
        lang = self.notif_lang_combo.currentData() or "en-IN"
        speaker = self.speaker_combo.currentData() or get_default_speaker(lang)
        self.config.voice_volume = self.volume_slider.value()
        if self.voice_notifier is not None:
            self.voice_notifier.test_voice(language_code=lang, speaker=speaker, severity="High")
        else:
            from desktop.voice_notifier import VoiceNotifier
            self._preview_notifier = VoiceNotifier(config=self.config, parent=self)
            self._preview_notifier.test_voice(language_code=lang, speaker=speaker, severity="High")

    def _open_diagnostics(self):
        dlg = DiagnosticTelemetryDialog(self.telemetry_records, self)
        dlg.exec()

    def _update_tess_status(self, path_str: str):
        path = Path(path_str.strip())
        if path.is_file():
            self.tess_status_lbl.setText("✓ Tesseract OCR executable verified & operational.")
            self.tess_status_lbl.setStyleSheet("color: #10B981; font-size: 11px; font-weight: bold;")
        elif not path_str.strip():
            self.tess_status_lbl.setText("⚠ Tesseract not configured. Text extraction disabled.")
            self.tess_status_lbl.setStyleSheet("color: #EF4444; font-size: 11px;")
        else:
            self.tess_status_lbl.setText("⚠ Specified file path not found.")
            self.tess_status_lbl.setStyleSheet("color: #EF4444; font-size: 11px;")

    def _browse_tesseract(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Select Tesseract Executable", "C:\\Program Files", "Executable Files (*.exe)"
        )
        if file_path:
            self.tess_path_input.setText(file_path)

    def _add_exclusion(self):
        text = self.excl_input.text().strip()
        if text:
            self.excl_list.addItem(text)
            self.excl_input.clear()

    def _remove_exclusion(self):
        for item in self.excl_list.selectedItems():
            self.excl_list.takeItem(self.excl_list.row(item))

    def _save_settings(self):
        self.config.ui_language = self.ui_lang_combo.currentData() or "en"
        self.config.ocr_language = self.ocr_lang_combo.currentData() or "eng"
        self.config.tesseract_cmd = self.tess_path_input.text().strip()

        self.config.enable_desktop_notifications = self.desktop_notif_check.isChecked()
        self.config.enable_alert_overlay = self.desktop_notif_check.isChecked()
        self.config.enable_voice_notifications = self.voice_notif_check.isChecked()
        self.config.notification_language = self.notif_lang_combo.currentData() or "en-IN"
        self.config.voice_speaker = self.speaker_combo.currentData() or ""
        self.config.voice_category_speakers = {
            grp_id: cb.currentData()
            for grp_id, cb in self.cat_speaker_combos.items()
            if cb.currentData()
        }
        self.config.voice_volume = self.volume_slider.value()
        self.config.notification_duration_sec = self.notif_duration_spin.value()
        self.config.min_notification_severity = self.min_sev_combo.currentData() or "Suspicious"
        self.config.enable_repeated_alerts = self.repeated_alerts_check.isChecked()
        self.config.voice_cooldown_sec = self.voice_cooldown_spin.value()

        self.config.capture_interval_sec = self.interval_spin.value()
        self.config.screen_diff_threshold = self.diff_spin.value() / 100.0
        self.config.tile_diff_threshold = self.tile_diff_spin.value() / 100.0
        self.config.ocr_fallback_interval_sec = self.fallback_spin.value()
        self.config.alert_threshold = self.alert_spin.value()
        self.config.minimize_to_tray_on_close = self.tray_close_check.isChecked()

        exclusions = []
        for i in range(self.excl_list.count()):
            exclusions.append(self.excl_list.item(i).text())
        self.config.excluded_window_titles = exclusions

        if not self.config.save():
            QMessageBox.warning(
                self,
                "Storage Data Loss Warning",
                self.config.last_error or "Failed to write settings to disk.",
            )
            return
        self.accept()
