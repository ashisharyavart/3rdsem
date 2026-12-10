"""
CyberGuard Desktop - Central Configuration Module
Provides default and user-customizable settings for monitoring, OCR,
threat detection, risk scoring, event correlation, and database storage.
"""

import os
import json
import shutil
import tempfile
from pathlib import Path
from dataclasses import dataclass, asdict, field
from typing import Dict, Any, List, Optional

# Base directories
PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_DATA_DIR = Path(os.environ.get("LOCALAPPDATA", str(PROJECT_ROOT))) / "CyberGuard"
DEFAULT_DATA_DIR.mkdir(parents=True, exist_ok=True)
CONFIG_FILE_PATH = DEFAULT_DATA_DIR / "config.json"


def find_tesseract_path() -> str:
    """
    Attempt to automatically detect the Tesseract OCR executable path on Windows.
    Checks PATH and standard installation paths.
    """
    which_path = shutil.which("tesseract")
    if which_path and os.path.isfile(which_path):
        return which_path

    candidates = [
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Tesseract-OCR\tesseract.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Tesseract-OCR\tesseract.exe"),
    ]
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate

    return ""


@dataclass
class CyberGuardConfig:
    # Monitoring Configuration
    capture_interval_sec: float = 3.0
    screen_diff_threshold: float = 0.01        # 1.0% global diff threshold (selected via threshold benchmark)
    pixel_intensity_threshold: int = 25        # Minimum grayscale intensity diff per pixel (0-255)
    screen_downscale_width: int = 960          # Resolution for fast adaptive screen comparison
    tile_grid_rows: int = 6                    # Adaptive grid rows
    tile_grid_cols: int = 8                    # Adaptive grid columns
    tile_diff_threshold: float = 0.012         # 1.2% changed pixels inside a single tile triggers ROI OCR
    min_tile_changed_pixels: int = 45          # Rejects 1-2px blinking cursors and micro-noise
    ocr_fallback_interval_sec: float = 15.0    # Periodic full-screen OCR fallback interval (seconds)
    roi_ocr_max_area_ratio: float = 0.45       # Crop ROI when changed region <= 45% of display
    auto_start_monitoring: bool = False
    enable_diagnostic_telemetry: bool = True

    # OCR & UI Language Configuration
    ui_language: str = "en"  # en, kn, hi, te
    tesseract_cmd: str = field(default_factory=find_tesseract_path)
    ocr_language: str = "eng"
    ocr_timeout_sec: float = 6.0
    min_ocr_text_length: int = 15

    # Alert & Risk Engine Configuration
    alert_threshold: int = 60          # 0-100 score threshold to show desktop alert
    enable_alert_overlay: bool = True
    duplicate_alert_suppression_sec: int = 45  # Avoid re-alerting identical risk signature within window

    # Notifications & Multilingual Voice Configuration
    enable_desktop_notifications: bool = True
    enable_voice_notifications: bool = True
    notification_language: str = "en-IN"       # en-IN, hi-IN, kn-IN, te-IN
    voice_speaker: str = ""                    # Empty uses category-group default persona
    voice_category_speakers: Dict[str, str] = field(default_factory=dict)  # Group -> speaker overrides
    voice_volume: int = 85                     # 0 - 100
    notification_duration_sec: float = 8.0     # Auto-dismiss seconds
    min_notification_severity: str = "Suspicious"  # Suspicious, High, Critical
    enable_repeated_alerts: bool = False       # Allow re-announcing same threat after cooldown
    voice_cooldown_sec: int = 30               # Cooldown (seconds) between voice alerts

    # Risk Weights (Must sum to 1.0)
    weight_urgency: float = 0.30
    weight_payment: float = 0.25
    weight_impersonation: float = 0.20
    weight_url_risk: float = 0.15
    weight_credential_theft: float = 0.10

    # Event Correlation
    correlation_window_sec: int = 60
    correlation_bonus_multiplier: float = 1.25

    # Storage & History
    database_path: str = str(DEFAULT_DATA_DIR / "threat_history.db")
    max_history_entries: int = 500

    # Privacy & Exclusions
    excluded_window_titles: List[str] = field(default_factory=lambda: [
        "KeePass", "Bitwarden", "1Password", "Windows Security", "CyberGuard"
    ])
    mask_sensitive_preview: bool = True
    minimize_to_tray_on_close: bool = False
    last_error: Optional[str] = field(default=None, repr=False, compare=False)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data.pop("last_error", None)
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CyberGuardConfig":
        valid_keys = {f.name for f in cls.__dataclass_fields__.values()} - {"last_error"}
        filtered = {k: v for k, v in data.items() if k in valid_keys}
        return cls(**filtered)

    def save(self, path: Path = CONFIG_FILE_PATH) -> bool:
        """Persist current configuration atomically via temp-file replacement."""
        tmp_path: Optional[Path] = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(path.parent),
                prefix=f".{path.stem}_",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp_path = Path(tmp.name)
                json.dump(self.to_dict(), tmp, indent=4)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(str(tmp_path), str(path))
            self.last_error = None
            return True
        except Exception as e:
            self.last_error = f"Failed to save settings ({path.name}): {e}"
            print(f"[Config] Error saving config: {e}")
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            return False

    @classmethod
    def load(cls, path: Path = CONFIG_FILE_PATH) -> "CyberGuardConfig":
        """Load configuration from JSON file or return defaults with error tracking."""
        if path.is_file():
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                config = cls.from_dict(data)
                if not config.tesseract_cmd or not os.path.isfile(config.tesseract_cmd):
                    detected = find_tesseract_path()
                    if detected:
                        config.tesseract_cmd = detected
                config.last_error = None
                return config
            except Exception as e:
                print(f"[Config] Error loading config: {e}. Falling back to defaults.")
                fallback = cls()
                fallback.last_error = (
                    f"Failed to load saved settings ({path.name}): {e}. Defaults restored."
                )
                return fallback
        return cls()


# Singleton global config instance
APP_CONFIG = CyberGuardConfig.load()
