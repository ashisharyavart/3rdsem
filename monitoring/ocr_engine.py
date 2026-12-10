"""
CyberGuard Desktop - Optical Character Recognition (OCR) Engine
Extracts on-screen text in-memory via pytesseract with graceful fallback,
privacy-preserving execution, and completely silent background subprocess calls.
"""

import os
import sys
import time
import subprocess
from dataclasses import dataclass
from typing import List, Optional, Tuple
import numpy as np
import cv2
from PIL import Image
import pytesseract

from config import APP_CONFIG
from utils.logger import logger


# ---------------------------------------------------------------------------
# Windows Subprocess Silencing Patch
# On Windows 10/11, console executables (like tesseract.exe) spawn a visible
# console or Windows Terminal window unless creationflags=CREATE_NO_WINDOW is set.
# We patch pytesseract's subprocess invocation to ensure silent background execution.
# ---------------------------------------------------------------------------
if sys.platform == "win32":
    CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

    # 1. Patch pytesseract.pytesseract.subprocess_args to always pass CREATE_NO_WINDOW & SW_HIDE
    _orig_subprocess_args = pytesseract.pytesseract.subprocess_args

    def _silent_subprocess_args(*args, **kwargs):
        res = _orig_subprocess_args(*args, **kwargs)
        res["creationflags"] = CREATE_NO_WINDOW
        if "startupinfo" in res and res["startupinfo"]:
            res["startupinfo"].dwFlags |= subprocess.STARTF_USESHOWWINDOW
            res["startupinfo"].wShowWindow = subprocess.SW_HIDE
        else:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = subprocess.SW_HIDE
            res["startupinfo"] = si
        return res

    pytesseract.pytesseract.subprocess_args = _silent_subprocess_args

    # 2. Patch pytesseract's version check to prevent console popups
    def _silent_get_tesseract_version():
        tess_cmd = pytesseract.pytesseract.tesseract_cmd
        if not tess_cmd or not os.path.isfile(tess_cmd):
            raise pytesseract.TesseractNotFoundError()
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = subprocess.SW_HIDE
        try:
            output = subprocess.check_output(
                [tess_cmd, "--version"],
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
                startupinfo=si,
            )
            raw = output.decode("utf-8", errors="ignore")
            parts = raw.split()
            ver_str = parts[1] if len(parts) > 1 else "5.0.0"
            return pytesseract.pytesseract.Version(ver_str)
        except Exception:
            raise pytesseract.TesseractNotFoundError()

    pytesseract.pytesseract.get_tesseract_version = _silent_get_tesseract_version
    pytesseract.get_tesseract_version = _silent_get_tesseract_version


@dataclass
class OCRResult:
    text: str
    is_available: bool
    error_message: Optional[str] = None
    duration_sec: float = 0.0
    start_timestamp: float = 0.0
    end_timestamp: float = 0.0
    timed_out: bool = False
    used_language: str = "eng"
    language_fallback_warning: Optional[str] = None


class OCREngine:
    """
    Manages OCR processing on captured screen buffers.
    Handles Tesseract setup verification and completely silent in-memory text extraction.
    """

    def __init__(self, tesseract_cmd: Optional[str] = None, language: str = "eng"):
        self.tesseract_cmd = tesseract_cmd if tesseract_cmd is not None else APP_CONFIG.tesseract_cmd
        self.language = language
        self._cached_available: Optional[bool] = None
        self._cached_langs: Optional[List[str]] = None
        self._apply_tesseract_path()

    def update_tesseract_path(self, path: str):
        if path != self.tesseract_cmd:
            self.tesseract_cmd = path
            self._cached_available = None
            self._cached_langs = None
            self._apply_tesseract_path()

    def get_available_languages(self) -> List[str]:
        """Return installed Tesseract language codes silently (cached per binary path)."""
        if self._cached_langs is not None:
            return self._cached_langs

        if not self.is_tesseract_available():
            return []

        try:
            kwargs = {
                "stderr": subprocess.STDOUT,
                "stdin": subprocess.DEVNULL,
            }
            if sys.platform == "win32":
                si = subprocess.STARTUPINFO()
                si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                si.wShowWindow = subprocess.SW_HIDE
                kwargs["creationflags"] = CREATE_NO_WINDOW
                kwargs["startupinfo"] = si

            output = subprocess.check_output([self.tesseract_cmd, "--list-langs"], **kwargs)
            lines = output.decode("utf-8", errors="ignore").splitlines()
            langs = [
                ln.strip() for ln in lines
                if ln.strip() and not ln.strip().lower().startswith("list of available languages")
            ]
            self._cached_langs = langs
            return langs
        except Exception as e:
            logger.warning(f"Unable to query Tesseract languages: {e}")
            return []

    def resolve_ocr_language(self, requested_lang: Optional[str] = None) -> Tuple[str, Optional[str]]:
        """
        Resolve requested language string (e.g. 'eng+kan+hin+tel') against installed
        Tesseract packs. Falls back to available packs and returns a warning if any are missing.
        """
        req = (requested_lang or self.language or "eng").strip()
        requested_parts = [p.strip() for p in req.split("+") if p.strip()]
        available = self.get_available_languages()

        if not available:
            return req, None

        present = [p for p in requested_parts if p in available]
        missing = [p for p in requested_parts if p not in available]

        if not missing:
            return "+".join(present), None

        if present:
            resolved = "+".join(present)
        elif "eng" in available:
            resolved = "eng"
        else:
            resolved = available[0]

        warning = (
            f"Missing Tesseract language pack(s): {', '.join(missing)}. "
            f"Falling back to '{resolved}'."
        )
        return resolved, warning

    def _apply_tesseract_path(self):
        if self.tesseract_cmd and os.path.isfile(self.tesseract_cmd):
            pytesseract.pytesseract.tesseract_cmd = self.tesseract_cmd

    def is_tesseract_available(self) -> bool:
        """
        Verify if the configured Tesseract binary exists and can run.
        Caches result to avoid continuous version-checking subprocesses.
        """
        if self._cached_available is not None:
            return self._cached_available

        if not self.tesseract_cmd or not os.path.isfile(self.tesseract_cmd):
            self._cached_available = False
            return False

        try:
            self._apply_tesseract_path()
            version = pytesseract.get_tesseract_version()
            self._cached_available = version is not None
            return self._cached_available
        except Exception:
            self._cached_available = False
            return False

    def extract_text(self, image_bgr: np.ndarray, timeout_sec: float = 6.0) -> OCRResult:
        """
        Performs in-memory OCR on a BGR screen image without saving to disk.
        Converts to single-channel grayscale to reduce encoding overhead and memory traffic.
        Executes silently without opening any console or terminal window.
        """
        start_wall = time.time()
        if not self.is_tesseract_available():
            msg = (
                "Tesseract OCR is not installed or configured. "
                "Please configure the path in Settings or install Tesseract-OCR."
            )
            return OCRResult(
                text="",
                is_available=False,
                error_message=msg,
                start_timestamp=start_wall,
                end_timestamp=time.time(),
            )

        if image_bgr is None or image_bgr.size == 0:
            return OCRResult(
                text="",
                is_available=True,
                error_message="Empty image provided.",
                start_timestamp=start_wall,
                end_timestamp=time.time(),
            )

        t0 = time.perf_counter()
        try:
            # Ensure global pytesseract path stays synchronized if multiple engines exist
            self._apply_tesseract_path()

            # Single-channel grayscale is faster to encode and transfer to Tesseract
            if image_bgr.ndim == 3 and image_bgr.shape[2] >= 3:
                gray = cv2.cvtColor(image_bgr, cv2.COLOR_BGR2GRAY)
            else:
                gray = image_bgr

            pil_img = Image.fromarray(gray)
            effective_lang, lang_warning = self.resolve_ocr_language(self.language)

            extracted = pytesseract.image_to_string(
                pil_img,
                lang=effective_lang,
                timeout=timeout_sec,
                config="--oem 3 --psm 3"
            )
            elapsed = time.perf_counter() - t0
            end_wall = time.time()

            cleaned = extracted.strip() if extracted else ""
            return OCRResult(
                text=cleaned,
                is_available=True,
                duration_sec=elapsed,
                start_timestamp=start_wall,
                end_timestamp=end_wall,
                used_language=effective_lang,
                language_fallback_warning=lang_warning,
            )

        except RuntimeError as re_err:
            elapsed = time.perf_counter() - t0
            end_wall = time.time()
            is_timeout = "timeout" in str(re_err).lower()
            logger.warning(f"Tesseract OCR runtime issue ({'timeout' if is_timeout else 'error'}): {re_err}")
            return OCRResult(
                text="",
                is_available=True,
                error_message=str(re_err),
                duration_sec=elapsed,
                start_timestamp=start_wall,
                end_timestamp=end_wall,
                timed_out=is_timeout,
            )
        except pytesseract.TesseractNotFoundError:
            self._cached_available = False
            return OCRResult(
                text="",
                is_available=False,
                error_message="Tesseract binary not found at configured path.",
                duration_sec=time.perf_counter() - t0,
                start_timestamp=start_wall,
                end_timestamp=time.time(),
            )
        except pytesseract.TesseractError as te:
            logger.error(f"Tesseract OCR execution error: {te}")
            return OCRResult(
                text="",
                is_available=True,
                error_message=str(te),
                duration_sec=time.perf_counter() - t0,
                start_timestamp=start_wall,
                end_timestamp=time.time(),
            )
        except Exception as e:
            logger.error(f"Unexpected error during OCR processing: {e}")
            return OCRResult(
                text="",
                is_available=True,
                error_message=str(e),
                duration_sec=time.perf_counter() - t0,
                start_timestamp=start_wall,
                end_timestamp=time.time(),
            )
