"""
CyberGuard Desktop - Privacy Safeguards and Window Exclusions
Ensures strict local-only execution, credential redaction, and sensitive application exclusion.
"""

import os
import re
import sys
from typing import Dict, List, Optional, Tuple
import numpy as np

# Regular expressions for masking sensitive data before displaying or storing
CREDENTIAL_PATTERNS = [
    # Common OTP/PIN formats (e.g., OTP: 123456 or code: 9876)
    (re.compile(r"\b(otp|code|pin|token|one[- ]time[- ]password)\s*[:=\-]?\s*([0-9]{4,8})\b", re.IGNORECASE), r"\1: [REDACTED]"),
    # Credit Card numbers (simple 16-digit or 4x4 digit groups)
    (re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b"), "[REDACTED-CARD]"),
    # Passwords in plain text contexts
    (re.compile(r"\b(password|passwd|pwd)\s*[:=]\s*(\S+)", re.IGNORECASE), r"\1: [REDACTED-PWD]"),
    # Bank Account numbers (typically 9-18 digits isolated)
    (re.compile(r"\b(account|acct|a/c)\s*#?\s*[:=]?\s*([0-9]{9,18})\b", re.IGNORECASE), r"\1: [REDACTED-ACCT]"),
    # API Keys & Bearer tokens (sk-..., ghp_..., AIza..., Bearer ...)
    (re.compile(r"\b(sk-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{20,})\b"), "[REDACTED-API-KEY]"),
    (re.compile(r"\b(Bearer)\s+([A-Za-z0-9\-._~+/]+=*)", re.IGNORECASE), r"\1 [REDACTED-TOKEN]"),
    (re.compile(r"\b(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*(\S+)", re.IGNORECASE), r"\1: [REDACTED-TOKEN]"),
    # Aadhaar (12-digit grouped as 4-4-4) and Indian PAN (ABCDE1234F)
    (re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}\b"), "[REDACTED-AADHAAR]"),
    (re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "[REDACTED-PAN]"),
]

# DLP exposure detection categories (never store raw matched values)
DLP_EXPOSURE_RULES = [
    ("OTP / PIN", re.compile(r"\b(?:otp|pin|one[- ]time[- ]password|mpin|cvv)\s*[:=\-]?\s*[0-9]{4,8}\b", re.IGNORECASE)),
    ("Payment Card Number", re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b")),
    ("Plaintext Password", re.compile(r"\b(?:password|passwd|pwd)\s*[:=]\s*\S+", re.IGNORECASE)),
    ("Bank Account Number", re.compile(r"\b(?:account|acct|a/c)\s*#?\s*[:=]?\s*[0-9]{9,18}\b", re.IGNORECASE)),
    ("API / Bearer Token", re.compile(r"(?:\bsk-[A-Za-z0-9_\-]{16,}|\bghp_[A-Za-z0-9]{20,}|\bAIza[0-9A-Za-z\-_]{20,}|\bBearer\s+[A-Za-z0-9\-._~+/]{12,}|(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*\S+)", re.IGNORECASE)),
    ("Aadhaar / PAN ID", re.compile(r"(?:\b\d{4}[ -]\d{4}[ -]\d{4}\b|\b[A-Z]{5}[0-9]{4}[A-Z]\b)")),
]


def detect_sensitive_exposure(text: str) -> Dict[str, object]:
    """
    Detect unmasked sensitive credentials/PII rendered on screen (DLP).
    Returns ONLY category names and a redacted count summary—never raw secret values.
    """
    if not text:
        return {"has_exposure": False, "categories": [], "count": 0, "summary": ""}

    detected_cats: List[str] = []
    match_count = 0
    for category, pattern in DLP_EXPOSURE_RULES:
        hits = pattern.findall(text)
        if hits:
            detected_cats.append(category)
            match_count += len(hits)

    if not detected_cats:
        return {"has_exposure": False, "categories": [], "count": 0, "summary": ""}

    summary = (
        f"Unmasked sensitive data detected on screen: {', '.join(detected_cats)} "
        f"({match_count} occurrence(s) redacted)."
    )
    return {
        "has_exposure": True,
        "categories": detected_cats,
        "count": match_count,
        "summary": summary,
    }


def redact_sensitive_info(text: str) -> str:
    """
    Scrub identifiable credential fragments (OTPs, PINs, Passwords, Card numbers)
    from extracted text to protect user privacy.
    """
    if not text:
        return ""
    sanitized = text
    for pattern, replacement in CREDENTIAL_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def get_active_window_info() -> Tuple[Optional[str], Optional[int], Optional[Tuple[int, int, int, int]]]:
    """
    Retrieve (title, pid, rect=(left, top, right, bottom)) of the currently focused
    foreground window on Windows. Returns (None, None, None) if unavailable.
    """
    if sys.platform != "win32":
        return None, None, None

    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None, None, None

        title = None
        length = user32.GetWindowTextLengthW(hwnd)
        if length > 0:
            buff = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buff, length + 1)
            title = buff.value

        pid_val = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))

        rect = wintypes.RECT()
        rect_tuple = None
        if user32.GetWindowRect(hwnd, ctypes.byref(rect)):
            rect_tuple = (rect.left, rect.top, rect.right, rect.bottom)

        return title, int(pid_val.value), rect_tuple
    except Exception:
        return None, None, None


def get_active_window_title() -> Optional[str]:
    """
    Retrieve the title of the currently focused/foreground window on Windows.
    Returns None if unavailable or on non-Windows platforms.
    """
    title, _, _ = get_active_window_info()
    return title


def get_own_process_window_rects() -> List[Tuple[int, int, int, int]]:
    """
    Return bounding rectangles (left, top, right, bottom) of visible windows
    belonging to the current CyberGuard process so CyberGuard never scans itself
    without suppressing monitoring on the rest of the screen.
    """
    if sys.platform != "win32":
        return []

    rects: List[Tuple[int, int, int, int]] = []
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        own_pid = os.getpid()

        WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        def _enum_cb(hwnd, _lparam):
            if not user32.IsWindowVisible(hwnd) or user32.IsIconic(hwnd):
                return True
            pid_val = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))
            if int(pid_val.value) == own_pid:
                rect = wintypes.RECT()
                if user32.GetWindowRect(hwnd, ctypes.byref(rect)):
                    if rect.right > rect.left and rect.bottom > rect.top:
                        rects.append((rect.left, rect.top, rect.right, rect.bottom))
            return True

        user32.EnumWindows(WNDENUMPROC(_enum_cb), 0)
    except Exception:
        pass
    return rects


def rect_intersects_monitor(
    window_rect: Optional[Tuple[int, int, int, int]],
    monitor_rect: Optional[Dict[str, int]],
) -> bool:
    """Return True if window_rect overlaps monitor_rect (or if rect info is unavailable)."""
    if window_rect is None or monitor_rect is None:
        return True
    wl, wt, wr, wb = window_rect
    ml = int(monitor_rect.get("left", 0))
    mt = int(monitor_rect.get("top", 0))
    mr = ml + int(monitor_rect.get("width", 0))
    mb = mt + int(monitor_rect.get("height", 0))
    return not (wr <= ml or wl >= mr or wb <= mt or wt >= mb)


def mask_rectangles_in_image(
    image_bgr: np.ndarray,
    monitor_rect: Optional[Dict[str, int]],
    rects_to_mask: List[Tuple[int, int, int, int]],
) -> np.ndarray:
    """
    Return a copy of image_bgr with any overlapping window rectangles filled
    with solid dark neutral pixels so CyberGuard's own windows are never OCR'd.
    If no rectangle overlaps, returns image_bgr directly without copying.
    """
    if image_bgr is None or image_bgr.size == 0 or not rects_to_mask:
        return image_bgr

    h, w = image_bgr.shape[:2]
    ml = int(monitor_rect.get("left", 0)) if monitor_rect else 0
    mt = int(monitor_rect.get("top", 0)) if monitor_rect else 0

    overlapping = []
    for wl, wt, wr, wb in rects_to_mask:
        x1 = max(0, wl - ml)
        y1 = max(0, wt - mt)
        x2 = min(w, wr - ml)
        y2 = min(h, wb - mt)
        if x2 > x1 and y2 > y1:
            overlapping.append((x1, y1, x2, y2))

    if not overlapping:
        return image_bgr

    masked = image_bgr.copy()
    for x1, y1, x2, y2 in overlapping:
        masked[y1:y2, x1:x2] = (11, 17, 32)  # #0B1120 neutral background
    return masked


def is_active_window_excluded(
    excluded_titles: List[str],
    monitor_rect: Optional[Dict[str, int]] = None,
) -> bool:
    """
    Check if the currently active foreground window should be excluded from OCR/analysis
    (e.g., password managers, security settings).

    Note: Windows belonging to CyberGuard itself are excluded via in-memory rectangle
    masking rather than suppressing OCR across the entire display/workspace.
    """
    title, pid, win_rect = get_active_window_info()
    if not title:
        return False

    # Do not let focusing CyberGuard's own HUD/dialog block scanning on the desktop
    if pid is not None and pid == os.getpid():
        return False

    title_lower = title.lower()
    matched = False
    for excl in excluded_titles:
        clean_excl = excl.strip().lower()
        if not clean_excl or clean_excl == "cyberguard":
            continue
        if clean_excl in title_lower:
            matched = True
            break

    if not matched:
        return False

    # On multi-monitor setups, only suppress the monitor containing the excluded window
    if monitor_rect is not None and win_rect is not None:
        return rect_intersects_monitor(win_rect, monitor_rect)

    return True
