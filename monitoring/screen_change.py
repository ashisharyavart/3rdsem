"""
CyberGuard Desktop - Adaptive Screen Change Detection Module
Detects meaningful visual changes across full frames and localized screen tiles
to catch small messages/URLs immediately while filtering cursors, micro-noise,
and continuous video-playback churn.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
import cv2
import numpy as np
from utils.logger import logger


@dataclass
class ScreenChangeResult:
    has_changed: bool
    global_diff_ratio: float
    changed_tile_count: int = 0
    total_tiles: int = 0
    changed_regions: List[Tuple[int, int]] = field(default_factory=list)
    max_tile_diff_ratio: float = 0.0
    roi_bbox: Optional[Tuple[int, int, int, int]] = None  # (x1, y1, x2, y2) in original image coords
    skip_reason: str = ""


class ScreenChangeDetector:
    """
    Evaluates whether a captured monitor image has changed meaningfully compared
    to the prior OCR-evaluated baseline.

    Combines:
    1. Global pixel-difference ratio check (`diff_threshold`).
    2. Tile/region-based localized change detection (`grid_rows x grid_cols`,
       `tile_diff_threshold`, `min_tile_changed_pixels`) so small WhatsApp messages,
       OTPs, or URL bar changes still trigger OCR on high-resolution displays.
    3. Separate pixel intensity difference threshold (`pixel_intensity_threshold`, default 25).
    4. Continuous motion/video churn rate-limiting when the exact same tile set
       changes continuously across consecutive frames without resting.
    """

    def __init__(
        self,
        diff_threshold: float = 0.01,
        downscale_width: int = 960,
        pixel_intensity_threshold: int = 25,
        grid_rows: int = 6,
        grid_cols: int = 8,
        tile_diff_threshold: float = 0.012,
        min_tile_changed_pixels: int = 45,
        adaptive_tiles_enabled: bool = True,
        suppress_continuous_motion: bool = True,
        motion_churn_streak_limit: int = 3,
        roi_padding_px: int = 120,
    ):
        self.diff_threshold = diff_threshold
        self.downscale_width = downscale_width
        self.pixel_intensity_threshold = pixel_intensity_threshold
        self.grid_rows = max(1, grid_rows)
        self.grid_cols = max(1, grid_cols)
        self.tile_diff_threshold = tile_diff_threshold
        self.min_tile_changed_pixels = min_tile_changed_pixels
        self.adaptive_tiles_enabled = adaptive_tiles_enabled
        self.suppress_continuous_motion = suppress_continuous_motion
        self.motion_churn_streak_limit = max(2, motion_churn_streak_limit)
        self.roi_padding_px = roi_padding_px

        self._prev_frames: Dict[int, np.ndarray] = {}
        self._last_motion_masks: Dict[int, frozenset] = {}
        self._motion_streaks: Dict[int, int] = {}

    def _preprocess(self, image_bgr: np.ndarray) -> Tuple[np.ndarray, float]:
        """Resize, convert to grayscale, and apply light Gaussian smoothing."""
        h, w = image_bgr.shape[:2]
        if w > self.downscale_width:
            scale = self.downscale_width / float(w)
            new_h = max(1, int(h * scale))
            resized = cv2.resize(image_bgr, (self.downscale_width, new_h), interpolation=cv2.INTER_AREA)
        else:
            scale = 1.0
            resized = image_bgr

        if resized.ndim == 3 and resized.shape[2] >= 3:
            gray = cv2.cvtColor(resized, cv2.COLOR_BGR2GRAY)
        else:
            gray = resized

        # 3x3 Gaussian blur filters sensor/subpixel noise without erasing thin text strokes
        blurred = cv2.GaussianBlur(gray, (3, 3), 0)
        return blurred, scale

    def detect_changes(self, monitor_id: int, image_bgr: np.ndarray) -> ScreenChangeResult:
        """
        Evaluate visual change against the baseline for `monitor_id`.
        Updates baseline only when `has_changed` is True so sub-threshold
        changes are not silently absorbed into the baseline.
        """
        total_tiles = self.grid_rows * self.grid_cols
        if image_bgr is None or image_bgr.size == 0:
            return ScreenChangeResult(
                has_changed=False,
                global_diff_ratio=0.0,
                total_tiles=total_tiles,
                skip_reason="empty_image",
            )

        orig_h, orig_w = image_bgr.shape[:2]
        current_processed, _ = self._preprocess(image_bgr)
        proc_h, proc_w = current_processed.shape[:2]

        if monitor_id not in self._prev_frames:
            self._prev_frames[monitor_id] = current_processed
            self._last_motion_masks[monitor_id] = frozenset()
            self._motion_streaks[monitor_id] = 0
            return ScreenChangeResult(
                has_changed=True,
                global_diff_ratio=1.0,
                changed_tile_count=total_tiles,
                total_tiles=total_tiles,
                max_tile_diff_ratio=1.0,
                roi_bbox=(0, 0, orig_w, orig_h),
            )

        prev_processed = self._prev_frames[monitor_id]
        if prev_processed.shape != current_processed.shape:
            self._prev_frames[monitor_id] = current_processed
            self._last_motion_masks[monitor_id] = frozenset()
            self._motion_streaks[monitor_id] = 0
            return ScreenChangeResult(
                has_changed=True,
                global_diff_ratio=1.0,
                changed_tile_count=total_tiles,
                total_tiles=total_tiles,
                max_tile_diff_ratio=1.0,
                roi_bbox=(0, 0, orig_w, orig_h),
            )

        # Compute absolute intensity difference
        diff = cv2.absdiff(prev_processed, current_processed)

        # Separately configurable pixel intensity threshold (default 25)
        _, thresh = cv2.threshold(diff, self.pixel_intensity_threshold, 255, cv2.THRESH_BINARY)

        # Global diff ratio
        changed_pixels_global = int(np.count_nonzero(thresh))
        diff_ratio = changed_pixels_global / float(thresh.size)

        # Evaluate tiles/regions for localized message changes
        changed_regions: List[Tuple[int, int]] = []
        max_tile_ratio = 0.0

        row_edges = np.linspace(0, proc_h, self.grid_rows + 1, dtype=int)
        col_edges = np.linspace(0, proc_w, self.grid_cols + 1, dtype=int)

        for r in range(self.grid_rows):
            y1, y2 = int(row_edges[r]), int(row_edges[r + 1])
            for c in range(self.grid_cols):
                x1, x2 = int(col_edges[c]), int(col_edges[c + 1])
                tile = thresh[y1:y2, x1:x2]
                if tile.size == 0:
                    continue
                tile_changed_px = int(np.count_nonzero(tile))
                tile_ratio = tile_changed_px / float(tile.size)
                if tile_ratio > max_tile_ratio:
                    max_tile_ratio = tile_ratio
                if tile_ratio >= self.tile_diff_threshold and tile_changed_px >= self.min_tile_changed_pixels:
                    changed_regions.append((r, c))

        global_triggered = diff_ratio >= self.diff_threshold
        tile_triggered = self.adaptive_tiles_enabled and len(changed_regions) > 0

        if not global_triggered and not tile_triggered:
            self._motion_streaks[monitor_id] = 0
            self._last_motion_masks[monitor_id] = frozenset()
            skip_reason = "cursor_or_minor_noise" if changed_pixels_global > 0 else "no_visual_change"
            return ScreenChangeResult(
                has_changed=False,
                global_diff_ratio=diff_ratio,
                changed_tile_count=0,
                total_tiles=total_tiles,
                changed_regions=[],
                max_tile_diff_ratio=max_tile_ratio,
                skip_reason=skip_reason,
            )

        # Continuous motion / video playback throttling:
        # If the exact same non-full-screen tile set changes continuously across
        # N consecutive checks without resting, rate-limit redundant OCR triggers
        # while allowing any new change outside that region immediately.
        region_set = frozenset(changed_regions) if changed_regions else frozenset([(-1, -1)])
        if self.suppress_continuous_motion and len(changed_regions) > 0:
            prev_mask = self._last_motion_masks.get(monitor_id, frozenset())
            # Consider "same motion region" if identical or subset of the active video box
            if prev_mask and region_set.issubset(prev_mask):
                streak = self._motion_streaks.get(monitor_id, 0) + 1
            else:
                streak = 1
            self._last_motion_masks[monitor_id] = region_set
            self._motion_streaks[monitor_id] = streak

            if streak >= self.motion_churn_streak_limit:
                # Update baseline so video keeps tracking, but skip excessive OCR until fallback
                self._prev_frames[monitor_id] = current_processed
                return ScreenChangeResult(
                    has_changed=False,
                    global_diff_ratio=diff_ratio,
                    changed_tile_count=len(changed_regions),
                    total_tiles=total_tiles,
                    changed_regions=changed_regions,
                    max_tile_diff_ratio=max_tile_ratio,
                    skip_reason="continuous_motion_cooldown",
                )
        else:
            self._motion_streaks[monitor_id] = 0
            self._last_motion_masks[monitor_id] = region_set

        # Compute padded ROI bounding box in original image coordinates
        roi_bbox = self._compute_roi_bbox(
            changed_regions=changed_regions,
            global_triggered=global_triggered,
            orig_w=orig_w,
            orig_h=orig_h,
        )

        # Update baseline because OCR will evaluate this frame
        self._prev_frames[monitor_id] = current_processed
        return ScreenChangeResult(
            has_changed=True,
            global_diff_ratio=diff_ratio,
            changed_tile_count=len(changed_regions),
            total_tiles=total_tiles,
            changed_regions=changed_regions,
            max_tile_diff_ratio=max_tile_ratio,
            roi_bbox=roi_bbox,
            skip_reason="",
        )

    def _compute_roi_bbox(
        self,
        changed_regions: List[Tuple[int, int]],
        global_triggered: bool,
        orig_w: int,
        orig_h: int,
    ) -> Tuple[int, int, int, int]:
        if not changed_regions or (global_triggered and len(changed_regions) >= (self.grid_rows * self.grid_cols) // 2):
            return (0, 0, orig_w, orig_h)

        row_edges = np.linspace(0, orig_h, self.grid_rows + 1, dtype=int)
        col_edges = np.linspace(0, orig_w, self.grid_cols + 1, dtype=int)

        min_r = min(r for r, _ in changed_regions)
        max_r = max(r for r, _ in changed_regions)
        min_c = min(c for _, c in changed_regions)
        max_c = max(c for _, c in changed_regions)

        x1 = max(0, int(col_edges[min_c]) - self.roi_padding_px)
        y1 = max(0, int(row_edges[min_r]) - self.roi_padding_px)
        x2 = min(orig_w, int(col_edges[max_c + 1]) + self.roi_padding_px)
        y2 = min(orig_h, int(row_edges[max_r + 1]) + self.roi_padding_px)
        return (x1, y1, x2, y2)

    def has_changed(self, monitor_id: int, image_bgr: np.ndarray) -> Tuple[bool, float]:
        """
        Backward-compatible wrapper returning (has_changed: bool, diff_ratio: float).
        """
        res = self.detect_changes(monitor_id, image_bgr)
        return res.has_changed, res.global_diff_ratio

    def force_update(self, monitor_id: int, image_bgr: np.ndarray):
        """Force update the baseline (e.g. after periodic OCR fallback) and reset motion streak."""
        if image_bgr is None or image_bgr.size == 0:
            return
        processed, _ = self._preprocess(image_bgr)
        self._prev_frames[monitor_id] = processed
        self._motion_streaks[monitor_id] = 0
        self._last_motion_masks[monitor_id] = frozenset()

    def reset(self):
        """Reset previous frame history (e.g. when monitoring stops or restarts)."""
        self._prev_frames.clear()
        self._last_motion_masks.clear()
        self._motion_streaks.clear()
