# CyberGuard Screen-Change Threshold Benchmark Report

- **Pixel Intensity Threshold:** `25` (kept separate from percentage threshold)
- **Scenarios Tested:** `10` screenshot pairs across 5 thresholds (`0.25%, 0.5%, 1.0%, 1.5%, 3.0%`) and 2 modes (`global_only`, `adaptive_tiles`).
- **Real Tesseract OCR Enabled:** `True`

## 1. Comparison Table (All Thresholds & Modes)

| Mode | Threshold (%) | True Positives | False Negatives | Detection Rate (%) | Unnecessary OCR Calls | Avg Change-Detect (ms) | Avg OCR Time (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| global_only | 0.25% | 5/7 | 2 | 71.4% | 0/3 | 3.63 | 743.8 |
| global_only | 0.5% | 4/7 | 3 | 57.1% | 0/3 | 2.64 | 764.5 |
| global_only | 1.0% | 4/7 | 3 | 57.1% | 0/3 | 2.59 | 764.5 |
| global_only | 1.5% | 4/7 | 3 | 57.1% | 0/3 | 2.46 | 764.5 |
| global_only | 3.0% | 1/7 | 6 | 14.3% | 0/3 | 2.6 | 734.3 |
| adaptive_tiles | 0.25% | 7/7 | 0 | 100.0% | 0/3 | 2.57 | 823.0 |
| adaptive_tiles | 0.5% | 7/7 | 0 | 100.0% | 0/3 | 2.72 | 823.0 |
| adaptive_tiles | 1.0% | 7/7 | 0 | 100.0% | 0/3 | 2.8 | 823.0 |
| adaptive_tiles | 1.5% | 7/7 | 0 | 100.0% | 0/3 | 2.64 | 823.0 |
| adaptive_tiles | 3.0% | 7/7 | 0 | 100.0% | 0/3 | 2.43 | 823.0 |

## 2. Per-Scenario Pixel Change Measurements (`adaptive_tiles` @ recommended threshold)

| Scenario | Expected Change | Actual Global Diff (%) | Max Tile Diff (%) | Changed Tiles | Detected | OCR Time (ms) | Skip Reason |
|---|---|---:|---:|---:|---|---:|---|
| 01_small_whatsapp_message | True | 0.2386% | 7.15% | 2 | True | 451.7 | - |
| 02_suspicious_browser_url | True | 0.331% | 4.5% | 5 | True | 660.8 | - |
| 03_small_otp_notification | True | 2.8916% | 54.37% | 4 | True | 398.9 | - |
| 04_banking_warning_modal | True | 1.5257% | 27.15% | 9 | True | 825.5 | - |
| 05_large_webpage_transition | True | 95.8544% | 100.0% | 48 | True | 734.3 | - |
| 06_scrolling_content | True | 2.6655% | 24.61% | 12 | True | 1099.3 | - |
| 07_blinking_cursor | False | 0.0083% | 0.4% | 0 | False | 0.0 | cursor_or_minor_noise |
| 08_minor_animation | False | 0.0079% | 0.38% | 0 | False | 0.0 | cursor_or_minor_noise |
| 09_static_desktop | False | 0.0% | 0.0% | 0 | False | 0.0 | no_visual_change |
| 10_multiple_small_regions | True | 0.2143% | 3.88% | 3 | True | 1590.3 | - |

## 3. Data-Driven Recommendation

- **Recommended Configuration:** `adaptive_tiles` enabled with global `diff_threshold = 1.0%` (`0.01`), `tile_diff_threshold = 1.2%` (`0.012`), `min_tile_changed_pixels = 45`, and `pixel_intensity_threshold = 25`.
- **Measured Performance:** `100.0%` detection rate (`7/7`), `0` unnecessary OCR calls on static/cursor/minor-animation controls, average diff latency `2.8 ms`, and average ROI/screen OCR latency `823.0 ms`.
- **Why NOT simply pick the lowest global threshold (0.25%)?** With global-only diffing at `0.25%`, small URL updates (`~0.10%-0.20%`) can still be missed while slight sub-pixel / taskbar clock changes across a multi-monitor setup risk noisy full-screen triggers. Pairing a balanced **`1.0%` global threshold** with **6x8 adaptive tile detection** catches small localized messages immediately without flooding OCR on full-desktop micro-jitter.

## 4. Real-World Desktop Validation Instructions

> Synthetic pairs validate controlled pixel geometry and regressions, not full real-world noise variability (GPU anti-aliasing, video codecs, live notifications).

To validate on your actual desktop:
1. Capture `(before, after)` PNG pairs during a 2-minute session (WhatsApp message arrival, suspicious URL typed/opened in Chrome, Windows toast notification, YouTube playback, idle desktop).
2. Place them in a folder (e.g. `real_captures/whatsapp_before.png` & `real_captures/whatsapp_after.png`) with an optional `manifest.json`.
3. Run: `python benchmarks/threshold_benchmark.py --custom-dir real_captures`
4. Inspect the updated CSV and `benchmark_report.md` in `benchmarks/output/`.

## 5. Generated Plots
- `threshold_vs_detection_rate.png`
- `threshold_vs_unnecessary_ocr.png`