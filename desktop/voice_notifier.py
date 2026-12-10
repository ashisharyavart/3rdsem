"""
CyberGuard Desktop - Context-Aware Multilingual Voice Alert & TTS Cache Engine
Integrates Sarvam AI Bulbul v4 Flash with category+severity+language+speaker+version
local .wav caching, asynchronous background generation, offline fallback chimes,
priority alert queuing, and non-overlapping PySide6 QtMultimedia playback.
"""

import math
import os
import struct
import time
import wave
from collections import deque
from pathlib import Path
from typing import Deque, Dict, Optional, Tuple

from PySide6.QtCore import QObject, QThread, QUrl, Signal
from PySide6.QtMultimedia import QAudioOutput, QMediaPlayer

from config import APP_CONFIG, CyberGuardConfig, DEFAULT_DATA_DIR
from desktop.voice_message_engine import (
    TEMPLATE_VERSION,
    ThreatVoiceContext,
    VoiceAlertMessage,
    VoiceMessageEngine,
)
from utils.i18n import get_default_speaker, SARVAM_SPEAKERS
from utils.logger import logger


SEVERITY_RANK = {
    "Low": 0,
    "Suspicious": 1,
    "Medium": 1,
    "High": 2,
    "Critical": 3,
}


def _generate_offline_chime_wav(target_path: Path, severity: str) -> Path:
    """
    Generate a clean, distinct PCM .wav severity chime locally using standard library
    so audio alerts always function offline without API keys or internet access.
    """
    target_path.parent.mkdir(parents=True, exist_ok=True)
    sample_rate = 22050
    sev = severity.capitalize()
    if sev == "Critical":
        tones = [(880.0, 0.14), (0.0, 0.05), (880.0, 0.14), (0.0, 0.05), (1046.5, 0.22)]
    elif sev == "High":
        tones = [(659.25, 0.16), (0.0, 0.06), (783.99, 0.20)]
    else:
        tones = [(523.25, 0.15), (0.0, 0.05), (659.25, 0.15)]

    frames = bytearray()
    amplitude = 11000
    for freq, dur in tones:
        n_samples = int(sample_rate * dur)
        for i in range(n_samples):
            if freq <= 0.0:
                sample = 0
            else:
                env = 1.0
                fade = min(400, n_samples // 4)
                if i < fade:
                    env = i / float(max(1, fade))
                elif i > (n_samples - fade):
                    env = (n_samples - i) / float(max(1, fade))
                sample = int(amplitude * env * math.sin(2.0 * math.pi * freq * (i / sample_rate)))
            frames.extend(struct.pack("<h", max(-32767, min(32767, sample))))

    with wave.open(str(target_path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(bytes(frames))

    return target_path


class _TTSGenerateWorker(QThread):
    """
    Asynchronous background worker to fetch missing Sarvam Bulbul v4 Flash
    context-aware voice clips without blocking threat detection or the UI thread.
    """
    clip_ready = Signal(str, str, str, str)  # category_id, lang, severity, file_path
    generation_failed = Signal(str)

    def __init__(self, tasks: list, cache_dir: Path, parent=None):
        super().__init__(parent)
        self.tasks = tasks
        self.cache_dir = cache_dir

    def run(self):
        api_key = os.environ.get("SARVAM_API_KEY", "").strip()
        if not api_key:
            self.generation_failed.emit("SARVAM_API_KEY environment variable not set; using offline fallback.")
            return

        try:
            from sarvamai import SarvamAI
            from sarvamai.play import save as sarvam_save
        except Exception as e:
            self.generation_failed.emit(f"sarvamai SDK unavailable: {e}")
            return

        try:
            client = SarvamAI(api_subscription_key=api_key)
        except Exception as e:
            self.generation_failed.emit(f"Failed to initialize SarvamAI client: {e}")
            return

        for category_id, lang_code, speaker, severity, phrase, target_path in self.tasks:
            if self.isInterruptionRequested():
                break
            if Path(target_path).is_file():
                continue
            try:
                response = client.text_to_speech.convert(
                    text=phrase,
                    language_code=lang_code,
                    speaker=speaker,
                    model="bulbul:v4-flash",
                    output_audio_codec="wav",
                )
                Path(target_path).parent.mkdir(parents=True, exist_ok=True)
                sarvam_save(response, str(target_path))
                self.clip_ready.emit(category_id, lang_code, severity, str(target_path))
            except Exception as e:
                logger.warning(f"Sarvam TTS fallback for {category_id}/{lang_code}/{severity}: {e}")
                self.generation_failed.emit(str(e))


class VoiceNotifier(QObject):
    """
    Manages context-aware multilingual voice alerts, local TTS caching,
    offline fallback, deduplication, cooldowns, and priority queuing.
    """
    playback_started = Signal(str, str)   # language_code, severity
    playback_finished = Signal()
    tts_status = Signal(str)

    def __init__(
        self,
        config: CyberGuardConfig = APP_CONFIG,
        cache_dir: Optional[Path] = None,
        parent=None,
    ):
        super().__init__(parent)
        self.config = config
        self.cache_dir = Path(cache_dir) if cache_dir else (DEFAULT_DATA_DIR / "audio_cache")
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.message_engine = VoiceMessageEngine()

        self._audio_output = QAudioOutput(self)
        self._player = QMediaPlayer(self)
        self._player.setAudioOutput(self._audio_output)
        self._player.mediaStatusChanged.connect(self._on_media_status_changed)
        self._player.errorOccurred.connect(self._on_media_error)
        self.apply_volume(self.config.voice_volume)

        self._queue: Deque[Dict[str, str]] = deque(maxlen=6)
        self._is_playing: bool = False
        self._last_voice_time: float = 0.0
        self._announced_signatures: Dict[str, float] = {}
        self._active_workers: list = []

    def apply_volume(self, volume_pct: int) -> None:
        clamped = max(0, min(100, int(volume_pct)))
        self._audio_output.setVolume(clamped / 100.0)

    def get_cached_clip_path(
        self,
        language_code: str,
        speaker: str,
        severity: str,
        category_id: str = "GENERAL_SCAM",
        template_version: str = TEMPLATE_VERSION,
    ) -> Path:
        """
        Cache key: category + severity + language + speaker + template_version.
        """
        safe_cat = category_id.replace("/", "_")
        safe_lang = language_code.replace("/", "_")
        safe_spk = speaker.replace("/", "_")
        sev = severity.capitalize()
        return self.cache_dir / f"{safe_cat}__{sev}__{safe_lang}__{safe_spk}__{template_version}.wav"

    def get_offline_fallback_path(self, severity: str) -> Path:
        sev = severity.capitalize()
        if sev not in ("Suspicious", "High", "Critical"):
            sev = "Suspicious"
        path = self.cache_dir / f"offline_fallback_{sev}.wav"
        if not path.is_file():
            _generate_offline_chime_wav(path, sev)
        return path

    def resolve_audio_file(
        self,
        language_code: str,
        speaker: str,
        severity: str,
        category_id: str = "GENERAL_SCAM",
        spoken_text: Optional[str] = None,
        template_version: str = TEMPLATE_VERSION,
    ) -> Tuple[Path, bool]:
        """
        Return (audio_path, is_cached_speech).
        Checks category-specific cache first; falls back to offline chime and
        triggers background Sarvam synthesis if missing.
        """
        cached = self.get_cached_clip_path(
            language_code=language_code,
            speaker=speaker,
            severity=severity,
            category_id=category_id,
            template_version=template_version,
        )
        if cached.is_file() and cached.stat().st_size > 44:
            return cached, True

        if spoken_text is None:
            msg = self.message_engine.build_alert_message(
                ThreatVoiceContext(
                    threat_category=category_id,
                    severity=severity,
                    selected_language=language_code,
                ),
                global_speaker_override=speaker,
            )
            spoken_text = msg.spoken_text

        self._generate_in_background([
            (category_id, language_code, speaker, severity, spoken_text, str(cached))
        ])
        return self.get_offline_fallback_path(severity), False

    def prewarm_language_async(self, language_code: Optional[str] = None, speaker: Optional[str] = None) -> None:
        """Asynchronously cache key high-priority category clips for the active language."""
        lang = language_code or self.config.notification_language or "en-IN"
        tasks = []
        for cat_id in ("OTP_THEFT", "UPI_FRAUD", "FAKE_KYC", "PHISHING_URL", "GENERAL_SCAM"):
            for sev in ("Suspicious", "High", "Critical"):
                alert_msg = self.message_engine.build_alert_message(
                    ThreatVoiceContext(threat_category=cat_id, severity=sev, selected_language=lang),
                    global_speaker_override=speaker or getattr(self.config, "voice_speaker", ""),
                    category_speaker_overrides=getattr(self.config, "voice_category_speakers", None),
                )
                path = self.get_cached_clip_path(
                    language_code=lang,
                    speaker=alert_msg.speaker,
                    severity=sev,
                    category_id=cat_id,
                    template_version=alert_msg.template_version,
                )
                if not path.is_file():
                    tasks.append((cat_id, lang, alert_msg.speaker, sev, alert_msg.spoken_text, str(path)))
        if tasks:
            self._generate_in_background(tasks)

    def _generate_in_background(self, tasks: list) -> None:
        if not os.environ.get("SARVAM_API_KEY", "").strip():
            return
        self._active_workers = [w for w in self._active_workers if w.isRunning()]
        if len(self._active_workers) >= 2:
            return
        worker = _TTSGenerateWorker(tasks=tasks, cache_dir=self.cache_dir, parent=self)
        worker.clip_ready.connect(
            lambda cat, l, sev, p: self.tts_status.emit(f"Cached {cat}/{l} ({sev}) voice alert.")
        )
        worker.generation_failed.connect(self.tts_status.emit)
        worker.finished.connect(worker.deleteLater)
        self._active_workers.append(worker)
        worker.start()

    def _meets_min_severity(self, severity: str) -> bool:
        min_sev = getattr(self.config, "min_notification_severity", "Suspicious")
        return SEVERITY_RANK.get(severity.capitalize(), 1) >= SEVERITY_RANK.get(min_sev.capitalize(), 1)

    def enqueue_context_alert(
        self,
        alert_msg: VoiceAlertMessage,
        threat_signature: str = "",
        force_test: bool = False,
    ) -> bool:
        """
        Queue a context-aware VoiceAlertMessage respecting toggle, severity threshold,
        deduplication, cooldown, and Critical priority.
        """
        sev = alert_msg.severity.capitalize()
        if not force_test:
            if not self.config.enable_voice_notifications:
                return False
            if not self._meets_min_severity(sev):
                return False

            now = time.time()
            if threat_signature:
                last_sig_time = self._announced_signatures.get(threat_signature)
                if last_sig_time is not None:
                    if not self.config.enable_repeated_alerts:
                        return False
                    if (now - last_sig_time) < max(1, int(self.config.voice_cooldown_sec)):
                        return False

            if sev != "Critical" and (now - self._last_voice_time) < max(1, int(self.config.voice_cooldown_sec)):
                return False

            if threat_signature:
                self._announced_signatures[threat_signature] = now
                cutoff = now - max(60, int(self.config.voice_cooldown_sec) * 4)
                self._announced_signatures = {
                    k: v for k, v in self._announced_signatures.items() if v >= cutoff
                }

        lang = alert_msg.language_code
        spk = alert_msg.speaker
        valid_ids = {s[0] for s in SARVAM_SPEAKERS.get(lang, [])}
        if valid_ids and spk not in valid_ids:
            spk = get_default_speaker(lang)

        audio_path, _ = self.resolve_audio_file(
            language_code=lang,
            speaker=spk,
            severity=sev,
            category_id=alert_msg.category_id,
            spoken_text=alert_msg.spoken_text,
            template_version=alert_msg.template_version,
        )
        item = {
            "category_id": alert_msg.category_id,
            "language_code": lang,
            "speaker": spk,
            "severity": sev,
            "spoken_text": alert_msg.spoken_text,
            "audio_path": str(audio_path),
        }

        if sev == "Critical" and not force_test:
            self._queue.appendleft(item)
        else:
            self._queue.append(item)

        if not self._is_playing:
            self._play_next()
        return True

    def enqueue_alert(
        self,
        severity: str,
        threat_signature: str = "",
        language_code: Optional[str] = None,
        speaker: Optional[str] = None,
        force_test: bool = False,
        threat_category: str = "GENERAL_SCAM",
    ) -> bool:
        """Backward-compatible wrapper that builds a VoiceAlertMessage and queues it."""
        lang = language_code or self.config.notification_language or "en-IN"
        msg = self.message_engine.build_alert_message(
            ThreatVoiceContext(
                threat_category=threat_category,
                severity=severity,
                selected_language=lang,
            ),
            global_speaker_override=speaker or getattr(self.config, "voice_speaker", ""),
            category_speaker_overrides=getattr(self.config, "voice_category_speakers", None),
        )
        return self.enqueue_context_alert(msg, threat_signature=threat_signature, force_test=force_test)

    def test_voice(
        self,
        language_code: Optional[str] = None,
        speaker: Optional[str] = None,
        severity: str = "High",
        threat_category: str = "OTP_THEFT",
    ) -> Path:
        """Play a sample context-aware voice alert immediately for Settings preview."""
        self.apply_volume(self.config.voice_volume)
        lang = language_code or self.config.notification_language or "en-IN"
        msg = self.message_engine.build_alert_message(
            ThreatVoiceContext(
                threat_category=threat_category,
                severity=severity,
                selected_language=lang,
            ),
            global_speaker_override=speaker or getattr(self.config, "voice_speaker", ""),
            category_speaker_overrides=getattr(self.config, "voice_category_speakers", None),
        )
        audio_path, _ = self.resolve_audio_file(
            language_code=lang,
            speaker=msg.speaker,
            severity=msg.severity,
            category_id=msg.category_id,
            spoken_text=msg.spoken_text,
            template_version=msg.template_version,
        )
        self._queue.clear()
        self._is_playing = False
        self.enqueue_context_alert(msg, force_test=True)
        return audio_path

    def _play_next(self) -> None:
        if not self._queue:
            self._is_playing = False
            self.playback_finished.emit()
            return

        item = self._queue.popleft()
        self._is_playing = True
        self._last_voice_time = time.time()
        self.apply_volume(self.config.voice_volume)

        audio_path = Path(item["audio_path"])
        if not audio_path.is_file():
            audio_path = self.get_offline_fallback_path(item["severity"])

        self.playback_started.emit(item["language_code"], item["severity"])
        self._player.setSource(QUrl.fromLocalFile(str(audio_path)))
        self._player.play()

    def _on_media_status_changed(self, status) -> None:
        if status in (
            QMediaPlayer.MediaStatus.EndOfMedia,
            QMediaPlayer.MediaStatus.InvalidMedia,
        ):
            self._is_playing = False
            self._play_next()

    def _on_media_error(self, error, error_string: str) -> None:
        logger.warning(f"Audio playback error ({error}): {error_string}")
        self._is_playing = False
        self._play_next()

    def stop(self) -> None:
        self._queue.clear()
        self._is_playing = False
        try:
            self._player.stop()
        except Exception:
            pass
        for w in self._active_workers:
            if w.isRunning():
                w.requestInterruption()
                w.wait(1000)
