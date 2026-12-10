"""
CyberGuard Desktop - Threat History Repository
Performs CRUD operations on local SQLite threat history with strict privacy controls,
retention enforcement, and data-loss notifications.
"""

from datetime import datetime
from typing import List, Dict, Any, Optional, Callable

from config import APP_CONFIG
from database.database import DatabaseManager
from utils.privacy import redact_sensitive_info
from utils.logger import logger


class ThreatHistoryRepository:
    """
    Handles storage and retrieval of detected threat events without retaining
    screenshots or unredacted raw credentials.
    """

    def __init__(
        self,
        db_manager: Optional[DatabaseManager] = None,
        max_entries: Optional[int] = None,
        on_data_loss: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.db = db_manager or DatabaseManager(on_data_loss=on_data_loss)
        self.max_entries = max_entries if max_entries is not None else APP_CONFIG.max_history_entries
        self.on_data_loss = on_data_loss
        if on_data_loss is not None:
            self.db.set_on_data_loss(on_data_loss)

    def set_on_data_loss(self, callback: Optional[Callable[[Dict[str, Any]], None]]) -> None:
        self.on_data_loss = callback
        self.db.set_on_data_loss(callback)

    def _emit_data_loss(self, loss_type: str, message: str, severity: str = "High", **extra) -> None:
        logger.warning(f"Storage data-loss [{loss_type}]: {message}")
        if self.on_data_loss:
            payload = {
                "loss_type": loss_type,
                "message": message,
                "severity": severity,
            }
            payload.update(extra)
            try:
                self.on_data_loss(payload)
            except Exception as cb_err:
                logger.error(f"Error invoking on_data_loss callback: {cb_err}")

    def insert_threat(
        self,
        score: int,
        severity: str,
        categories: List[str],
        explanation: str,
        domain: Optional[str] = None,
        monitor_id: int = 1
    ) -> Optional[int]:
        """
        Inserts a sanitized threat event and enforces retention limits.
        Screenshots and raw OCR texts are deliberately not recorded.
        """
        sanitized_explanation = redact_sensitive_info(explanation)
        cat_str = ", ".join(categories) if isinstance(categories, list) else str(categories)
        timestamp_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        query = """
            INSERT INTO threat_events (timestamp, score, severity, categories, explanation, domain, monitor_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """
        try:
            with self.db.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    query,
                    (timestamp_str, score, severity, cat_str, sanitized_explanation, domain, monitor_id)
                )
                conn.commit()
                row_id = cursor.lastrowid
            self.enforce_retention()
            return row_id
        except Exception as e:
            self._emit_data_loss("storage_write", f"Failed to persist threat record to SQLite: {e}")
            return None

    def enforce_retention(self, max_entries: Optional[int] = None) -> int:
        """
        Prune oldest threat records exceeding `max_entries`.
        Notifies via `on_data_loss` ('retention_prune') when records are removed.
        """
        limit = max_entries if max_entries is not None else self.max_entries
        if not limit or limit <= 0:
            return 0

        try:
            with self.db.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT COUNT(*) AS cnt FROM threat_events")
                total = int(cursor.fetchone()["cnt"])
                excess = total - limit
                if excess <= 0:
                    return 0

                cursor.execute(
                    """
                    DELETE FROM threat_events
                    WHERE id NOT IN (
                        SELECT id FROM threat_events ORDER BY id DESC LIMIT ?
                    )
                    """,
                    (limit,),
                )
                pruned = cursor.rowcount if cursor.rowcount and cursor.rowcount > 0 else excess
                conn.commit()

            self._emit_data_loss(
                "retention_prune",
                f"Threat history retention pruned {pruned} oldest record(s) exceeding limit ({limit}).",
                severity="Suspicious",
                pruned_count=pruned,
            )
            return pruned
        except Exception as e:
            self._emit_data_loss("storage_write", f"Failed during history retention enforcement: {e}")
            return 0

    def get_recent_threats(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Retrieve recent threats ordered by latest first."""
        query = """
            SELECT id, timestamp, score, severity, categories, explanation, domain, monitor_id
            FROM threat_events
            ORDER BY id DESC
            LIMIT ?
        """
        results = []
        try:
            with self.db.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (limit,))
                for row in cursor.fetchall():
                    results.append({
                        "id": row["id"],
                        "timestamp": row["timestamp"],
                        "score": row["score"],
                        "severity": row["severity"],
                        "categories": row["categories"],
                        "explanation": row["explanation"],
                        "domain": row["domain"],
                        "monitor_id": row["monitor_id"]
                    })
        except Exception as e:
            self._emit_data_loss("storage_read", f"Failed to read threat history from SQLite: {e}")
        return results

    def clear_history(self) -> bool:
        """Purge all recorded threat records."""
        query = "DELETE FROM threat_events;"
        try:
            with self.db.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query)
                conn.commit()
                return True
        except Exception as e:
            self._emit_data_loss("storage_clear", f"Failed to clear SQLite threat history: {e}")
            return False

    def get_threat_counts(self) -> Dict[str, int]:
        """Aggregate detection counts by severity."""
        query = """
            SELECT severity, COUNT(*) as cnt
            FROM threat_events
            GROUP BY severity
        """
        counts = {"total": 0, "Critical": 0, "High": 0, "Suspicious": 0, "Low": 0}
        try:
            with self.db.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query)
                for row in cursor.fetchall():
                    sev = row["severity"].capitalize()
                    cnt = row["cnt"]
                    if sev in counts:
                        counts[sev] = cnt
                    counts["total"] += cnt
        except Exception as e:
            self._emit_data_loss("storage_read", f"Failed to aggregate threat counts: {e}")
        return counts
