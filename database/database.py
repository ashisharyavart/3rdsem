"""
CyberGuard Desktop - SQLite Database Manager
Provides connection handling, schema migrations, and secure local persistence
with data-loss error reporting callbacks.
"""

import sqlite3
from pathlib import Path
from typing import Optional, Callable, Dict, Any
from config import APP_CONFIG
from utils.logger import logger


class DatabaseManager:
    """
    Manages SQLite database connections and table creation.
    """

    def __init__(
        self,
        db_path: Optional[str] = None,
        on_data_loss: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.db_path = db_path or APP_CONFIG.database_path
        self.on_data_loss = on_data_loss
        try:
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            self._notify_data_loss("storage_init", f"Failed to prepare database directory: {e}")
        self._init_db()

    def set_on_data_loss(self, callback: Optional[Callable[[Dict[str, Any]], None]]) -> None:
        self.on_data_loss = callback

    def _notify_data_loss(self, loss_type: str, message: str, severity: str = "High") -> None:
        logger.error(f"Database data-loss event [{loss_type}]: {message}")
        if self.on_data_loss:
            try:
                self.on_data_loss({
                    "loss_type": loss_type,
                    "message": message,
                    "severity": severity,
                })
            except Exception as cb_err:
                logger.error(f"Error in database on_data_loss callback: {cb_err}")

    def get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        """Initializes tables on first application launch."""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS threat_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        score INTEGER NOT NULL,
                        severity TEXT NOT NULL,
                        categories TEXT NOT NULL,
                        explanation TEXT NOT NULL,
                        domain TEXT,
                        monitor_id INTEGER DEFAULT 1
                    );
                """)
                cursor.execute("""
                    CREATE INDEX IF NOT EXISTS idx_threat_timestamp
                    ON threat_events (timestamp DESC);
                """)
                cursor.execute("""
                    CREATE INDEX IF NOT EXISTS idx_threat_severity
                    ON threat_events (severity);
                """)
                conn.commit()
        except Exception as e:
            self._notify_data_loss("storage_init", f"Error initializing SQLite database: {e}")
