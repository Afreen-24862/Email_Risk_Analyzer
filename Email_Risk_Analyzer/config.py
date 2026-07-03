"""
config.py
=========
Central configuration for the Email Risk Analyzer application.

All environment-specific and tunable settings live here so the rest of
the codebase never hard-codes paths, thresholds, or secrets.
"""

import os
from pathlib import Path


class Config:
    """Base application configuration."""

    # --- Paths -----------------------------------------------------------
    BASE_DIR: Path = Path(__file__).resolve().parent
    HISTORY_DIR: Path = BASE_DIR / "history"
    REPORTS_DIR: Path = BASE_DIR / "reports"
    LOGS_DIR: Path = BASE_DIR / "logs"
    DATABASE_PATH: Path = HISTORY_DIR / "analyzer.db"

    # --- Flask -------------------------------------------------------------
    SECRET_KEY: str = os.environ.get("EMAIL_RISK_SECRET_KEY", "dev-secret-key-change-in-production")
    DEBUG: bool = os.environ.get("FLASK_DEBUG", "True") == "True"
    HOST: str = os.environ.get("FLASK_HOST", "127.0.0.1")
    PORT: int = int(os.environ.get("FLASK_PORT", 5000))
    OPEN_BROWSER: bool = os.environ.get("OPEN_BROWSER", "True") == "True"

    # --- Risk scoring thresholds --------------------------------------------
    SAFE_MAX_SCORE: int = 30
    SUSPICIOUS_MAX_SCORE: int = 60
    # Anything above SUSPICIOUS_MAX_SCORE is HIGH RISK (up to 100)

    # --- Misc --------------------------------------------------------------
    APP_NAME: str = "Email Risk Analyzer"
    APP_VERSION: str = "1.0.0"
    MAX_EMAIL_LENGTH: int = 50_000  # characters
    RECENT_ANALYSES_LIMIT: int = 10

    @classmethod
    def ensure_directories(cls) -> None:
        """Create all required runtime directories if they don't exist."""
        for directory in (cls.HISTORY_DIR, cls.REPORTS_DIR, cls.LOGS_DIR):
            directory.mkdir(parents=True, exist_ok=True)


class DevelopmentConfig(Config):
    DEBUG = True


class ProductionConfig(Config):
    DEBUG = False


config_map = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}
