import os
from datetime import timedelta


def _env_list(name: str, default: str = "") -> list[str]:
    raw = os.environ.get(name, default)
    return [x.strip() for x in raw.split(",") if x.strip()]


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


class Config:
    # --- Core ---
    ENV = os.environ.get("FLASK_ENV", "production")
    DEBUG = _env_bool("FLASK_DEBUG", False)
    SECRET_KEY = os.environ.get("SESSION_SECRET")

    # --- Database ---
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "postgresql+psycopg2://coderd:coderd@localhost:5432/codered"
    )
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # --- Sessions / cookies ---
    SESSION_COOKIE_NAME = "cr_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = os.environ.get("SESSION_COOKIE_SAMESITE", "Lax")
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", ENV == "production")
    SESSION_LIFETIME = timedelta(hours=int(os.environ.get("SESSION_LIFETIME_HOURS", "12")))
    SESSION_IDLE_TIMEOUT = timedelta(minutes=int(os.environ.get("SESSION_IDLE_TIMEOUT_MINUTES", "60")))

    # --- CSRF ---
    CSRF_COOKIE_NAME = "cr_csrf"
    CSRF_HEADER_NAME = "X-CSRF-Token"

    # --- CORS / trusted origins ---
    TRUSTED_ORIGINS = _env_list("TRUSTED_ORIGINS", "http://localhost:5000")

    # --- Admin ---
    ADMIN_PANEL_PATH = os.environ.get("ADMIN_PANEL_PATH", "admin-8f2c1e9b4a")

    # --- Password policy ---
    PASSWORD_MIN_LENGTH = int(os.environ.get("PASSWORD_MIN_LENGTH", "12"))

    # --- Rate limiting storage (redis recommended in production) ---
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")

    @classmethod
    def validate(cls):
        if not cls.SECRET_KEY:
            raise RuntimeError(
                "SESSION_SECRET is not set. Refusing to start with an unset/default session secret."
            )
        if len(cls.SECRET_KEY) < 32:
            raise RuntimeError("SESSION_SECRET must be at least 32 characters of high-entropy data.")
