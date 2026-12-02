"""Application configuration.

Secrets are read from environment variables (optionally loaded from a local .env
file). Nothing sensitive is hardcoded. Each configuration is a class that is
instantiated by the app factory, so secrets are only required when that
configuration is actually used.
"""
import os
import secrets
from datetime import timedelta
from pathlib import Path

from cryptography.fernet import Fernet
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
(BASE_DIR / "instance").mkdir(exist_ok=True)


class ConfigError(RuntimeError):
    """Raised when a required setting is missing or unsafe."""


def _required(name, min_length=0):
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(
            f"Environment variable {name} is not set. Run 'python generate_keys.py' "
            "to create a .env file, or copy .env.example to .env and fill it in."
        )
    if len(value) < min_length:
        raise ConfigError(f"{name} must be at least {min_length} characters long.")
    return value


def _fernet_keys(name):
    raw = _required(name)
    for key in raw.split(","):
        try:
            Fernet(key.strip().encode())
        except Exception as exc:  # invalid base64 / wrong length
            raise ConfigError(
                f"{name} must contain valid Fernet key(s). Generate one with "
                "'python generate_keys.py'."
            ) from exc
    return raw


class BaseConfig:
    DEBUG = False
    TESTING = False

    # Sessions / cookies
    SESSION_COOKIE_NAME = "secure_mfa_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False
    REMEMBER_COOKIE_HTTPONLY = True
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
    SESSION_REFRESH_EACH_REQUEST = True
    PREFERRED_URL_SCHEME = "http"
    ENABLE_HSTS = False
    MAX_CONTENT_LENGTH = 1024 * 1024

    # Database
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # CSRF
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # Rate limiting (Flask-Limiter)
    RATELIMIT_STORAGE_URI = "memory://"
    RATELIMIT_HEADERS_ENABLED = True
    LOGIN_RATE_LIMIT = "10 per minute"
    OTP_RATE_LIMIT = "10 per minute"
    REGISTER_RATE_LIMIT = "10 per hour"

    # Account protection
    MAX_FAILED_ATTEMPTS = 5
    LOCKOUT_MINUTES = 15
    MFA_PENDING_SECONDS = 300
    MFA_ISSUER = "Secure MFA System"
    RECOVERY_CODE_COUNT = 10

    def __init__(self):
        self.SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL") or (
            f"sqlite:///{(BASE_DIR / 'instance' / 'secure_mfa.db').as_posix()}"
        )
        self.TRUSTED_PROXY_COUNT = int(os.environ.get("TRUSTED_PROXY_COUNT", "0"))
        self.RATELIMIT_STORAGE_URI = os.environ.get(
            "RATELIMIT_STORAGE_URI", self.RATELIMIT_STORAGE_URI
        )


class DevelopmentConfig(BaseConfig):
    DEBUG = True

    def __init__(self):
        super().__init__()
        self.SECRET_KEY = _required("SECRET_KEY", min_length=32)
        self.MFA_ENCRYPTION_KEY = _fernet_keys("MFA_ENCRYPTION_KEY")


class ProductionConfig(BaseConfig):
    SESSION_COOKIE_SECURE = True
    REMEMBER_COOKIE_SECURE = True
    PREFERRED_URL_SCHEME = "https"
    ENABLE_HSTS = True

    def __init__(self):
        super().__init__()
        self.SECRET_KEY = _required("SECRET_KEY", min_length=32)
        self.MFA_ENCRYPTION_KEY = _fernet_keys("MFA_ENCRYPTION_KEY")


class TestingConfig(BaseConfig):
    TESTING = True
    WTF_CSRF_ENABLED = False
    LOGIN_RATE_LIMIT = "1000 per minute"
    OTP_RATE_LIMIT = "1000 per minute"
    REGISTER_RATE_LIMIT = "1000 per minute"

    def __init__(self):
        super().__init__()
        # Throw-away keys generated per run: tests never touch real secrets.
        self.SECRET_KEY = secrets.token_hex(32)
        self.MFA_ENCRYPTION_KEY = Fernet.generate_key().decode()
        self.SQLALCHEMY_DATABASE_URI = "sqlite://"
        self.TRUSTED_PROXY_COUNT = 0


config_by_name = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}
