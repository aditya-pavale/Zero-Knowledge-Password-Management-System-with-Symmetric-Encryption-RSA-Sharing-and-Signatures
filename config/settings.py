"""Settings for the lite vault. Secure by default: DEBUG is OFF unless DJANGO_DEBUG=true
(manage.py / run.sh turn it on for local development) and a real DJANGO_SECRET_KEY is required."""
import os
import secrets
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
DEBUG = os.environ.get("DJANGO_DEBUG", "false").lower() in {"1", "true", "yes"}


def _dev_secret_key():
    """Local development only: a random key created once per checkout (never a shared constant)."""
    if "pytest" in sys.modules:
        return "test-only-secret-key"
    path = BASE_DIR / ".dev_secret_key"
    if not path.exists():
        path.write_text(secrets.token_urlsafe(64))
        path.chmod(0o600)
    return path.read_text().strip()


SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY") or (_dev_secret_key() if DEBUG or "pytest" in sys.modules else None)
if not SECRET_KEY:
    raise RuntimeError("Set DJANGO_SECRET_KEY (a long random string) or run with DJANGO_DEBUG=true")
ALLOWED_HOSTS = [h.strip() for h in os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")]

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.staticfiles",
    "vault",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "vault.headers.security_headers",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
ROOT_URLCONF = "config.urls"
TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [BASE_DIR / "frontend" / "templates"],
    "OPTIONS": {"context_processors": ["django.template.context_processors.request"]},
}]
def _database():
    """PostgreSQL when DATABASE_URL=postgres://user:pass@host:port/name is set, else SQLite (zero setup)."""
    url = os.environ.get("DATABASE_URL", "")
    if not url:
        return {"ENGINE": "django.db.backends.sqlite3", "NAME": os.environ.get("DJANGO_DB", BASE_DIR / "db.sqlite3")}
    u = urlparse(url)
    if u.scheme not in {"postgres", "postgresql"}:
        raise RuntimeError("DATABASE_URL must start with postgres:// (or leave it unset for SQLite)")
    return {"ENGINE": "django.db.backends.postgresql", "NAME": u.path.lstrip("/"), "USER": unquote(u.username or ""),
            "PASSWORD": unquote(u.password or ""), "HOST": u.hostname or "localhost", "PORT": u.port or 5432,
            "CONN_MAX_AGE": 60}


DATABASES = {"default": _database()}
AUTH_USER_MODEL = "vault.User"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
USE_TZ = True
DATA_UPLOAD_MAX_MEMORY_SIZE = 256 * 1024  # largest legitimate request is a few KB

STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "frontend" / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"
if not DEBUG:  # runserver serves static files itself in debug; in production WhiteNoise does it
    MIDDLEWARE.insert(2, "whitenoise.middleware.WhiteNoiseMiddleware")

SESSION_COOKIE_AGE = 8 * 3600
SESSION_COOKIE_SAMESITE = "Strict"
CSRF_COOKIE_SAMESITE = "Strict"
CSRF_COOKIE_HTTPONLY = False  # the JS client echoes the token in X-CSRFToken
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "no-referrer"
if not DEBUG:
    # Set DJANGO_SECURE_SSL_REDIRECT=false only for plain-HTTP local Docker; use a TLS proxy in production.
    SECURE_SSL_REDIRECT = os.environ.get("DJANGO_SECURE_SSL_REDIRECT", "true").lower() == "true"
    SECURE_REDIRECT_EXEMPT = [r"^api/health$"]  # container health checks use plain HTTP
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = SECURE_SSL_REDIRECT
    SECURE_HSTS_SECONDS = 31536000 if SECURE_SSL_REDIRECT else 0
    SECURE_HSTS_INCLUDE_SUBDOMAINS = SECURE_HSTS_PRELOAD = SECURE_SSL_REDIRECT
