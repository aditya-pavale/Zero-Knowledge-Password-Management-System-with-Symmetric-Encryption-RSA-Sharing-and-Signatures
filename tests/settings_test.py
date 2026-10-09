"""Production-like settings (DEBUG off) minus HTTPS, because the test client speaks plain HTTP."""
from config.settings import *  # noqa: F401,F403

SECURE_SSL_REDIRECT = False
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = False
SECURE_HSTS_SECONDS = 0
MIDDLEWARE = [m for m in MIDDLEWARE if "whitenoise" not in m]  # no collected static files in tests
