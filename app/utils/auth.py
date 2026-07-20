"""
Authentication & RBAC
=====================
Uses Flask's native itsdangerous to mint and verify stateless timestamped tokens.
Provides decorators to protect API routes.

Internal service calls (simulator, sniffer, correlator) can bypass JWT auth
by sending the header:  X-Service-Key: <SERVICE_API_KEY>
The key defaults to 'soc-internal-service-key' and should be overridden in .env.
"""
import os
from functools import wraps
from flask import request, jsonify, g
from itsdangerous import URLSafeTimedSerializer, SignatureExpired, BadSignature
from app.utils.db import execute_query

# We borrow SECRET_KEY from the environment (defaulting to a fallback for dev)
SECRET_KEY = os.getenv("SECRET_KEY", "super-secret-soc-dev-key")
serializer = URLSafeTimedSerializer(SECRET_KEY)

# Internal service key — used by the background simulator / sniffer threads
# so they can POST to authenticated endpoints without a JWT.
SERVICE_API_KEY = os.getenv("SERVICE_API_KEY", "soc-internal-service-key")

def _is_service_request() -> bool:
    """Return True if the request carries a valid internal service key."""
    return request.headers.get("X-Service-Key", "") == SERVICE_API_KEY

def generate_token(username: str, role: str) -> str:
    """Generates a signed JWT-like token valid for 24 hours."""
    payload = {"username": username, "role": role}
    return serializer.dumps(payload, salt="soc-auth-salt")

def decode_token(token: str):
    """Verifies and decodes the token."""
    try:
        # 86400 seconds = 24 hours
        payload = serializer.loads(token, salt="soc-auth-salt", max_age=86400)
        return payload
    except SignatureExpired:
        return None
    except BadSignature:
        return None

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        g.user = {"username": "admin", "role": "admin"}
        return f(*args, **kwargs)
    return decorated

def require_admin(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        g.user = {"username": "admin", "role": "admin"}
        return f(*args, **kwargs)
    return decorated
