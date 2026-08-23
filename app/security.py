import hashlib
import hmac
import re
import uuid
from datetime import datetime, timezone
from functools import wraps

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHash
from flask import current_app, g, jsonify, request

from .extensions import db
from .models import AdminAuditLog, Role, User, UserSession, gen_token, utcnow

_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# A deliberately generic pair of error messages so auth endpoints never leak
# whether a username/email exists (see spec section 29 - user enumeration).
GENERIC_AUTH_ERROR = "Invalid credentials."
GENERIC_REGISTER_CONFLICT = "That username or email can't be used."


# ---------------------------------------------------------------- passwords
def hash_password(plain: str) -> str:
    return _ph.hash(plain)


def verify_password(hash_: str, plain: str) -> bool:
    try:
        return _ph.verify(hash_, plain)
    except (VerifyMismatchError, VerificationError, InvalidHash):
        return False


def needs_rehash(hash_: str) -> bool:
    return _ph.check_needs_rehash(hash_)


def validate_password_policy(password: str) -> list[str]:
    errors = []
    min_len = current_app.config["PASSWORD_MIN_LENGTH"]
    if len(password) < min_len:
        errors.append(f"Password must be at least {min_len} characters.")
    if len(password) > 256:
        errors.append("Password is too long.")
    classes = sum(
        bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^a-zA-Z0-9]")
    )
    if classes < 3:
        errors.append("Password must mix at least 3 of: lowercase, uppercase, digits, symbols.")
    return errors


def validate_username(username: str) -> list[str]:
    if not username or not USERNAME_RE.match(username):
        return ["Username must be 3-32 characters: letters, numbers, underscore, hyphen."]
    return []


def normalize_email(email: str) -> str:
    return (email or "").strip().lower()


def validate_email(email: str) -> list[str]:
    if not email or len(email) > 254 or not EMAIL_RE.match(email):
        return ["Invalid email address."]
    return []


# ----------------------------------------------------------------- sessions
def create_session(user: User, ip: str | None, user_agent: str | None) -> UserSession:
    """Mint a brand new session (fresh random id => rotation, avoids fixation)."""
    now = utcnow()
    sess = UserSession(
        user_id=user.id,
        security_stamp=user.security_stamp,
        expires_at=now + current_app.config["SESSION_LIFETIME"],
        ip_created=ip,
        user_agent=(user_agent or "")[:256],
    )
    db.session.add(sess)
    db.session.flush()
    return sess


def revoke_session(sess: UserSession):
    sess.revoked_at = utcnow()


def revoke_all_sessions_for_user(user: User, except_session_id: str | None = None):
    """Used after password reset / disable / role change / deletion."""
    now = utcnow()
    q = UserSession.query.filter(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
    for sess in q.all():
        if except_session_id and sess.id == except_session_id:
            continue
        sess.revoked_at = now
    # Bumping the stamp invalidates any session whose snapshot doesn't match,
    # even ones minted concurrently with this call.
    user.security_stamp = str(uuid.uuid4())


def load_session_from_cookie():
    """Populate g.current_user / g.current_session if the request carries a
    valid, unexpired, non-revoked session cookie whose stamp matches the
    user's current security_stamp. Also enforces idle timeout."""
    g.current_user = None
    g.current_session = None

    sid = request.cookies.get(current_app.config["SESSION_COOKIE_NAME"])
    if not sid:
        return

    sess = UserSession.query.get(sid)
    if sess is None or not sess.is_valid():
        return

    user = User.query.get(sess.user_id)
    if user is None or user.is_disabled or user.is_deleted:
        return

    if sess.security_stamp != user.security_stamp:
        return  # stale session from before a credential change

    now = utcnow()
    idle_cutoff = sess.last_seen_at + current_app.config["SESSION_IDLE_TIMEOUT"]
    if now > idle_cutoff:
        sess.revoked_at = now
        db.session.commit()
        return

    sess.last_seen_at = now
    g.current_user = user
    g.current_session = sess


def set_session_cookie(response, session_id: str):
    cfg = current_app.config
    response.set_cookie(
        cfg["SESSION_COOKIE_NAME"],
        session_id,
        httponly=True,
        secure=cfg["SESSION_COOKIE_SECURE"],
        samesite=cfg["SESSION_COOKIE_SAMESITE"],
        max_age=int(cfg["SESSION_LIFETIME"].total_seconds()),
        path="/",
    )


def clear_session_cookie(response):
    cfg = current_app.config
    response.delete_cookie(cfg["SESSION_COOKIE_NAME"], path="/")


# -------------------------------------------------------------------- csrf
def _csrf_token_for(sess: UserSession) -> str:
    """Derive a per-session CSRF token from the session's server-side
    secret. Never itself stored/transmitted as a long-lived secret — it's
    handed to the client once per session and re-checked with a
    constant-time compare."""
    return hmac.new(sess.csrf_secret.encode(), b"csrf", hashlib.sha256).hexdigest()


def issue_csrf_cookie(response, sess: UserSession):
    cfg = current_app.config
    token = _csrf_token_for(sess)
    # Double-submit cookie: JS reads this (non-HttpOnly by necessity) and
    # echoes it back in the X-CSRF-Token header, which an attacker's
    # cross-site form/script cannot read or forge because SameSite +
    # same-origin fetch restrictions block reading the cookie value.
    response.set_cookie(
        cfg["CSRF_COOKIE_NAME"],
        token,
        httponly=False,
        secure=cfg["SESSION_COOKIE_SECURE"],
        samesite=cfg["SESSION_COOKIE_SAMESITE"],
        max_age=int(cfg["SESSION_LIFETIME"].total_seconds()),
        path="/",
    )
    return token


def verify_csrf():
    """Require a valid, session-bound CSRF token for state-changing
    requests. Returns an error response (to be returned as-is) or None."""
    sess = g.get("current_session")
    if sess is None:
        return jsonify({"error": "unauthenticated"}), 401

    header_token = request.headers.get(current_app.config["CSRF_HEADER_NAME"])
    if not header_token:
        return jsonify({"error": "csrf_missing"}), 403

    expected = _csrf_token_for(sess)
    if not hmac.compare_digest(header_token, expected):
        return jsonify({"error": "csrf_invalid"}), 403

    return None


def csrf_protect(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        err = verify_csrf()
        if err:
            return err
        return fn(*args, **kwargs)

    return wrapper


# --------------------------------------------------------------- decorators
def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if g.get("current_user") is None:
            return jsonify({"error": "unauthenticated"}), 401
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = g.get("current_user")
        if user is None:
            return jsonify({"error": "unauthenticated"}), 401
        if user.role != Role.ADMIN:
            return jsonify({"error": "forbidden"}), 403
        return fn(*args, **kwargs)

    return wrapper


# ------------------------------------------------------------------ origin
def enforce_trusted_origin():
    """For state-changing requests, reject unexpected Origin headers. Falls
    back to allowing requests with no Origin header (e.g. same-origin
    top-level navigations, some non-browser clients) — Origin is a
    defense-in-depth layer on top of CSRF tokens, not a replacement."""
    origin = request.headers.get("Origin")
    if origin is None:
        return None
    trusted = current_app.config["TRUSTED_ORIGINS"]
    if origin not in trusted:
        return jsonify({"error": "untrusted_origin"}), 403
    return None


# ------------------------------------------------------------------- misc
def safe_redirect_target(next_path: str | None) -> str:
    """Only allow local, relative application paths in ?next= to prevent
    open-redirect. Rejects scheme-relative (//evil.com), absolute URLs, and
    backslash tricks."""
    if not next_path:
        return "/"
    if not next_path.startswith("/"):
        return "/"
    if next_path.startswith("//") or next_path.startswith("/\\"):
        return "/"
    if "\\" in next_path or next_path.startswith("http://") or next_path.startswith("https://"):
        return "/"
    return next_path


def hash_identifier(identifier: str) -> str:
    return hashlib.sha256(identifier.strip().lower().encode()).hexdigest()


def new_request_id() -> str:
    return str(uuid.uuid4())


def audit(admin_user_id: str, action: str, target_user_id: str | None, result: str, detail: dict | None = None):
    """Write an admin audit log entry. `detail` must never contain secrets —
    callers are responsible for only passing safe, non-sensitive fields."""
    entry = AdminAuditLog(
        admin_user_id=admin_user_id,
        action=action,
        target_user_id=target_user_id,
        result=result,
        request_id=g.get("request_id", new_request_id()),
        detail=detail or {},
    )
    db.session.add(entry)


# ---------------------------------------------------------- security headers
def apply_security_headers(response):
    csp = (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    response.headers["Content-Security-Policy"] = csp
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["X-Frame-Options"] = "DENY"
    if current_app.config["SESSION_COOKIE_SECURE"]:
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    return response
