from flask import Blueprint, current_app, g, jsonify, request

from .extensions import db, limiter
from .models import LoginFailure, Role, User, gen_uuid, utcnow
from .security import (
    GENERIC_AUTH_ERROR,
    GENERIC_REGISTER_CONFLICT,
    create_session,
    csrf_protect,
    hash_identifier,
    hash_password,
    issue_csrf_cookie,
    login_required,
    needs_rehash,
    normalize_email,
    revoke_session,
    set_session_cookie,
    clear_session_cookie,
    validate_email,
    validate_password_policy,
    validate_username,
    verify_password,
)
from datetime import timedelta

bp = Blueprint("auth", __name__, url_prefix="/api/v1/auth")

LOGIN_FAILURE_WINDOW = timedelta(minutes=15)
LOGIN_FAILURE_THRESHOLD = 8  # progressive delay kicks in server-side via rate limiter tiers


def _record_login_failure(identifier: str):
    db.session.add(LoginFailure(identifier_hash=hash_identifier(identifier)))
    db.session.commit()


def _recent_login_failures(identifier: str) -> int:
    cutoff = utcnow() - LOGIN_FAILURE_WINDOW
    return LoginFailure.query.filter(
        LoginFailure.identifier_hash == hash_identifier(identifier),
        LoginFailure.created_at >= cutoff,
    ).count()


@bp.post("/register")
@limiter.limit("5 per hour")
def register():
    body = request.get_json(silent=True) or {}
    # Explicit allowlist -- anything else in the body (role, is_admin, etc.)
    # is simply ignored, preventing mass assignment.
    username = (body.get("username") or "").strip()
    email = normalize_email(body.get("email") or "")
    display_name = (body.get("display_name") or "").strip() or None
    password = body.get("password") or ""

    errors = []
    errors += validate_username(username)
    errors += validate_email(email)
    errors += validate_password_policy(password)
    if display_name and len(display_name) > 64:
        errors.append("Display name too long.")
    if errors:
        return jsonify({"error": "validation_failed", "details": errors}), 400

    exists = User.query.filter(
        db.or_(db.func.lower(User.username) == username.lower(), db.func.lower(User.email) == email)
    ).first()
    if exists:
        # Generic conflict message -- never say which field collided.
        return jsonify({"error": "registration_failed", "message": GENERIC_REGISTER_CONFLICT}), 409

    user = User(
        id=gen_uuid(),
        username=username,
        email=email,
        display_name=display_name,
        password_hash=hash_password(password),
        role=Role.USER,
    )
    db.session.add(user)
    db.session.flush()

    sess = create_session(user, request.remote_addr, request.headers.get("User-Agent"))
    db.session.commit()

    resp = jsonify({"user": user.to_public_dict()})
    set_session_cookie(resp, sess.id)
    issue_csrf_cookie(resp, sess)
    return resp, 201


@bp.post("/login")
@limiter.limit("10 per minute")
def login():
    body = request.get_json(silent=True) or {}
    identifier = (body.get("username") or body.get("identifier") or "").strip()
    password = body.get("password") or ""

    if not identifier or not password:
        return jsonify({"error": "auth_failed", "message": GENERIC_AUTH_ERROR}), 401

    if _recent_login_failures(identifier) >= LOGIN_FAILURE_THRESHOLD:
        # Progressive lockout window; identical response shape to a normal
        # failure so it doesn't leak account existence or lockout state.
        return jsonify({"error": "auth_failed", "message": GENERIC_AUTH_ERROR}), 401

    norm_email = normalize_email(identifier)
    user = User.query.filter(
        db.or_(db.func.lower(User.username) == identifier.lower(), db.func.lower(User.email) == norm_email)
    ).first()

    valid = user is not None and not user.is_deleted and verify_password(user.password_hash, password)

    if not valid:
        _record_login_failure(identifier)
        return jsonify({"error": "auth_failed", "message": GENERIC_AUTH_ERROR}), 401

    if user.is_disabled:
        # Same generic message -- do not reveal disabled-account state.
        _record_login_failure(identifier)
        return jsonify({"error": "auth_failed", "message": GENERIC_AUTH_ERROR}), 401

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)

    sess = create_session(user, request.remote_addr, request.headers.get("User-Agent"))
    db.session.commit()

    resp = jsonify({"user": user.to_public_dict()})
    set_session_cookie(resp, sess.id)
    issue_csrf_cookie(resp, sess)
    return resp, 200


@bp.post("/logout")
@login_required
@csrf_protect
def logout():
    revoke_session(g.current_session)
    db.session.commit()
    resp = jsonify({"ok": True})
    clear_session_cookie(resp)
    return resp, 200


@bp.get("/me")
def me():
    if g.get("current_user") is None:
        return jsonify({"error": "unauthenticated"}), 401
    return jsonify({"user": g.current_user.to_public_dict()}), 200
