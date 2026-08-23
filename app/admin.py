import secrets

from flask import Blueprint, current_app, g, jsonify, request

from .extensions import db, limiter
from .models import Attempt, AttemptStatus, Challenge, Completion, Role, User
from .security import (
    admin_required,
    audit,
    csrf_protect,
    hash_password,
    revoke_all_sessions_for_user,
    validate_password_policy,
)

bp = Blueprint("admin", __name__, url_prefix="/api/v1/admin")


def _user_admin_view(u: User):
    return {
        "id": u.id,
        "username": u.username,
        "email": u.email,
        "display_name": u.display_name,
        "role": u.role.value,
        "is_disabled": u.is_disabled,
        "is_deleted": u.is_deleted,
        "created_at": u.created_at.isoformat(),
    }


@bp.get("/users")
@admin_required
def list_users():
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    q = User.query.order_by(User.created_at.desc())
    total = q.count()
    users = q.offset((page - 1) * per_page).limit(per_page).all()
    return jsonify({"users": [_user_admin_view(u) for u in users], "total": total, "page": page}), 200


@bp.get("/users/<user_id>")
@admin_required
def get_user(user_id):
    u = User.query.get(user_id)
    if u is None:
        return jsonify({"error": "not_found"}), 404
    return jsonify({"user": _user_admin_view(u)}), 200


@bp.patch("/users/<user_id>")
@admin_required
@csrf_protect
@limiter.limit("30 per minute")
def update_user(user_id):
    u = User.query.get(user_id)
    if u is None:
        return jsonify({"error": "not_found"}), 404

    body = request.get_json(silent=True) or {}
    # Explicit allowlist of admin-editable fields only.
    role_change = None
    if "role" in body:
        try:
            new_role = Role(body["role"])
        except ValueError:
            return jsonify({"error": "validation_failed", "details": ["invalid role"]}), 400
        if new_role != u.role:
            role_change = (u.role.value, new_role.value)
            u.role = new_role
            revoke_all_sessions_for_user(u)  # role changes must not persist on old sessions

    if "display_name" in body:
        dn = (body["display_name"] or "").strip() or None
        if dn and len(dn) > 64:
            return jsonify({"error": "validation_failed", "details": ["display name too long"]}), 400
        u.display_name = dn

    db.session.commit()
    audit(
        g.current_user.id,
        "ADMIN_UPDATE_USER",
        u.id,
        "SUCCESS",
        {"role_change": role_change} if role_change else None,
    )
    db.session.commit()
    return jsonify({"user": _user_admin_view(u)}), 200


@bp.post("/users/<user_id>/reset-password")
@admin_required
@csrf_protect
@limiter.limit("10 per minute")
def reset_password(user_id):
    u = User.query.get(user_id)
    if u is None:
        return jsonify({"error": "not_found"}), 404

    # Admins can never view the old password/hash -- only replace it.
    temp_password = secrets.token_urlsafe(18)
    errors = validate_password_policy(temp_password)
    if errors:  # should never happen given entropy, but keep the invariant
        temp_password = temp_password + "Aa1!"

    u.password_hash = hash_password(temp_password)
    revoke_all_sessions_for_user(u)
    db.session.commit()
    audit(g.current_user.id, "ADMIN_RESET_PASSWORD", u.id, "SUCCESS")
    db.session.commit()

    # Returned once, out-of-band delivery (e.g. shown to the admin to relay
    # securely) -- never logged, never stored in plaintext.
    return jsonify({"ok": True, "temporary_password": temp_password}), 200


@bp.post("/users/<user_id>/disable")
@admin_required
@csrf_protect
@limiter.limit("30 per minute")
def disable_user(user_id):
    u = User.query.get(user_id)
    if u is None:
        return jsonify({"error": "not_found"}), 404
    u.is_disabled = True
    revoke_all_sessions_for_user(u)
    db.session.commit()
    audit(g.current_user.id, "ADMIN_DISABLE_USER", u.id, "SUCCESS")
    db.session.commit()
    return jsonify({"ok": True}), 200


@bp.post("/users/<user_id>/enable")
@admin_required
@csrf_protect
@limiter.limit("30 per minute")
def enable_user(user_id):
    u = User.query.get(user_id)
    if u is None:
        return jsonify({"error": "not_found"}), 404
    u.is_disabled = False
    db.session.commit()
    audit(g.current_user.id, "ADMIN_ENABLE_USER", u.id, "SUCCESS")
    db.session.commit()
    return jsonify({"ok": True}), 200


@bp.delete("/users/<user_id>")
@admin_required
@csrf_protect
@limiter.limit("10 per minute")
def delete_user(user_id):
    u = User.query.get(user_id)
    if u is None:
        return jsonify({"error": "not_found"}), 404
    if not request.get_json(silent=True) or not request.get_json(silent=True).get("confirm"):
        return jsonify({"error": "confirmation_required"}), 400

    # Soft delete -- preserves historical analytics / leaderboard integrity,
    # per spec section 27.
    u.is_deleted = True
    u.is_disabled = True
    revoke_all_sessions_for_user(u)
    db.session.commit()
    audit(g.current_user.id, "ADMIN_DELETE_USER", u.id, "SUCCESS")
    db.session.commit()
    return jsonify({"ok": True}), 200


@bp.get("/leaderboard")
@admin_required
def admin_leaderboard():
    """Every member's rank, score, and completion progress -- for the admin
    panel's member overview. All values computed server-side from
    Completion/Attempt records, same as the personal dashboard."""
    total_labs = Challenge.query.filter_by(is_active=True).count()

    rows = (
        db.session.query(
            User.id,
            User.username,
            User.role,
            User.is_disabled,
            User.is_deleted,
            User.created_at,
            db.func.coalesce(db.func.sum(Completion.points_awarded), 0).label("score"),
            db.func.count(Completion.id).label("completed"),
            db.func.max(Completion.completed_at).label("last_completed_at"),
        )
        .outerjoin(Completion, Completion.user_id == User.id)
        .filter(User.is_deleted.is_(False))
        .group_by(User.id)
        .order_by(db.desc("score"), "last_completed_at")
        .all()
    )

    members = []
    for rank, row in enumerate(rows, start=1):
        members.append(
            {
                "rank": rank,
                "user_id": row.id,
                "username": row.username,
                "role": row.role.value,
                "is_disabled": row.is_disabled,
                "created_at": row.created_at.isoformat(),
                "total_score": int(row.score or 0),
                "completed_labs": row.completed,
                "total_labs": total_labs,
                "completion_percentage": round((row.completed / total_labs) * 100, 1) if total_labs else 0,
                "last_completed_at": row.last_completed_at.isoformat() if row.last_completed_at else None,
            }
        )
    return jsonify({"members": members, "total_labs": total_labs}), 200


@bp.get("/labs/<challenge_id>/analytics")
@admin_required
def lab_analytics(challenge_id):
    c = Challenge.query.get(challenge_id)
    if c is None:
        return jsonify({"error": "not_found"}), 404

    attempts = Attempt.query.filter_by(challenge_id=c.id).all()
    completions = (
        Completion.query.filter_by(challenge_id=c.id).order_by(Completion.completed_at.asc()).all()
    )

    total_attempts = len(attempts)
    unique_users = len({a.user_id for a in attempts})
    successful_users = len({c_.user_id for c_ in completions})
    success_rate = round((successful_users / unique_users) * 100, 1) if unique_users else 0.0
    avg_attempts_before_success = None
    if completions:
        nums = []
        for comp in completions:
            att = Attempt.query.filter_by(id=comp.attempt_id).first()
            if att:
                nums.append(att.attempt_number)
        if nums:
            avg_attempts_before_success = round(sum(nums) / len(nums), 2)

    avg_completion_time = (
        round(sum(c_.completion_time_ms for c_ in completions) / len(completions))
        if completions
        else None
    )
    fastest = min((c_.completion_time_ms for c_ in completions), default=None)
    first_completion = completions[0].completed_at.isoformat() if completions else None
    first_ten = [
        {"user_id": c_.user_id, "completed_at": c_.completed_at.isoformat(), "completion_time_ms": c_.completion_time_ms}
        for c_ in completions[:10]
    ]

    return (
        jsonify(
            {
                "challenge_id": c.id,
                "total_attempts": total_attempts,
                "unique_users": unique_users,
                "successful_users": successful_users,
                "success_rate": success_rate,
                "average_attempts_before_success": avg_attempts_before_success,
                "average_completion_time_ms": avg_completion_time,
                "fastest_completion_ms": fastest,
                "first_completion_at": first_completion,
                "first_ten_completions": first_ten,
            }
        ),
        200,
    )
