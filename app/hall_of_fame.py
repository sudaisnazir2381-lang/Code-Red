from flask import Blueprint, g, jsonify, request

from .extensions import db, limiter
from .models import Challenge, Completion, HallOfFameSetting, User
from .security import admin_required, audit, csrf_protect

bp = Blueprint("hall_of_fame", __name__, url_prefix="/api/v1")


def _compute_stats():
    """Everything here is derived live from Completion/Challenge rows --
    never trusted from a client, never cached in a way that could go stale
    against the authoritative data."""
    total_challenges = Challenge.query.filter_by(is_active=True).count()
    max_possible_score = db.session.query(db.func.sum(Challenge.points)).filter(
        Challenge.is_active.is_(True)
    ).scalar() or 0

    # First solver overall: earliest completion record in the system.
    first = (
        db.session.query(Completion, User)
        .join(User, Completion.user_id == User.id)
        .filter(User.is_deleted.is_(False))
        .order_by(Completion.completed_at.asc())
        .first()
    )
    first_solver = None
    if first:
        completion, user = first
        first_solver = {
            "username": user.username,
            "challenge_id": completion.challenge_id,
            "completed_at": completion.completed_at.isoformat(),
        }

    # Top score leaderboard (top 10) -- computed server-side, same query
    # shape as the personal dashboard's leaderboard-position calculation.
    scores = (
        db.session.query(
            User.username,
            db.func.sum(Completion.points_awarded).label("score"),
            db.func.count(Completion.id).label("completed"),
        )
        .join(Completion, Completion.user_id == User.id)
        .filter(User.is_deleted.is_(False))
        .group_by(User.id, User.username)
        .order_by(db.desc("score"))
        .limit(10)
        .all()
    )
    top_scores = [
        {"username": row.username, "score": int(row.score or 0), "completed_labs": row.completed}
        for row in scores
    ]

    # "First to fully clear with max score": among users who have completed
    # every active challenge AND whose total points equal the maximum
    # possible (i.e. no wrong guesses, no hints/solution used anywhere),
    # the one whose last completion happened earliest.
    perfect_clear = None
    if total_challenges > 0:
        candidates = (
            db.session.query(
                User.username,
                db.func.count(Completion.id).label("completed"),
                db.func.sum(Completion.points_awarded).label("score"),
                db.func.max(Completion.completed_at).label("finished_at"),
            )
            .join(Completion, Completion.user_id == User.id)
            .filter(User.is_deleted.is_(False))
            .group_by(User.id, User.username)
            .having(db.func.count(Completion.id) == total_challenges)
            .having(db.func.sum(Completion.points_awarded) == max_possible_score)
            .order_by("finished_at")
            .first()
        )
        if candidates:
            perfect_clear = {
                "username": candidates.username,
                "score": int(candidates.score or 0),
                "finished_at": candidates.finished_at.isoformat(),
            }

    return {
        "first_solver": first_solver,
        "top_scores": top_scores,
        "perfect_clear": perfect_clear,
        "total_challenges": total_challenges,
        "max_possible_score": int(max_possible_score),
    }


@bp.get("/hall-of-fame")
@limiter.limit("60 per minute")
def public_hall_of_fame():
    setting = HallOfFameSetting.get_or_create()
    is_admin = bool(g.get("current_user") and g.current_user.role.value == "ADMIN")
    if not setting.enabled and not is_admin:
        return jsonify({"enabled": False, "stats_included": False}), 200
    stats = _compute_stats()
    stats["enabled"] = setting.enabled
    stats["stats_included"] = True
    return jsonify(stats), 200


@bp.get("/admin/hall-of-fame/settings")
@admin_required
def get_settings():
    setting = HallOfFameSetting.get_or_create()
    return jsonify({"enabled": setting.enabled}), 200


@bp.patch("/admin/hall-of-fame/settings")
@admin_required
@csrf_protect
@limiter.limit("30 per minute")
def update_settings():
    body = request.get_json(silent=True) or {}
    if "enabled" not in body or not isinstance(body["enabled"], bool):
        return jsonify({"error": "validation_failed", "details": ["enabled must be a boolean"]}), 400

    setting = HallOfFameSetting.get_or_create()
    setting.enabled = body["enabled"]
    db.session.commit()
    audit(g.current_user.id, "ADMIN_UPDATE_HALL_OF_FAME_SETTINGS", None, "SUCCESS", {"enabled": setting.enabled})
    db.session.commit()
    return jsonify({"enabled": setting.enabled}), 200
