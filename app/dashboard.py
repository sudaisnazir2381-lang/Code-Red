from flask import Blueprint, current_app, g, jsonify

from .extensions import db
from .models import Attempt, AttemptStatus, Challenge, Completion, Difficulty, User
from .security import login_required

bp = Blueprint("dashboard", __name__, url_prefix="/api/v1/me")


@bp.get("/dashboard")
@login_required
def dashboard():
    user = g.current_user

    total_labs = Challenge.query.filter_by(is_active=True).count()
    completions = Completion.query.filter_by(user_id=user.id).all()
    completed_ids = {c.challenge_id for c in completions}
    completed_count = len(completed_ids)
    total_score = sum(c.points_awarded for c in completions)

    per_difficulty = {d.value: {"completed": 0, "total": 0} for d in Difficulty}
    for c in Challenge.query.filter_by(is_active=True).all():
        per_difficulty[c.difficulty.value]["total"] += 1
        if c.id in completed_ids:
            per_difficulty[c.difficulty.value]["completed"] += 1

    recent_attempts = (
        Attempt.query.filter_by(user_id=user.id)
        .order_by(Attempt.started_at.desc())
        .limit(10)
        .all()
    )
    recent_completed = sorted(completions, key=lambda c: c.completed_at, reverse=True)[:10]
    fastest = sorted(completions, key=lambda c: c.completion_time_ms)[:5]

    # Leaderboard position: rank by total score, computed entirely in SQL/py
    # server-side, never accepted from the client.
    scores = (
        db.session.query(Completion.user_id, db.func.sum(Completion.points_awarded).label("score"))
        .group_by(Completion.user_id)
        .order_by(db.desc("score"))
        .all()
    )
    rank = next((i + 1 for i, row in enumerate(scores) if row.user_id == user.id), None)

    payload = {
                "username": user.username,
                "created_at": user.created_at.isoformat(),
                "total_labs": total_labs,
                "completed_labs": completed_count,
                "remaining_labs": total_labs - completed_count,
                "completion_percentage": round((completed_count / total_labs) * 100, 1)
                if total_labs
                else 0,
                "total_score": total_score,
                "leaderboard_position": rank,
                "progress_by_difficulty": per_difficulty,
                "recent_attempts": [
                    {
                        "challenge_id": a.challenge_id,
                        "status": a.status.value,
                        "started_at": a.started_at.isoformat(),
                        "wrong_guesses": a.wrong_guesses,
                    }
                    for a in recent_attempts
                ],
                "recently_completed": [
                    {
                        "challenge_id": c.challenge_id,
                        "points_awarded": c.points_awarded,
                        "completed_at": c.completed_at.isoformat(),
                    }
                    for c in recent_completed
                ],
                "fastest_completions": [
                    {
                        "challenge_id": c.challenge_id,
                        "completion_time_ms": c.completion_time_ms,
                    }
                    for c in fastest
                ],
                "role": user.role.value,
    }

    if user.role.value == "ADMIN":
        # Only ever revealed to an authenticated admin, never present in
        # any static asset or unauthenticated response (spec section 22).
        payload["admin_panel_path"] = current_app.config["ADMIN_PANEL_PATH"]

    return jsonify(payload), 200
