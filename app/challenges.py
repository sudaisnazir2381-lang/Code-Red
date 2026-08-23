from datetime import timedelta

from flask import Blueprint, g, jsonify, request
from sqlalchemy.exc import IntegrityError

from .extensions import db, limiter
from .models import Attempt, AttemptStatus, Challenge, Completion, utcnow
from .security import csrf_protect, login_required

bp = Blueprint("challenges", __name__, url_prefix="/api/v1/challenges")

ATTEMPT_TTL = timedelta(minutes=45)

# Server-side only. The client only ever sees the boolean result of a
# check, never this table or the canonical vulnerability_type string ahead
# of a correct/solved response.
ANSWER_ALIASES = {
    "brokenobjectlevelauthorization": ["bola", "idor"],
    "serversiderequestforgery": ["ssrf"],
    "insecuredeserialization": ["deserialization"],
    "commandinjection": ["oscommandinjection", "commandexecution"],
    "informationdisclosure": ["sensitiveinformationdisclosure"],
    "brokencryptography": ["weakcryptography", "insecurecryptography"],
}


def _normalize(s: str) -> str:
    return "".join(ch for ch in (s or "").lower() if ch.isalnum())


def _answer_matches(submitted: str, canonical: str) -> bool:
    a = _normalize(submitted)
    c = _normalize(canonical)
    if a == c:
        return True
    return a in ANSWER_ALIASES.get(c, [])


@bp.get("")
def list_challenges():
    """Public listing -- no flaw_line_index / fix / explanation exposed."""
    query = Challenge.query.filter_by(is_active=True)
    difficulty = request.args.get("difficulty")
    if difficulty:
        # Validated against the enum -- an unrecognized value returns an
        # empty list rather than falling through to unfiltered results.
        try:
            from .models import Difficulty

            query = query.filter_by(difficulty=Difficulty(difficulty))
        except ValueError:
            return jsonify({"challenges": []}), 200
    challenges = query.order_by(Challenge.order_index).all()
    completed_ids = set()
    if g.get("current_user"):
        completed_ids = {
            c.challenge_id
            for c in Completion.query.filter_by(user_id=g.current_user.id).all()
        }
    out = []
    for c in challenges:
        d = {
            "id": c.id,
            "difficulty": c.difficulty.value,
            "title": c.title,
            "vulnerability_type": c.vulnerability_type,
            "points": c.points,
            "completed": c.id in completed_ids,
        }
        out.append(d)
    return jsonify({"challenges": out}), 200


@bp.get("/<challenge_id>")
def get_challenge(challenge_id):
    c = Challenge.query.filter_by(id=challenge_id, is_active=True).first()
    if c is None:
        return jsonify({"error": "not_found"}), 404
    return jsonify({"challenge": c.to_public_dict()}), 200


@bp.post("/<challenge_id>/start")
@login_required
@csrf_protect
@limiter.limit("30 per minute")
def start_challenge(challenge_id):
    c = Challenge.query.filter_by(id=challenge_id, is_active=True).first()
    if c is None:
        return jsonify({"error": "not_found"}), 404

    already_solved = Completion.query.filter_by(
        user_id=g.current_user.id, challenge_id=c.id
    ).first()

    prior_count = Attempt.query.filter_by(user_id=g.current_user.id, challenge_id=c.id).count()

    now = utcnow()
    attempt = Attempt(
        user_id=g.current_user.id,
        challenge_id=c.id,
        attempt_number=prior_count + 1,
        status=AttemptStatus.IN_PROGRESS,
        started_at=now,  # server clock only -- client cannot supply this
        expires_at=now + ATTEMPT_TTL,
    )
    db.session.add(attempt)
    db.session.commit()

    return (
        jsonify(
            {
                "attempt_id": attempt.id,
                "challenge": c.to_public_dict(),
                "already_solved": already_solved is not None,
                "expires_at": attempt.expires_at.isoformat(),
            }
        ),
        201,
    )


def _load_owned_attempt(challenge: Challenge, attempt_id: str):
    """Look up an attempt and confirm it belongs to the requesting user and
    the requested challenge. Returns (attempt, error_response_or_None)."""
    attempt = Attempt.query.filter_by(id=attempt_id).first()
    if attempt is None or attempt.user_id != g.current_user.id or attempt.challenge_id != challenge.id:
        # Same 404 whether it doesn't exist or belongs to someone else --
        # avoids leaking which attempt IDs are valid for other users (BOLA).
        return None, (jsonify({"error": "not_found"}), 404)
    return attempt, None


@bp.post("/<challenge_id>/check-line")
@login_required
@csrf_protect
@limiter.limit("120 per minute")
def check_line(challenge_id):
    """Verify a single line-selection guess without exposing the answer or
    awarding any points. Mirrors the UI's per-click feedback while keeping
    flaw_line_index entirely server-side."""
    body = request.get_json(silent=True) or {}
    attempt_id = body.get("attempt_id")
    selected_line_index = body.get("selected_line_index")

    if not attempt_id or not isinstance(selected_line_index, int):
        return jsonify({"error": "validation_failed"}), 400

    c = Challenge.query.filter_by(id=challenge_id, is_active=True).first()
    if c is None:
        return jsonify({"error": "not_found"}), 404

    attempt, err = _load_owned_attempt(c, attempt_id)
    if err:
        return err

    now = utcnow()
    if attempt.status == AttemptStatus.SOLVED:
        return jsonify({"correct": True, "already_confirmed": True}), 200
    if attempt.status == AttemptStatus.EXPIRED or now > attempt.expires_at:
        attempt.status = AttemptStatus.EXPIRED
        db.session.commit()
        return jsonify({"error": "attempt_expired"}), 409

    correct = selected_line_index == c.flaw_line_index
    if correct:
        attempt.line_confirmed_at = now
        db.session.commit()
        return jsonify({"correct": True, "wrong_guesses": attempt.wrong_guesses}), 200

    attempt.wrong_guesses += 1
    db.session.commit()
    return jsonify({"correct": False, "wrong_guesses": attempt.wrong_guesses}), 200


@bp.post("/<challenge_id>/submit")
@login_required
@csrf_protect
@limiter.limit("60 per minute")
def submit_challenge(challenge_id):
    body = request.get_json(silent=True) or {}
    attempt_id = body.get("attempt_id")
    vulnerability_answer = body.get("vulnerability_type_answer")
    used_solution = bool(body.get("used_solution", False))

    if not attempt_id or (not used_solution and not isinstance(vulnerability_answer, str)):
        return jsonify({"error": "validation_failed"}), 400

    c = Challenge.query.filter_by(id=challenge_id, is_active=True).first()
    if c is None:
        return jsonify({"error": "not_found"}), 404

    attempt, err = _load_owned_attempt(c, attempt_id)
    if err:
        return err

    now = utcnow()

    if attempt.status == AttemptStatus.SOLVED:
        # Replay of an already-solved attempt: return the original verified
        # result, do not re-award points.
        completion = Completion.query.filter_by(attempt_id=attempt.id).first()
        return (
            jsonify(
                {
                    "correct": True,
                    "already_awarded": True,
                    "points_awarded": completion.points_awarded if completion else 0,
                    "vulnerability_type": c.vulnerability_type,
                    "fix": c.fix,
                    "explanation": c.explanation,
                }
            ),
            200,
        )

    if attempt.status == AttemptStatus.EXPIRED or now > attempt.expires_at:
        attempt.status = AttemptStatus.EXPIRED
        db.session.commit()
        return jsonify({"error": "attempt_expired"}), 409

    if not used_solution and attempt.line_confirmed_at is None:
        return jsonify({"error": "line_not_confirmed"}), 409

    correct = used_solution or _answer_matches(vulnerability_answer, c.vulnerability_type)

    if not correct:
        attempt.wrong_answer_guesses += 1
        db.session.commit()
        return jsonify({"correct": False}), 200

    # --- Correct: transition to SOLVED, compute score, award once. ---
    completion_time_ms = int((now - attempt.started_at).total_seconds() * 1000)
    penalty = attempt.wrong_guesses * 10 + attempt.wrong_answer_guesses * 5
    points = 0 if used_solution else max(10, c.points - penalty)

    attempt.status = AttemptStatus.SOLVED
    attempt.submitted_at = now
    attempt.completion_time_ms = completion_time_ms
    attempt.points_awarded = points
    attempt.used_solution = used_solution

    completion = Completion(
        user_id=g.current_user.id,
        challenge_id=c.id,
        attempt_id=attempt.id,
        completion_time_ms=completion_time_ms,
        points_awarded=points,
        used_solution=used_solution,
    )
    db.session.add(completion)

    try:
        # The unique constraint on (user_id, challenge_id) is the real
        # backstop against duplicate-award races from concurrent submits.
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        existing = Completion.query.filter_by(user_id=g.current_user.id, challenge_id=c.id).first()
        return (
            jsonify(
                {
                    "correct": True,
                    "already_awarded": True,
                    "points_awarded": existing.points_awarded if existing else 0,
                    "vulnerability_type": c.vulnerability_type,
                    "fix": c.fix,
                    "explanation": c.explanation,
                }
            ),
            200,
        )

    return (
        jsonify(
            {
                "correct": True,
                "already_awarded": False,
                "points_awarded": points,
                "completion_time_ms": completion_time_ms,
                "vulnerability_type": c.vulnerability_type,
                "fix": c.fix,
                "explanation": c.explanation,
            }
        ),
        200,
    )
