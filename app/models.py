import enum
import secrets
import uuid
from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, Index, UniqueConstraint

from .extensions import db


def utcnow():
    return datetime.now(timezone.utc)


def gen_uuid():
    return str(uuid.uuid4())


def gen_token(nbytes: int = 32) -> str:
    """Cryptographically random, URL-safe token."""
    return secrets.token_urlsafe(nbytes)


class Role(str, enum.Enum):
    USER = "USER"
    ADMIN = "ADMIN"


class Difficulty(str, enum.Enum):
    Easy = "Easy"
    Medium = "Medium"
    Hard = "Hard"
    Expert = "Expert"


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.String(36), primary_key=True, default=gen_uuid)
    username = db.Column(db.String(32), nullable=False, unique=True)
    # Stored lowercased/normalized; original casing not required for a training app.
    email = db.Column(db.String(254), nullable=False, unique=True)
    display_name = db.Column(db.String(64), nullable=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.Enum(Role), nullable=False, default=Role.USER, server_default=Role.USER.value)
    is_disabled = db.Column(db.Boolean, nullable=False, default=False, server_default="false")
    is_deleted = db.Column(db.Boolean, nullable=False, default=False, server_default="false")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    # Bumped on password change / forced logout so all outstanding sessions
    # that were minted before the bump can be invalidated in O(1).
    security_stamp = db.Column(db.String(36), nullable=False, default=gen_uuid)

    sessions = db.relationship("UserSession", backref="user", cascade="all, delete-orphan")
    attempts = db.relationship("Attempt", backref="user", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_users_username_lower", db.func.lower(username), unique=True),
        Index("ix_users_email_lower", db.func.lower(email), unique=True),
    )

    def to_public_dict(self):
        return {
            "id": self.id,
            "username": self.username,
            "display_name": self.display_name,
            "role": self.role.value if isinstance(self.role, Role) else self.role,
            "created_at": self.created_at.isoformat(),
        }


class UserSession(db.Model):
    """Server-side session record. The cookie only carries the opaque id."""

    __tablename__ = "sessions"

    id = db.Column(db.String(43), primary_key=True, default=gen_token)  # opaque session id
    user_id = db.Column(db.String(36), db.ForeignKey("users.id"), nullable=False)
    security_stamp = db.Column(db.String(36), nullable=False)  # snapshot at login time
    csrf_secret = db.Column(db.String(43), nullable=False, default=gen_token)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)
    ip_created = db.Column(db.String(64), nullable=True)
    user_agent = db.Column(db.String(256), nullable=True)

    def is_valid(self) -> bool:
        now = utcnow()
        return self.revoked_at is None and self.expires_at > now


class Challenge(db.Model):
    __tablename__ = "challenges"

    id = db.Column(db.String(80), primary_key=True)  # stable slug, e.g. easy-00-...
    order_index = db.Column(db.Integer, nullable=False)
    difficulty = db.Column(db.Enum(Difficulty), nullable=False)
    title = db.Column(db.String(160), nullable=False)
    filename = db.Column(db.String(120), nullable=False)
    language = db.Column(db.String(80), nullable=False)
    vulnerability_type = db.Column(db.String(120), nullable=False)
    hint = db.Column(db.Text, nullable=False)
    fix = db.Column(db.Text, nullable=False)
    explanation = db.Column(db.Text, nullable=False)
    lines_json = db.Column(db.JSON, nullable=False)  # list[str] shown to the client
    flaw_line_index = db.Column(db.Integer, nullable=False)  # NEVER sent to the client
    points = db.Column(db.Integer, nullable=False, default=100)
    is_active = db.Column(db.Boolean, nullable=False, default=True)

    def to_public_dict(self):
        """Everything the frontend needs to RENDER the case file. Never includes
        flaw_line_index, fix, or explanation until the attempt is solved."""
        return {
            "id": self.id,
            "difficulty": self.difficulty.value,
            "title": self.title,
            "filename": self.filename,
            "language": self.language,
            "hint": self.hint,
            "lines": self.lines_json,
            "order_index": self.order_index,
        }


class AttemptStatus(str, enum.Enum):
    IN_PROGRESS = "IN_PROGRESS"
    SOLVED = "SOLVED"
    EXPIRED = "EXPIRED"


class Attempt(db.Model):
    """One attempt at one challenge by one user. Points are only ever
    written server-side, once, on the transition to SOLVED."""

    __tablename__ = "attempts"

    id = db.Column(db.String(43), primary_key=True, default=gen_token)  # opaque attempt id
    user_id = db.Column(db.String(36), db.ForeignKey("users.id"), nullable=False)
    challenge_id = db.Column(db.String(80), db.ForeignKey("challenges.id"), nullable=False)
    attempt_number = db.Column(db.Integer, nullable=False, default=1)
    status = db.Column(db.Enum(AttemptStatus), nullable=False, default=AttemptStatus.IN_PROGRESS)
    wrong_guesses = db.Column(db.Integer, nullable=False, default=0)
    wrong_answer_guesses = db.Column(db.Integer, nullable=False, default=0)
    # Set once the client has correctly identified the flawed line. The
    # vulnerability-type answer can only be submitted for scoring after
    # this is set -- the correct line index itself is never sent to the
    # client, only a boolean verdict per guess (see check-line endpoint).
    line_confirmed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    used_solution = db.Column(db.Boolean, nullable=False, default=False)
    started_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    submitted_at = db.Column(db.DateTime(timezone=True), nullable=True)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    completion_time_ms = db.Column(db.Integer, nullable=True)
    points_awarded = db.Column(db.Integer, nullable=False, default=0)

    challenge = db.relationship("Challenge")

    __table_args__ = (
        # An attempt can only be "spent" for points once. Combined with the
        # transactional check-then-update in the submit handler, this is the
        # backstop against double-award races.
        Index("ix_attempts_user_challenge", "user_id", "challenge_id"),
    )


class Completion(db.Model):
    """Durable record of a challenge being solved by a user. One row per
    (user, challenge) — enforced by a unique constraint so a replayed submit
    request cannot create a second completion / duplicate points."""

    __tablename__ = "completions"

    id = db.Column(db.String(36), primary_key=True, default=gen_uuid)
    user_id = db.Column(db.String(36), db.ForeignKey("users.id"), nullable=False)
    challenge_id = db.Column(db.String(80), db.ForeignKey("challenges.id"), nullable=False)
    attempt_id = db.Column(db.String(43), db.ForeignKey("attempts.id"), nullable=False, unique=True)
    completion_time_ms = db.Column(db.Integer, nullable=False)
    points_awarded = db.Column(db.Integer, nullable=False)
    used_solution = db.Column(db.Boolean, nullable=False, default=False)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    __table_args__ = (
        UniqueConstraint("user_id", "challenge_id", name="uq_completion_user_challenge"),
    )


class HallOfFameSetting(db.Model):
    """Singleton row controlling whether the public Hall of Fame page is
    visible. Toggled by an admin; the underlying stats are always computed
    live from Completion records, never stored/duplicated here."""

    __tablename__ = "hall_of_fame_settings"

    id = db.Column(db.String(16), primary_key=True, default="singleton")
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    @classmethod
    def get_or_create(cls):
        row = cls.query.get("singleton")
        if row is None:
            row = cls(id="singleton", enabled=True)
            db.session.add(row)
            db.session.commit()
        return row


class AdminAuditLog(db.Model):
    __tablename__ = "admin_audit_log"

    id = db.Column(db.String(36), primary_key=True, default=gen_uuid)
    admin_user_id = db.Column(db.String(36), db.ForeignKey("users.id"), nullable=False)
    action = db.Column(db.String(64), nullable=False)
    target_user_id = db.Column(db.String(36), nullable=True)
    result = db.Column(db.String(16), nullable=False)  # SUCCESS / FAILURE
    request_id = db.Column(db.String(36), nullable=False)
    detail = db.Column(db.JSON, nullable=True)  # never secrets — see security.py
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)


class LoginFailure(db.Model):
    """Backs progressive login throttling per-account, on top of the
    IP-based limiter, so brute forcing one account from many IPs still gets
    throttled."""

    __tablename__ = "login_failures"

    id = db.Column(db.String(36), primary_key=True, default=gen_uuid)
    identifier_hash = db.Column(db.String(64), nullable=False, index=True)  # sha256(normalized user/email)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
