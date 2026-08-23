import getpass
import json
import os
import sys

import click

from .extensions import db
from .models import Challenge, Difficulty, Role, User, gen_uuid
from .security import hash_password, validate_email, validate_password_policy, validate_username, normalize_email

SEED_PATH = os.path.join(os.path.dirname(__file__), "seed_challenges.json")


def register_cli(app):
    @app.cli.command("init-db")
    def init_db():
        """Create all tables. In production, prefer real migrations
        (Alembic) instead of create_all -- this is provided for local/dev
        convenience per the deployment section of the spec."""
        db.create_all()
        click.echo("Database tables created.")

    @app.cli.command("seed-challenges")
    def seed_challenges():
        """Load the 50 built-in CODE RED challenges into the database.
        Idempotent -- re-running upserts by stable slug id."""
        with open(SEED_PATH) as f:
            data = json.load(f)

        created, updated = 0, 0
        for item in data:
            existing = Challenge.query.get(item["id"])
            if existing:
                existing.order_index = item["order_index"]
                existing.difficulty = Difficulty(item["difficulty"])
                existing.title = item["title"]
                existing.filename = item["filename"]
                existing.language = item["language"]
                existing.vulnerability_type = item["vulnerabilityType"]
                existing.hint = item["hint"]
                existing.fix = item["fix"]
                existing.explanation = item["explanation"]
                existing.lines_json = item["lines"]
                existing.flaw_line_index = item["flawLineIndex"]
                existing.points = item["points"]
                updated += 1
            else:
                db.session.add(
                    Challenge(
                        id=item["id"],
                        order_index=item["order_index"],
                        difficulty=Difficulty(item["difficulty"]),
                        title=item["title"],
                        filename=item["filename"],
                        language=item["language"],
                        vulnerability_type=item["vulnerabilityType"],
                        hint=item["hint"],
                        fix=item["fix"],
                        explanation=item["explanation"],
                        lines_json=item["lines"],
                        flaw_line_index=item["flawLineIndex"],
                        points=item["points"],
                    )
                )
                created += 1
        db.session.commit()
        click.echo(f"Seeded challenges: {created} created, {updated} updated.")

    @app.cli.command("create-admin")
    @click.option("--username", prompt=True)
    @click.option("--email", prompt=True)
    def create_admin(username, email):
        """Securely bootstrap the first administrator account. Never
        reachable through the public registration endpoint (spec section 25)."""
        email = normalize_email(email)
        errors = validate_username(username) + validate_email(email)
        if errors:
            click.echo("Validation failed: " + "; ".join(errors))
            sys.exit(1)

        existing = User.query.filter(
            db.or_(db.func.lower(User.username) == username.lower(), db.func.lower(User.email) == email)
        ).first()
        if existing:
            click.echo("A user with that username or email already exists.")
            sys.exit(1)

        password = getpass.getpass("Admin password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            click.echo("Passwords do not match.")
            sys.exit(1)
        pw_errors = validate_password_policy(password)
        if pw_errors:
            click.echo("Password rejected: " + "; ".join(pw_errors))
            sys.exit(1)

        user = User(
            id=gen_uuid(),
            username=username,
            email=email,
            password_hash=hash_password(password),
            role=Role.ADMIN,
        )
        db.session.add(user)
        db.session.commit()
        click.echo(f"Admin user '{username}' created.")
