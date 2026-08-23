import uuid

from flask import Flask, g, jsonify, redirect, request, send_from_directory
from flask_limiter.errors import RateLimitExceeded

from .config import Config
from .extensions import db, limiter
from .security import apply_security_headers, enforce_trusted_origin, load_session_from_cookie


def create_app(config_object: type[Config] = Config) -> Flask:
    config_object.validate()

    app = Flask(__name__, static_folder="../static", static_url_path="")
    app.config.from_object(config_object)

    db.init_app(app)
    limiter.init_app(app)
    limiter.storage_uri = app.config["RATELIMIT_STORAGE_URI"]

    from . import auth, challenges, dashboard, admin, hall_of_fame

    app.register_blueprint(auth.bp)
    app.register_blueprint(challenges.bp)
    app.register_blueprint(dashboard.bp)
    app.register_blueprint(admin.bp)
    app.register_blueprint(hall_of_fame.bp)

    # ---- request lifecycle -------------------------------------------------
    @app.before_request
    def _assign_request_id():
        g.request_id = str(uuid.uuid4())

    @app.before_request
    def _load_session():
        load_session_from_cookie()

    @app.before_request
    def _origin_check():
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            err = enforce_trusted_origin()
            if err:
                return err

    @app.after_request
    def _security_headers(response):
        response.headers["X-Request-Id"] = g.get("request_id", "")
        return apply_security_headers(response)

    # ---- error handling: never leak internals ------------------------------
    @app.errorhandler(RateLimitExceeded)
    def _rate_limited(e):
        return jsonify({"error": "rate_limited", "message": "Too many requests. Try again shortly."}), 429

    @app.errorhandler(404)
    def _not_found(e):
        return jsonify({"error": "not_found"}), 404

    @app.errorhandler(400)
    def _bad_request(e):
        return jsonify({"error": "bad_request"}), 400

    @app.errorhandler(500)
    def _server_error(e):
        app.logger.exception("Unhandled server error", extra={"request_id": g.get("request_id")})
        return jsonify({"error": "internal_error"}), 500

    # ---- serve the preserved frontend --------------------------------------
    @app.get("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    @app.get("/lab/<challenge_id>")
    def lab_page(challenge_id):
        # Client-side router handles auth redirect to /login?next=... in JS;
        # server never trusts the URL alone for anything security-sensitive.
        return send_from_directory(app.static_folder, "index.html")

    @app.get("/login")
    def login_page():
        return send_from_directory(app.static_folder, "index.html")

    @app.get("/hall-of-fame")
    def hall_of_fame_page():
        return send_from_directory(app.static_folder, "index.html")

    def _require_admin_page_access():
        """Shared server-side gate for both the secret entry path and the
        fixed /admin-panel route. Role and session are always re-verified
        here -- knowing a URL never substitutes for authorization."""
        user = g.get("current_user")
        if user is None:
            return redirect(f"/login?next=/admin-panel")
        if user.role.value != "ADMIN":
            return ("Forbidden", 403)
        return None

    @app.get(f"/{config_object.ADMIN_PANEL_PATH}")
    def admin_page():
        # The random path is obscurity only, as documented in the spec --
        # the actual guard is the session + role check below, which applies
        # identically to the well-known /admin-panel route.
        blocked = _require_admin_page_access()
        if blocked:
            return blocked
        return redirect("/admin-panel")

    @app.get("/admin-panel")
    def admin_panel_page():
        blocked = _require_admin_page_access()
        if blocked:
            return blocked
        return send_from_directory(app.static_folder, "index.html")

    from .cli import register_cli

    register_cli(app)

    return app
