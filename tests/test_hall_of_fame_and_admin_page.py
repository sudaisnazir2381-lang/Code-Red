from .conftest import csrf_headers, register


def test_leaderboard_requires_admin(client):
    register(client)
    resp = client.get("/api/v1/admin/leaderboard")
    assert resp.status_code == 403


def test_hall_of_fame_settings_require_admin(client):
    register(client)
    resp = client.get("/api/v1/admin/hall-of-fame/settings")
    assert resp.status_code == 403
    resp2 = client.patch(
        "/api/v1/admin/hall-of-fame/settings",
        json={"enabled": False},
        headers=csrf_headers(client),
    )
    assert resp2.status_code == 403


def test_public_hall_of_fame_is_visible_by_default(client):
    resp = client.get("/api/v1/hall-of-fame")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["enabled"] is True
    assert body["stats_included"] is True
    assert "top_scores" in body


def test_admin_still_sees_stats_when_hall_of_fame_disabled(client, app):
    from app.extensions import db as _db
    from app.models import HallOfFameSetting, Role, User, gen_uuid
    from app.security import hash_password

    with app.app_context():
        setting = HallOfFameSetting.get_or_create()
        setting.enabled = False
        admin = User(
            id=gen_uuid(), username="opsadmin", email="opsadmin@example.com",
            password_hash=hash_password("Str0ng!Passw0rd"), role=Role.ADMIN,
        )
        _db.session.add(admin)
        _db.session.commit()

    login_resp = client.post("/api/v1/auth/login", json={"username": "opsadmin", "password": "Str0ng!Passw0rd"})
    assert login_resp.status_code == 200

    resp = client.get("/api/v1/hall-of-fame")
    body = resp.get_json()
    assert body["enabled"] is False          # site-wide setting is still off
    assert body["stats_included"] is True    # but the admin still gets the data

    # A logged-out visitor gets neither the data nor a false "enabled" claim.
    anon = app.test_client()
    anon_resp = anon.get("/api/v1/hall-of-fame")
    anon_body = anon_resp.get_json()
    assert anon_body["enabled"] is False
    assert anon_body["stats_included"] is False
    assert "top_scores" not in anon_body


def test_admin_page_redirects_unauthenticated_to_login(client, app):
    resp = client.get("/admin-panel", follow_redirects=False)
    assert resp.status_code in (302, 401)


def test_admin_page_forbidden_for_non_admin(client):
    register(client)
    resp = client.get("/admin-panel")
    assert resp.status_code == 403
