from .conftest import csrf_headers, login, register


def test_register_creates_session_and_logs_in_automatically(client):
    resp = register(client)
    assert resp.status_code == 201
    assert "user" in resp.get_json()
    assert client.get_cookie("cr_session") is not None

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.get_json()["user"]["username"] == "alice"


def test_register_rejects_weak_password(client):
    resp = client.post(
        "/api/v1/auth/register",
        json={"username": "bob", "email": "bob@example.com", "password": "short"},
    )
    assert resp.status_code == 400


def test_register_never_lets_client_set_role(client):
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": "eve",
            "email": "eve@example.com",
            "password": "Str0ng!Passw0rd",
            "role": "ADMIN",
        },
    )
    assert resp.status_code == 201
    assert resp.get_json()["user"]["role"] == "USER"


def test_duplicate_registration_gives_generic_conflict(client):
    register(client)
    resp = client.post(
        "/api/v1/auth/register",
        json={"username": "alice", "email": "someone-else@example.com", "password": "Str0ng!Passw0rd"},
    )
    assert resp.status_code == 409
    # Message must not reveal *which* field collided.
    assert "username" not in resp.get_json()["message"].lower()
    assert "email" not in resp.get_json()["message"].lower()


def test_login_wrong_password_and_unknown_user_return_identical_errors(client):
    register(client)
    wrong_pw = client.post("/api/v1/auth/login", json={"username": "alice", "password": "wrong-password"})
    unknown_user = client.post("/api/v1/auth/login", json={"username": "nobody", "password": "wrong-password"})
    assert wrong_pw.status_code == unknown_user.status_code == 401
    assert wrong_pw.get_json() == unknown_user.get_json()


def test_login_success_sets_fresh_session(client):
    register(client)
    old_sid = client.get_cookie("cr_session").value
    client.post("/api/v1/auth/logout", headers=csrf_headers(client))
    resp = login(client)
    assert resp.status_code == 200
    new_sid = client.get_cookie("cr_session").value
    assert new_sid != old_sid  # session rotates rather than being reused


def test_logout_requires_csrf(client):
    register(client)
    resp = client.post("/api/v1/auth/logout")  # no CSRF header
    assert resp.status_code == 403


def test_logout_invalidates_session(client):
    register(client)
    client.post("/api/v1/auth/logout", headers=csrf_headers(client))
    me = client.get("/api/v1/auth/me")
    assert me.status_code == 401


def test_me_requires_authentication(client):
    resp = client.get("/api/v1/auth/me")
    assert resp.status_code == 401


def test_password_hash_never_returned(client):
    resp = register(client)
    body = resp.get_json()
    assert "password" not in str(body).lower() or "password_hash" not in body["user"]
    assert "password_hash" not in body["user"]
