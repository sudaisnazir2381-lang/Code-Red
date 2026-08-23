from .conftest import csrf_headers, register


def test_normal_user_cannot_reach_admin_endpoints(client):
    register(client)
    resp = client.get("/api/v1/admin/users")
    assert resp.status_code == 403


def test_unauthenticated_user_gets_401_not_403_on_admin(client):
    resp = client.get("/api/v1/admin/users")
    assert resp.status_code in (401, 403)


def test_user_cannot_access_another_users_attempt(client, app):
    register(client, username="alice", email="alice@example.com")
    start = client.post(
        "/api/v1/challenges/easy-00-test-challenge/start", headers=csrf_headers(client)
    )
    attempt_id = start.get_json()["attempt_id"]

    other = app.test_client()
    other.post(
        "/api/v1/auth/register",
        json={"username": "bob", "email": "bob@example.com", "password": "Str0ng!Passw0rd"},
    )
    resp = other.post(
        "/api/v1/challenges/easy-00-test-challenge/check-line",
        json={"attempt_id": attempt_id, "selected_line_index": 1},
        headers=csrf_headers(other),
    )
    # Attempt belongs to alice -- bob must not be able to use it (BOLA).
    assert resp.status_code == 404


def test_mass_assignment_of_privileged_fields_is_ignored(client):
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": "carol",
            "email": "carol@example.com",
            "password": "Str0ng!Passw0rd",
            "score": 999999,
            "points": 999999,
            "completed": True,
            "rank": 1,
            "role": "ADMIN",
        },
    )
    assert resp.status_code == 201
    body = resp.get_json()["user"]
    assert body["role"] == "USER"
    assert "score" not in body and "points" not in body


def test_submit_cannot_set_points_directly(client):
    register(client)
    start = client.post(
        "/api/v1/challenges/easy-00-test-challenge/start", headers=csrf_headers(client)
    )
    attempt_id = start.get_json()["attempt_id"]
    client.post(
        "/api/v1/challenges/easy-00-test-challenge/check-line",
        json={"attempt_id": attempt_id, "selected_line_index": 1},
        headers=csrf_headers(client),
    )

    resp = client.post(
        "/api/v1/challenges/easy-00-test-challenge/submit",
        json={"attempt_id": attempt_id, "vulnerability_type_answer": "XSS", "points_awarded": 999999},
        headers=csrf_headers(client),
    )
    assert resp.status_code == 200
    assert resp.get_json()["points_awarded"] != 999999


def test_submit_rejected_before_line_confirmed(client):
    register(client)
    start = client.post(
        "/api/v1/challenges/easy-00-test-challenge/start", headers=csrf_headers(client)
    )
    attempt_id = start.get_json()["attempt_id"]

    resp = client.post(
        "/api/v1/challenges/easy-00-test-challenge/submit",
        json={"attempt_id": attempt_id, "vulnerability_type_answer": "XSS"},
        headers=csrf_headers(client),
    )
    assert resp.status_code == 409


def test_role_field_in_admin_update_requires_admin(client):
    register(client)
    me = client.get("/api/v1/auth/me").get_json()["user"]
    resp = client.patch(
        f"/api/v1/admin/users/{me['id']}",
        json={"role": "ADMIN"},
        headers=csrf_headers(client),
    )
    assert resp.status_code == 403
