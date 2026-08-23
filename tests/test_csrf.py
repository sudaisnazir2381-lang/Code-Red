from .conftest import csrf_headers, register


def _start_attempt(client, headers):
    return client.post("/api/v1/challenges/easy-00-test-challenge/start", headers=headers)


def test_valid_token_succeeds(client):
    register(client)
    resp = _start_attempt(client, csrf_headers(client))
    assert resp.status_code == 201


def test_missing_token_is_rejected(client):
    register(client)
    resp = _start_attempt(client, {})
    assert resp.status_code == 403


def test_invalid_token_is_rejected(client):
    register(client)
    resp = _start_attempt(client, {"X-CSRF-Token": "not-a-real-token"})
    assert resp.status_code == 403


def test_another_sessions_token_is_rejected(client, app):
    register(client)

    # A second, independent session/client (simulating another browser).
    other = app.test_client()
    other.post(
        "/api/v1/auth/register",
        json={"username": "mallory", "email": "mallory@example.com", "password": "Str0ng!Passw0rd"},
    )
    stolen_token = other.get_cookie("cr_csrf").value

    resp = _start_attempt(client, {"X-CSRF-Token": stolen_token})
    assert resp.status_code == 403


def test_get_cannot_change_state(client):
    register(client)
    # There is no GET route that mutates state; verify the read-only
    # dashboard endpoint really is read-only by checking it never accepts
    # a body that would move points/rank (values are ignored, not just
    # "not present" -- this documents the contract).
    resp = client.get("/api/v1/me/dashboard?total_score=999999")
    assert resp.status_code == 200
    assert resp.get_json()["total_score"] == 0


def test_csrf_token_not_leaked_in_error_body(client):
    register(client)
    resp = _start_attempt(client, {"X-CSRF-Token": "garbage"})
    assert "csrf_secret" not in str(resp.get_json())
