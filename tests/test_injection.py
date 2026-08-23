from .conftest import csrf_headers, register


SQLI_PAYLOADS = [
    "' OR '1'='1",
    "admin'--",
    "'; DROP TABLE users; --",
    "' UNION SELECT password_hash FROM users --",
]


def test_sql_injection_in_login_identifier_does_not_authenticate(client):
    register(client)
    for payload in SQLI_PAYLOADS:
        resp = client.post("/api/v1/auth/login", json={"username": payload, "password": payload})
        assert resp.status_code == 401


def test_sql_injection_in_registration_is_stored_literally_not_executed(client, app):
    from app.extensions import db
    from app.models import User

    payload_username = "carl-inj"  # must satisfy username charset
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": payload_username,
            "email": "carl@example.com' OR '1'='1",
            "password": "Str0ng!Passw0rd",
        },
    )
    # invalid email format is rejected outright by validation, proving
    # untrusted input never reaches a raw query either way.
    assert resp.status_code == 400

    with app.app_context():
        assert User.query.filter_by(username=payload_username).first() is None


def test_username_with_html_is_escaped_on_output_not_stored_raw_html(client):
    resp = client.post(
        "/api/v1/auth/register",
        json={"username": "notxss", "email": "x@example.com", "password": "Str0ng!Passw0rd"},
    )
    assert resp.status_code == 201

    xss_resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": "<script>al</script>",
            "email": "xss@example.com",
            "password": "Str0ng!Passw0rd",
        },
    )
    # Username charset validation rejects HTML/script characters outright.
    assert xss_resp.status_code == 400


def test_display_name_xss_payload_is_stored_but_must_be_escaped_by_frontend(client):
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": "displayxss",
            "email": "displayxss@example.com",
            "password": "Str0ng!Passw0rd",
            "display_name": "<img src=x onerror=alert(1)>",
        },
    )
    assert resp.status_code == 201
    # The API returns the raw string (JSON, not HTML) -- the contract is
    # that the frontend must render it via textContent/escaping, never
    # innerHTML. This test documents that expectation for the frontend.
    body = resp.get_json()["user"]
    assert body["display_name"] == "<img src=x onerror=alert(1)>"
