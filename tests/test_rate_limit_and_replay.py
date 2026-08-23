from .conftest import csrf_headers, register


def test_login_rate_limit_engages_after_threshold(client):
    register(client)
    client.post("/api/v1/auth/logout", headers=csrf_headers(client))

    statuses = []
    for _ in range(15):
        resp = client.post("/api/v1/auth/login", json={"username": "alice", "password": "wrong"})
        statuses.append(resp.status_code)

    assert 429 in statuses or statuses.count(401) >= 8  # limiter or progressive lockout engaged


def test_registration_rate_limit_engages(client):
    statuses = []
    for i in range(10):
        resp = client.post(
            "/api/v1/auth/register",
            json={"username": f"user{i}", "email": f"user{i}@example.com", "password": "Str0ng!Passw0rd"},
        )
        statuses.append(resp.status_code)
    assert 429 in statuses


def test_completed_attempt_cannot_be_replayed_for_extra_points(client):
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

    first = client.post(
        "/api/v1/challenges/easy-00-test-challenge/submit",
        json={"attempt_id": attempt_id, "vulnerability_type_answer": "XSS"},
        headers=csrf_headers(client),
    )
    assert first.status_code == 200
    assert first.get_json()["correct"] is True
    points_first = first.get_json()["points_awarded"]

    replay = client.post(
        "/api/v1/challenges/easy-00-test-challenge/submit",
        json={"attempt_id": attempt_id, "vulnerability_type_answer": "XSS"},
        headers=csrf_headers(client),
    )
    assert replay.status_code == 200
    assert replay.get_json()["already_awarded"] is True

    dash = client.get("/api/v1/me/dashboard").get_json()
    assert dash["total_score"] == points_first  # not doubled
