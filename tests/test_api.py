from fastapi.testclient import TestClient

from app import auth
from app.main import app


ORIGIN = "https://127.0.0.1"
HEADERS = {"Origin": ORIGIN}


def test_totp_matches_rfc6238_sha1_reference():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert auth.totp_code(secret, at=59) == "287082"
    assert auth.verify_totp(secret, "287082", at=59)
    assert not auth.verify_totp(secret, "287083", at=59)


def test_health_dashboard_authentication_and_security_controls():
    with TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 12345)) as client:
        assert client.get("/auth/status").json() == {"setup_required": True, "authenticated": False}
        assert client.get("/api/overview").status_code == 401
        assert client.get("/health").status_code == 401
        assert client.get("/docs").status_code == 404
        assert client.get("/redoc").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        assert "مرکز فرماندهی" in client.get("/").text

        password = "long-test-password-2026"
        setup = client.post("/auth/setup", headers=HEADERS, json={"username": "owner", "password": password})
        assert setup.status_code == 200
        secret = setup.json()["secret"]
        assert setup.json()["requires_confirmation"] is True

        enrolled = client.post("/auth/setup/confirm", headers=HEADERS, json={"code": auth.totp_code(secret)})
        assert enrolled.status_code == 200
        recovery = enrolled.json()["recovery_codes"]
        assert len(recovery) == 10
        assert len(set(recovery)) == 10

        denied = client.get("/api/projects")
        assert denied.status_code == 401
        login = client.post("/auth/login", headers=HEADERS, json={
            "username": "owner", "password": password, "code": auth.totp_code(secret),
        })
        assert login.status_code == 200
        assert "httponly" in login.headers["set-cookie"].lower()
        assert "secure" in login.headers["set-cookie"].lower()
        assert "samesite=strict" in login.headers["set-cookie"].lower()
        assert client.get("/auth/status").json()["authenticated"] is True
        assert client.get("/health").status_code == 200
        assert client.get("/api/overview").status_code == 200
        assert client.post("/api/projects", json={"name": "blocked cross-origin"}).status_code == 403
        assert client.post("/api/projects", headers=HEADERS, json={"name": "local authenticated project"}).status_code == 200

        sessions = client.get("/auth/sessions").json()
        assert len(sessions) == 1 and sessions[0]["current"] is True
        revoked = client.post(f"/auth/sessions/{sessions[0]['id']}/revoke", headers=HEADERS)
        assert revoked.status_code == 200
        assert client.get("/api/overview").status_code == 401

        recovery_login = client.post("/auth/login", headers=HEADERS, json={
            "username": "owner", "password": password, "code": recovery[0],
        })
        assert recovery_login.status_code == 200
        assert client.get("/api/security/events").status_code == 200
        rotated = client.post("/auth/recovery-codes", headers=HEADERS, json={
            "password": password, "code": auth.totp_code(secret),
        })
        assert rotated.status_code == 200
        assert len(rotated.json()["recovery_codes"]) == 10
        assert client.post("/auth/logout", headers=HEADERS).status_code == 200

        reused = client.post("/auth/login", headers=HEADERS, json={
            "username": "owner", "password": password, "code": recovery[0],
        })
        assert reused.status_code == 401

        with TestClient(app, base_url=ORIGIN, client=("127.0.0.2", 12347)) as limiter:
            for n in range(5):
                failed = limiter.post("/auth/login", headers=HEADERS, json={
                    "username": f"wrong{n}", "password": "wrong", "code": "000000",
                })
                assert failed.status_code == 401
            limited = limiter.post("/auth/login", headers=HEADERS, json={
                "username": "another-user", "password": "wrong", "code": "000000",
            })
            assert limited.status_code == 429


def test_rejects_cross_origin_state_changes():
    with TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 12346)) as client:
        response = client.post("/auth/login", json={"username": "owner", "password": "bad", "code": "000000"})
        assert response.status_code == 403
