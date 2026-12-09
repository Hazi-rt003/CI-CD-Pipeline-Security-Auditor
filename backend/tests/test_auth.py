from datetime import timedelta

import jwt
import pytest

from app.auth.security import ACCESS, create_token
from app.core import config
from app.database import models
from app.database.session import SessionLocal
from tests.test_scan_api import (
    TEST_PASSWORD, VULNERABLE_REPOSITORY, anonymous_client, client,  # noqa: F401
    create_user, log_in,
)

PASSWORD = "a-long-enough-password"


def register(client, email="Bob@Example.com", password=PASSWORD):
    return client.post(
        "/api/auth/register", json={"email": email, "password": password}
    )


def login(client, email="bob@example.com", password=PASSWORD, **extra):
    return client.post(
        "/api/auth/login", data={"username": email, "password": password, **extra}
    )


def test_register_and_log_in(anonymous_client):
    client = anonymous_client

    response = register(client)
    assert response.status_code == 201
    assert response.json()["email"] == "bob@example.com"  # stored lowercase

    with SessionLocal() as db:
        user = db.query(models.User).one()
        assert user.email == "bob@example.com"
        assert user.password_hash.startswith("$argon2id$")
        assert PASSWORD not in user.password_hash

    response = login(client, email="BOB@example.com")
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == config.ACCESS_TOKEN_MINUTES * 60

    me = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {body['access_token']}"},
    ).json()
    assert me["email"] == "bob@example.com"


def test_register_rejects_an_email_already_in_use(anonymous_client):
    create_user("bob@example.com", PASSWORD)

    response = register(anonymous_client, email="BOB@example.com",
                        password="another-password-123")

    assert response.status_code == 409
    # The existing account's password is unchanged.
    assert login(anonymous_client).status_code == 200


def test_remember_me_gives_a_longer_session(anonymous_client):
    create_user("bob@example.com", PASSWORD)

    short = login(anonymous_client).json()["expires_in"]
    long = login(anonymous_client, remember_me="true").json()["expires_in"]

    assert short == config.ACCESS_TOKEN_MINUTES * 60
    assert long == config.REMEMBER_ME_DAYS * 24 * 3600


def test_login_error_does_not_reveal_registered_emails(anonymous_client):
    create_user("bob@example.com", PASSWORD)

    wrong_password = login(anonymous_client, password="wrong-password-123")
    unknown_email = login(anonymous_client, email="nobody@example.com")
    not_an_email = login(anonymous_client, email="nobody")

    for response in (wrong_password, unknown_email, not_an_email):
        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid email or password."}


@pytest.mark.parametrize("payload", [
    {"email": "not-an-email", "password": PASSWORD},
    {"email": "bob@example.com", "password": "short"},
    {"email": "bob@example.com", "password": "x" * 129},
])
def test_register_validation(anonymous_client, payload):
    assert anonymous_client.post(
        "/api/auth/register", json=payload
    ).status_code == 422


def test_scan_routes_require_login(anonymous_client):
    for method, url in [
        ("post", "/api/scans"), ("get", "/api/scans"), ("get", "/api/scans/1"),
        ("get", "/api/scans/1/findings"), ("get", "/api/scans/1/report"),
        ("post", "/api/scans/1/report-link"), ("get", "/api/repositories"),
        ("get", "/api/auth/me"),
    ]:
        response = getattr(anonymous_client, method)(url)
        assert response.status_code == 401, url


def test_bad_tokens_are_rejected(anonymous_client):
    user_id = create_user("bob@example.com", PASSWORD)

    expired = create_token(user_id, ACCESS, timedelta(seconds=-1))
    forged = jwt.encode(
        {"sub": str(user_id), "type": ACCESS, "exp": 9999999999},
        "some-other-key-that-is-at-least-32-bytes", algorithm="HS256",
    )
    unsigned = jwt.encode(
        {"sub": str(user_id), "type": ACCESS, "exp": 9999999999},
        None, algorithm="none",
    )

    for token in (expired, forged, unsigned, "not-a-jwt"):
        response = anonymous_client.get(
            "/api/auth/me", headers={"Authorization": f"Bearer {token}"}
        )
        assert response.status_code == 401


def test_users_only_see_their_own_scans(client):
    scan_id = client.post(
        "/api/scans", json={"repository_url": VULNERABLE_REPOSITORY}
    ).json()["id"]

    create_user("mallory@example.com")
    log_in(client, "mallory@example.com")

    # Another user's scan looks exactly like one that does not exist.
    for url in (
        f"/api/scans/{scan_id}", f"/api/scans/{scan_id}/findings",
        f"/api/scans/{scan_id}/report",
    ):
        assert client.get(url).status_code == 404
    assert client.post(f"/api/scans/{scan_id}/report-link").status_code == 404
    assert client.get("/api/scans").json() == []
    assert client.get("/api/repositories").json() == []

    # Mallory can scan the same repository; it is a separate scan.
    response = client.post(
        "/api/scans", json={"repository_url": VULNERABLE_REPOSITORY}
    )
    assert response.status_code == 202
    assert [s["id"] for s in client.get("/api/scans").json()] == [response.json()["id"]]


def test_report_link_token(client):
    scan_id = client.post(
        "/api/scans", json={"repository_url": VULNERABLE_REPOSITORY}
    ).json()["id"]
    token = client.post(f"/api/scans/{scan_id}/report-link").json()["token"]
    del client.headers["Authorization"]

    report = client.get(
        f"/api/scans/{scan_id}/report", params={"token": token, "download": "false"}
    )
    assert report.status_code == 200
    assert report.headers["cache-control"] == "no-store"

    # Only valid for that scan, and not usable as a login token.
    assert client.get(
        f"/api/scans/{scan_id + 1}/report", params={"token": token}
    ).status_code == 401
    assert client.get(
        "/api/auth/me", headers={"Authorization": f"Bearer {token}"}
    ).status_code == 401


def test_login_is_rate_limited(anonymous_client):
    limit = int(config.LOGIN_RATE_LIMIT.split("/")[0])

    codes = [
        login(anonymous_client, password="wrong-password-123").status_code
        for _ in range(limit + 1)
    ]

    assert codes[:limit] == [401] * limit
    assert codes[-1] == 429
