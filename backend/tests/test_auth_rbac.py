"""Authentication, RBAC, password reset, and tenant isolation tests."""
from tests.conftest import get_auth_headers


def test_health_endpoint(client):
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "healthy"
    assert body["database"] == "connected"


def test_register_login_logout_profile(client):
    reg = client.post(
        "/api/auth/register",
        json={
            "email": "tenant2@acme.io",
            "password": "StrongPassword123",
            "full_name": "Tenant Two Admin",
            "organization_name": "Tenant Two Corp",
        },
    )
    assert reg.status_code == 201, reg.text
    data = reg.json()
    token = data["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Duplicate email rejected
    dup = client.post(
        "/api/auth/register",
        json={
            "email": "tenant2@acme.io",
            "password": "StrongPassword123",
            "full_name": "Duplicate User",
            "organization_name": "Other Corp",
        },
    )
    assert dup.status_code == 409

    # /me returns profile
    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["email"] == "tenant2@acme.io"
    assert me.json()["role"] == "admin"

    # Update profile
    upd = client.patch("/api/auth/me", headers=headers, json={"full_name": "Tenant Two Updated"})
    assert upd.status_code == 200
    assert upd.json()["full_name"] == "Tenant Two Updated"

    # Organization isolation: Tenant 2 must NOT see Tenant 1's demo account or findings
    accs = client.get("/api/accounts", headers=headers)
    assert accs.status_code == 200
    assert len(accs.json()) == 0
    fnds = client.get("/api/findings", headers=headers)
    assert fnds.status_code == 200
    assert fnds.json()["total"] == 0

    # Logout revokes JWT
    out = client.post("/api/auth/logout", headers=headers)
    assert out.status_code == 200
    after = client.get("/api/auth/me", headers=headers)
    assert after.status_code == 401


def test_rbac_enforcement(client):
    viewer_headers = get_auth_headers(client, "viewer@guardian.demo")
    admin_headers = get_auth_headers(client, "admin@guardian.demo")

    # Viewer can read findings & dashboard
    assert client.get("/api/findings", headers=viewer_headers).status_code == 200
    assert client.get("/api/dashboard/summary", headers=viewer_headers).status_code == 200

    # Viewer cannot connect accounts, list org users, or view audit logs
    assert client.post("/api/accounts/connect", headers=viewer_headers, json={"name": "Nope", "is_demo": True}).status_code == 403
    assert client.get("/api/auth/users", headers=viewer_headers).status_code == 403
    assert client.get("/api/audit-logs", headers=viewer_headers).status_code == 403

    # Admin can list users & audit logs
    assert client.get("/api/auth/users", headers=admin_headers).status_code == 200
    assert client.get("/api/audit-logs", headers=admin_headers).status_code == 200


def test_forgot_and_reset_password(client):
    fp = client.post("/api/auth/forgot-password", json={"email": "analyst@guardian.demo"})
    assert fp.status_code == 200
    reset_tok = fp.json().get("dev_reset_token")
    assert reset_tok

    rp = client.post("/api/auth/reset-password", json={"token": reset_tok, "new_password": "NewPassword456"})
    assert rp.status_code == 200

    # Restore original password for other tests
    new_hdr = get_auth_headers(client, "analyst@guardian.demo", "NewPassword456")
    client.patch(
        "/api/auth/me",
        headers=new_hdr,
        json={"current_password": "NewPassword456", "new_password": "Guardian123!"},
    )
    assert client.post("/api/auth/login", json={"email": "analyst@guardian.demo", "password": "Guardian123!"}).status_code == 200
