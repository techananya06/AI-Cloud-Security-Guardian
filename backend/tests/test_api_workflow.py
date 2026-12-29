"""End-to-end backend API tests: accounts, scans, findings, AI analyst, compliance, remediation, reports."""
from tests.conftest import get_auth_headers


def test_full_cspm_api_workflow(client):
    admin = get_auth_headers(client, "admin@guardian.demo")
    analyst = get_auth_headers(client, "analyst@guardian.demo")

    # Root ARN rejected
    bad_acc = client.post(
        "/api/accounts/connect",
        headers=admin,
        json={"name": "Bad Root", "role_arn": "arn:aws:iam::123456789012:root", "is_demo": False},
    )
    assert bad_acc.status_code == 422

    # Demo account present from seed
    accs = client.get("/api/accounts", headers=admin).json()
    assert len(accs) >= 1
    demo_acc = accs[0]
    assert demo_acc["is_demo"] is True

    # Run a scan
    scan = client.post("/api/scans/start", headers=analyst, json={"account_id": demo_acc["id"]})
    assert scan.status_code == 201, scan.text
    scan_id = scan.json()["id"]
    assert scan.json()["resources_scanned"] >= 10
    assert scan.json()["findings_total"] >= 10

    # Scan results endpoint
    sres = client.get(f"/api/scans/{scan_id}/results", headers=analyst)
    assert sres.status_code == 200
    assert len(sres.json()["findings"]) >= 1

    # Dashboard & Risk reflect real DB records
    dash = client.get("/api/dashboard/summary", headers=admin)
    assert dash.status_code == 200
    assert dash.json()["kpis"]["total_resources"] >= 10
    assert dash.json()["has_demo_data"] is True

    rscore = client.get("/api/risk/score", headers=admin)
    assert rscore.status_code == 200
    assert 0 <= rscore.json()["overall_score"] <= 100

    # Compliance
    comp = client.get("/api/compliance", headers=admin)
    assert comp.status_code == 200
    assert len(comp.json()["summary"]["frameworks"]) == 4

    # Findings filter & detail
    findings = client.get("/api/findings?severity=critical", headers=analyst).json()["items"]
    assert len(findings) >= 1
    finding_id = findings[0]["id"]

    detail = client.get(f"/api/findings/{finding_id}", headers=analyst)
    assert detail.status_code == 200
    assert detail.json()["finding"]["id"] == finding_id

    # AI analysis (deterministic grounded fallback when GEMINI_API_KEY empty)
    ai_res = client.post("/api/ai/analyze", headers=analyst, json={"finding_id": finding_id})
    assert ai_res.status_code == 200, ai_res.text
    assert ai_res.json()["provider"] == "fallback_deterministic"
    assert ai_res.json()["simple_explanation"]

    # AI chat
    chat = client.post("/api/ai/chat", headers=analyst, json={"message": "Which cloud resource is most vulnerable?"})
    assert chat.status_code == 200
    assert "highest-risk" in chat.json()["answer"].lower() or "critical" in chat.json()["answer"].lower()

    # Remediation workflow: dry-run -> approve (Admin only) -> execute & verify
    rem_list = client.get("/api/remediation", headers=analyst).json()
    assert len(rem_list["eligible_findings"]) >= 1
    target_f = rem_list["eligible_findings"][0]["id"]

    dry = client.post("/api/remediation/dry-run", headers=analyst, json={"finding_id": target_f})
    assert dry.status_code == 201, dry.text
    rem_id = dry.json()["id"]

    # Analyst cannot approve
    assert client.post("/api/remediation/approve", headers=analyst, json={"remediation_id": rem_id}).status_code == 403

    # Admin approves and executes
    app_res = client.post("/api/remediation/approve", headers=admin, json={"remediation_id": rem_id, "approval_note": "Approved in test"})
    assert app_res.status_code == 200
    assert app_res.json()["status"] == "approved"

    exec_res = client.post("/api/remediation/execute", headers=admin, json={"remediation_id": rem_id, "confirm_execution": True})
    assert exec_res.status_code == 200, exec_res.text
    assert exec_res.json()["verified_resolved"] is True

    # PDF and CSV report generation & download
    for fmt in ("pdf", "csv"):
        rep = client.post("/api/reports/generate", headers=analyst, json={"report_format": fmt, "title": f"Test {fmt.upper()}"})
        assert rep.status_code == 201, rep.text
        rep_id = rep.json()["id"]
        dl = client.get(f"/api/reports/{rep_id}/download", headers=analyst)
        assert dl.status_code == 200
        assert len(dl.content) > 100
        if fmt == "pdf":
            assert dl.content[:4] == b"%PDF"
        else:
            assert b"Finding ID" in dl.content

    # Extra coverage: AI chat branches, resources, rules, finding status patch, notifications, account lifecycle
    for q in ("Why is my S3 bucket insecure?", "How can I secure my IAM policies?", "What should I fix first?", "Explain my critical security findings."):
        ch = client.post("/api/ai/chat", headers=analyst, json={"message": q})
        assert ch.status_code == 200
    assert client.get("/api/ai/status", headers=analyst).status_code == 200
    assert client.get("/api/ai/history", headers=analyst).status_code == 200
    assert client.get("/api/resources?service=s3", headers=analyst).status_code == 200
    assert client.get("/api/rules", headers=analyst).status_code == 200
    assert client.get("/api/scans", headers=analyst).status_code == 200
    assert client.get("/api/risk/trends", headers=analyst).status_code == 200
    assert client.get("/api/compliance/summary", headers=analyst).status_code == 200
    notifs = client.get("/api/notifications", headers=analyst).json()
    assert "items" in notifs
    if notifs["items"]:
        assert client.patch(f"/api/notifications/{notifs['items'][0]['id']}/read", headers=analyst).status_code == 200

    # Patch finding status and restore
    assert client.patch(f"/api/findings/{finding_id}/status", headers=analyst, json={"status": "in_progress", "note": "Investigating"}).status_code == 200
    assert client.patch(f"/api/findings/{finding_id}/status", headers=analyst, json={"status": "open"}).status_code == 200

    # Connect, validate, and disconnect an extra demo account
    new_acc = client.post("/api/accounts/connect", headers=admin, json={"name": "Temp Demo", "aws_account_id": "888877776666", "is_demo": True, "regions": ["us-east-1"]})
    assert new_acc.status_code == 201
    new_acc_id = new_acc.json()["id"]
    assert client.get(f"/api/accounts/{new_acc_id}", headers=admin).status_code == 200
    assert client.post(f"/api/accounts/{new_acc_id}/validate", headers=admin).status_code == 200
    assert client.delete(f"/api/accounts/{new_acc_id}", headers=admin).status_code == 200

