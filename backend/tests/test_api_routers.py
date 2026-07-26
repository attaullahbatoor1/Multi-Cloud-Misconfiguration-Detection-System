"""Integration tests for FastAPI API routers.

Uses httpx AsyncClient to test real HTTP endpoints against the FastAPI app.
Database-dependent tests are skipped if MongoDB is not reachable.
"""

import pytest
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.services import remediation_service


# ── Health Endpoints ─────────────────────────────────────────────────

class TestHealthEndpoints:
    async def test_root_health(self, client):
        resp = await client.get("/")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "running"
        assert data["service"] == "Multi-Cloud MDS API"

    async def test_health_check(self, client):
        resp = await client.get("/health")
        # 200 if DB connected, 503 if not — both are valid responses
        assert resp.status_code in (200, 503)


# ── Auth Guard ───────────────────────────────────────────────────────

class TestAuthGuard:
    async def test_findings_requires_auth(self, anon_client):
        resp = await anon_client.get("/api/v1/findings/")
        assert resp.status_code in (401, 403)

    async def test_scans_requires_auth(self, anon_client):
        resp = await anon_client.get("/api/v1/scans/")
        assert resp.status_code in (401, 403)


# ── Findings Router ──────────────────────────────────────────────────

class TestFindingsRouter:
    async def test_get_findings_empty(self, client):
        resp = await client.get("/api/v1/findings/")
        assert resp.status_code == 200
        data = resp.json()
        assert "findings" in data
        assert isinstance(data["findings"], list)

    async def test_get_findings_with_filters(self, client):
        resp = await client.get(
            "/api/v1/findings/",
            params={"severity": "HIGH", "provider": "AWS", "skip": 0, "limit": 10},
        )
        assert resp.status_code == 200

    async def test_get_finding_not_found(self, client):
        resp = await client.get("/api/v1/findings/nonexistent-id")
        assert resp.status_code == 404

    async def test_update_finding_not_found(self, client):
        resp = await client.patch(
            "/api/v1/findings/nonexistent-id",
            json={"status": "ACK"},
        )
        assert resp.status_code == 404

    async def test_update_finding_invalid_status(self, client):
        resp = await client.patch(
            "/api/v1/findings/some-id",
            json={"status": "INVALID_STATUS"},
        )
        assert resp.status_code == 422

    async def test_remediate_finding_permission_precondition(self, client, monkeypatch):
        async def _raise_precondition(*args, **kwargs):
            raise remediation_service.RemediationPreconditionError("Azure permission missing")

        monkeypatch.setattr(remediation_service, "remediate_finding", _raise_precondition)

        resp = await client.post("/api/v1/findings/finding-1/remediate")
        assert resp.status_code == 409
        assert resp.json()["detail"] == "Azure permission missing"


# ── Scans Router ─────────────────────────────────────────────────────

class TestScansRouter:
    async def test_list_scans(self, client):
        resp = await client.get("/api/v1/scans/")
        assert resp.status_code == 200
        data = resp.json()
        assert "scans" in data
        assert "total" in data

    async def test_list_scans_pagination(self, client):
        resp = await client.get("/api/v1/scans/", params={"skip": 0, "limit": 5})
        assert resp.status_code == 200

    async def test_get_scan_not_found(self, client):
        resp = await client.get("/api/v1/scans/nonexistent-scan-id")
        assert resp.status_code == 404

    async def test_delete_scan_not_found(self, client):
        resp = await client.delete("/api/v1/scans/nonexistent-scan-id")
        assert resp.status_code == 404

    async def test_trigger_scan_valid(self, client, sample_scan_config):
        resp = await client.post("/api/v1/scans/", json=sample_scan_config)
        assert resp.status_code == 200
        data = resp.json()
        assert "scan_id" in data

    async def test_trigger_scan_invalid_body(self, client):
        resp = await client.post("/api/v1/scans/", json={})
        assert resp.status_code == 422


# ── Accounts Router ──────────────────────────────────────────────────

class TestAccountsRouter:
    async def test_list_accounts(self, client):
        resp = await client.get("/api/v1/accounts/")
        assert resp.status_code == 200
        data = resp.json()
        assert "accounts" in data

    async def test_list_accounts_pagination(self, client):
        resp = await client.get("/api/v1/accounts/", params={"skip": 0, "limit": 5})
        assert resp.status_code == 200

    async def test_validate_nonexistent_account(self, client):
        resp = await client.post("/api/v1/accounts/nonexistent-id/validate")
        assert resp.status_code == 404

    async def test_delete_nonexistent_account(self, client):
        resp = await client.delete("/api/v1/accounts/nonexistent-id")
        assert resp.status_code == 404

    async def test_add_account_invalid_body(self, client):
        resp = await client.post("/api/v1/accounts/", json={})
        assert resp.status_code == 422


# ── Audit Router ─────────────────────────────────────────────────────

class TestAuditRouter:
    async def test_list_audit_logs(self, client):
        resp = await client.get("/api/v1/audit/")
        assert resp.status_code == 200

    async def test_list_audit_logs_with_filter(self, client):
        resp = await client.get("/api/v1/audit/", params={"action": "SCAN_STARTED"})
        assert resp.status_code == 200


# ── Dashboard Router ─────────────────────────────────────────────────

class TestDashboardRouter:
    async def test_dashboard_no_scan_id(self, client):
        resp = await client.get("/api/v1/dashboard/")
        assert resp.status_code == 200


# ── Reports Router ───────────────────────────────────────────────────

class TestReportsRouter:
    async def test_report_no_scan_id(self, client):
        resp = await client.get("/api/v1/reports/")
        # Should return 400 or 422 if scan_id is missing, or empty report
        assert resp.status_code in (200, 400, 422)

    async def test_csv_export_no_scan_id(self, client):
        resp = await client.get("/api/v1/reports/export")
        assert resp.status_code in (200, 400, 422)
