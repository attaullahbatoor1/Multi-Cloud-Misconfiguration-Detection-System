import pytest

from app.connectors import aws_connector
from app.schemas.finding import FindingStatus
from app.services import finding_service, remediation_service


class FakeCollection:
    def __init__(self, records=None):
        self.updated = []
        self.records = records or []

    async def find_one(self, query, *args, **kwargs):
        if "$or" in query:
            for record in self.records:
                if any(
                    all(record.get(k) == v for k, v in clause.items())
                    for clause in query["$or"]
                ) and record.get("user_id") == query.get("user_id"):
                    return record
            return None

        for record in self.records:
            if all(record.get(k) == v for k, v in query.items()):
                return record
        return None

    async def update_one(self, query, update):
        self.updated.append((query, update))
        class Result:
            matched_count = 1
        return Result()


class FakeDB:
    def __init__(self):
        self.findings = FakeCollection()
        self.cloud_accounts = FakeCollection([
            {
                "account_id": "demo-account",
                "user_id": "user-1",
                "provider": "AWS",
                "region": "us-east-1",
                "encrypted_credentials": {
                    "access_key_id": "key",
                    "secret_access_key": "secret",
                },
            },
            {
                "account_id": "/subscriptions/test/resourceGroups/rg-test/providers/Microsoft.Storage/storageAccounts/storagetest",
                "user_id": "user-1",
                "provider": "AZURE",
                "encrypted_credentials": {
                    "tenant_id": "tenant",
                    "client_id": "client",
                    "client_secret": "secret",
                    "subscription_id": "sub",
                },
            },
        ])
        self.scan_sessions = FakeCollection([
            {
                "scan_id": "scan-1",
                "user_id": "user-1",
            }
        ])
        self.audit_logs = FakeCollection()

    def __getitem__(self, key):
        if key == "findings":
            return self.findings
        if key == "cloud_accounts":
            return self.cloud_accounts
        if key == "scan_sessions":
            return self.scan_sessions
        if key == "audit_logs":
            return self.audit_logs
        raise KeyError(key)


class FakeAWSConnector:
    def __init__(self, *args, **kwargs):
        self.args = args
        self.kwargs = kwargs

    def _is_root_caller(self):
        return True

    def remediate_s3_public_access(self, bucket_name):
        return {
            "success": True,
            "verified": True,
            "bucket_name": bucket_name,
            "details": {"public_access_block": True, "acl_private": True},
        }

    def remediate_iam_root_access_keys(self):
        return {
            "success": True,
            "verified": True,
            "message": "Root access keys removed",
        }

    def remediate_iam_root_mfa(self):
        return {
            "success": True,
            "verified": True,
            "message": "Root account MFA enabled",
        }

    def fetch_iam_summary(self):
        return [{"root_access_keys_present": 0, "account_mfa_enabled": 1}]

    def remediate_security_group_rules(self, group_id, region=None):
        return {
            "success": True,
            "verified": True,
            "group_id": group_id,
            "region": region,
        }


class FakeAWSVerifierConnector(FakeAWSConnector):
    def remediate_s3_public_access(self, bucket_name):
        return {
            "success": True,
            "verified": False,
            "message": "Remediation request accepted",
        }

    def fetch_s3_buckets(self):
        return [{
            "bucket_name": "demo-bucket",
            "public_access_block": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
            "acl_grants": [],
            "region": "us-east-1",
        }]


class FakeAzureConnector:
    def __init__(self, *args, **kwargs):
        self.args = args
        self.kwargs = kwargs

    def remediate_storage_account_public_access(self, account_name, resource_group_name):
        return {
            "success": True,
            "verified": True,
            "account_name": account_name,
            "resource_group_name": resource_group_name,
            "details": {"public_blob_access_disabled": True, "https_only": True, "tls_version": "TLS1_2"},
        }

    def remediate_nsg_internet_rules(self, nsg_name, resource_group_name=None):
        return {
            "success": True,
            "verified": True,
            "nsg_name": nsg_name,
            "resource_group_name": resource_group_name,
        }

    def remediate_storage_soft_delete(self, account_name, resource_group_name=None, retention_days=7):
        return {"success": True, "verified": True, "message": "Blob soft delete enabled"}

    def remediate_storage_versioning(self, account_name, resource_group_name=None):
        return {"success": True, "verified": True, "message": "Blob versioning enabled"}

    def remediate_storage_network_firewall(self, account_name, resource_group_name=None):
        return {"success": True, "verified": True, "message": "Storage firewall restricted"}

    def remediate_role_assignment(self, role_assignment_id, bootstrap_app_id=None, bootstrap_object_id=None, resource_group_name=None):
        return {"success": True, "verified": True, "message": "Role assignment removed"}

    def discover_remediation_bootstrap_object_id(self, client_id=None):
        return "backup-admin"

    def remediate_sql_public_network_access(self, server_name, resource_group_name=None):
        return {"success": True, "verified": True, "message": "SQL public access disabled"}

    def remediate_sql_firewall_rules(self, server_name, resource_group_name, start_ip, end_ip):
        return {"success": True, "verified": True, "message": "SQL firewall rules removed"}

    def remediate_sql_tde(self, server_name, database_name, resource_group_name=None):
        return {"success": True, "verified": True, "message": "TDE enabled"}

    def remediate_managed_disk_network_access(self, disk_name, resource_group_name=None):
        return {"success": True, "verified": True, "message": "Disk network access restricted"}


class FakeAzureConnectorPermissionDenied(FakeAzureConnector):
    def remediate_storage_account_public_access(self, account_name, resource_group_name):
        raise RuntimeError(
            "AuthorizationFailed: The client '00000000-0000-0000-0000-000000000000' with object id "
            "'00000000-0000-0000-0000-000000000001' does not have authorization to perform action "
            f"'Microsoft.Storage/storageAccounts/write' over scope subscriptions/sub/resourceGroups/{resource_group_name}/"
            f"providers/Microsoft.Storage/storageAccounts/{account_name}"
        )


class FakeAzureConnectorNsgPermissionDenied(FakeAzureConnector):
    def remediate_nsg_internet_rules(self, nsg_name, resource_group_name=None):
        raise RuntimeError(
            "AuthorizationFailed: The client '00000000-0000-0000-0000-000000000000' with object id "
            "'00000000-0000-0000-0000-000000000001' does not have authorization to perform action "
            f"'Microsoft.Network/networkSecurityGroups/write' over scope subscriptions/sub/resourceGroups/{resource_group_name}/"
            f"providers/Microsoft.Network/networkSecurityGroups/{nsg_name}"
        )


@pytest.mark.asyncio
async def test_supported_remediation_allowed(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-1",
        "scan_id": "scan-1",
        "rule_id": "AWS-S3-001",
        "resource_id": "arn:aws:s3:::demo-bucket",
        "resource_name": "demo-bucket",
        "provider": "AWS",
        "category": "STORAGE",
        "severity": "HIGH",
        "status": "OPEN",
        "account_id": "demo-account",
    }

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AWSConnector", FakeAWSConnector)

    result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"
    assert result["rule_id"] == "AWS-S3-001"


@pytest.mark.asyncio
async def test_iam_user_misconfigurations_supported(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-iam-user",
        "scan_id": "scan-1",
        "rule_id": "AWS-IAM-003",
        "resource_id": "arn:aws:iam::123456789012:user/iam-misconfig-lab",
        "resource_name": "iam-misconfig-lab",
        "provider": "AWS",
        "category": "IAM",
        "severity": "HIGH",
        "status": "OPEN",
        "account_id": "demo-account",
    }

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AWSConnector", FakeAWSConnector)

    result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"
    assert result["rule_id"] == "AWS-IAM-003"


@pytest.mark.asyncio
async def test_azure_storage_permission_denied_returns_specific_role_guidance(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-azure-storage",
        "scan_id": "scan-1",
        "rule_id": "AZ-STOR-001",
        "resource_id": "/subscriptions/sub/resourceGroups/rg-fyp-demo/providers/Microsoft.Storage/storageAccounts/azuretesting",
        "resource_name": "azuretesting",
        "provider": "AZURE",
        "category": "STORAGE",
        "severity": "HIGH",
        "status": "OPEN",
        "account_id": "sub",
    }

    fake_db.cloud_accounts.records = [{
        "account_id": "azure-account",
        "provider_account_id": "sub",
        "user_id": "user-1",
        "provider": "AZURE",
        "encrypted_credentials": {
            "tenant_id": "tenant",
            "client_id": "client",
            "client_secret": "secret",
            "subscription_id": "sub",
        },
    }]

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AzureConnector", FakeAzureConnectorPermissionDenied)

    with pytest.raises(remediation_service.RemediationPreconditionError) as exc_info:
      await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    message = str(exc_info.value)
    assert "Microsoft.Storage/storageAccounts/write" in message
    assert "Storage Account Contributor" in message
    assert "rg-fyp-demo" in message
    assert "az role assignment create" in message
    assert "--assignee client" in message

    # Permission precondition errors should not force finding status to FAILED.
    status_updates = [
        update for update in fake_db.findings.updated
        if update[1].get("$set", {}).get("status") == "FAILED"
    ]
    assert status_updates == []


@pytest.mark.asyncio
async def test_remediation_accepts_mongo_document_id(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "_id": "mongo-doc-id",
        "scan_id": "scan-1",
        "rule_id": "AWS-S3-001",
        "resource_id": "arn:aws:s3:::demo-bucket",
        "resource_name": "demo-bucket",
        "provider": "AWS",
        "category": "STORAGE",
        "severity": "HIGH",
        "status": "OPEN",
        "account_id": "demo-account",
    }
    fake_db.findings.records = [finding]

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AWSConnector", FakeAWSConnector)

    result = await remediation_service.remediate_finding("mongo-doc-id", "user-1")

    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"
    assert fake_db.findings.updated[0][0]["$or"][0] == {"finding_id": "mongo-doc-id"}
    assert fake_db.findings.updated[0][0]["$or"][1] == {"_id": "mongo-doc-id"}


@pytest.mark.asyncio
async def test_remediation_finds_account_by_provider_account_id(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-2",
        "scan_id": "scan-1",
        "rule_id": "AWS-S3-001",
        "resource_id": "arn:aws:s3:::demo-bucket",
        "resource_name": "demo-bucket",
        "provider": "AWS",
        "category": "STORAGE",
        "severity": "HIGH",
        "status": "OPEN",
        "account_id": "123456789012",
    }

    fake_db.cloud_accounts.records = [{
        "account_id": "demo-account",
        "provider_account_id": "123456789012",
        "user_id": "user-1",
        "provider": "AWS",
        "region": "us-east-1",
        "encrypted_credentials": {
            "access_key_id": "key",
            "secret_access_key": "secret",
        },
    }]

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AWSConnector", FakeAWSConnector)

    result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"


@pytest.mark.asyncio
async def test_remediation_falls_back_to_single_matching_account(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-3",
        "scan_id": "scan-1",
        "rule_id": "AWS-S3-001",
        "resource_id": "arn:aws:s3:::demo-bucket",
        "resource_name": "demo-bucket",
        "provider": "AWS",
        "category": "STORAGE",
        "severity": "HIGH",
        "status": "OPEN",
        "account_id": "123456789012",
    }

    fake_db.cloud_accounts.records = [{
        "account_id": "demo-account",
        "user_id": "user-1",
        "provider": "AWS",
        "region": "us-east-1",
        "encrypted_credentials": {
            "access_key_id": "key",
            "secret_access_key": "secret",
        },
    }]

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AWSConnector", FakeAWSConnector)

    result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"


@pytest.mark.asyncio
async def test_resolved_finding_cannot_be_moved_back_to_open(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-5",
        "status": "RESOLVED",
    }
    fake_db.findings.records = [finding]

    monkeypatch.setattr(finding_service, "get_db", lambda: fake_db)

    async def fake_assert_finding_owned(db, finding_id, user_id):
        return finding

    monkeypatch.setattr(finding_service, "assert_finding_owned", fake_assert_finding_owned)

    result = await finding_service.update_finding_status("finding-5", FindingStatus.OPEN, "user-1")

    assert result["message"] == "Updated"
    assert finding["status"] == "RESOLVED"
    assert fake_db.findings.updated == []


@pytest.mark.asyncio
async def test_iam_remediation_is_supported(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-6",
        "scan_id": "scan-1",
        "rule_id": "AWS-IAM-001",
        "resource_id": "arn:aws:iam::root",
        "resource_name": "Root Account",
        "provider": "AWS",
        "category": "IAM",
        "severity": "CRITICAL",
        "status": "OPEN",
        "account_id": "demo-account",
    }

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AWSConnector", FakeAWSConnector)

    result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"


def test_aws_connector_remediates_root_keys_by_listing_current_user(monkeypatch):
    class FakeIAMClient:
        def __init__(self):
            self.deleted = []
            self.access_keys = [{"AccessKeyId": "AKIA-TEST"}]

        def get_account_summary(self):
            return {"SummaryMap": {"AccountAccessKeysPresent": 1 if self.access_keys else 0}}

        def get_user(self):
            return {"User": {"UserName": "123456789012"}}

        def list_access_keys(self, UserName=None):
            if UserName in (None, "123456789012", "root"):
                return {"AccessKeyMetadata": [{"AccessKeyId": key["AccessKeyId"]} for key in self.access_keys]}
            return {"AccessKeyMetadata": []}

        def delete_access_key(self, UserName=None, AccessKeyId=None):
            self.deleted.append((UserName, AccessKeyId))
            self.access_keys = [key for key in self.access_keys if key["AccessKeyId"] != AccessKeyId]

    class FakeSTSClient:
        def get_caller_identity(self):
            return {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:root"}

    class FakeSession:
        def __init__(self, *args, **kwargs):
            self._iam = fake_iam
            self._sts = FakeSTSClient()

        def client(self, service_name, config=None):
            if service_name == "iam":
                return self._iam
            if service_name == "sts":
                return self._sts
            raise ValueError(service_name)

    fake_iam = FakeIAMClient()
    monkeypatch.setattr(aws_connector.boto3, "Session", lambda **kwargs: FakeSession())

    connector = aws_connector.AWSConnector(access_key_id="a", secret_access_key="b", region="us-east-1")
    result = connector.remediate_iam_root_access_keys()

    assert result["success"] is True
    assert result["verified"] is True
    assert fake_iam.deleted == [("123456789012", "AKIA-TEST")]


def test_aws_connector_enables_root_mfa(monkeypatch):
    class FakeIAMClient:
        def __init__(self):
            self.mfa_enabled = 0
            self.enabled_devices = []

        def get_account_summary(self):
            return {"SummaryMap": {"AccountMFAEnabled": self.mfa_enabled}}

        def get_user(self):
            return {"User": {"UserName": "123456789012"}}

        def create_virtual_mfa_device(self, VirtualMFADeviceName):
            return {
                "VirtualMFADevice": {
                    "SerialNumber": f"arn:aws:iam::123456789012:mfa/{VirtualMFADeviceName}",
                    "Base32StringSeed": b"JBSWY3DPEHPK3PXP",
                }
            }

        def enable_mfa_device(self, UserName, SerialNumber, AuthenticationCode1, AuthenticationCode2):
            self.enabled_devices.append((UserName, SerialNumber, AuthenticationCode1, AuthenticationCode2))
            self.mfa_enabled = 1

        def delete_virtual_mfa_device(self, SerialNumber):
            pass

    class FakeSTSClient:
        def get_caller_identity(self):
            return {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:root"}

    class FakeSession:
        def __init__(self, *args, **kwargs):
            self._iam = fake_iam
            self._sts = FakeSTSClient()

        def client(self, service_name, config=None):
            if service_name == "iam":
                return self._iam
            if service_name == "sts":
                return self._sts
            raise ValueError(service_name)

    fake_iam = FakeIAMClient()
    monkeypatch.setattr(aws_connector.boto3, "Session", lambda **kwargs: FakeSession())
    monkeypatch.setattr(aws_connector.time, "sleep", lambda *_args, **_kwargs: None)

    class FakeTOTP:
        def __init__(self, _secret):
            self._step = 0

        def now(self):
            self._step += 1
            return f"00000{self._step}"[-6:]

    monkeypatch.setattr("pyotp.TOTP", FakeTOTP)

    connector = aws_connector.AWSConnector(access_key_id="a", secret_access_key="b", region="us-east-1")
    result = connector.remediate_iam_root_mfa()

    assert result["success"] is True
    assert result["verified"] is True
    assert fake_iam.mfa_enabled == 1
    assert len(fake_iam.enabled_devices) == 1


class FakeIAMKeyRemediationConnector(FakeAWSConnector):
    def remediate_iam_root_access_keys(self):
        return {"success": True, "verified": False, "message": "Requested remediation"}

    def fetch_iam_summary(self):
        return [{"root_access_keys_present": 0, "account_mfa_enabled": 0}]


@pytest.mark.asyncio
async def test_iam_key_remediation_resolves_when_keys_are_removed(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-6b",
        "scan_id": "scan-1",
        "rule_id": "AWS-IAM-001",
        "resource_id": "arn:aws:iam::root",
        "resource_name": "Root Account",
        "provider": "AWS",
        "category": "IAM",
        "severity": "CRITICAL",
        "status": "OPEN",
        "account_id": "demo-account",
    }

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AWSConnector", FakeIAMKeyRemediationConnector)

    result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"


@pytest.mark.asyncio
async def test_networking_remediation_is_supported(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-7",
        "scan_id": "scan-1",
        "rule_id": "AWS-SG-001",
        "resource_id": "arn:aws:ec2:us-east-1::security-group/sg-123456",
        "resource_name": "web-sg",
        "provider": "AWS",
        "category": "NETWORKING",
        "severity": "HIGH",
        "status": "OPEN",
        "account_id": "demo-account",
    }

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AWSConnector", FakeAWSConnector)

    result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"


@pytest.mark.asyncio
async def test_remediation_is_verified_against_cloud_state(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-8",
        "scan_id": "scan-1",
        "rule_id": "AWS-S3-001",
        "resource_id": "arn:aws:s3:::demo-bucket",
        "resource_name": "demo-bucket",
        "provider": "AWS",
        "category": "STORAGE",
        "severity": "HIGH",
        "status": "OPEN",
        "account_id": "demo-account",
    }

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AWSConnector", FakeAWSVerifierConnector)

    result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"


@pytest.mark.asyncio
async def test_unsupported_remediation_rejected(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-2",
        "scan_id": "scan-1",
        "rule_id": "AWS-UNKNOWN-001",
        "resource_id": "arn:aws:iam::root",
        "resource_name": "Root Account",
        "provider": "AWS",
        "category": "IAM",
        "severity": "CRITICAL",
        "status": "OPEN",
    }

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)

    with pytest.raises(ValueError):
        await remediation_service.remediate_finding(finding["finding_id"], "user-1")


@pytest.mark.asyncio
async def test_successful_remediation_updates_status(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-3",
        "scan_id": "scan-1",
        "rule_id": "AZ-STOR-001",
        "resource_id": "/subscriptions/test/resourceGroups/rg-test/providers/Microsoft.Storage/storageAccounts/storagetest",
        "resource_name": "storagetest",
        "provider": "AZURE",
        "category": "STORAGE",
        "severity": "HIGH",
        "status": "OPEN",
    }

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AzureConnector", FakeAzureConnector)

    result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"
    assert result["verification_result"] == "fixed"


@pytest.mark.asyncio
async def test_iam_mfa_remediation_is_supported(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-6a",
        "scan_id": "scan-1",
        "rule_id": "AWS-IAM-002",
        "resource_id": "arn:aws:iam::root",
        "resource_name": "Root Account MFA",
        "provider": "AWS",
        "category": "IAM",
        "severity": "CRITICAL",
        "status": "OPEN",
        "account_id": "demo-account",
    }

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AWSConnector", FakeAWSConnector)

    result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"
    assert result["rule_id"] == "AWS-IAM-002"


@pytest.mark.asyncio
async def test_azure_nsg_remediation_is_supported(monkeypatch):
    """Verify Azure NSG remediation works end-to-end."""
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-azure-nsg",
        "scan_id": "scan-1",
        "rule_id": "AZ-NSG-001",
        "resource_id": "/subscriptions/test/resourceGroups/rg-test/providers/Microsoft.Network/networkSecurityGroups/test-nsg",
        "resource_name": "test-nsg",
        "provider": "AZURE",
        "category": "NETWORKING",
        "severity": "HIGH",
        "status": "OPEN",
    }

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AzureConnector", FakeAzureConnector)

    result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"
    assert result["rule_id"] == "AZ-NSG-001"
    assert result["verification_result"] == "fixed"


@pytest.mark.asyncio
async def test_failed_remediation_logs_audit_result(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-4",
        "scan_id": "scan-1",
        "rule_id": "AWS-S3-001",
        "resource_id": "arn:aws:s3:::demo-bucket",
        "resource_name": "demo-bucket",
        "provider": "AWS",
        "category": "STORAGE",
        "severity": "HIGH",
        "status": "OPEN",
    }
    audit_calls = []

    async def fake_audit_log(**kwargs):
        audit_calls.append(kwargs)

    class FailingAWSConnector:
        def __init__(self, *args, **kwargs):
            pass

        def remediate_s3_public_access(self, bucket_name):
            raise RuntimeError("boom")

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", fake_audit_log)
    monkeypatch.setattr(remediation_service, "AWSConnector", FailingAWSConnector)

    with pytest.raises(ValueError, match="boom"):
        await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    assert len(audit_calls) >= 1
    assert fake_db.findings.updated
    assert fake_db.findings.updated[0][1]["$set"]["status"] == "FAILED"


@pytest.mark.asyncio
async def test_azure_authorization_error_provides_actionable_message(monkeypatch):
    """Verify Azure authorization errors provide clear guidance on fixing permissions."""
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-auth-fail",
        "scan_id": "scan-1",
        "rule_id": "AZ-STOR-001",
        "resource_id": "/subscriptions/test/resourceGroups/rg-fyp-demo/providers/Microsoft.Storage/storageAccounts/azuretesting",
        "resource_name": "azuretesting",
        "provider": "AZURE",
        "category": "STORAGE",
        "severity": "HIGH",
        "status": "OPEN",
    }

    class FailingAzureConnector:
        def __init__(self, *args, **kwargs):
            pass

        def remediate_storage_account_public_access(self, account_name, resource_group_name=None):
            raise RuntimeError(
                "(AuthorizationFailed) The client '36f03ebe-8515-41b9-a04a-abe7f0c6be7c' with object id "
                "'5f5037d2-3081-4d66-b611-9ecac053eb5a' does not have authorization to perform action "
                "'Microsoft.Storage/storageAccounts/write'"
            )

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AzureConnector", FailingAzureConnector)

    with pytest.raises(remediation_service.RemediationPreconditionError) as exc_info:
        await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    error_msg = str(exc_info.value)
    # Verify error message is actionable
    assert "Permission denied" in error_msg
    assert "Storage Account Contributor" in error_msg or "Contributor" in error_msg
    assert "rg-fyp-demo" in error_msg
    assert "azuretesting" in error_msg


@pytest.mark.asyncio
async def test_azure_nsg_permission_denied_returns_specific_role_guidance(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-azure-nsg-perm",
        "scan_id": "scan-1",
        "rule_id": "AZ-NSG-001",
        "resource_id": "/subscriptions/sub/resourceGroups/rg-fyp-demo/providers/Microsoft.Network/networkSecurityGroups/azurenetworkingtesting",
        "resource_name": "azurenetworkingtesting",
        "provider": "AZURE",
        "category": "NETWORKING",
        "severity": "HIGH",
        "status": "OPEN",
        "account_id": "sub",
    }

    fake_db.cloud_accounts.records = [{
        "account_id": "azure-account",
        "provider_account_id": "sub",
        "user_id": "user-1",
        "provider": "AZURE",
        "encrypted_credentials": {
            "tenant_id": "tenant",
            "client_id": "client",
            "client_secret": "secret",
            "subscription_id": "sub",
        },
    }]

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AzureConnector", FakeAzureConnectorNsgPermissionDenied)

    with pytest.raises(remediation_service.RemediationPreconditionError) as exc_info:
        await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    message = str(exc_info.value)
    assert "Microsoft.Network/networkSecurityGroups/write" in message
    assert "Network Contributor" in message
    assert "rg-fyp-demo" in message
    assert "az role assignment create" in message
    assert "--assignee client" in message

    status_updates = [
        update for update in fake_db.findings.updated
        if update[1].get("$set", {}).get("status") == "FAILED"
    ]
    assert status_updates == []



@pytest.mark.asyncio
async def test_azure_iam_last_rbac_admin_bootstraps_then_deletes(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-azure-iam-last-admin",
        "scan_id": "scan-1",
        "rule_id": "AZ-IAM-001",
        "resource_id": "/subscriptions/sub/providers/Microsoft.Authorization/roleAssignments/ra-owner",
        "resource_name": "ServicePrincipal:sp-target",
        "provider": "AZURE",
        "status": "OPEN",
        "account_id": "sub",
    }
    fake_db.cloud_accounts.records = [{
        "account_id": "azure-account",
        "provider_account_id": "sub",
        "user_id": "user-1",
        "provider": "AZURE",
        "encrypted_credentials": {
            "tenant_id": "tenant",
            "client_id": "client",
            "client_secret": "secret",
            "subscription_id": "sub",
            "remediation_bootstrap_object_id": "backup-admin",
        },
    }]

    class FakeAzureConnectorBootstrap(FakeAzureConnector):
        def remediate_role_assignment(
            self,
            role_assignment_id,
            bootstrap_app_id=None,
            bootstrap_object_id=None,
            resource_group_name=None,
        ):
            assert bootstrap_object_id == "backup-admin"
            return {
                "success": True,
                "verified": True,
                "message": "Backup subscription Owner assigned and privileged role assignment removed",
                "details": {"bootstrap_principal_id": "backup-admin"},
            }

    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AzureConnector", FakeAzureConnectorBootstrap)

    result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")

    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"
    assert "removed" in result["message"].lower()


@pytest.mark.asyncio
async def test_azure_storage_soft_delete_remediation_supported(monkeypatch):
    fake_db = FakeDB()
    finding = {
        "finding_id": "finding-azure-stor-002",
        "scan_id": "scan-1",
        "rule_id": "AZ-STOR-002",
        "resource_id": "/subscriptions/sub/resourceGroups/rg-fyp-demo/providers/Microsoft.Storage/storageAccounts/azuretesting",
        "resource_name": "azuretesting",
        "provider": "AZURE",
        "category": "STORAGE",
        "severity": "LOW",
        "status": "OPEN",
        "account_id": "sub",
    }
    fake_db.cloud_accounts.records = [{
        "account_id": "azure-account",
        "provider_account_id": "sub",
        "user_id": "user-1",
        "provider": "AZURE",
        "encrypted_credentials": {
            "tenant_id": "tenant",
            "client_id": "client",
            "client_secret": "secret",
            "subscription_id": "sub",
        },
    }]
    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "assert_finding_owned", lambda db, finding_id, user_id: finding)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AzureConnector", FakeAzureConnector)

    result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")
    assert result["success"] is True
    assert result["updated_status"] == "RESOLVED"
    assert result["rule_id"] == "AZ-STOR-002"


@pytest.mark.asyncio
async def test_azure_sql_and_compute_remediation_supported(monkeypatch):
    fake_db = FakeDB()
    account_record = {
        "account_id": "azure-account",
        "provider_account_id": "sub",
        "user_id": "user-1",
        "provider": "AZURE",
        "encrypted_credentials": {
            "tenant_id": "tenant",
            "client_id": "client",
            "client_secret": "secret",
            "subscription_id": "sub",
        },
    }
    fake_db.cloud_accounts.records = [account_record]
    monkeypatch.setattr(remediation_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(remediation_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(remediation_service, "create_audit_log", lambda **kwargs: None)
    monkeypatch.setattr(remediation_service, "AzureConnector", FakeAzureConnector)

    cases = [
        ("AZ-DB-001", "/subscriptions/sub/resourceGroups/rg-fyp-demo/providers/Microsoft.Sql/servers/fyp-sql-test", "fyp-sql-test"),
        ("AZ-COMP-001", "/subscriptions/sub/resourceGroups/rg-fyp-demo/providers/Microsoft.Compute/disks/fyp-test-disk", "fyp-test-disk"),
    ]
    for rule_id, resource_id, resource_name in cases:
        finding = {
            "finding_id": f"finding-{rule_id}",
            "scan_id": "scan-1",
            "rule_id": rule_id,
            "resource_id": resource_id,
            "resource_name": resource_name,
            "provider": "AZURE",
            "status": "OPEN",
            "account_id": "sub",
        }
        monkeypatch.setattr(
            remediation_service,
            "assert_finding_owned",
            lambda db, finding_id, user_id, finding=finding: finding,
        )
        result = await remediation_service.remediate_finding(finding["finding_id"], "user-1")
        assert result["success"] is True
        assert result["rule_id"] == rule_id
