import pytest

from app.connectors import aws_connector
from app.services import account_service


class FakeCollection:
    def __init__(self, records=None):
        self.records = list(records or [])
        self.updated = []

    async def find_one(self, query, *args, **kwargs):
        for record in self.records:
            if all(record.get(k) == v for k, v in query.items()):
                return record
        return None

    async def update_one(self, query, update):
        self.updated.append((query, update))
        for record in self.records:
            if all(record.get(k) == v for k, v in query.items()):
                record.update(update.get("$set", {}))
        class Result:
            matched_count = 1
        return Result()


class FakeDB:
    def __init__(self, accounts):
        self.cloud_accounts = FakeCollection(accounts)
        self.audit_logs = FakeCollection()

    def __getitem__(self, key):
        if key == "cloud_accounts":
            return self.cloud_accounts
        if key == "audit_logs":
            return self.audit_logs
        raise KeyError(key)


class FakeAWSConnector:
    def __init__(self, *args, **kwargs):
        self.kwargs = kwargs

    def validate_credentials(self):
        access_key = self.kwargs.get("access_key_id", "")
        if access_key == "root-key":
            return {
                "valid": True,
                "account_id": "123456789012",
                "arn": "arn:aws:iam::123456789012:root",
                "is_root_caller": True,
            }
        if access_key == "iam-key":
            return {
                "valid": True,
                "account_id": "123456789012",
                "arn": "arn:aws:iam::123456789012:user/scanner",
                "is_root_caller": False,
            }
        return {"valid": False, "error": "Invalid AWS credentials (InvalidClientTokenId). Check the access key ID and secret access key."}


@pytest.mark.asyncio
async def test_validate_account_stays_valid_when_optional_root_keys_are_invalid(monkeypatch):
    account = {
        "account_id": "acct-1",
        "user_id": "user-1",
        "provider": "AWS",
        "region": "us-east-1",
        "encrypted_credentials": {
            "access_key_id": "iam-key",
            "secret_access_key": "secret",
            "root_access_key_id": "bad-root",
            "root_secret_access_key": "bad-secret",
        },
    }
    fake_db = FakeDB([account])

    async def fake_assert_account_owned(db, account_id, user_id):
        return account

    async def fake_audit_log(**kwargs):
        return None

    monkeypatch.setattr(account_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(account_service, "assert_account_owned", fake_assert_account_owned)
    monkeypatch.setattr(account_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(account_service, "create_audit_log", fake_audit_log)
    monkeypatch.setattr(aws_connector, "AWSConnector", FakeAWSConnector)

    result = await account_service.validate_account("acct-1", "user-1")

    assert result["status"] == "VALIDATED"
    assert result["root_remediation_status"] == "INVALID"
    assert "Optional root remediation keys are invalid" in result["message"]
    assert account["status"] == "VALIDATED"


@pytest.mark.asyncio
async def test_validate_account_invalid_when_primary_aws_keys_fail(monkeypatch):
    account = {
        "account_id": "acct-2",
        "user_id": "user-1",
        "provider": "AWS",
        "region": "us-east-1",
        "encrypted_credentials": {
            "access_key_id": "broken",
            "secret_access_key": "secret",
        },
    }
    fake_db = FakeDB([account])

    async def fake_assert_account_owned(db, account_id, user_id):
        return account

    async def fake_audit_log(**kwargs):
        return None

    monkeypatch.setattr(account_service, "get_db", lambda: fake_db)
    monkeypatch.setattr(account_service, "assert_account_owned", fake_assert_account_owned)
    monkeypatch.setattr(account_service, "decrypt_credentials", lambda value: value)
    monkeypatch.setattr(account_service, "create_audit_log", fake_audit_log)
    monkeypatch.setattr(aws_connector, "AWSConnector", FakeAWSConnector)

    result = await account_service.validate_account("acct-2", "user-1")

    assert result["status"] == "INVALID"
    assert "Invalid AWS credentials" in result["message"]
    assert account["status"] == "INVALID"
