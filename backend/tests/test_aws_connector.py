from botocore.exceptions import ClientError

from app.connectors.aws_connector import AWSConnector


class FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        for page in self._pages:
            yield page


class FakeIAMClient:
    def __init__(self, users):
        self._users = users

    def get_paginator(self, operation_name):
        if operation_name == "list_users":
            return FakePaginator([{"Users": self._users}])
        if operation_name == "list_attached_user_policies":
            return FakePaginator([{"AttachedPolicies": []}])
        raise AssertionError(f"Unexpected paginator: {operation_name}")

    def list_mfa_devices(self, UserName):
        return {"MFADevices": []}

    def list_access_keys(self, UserName):
        return {"AccessKeyMetadata": []}

    def get_login_profile(self, UserName):
        raise ClientError({"Error": {"Code": "NoSuchEntity"}}, "GetLoginProfile")

    def list_groups_for_user(self, UserName):
        return {"Groups": []}

    def get_user(self, UserName):
        return {"User": {"UserName": UserName, "Arn": f"arn:aws:iam::123456789012:user/{UserName}"}}


class FakeSTSClient:
    def get_caller_identity(self):
        return {
            "Account": "123456789012",
            "Arn": "arn:aws:iam::123456789012:user/iam-misconfig-lab",
            "UserId": "AIDATEST",
        }


class FakeSession:
    def __init__(self, users):
        self._users = users

    def client(self, service_name, **kwargs):
        if service_name == "sts":
            return FakeSTSClient()
        if service_name == "iam":
            return FakeIAMClient(self._users)
        raise AssertionError(f"Unexpected service: {service_name}")


def test_fetch_iam_users_scopes_to_current_principal(monkeypatch):
    connector = AWSConnector("access", "secret", "us-east-1")
    connector._session = FakeSession([
        {"UserName": "iam-misconfig-lab", "Arn": "arn:aws:iam::123456789012:user/iam-misconfig-lab"},
        {"UserName": "fyp-testing-aws", "Arn": "arn:aws:iam::123456789012:user/fyp-testing-aws"},
        {"UserName": "fy-testing", "Arn": "arn:aws:iam::123456789012:user/fy-testing"},
    ])

    resources = connector.fetch_iam_users()

    assert len(resources) == 1
    assert resources[0]["user_name"] == "iam-misconfig-lab"
