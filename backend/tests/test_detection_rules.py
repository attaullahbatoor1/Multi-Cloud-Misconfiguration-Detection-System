"""Tests for all detection rules (AWS + Azure)."""

from app.detection.rules.aws_storage_rules import check_s3_public_access
from app.detection.rules.aws_network_rules import check_security_groups_open_ports
from app.detection.rules.aws_iam_rules import (
    check_root_access_keys,
    check_root_mfa,
    check_iam_user_mfa,
    check_iam_user_administrator_access,
)
from app.detection.rules.azure_storage_rules import (
    check_storage_public_access,
    check_storage_soft_delete,
    check_storage_versioning,
    check_storage_network_firewall,
)
from app.detection.rules.azure_network_rules import check_nsg_open_ports


# ── AWS S3 Rules ─────────────────────────────────────────────────────

class TestS3PublicAccess:
    def test_no_pab_flagged(self):
        resources = [{"bucket_name": "b1", "public_access_block": None, "acl_grants": [], "region": "us-east-1"}]
        findings = check_s3_public_access(resources)
        assert len(findings) == 1
        assert "No Public Access Block" in findings[0]["issues"][0]

    def test_pab_disabled_flagged(self):
        resources = [{
            "bucket_name": "b1",
            "public_access_block": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
            "acl_grants": [],
            "region": "us-east-1",
        }]
        findings = check_s3_public_access(resources)
        assert len(findings) == 1
        assert "disabled" in findings[0]["issues"][0]

    def test_public_acl_flagged(self):
        resources = [{
            "bucket_name": "b1",
            "public_access_block": {
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
            },
            "acl_grants": [{
                "Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                "Permission": "READ",
            }],
            "region": "us-east-1",
        }]
        findings = check_s3_public_access(resources)
        assert len(findings) == 1
        assert "ACL" in findings[0]["issues"][0]

    def test_compliant_bucket_no_findings(self):
        resources = [{
            "bucket_name": "secure",
            "public_access_block": {
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
            },
            "acl_grants": [],
            "region": "us-east-1",
        }]
        assert check_s3_public_access(resources) == []

    def test_finding_fields_populated(self):
        resources = [{"bucket_name": "b1", "public_access_block": None, "acl_grants": [], "region": "eu-west-1"}]
        f = check_s3_public_access(resources)[0]
        assert f["provider"] == "AWS"
        assert f["category"] == "STORAGE"
        assert f["severity"] == "HIGH"
        assert f["rule_id"] == "AWS-S3-001"
        assert f["control_id"] == "CIS-AWS-2.1.5"
        assert f["region"] == "eu-west-1"
        assert "arn:aws:s3" in f["resource_id"]


# ── AWS Security Group Rules ────────────────────────────────────────

class TestSecurityGroupRules:
    def test_ssh_open_to_world(self):
        resources = [{
            "group_id": "sg-123",
            "group_name": "open-sg",
            "ip_permissions": [{
                "FromPort": 22, "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
            "region": "us-east-1",
        }]
        findings = check_security_groups_open_ports(resources)
        assert len(findings) == 1
        assert "SSH" in findings[0]["issues"][0]

    def test_multiple_dangerous_ports(self):
        resources = [{
            "group_id": "sg-123",
            "group_name": "wide-open",
            "ip_permissions": [{
                "FromPort": 0, "ToPort": 65535,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
            "region": "us-east-1",
        }]
        findings = check_security_groups_open_ports(resources)
        assert len(findings) == 1
        # Should flag SSH, RDP, MySQL, PostgreSQL, MongoDB (5 ports)
        assert len(findings[0]["issues"]) == 5

    def test_restricted_cidr_no_findings(self):
        resources = [{
            "group_id": "sg-456",
            "group_name": "restricted",
            "ip_permissions": [{
                "FromPort": 22, "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
            }],
            "region": "us-east-1",
        }]
        assert check_security_groups_open_ports(resources) == []

    def test_non_dangerous_port_no_findings(self):
        resources = [{
            "group_id": "sg-789",
            "group_name": "http-only",
            "ip_permissions": [{
                "FromPort": 80, "ToPort": 80,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
            "region": "us-east-1",
        }]
        assert check_security_groups_open_ports(resources) == []


# ── AWS IAM Rules ────────────────────────────────────────────────────

class TestRootAccessKeys:
    def test_active_keys_flagged(self):
        resources = [{"root_access_keys_present": 1, "account_mfa_enabled": 1}]
        findings = check_root_access_keys(resources)
        assert len(findings) == 1
        assert findings[0]["severity"] == "CRITICAL"
        assert findings[0]["rule_id"] == "AWS-IAM-001"

    def test_no_keys_no_findings(self):
        resources = [{"root_access_keys_present": 0, "account_mfa_enabled": 1}]
        assert check_root_access_keys(resources) == []


class TestRootMFA:
    def test_mfa_disabled_flagged(self):
        resources = [{"root_access_keys_present": 0, "account_mfa_enabled": 0}]
        findings = check_root_mfa(resources)
        assert len(findings) == 1
        assert findings[0]["severity"] == "CRITICAL"
        assert findings[0]["rule_id"] == "AWS-IAM-002"

    def test_mfa_enabled_no_findings(self):
        resources = [{"root_access_keys_present": 0, "account_mfa_enabled": 1}]
        assert check_root_mfa(resources) == []


class TestIamUserMFA:
    def test_user_with_access_keys_and_no_mfa_flagged(self):
        resources = [{
            "resource_type": "iam_user",
            "user_name": "iam-misconfig-lab",
            "user_arn": "arn:aws:iam::593521253578:user/iam-misconfig-lab",
            "console_access_enabled": False,
            "has_active_access_keys": True,
            "mfa_enabled": False,
        }]
        findings = check_iam_user_mfa(resources)
        assert len(findings) == 1
        assert findings[0]["rule_id"] == "AWS-IAM-003"

    def test_user_with_mfa_no_findings(self):
        resources = [{
            "resource_type": "iam_user",
            "user_name": "secure-user",
            "user_arn": "arn:aws:iam::123:user/secure-user",
            "console_access_enabled": True,
            "has_active_access_keys": True,
            "mfa_enabled": True,
        }]
        assert check_iam_user_mfa(resources) == []


class TestIamUserAdministratorAccess:
    def test_admin_policy_flagged(self):
        resources = [{
            "resource_type": "iam_user",
            "user_name": "iam-misconfig-lab",
            "user_arn": "arn:aws:iam::593521253578:user/iam-misconfig-lab",
            "has_administrator_access": True,
            "attached_policies": ["AdministratorAccess"],
        }]
        findings = check_iam_user_administrator_access(resources)
        assert len(findings) == 1
        assert findings[0]["rule_id"] == "AWS-IAM-004"
        assert findings[0]["severity"] == "CRITICAL"

    def test_least_privilege_user_no_findings(self):
        resources = [{
            "resource_type": "iam_user",
            "user_name": "reader",
            "user_arn": "arn:aws:iam::123:user/reader",
            "has_administrator_access": False,
            "attached_policies": ["ReadOnlyAccess"],
        }]
        assert check_iam_user_administrator_access(resources) == []


# ── Azure Storage Rules ──────────────────────────────────────────────

class TestAzureStoragePublicAccess:
    def test_public_blob_access_flagged(self):
        resources = [{
            "id": "/subscriptions/x/storage/y",
            "name": "mystorage",
            "location": "eastus",
            "allow_blob_public_access": True,
            "enable_https_traffic_only": True,
            "minimum_tls_version": "TLS1_2",
        }]
        findings = check_storage_public_access(resources)
        assert len(findings) == 1
        assert "Public blob access" in findings[0]["issues"][0]

    def test_https_not_enforced_flagged(self):
        resources = [{
            "id": "/subscriptions/x/storage/y",
            "name": "mystorage",
            "location": "eastus",
            "allow_blob_public_access": False,
            "enable_https_traffic_only": False,
            "minimum_tls_version": "TLS1_2",
        }]
        findings = check_storage_public_access(resources)
        assert len(findings) == 1
        assert "HTTPS" in findings[0]["issues"][0]

    def test_weak_tls_flagged(self):
        resources = [{
            "id": "/subscriptions/x/storage/y",
            "name": "mystorage",
            "location": "eastus",
            "allow_blob_public_access": False,
            "enable_https_traffic_only": True,
            "minimum_tls_version": "TLS1_0",
        }]
        findings = check_storage_public_access(resources)
        assert len(findings) == 1
        assert "TLS" in findings[0]["issues"][0]

    def test_compliant_storage_no_findings(self):
        resources = [{
            "id": "/subscriptions/x/storage/y",
            "name": "secure",
            "location": "eastus",
            "allow_blob_public_access": False,
            "enable_https_traffic_only": True,
            "minimum_tls_version": "TLS1_2",
        }]
        assert check_storage_public_access(resources) == []

    def test_multiple_issues_combined(self):
        resources = [{
            "id": "/subscriptions/x/storage/y",
            "name": "bad",
            "location": "westus",
            "allow_blob_public_access": True,
            "enable_https_traffic_only": False,
            "minimum_tls_version": "TLS1_0",
        }]
        findings = check_storage_public_access(resources)
        assert len(findings) == 1
        assert len(findings[0]["issues"]) == 3


class TestAzureStorageSoftDelete:
    def test_soft_delete_disabled_flagged(self):
        resources = [{
            "id": "/subscriptions/x/resourceGroups/rg-fyp-demo/providers/Microsoft.Storage/storageAccounts/azuretesting",
            "name": "azuretesting",
            "location": "eastus",
            "blob_delete_retention_enabled": False,
        }]
        findings = check_storage_soft_delete(resources)
        assert len(findings) == 1
        assert findings[0]["severity"] == "LOW"
        assert findings[0]["rule_id"] == "AZ-STOR-002"

    def test_soft_delete_enabled_no_findings(self):
        resources = [{
            "id": "/subscriptions/x/storage/y",
            "name": "secure",
            "location": "eastus",
            "blob_delete_retention_enabled": True,
        }]
        assert check_storage_soft_delete(resources) == []


class TestAzureStorageVersioning:
    def test_versioning_disabled_flagged(self):
        resources = [{
            "id": "/subscriptions/x/storage/y",
            "name": "azuretesting",
            "location": "eastus",
            "blob_versioning_enabled": False,
        }]
        findings = check_storage_versioning(resources)
        assert len(findings) == 1
        assert findings[0]["severity"] == "LOW"
        assert findings[0]["rule_id"] == "AZ-STOR-003"

    def test_versioning_enabled_no_findings(self):
        resources = [{
            "id": "/subscriptions/x/storage/y",
            "name": "secure",
            "location": "eastus",
            "blob_versioning_enabled": True,
        }]
        assert check_storage_versioning(resources) == []


class TestAzureStorageNetworkFirewall:
    def test_default_allow_flagged(self):
        resources = [{
            "id": "/subscriptions/x/storage/y",
            "name": "azuretesting",
            "location": "eastus",
            "network_default_action": "Allow",
        }]
        findings = check_storage_network_firewall(resources)
        assert len(findings) == 1
        assert findings[0]["severity"] == "HIGH"
        assert findings[0]["rule_id"] == "AZ-STOR-004"
        assert findings[0]["control_id"] == "CIS-AZURE-3.8"

    def test_default_deny_no_findings(self):
        resources = [{
            "id": "/subscriptions/x/storage/y",
            "name": "secure",
            "location": "eastus",
            "network_default_action": "Deny",
        }]
        assert check_storage_network_firewall(resources) == []


# ── Azure NSG Rules ──────────────────────────────────────────────────

class TestAzureNSGOpenPorts:
    def test_ssh_open_to_internet(self):
        resources = [{
            "id": "/subscriptions/x/nsg/y",
            "name": "open-nsg",
            "location": "eastus",
            "security_rules": [{
                "name": "allow-ssh",
                "direction": "Inbound",
                "access": "Allow",
                "source_address_prefix": "*",
                "destination_port_range": "22",
            }],
        }]
        findings = check_nsg_open_ports(resources)
        assert len(findings) == 1
        assert "SSH" in findings[0]["issues"][0]

    def test_wildcard_port_flags_all_dangerous(self):
        resources = [{
            "id": "/subscriptions/x/nsg/y",
            "name": "wide-open-nsg",
            "location": "eastus",
            "security_rules": [{
                "name": "allow-all",
                "direction": "Inbound",
                "access": "Allow",
                "source_address_prefix": "0.0.0.0/0",
                "destination_port_range": "*",
            }],
        }]
        findings = check_nsg_open_ports(resources)
        assert len(findings) == 1
        assert len(findings[0]["issues"]) == 5  # SSH, RDP, MSSQL, MySQL, PostgreSQL

    def test_deny_rule_ignored(self):
        resources = [{
            "id": "/subscriptions/x/nsg/y",
            "name": "deny-nsg",
            "location": "eastus",
            "security_rules": [{
                "name": "deny-ssh",
                "direction": "Inbound",
                "access": "Deny",
                "source_address_prefix": "*",
                "destination_port_range": "22",
            }],
        }]
        assert check_nsg_open_ports(resources) == []

    def test_outbound_rule_ignored(self):
        resources = [{
            "id": "/subscriptions/x/nsg/y",
            "name": "out-nsg",
            "location": "eastus",
            "security_rules": [{
                "name": "outbound-ssh",
                "direction": "Outbound",
                "access": "Allow",
                "source_address_prefix": "*",
                "destination_port_range": "22",
            }],
        }]
        assert check_nsg_open_ports(resources) == []

    def test_restricted_source_no_findings(self):
        resources = [{
            "id": "/subscriptions/x/nsg/y",
            "name": "restricted-nsg",
            "location": "eastus",
            "security_rules": [{
                "name": "allow-ssh-internal",
                "direction": "Inbound",
                "access": "Allow",
                "source_address_prefix": "10.0.0.0/8",
                "destination_port_range": "22",
            }],
        }]
        assert check_nsg_open_ports(resources) == []


# ── Azure IAM Rules ──────────────────────────────────────────────────

from app.detection.rules.azure_iam_rules import (
    check_subscription_owner_assignments,
    check_subscription_contributor_assignments,
)
from app.detection.rules.azure_database_rules import (
    check_sql_public_network_access,
    check_sql_firewall_internet_open,
    check_sql_firewall_azure_services,
    check_sql_tde_disabled,
)
from app.detection.rules.azure_compute_rules import check_managed_disk_network_access


class TestAzureIAMRoleAssignments:
    def test_subscription_owner_flagged(self):
        resources = [{
            "id": "/subscriptions/sub/providers/Microsoft.Authorization/roleAssignments/ra-1",
            "name": "ra-1",
            "principal_id": "aac16eda-22eb-449b-8997-94589666210c",
            "principal_type": "ServicePrincipal",
            "role_name": "Owner",
            "scope": "/subscriptions/sub",
            "subscription_id": "sub",
        }]
        findings = check_subscription_owner_assignments(resources)
        assert len(findings) == 1
        assert findings[0]["severity"] == "CRITICAL"
        assert findings[0]["rule_id"] == "AZ-IAM-001"

    def test_resource_group_owner_not_flagged(self):
        resources = [{
            "id": "/subscriptions/sub/providers/Microsoft.Authorization/roleAssignments/ra-2",
            "name": "ra-2",
            "principal_id": "aac16eda-22eb-449b-8997-94589666210c",
            "principal_type": "ServicePrincipal",
            "role_name": "Owner",
            "scope": "/subscriptions/sub/resourceGroups/rg-fyp-demo",
            "subscription_id": "sub",
        }]
        assert check_subscription_owner_assignments(resources) == []

    def test_subscription_contributor_flagged(self):
        resources = [{
            "id": "/subscriptions/sub/providers/Microsoft.Authorization/roleAssignments/ra-3",
            "name": "ra-3",
            "principal_id": "aac16eda-22eb-449b-8997-94589666210c",
            "principal_type": "ServicePrincipal",
            "role_name": "Contributor",
            "scope": "/subscriptions/sub",
            "subscription_id": "sub",
        }]
        findings = check_subscription_contributor_assignments(resources)
        assert len(findings) == 1
        assert findings[0]["severity"] == "HIGH"
        assert findings[0]["rule_id"] == "AZ-IAM-002"


# ── Azure Database Rules ─────────────────────────────────────────────

class TestAzureDatabaseRules:
    def _sample_server(self, **overrides):
        base = {
            "id": "/subscriptions/sub/resourceGroups/rg-fyp-demo/providers/Microsoft.Sql/servers/fyp-sql-test",
            "name": "fyp-sql-test",
            "location": "eastus",
            "public_network_access": "Disabled",
            "firewall_rules": [],
            "databases": [],
        }
        base.update(overrides)
        return base

    def test_public_network_access_enabled(self):
        findings = check_sql_public_network_access([self._sample_server(public_network_access="Enabled")])
        assert len(findings) == 1
        assert findings[0]["rule_id"] == "AZ-DB-001"
        assert findings[0]["severity"] == "CRITICAL"

    def test_firewall_open_to_internet(self):
        server = self._sample_server(firewall_rules=[{
            "name": "allow-all",
            "start_ip": "0.0.0.0",
            "end_ip": "255.255.255.255",
        }])
        findings = check_sql_firewall_internet_open([server])
        assert len(findings) == 1
        assert findings[0]["rule_id"] == "AZ-DB-002"

    def test_firewall_azure_services_allowed(self):
        server = self._sample_server(firewall_rules=[{
            "name": "allow-azure",
            "start_ip": "0.0.0.0",
            "end_ip": "0.0.0.0",
        }])
        findings = check_sql_firewall_azure_services([server])
        assert len(findings) == 1
        assert findings[0]["rule_id"] == "AZ-DB-003"
        assert findings[0]["severity"] == "HIGH"

    def test_tde_disabled_on_database(self):
        server = self._sample_server(databases=[{
            "id": "/subscriptions/sub/resourceGroups/rg-fyp-demo/providers/Microsoft.Sql/servers/fyp-sql-test/databases/fyp-test-db",
            "name": "fyp-test-db",
            "tde_state": "Disabled",
        }])
        findings = check_sql_tde_disabled([server])
        assert len(findings) == 1
        assert findings[0]["rule_id"] == "AZ-DB-004"
        assert findings[0]["severity"] == "MEDIUM"


# ── Azure Compute Rules ──────────────────────────────────────────────

class TestAzureComputeRules:
    def test_managed_disk_allow_all_flagged(self):
        resources = [{
            "id": "/subscriptions/sub/resourceGroups/rg-fyp-demo/providers/Microsoft.Compute/disks/fyp-test-disk",
            "name": "fyp-test-disk",
            "location": "eastus",
            "network_access_policy": "AllowAll",
        }]
        findings = check_managed_disk_network_access(resources)
        assert len(findings) == 1
        assert findings[0]["rule_id"] == "AZ-COMP-001"
        assert findings[0]["severity"] == "HIGH"

    def test_managed_disk_deny_all_no_findings(self):
        resources = [{
            "id": "/subscriptions/sub/resourceGroups/rg-fyp-demo/providers/Microsoft.Compute/disks/secure-disk",
            "name": "secure-disk",
            "location": "eastus",
            "network_access_policy": "DenyAll",
        }]
        assert check_managed_disk_network_access(resources) == []
