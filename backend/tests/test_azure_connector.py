from app.connectors.azure_connector import (
    AzureConnector,
    _normalize_guid,
    _role_name_from_definition_id,
)


def test_normalize_guid_accepts_compact_and_hyphenated_forms():
    compact = "b24988ac618042a0ab8873f9165942b4"
    hyphenated = "b24988ac-6180-42a0-ab88-73f9165942b4"
    assert _normalize_guid(compact) == hyphenated
    assert _role_name_from_definition_id(
        f"/providers/Microsoft.Authorization/roleDefinitions/{compact}"
    ) == "Contributor"


class FakeRule:
    def __init__(self, direction="Inbound", access="Allow", source_address_prefix="Internet"):
        self.direction = direction
        self.access = access
        self.source_address_prefix = source_address_prefix


class FakeNSG:
    def __init__(self, security_rules=None):
        self.id = "/subscriptions/sub/resourceGroups/rg-fyp-demo/providers/Microsoft.Network/networkSecurityGroups/nsg-test"
        self.security_rules = security_rules if security_rules is not None else [
            FakeRule(direction="Inbound", access="Allow", source_address_prefix="Internet"),
            FakeRule(direction="Inbound", access="Allow", source_address_prefix="10.0.0.0/24"),
        ]


class FakePoller:
    def result(self):
        return None


class FakeNetworkSecurityGroupsOps:
    def __init__(self):
        self.updated = None
        self._nsg = FakeNSG()

    def get(self, resource_group_name, nsg_name):
        return self._nsg

    def begin_create_or_update(self, resource_group_name, nsg_name, nsg):
        self.updated = (resource_group_name, nsg_name, nsg)
        self._nsg = FakeNSG(list(nsg.security_rules))
        return FakePoller()


class FakeNetworkClient:
    def __init__(self, credential, subscription_id):
        self.network_security_groups = FakeNetworkSecurityGroupsOps()


def test_remediate_nsg_uses_begin_create_or_update(monkeypatch):
    monkeypatch.setattr("app.connectors.azure_connector.NetworkManagementClient", FakeNetworkClient)

    connector = AzureConnector(
        tenant_id="tenant",
        client_id="client",
        client_secret="secret",
        subscription_id="sub",
    )

    result = connector.remediate_nsg_internet_rules("nsg-test", "rg-fyp-demo")

    assert result["success"] is True
    assert result["verified"] is True
    assert result["details"]["rules_remaining"] == 1
