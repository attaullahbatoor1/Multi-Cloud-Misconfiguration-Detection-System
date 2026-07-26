"""
Azure Connector — real API calls using Service Principal credentials
Checks: Storage, Networking, IAM, Database, Compute
"""
import logging
import uuid
import warnings

import httpx
from azure.identity import ClientSecretCredential
from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.sql import SqlManagementClient
from azure.mgmt.storage import StorageManagementClient
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.resource.resources import ResourceManagementClient

logger = logging.getLogger(__name__)

_OWNER_ROLE_GUID = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
_CONTRIBUTOR_ROLE_GUID = "b24988ac-6180-42a0-ab88-73f9165942b4"
_USER_ACCESS_ADMIN_ROLE_GUID = "18d7d88d-d35e-4fb5-a5c5-5133c7f08ede"

_BUILTIN_ROLE_GUIDS = {
    "owner": _OWNER_ROLE_GUID,
    "contributor": _CONTRIBUTOR_ROLE_GUID,
    "user access administrator": _USER_ACCESS_ADMIN_ROLE_GUID,
}


def _normalize_guid(value: str) -> str:
    """Normalize Azure resource GUIDs so hyphenated and compact forms compare equal."""
    cleaned = value.replace("-", "").strip().lower()
    if len(cleaned) != 32:
        return value.strip().lower()
    return str(uuid.UUID(cleaned))


def _role_name_from_definition_id(role_definition_id: str) -> str:
    role_guid = _normalize_guid(role_definition_id.rsplit("/", 1)[-1])
    for role_name, guid in _BUILTIN_ROLE_GUIDS.items():
        if role_guid == _normalize_guid(guid):
            if role_name == "user access administrator":
                return "User Access Administrator"
            return role_name.title()
    return ""


def _is_last_rbac_admin_error(message: str) -> bool:
    return "cannotdeletelastrbacadminassignment" in message.lower()


class AzureConnector:

    def __init__(self, tenant_id: str, client_id: str,
                 client_secret: str, subscription_id: str):
        self.subscription_id = subscription_id
        self._role_definition_cache: dict[str, str] = {}
        self._credential = ClientSecretCredential(
            tenant_id=tenant_id,
            client_id=client_id,
            client_secret=client_secret,
        )

    def validate_credentials(self) -> dict:
        try:
            client = ResourceManagementClient(self._credential, self.subscription_id)
            list(client.resource_groups.list())
            return {"valid": True, "subscription_id": self.subscription_id}
        except Exception as e:
            logger.error("Azure credential validation failed: %s", e)
            return {"valid": False, "error": str(e)}

    def fetch_storage_accounts(self) -> list[dict]:
        """Fetch raw storage account state. No rule evaluation."""
        client = StorageManagementClient(self._credential, self.subscription_id)
        resources = []
        try:
            for account in client.storage_accounts.list():
                resource_group_name = account.id.split("/resourceGroups/")[1].split("/")[0]
                network_default_action = ""
                network_rule_set = getattr(account, "network_rule_set", None)
                if network_rule_set is not None:
                    network_default_action = str(getattr(network_rule_set, "default_action", "") or "")

                blob_delete_retention_enabled = None
                blob_versioning_enabled = None
                try:
                    blob_props = client.blob_services.get_service_properties(
                        resource_group_name,
                        account.name,
                    )
                    delete_policy = getattr(blob_props, "delete_retention_policy", None)
                    if delete_policy is not None:
                        blob_delete_retention_enabled = bool(getattr(delete_policy, "enabled", False))
                    blob_versioning_enabled = bool(getattr(blob_props, "is_versioning_enabled", False))
                except Exception as exc:
                    logger.warning(
                        "[AzureConnector] Blob service properties fetch failed for %s: %s",
                        account.name,
                        exc,
                    )

                resources.append({
                    "id":                        account.id,
                    "name":                      account.name,
                    "location":                  account.location,
                    "resource_group_name":       resource_group_name,
                    "allow_blob_public_access":  account.allow_blob_public_access,
                    "enable_https_traffic_only": account.enable_https_traffic_only,
                    "minimum_tls_version":       str(account.minimum_tls_version or ""),
                    "network_default_action":    network_default_action,
                    "blob_delete_retention_enabled": blob_delete_retention_enabled,
                    "blob_versioning_enabled":   blob_versioning_enabled,
                })
        except Exception as e:
            logger.error("[AzureConnector] Storage fetch failed: %s", e)
        return resources

    def check_storage_public_access(self) -> list[dict]:
        """Deprecated: use fetch_storage_accounts() + evaluate_rules() instead."""
        warnings.warn(
            "check_storage_public_access() is deprecated; use fetch_storage_accounts() + evaluate_rules()",
            DeprecationWarning, stacklevel=2,
        )
        from app.detection.engine import evaluate_rules
        resources = self.fetch_storage_accounts()
        return evaluate_rules("AZURE", "STORAGE", resources)

    def fetch_nsgs(self) -> list[dict]:
        """Fetch raw NSG state. No rule evaluation."""
        client = NetworkManagementClient(self._credential, self.subscription_id)
        resources = []
        try:
            for nsg in client.network_security_groups.list_all():
                rules = []
                for rule in (nsg.security_rules or []):
                    rules.append({
                        "name":                     rule.name,
                        "direction":                rule.direction,
                        "access":                   rule.access,
                        "source_address_prefix":    rule.source_address_prefix or "",
                        "destination_port_range":   rule.destination_port_range or "",
                    })
                resources.append({
                    "id":             nsg.id,
                    "name":           nsg.name,
                    "location":       nsg.location,
                    "security_rules": rules,
                })
        except Exception as e:
            logger.error("[AzureConnector] NSG fetch failed: %s", e)
        return resources

    def check_nsg_open_ports(self) -> list[dict]:
        """Deprecated: use fetch_nsgs() + evaluate_rules() instead."""
        warnings.warn(
            "check_nsg_open_ports() is deprecated; use fetch_nsgs() + evaluate_rules()",
            DeprecationWarning, stacklevel=2,
        )
        from app.detection.engine import evaluate_rules
        resources = self.fetch_nsgs()
        return evaluate_rules("AZURE", "NETWORKING", resources)

    def fetch_role_assignments(self) -> list[dict]:
        """Fetch subscription role assignments relevant to IAM checks."""
        client = AuthorizationManagementClient(self._credential, self.subscription_id)
        resources: list[dict] = []
        try:
            for assignment in client.role_assignments.list_for_subscription():
                role_name = _role_name_from_definition_id(assignment.role_definition_id or "")
                if role_name not in {"Owner", "Contributor", "User Access Administrator"}:
                    continue
                resources.append({
                    "id":                 assignment.id,
                    "name":               assignment.name,
                    "principal_id":       assignment.principal_id,
                    "principal_type":     str(assignment.principal_type or ""),
                    "role_definition_id": assignment.role_definition_id,
                    "role_name":          role_name,
                    "scope":              assignment.scope,
                    "subscription_id":    self.subscription_id,
                })
        except Exception as exc:
            logger.error("[AzureConnector] Role assignment fetch failed: %s", exc)
        return resources

    def check_iam_role_assignments(self) -> list[dict]:
        """Run IAM detection rules against subscription role assignments."""
        from app.detection.engine import evaluate_rules
        return evaluate_rules("AZURE", "IAM", self.fetch_role_assignments())

    def fetch_sql_servers(self) -> list[dict]:
        """Fetch SQL servers, firewall rules, and database TDE state."""
        client = SqlManagementClient(self._credential, self.subscription_id)
        resources: list[dict] = []
        try:
            for server in client.servers.list():
                resource_group_name = server.id.split("/resourceGroups/")[1].split("/")[0]
                firewall_rules: list[dict] = []
                try:
                    for rule in client.firewall_rules.list_by_server(resource_group_name, server.name):
                        firewall_rules.append({
                            "name":     rule.name,
                            "start_ip": rule.start_ip_address,
                            "end_ip":   rule.end_ip_address,
                        })
                except Exception as exc:
                    logger.warning(
                        "[AzureConnector] SQL firewall fetch failed for %s: %s",
                        server.name,
                        exc,
                    )

                databases: list[dict] = []
                try:
                    for database in client.databases.list_by_server(resource_group_name, server.name):
                        if database.name.lower() == "master":
                            continue
                        tde_state = "Unknown"
                        try:
                            tde = client.transparent_data_encryptions.get(
                                resource_group_name,
                                server.name,
                                database.name,
                                "current",
                            )
                            tde_state = str(getattr(tde, "status", "") or "")
                        except Exception as exc:
                            logger.warning(
                                "[AzureConnector] TDE fetch failed for %s/%s: %s",
                                server.name,
                                database.name,
                                exc,
                            )
                        databases.append({
                            "id":        database.id,
                            "name":      database.name,
                            "tde_state": tde_state,
                        })
                except Exception as exc:
                    logger.warning(
                        "[AzureConnector] SQL database fetch failed for %s: %s",
                        server.name,
                        exc,
                    )

                resources.append({
                    "id":                    server.id,
                    "name":                  server.name,
                    "location":              server.location,
                    "resource_group_name":   resource_group_name,
                    "public_network_access": str(getattr(server, "public_network_access", "") or ""),
                    "firewall_rules":        firewall_rules,
                    "databases":             databases,
                })
        except Exception as exc:
            logger.error("[AzureConnector] SQL server fetch failed: %s", exc)
        return resources

    def check_sql_misconfigurations(self) -> list[dict]:
        """Run database detection rules against SQL servers."""
        from app.detection.engine import evaluate_rules
        return evaluate_rules("AZURE", "DATABASE", self.fetch_sql_servers())

    def fetch_managed_disks(self) -> list[dict]:
        """Fetch managed disk network access policy state."""
        client = ComputeManagementClient(self._credential, self.subscription_id)
        resources: list[dict] = []
        try:
            for disk in client.disks.list():
                resources.append({
                    "id":                    disk.id,
                    "name":                  disk.name,
                    "location":              disk.location,
                    "resource_group_name":   disk.id.split("/resourceGroups/")[1].split("/")[0],
                    "network_access_policy": str(getattr(disk, "network_access_policy", "") or ""),
                })
        except Exception as exc:
            logger.error("[AzureConnector] Managed disk fetch failed: %s", exc)
        return resources

    def check_compute_misconfigurations(self) -> list[dict]:
        """Run compute detection rules against managed disks."""
        from app.detection.engine import evaluate_rules
        return evaluate_rules("AZURE", "COMPUTE", self.fetch_managed_disks())

    def remediate_storage_account_public_access(self, account_name: str, resource_group_name: str | None = None) -> dict:
        """Apply safe Azure storage remediation for public access and TLS settings."""
        client = StorageManagementClient(self._credential, self.subscription_id)
        try:
            account = client.storage_accounts.get_properties(
                resource_group_name or "",
                account_name,
            )
        except Exception as exc:
            raise RuntimeError(f"Failed to fetch storage account: {exc}") from exc

        if not resource_group_name:
            resource_group_name = account.id.split("/resourceGroups/")[1].split("/")[0]

        update_params = {
            "allow_blob_public_access": False,
            "enable_https_traffic_only": True,
            "minimum_tls_version": "TLS1_2",
        }

        try:
            client.storage_accounts.update(
                resource_group_name,
                account_name,
                update_params,
            )
        except Exception as exc:
            error_msg = str(exc)
            if "RoleAssignmentExists" in error_msg:
                logger.info(
                    "[AzureConnector] Role assignment already exists for %s (proceeding with verification)",
                    account_name,
                )
            else:
                raise RuntimeError(f"Failed to update storage account: {exc}") from exc

        try:
            refreshed = client.storage_accounts.get_properties(resource_group_name, account_name)
            verified = (
                getattr(refreshed, "allow_blob_public_access", True) is False
                and getattr(refreshed, "enable_https_traffic_only", False) is True
                and str(getattr(refreshed, "minimum_tls_version", "")) in {"TLS1_2", "TLS1_3"}
            )
            return {
                "success": True,
                "verified": verified,
                "message": "Azure storage remediation completed",
                "details": {
                    "public_blob_access_disabled": getattr(refreshed, "allow_blob_public_access", True) is False,
                    "https_only": getattr(refreshed, "enable_https_traffic_only", False) is True,
                    "tls_version": str(getattr(refreshed, "minimum_tls_version", "")),
                },
            }
        except Exception as exc:
            raise RuntimeError(f"Failed to verify storage remediation: {exc}") from exc

    def remediate_nsg_internet_rules(self, nsg_name: str, resource_group_name: str | None = None) -> dict:
        """Remove internet-open inbound rules from an Azure NSG for admin ports."""
        client = NetworkManagementClient(self._credential, self.subscription_id)
        try:
            nsg = client.network_security_groups.get(resource_group_name or "", nsg_name)
        except Exception as exc:
            raise RuntimeError(f"Failed to fetch NSG: {exc}") from exc

        if not resource_group_name:
            resource_group_name = nsg.id.split("/resourceGroups/")[1].split("/")[0]

        sanitized_rules = []
        for rule in list(getattr(nsg, "security_rules", []) or []):
            if getattr(rule, "direction", None) != "Inbound" or getattr(rule, "access", None) != "Allow":
                continue
            if getattr(rule, "source_address_prefix", "") in {"*", "Internet", "0.0.0.0/0", "Any"}:
                continue
            sanitized_rules.append(rule)

        nsg.security_rules = sanitized_rules

        try:
            nsg_ops = client.network_security_groups
            begin_update = getattr(nsg_ops, "begin_create_or_update", None)
            if callable(begin_update):
                poller = begin_update(resource_group_name, nsg_name, nsg)
                if hasattr(poller, "result"):
                    poller.result()
            else:
                create_or_update = getattr(nsg_ops, "create_or_update", None)
                if not callable(create_or_update):
                    raise RuntimeError(
                        "Azure Network SDK does not expose a supported NSG update method "
                        "(expected begin_create_or_update or create_or_update)."
                    )
                create_or_update(resource_group_name, nsg_name, nsg)
            refreshed = client.network_security_groups.get(resource_group_name, nsg_name)
            verified = not any(
                getattr(rule, "direction", None) == "Inbound"
                and getattr(rule, "access", None) == "Allow"
                and getattr(rule, "source_address_prefix", "") in {"*", "Internet", "0.0.0.0/0", "Any"}
                for rule in getattr(refreshed, "security_rules", []) or []
            )
            return {
                "success": True,
                "verified": verified,
                "message": "Azure NSG internet-open rules removed",
                "details": {"rules_remaining": len(sanitized_rules), "verified": verified},
            }
        except Exception as exc:
            raise RuntimeError(f"Failed to remediate NSG rules: {exc}") from exc

    def remediate_storage_soft_delete(
        self,
        account_name: str,
        resource_group_name: str | None = None,
        retention_days: int = 7,
    ) -> dict:
        """Enable blob soft delete on a storage account."""
        client = StorageManagementClient(self._credential, self.subscription_id)
        resource_group_name = self._resolve_resource_group(
            client.storage_accounts, resource_group_name, account_name,
        )
        try:
            client.blob_services.set_service_properties(
                resource_group_name,
                account_name,
                {
                    "delete_retention_policy": {
                        "enabled": True,
                        "days": retention_days,
                    },
                },
            )
            blob_props = client.blob_services.get_service_properties(resource_group_name, account_name)
            policy = getattr(blob_props, "delete_retention_policy", None)
            verified = bool(getattr(policy, "enabled", False))
            return {
                "success": True,
                "verified": verified,
                "message": "Blob soft delete enabled",
                "details": {"delete_retention_enabled": verified},
            }
        except Exception as exc:
            raise RuntimeError(f"Failed to enable blob soft delete: {exc}") from exc

    def remediate_storage_versioning(
        self,
        account_name: str,
        resource_group_name: str | None = None,
    ) -> dict:
        """Enable blob versioning on a storage account."""
        client = StorageManagementClient(self._credential, self.subscription_id)
        resource_group_name = self._resolve_resource_group(
            client.storage_accounts, resource_group_name, account_name,
        )
        try:
            client.blob_services.set_service_properties(
                resource_group_name,
                account_name,
                {"is_versioning_enabled": True},
            )
            blob_props = client.blob_services.get_service_properties(resource_group_name, account_name)
            verified = bool(getattr(blob_props, "is_versioning_enabled", False))
            return {
                "success": True,
                "verified": verified,
                "message": "Blob versioning enabled",
                "details": {"versioning_enabled": verified},
            }
        except Exception as exc:
            raise RuntimeError(f"Failed to enable blob versioning: {exc}") from exc

    def remediate_storage_network_firewall(
        self,
        account_name: str,
        resource_group_name: str | None = None,
    ) -> dict:
        """Set storage account default network rule to Deny."""
        client = StorageManagementClient(self._credential, self.subscription_id)
        resource_group_name = self._resolve_resource_group(
            client.storage_accounts, resource_group_name, account_name,
        )
        try:
            client.storage_accounts.update(
                resource_group_name,
                account_name,
                {"network_rule_set": {"default_action": "Deny"}},
            )
            refreshed = client.storage_accounts.get_properties(resource_group_name, account_name)
            network_rule_set = getattr(refreshed, "network_rule_set", None)
            default_action = str(getattr(network_rule_set, "default_action", "") or "")
            verified = default_action.lower() == "deny"
            return {
                "success": True,
                "verified": verified,
                "message": "Storage account network default action set to Deny",
                "details": {"network_default_action": default_action},
            }
        except Exception as exc:
            raise RuntimeError(f"Failed to restrict storage network access: {exc}") from exc

    def remediate_role_assignment(
        self,
        role_assignment_id: str,
        bootstrap_app_id: str | None = None,
        bootstrap_object_id: str | None = None,
        resource_group_name: str | None = None,
    ) -> dict:
        """Remove a subscription-scoped role assignment, preserving access at resource-group scope."""
        marker = "/providers/Microsoft.Authorization/roleAssignments/"
        if marker not in role_assignment_id:
            raise RuntimeError(f"Invalid role assignment resource id: {role_assignment_id}")
        scope, assignment_name = role_assignment_id.split(marker, 1)
        client = AuthorizationManagementClient(self._credential, self.subscription_id)

        try:
            assignment = client.role_assignments.get(scope, assignment_name)
        except Exception as exc:
            raise RuntimeError(f"Failed to fetch role assignment: {exc}") from exc

        target_principal_id = assignment.principal_id
        target_principal_type = str(getattr(assignment, "principal_type", "") or "ServicePrincipal")
        role_name = _role_name_from_definition_id(assignment.role_definition_id or "")
        subscription_scope = f"/subscriptions/{self.subscription_id}".lower()
        is_subscription_assignment = scope.rstrip("/").lower() == subscription_scope

        if is_subscription_assignment:
            resource_group = resource_group_name or self._default_resource_group_name()
            rg_scope = f"/subscriptions/{self.subscription_id}/resourceGroups/{resource_group}"
            self._ensure_role_at_scope(
                principal_id=target_principal_id,
                role_name="Contributor",
                scope=rg_scope,
                principal_type=target_principal_type,
            )

        try:
            client.role_assignments.delete(scope, assignment_name)
        except Exception as exc:
            error_msg = str(exc)
            if not _is_last_rbac_admin_error(error_msg):
                raise RuntimeError(f"Failed to delete role assignment: {error_msg}") from exc

            bootstrap_principal_id = self._resolve_bootstrap_principal_id(
                bootstrap_object_id=bootstrap_object_id,
                bootstrap_app_id=bootstrap_app_id,
                excluded_principal_id=target_principal_id,
            )
            self._create_role_assignment(
                scope=scope,
                role_name="User Access Administrator",
                principal_id=bootstrap_principal_id,
                principal_type="User",
            )
            try:
                client.role_assignments.delete(scope, assignment_name)
            except Exception as retry_exc:
                raise RuntimeError(
                    f"Failed to delete role assignment after bootstrap admin creation: {retry_exc}"
                ) from retry_exc

        verified = self._verify_subscription_role_removed(
            principal_id=target_principal_id,
            role_name=role_name,
        )
        return {
            "success": True,
            "verified": verified,
            "message": (
                f"Subscription-scoped {role_name or 'role'} assignment removed; "
                f"Contributor access retained at resource group scope."
            ),
            "details": {
                "scope": scope,
                "assignment_name": assignment_name,
                "role_name": role_name,
                "verified": verified,
            },
        }

    def discover_remediation_bootstrap_object_id(self, client_id: str | None = None) -> str | None:
        """Find a user object ID that can temporarily hold subscription Owner during IAM remediation."""
        excluded: str | None = None
        if client_id:
            try:
                excluded = self.resolve_service_principal_object_id(client_id)
            except Exception as exc:
                logger.warning("[AzureConnector] Could not resolve service principal object id: %s", exc)

        candidates: list[str] = []
        candidates.extend(self._list_subscription_user_admin_ids())
        candidates.extend(self._list_subscription_user_principal_ids())
        try:
            resource_group = self._default_resource_group_name()
            rg_scope = f"/subscriptions/{self.subscription_id}/resourceGroups/{resource_group}"
            candidates.extend(self._list_scope_user_principal_ids(rg_scope))
        except Exception as exc:
            logger.warning("[AzureConnector] Could not list resource group user principals: %s", exc)
        if client_id:
            try:
                candidates.extend(self.get_service_principal_owner_ids(client_id))
            except Exception as exc:
                logger.warning("[AzureConnector] Could not load enterprise app owners: %s", exc)
        try:
            candidates.extend(self._list_global_admin_object_ids())
        except Exception as exc:
            logger.warning("[AzureConnector] Could not load Entra global admins: %s", exc)
        try:
            candidates.extend(self._list_directory_user_object_ids())
        except Exception as exc:
            logger.warning("[AzureConnector] Could not list directory users: %s", exc)

        for candidate in candidates:
            if candidate and candidate != excluded:
                return candidate
        return None

    def _default_resource_group_name(self) -> str:
        client = ResourceManagementClient(self._credential, self.subscription_id)
        groups = list(client.resource_groups.list())
        if not groups:
            raise RuntimeError("No resource groups found in subscription")
        preferred_names = ("rg-fyp-demo",)
        for preferred in preferred_names:
            for group in groups:
                if group.name.lower() == preferred:
                    return group.name
        for group in groups:
            if any(token in group.name.lower() for token in ("fyp", "demo")):
                return group.name
        return groups[0].name

    def _list_subscription_user_admin_ids(self) -> list[str]:
        client = AuthorizationManagementClient(self._credential, self.subscription_id)
        subscription_scope = f"/subscriptions/{self.subscription_id}".lower()
        admin_ids: list[str] = []
        seen: set[str] = set()
        for assignment in client.role_assignments.list_for_subscription():
            if str(getattr(assignment, "principal_type", "") or "").lower() != "user":
                continue
            if assignment.scope.rstrip("/").lower() != subscription_scope:
                continue
            role_name = _role_name_from_definition_id(assignment.role_definition_id or "")
            if role_name not in {"Owner", "User Access Administrator"}:
                continue
            if assignment.principal_id in seen:
                continue
            seen.add(assignment.principal_id)
            admin_ids.append(assignment.principal_id)
        return admin_ids

    def _list_subscription_user_principal_ids(self) -> list[str]:
        client = AuthorizationManagementClient(self._credential, self.subscription_id)
        user_ids: list[str] = []
        seen: set[str] = set()
        for assignment in client.role_assignments.list_for_subscription():
            if str(getattr(assignment, "principal_type", "") or "").lower() != "user":
                continue
            if assignment.principal_id in seen:
                continue
            seen.add(assignment.principal_id)
            user_ids.append(assignment.principal_id)
        return user_ids

    def _list_scope_user_principal_ids(self, scope: str) -> list[str]:
        client = AuthorizationManagementClient(self._credential, self.subscription_id)
        user_ids: list[str] = []
        seen: set[str] = set()
        for assignment in client.role_assignments.list_for_scope(scope):
            if str(getattr(assignment, "principal_type", "") or "").lower() != "user":
                continue
            if assignment.principal_id in seen:
                continue
            seen.add(assignment.principal_id)
            user_ids.append(assignment.principal_id)
        return user_ids

    def _list_global_admin_object_ids(self) -> list[str]:
        template_id = "62e90394-69f5-4237-9190-012177145e10"
        data = self._graph_get(
            f"/directoryRoles?$filter=roleTemplateId eq '{template_id}'&$select=id"
        )
        roles = data.get("value", [])
        if not roles:
            return []
        role_id = roles[0]["id"]
        members = self._graph_get(f"/directoryRoles/{role_id}/members?$select=id")
        return [item["id"] for item in members.get("value", []) if item.get("id")]

    def _list_directory_user_object_ids(self) -> list[str]:
        data = self._graph_get("/users?$top=10&$select=id,accountEnabled")
        return [
            user["id"]
            for user in data.get("value", [])
            if user.get("id") and user.get("accountEnabled", True)
        ]

    def _ensure_role_at_scope(
        self,
        principal_id: str,
        role_name: str,
        scope: str,
        principal_type: str,
    ) -> None:
        client = AuthorizationManagementClient(self._credential, self.subscription_id)
        for assignment in client.role_assignments.list_for_scope(scope):
            if assignment.principal_id != principal_id:
                continue
            if _role_name_from_definition_id(assignment.role_definition_id or "") == role_name:
                return
        self._create_role_assignment(
            scope=scope,
            role_name=role_name,
            principal_id=principal_id,
            principal_type=principal_type,
        )

    def _builtin_role_definition_id(self, role_name: str) -> str:
        cached = self._role_definition_cache.get(role_name)
        if cached:
            return cached

        client = AuthorizationManagementClient(self._credential, self.subscription_id)
        scopes_to_try = (
            f"/subscriptions/{self.subscription_id}",
            "/providers/Microsoft.Authorization",
        )
        for lookup_scope in scopes_to_try:
            try:
                for role_def in client.role_definitions.list(
                    lookup_scope,
                    filter=f"roleName eq '{role_name}'",
                ):
                    if (role_def.role_name or "").lower() != role_name.lower():
                        continue
                    if role_def.id:
                        self._role_definition_cache[role_name] = role_def.id
                        return role_def.id
            except Exception as exc:
                logger.warning(
                    "[AzureConnector] Role definition lookup failed for %s at %s: %s",
                    role_name,
                    lookup_scope,
                    exc,
                )

        guid = _BUILTIN_ROLE_GUIDS.get(role_name.lower())
        if guid:
            role_definition_id = (
                f"/providers/Microsoft.Authorization/roleDefinitions/{_normalize_guid(guid)}"
            )
            self._role_definition_cache[role_name] = role_definition_id
            return role_definition_id

        raise RuntimeError(f"Built-in Azure role definition not found: {role_name}")

    def _verify_subscription_role_removed(self, principal_id: str, role_name: str) -> bool:
        client = AuthorizationManagementClient(self._credential, self.subscription_id)
        subscription_scope = f"/subscriptions/{self.subscription_id}".lower()
        for assignment in client.role_assignments.list_for_subscription():
            if assignment.principal_id != principal_id:
                continue
            if assignment.scope.rstrip("/").lower() != subscription_scope:
                continue
            if _role_name_from_definition_id(assignment.role_definition_id or "") == role_name:
                return False
        return True

    def _graph_get(self, path: str) -> dict:
        token = self._credential.get_token("https://graph.microsoft.com/.default").token
        response = httpx.get(
            f"https://graph.microsoft.com/v1.0{path}",
            headers={"Authorization": f"Bearer {token}"},
            timeout=30.0,
        )
        if response.status_code >= 400:
            raise RuntimeError(f"Microsoft Graph request failed: {response.text}")
        return response.json()

    def resolve_service_principal_object_id(self, app_id: str) -> str:
        data = self._graph_get(f"/servicePrincipals?$filter=appId eq '{app_id}'&$select=id")
        values = data.get("value", [])
        if not values:
            raise RuntimeError(f"Service principal not found for appId {app_id}")
        return values[0]["id"]

    def get_service_principal_owner_ids(self, app_id: str) -> list[str]:
        service_principal_id = self.resolve_service_principal_object_id(app_id)
        data = self._graph_get(f"/servicePrincipals/{service_principal_id}/owners?$select=id")
        return [item["id"] for item in data.get("value", []) if item.get("id")]

    def _resolve_bootstrap_principal_id(
        self,
        bootstrap_object_id: str | None = None,
        bootstrap_app_id: str | None = None,
        excluded_principal_id: str | None = None,
    ) -> str:
        if bootstrap_object_id and bootstrap_object_id != excluded_principal_id:
            return bootstrap_object_id

        bootstrap = self.discover_remediation_bootstrap_object_id(bootstrap_app_id)
        if bootstrap and bootstrap != excluded_principal_id:
            return bootstrap

        raise RuntimeError(
            "Cannot automatically remediate the last subscription RBAC admin assignment because "
            "no alternate admin user was found. Add your Azure user Object ID in Cloud Accounts "
            "(optional IAM remediation field), or re-validate the account after granting the "
            "enterprise application Microsoft Graph Application.Read.All and Directory.Read.All."
        )

    def _create_role_assignment(
        self,
        scope: str,
        principal_id: str,
        principal_type: str = "User",
        role_name: str | None = None,
        role_definition_guid: str | None = None,
    ) -> str:
        client = AuthorizationManagementClient(self._credential, self.subscription_id)
        if role_name:
            role_definition_id = self._builtin_role_definition_id(role_name)
        elif role_definition_guid:
            role_definition_id = (
                f"/providers/Microsoft.Authorization/roleDefinitions/"
                f"{_normalize_guid(role_definition_guid)}"
            )
        else:
            raise RuntimeError("Role assignment requires role_name or role_definition_guid")

        assignment_name = str(uuid.uuid4())
        client.role_assignments.create(
            scope,
            assignment_name,
            {
                "role_definition_id": role_definition_id,
                "principal_id": principal_id,
                "principal_type": principal_type,
            },
        )
        return assignment_name

    def remediate_sql_public_network_access(
        self,
        server_name: str,
        resource_group_name: str | None = None,
    ) -> dict:
        """Disable public network access on an Azure SQL server."""
        client = SqlManagementClient(self._credential, self.subscription_id)
        resource_group_name = self._resolve_sql_resource_group(client, resource_group_name, server_name)
        try:
            poller = client.servers.begin_update(
                resource_group_name,
                server_name,
                {"public_network_access": "Disabled"},
            )
            if hasattr(poller, "result"):
                poller.result()
            refreshed = client.servers.get(resource_group_name, server_name)
            access = str(getattr(refreshed, "public_network_access", "") or "")
            verified = access.lower() == "disabled"
            return {
                "success": True,
                "verified": verified,
                "message": "SQL server public network access disabled",
                "details": {"public_network_access": access},
            }
        except Exception as exc:
            raise RuntimeError(f"Failed to disable SQL public network access: {exc}") from exc

    def remediate_sql_firewall_rules(
        self,
        server_name: str,
        resource_group_name: str | None,
        start_ip: str,
        end_ip: str,
    ) -> dict:
        """Delete SQL firewall rules matching the given IP range."""
        client = SqlManagementClient(self._credential, self.subscription_id)
        resource_group_name = self._resolve_sql_resource_group(client, resource_group_name, server_name)
        deleted: list[str] = []
        try:
            for rule in list(client.firewall_rules.list_by_server(resource_group_name, server_name)):
                if rule.start_ip_address != start_ip or rule.end_ip_address != end_ip:
                    continue
                client.firewall_rules.delete(resource_group_name, server_name, rule.name)
                deleted.append(rule.name)
            remaining = [
                rule.name
                for rule in client.firewall_rules.list_by_server(resource_group_name, server_name)
                if rule.start_ip_address == start_ip and rule.end_ip_address == end_ip
            ]
            verified = not remaining
            return {
                "success": True,
                "verified": verified,
                "message": "Matching SQL firewall rules removed",
                "details": {"deleted_rules": deleted, "remaining_matches": remaining},
            }
        except Exception as exc:
            raise RuntimeError(f"Failed to remove SQL firewall rules: {exc}") from exc

    def remediate_sql_tde(
        self,
        server_name: str,
        database_name: str,
        resource_group_name: str | None = None,
    ) -> dict:
        """Enable Transparent Data Encryption on an Azure SQL database."""
        client = SqlManagementClient(self._credential, self.subscription_id)
        resource_group_name = self._resolve_sql_resource_group(client, resource_group_name, server_name)
        try:
            poller = client.transparent_data_encryptions.begin_create_or_update(
                resource_group_name,
                server_name,
                database_name,
                "current",
                {"status": "Enabled"},
            )
            if hasattr(poller, "result"):
                poller.result()
            tde = client.transparent_data_encryptions.get(
                resource_group_name,
                server_name,
                database_name,
                "current",
            )
            state = str(getattr(tde, "status", "") or "")
            verified = state.lower() == "enabled"
            return {
                "success": True,
                "verified": verified,
                "message": "Transparent Data Encryption enabled on database",
                "details": {"tde_state": state},
            }
        except Exception as exc:
            raise RuntimeError(f"Failed to enable SQL TDE: {exc}") from exc

    def remediate_managed_disk_network_access(
        self,
        disk_name: str,
        resource_group_name: str | None = None,
    ) -> dict:
        """Restrict managed disk network access policy to DenyAll."""
        client = ComputeManagementClient(self._credential, self.subscription_id)
        resource_group_name = self._resolve_disk_resource_group(client, resource_group_name, disk_name)
        try:
            disk = client.disks.get(resource_group_name, disk_name)
            disk.network_access_policy = "DenyAll"
            poller = client.disks.begin_create_or_update(resource_group_name, disk_name, disk)
            if hasattr(poller, "result"):
                poller.result()
            refreshed = client.disks.get(resource_group_name, disk_name)
            policy = str(getattr(refreshed, "network_access_policy", "") or "")
            verified = policy == "DenyAll"
            return {
                "success": True,
                "verified": verified,
                "message": "Managed disk network access restricted to DenyAll",
                "details": {"network_access_policy": policy},
            }
        except Exception as exc:
            raise RuntimeError(f"Failed to restrict managed disk network access: {exc}") from exc

    def _resolve_resource_group(self, accounts_client, resource_group_name: str | None, account_name: str) -> str:
        if resource_group_name:
            return resource_group_name
        account = accounts_client.get_properties("", account_name)
        return account.id.split("/resourceGroups/")[1].split("/")[0]

    def _resolve_sql_resource_group(self, client, resource_group_name: str | None, server_name: str) -> str:
        if resource_group_name:
            return resource_group_name
        for server in client.servers.list():
            if server.name == server_name:
                return server.id.split("/resourceGroups/")[1].split("/")[0]
        raise RuntimeError(f"SQL server not found: {server_name}")

    def _resolve_disk_resource_group(self, client, resource_group_name: str | None, disk_name: str) -> str:
        if resource_group_name:
            return resource_group_name
        for disk in client.disks.list():
            if disk.name == disk_name:
                return disk.id.split("/resourceGroups/")[1].split("/")[0]
        raise RuntimeError(f"Managed disk not found: {disk_name}")
