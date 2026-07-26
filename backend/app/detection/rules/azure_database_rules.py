"""Azure SQL Database detection rules."""
from app.detection.engine import register_rule


def _sql_server_finding(server: dict, **overrides) -> dict:
    base = {
        "provider":      "AZURE",
        "resource_id":   server["id"],
        "resource_name": server["name"],
        "category":      "DATABASE",
        "service":       "SqlServer",
        "region":        server.get("location", ""),
    }
    base.update(overrides)
    return base


@register_rule(
    rule_id="AZ-DB-001",
    provider="AZURE",
    category="DATABASE",
    name="SQL server public network access enabled",
)
def check_sql_public_network_access(resources: list[dict]) -> list[dict]:
    """Flags SQL servers with publicNetworkAccess enabled."""
    findings: list[dict] = []
    for server in resources:
        access = str(server.get("public_network_access", "")).lower()
        if access != "enabled":
            continue
        findings.append(_sql_server_finding(
            server,
            issues=["SQL server public network access is enabled"],
            evidence=f"publicNetworkAccess: {server.get('public_network_access', 'Enabled')}",
            rule_id="AZ-DB-001",
            control_id="CIS-AZURE-4.1",
            control_name="Ensure SQL server public network access is disabled",
            severity="CRITICAL",
            remediation="Set publicNetworkAccess to Disabled on the SQL server.",
        ))
    return findings


@register_rule(
    rule_id="AZ-DB-002",
    provider="AZURE",
    category="DATABASE",
    name="SQL server firewall open to internet",
)
def check_sql_firewall_internet_open(resources: list[dict]) -> list[dict]:
    """Flags SQL firewall rules allowing the entire internet (0.0.0.0–255.255.255.255)."""
    findings: list[dict] = []
    for server in resources:
        for rule in server.get("firewall_rules", []):
            if rule.get("start_ip") != "0.0.0.0" or rule.get("end_ip") != "255.255.255.255":
                continue
            findings.append(_sql_server_finding(
                server,
                issues=[f"Firewall rule '{rule.get('name', '?')}' allows entire internet"],
                evidence=(
                    f"firewallRule:{rule.get('name', '?')} "
                    f"startIp={rule.get('start_ip')} endIp={rule.get('end_ip')}"
                ),
                rule_id="AZ-DB-002",
                control_id="CIS-AZURE-4.2",
                control_name="Ensure no SQL firewall rules allow access from 0.0.0.0/0",
                severity="CRITICAL",
                remediation="Remove or restrict firewall rules that allow 0.0.0.0–255.255.255.255.",
            ))
    return findings


@register_rule(
    rule_id="AZ-DB-003",
    provider="AZURE",
    category="DATABASE",
    name="SQL server allows Azure services firewall bypass",
)
def check_sql_firewall_azure_services(resources: list[dict]) -> list[dict]:
    """Flags SQL firewall rules allowing all Azure services (0.0.0.0–0.0.0.0)."""
    findings: list[dict] = []
    for server in resources:
        for rule in server.get("firewall_rules", []):
            if rule.get("start_ip") != "0.0.0.0" or rule.get("end_ip") != "0.0.0.0":
                continue
            findings.append(_sql_server_finding(
                server,
                issues=[f"Firewall rule '{rule.get('name', '?')}' allows all Azure services"],
                evidence=(
                    f"firewallRule:{rule.get('name', '?')} "
                    f"startIp={rule.get('start_ip')} endIp={rule.get('end_ip')}"
                ),
                rule_id="AZ-DB-003",
                control_id="CIS-AZURE-4.3",
                control_name="Ensure SQL firewall does not allow unrestricted Azure services access",
                severity="HIGH",
                remediation="Remove Allow Azure services rule or replace with specific IP/VNet rules.",
            ))
    return findings


@register_rule(
    rule_id="AZ-DB-004",
    provider="AZURE",
    category="DATABASE",
    name="SQL database transparent data encryption disabled",
)
def check_sql_tde_disabled(resources: list[dict]) -> list[dict]:
    """Flags user databases without Transparent Data Encryption enabled."""
    findings: list[dict] = []
    for server in resources:
        for database in server.get("databases", []):
            if str(database.get("tde_state", "")).lower() != "disabled":
                continue
            findings.append({
                "provider":      "AZURE",
                "resource_id":   database["id"],
                "resource_name": f"{server['name']}/{database['name']}",
                "category":      "DATABASE",
                "service":       "SqlDatabase",
                "region":        server.get("location", ""),
                "issues":        [f"TDE is disabled on database '{database['name']}'"],
                "evidence":      f"transparentDataEncryption.state: {database.get('tde_state', 'Disabled')}",
                "rule_id":       "AZ-DB-004",
                "control_id":    "CIS-AZURE-4.4",
                "control_name":  "Ensure SQL database transparent data encryption is enabled",
                "severity":      "MEDIUM",
                "remediation":   "Enable Transparent Data Encryption on the SQL database.",
            })
    return findings
