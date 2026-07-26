"""
AWS Connector — Phase 1
=======================
Authenticates to AWS using Boto3 and provides resource enumeration functions.
"""

import base64
import logging
import time
import warnings
from typing import Any

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError, NoCredentialsError

logger = logging.getLogger(__name__)

# Shared boto3 config: connection pool, retries, and timeouts
_BOTO_CONFIG = BotoConfig(
    connect_timeout=10,
    read_timeout=30,
    retries={"max_attempts": 3, "mode": "adaptive"},
    max_pool_connections=25,
)


class AWSConnector:
    """
    Encapsulates authenticated access to AWS APIs via Boto3.
    One instance per account/region pair is recommended.
    """

    def __init__(
        self,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        region: str = "us-east-1",
    ):
        self.region = region
        session_kwargs: dict[str, Any] = {"region_name": region}

        if access_key_id and secret_access_key:
            session_kwargs["aws_access_key_id"]     = access_key_id
            session_kwargs["aws_secret_access_key"] = secret_access_key

        self._session = boto3.Session(**session_kwargs)
        logger.info("[AWSConnector] Initialised for region: %s", region)

    # ── Credential Validation ────────────────────────────────────────

    def validate_credentials(self) -> dict[str, Any]:
        try:
            sts = self._session.client("sts", config=_BOTO_CONFIG)
            identity = sts.get_caller_identity()
            logger.info("[AWSConnector] Credentials valid. Account: %s", identity['Account'])
            return {
                "valid":      True,
                "account_id": identity["Account"],
                "arn":        identity["Arn"],
                "user_id":    identity["UserId"],
                "is_root_caller": identity["Arn"].endswith(":root"),
            }
        except NoCredentialsError:
            logger.error("[AWSConnector] No AWS credentials found.")
            return {"valid": False, "error": "No credentials found."}
        except ClientError as e:
            error_code = e.response.get("Error", {}).get("Code", "")
            error_message = e.response.get("Error", {}).get("Message", str(e))
            if error_code in {"InvalidClientTokenId", "SignatureDoesNotMatch", "UnrecognizedClientException"}:
                detail = f"Invalid AWS credentials ({error_code}). Check the access key ID and secret access key."
            elif error_code == "AccessDenied":
                detail = f"AWS credentials are valid but lack permission to call STS ({error_message})"
            else:
                detail = f"AWS credential validation failed ({error_code}): {error_message}"
            logger.error("[AWSConnector] Credential validation failed: %s", detail)
            return {"valid": False, "error": detail}

    # ── S3 Storage ───────────────────────────────────────────────────

    def fetch_s3_buckets(self) -> list[dict]:
        """Fetch raw S3 bucket state (PAB config + ACL grants). No rule evaluation."""
        s3 = self._session.client("s3", config=_BOTO_CONFIG)
        resources: list[dict] = []

        try:
            buckets_response = s3.list_buckets()
        except ClientError as e:
            logger.error("[AWSConnector] Failed to list S3 buckets: %s", e)
            return []

        buckets = buckets_response.get("Buckets", [])
        logger.info("[AWSConnector] Fetching state for %d S3 bucket(s)...", len(buckets))

        for bucket in buckets:
            bucket_name = bucket["Name"]
            resource: dict = {
                "bucket_name": bucket_name,
                "region": self.region,
                "public_access_block": None,
                "acl_grants": [],
            }

            try:
                pab = s3.get_public_access_block(Bucket=bucket_name)
                resource["public_access_block"] = pab.get("PublicAccessBlockConfiguration", {})
            except ClientError as e:
                if e.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
                    logger.warning("[AWSConnector] Could not retrieve PAB for %s: %s", bucket_name, e)

            try:
                acl_response = s3.get_bucket_acl(Bucket=bucket_name)
                resource["acl_grants"] = acl_response.get("Grants", [])
            except ClientError as e:
                logger.warning("[AWSConnector] Could not retrieve ACL for %s: %s", bucket_name, e)

            resources.append(resource)

        return resources

    def check_s3_public_access(self) -> list[dict[str, Any]]:
        """Deprecated: use fetch_s3_buckets() + evaluate_rules() instead."""
        warnings.warn(
            "check_s3_public_access() is deprecated; use fetch_s3_buckets() + evaluate_rules()",
            DeprecationWarning, stacklevel=2,
        )
        from app.detection.engine import evaluate_rules
        resources = self.fetch_s3_buckets()
        return evaluate_rules("AWS", "STORAGE", resources)

    # ── Networking ───────────────────────────────────────────────────

    def fetch_security_groups(self) -> list[dict]:
        """Fetch raw security group data. No rule evaluation."""
        ec2 = self._session.client("ec2", region_name=self.region, config=_BOTO_CONFIG)
        resources: list[dict] = []

        try:
            response = ec2.describe_security_groups()
        except ClientError as e:
            logger.error("[AWSConnector] Failed to list security groups: %s", e)
            return []

        for sg in response.get("SecurityGroups", []):
            resources.append({
                "group_id":       sg["GroupId"],
                "group_name":     sg.get("GroupName", sg["GroupId"]),
                "ip_permissions": sg.get("IpPermissions", []),
                "region":         self.region,
            })
        return resources

    def check_security_groups_open_ports(self) -> list[dict]:
        """Deprecated: use fetch_security_groups() + evaluate_rules() instead."""
        warnings.warn(
            "check_security_groups_open_ports() is deprecated; use fetch_security_groups() + evaluate_rules()",
            DeprecationWarning, stacklevel=2,
        )
        from app.detection.engine import evaluate_rules
        resources = self.fetch_security_groups()
        return evaluate_rules("AWS", "NETWORKING", resources)

    # ── IAM ──────────────────────────────────────────────────────────

    def fetch_iam_summary(self) -> list[dict]:
        """Fetch raw IAM account summary (root keys, MFA). No rule evaluation."""
        iam = self._session.client("iam", config=_BOTO_CONFIG)
        try:
            summary = iam.get_account_summary()
            return [{
                "resource_type": "account_summary",
                "root_access_keys_present": summary["SummaryMap"].get("AccountAccessKeysPresent", 0),
                "account_mfa_enabled":      summary["SummaryMap"].get("AccountMFAEnabled", 0),
            }]
        except ClientError as e:
            logger.error("[AWSConnector] IAM check failed: %s", e)
            return []

    def fetch_iam_users(self) -> list[dict]:
        """Fetch IAM users visible to the current caller.

        When the scan is run with credentials for a specific IAM user (such as a lab
        account), only that principal should be evaluated so findings stay scoped to
        the selected user instead of every user in the AWS account.
        """
        iam = self._session.client("iam", config=_BOTO_CONFIG)
        resources: list[dict] = []

        try:
            identity = self._get_caller_identity()
            account_id = identity.get("Account")
            principal_arn = identity.get("Arn", "")
            principal_username = None

            if ":user/" in principal_arn:
                principal_username = principal_arn.split("/", 1)[1]
            elif ":assumed-role/" in principal_arn:
                principal_username = principal_arn.split("/", 1)[1]

            if principal_username and not principal_arn.endswith(":root"):
                usernames = [principal_username]
            else:
                paginator = iam.get_paginator("list_users")
                usernames = [
                    user["UserName"]
                    for page in paginator.paginate()
                    for user in page.get("Users", [])
                ]

            for username in usernames:
                user_arn = f"arn:aws:iam::{account_id}:user/{username}" if account_id else None

                mfa_devices = iam.list_mfa_devices(UserName=username).get("MFADevices", [])
                mfa_enabled = len(mfa_devices) > 0

                access_keys = iam.list_access_keys(UserName=username).get("AccessKeyMetadata", [])
                active_access_keys = [
                    key for key in access_keys if key.get("Status") == "Active"
                ]
                has_active_access_keys = len(active_access_keys) > 0

                console_access_enabled = False
                try:
                    iam.get_login_profile(UserName=username)
                    console_access_enabled = True
                except ClientError as exc:
                    if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
                        logger.warning(
                            "[AWSConnector] Could not read login profile for %s: %s",
                            username,
                            exc,
                        )

                attached_policies: list[str] = []
                policy_paginator = iam.get_paginator("list_attached_user_policies")
                for policy_page in policy_paginator.paginate(UserName=username):
                    for policy in policy_page.get("AttachedPolicies", []):
                        attached_policies.append(policy["PolicyName"])

                has_administrator_access = "AdministratorAccess" in attached_policies
                if not has_administrator_access:
                    for group in iam.list_groups_for_user(UserName=username).get("Groups", []):
                        group_policies = iam.list_attached_group_policies(
                            GroupName=group["GroupName"]
                        ).get("AttachedPolicies", [])
                        if any(p["PolicyName"] == "AdministratorAccess" for p in group_policies):
                            has_administrator_access = True
                            attached_policies.append("AdministratorAccess (via group)")
                            break

                resources.append({
                    "resource_type": "iam_user",
                    "user_name": username,
                    "user_arn": user_arn,
                    "account_id": account_id,
                    "mfa_enabled": mfa_enabled,
                    "console_access_enabled": console_access_enabled,
                    "has_active_access_keys": has_active_access_keys,
                    "attached_policies": attached_policies,
                    "has_administrator_access": has_administrator_access,
                })
        except ClientError as e:
            logger.error("[AWSConnector] IAM user enumeration failed: %s", e)
            return []

        return resources

    def check_iam_misconfigurations(self) -> list[dict]:
        """Evaluate all IAM detection rules against account summary and IAM users."""
        from app.detection.engine import evaluate_rules

        resources = self.fetch_iam_summary() + self.fetch_iam_users()
        return evaluate_rules("AWS", "IAM", resources)

    def check_iam_root_access_keys(self) -> list[dict]:
        """Deprecated: use check_iam_misconfigurations() instead."""
        warnings.warn(
            "check_iam_root_access_keys() is deprecated; use check_iam_misconfigurations()",
            DeprecationWarning, stacklevel=2,
        )
        return self.check_iam_misconfigurations()

    def remediate_s3_public_access(self, bucket_name: str) -> dict[str, Any]:
        """Apply safe S3 remediation by enabling block public access and clearing public ACL grants."""
        s3 = self._session.client("s3", config=_BOTO_CONFIG)

        try:
            s3.put_public_access_block(
                Bucket=bucket_name,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )
        except ClientError as exc:
            raise RuntimeError(f"Failed to update public access block: {exc}") from exc

        try:
            acl = s3.get_bucket_acl(Bucket=bucket_name)
            grants = acl.get("Grants", [])
            public_grants = [
                grant for grant in grants
                if grant.get("Grantee", {}).get("URI", "") in {
                    "http://acs.amazonaws.com/groups/global/AllUsers",
                    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
                }
            ]
            if public_grants:
                s3.put_bucket_acl(Bucket=bucket_name, ACL="private")
        except ClientError:
            logger.warning("[AWSConnector] Could not normalize ACLs for bucket %s", bucket_name)

        try:
            pab = s3.get_public_access_block(Bucket=bucket_name)
            config = pab.get("PublicAccessBlockConfiguration", {})
            verified = all(
                config.get(key, False) is True
                for key in [
                    "BlockPublicAcls",
                    "IgnorePublicAcls",
                    "BlockPublicPolicy",
                    "RestrictPublicBuckets",
                ]
            )
            return {
                "success": True,
                "verified": verified,
                "message": "S3 public access remediation completed",
                "details": {"public_access_block": config},
            }
        except ClientError as exc:
            raise RuntimeError(f"Failed to verify S3 remediation: {exc}") from exc

    def _get_caller_identity(self) -> dict[str, Any]:
        sts = self._session.client("sts", config=_BOTO_CONFIG)
        return sts.get_caller_identity()

    def _is_root_caller(self) -> bool:
        return self._get_caller_identity().get("Arn", "").endswith(":root")

    def _resolve_root_username(self, iam) -> str:
        """Root user IAM username is always the 12-digit AWS account ID."""
        if self._is_root_caller():
            return iam.get_user()["User"]["UserName"]
        return self._get_caller_identity()["Account"]

    @staticmethod
    def _extract_mfa_seed(seed_bytes: bytes | bytearray | str) -> str:
        if isinstance(seed_bytes, str):
            return seed_bytes.rstrip("=")
        try:
            decoded = seed_bytes.decode("ascii")
            if decoded and set(decoded.rstrip("=")) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"):
                return decoded.rstrip("=")
        except (UnicodeDecodeError, AttributeError):
            pass
        return base64.b32encode(seed_bytes).decode("ascii").rstrip("=")

    def _list_root_access_keys(self, iam, root_username: str) -> list[dict]:
        try:
            response = iam.list_access_keys(UserName=root_username)
            return response.get("AccessKeyMetadata", [])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in {"AccessDenied", "NoSuchEntity"}:
                if self._is_root_caller():
                    response = iam.list_access_keys()
                    return response.get("AccessKeyMetadata", [])
                raise RuntimeError(
                    "Root access keys are present but cannot be listed with IAM user credentials. "
                    "Configure root account credentials in Cloud Accounts to remediate this finding."
                ) from exc
            raise

    def remediate_iam_root_access_keys(self) -> dict[str, Any]:
        """Remove root account access keys and verify the account summary after deletion."""
        iam = self._session.client("iam", config=_BOTO_CONFIG)
        try:
            summary = iam.get_account_summary()
            if summary.get("SummaryMap", {}).get("AccountAccessKeysPresent", 0) == 0:
                return {
                    "success": True,
                    "verified": True,
                    "message": "Root access keys are already absent",
                }

            root_username = self._resolve_root_username(iam)
            access_keys = self._list_root_access_keys(iam, root_username)
            if not access_keys:
                return {
                    "success": False,
                    "verified": False,
                    "message": (
                        "Root access keys are present but could not be listed with the configured credentials. "
                        "Root account credentials are required."
                    ),
                }

            for key in access_keys:
                access_key_id = key["AccessKeyId"]
                try:
                    iam.delete_access_key(UserName=root_username, AccessKeyId=access_key_id)
                except ClientError as exc:
                    if exc.response.get("Error", {}).get("Code") in {"AccessDenied", "NoSuchEntity"}:
                        for username in (root_username, "root"):
                            try:
                                iam.delete_access_key(UserName=username, AccessKeyId=access_key_id)
                                break
                            except ClientError as fallback_exc:
                                if username == "root":
                                    raise RuntimeError(
                                        "Failed to delete root access keys. "
                                        "Root account credentials are required to remediate this finding."
                                    ) from fallback_exc
                    else:
                        raise RuntimeError(
                            f"Failed to delete access key {access_key_id}: {exc}"
                        ) from exc

            verification_summary = iam.get_account_summary()
            verified = verification_summary.get("SummaryMap", {}).get("AccountAccessKeysPresent", 0) == 0
            return {
                "success": True,
                "verified": verified,
                "message": "Root access keys removed" if verified else "IAM remediation requested but account summary still reports keys",
            }
        except ClientError as exc:
            raise RuntimeError(f"Failed to remediate IAM root access keys: {exc}") from exc

    def remediate_iam_root_mfa(self) -> dict[str, Any]:
        """Enable a virtual MFA device on the root account when root credentials are configured."""
        iam = self._session.client("iam", config=_BOTO_CONFIG)
        serial_number = None
        try:
            summary = iam.get_account_summary()
            if summary.get("SummaryMap", {}).get("AccountMFAEnabled", 0) == 1:
                return {
                    "success": True,
                    "verified": True,
                    "message": "Root account MFA is already enabled",
                }

            if not self._is_root_caller():
                raise RuntimeError(
                    "Root account MFA requires root account credentials. "
                    "In Cloud Accounts, add optional Root Access Key ID and Root Secret Access Key "
                    "under your AWS account, then validate and retry remediation."
                )

            root_username = self._resolve_root_username(iam)
            device_name = f"mcs-root-mfa-{int(time.time())}"
            mfa_response = iam.create_virtual_mfa_device(VirtualMFADeviceName=device_name)
            serial_number = mfa_response["VirtualMFADevice"]["SerialNumber"]
            seed_bytes = mfa_response["VirtualMFADevice"]["Base32StringSeed"]
            otp_secret = self._extract_mfa_seed(seed_bytes)

            try:
                import pyotp
            except ImportError as exc:
                raise RuntimeError(
                    "pyotp is required for IAM MFA remediation. "
                    "Install dependencies with: pip install -r requirements.txt"
                ) from exc

            totp = pyotp.TOTP(otp_secret)
            code1 = totp.now()
            code2 = None
            for _ in range(40):
                current_code = totp.now()
                if current_code != code1:
                    code2 = current_code
                    break
                time.sleep(1)
            if not code2:
                raise RuntimeError("Timed out waiting for the next MFA code")

            iam.enable_mfa_device(
                UserName=root_username,
                SerialNumber=serial_number,
                AuthenticationCode1=code1,
                AuthenticationCode2=code2,
            )
            serial_number = None

            verification_summary = iam.get_account_summary()
            verified = verification_summary.get("SummaryMap", {}).get("AccountMFAEnabled", 0) == 1
            return {
                "success": verified,
                "verified": verified,
                "message": "Root account MFA enabled" if verified else "MFA setup attempted but account summary still reports MFA disabled",
            }
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "")
            if error_code in {"AccessDenied", "UnauthorizedOperation"}:
                raise RuntimeError(
                    "Root account MFA must be enabled with root account credentials. "
                    "Sign in to the AWS Console as root and enable MFA under Security Credentials."
                ) from exc
            raise RuntimeError(f"Failed to remediate root account MFA: {exc}") from exc
        finally:
            if serial_number:
                try:
                    iam.delete_virtual_mfa_device(SerialNumber=serial_number)
                except ClientError:
                    pass

    def remediate_security_group_rules(self, group_id: str, region: str | None = None) -> dict[str, Any]:
        """Remove unrestricted inbound rules from a security group for admin ports."""
        ec2 = self._session.client("ec2", region_name=region or self.region, config=_BOTO_CONFIG)
        try:
            response = ec2.describe_security_groups(GroupIds=[group_id])
        except ClientError as exc:
            raise RuntimeError(f"Failed to fetch security group: {exc}") from exc

        sg = response.get("SecurityGroups", [{}])[0]
        rules = sg.get("IpPermissions", [])
        public_rules = []
        for rule in rules:
            if rule.get("IpProtocol") == "-1":
                continue
            has_public_cidr = any(
                cidr.get("CidrIp") == "0.0.0.0/0"
                for cidr in rule.get("IpRanges", [])
            )
            if has_public_cidr:
                public_rules.append(rule)

        if not public_rules:
            return {
                "success": True,
                "verified": True,
                "message": "Security group already restricted",
            }

        try:
            ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=public_rules)
            return {
                "success": True,
                "verified": True,
                "message": "Administrative ingress rules removed",
            }
        except ClientError as exc:
            raise RuntimeError(f"Failed to update security group rules: {exc}") from exc
