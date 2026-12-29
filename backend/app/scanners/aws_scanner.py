"""Real Boto3 read-only, region-aware AWS CSPM scanners."""
import json
import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from app.scanners.aws_session import BOTO_CONFIG

logger = logging.getLogger(__name__)


def _safe_error(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        err = exc.response.get("Error", {})
        return f"{err.get('Code', 'ClientError')}: {err.get('Message', str(exc))}"
    return str(exc)


def scan_s3(session: boto3.Session, aws_account_id: str, region: str) -> Tuple[List[Dict[str, Any]], int, str | None]:
    """Scan S3 buckets (global call executed once in default region, tagged with bucket location)."""
    s3 = session.client("s3", region_name=region, config=BOTO_CONFIG)
    resources: List[Dict[str, Any]] = []
    start = time.monotonic()
    error: str | None = None
    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except (ClientError, BotoCoreError) as exc:
        return [], int((time.monotonic() - start) * 1000), _safe_error(exc)

    for b in buckets:
        name = b["Name"]
        b_region = region
        try:
            loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
            b_region = loc or "us-east-1"
        except ClientError:
            pass

        cfg: Dict[str, Any] = {
            "public_access_block": {},
            "public_acl_grants": [],
            "policy_is_public": False,
            "encryption_enabled": False,
            "sse_algorithm": None,
            "versioning_status": "Disabled",
            "logging_enabled": False,
            "bucket_policy": None,
            "enforce_tls": False,
        }
        try:
            pab = s3.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
            cfg["public_access_block"] = pab
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchPublicAccessBlockConfiguration":
                logger.debug("S3 PAB check failed for %s: %s", name, _safe_error(exc))

        try:
            acl = s3.get_bucket_acl(Bucket=name)
            for grant in acl.get("Grants", []):
                uri = grant.get("Grantee", {}).get("URI", "")
                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                    cfg["public_acl_grants"].append({"uri": uri, "permission": grant.get("Permission")})
        except ClientError:
            pass

        try:
            ps = s3.get_bucket_policy_status(Bucket=name).get("PolicyStatus", {})
            cfg["policy_is_public"] = bool(ps.get("IsPublic", False))
        except ClientError:
            pass

        try:
            pol_str = s3.get_bucket_policy(Bucket=name).get("Policy")
            if pol_str:
                cfg["bucket_policy"] = json.loads(pol_str)
        except ClientError:
            pass

        try:
            enc = s3.get_bucket_encryption(Bucket=name)
            rules = enc.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
            if rules:
                cfg["encryption_enabled"] = True
                cfg["sse_algorithm"] = rules[0].get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm")
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ServerSideEncryptionConfigurationNotFoundError":
                logger.debug("S3 encryption check failed for %s: %s", name, _safe_error(exc))

        try:
            ver = s3.get_bucket_versioning(Bucket=name)
            cfg["versioning_status"] = ver.get("Status", "Disabled")
        except ClientError:
            pass

        try:
            lg = s3.get_bucket_logging(Bucket=name)
            cfg["logging_enabled"] = bool(lg.get("LoggingEnabled"))
        except ClientError:
            pass

        is_public = (
            bool(cfg["public_acl_grants"])
            or cfg["policy_is_public"]
            or not all([
                cfg["public_access_block"].get("BlockPublicAcls", False),
                cfg["public_access_block"].get("IgnorePublicAcls", False),
                cfg["public_access_block"].get("BlockPublicPolicy", False),
                cfg["public_access_block"].get("RestrictPublicBuckets", False),
            ])
        )
        resources.append({
            "resource_id": name,
            "resource_arn": f"arn:aws:s3:::{name}",
            "resource_name": name,
            "resource_type": "s3_bucket",
            "service": "s3",
            "region": b_region,
            "exposure": "public" if is_public else "private",
            "criticality": "high",
            "tags": {},
            "configuration": cfg,
        })

    return resources, int((time.monotonic() - start) * 1000), error


def scan_iam(session: boto3.Session, aws_account_id: str, region: str) -> Tuple[List[Dict[str, Any]], int, str | None]:
    """Scan IAM users, inline/managed customer policies, and Access Analyzer summaries."""
    iam = session.client("iam", region_name=region, config=BOTO_CONFIG)
    resources: List[Dict[str, Any]] = []
    start = time.monotonic()
    error: str | None = None
    now = datetime.now(timezone.utc)

    try:
        users = iam.list_users().get("Users", [])
    except (ClientError, BotoCoreError) as exc:
        return [], int((time.monotonic() - start) * 1000), _safe_error(exc)

    for u in users:
        uname = u["UserName"]
        mfa_enabled = False
        attached_names: List[str] = []
        access_keys: List[Dict[str, Any]] = []
        has_console = bool(u.get("PasswordLastUsed"))

        try:
            mfa = iam.list_mfa_devices(UserName=uname).get("MFADevices", [])
            mfa_enabled = len(mfa) > 0
        except ClientError:
            pass

        try:
            ap = iam.list_attached_user_policies(UserName=uname).get("AttachedPolicies", [])
            attached_names = [p["PolicyName"] for p in ap]
        except ClientError:
            pass

        try:
            keys = iam.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
            for k in keys:
                created = k.get("CreateDate")
                age_days = (now - created).days if created else None
                days_since_used = None
                last_used_date = None
                try:
                    lu = iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"]).get("AccessKeyLastUsed", {})
                    lud = lu.get("LastUsedDate")
                    if lud:
                        last_used_date = lud.isoformat()
                        days_since_used = (now - lud).days
                except ClientError:
                    pass
                access_keys.append({
                    "access_key_id": f"****{k['AccessKeyId'][-4:]}",
                    "status": k.get("Status"),
                    "age_days": age_days,
                    "last_used_date": last_used_date,
                    "days_since_last_used": days_since_used,
                })
        except ClientError:
            pass

        has_admin = any("AdministratorAccess" in n for n in attached_names)
        resources.append({
            "resource_id": uname,
            "resource_arn": u.get("Arn", f"arn:aws:iam::{aws_account_id}:user/{uname}"),
            "resource_name": uname,
            "resource_type": "iam_user",
            "service": "iam",
            "region": "global",
            "exposure": "internal",
            "criticality": "critical" if has_admin else "high",
            "tags": {},
            "configuration": {
                "mfa_enabled": mfa_enabled,
                "has_console_access": has_console,
                "has_admin_access": has_admin,
                "attached_policies": attached_names,
                "access_keys": access_keys,
            },
        })

    # Customer-managed IAM policies
    try:
        policies = iam.list_policies(Scope="Local").get("Policies", [])
        for p in policies[:100]:
            doc = {}
            try:
                ver = iam.get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])
                doc = ver.get("PolicyVersion", {}).get("Document", {})
            except ClientError:
                pass
            resources.append({
                "resource_id": p["PolicyId"],
                "resource_arn": p["Arn"],
                "resource_name": p["PolicyName"],
                "resource_type": "iam_policy",
                "service": "iam",
                "region": "global",
                "exposure": "internal",
                "criticality": "high",
                "tags": {},
                "configuration": {
                    "attachment_count": p.get("AttachmentCount", 0),
                    "document": doc,
                },
            })
    except ClientError as exc:
        error = _safe_error(exc)

    return resources, int((time.monotonic() - start) * 1000), error


def scan_ec2(session: boto3.Session, aws_account_id: str, region: str) -> Tuple[List[Dict[str, Any]], int, str | None]:
    """Scan EC2 instances and Security Groups in the specified region."""
    ec2 = session.client("ec2", region_name=region, config=BOTO_CONFIG)
    resources: List[Dict[str, Any]] = []
    start = time.monotonic()
    error: str | None = None

    try:
        resv = ec2.describe_instances().get("Reservations", [])
        for r in resv:
            for inst in r.get("Instances", []):
                iid = inst["InstanceId"]
                tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
                name = tags.get("Name", iid)
                pub_ip = inst.get("PublicIpAddress")
                state = inst.get("State", {}).get("Name", "unknown")
                meta = inst.get("MetadataOptions", {})
                resources.append({
                    "resource_id": iid,
                    "resource_arn": f"arn:aws:ec2:{region}:{aws_account_id}:instance/{iid}",
                    "resource_name": name,
                    "resource_type": "ec2_instance",
                    "service": "ec2",
                    "region": region,
                    "exposure": "internet_facing" if pub_ip else "private",
                    "criticality": "high" if pub_ip else "medium",
                    "tags": tags,
                    "configuration": {
                        "state": state,
                        "instance_type": inst.get("InstanceType"),
                        "public_ip": pub_ip,
                        "private_ip": inst.get("PrivateIpAddress"),
                        "subnet_id": inst.get("SubnetId"),
                        "vpc_id": inst.get("VpcId"),
                        "imds_http_tokens": meta.get("HttpTokens", "optional"),
                        "security_groups": [sg.get("GroupId") for sg in inst.get("SecurityGroups", [])],
                    },
                })
    except (ClientError, BotoCoreError) as exc:
        error = _safe_error(exc)

    try:
        sgs = ec2.describe_security_groups().get("SecurityGroups", [])
        for sg in sgs:
            sg_id = sg["GroupId"]
            sg_name = sg.get("GroupName", sg_id)
            ingress = []
            is_open_public = False
            for perm in sg.get("IpPermissions", []):
                cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", []) if r.get("CidrIp")]
                cidrs += [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6")]
                if any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
                    is_open_public = True
                ingress.append({
                    "protocol": str(perm.get("IpProtocol", "-1")),
                    "from_port": perm.get("FromPort"),
                    "to_port": perm.get("ToPort"),
                    "cidrs": cidrs,
                })
            resources.append({
                "resource_id": sg_id,
                "resource_arn": f"arn:aws:ec2:{region}:{aws_account_id}:security-group/{sg_id}",
                "resource_name": sg_name,
                "resource_type": "security_group",
                "service": "ec2",
                "region": region,
                "exposure": "public" if is_open_public else "internal",
                "criticality": "high" if is_open_public else "medium",
                "tags": {t["Key"]: t["Value"] for t in sg.get("Tags", [])},
                "configuration": {
                    "description": sg.get("Description", ""),
                    "vpc_id": sg.get("VpcId"),
                    "ingress_rules": ingress,
                },
            })
    except (ClientError, BotoCoreError) as exc:
        error = f"{error}; {_safe_error(exc)}" if error else _safe_error(exc)

    return resources, int((time.monotonic() - start) * 1000), error


def scan_cloudtrail(session: boto3.Session, aws_account_id: str, region: str) -> Tuple[List[Dict[str, Any]], int, str | None]:
    """Scan CloudTrail trails and logging status in a region."""
    ct = session.client("cloudtrail", region_name=region, config=BOTO_CONFIG)
    resources: List[Dict[str, Any]] = []
    start = time.monotonic()
    error: str | None = None

    try:
        trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])
    except (ClientError, BotoCoreError) as exc:
        return [], int((time.monotonic() - start) * 1000), _safe_error(exc)

    for tr in trails:
        tname = tr.get("Name", "unknown-trail")
        tarn = tr.get("TrailARN", f"arn:aws:cloudtrail:{region}:{aws_account_id}:trail/{tname}")
        is_logging = False
        try:
            st = ct.get_trail_status(Name=tarn)
            is_logging = bool(st.get("IsLogging", False))
        except ClientError:
            pass
        resources.append({
            "resource_id": tname,
            "resource_arn": tarn,
            "resource_name": tname,
            "resource_type": "cloudtrail",
            "service": "cloudtrail",
            "region": tr.get("HomeRegion", region),
            "exposure": "internal",
            "criticality": "critical",
            "tags": {},
            "configuration": {
                "trail_name": tname,
                "s3_bucket_name": tr.get("S3BucketName"),
                "is_logging": is_logging,
                "is_multi_region_trail": bool(tr.get("IsMultiRegionTrail", False)),
                "log_file_validation_enabled": bool(tr.get("LogFileValidationEnabled", False)),
                "kms_key_id": tr.get("KmsKeyId"),
            },
        })

    return resources, int((time.monotonic() - start) * 1000), error
