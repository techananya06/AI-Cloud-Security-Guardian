"""AWS STS AssumeRole helper for least-privilege cross-account read-only scanning."""
import logging
from typing import Dict, List, Tuple
import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

logger = logging.getLogger(__name__)

BOTO_CONFIG = Config(
    retries={"max_attempts": 3, "mode": "adaptive"},
    connect_timeout=8,
    read_timeout=20,
)


def assume_readonly_session(
    role_arn: str,
    external_id: str,
    region: str = "us-east-1",
    session_name: str = "AICloudSecurityGuardianScan",
) -> boto3.Session:
    """Assume a customer cross-account IAM Role using ExternalId."""
    sts = boto3.client("sts", region_name=region, config=BOTO_CONFIG)
    resp = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName=session_name,
        ExternalId=external_id,
        DurationSeconds=3600,
    )
    creds = resp["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )


def validate_aws_role(role_arn: str, external_id: str, region: str = "us-east-1") -> Tuple[bool, str, List[str]]:
    """Validate cross-account role assumption and discover available regions."""
    try:
        session = assume_readonly_session(role_arn, external_id, region)
        sts = session.client("sts", config=BOTO_CONFIG)
        identity = sts.get_caller_identity()
        ec2 = session.client("ec2", region_name=region, config=BOTO_CONFIG)
        regions_resp = ec2.describe_regions(AllRegions=False)
        regions = sorted(r["RegionName"] for r in regions_resp.get("Regions", []))
        return True, f"Validated role assumption for AWS Account {identity.get('Account')}.", regions
    except NoCredentialsError:
        return (
            False,
            "Host scanner lacks AWS credentials to call sts:AssumeRole. Configure IAM instance profile/env credentials or use Demo Mode.",
            [],
        )
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        msg = exc.response.get("Error", {}).get("Message", str(exc))
        return False, f"AWS STS validation failed ({code}): {msg}", []
    except BotoCoreError as exc:
        return False, f"AWS connection error: {exc}", []
