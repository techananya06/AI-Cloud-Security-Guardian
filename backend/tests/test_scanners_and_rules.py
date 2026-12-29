"""Deterministic security rules, risk scoring engine, and Moto-mocked AWS scanner tests."""
import json
import boto3
from moto import mock_aws

from app.scanners.aws_scanner import scan_cloudtrail, scan_ec2, scan_iam, scan_s3
from app.security_rules import RULE_REGISTRY, evaluate_resource
from app.services.risk_engine import compute_finding_risk_score, compute_posture_score


def test_rule_registry_loaded():
    assert len(RULE_REGISTRY) >= 19
    for rule_id in ("AWS-S3-001", "AWS-IAM-001", "AWS-EC2-001", "AWS-CT-001"):
        assert rule_id in RULE_REGISTRY


def test_s3_rules_detect_and_pass():
    insecure = {
        "public_access_block": {"BlockPublicAcls": False},
        "encryption_enabled": False,
        "versioning_status": "Disabled",
        "logging_enabled": False,
        "bucket_policy": {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]},
    }
    ids = {item["rule"].id for item in evaluate_resource("s3_bucket", insecure)}
    assert {"AWS-S3-001", "AWS-S3-002", "AWS-S3-003", "AWS-S3-004", "AWS-S3-005"}.issubset(ids)

    secure = {
        "public_access_block": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
        "public_acl_grants": [],
        "policy_is_public": False,
        "encryption_enabled": True,
        "versioning_status": "Enabled",
        "logging_enabled": True,
        "enforce_tls": True,
    }
    assert evaluate_resource("s3_bucket", secure) == []


def test_iam_and_ec2_and_cloudtrail_rules():
    iam_user = {"mfa_enabled": False, "has_console_access": True, "has_admin_access": True, "attached_policies": ["AdministratorAccess"], "access_keys": [{"access_key_id": "AKIA1234", "status": "Active", "days_since_last_used": 120}]}
    ids = {i["rule"].id for i in evaluate_resource("iam_user", iam_user)}
    assert {"AWS-IAM-001", "AWS-IAM-002", "AWS-IAM-003"}.issubset(ids)

    sg = {"ingress_rules": [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidrs": ["0.0.0.0/0"]}, {"protocol": "tcp", "from_port": 3389, "to_port": 3389, "cidrs": ["0.0.0.0/0"]}, {"protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidrs": ["0.0.0.0/0"]}]}
    sg_ids = {i["rule"].id for i in evaluate_resource("security_group", sg)}
    assert {"AWS-EC2-001", "AWS-EC2-002", "AWS-EC2-003"}.issubset(sg_ids)

    ct = {"is_logging": False, "is_multi_region_trail": False, "log_file_validation_enabled": False, "kms_key_id": None}
    ct_ids = {i["rule"].id for i in evaluate_resource("cloudtrail", ct)}
    assert {"AWS-CT-001", "AWS-CT-002", "AWS-CT-003", "AWS-CT-004"}.issubset(ct_ids)


def test_risk_scoring_bounds_and_ordering():
    crit_pub = compute_finding_risk_score(severity="critical", exposure="public", criticality="critical", exploitability=0.95, business_impact=0.95)
    low_priv = compute_finding_risk_score(severity="low", exposure="private", criticality="low", exploitability=0.2, business_impact=0.2)
    assert 0 <= crit_pub <= 100
    assert 0 <= low_priv <= 100
    assert crit_pub > low_priv

    assert compute_posture_score([], 10) == 100.0
    score_bad = compute_posture_score([{"severity": "critical", "status": "open"}] * 4, 10)
    score_good = compute_posture_score([{"severity": "low", "status": "open"}], 10)
    assert score_bad < score_good


@mock_aws
def test_boto3_scanners_with_moto():
    session = boto3.Session(region_name="us-east-1")
    s3 = session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="moto-test-insecure-bucket")

    iam = session.client("iam", region_name="us-east-1")
    iam.create_user(UserName="moto-admin")
    admin_pol = iam.create_policy(
        PolicyName="AdministratorAccess",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}),
    )["Policy"]["Arn"]
    iam.attach_user_policy(UserName="moto-admin", PolicyArn=admin_pol)
    iam.create_access_key(UserName="moto-admin")
    iam.create_policy(
        PolicyName="MotoWildcard",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}),
    )

    ec2 = session.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(GroupName="moto-open-sg", Description="Open SSH")
    ec2.authorize_security_group_ingress(GroupId=sg["GroupId"], IpProtocol="tcp", FromPort=22, ToPort=22, CidrIp="0.0.0.0/0")

    ct = session.client("cloudtrail", region_name="us-east-1")
    ct.create_trail(Name="moto-trail", S3BucketName="moto-test-insecure-bucket")

    s3_res, _, s3_err = scan_s3(session, "123456789012", "us-east-1")
    assert s3_err is None
    assert len(s3_res) == 1
    assert any(f["rule"].id == "AWS-S3-001" for f in evaluate_resource("s3_bucket", s3_res[0]["configuration"]))

    iam_res, _, _ = scan_iam(session, "123456789012", "us-east-1")
    assert any(r["resource_name"] == "moto-admin" for r in iam_res)
    assert any(r["resource_name"] == "MotoWildcard" for r in iam_res)

    ec2_res, _, _ = scan_ec2(session, "123456789012", "us-east-1")
    sg_item = next(r for r in ec2_res if r["resource_name"] == "moto-open-sg")
    assert any(f["rule"].id == "AWS-EC2-001" for f in evaluate_resource("security_group", sg_item["configuration"]))

    ct_res, _, _ = scan_cloudtrail(session, "123456789012", "us-east-1")
    assert len(ct_res) == 1
