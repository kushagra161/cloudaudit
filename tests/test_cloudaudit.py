"""Creates a deliberately misconfigured account in moto and checks the scanner catches everything."""
import os

import boto3
import pytest
from cloudaudit.cli import main
from cloudaudit.report import to_html
from cloudaudit.scanner import remediate, scan
from moto import mock_aws

R = "ap-south-1"


@pytest.fixture
def bad_account():
    os.environ.update(AWS_ACCESS_KEY_ID="test", AWS_SECRET_ACCESS_KEY="test", AWS_DEFAULT_REGION=R,
                      MOTO_IAM_LOAD_MANAGED_POLICIES="true")
    with mock_aws():
        s = boto3.Session(region_name=R)
        iam = s.client("iam")
        iam.create_user(UserName="intern")
        iam.create_login_profile(UserName="intern", Password="Passw0rd!Passw0rd")
        iam.attach_user_policy(UserName="intern", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
        s3 = s.client("s3")
        s3.create_bucket(Bucket="leaky-bucket", CreateBucketConfiguration={"LocationConstraint": R})
        s3.create_bucket(Bucket="good-bucket", CreateBucketConfiguration={"LocationConstraint": R})
        s3.put_public_access_block(Bucket="good-bucket", PublicAccessBlockConfiguration={
            k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
        s3.put_bucket_versioning(Bucket="good-bucket", VersioningConfiguration={"Status": "Enabled"})
        ec2 = s.client("ec2")
        sg = ec2.create_security_group(GroupName="wide-open", Description="bad")["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
        ok_sg = ec2.create_security_group(GroupName="web", Description="ok")["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=ok_sg, IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
        ec2.create_volume(AvailabilityZone=f"{R}a", Size=8, Encrypted=False)
        yield s


def ids(report):
    return {(f["check_id"], f["resource"]) for f in report["findings"]}


def test_detects_misconfigurations(bad_account):
    report = scan(bad_account, [R])
    found = ids(report)
    assert ("CIS-1.10", "iam-user/intern") in found
    assert ("IAM-ADMIN", "iam-user/intern") in found
    assert ("CIS-2.1.4", "s3://leaky-bucket") in found
    assert ("CIS-2.1.4", "s3://good-bucket") not in found
    sg_findings = [f for f in report["findings"] if f["check_id"] == "CIS-5.2"]
    assert len(sg_findings) == 1 and "22/SSH" in sg_findings[0]["detail"]  # port 443 is not flagged
    assert any(c == "EC2-EBS-ENC" for c, _ in found)
    assert any(c == "CIS-3.1" for c, _ in found)
    assert report["score"] < 70
    assert report["findings"][0]["severity"] == "CRITICAL"  # sorted worst-first


def test_remediation_dry_run_then_apply(bad_account):
    report = scan(bad_account, [R])
    dry = remediate(report, bad_account, dry_run=True)
    assert any("leaky-bucket" in a and a.startswith("[dry-run]") for a in dry)
    remediate(report, bad_account, dry_run=False)
    after = scan(bad_account, [R])
    assert ("CIS-2.1.4", "s3://leaky-bucket") not in ids(after)
    assert after["score"] > report["score"]


def test_html_and_cli_fail_on(bad_account, tmp_path):
    html = to_html(scan(bad_account, [R]))
    assert "Security score" in html and "leaky-bucket" in html
    assert main(["--regions", R, "--html", str(tmp_path / "r.html"), "--fail-on", "CRITICAL"]) == 1
    assert (tmp_path / "r.html").exists()
