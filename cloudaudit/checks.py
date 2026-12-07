"""Security checks mapped to the CIS AWS Foundations Benchmark.

Every check is a function(session) -> list[Finding], registered with @check.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass, field

from botocore.exceptions import ClientError

SEVERITY_WEIGHT = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}
CHECKS = []
RISKY_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis"}


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    resource: str
    region: str
    detail: str
    remediation: str
    fixable: bool = False
    meta: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


def check(check_id, title, severity, remediation, global_service=False, fixable=False):
    def deco(fn):
        fn.meta = {"id": check_id, "title": title, "severity": severity, "remediation": remediation,
                   "global": global_service, "fixable": fixable}
        CHECKS.append(fn)
        return fn
    return deco


def _f(fn, resource, region, detail, **meta):
    m = fn.meta
    return Finding(m["id"], m["title"], m["severity"], resource, region, detail, m["remediation"],
                   m["fixable"], meta)


# ---------------------------------------------------------------- IAM (global)
@check("CIS-1.4", "Root account has active access keys", "CRITICAL",
       "Delete root access keys; use IAM roles/users instead.", global_service=True)
def root_access_keys(session, region):
    summary = session.client("iam").get_account_summary()["SummaryMap"]
    if summary.get("AccountAccessKeysPresent", 0):
        return [_f(root_access_keys, "root", "global", "Root user has access keys")]
    return []


@check("CIS-1.10", "IAM user with console password but no MFA", "HIGH",
       "Enable a virtual or hardware MFA device for every console user.", global_service=True)
def users_without_mfa(session, region):
    iam = session.client("iam")
    out = []
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            name = u["UserName"]
            try:
                iam.get_login_profile(UserName=name)
            except ClientError:
                continue  # no console access
            if not iam.list_mfa_devices(UserName=name)["MFADevices"]:
                out.append(_f(users_without_mfa, f"iam-user/{name}", "global", "Console login without MFA"))
    return out


@check("CIS-1.14", "IAM access key older than 90 days", "MEDIUM",
       "Rotate the key: create a new one, update apps, deactivate and delete the old one.", global_service=True)
def old_access_keys(session, region, max_age_days=90):
    iam = session.client("iam")
    now = dt.datetime.now(dt.timezone.utc)
    out = []
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            for k in iam.list_access_keys(UserName=u["UserName"])["AccessKeyMetadata"]:
                age = (now - k["CreateDate"]).days
                if k["Status"] == "Active" and age > max_age_days:
                    out.append(_f(old_access_keys, f"iam-user/{u['UserName']}/{k['AccessKeyId']}",
                                  "global", f"Active key is {age} days old", age_days=age))
    return out


@check("IAM-ADMIN", "IAM user has AdministratorAccess attached directly", "HIGH",
       "Grant admin via a group or an assumable role with MFA, following least privilege.", global_service=True)
def direct_admin_users(session, region):
    iam = session.client("iam")
    out = []
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            pols = iam.list_attached_user_policies(UserName=u["UserName"])["AttachedPolicies"]
            if any(p["PolicyName"] == "AdministratorAccess" for p in pols):
                out.append(_f(direct_admin_users, f"iam-user/{u['UserName']}", "global",
                              "AdministratorAccess attached directly to user"))
    return out


# ---------------------------------------------------------------- S3 (global listing)
@check("CIS-2.1.4", "S3 bucket without Block Public Access", "HIGH",
       "Enable all four S3 Block Public Access settings on the bucket.", global_service=True, fixable=True)
def s3_public_access(session, region):
    s3 = session.client("s3")
    out = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        try:
            cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if all(cfg.values()):
                continue
        except ClientError:
            pass  # no configuration at all
        out.append(_f(s3_public_access, f"s3://{name}", "global", "Block Public Access not fully enabled",
                      bucket=name))
    return out


@check("CIS-2.1.1", "S3 bucket without versioning", "LOW",
       "Enable versioning to protect against accidental deletes and ransomware.", global_service=True,
       fixable=True)
def s3_versioning(session, region):
    s3 = session.client("s3")
    out = []
    for b in s3.list_buckets().get("Buckets", []):
        if s3.get_bucket_versioning(Bucket=b["Name"]).get("Status") != "Enabled":
            out.append(_f(s3_versioning, f"s3://{b['Name']}", "global", "Versioning disabled", bucket=b["Name"]))
    return out


# ---------------------------------------------------------------- EC2 / network (regional)
@check("CIS-5.2", "Security group allows risky port from the internet", "CRITICAL",
       "Restrict the source CIDR to known IPs or use SSM Session Manager instead of open SSH/RDP.")
def open_security_groups(session, region):
    ec2 = session.client("ec2", region_name=region)
    out = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page["SecurityGroups"]:
            for perm in sg.get("IpPermissions", []):
                public = [r for r in perm.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"] + \
                         [r for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
                if not public:
                    continue
                if perm.get("IpProtocol") == "-1":
                    exposed = ["ALL TRAFFIC"]
                else:
                    lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
                    exposed = [f"{p}/{n}" for p, n in RISKY_PORTS.items() if lo <= p <= hi]
                if exposed:
                    out.append(_f(open_security_groups, f"{sg['GroupId']} ({sg['GroupName']})", region,
                                  f"Open to internet: {', '.join(exposed)}", group_id=sg["GroupId"]))
    return out


@check("CIS-2.2.1", "EBS encryption by default is disabled", "MEDIUM",
       "Enable EBS encryption by default in this region.", fixable=True)
def ebs_default_encryption(session, region):
    ec2 = session.client("ec2", region_name=region)
    if not ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]:
        return [_f(ebs_default_encryption, f"ebs-default/{region}", region, "New volumes are unencrypted")]
    return []


@check("EC2-EBS-ENC", "Unencrypted EBS volume", "MEDIUM",
       "Snapshot the volume, copy the snapshot with encryption, and replace the volume.")
def unencrypted_volumes(session, region):
    ec2 = session.client("ec2", region_name=region)
    out = []
    for page in ec2.get_paginator("describe_volumes").paginate():
        for v in page["Volumes"]:
            if not v.get("Encrypted"):
                out.append(_f(unencrypted_volumes, v["VolumeId"], region, f"{v['Size']} GiB unencrypted"))
    return out


# ---------------------------------------------------------------- RDS / logging (regional)
@check("RDS-PUBLIC", "RDS instance is publicly accessible", "CRITICAL",
       "Set PubliclyAccessible=false and place the DB in private subnets.")
def public_rds(session, region):
    rds = session.client("rds", region_name=region)
    return [_f(public_rds, db["DBInstanceIdentifier"], region, "PubliclyAccessible=true")
            for db in rds.describe_db_instances()["DBInstances"] if db.get("PubliclyAccessible")]


@check("CIS-3.1", "No multi-region CloudTrail trail is logging", "HIGH",
       "Create a multi-region CloudTrail trail with log file validation enabled.", global_service=True)
def cloudtrail_enabled(session, region):
    ct = session.client("cloudtrail", region_name=region)
    for t in ct.describe_trails().get("trailList", []):
        if t.get("IsMultiRegionTrail") and ct.get_trail_status(Name=t["TrailARN"]).get("IsLogging"):
            return []
    return [_f(cloudtrail_enabled, "cloudtrail", "global", "API activity is not being audited")]
