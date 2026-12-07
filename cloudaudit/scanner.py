"""Runs all checks (regions in parallel), scores the account and applies safe auto-fixes."""
from __future__ import annotations

import datetime as dt
import logging
from concurrent.futures import ThreadPoolExecutor

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from .checks import CHECKS, SEVERITY_WEIGHT, Finding

log = logging.getLogger("cloudaudit")


def _run(fn, session, region):
    try:
        return fn(session, region), None
    except (ClientError, BotoCoreError) as e:  # missing permission, service not enabled, etc.
        return [], f"{fn.meta['id']} [{region}]: {e}"


def scan(session: boto3.Session | None = None, regions: list[str] | None = None, workers: int = 8) -> dict:
    session = session or boto3.Session()
    regions = regions or [session.region_name or "ap-south-1"]
    jobs = []
    for fn in CHECKS:
        for region in ([regions[0]] if fn.meta["global"] else regions):
            jobs.append((fn, region))

    findings: list[Finding] = []
    errors: list[str] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for res, err in pool.map(lambda j: _run(j[0], session, j[1]), jobs):
            findings.extend(res)
            if err:
                errors.append(err)

    findings.sort(key=lambda f: -SEVERITY_WEIGHT[f.severity])
    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "regions": regions,
        "checks_run": len(CHECKS),
        "score": security_score(findings),
        "summary": {s: sum(f.severity == s for f in findings) for s in SEVERITY_WEIGHT},
        "findings": [f.to_dict() for f in findings],
        "errors": errors,
    }


def security_score(findings) -> int:
    """100 = clean. Each finding costs its severity weight; floor at 0."""
    return max(0, 100 - sum(SEVERITY_WEIGHT[f.severity] for f in findings))


def remediate(report: dict, session: boto3.Session | None = None, dry_run: bool = True) -> list[str]:
    """Apply only safe, non-destructive fixes. Returns a log of actions."""
    session = session or boto3.Session()
    actions = []
    for f in report["findings"]:
        if not f["fixable"]:
            continue
        cid, meta = f["check_id"], f["meta"]
        if cid == "CIS-2.1.4":
            msg = f"Enable Block Public Access on {meta['bucket']}"
            if not dry_run:
                session.client("s3").put_public_access_block(
                    Bucket=meta["bucket"],
                    PublicAccessBlockConfiguration={k: True for k in (
                        "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
        elif cid == "CIS-2.1.1":
            msg = f"Enable versioning on {meta['bucket']}"
            if not dry_run:
                session.client("s3").put_bucket_versioning(
                    Bucket=meta["bucket"], VersioningConfiguration={"Status": "Enabled"})
        elif cid == "CIS-2.2.1":
            msg = f"Enable EBS default encryption in {f['region']}"
            if not dry_run:
                session.client("ec2", region_name=f["region"]).enable_ebs_encryption_by_default()
        else:
            continue
        actions.append(("[dry-run] " if dry_run else "[fixed] ") + msg)
    return actions
