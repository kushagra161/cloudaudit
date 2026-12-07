# CloudAudit — CIS-Mapped AWS Security Posture Scanner


![cloudaudit_report](docs/3_cloudaudit_report.png)

A Python/boto3 tool that audits an AWS account against the **CIS AWS Foundations Benchmark**, scores its security posture (0–100), produces an HTML dashboard, **auto-remediates safe misconfigurations**, can gate CI pipelines, and runs weekly as a serverless Lambda that emails a report link.

## Checks
| ID | Check | Severity | Auto-fix |
|---|---|---|---|
| CIS-1.4 | Root account has access keys | CRITICAL | |
| CIS-5.2 | Security group exposes SSH/RDP/DB ports to 0.0.0.0/0 or ::/0 | CRITICAL | |
| RDS-PUBLIC | Publicly accessible RDS instance | CRITICAL | |
| CIS-1.10 | Console user without MFA | HIGH | |
| IAM-ADMIN | AdministratorAccess attached directly to a user | HIGH | |
| CIS-2.1.4 | S3 bucket without Block Public Access | HIGH | ✅ |
| CIS-3.1 | No multi-region CloudTrail logging | HIGH | |
| CIS-1.14 | Access key older than 90 days | MEDIUM | |
| CIS-2.2.1 | EBS default encryption off | MEDIUM | ✅ |
| EC2-EBS-ENC | Unencrypted EBS volume | MEDIUM | |
| CIS-2.1.1 | S3 versioning disabled | LOW | ✅ |

Adding a check is one decorated function in `cloudaudit/checks.py`.

## Design
- **Parallel multi-region scanning** with a thread pool; global services (IAM, S3) run once.
- **Fault-tolerant:** a missing permission or disabled service becomes a "skipped" note, not a crash.
- **Safe remediation:** only non-destructive fixes, **dry-run by default**, `--apply` to execute.
- **Least privilege:** the Lambda uses AWS's read-only `SecurityAudit` policy plus write access to its own report bucket and topic only.
- **Tested against a deliberately misconfigured account** simulated with moto (open SSH, leaky bucket, MFA-less admin, unencrypted volume), so no real AWS account is needed for tests.

## Usage
```bash
pip install -e ".[dev]"
aws configure                         # any read-only IAM user, e.g. with SecurityAudit policy
cloudaudit --regions ap-south-1 us-east-1 --html report.html --json report.json
cloudaudit --fix                      # preview safe fixes
cloudaudit --fix --apply              # apply them
cloudaudit --fail-on HIGH             # exit 1 → block a CI/CD deploy
pytest -q
```

Sample output:
```
Security score: 65/100   CRITICAL:1  HIGH:4  MEDIUM:2  LOW:1
[CRITICAL] CIS-5.2      sg-0abc (wide-open)                    Open to internet: 22/SSH
[HIGH    ] CIS-1.10     iam-user/intern                        Console login without MFA
[HIGH    ] CIS-2.1.4    s3://leaky-bucket                      Block Public Access not fully enabled
...
```

## Deploy the weekly scan (serverless)
```bash
cd deploy && terraform init && terraform apply -var alert_email=you@example.com
```
Creates: an EventBridge schedule (Monday 09:00 IST), the Lambda, a private S3 report bucket with 90-day lifecycle, and an SNS email containing a 7-day presigned link to the HTML report.
