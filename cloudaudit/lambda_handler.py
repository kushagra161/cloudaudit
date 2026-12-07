"""Scheduled Lambda (EventBridge, weekly): scan → save JSON+HTML to S3 → SNS summary with a presigned link."""
import datetime as dt
import json
import os

import boto3

from .report import to_html
from .scanner import scan


def handler(event=None, _context=None):
    regions = os.getenv("SCAN_REGIONS", "ap-south-1").split(",")
    bucket = os.environ["REPORT_BUCKET"]
    report = scan(boto3.Session(), regions)

    s3 = boto3.client("s3")
    key = f"reports/{dt.datetime.now(dt.timezone.utc).date().isoformat()}"
    s3.put_object(Bucket=bucket, Key=f"{key}.json", Body=json.dumps(report), ContentType="application/json")
    s3.put_object(Bucket=bucket, Key=f"{key}.html", Body=to_html(report).encode(), ContentType="text/html")
    url = s3.generate_presigned_url("get_object", Params={"Bucket": bucket, "Key": f"{key}.html"},
                                    ExpiresIn=7 * 86400)

    if topic := os.getenv("SNS_TOPIC_ARN"):
        s = report["summary"]
        boto3.client("sns").publish(
            TopicArn=topic,
            Subject=f"CloudAudit weekly: score {report['score']}/100, {s['CRITICAL']} critical",
            Message=f"Score {report['score']}/100\n{json.dumps(s)}\nFull report (7 days): {url}",
        )
    return {"score": report["score"], "summary": report["summary"], "report": f"s3://{bucket}/{key}.html"}
