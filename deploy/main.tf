# Weekly scheduled scan: EventBridge → Lambda → S3 report + SNS email.
terraform {
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.4" }
  }
}

variable "region" {
  type    = string
  default = "ap-south-1"
}
variable "alert_email" {
  type    = string
  default = ""
}

provider "aws" { region = var.region }
data "aws_caller_identity" "me" {}

resource "aws_s3_bucket" "reports" { bucket = "cloudaudit-reports-${data.aws_caller_identity.me.account_id}" }

resource "aws_s3_bucket_public_access_block" "reports" {
  bucket                  = aws_s3_bucket.reports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "reports" {
  bucket = aws_s3_bucket.reports.id
  rule {
    id     = "expire-old-reports"
    status = "Enabled"
    filter {}
    expiration { days = 90 }
  }
}

resource "aws_sns_topic" "reports" { name = "cloudaudit-reports" }

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.reports.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

data "archive_file" "pkg" {
  type        = "zip"
  source_dir  = "${path.module}/.."
  excludes    = ["deploy", "tests", ".git", ".pytest_cache", "README.md", "pyproject.toml"]
  output_path = "${path.module}/build/cloudaudit.zip"
}

resource "aws_iam_role" "scanner" {
  name = "cloudaudit-scanner"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

# Read-only audit access (AWS managed SecurityAudit) + write only to its own bucket/topic
resource "aws_iam_role_policy_attachment" "audit" {
  role       = aws_iam_role.scanner.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

resource "aws_iam_role_policy_attachment" "logs" {
  role       = aws_iam_role.scanner.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "write" {
  role = aws_iam_role.scanner.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:PutObject", "s3:GetObject"], Resource = "${aws_s3_bucket.reports.arn}/reports/*" },
      { Effect = "Allow", Action = "sns:Publish", Resource = aws_sns_topic.reports.arn }
    ]
  })
}

resource "aws_lambda_function" "scanner" {
  function_name    = "cloudaudit-weekly"
  role             = aws_iam_role.scanner.arn
  runtime          = "python3.12"
  handler          = "cloudaudit.lambda_handler.handler"
  filename         = data.archive_file.pkg.output_path
  source_code_hash = data.archive_file.pkg.output_base64sha256
  timeout          = 300
  memory_size      = 512
  environment {
    variables = {
      REPORT_BUCKET = aws_s3_bucket.reports.bucket
      SNS_TOPIC_ARN = aws_sns_topic.reports.arn
      SCAN_REGIONS  = "ap-south-1,us-east-1"
    }
  }
}

resource "aws_cloudwatch_event_rule" "weekly" {
  name                = "cloudaudit-weekly"
  schedule_expression = "cron(30 3 ? * MON *)" # Mondays 09:00 IST
}

resource "aws_cloudwatch_event_target" "scan" {
  rule = aws_cloudwatch_event_rule.weekly.name
  arn  = aws_lambda_function.scanner.arn
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.scanner.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.weekly.arn
}
