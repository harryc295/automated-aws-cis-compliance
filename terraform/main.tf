terraform {
  required_version = ">= 1.3.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.0"
    }
  }

  backend "s3" {
    bucket         = "compliance-guard-data-557393770551"
    key            = "terraform/state/cis-remediation.tfstate"
    region         = "us-east-1"
    use_lockfile = true
    encrypt      = true
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "CIS-Compliance-Remediation"
      Environment = var.environment
      ManagedBy   = "Terraform"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  # Append account ID so the bucket name is globally unique within your org
  bucket_name          = "${var.s3_bucket_name_prefix}-${data.aws_caller_identity.current.account_id}"
  flow_logs_log_group  = "VPCFlowLogs"
}

# ─── S3 Compliance Data Bucket ────────────────────────────────────────────────

resource "aws_s3_bucket" "compliance_data" {
  bucket = local.bucket_name
}

resource "aws_s3_bucket_versioning" "compliance_data" {
  bucket = aws_s3_bucket.compliance_data.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "compliance_data" {
  bucket = aws_s3_bucket.compliance_data.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "compliance_data" {
  bucket = aws_s3_bucket.compliance_data.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "compliance_data" {
  bucket = aws_s3_bucket.compliance_data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

# ─── DynamoDB Remediation Audit Log ───────────────────────────────────────────

resource "aws_dynamodb_table" "remediation_log" {
  name         = var.dynamodb_table_name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "timestamp"
  range_key    = "resource_id"

  attribute {
    name = "timestamp"
    type = "S"
  }

  attribute {
    name = "resource_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }
}

# ─── SNS Alert Topic ──────────────────────────────────────────────────────────

resource "aws_sns_topic" "cis_alerts" {
  name = var.sns_topic_name
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.cis_alerts.arn
  protocol  = "email"
  endpoint  = var.sns_email
}

# ─── CloudWatch Log Groups ────────────────────────────────────────────────────

resource "aws_cloudwatch_log_group" "lambda_logs" {
  name              = "/aws/lambda/cis-remediation"
  retention_in_days = var.lambda_log_retention_days
}

# Pre-create the VPC flow logs log group so the Lambda can always reference it
resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = local.flow_logs_log_group
  retention_in_days = 90
}

# ─── Lambda Package ───────────────────────────────────────────────────────────

data "archive_file" "lambda_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../lambda"
  output_path = "${path.module}/../lambda.zip"
}

# ─── Lambda Function ──────────────────────────────────────────────────────────

resource "aws_lambda_function" "cis_remediation" {
  function_name    = "cis-remediation"
  description      = "CIS Benchmark compliance check and auto-remediation engine"
  role             = aws_iam_role.lambda_role.arn
  handler          = "lambda_function.lambda_handler"
  runtime          = "python3.11"
  filename         = data.archive_file.lambda_zip.output_path
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256
  timeout          = 600   # 10 minutes
  memory_size      = 256

  environment {
    variables = {
      SNS_TOPIC_ARN       = aws_sns_topic.cis_alerts.arn
      S3_BUCKET           = aws_s3_bucket.compliance_data.bucket
      DYNAMODB_TABLE      = aws_dynamodb_table.remediation_log.name
      FLOW_LOGS_ROLE_ARN  = aws_iam_role.flow_logs_delivery.arn
      FLOW_LOGS_LOG_GROUP = local.flow_logs_log_group
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda_logs]
}

# ─── EventBridge Scheduled Rule ───────────────────────────────────────────────

resource "aws_cloudwatch_event_rule" "cis_schedule" {
  name                = "cis-remediation-schedule"
  description         = "Trigger CIS remediation Lambda on a fixed schedule"
  schedule_expression = var.lambda_schedule
  state               = "ENABLED"
}

resource "aws_cloudwatch_event_target" "cis_lambda_target" {
  rule      = aws_cloudwatch_event_rule.cis_schedule.name
  target_id = "cis-remediation-lambda"
  arn       = aws_lambda_function.cis_remediation.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.cis_remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.cis_schedule.arn
}
