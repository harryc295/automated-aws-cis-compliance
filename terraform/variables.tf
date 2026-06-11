variable "aws_region" {
  description = "AWS region to deploy all resources"
  type        = string
  default     = "us-east-1"
}

variable "sns_email" {
  description = "Email address to subscribe to the CIS alerts SNS topic (confirm the subscription email AWS sends)"
  type        = string
}

variable "s3_bucket_name_prefix" {
  description = "Prefix for the S3 compliance data bucket; account ID is appended to guarantee global uniqueness"
  type        = string
  default     = "compliance-guard-data"
}

variable "dynamodb_table_name" {
  description = "Name of the DynamoDB table used to store remediation audit logs"
  type        = string
  default     = "cis_remediation_log"
}

variable "sns_topic_name" {
  description = "Name of the SNS topic for CIS compliance alerts"
  type        = string
  default     = "cis-alerts"
}

variable "lambda_schedule" {
  description = "EventBridge rate/cron expression controlling how often the remediation Lambda runs"
  type        = string
  default     = "rate(6 hours)"
}

variable "environment" {
  description = "Environment tag applied to all resources (e.g. production, staging)"
  type        = string
  default     = "production"
}

variable "lambda_log_retention_days" {
  description = "CloudWatch Logs retention in days for the Lambda log group"
  type        = number
  default     = 30
}
