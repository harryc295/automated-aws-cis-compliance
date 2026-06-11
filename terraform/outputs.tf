output "lambda_function_name" {
  description = "Name of the CIS remediation Lambda function"
  value       = aws_lambda_function.cis_remediation.function_name
}

output "lambda_function_arn" {
  description = "ARN of the CIS remediation Lambda function"
  value       = aws_lambda_function.cis_remediation.arn
}

output "lambda_role_arn" {
  description = "ARN of the Lambda execution IAM role"
  value       = aws_iam_role.lambda_role.arn
}

output "sns_topic_arn" {
  description = "ARN of the CIS alerts SNS topic"
  value       = aws_sns_topic.cis_alerts.arn
}

output "s3_bucket_name" {
  description = "Name of the S3 compliance data bucket"
  value       = aws_s3_bucket.compliance_data.bucket
}

output "s3_bucket_arn" {
  description = "ARN of the S3 compliance data bucket"
  value       = aws_s3_bucket.compliance_data.arn
}

output "dynamodb_table_name" {
  description = "Name of the DynamoDB remediation audit log table"
  value       = aws_dynamodb_table.remediation_log.name
}

output "dynamodb_table_arn" {
  description = "ARN of the DynamoDB remediation audit log table"
  value       = aws_dynamodb_table.remediation_log.arn
}

output "eventbridge_rule_arn" {
  description = "ARN of the EventBridge schedule rule"
  value       = aws_cloudwatch_event_rule.cis_schedule.arn
}

output "flow_logs_delivery_role_arn" {
  description = "ARN of the IAM role used by VPC Flow Logs to deliver to CloudWatch"
  value       = aws_iam_role.flow_logs_delivery.arn
}

output "lambda_log_group" {
  description = "CloudWatch Logs log group for the Lambda function"
  value       = aws_cloudwatch_log_group.lambda_logs.name
}

output "account_id" {
  description = "AWS account ID where resources are deployed"
  value       = data.aws_caller_identity.current.account_id
}
