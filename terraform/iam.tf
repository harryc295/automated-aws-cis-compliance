# ─── Lambda Execution Role ────────────────────────────────────────────────────

resource "aws_iam_role" "lambda_role" {
  name        = "cis-remediation-lambda-role"
  description = "Least-privilege execution role for the CIS compliance remediation Lambda"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowLambdaAssumeRole"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_policy" "lambda_policy" {
  name        = "cis-remediation-lambda-policy"
  description = "Scoped permissions required by the CIS remediation Lambda"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "S3AccountPublicAccessBlock"
        Effect = "Allow"
        Action = [
          "s3:GetAccountPublicAccessBlock",
          "s3:PutAccountPublicAccessBlock"
        ]
        Resource = "*"
      },
      {
        Sid    = "S3ComplianceBucketWrite"
        Effect = "Allow"
        Action = ["s3:PutObject"]
        Resource = "${aws_s3_bucket.compliance_data.arn}/*"
      },
      {
        Sid    = "EC2Remediation"
        Effect = "Allow"
        Action = [
          "ec2:RevokeSecurityGroupIngress",
          "ec2:Describe*",
          "ec2:CreateFlowLogs"
        ]
        Resource = "*"
      },
      {
        Sid    = "IAMCompliance"
        Effect = "Allow"
        Action = [
          "iam:ListUsers",
          "iam:ListAccessKeys",
          "iam:ListMFADevices",
          "iam:UpdateAccessKey",
          # PassRole required to hand the flow-logs delivery role to the EC2 API
          "iam:PassRole"
        ]
        Resource = "*"
      },
      {
        Sid    = "CloudWatchLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "logs:DescribeLogGroups"
        ]
        Resource = "*"
      },
      {
        Sid    = "DynamoDBAuditLog"
        Effect = "Allow"
        Action = ["dynamodb:PutItem"]
        Resource = aws_dynamodb_table.remediation_log.arn
      },
      {
        Sid    = "SNSPublish"
        Effect = "Allow"
        Action = ["sns:Publish"]
        Resource = aws_sns_topic.cis_alerts.arn
      },
      {
        Sid    = "STSIdentity"
        Effect = "Allow"
        Action = ["sts:GetCallerIdentity"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "lambda_policy_attach" {
  role       = aws_iam_role.lambda_role.name
  policy_arn = aws_iam_policy.lambda_policy.arn
}

# ─── VPC Flow Logs Delivery Role ──────────────────────────────────────────────
# The EC2 CreateFlowLogs API requires a separate IAM role that the VPC Flow Logs
# service assumes to deliver log records to CloudWatch Logs.

resource "aws_iam_role" "flow_logs_delivery" {
  name        = "cis-vpc-flow-logs-delivery-role"
  description = "Allows the VPC Flow Logs service to deliver records to CloudWatch Logs"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowFlowLogsAssumeRole"
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "flow_logs_delivery_policy" {
  name = "cis-vpc-flow-logs-delivery-policy"
  role = aws_iam_role.flow_logs_delivery.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams"
      ]
      Resource = "*"
    }]
  })
}
