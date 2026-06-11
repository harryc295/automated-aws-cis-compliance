# Automated AWS CIS Compliance Remediation Engine

Automatically detects and remediates four high-priority CIS Benchmark findings every 6 hours using EventBridge → Lambda → boto3, with full audit trails in DynamoDB and compliance reports in S3.

---

## Architecture

```
EventBridge (rate 6h)
       │
       ▼
  Lambda (Python 3.11, 10 min, 256 MB)
       │
       ├─▶ Check 1: S3 account-level public access block
       ├─▶ Check 2: EC2 security groups — revoke 0.0.0.0/0 on ports 22/3389/1433/3306
       ├─▶ Check 3: IAM users with active keys but no MFA → deactivate keys
       └─▶ Check 4: VPCs without flow logs → create flow log to CloudWatch
              │
              ├─▶ DynamoDB  (cis_remediation_log)  — per-action audit record
              ├─▶ S3        (compliance-guard-data) — latest-compliance.json
              └─▶ SNS       (cis-alerts)            — email/Slack notification
```

---

## Prerequisites

| Tool | Minimum version |
|------|----------------|
| Terraform | 1.3+ |
| AWS CLI | 2.x (configured with `aws configure`) |
| Python (local) | 3.11 (for local testing only) |

---

## 1 — AWS Free Tier Setup & Billing Alerts

### 1a. Enable billing alerts

```bash
# Enable billing metrics (only needed once per account; run as root/admin)
aws ce put-anomaly-monitor \
  --anomaly-monitor '{"MonitorName":"TotalCost","MonitorType":"DIMENSIONAL","MonitorDimension":"SERVICE"}'
```

In the AWS Console → **Billing** → **Billing preferences** → check **Receive Billing Alerts**, then:

1. Go to **CloudWatch** → **Alarms** → **Create Alarm**
2. Metric: **Billing → Total Estimated Charge**
3. Threshold: `> $5` (or whatever your free-tier safety net should be)
4. Action: send to an SNS topic you own

### 1b. Stay within free tier

| Service | Free tier |
|---------|-----------|
| Lambda | 1M requests / 400,000 GB-s per month |
| DynamoDB | 25 GB storage, 25 WCU/RCU |
| S3 | 5 GB, 20k GET, 2k PUT |
| CloudWatch Logs | 5 GB ingest |

Running this Lambda every 6 hours = ~120 invocations/month — well within free tier.

---

## 2 — Deploy with Terraform

```bash
cd terraform

# Download providers
terraform init

# Preview the changes
terraform plan -var="sns_email=you@example.com"

# Deploy (takes ~60 s)
terraform apply -var="sns_email=you@example.com"
```

> **Important:** After `apply`, AWS will send a **subscription confirmation email** to the address you supplied. You must click the link before you receive any alerts.

### Override optional variables

```bash
terraform apply \
  -var="sns_email=you@example.com" \
  -var="aws_region=eu-west-1" \
  -var="lambda_schedule=rate(12 hours)" \
  -var="environment=staging"
```

### Destroy (cleanup)

```bash
terraform destroy -var="sns_email=you@example.com"
```

---

## 3 — Subscribe SNS to Slack

### Option A — Email-to-Slack (simplest, no AWS changes needed)

1. In Slack, go to your channel → **Integrations** → **Send emails to this channel**.
2. Copy the channel email address (looks like `XXXXX@slack-mail.com`).
3. Re-deploy Terraform with that email as `sns_email`:
   ```bash
   terraform apply -var="sns_email=XXXXX@slack-mail.com"
   ```
4. Confirm the subscription by clicking the link Slack forwards to the channel.

### Option B — HTTPS webhook (richer formatting)

1. Create a Slack incoming webhook at **api.slack.com/apps** and copy the webhook URL.
2. Add an HTTPS subscription manually (Terraform does not auto-confirm HTTPS):
   ```bash
   SNS_ARN=$(terraform output -raw sns_topic_arn)

   aws sns subscribe \
     --topic-arn "$SNS_ARN" \
     --protocol https \
     --notification-endpoint "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"
   ```
3. AWS sends a POST with a `SubscribeURL` field — visit that URL to confirm.
4. Slack will now receive raw JSON. Use a small API Gateway + Lambda shim (or a free service like Zapier) to format the message if you need rich Slack blocks.

---

## 4 — Test Steps

### 4a. Test Check 2 — Security group with open port 22

```bash
# Create a test VPC + security group
VPC_ID=$(aws ec2 create-vpc --cidr-block 10.99.0.0/16 \
  --tag-specifications 'ResourceType=vpc,Tags=[{Key=Name,Value=cis-test}]' \
  --query 'Vpc.VpcId' --output text)

SG_ID=$(aws ec2 create-security-group \
  --group-name cis-test-open-ssh \
  --description "CIS test — will be remediated" \
  --vpc-id "$VPC_ID" \
  --query 'GroupId' --output text)

aws ec2 authorize-security-group-ingress \
  --group-id "$SG_ID" \
  --protocol tcp \
  --port 22 \
  --cidr 0.0.0.0/0

echo "Created SG $SG_ID with open port 22 in VPC $VPC_ID"
```

### 4b. Invoke the Lambda manually

In the **AWS Console → Lambda → cis-remediation → Test**, create a test event with payload `{}` and click **Test**.

Or via CLI:

```bash
aws lambda invoke \
  --function-name cis-remediation \
  --payload '{}' \
  --cli-binary-format raw-in-base64-out \
  /tmp/response.json && cat /tmp/response.json | python3 -m json.tool
```

### 4c. Verify remediation

```bash
# Rule should be gone
aws ec2 describe-security-groups \
  --group-ids "$SG_ID" \
  --query 'SecurityGroups[0].IpPermissions'
# Expected: []

# Check the compliance report
BUCKET=$(cd terraform && terraform output -raw s3_bucket_name)
aws s3 cp "s3://$BUCKET/latest-compliance.json" - | python3 -m json.tool

# Check DynamoDB audit log
TABLE=$(cd terraform && terraform output -raw dynamodb_table_name)
aws dynamodb scan --table-name "$TABLE" \
  --query 'Items[*].{ts:timestamp.S,rid:resource_id.S,action:action.S}' \
  --output table
```

### 4d. View Lambda logs

```bash
aws logs tail /aws/lambda/cis-remediation --follow
```

### 4e. Cleanup test resources

```bash
aws ec2 delete-security-group --group-id "$SG_ID"
aws ec2 delete-vpc --vpc-id "$VPC_ID"
```

---

## File Structure

```
Automated-AWS-CIS/
├── terraform/
│   ├── main.tf        — S3, DynamoDB, SNS, EventBridge, Lambda
│   ├── iam.tf         — Lambda role + VPC flow logs delivery role
│   ├── variables.tf   — all input variables with defaults
│   └── outputs.tf     — ARNs and names for all deployed resources
├── lambda/
│   ├── lambda_function.py  — four CIS checks + SNS/S3 reporting
│   └── requirements.txt    — boto3 version pin (pre-installed in runtime)
└── README.md
```

---

## IAM Permissions Granted to Lambda

| Permission | Purpose |
|-----------|---------|
| `s3:GetAccountPublicAccessBlock` | Read account-level S3 public access settings |
| `s3:PutAccountPublicAccessBlock` | Remediate account-level S3 public access |
| `s3:PutObject` | Write compliance report to the data bucket |
| `ec2:Describe*` | List security groups, VPCs, flow logs |
| `ec2:RevokeSecurityGroupIngress` | Remove dangerous inbound rules |
| `ec2:CreateFlowLogs` | Enable flow logs on VPCs |
| `iam:ListUsers` / `iam:ListAccessKeys` / `iam:ListMFADevices` | Enumerate IAM posture |
| `iam:UpdateAccessKey` | Deactivate keys for users without MFA |
| `iam:PassRole` | Pass the flow-logs delivery role to the EC2 API |
| `logs:CreateLogGroup/Stream`, `logs:PutLogEvents` | Lambda → CloudWatch Logs |
| `dynamodb:PutItem` | Write audit records |
| `sns:Publish` | Send compliance notifications |
| `sts:GetCallerIdentity` | Resolve account ID at runtime |

---

## Customisation

- **Add more ports**: edit `DANGEROUS_PORTS` set in `lambda_function.py`.
- **Change schedule**: set `lambda_schedule` variable (e.g. `rate(1 hour)` or `cron(0 2 * * ? *)`).
- **Disable a check**: comment out the relevant `check_*` call in `lambda_handler`.
- **Store state in Terraform backend**: add an `s3` backend block to `main.tf` for team use.
