import json
import logging
import os
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# ─── Helpers ──────────────────────────────────────────────────────────────────

def _dynamodb_put(table, timestamp: str, resource_id: str, check: str, action: str, status: str, details: str = "") -> None:
    try:
        table.put_item(Item={
            "timestamp":   timestamp,
            "resource_id": resource_id,
            "check_name":  check,
            "action":      action,
            "status":      status,
            "details":     details,
        })
    except Exception as exc:
        logger.error("DynamoDB write error for %s: %s", resource_id, exc)


# ─── Check 1 — S3 Account-Level Public Access Block ───────────────────────────

def check_s3_public_access(s3control, account_id: str, table, ts: str, stats: dict) -> None:
    logger.info("Check 1: S3 account-level public access block")
    try:
        needs_fix = False
        try:
            resp = s3control.get_public_access_block(AccountId=account_id)
            cfg = resp["PublicAccessBlockConfiguration"]
            if not all([
                cfg.get("BlockPublicAcls",       False),
                cfg.get("IgnorePublicAcls",       False),
                cfg.get("BlockPublicPolicy",      False),
                cfg.get("RestrictPublicBuckets",  False),
            ]):
                needs_fix = True
                logger.info("S3 account public access block is partially disabled: %s", cfg)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                needs_fix = True
                logger.info("No S3 account-level public access block configuration exists")
            else:
                raise

        if needs_fix:
            s3control.put_public_access_block(
                AccountId=account_id,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls":      True,
                    "IgnorePublicAcls":     True,
                    "BlockPublicPolicy":    True,
                    "RestrictPublicBuckets": True,
                },
            )
            action = "Enabled S3 account-level public access block (all four settings)"
            stats["actions"].append(action)
            stats["failed"] += 1
            logger.info("REMEDIATED: %s", action)
            _dynamodb_put(table, ts, f"s3:account:{account_id}:public-access-block",
                          "S3PublicAccessBlock", action, "REMEDIATED")
        else:
            stats["passed"] += 1
            logger.info("Check 1 PASSED: S3 account public access block is fully enabled")

    except Exception as exc:
        stats["errors"] += 1
        stats["failed"] += 1
        logger.error("Check 1 FAILED with unexpected error: %s", exc)


# ─── Check 2 — EC2 Security Groups with Open Dangerous Ports ─────────────────

DANGEROUS_PORTS = {22, 3389, 1433, 3306}


def check_security_groups(ec2, table, ts: str, stats: dict) -> None:
    logger.info("Check 2: EC2 security groups with dangerous open ports")
    try:
        paginator  = ec2.get_paginator("describe_security_groups")
        remediated = False
        # Track rules we already revoked to avoid double-calling after a break
        revoked_keys: set = set()

        for page in paginator.paginate():
            for sg in page["SecurityGroups"]:
                sg_id   = sg["GroupId"]
                sg_name = sg.get("GroupName", "unnamed")

                for rule in sg.get("IpPermissions", []):
                    if rule.get("IpProtocol") != "tcp":
                        continue

                    from_port = rule.get("FromPort", 0)
                    to_port   = rule.get("ToPort",   0)

                    for cidr_entry in rule.get("IpRanges", []):
                        cidr = cidr_entry.get("CidrIp", "")
                        if cidr != "0.0.0.0/0":
                            continue

                        rule_key = (sg_id, from_port, to_port, cidr)
                        if rule_key in revoked_keys:
                            continue

                        # Check whether this rule covers any dangerous port
                        exposed = [p for p in DANGEROUS_PORTS if from_port <= p <= to_port]
                        if not exposed:
                            continue

                        try:
                            ec2.revoke_security_group_ingress(
                                GroupId=sg_id,
                                IpPermissions=[{
                                    "IpProtocol": "tcp",
                                    "FromPort":   from_port,
                                    "ToPort":     to_port,
                                    "IpRanges":   [{"CidrIp": "0.0.0.0/0"}],
                                }],
                            )
                            revoked_keys.add(rule_key)
                            action = (
                                f"Revoked SG {sg_id} ({sg_name}): "
                                f"TCP {from_port}-{to_port} from 0.0.0.0/0 "
                                f"(exposed ports: {sorted(exposed)})"
                            )
                            stats["actions"].append(action)
                            remediated = True
                            logger.info("REMEDIATED: %s", action)
                            _dynamodb_put(
                                table, ts,
                                f"ec2:sg:{sg_id}:tcp:{from_port}-{to_port}",
                                "OpenSecurityGroup", action, "REMEDIATED",
                                f"Exposed ports: {sorted(exposed)}",
                            )
                        except ClientError as exc:
                            stats["errors"] += 1
                            logger.error("Failed to revoke rule in %s (%s-%s): %s",
                                         sg_id, from_port, to_port, exc)

        if remediated:
            stats["failed"] += 1
        else:
            stats["passed"] += 1
            logger.info("Check 2 PASSED: no open dangerous ports on 0.0.0.0/0 found")

    except Exception as exc:
        stats["errors"] += 1
        stats["failed"] += 1
        logger.error("Check 2 FAILED with unexpected error: %s", exc)


# ─── Check 3 — IAM Users with Access Keys but No MFA ─────────────────────────

def check_iam_mfa(iam_client, table, ts: str, stats: dict) -> None:
    logger.info("Check 3: IAM users with active access keys but no MFA")
    try:
        paginator  = iam_client.get_paginator("list_users")
        remediated = False

        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]

                keys_resp = iam_client.list_access_keys(UserName=username)
                active_keys = [
                    k for k in keys_resp.get("AccessKeyMetadata", [])
                    if k["Status"] == "Active"
                ]
                if not active_keys:
                    continue

                mfa_resp = iam_client.list_mfa_devices(UserName=username)
                if mfa_resp.get("MFADevices"):
                    continue  # MFA present — compliant

                # User has active keys but no MFA: deactivate all active keys
                for key in active_keys:
                    key_id = key["AccessKeyId"]
                    try:
                        iam_client.update_access_key(
                            UserName=username,
                            AccessKeyId=key_id,
                            Status="Inactive",
                        )
                        action = f"Deactivated access key {key_id} for IAM user '{username}' (no MFA enrolled)"
                        stats["actions"].append(action)
                        remediated = True
                        logger.info("REMEDIATED: %s", action)
                        _dynamodb_put(
                            table, ts,
                            f"iam:user:{username}:key:{key_id}",
                            "IAMMFAEnforcement", action, "REMEDIATED",
                            f"User: {username}, Key: {key_id}",
                        )
                    except ClientError as exc:
                        stats["errors"] += 1
                        logger.error("Failed to deactivate key %s for %s: %s",
                                     key_id, username, exc)

        if remediated:
            stats["failed"] += 1
        else:
            stats["passed"] += 1
            logger.info("Check 3 PASSED: all users with access keys have MFA enrolled")

    except Exception as exc:
        stats["errors"] += 1
        stats["failed"] += 1
        logger.error("Check 3 FAILED with unexpected error: %s", exc)


# ─── Check 4 — VPC Flow Logs ──────────────────────────────────────────────────

def check_vpc_flow_logs(ec2, logs_client, flow_logs_role_arn: str,
                        flow_logs_log_group: str, table, ts: str, stats: dict) -> None:
    logger.info("Check 4: VPC flow logs enabled on all VPCs")
    try:
        # Ensure the target log group exists before creating any flow log
        try:
            logs_client.create_log_group(logGroupName=flow_logs_log_group)
            logger.info("Created CloudWatch log group: %s", flow_logs_log_group)
        except logs_client.exceptions.ResourceAlreadyExistsException:
            pass

        vpcs_resp = ec2.describe_vpcs()
        vpc_ids   = [v["VpcId"] for v in vpcs_resp.get("Vpcs", [])]

        if not vpc_ids:
            stats["passed"] += 1
            logger.info("Check 4 PASSED: no VPCs found in this region")
            return

        # Find VPCs that already have at least one flow log
        fl_resp = ec2.describe_flow_logs(
            Filters=[{"Name": "resource-id", "Values": vpc_ids}]
        )
        vpcs_with_logs = {fl["ResourceId"] for fl in fl_resp.get("FlowLogs", [])}

        remediated = False
        for vpc_id in vpc_ids:
            if vpc_id in vpcs_with_logs:
                continue

            try:
                ec2.create_flow_logs(
                    ResourceIds=[vpc_id],
                    ResourceType="VPC",
                    TrafficType="ALL",
                    LogDestinationType="cloud-watch-logs",
                    LogGroupName=flow_logs_log_group,
                    DeliverLogsPermissionArn=flow_logs_role_arn,
                )
                action = f"Created VPC flow log for {vpc_id} -> CloudWatch log group '{flow_logs_log_group}'"
                stats["actions"].append(action)
                remediated = True
                logger.info("REMEDIATED: %s", action)
                _dynamodb_put(
                    table, ts,
                    f"ec2:vpc:{vpc_id}:flow-logs",
                    "VPCFlowLogs", action, "REMEDIATED",
                    f"Log group: {flow_logs_log_group}",
                )
            except ClientError as exc:
                stats["errors"] += 1
                logger.error("Failed to create flow log for %s: %s", vpc_id, exc)

        if remediated:
            stats["failed"] += 1
        else:
            stats["passed"] += 1
            logger.info("Check 4 PASSED: all VPCs have flow logs enabled")

    except Exception as exc:
        stats["errors"] += 1
        stats["failed"] += 1
        logger.error("Check 4 FAILED with unexpected error: %s", exc)


# ─── Handler ──────────────────────────────────────────────────────────────────

def lambda_handler(event, context):
    sns_topic_arn       = os.environ["SNS_TOPIC_ARN"]
    s3_bucket           = os.environ["S3_BUCKET"]
    dynamodb_table_name = os.environ["DYNAMODB_TABLE"]
    flow_logs_role_arn  = os.environ["FLOW_LOGS_ROLE_ARN"]
    flow_logs_log_group = os.environ.get("FLOW_LOGS_LOG_GROUP", "VPCFlowLogs")

    # AWS clients
    s3          = boto3.client("s3")
    s3control   = boto3.client("s3control")
    ec2         = boto3.client("ec2")
    iam_client  = boto3.client("iam")
    logs_client = boto3.client("logs")
    sns         = boto3.client("sns")
    sts         = boto3.client("sts")
    dynamodb    = boto3.resource("dynamodb")

    account_id = sts.get_caller_identity()["Account"]
    ts         = datetime.now(timezone.utc).isoformat()
    table      = dynamodb.Table(dynamodb_table_name)

    stats = {"passed": 0, "failed": 0, "actions": [], "errors": 0}

    # Run all four checks; each wraps its own errors so one failure never
    # prevents the remaining checks from running.
    check_s3_public_access(s3control, account_id, table, ts, stats)
    check_security_groups(ec2, table, ts, stats)
    check_iam_mfa(iam_client, table, ts, stats)
    check_vpc_flow_logs(ec2, logs_client, flow_logs_role_arn,
                        flow_logs_log_group, table, ts, stats)

    # ── Write summary to S3 ───────────────────────────────────────────────────
    summary = {
        "timestamp":     ts,
        "account_id":    account_id,
        "checks_passed": stats["passed"],
        "checks_failed": stats["failed"],
        "actions_taken": stats["actions"],
        "total_errors":  stats["errors"],
    }

    try:
        s3.put_object(
            Bucket=s3_bucket,
            Key="latest-compliance.json",
            Body=json.dumps(summary, indent=2),
            ContentType="application/json",
        )
        logger.info("Compliance summary written to s3://%s/latest-compliance.json", s3_bucket)
    except Exception as exc:
        logger.error("Failed to write summary to S3: %s", exc)

    # ── Publish to SNS ────────────────────────────────────────────────────────
    top_3 = stats["actions"][:3]
    top_3_lines = "\n".join(f"  • {a}" for a in top_3) if top_3 else "  (none)"

    message = (
        f"AWS CIS Compliance Report\n"
        f"=========================\n"
        f"Timestamp     : {ts}\n"
        f"Account       : {account_id}\n"
        f"Checks Passed : {stats['passed']}\n"
        f"Checks Failed : {stats['failed']}\n"
        f"Actions Taken : {len(stats['actions'])}\n"
        f"Total Errors  : {stats['errors']}\n\n"
        f"Top 3 Actions:\n{top_3_lines}\n\n"
        f"Full report → s3://{s3_bucket}/latest-compliance.json"
    )

    try:
        sns.publish(
            TopicArn=sns_topic_arn,
            Subject=f"[CIS Compliance] {stats['failed']} check(s) failed | {len(stats['actions'])} action(s) taken",
            Message=message,
        )
        logger.info("Compliance report published to SNS topic %s", sns_topic_arn)
    except Exception as exc:
        logger.error("Failed to publish SNS notification: %s", exc)

    logger.info("Run complete. passed=%d failed=%d actions=%d errors=%d",
                stats["passed"], stats["failed"], len(stats["actions"]), stats["errors"])

    return summary
