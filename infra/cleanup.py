"""Remove this demo's resources only. Preview by default; --execute applies."""
import argparse
import json
import time

from botocore.exceptions import ClientError
from botocore.config import Config
from deploy import AWS, Kubernetes, load


def ignore_missing(fn, **kwargs):
    try:
        return fn(**kwargs)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(word in code.lower() for word in ["notfound", "nosuch", "resourcenotfound"]):
            return None
        raise


def remove(s):
    c = AWS.client("bedrock-agentcore-control")
    ec2, ecs, elb, cf = [AWS.client(x) for x in ["ec2", "ecs", "elbv2", "cloudfront"]]
    ingress_rule = s.get("shared_gateway_ingress_rule")
    if ingress_rule:
        ignore_missing(ec2.revoke_security_group_ingress, GroupId=ingress_rule["group_id"],
            SecurityGroupRuleIds=[ingress_rule["rule_id"]])
    # Remove only our endpoint statement, preserving all other projects' changes.
    rule = s.get("shared_gateway_endpoint_rule")
    if rule:
        endpoint = ec2.describe_vpc_endpoints(VpcEndpointIds=[rule["endpoint_id"]])["VpcEndpoints"][0]
        policy = json.loads(endpoint["PolicyDocument"])
        policy["Statement"] = [x for x in policy["Statement"] if x.get("Sid") != rule["sid"]]
        ec2.modify_vpc_endpoint(VpcEndpointId=rule["endpoint_id"], PolicyDocument=json.dumps(policy))
    for key in ["runtime_id", "gateway_id"]:
        if key in s:
            if key == "runtime_id":
                ignore_missing(c.delete_agent_runtime, agentRuntimeId=s[key])
            else:
                if s.get("gateway_target"):
                    ignore_missing(c.delete_gateway_target, gatewayIdentifier=s[key], targetId=s["gateway_target"])
                    for _ in range(60):
                        if not c.list_gateway_targets(gatewayIdentifier=s[key]).get("items"):
                            break
                        time.sleep(5)
                ignore_missing(c.delete_gateway, gatewayIdentifier=s[key])
    if s.get("policy_engine"):
        for policy_id in s.get("policy_ids", []):
            ignore_missing(c.delete_policy, policyEngineId=s["policy_engine"], policyId=policy_id)
        for _ in range(60):
            if not c.list_policies(policyEngineId=s["policy_engine"]).get("policies"):
                break
            time.sleep(5)
        ignore_missing(c.delete_policy_engine, policyEngineId=s["policy_engine"])
    if s.get("provider_arn"):
        ignore_missing(c.delete_oauth2_credential_provider, name=s["prefix"] + "-payment-oauth")
    try:
        Kubernetes(s).call("DELETE", "/api/v1/namespaces/" + s["namespace"])
    except RuntimeError as exc:
        if ": 404 " not in str(exc):
            raise
    services = ecs.describe_services(cluster=s["ecs_cluster"], services=["api"]).get("services", [])
    if services and services[0]["status"] != "INACTIVE":
        ecs.update_service(cluster=s["ecs_cluster"], service="api", desiredCount=0)
        ecs.delete_service(cluster=s["ecs_cluster"], service="api", force=True)
        for _ in range(120):
            if not ecs.list_tasks(cluster=s["ecs_cluster"]).get("taskArns"):
                break
            time.sleep(5)
    for attempt in range(120):
        try:
            ignore_missing(ecs.delete_cluster, cluster=s["ecs_cluster"])
            break
        except ClientError as exc:
            if not exc.response["Error"]["Code"].startswith("ClusterContains") or attempt == 119:
                raise
            time.sleep(5)
    for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=s["prefix"], status="ACTIVE"):
        for task in page["taskDefinitionArns"]:
            # familyPrefix is a prefix filter; require the exact family.
            if task.rsplit("/", 1)[-1].rsplit(":", 1)[0] == s["prefix"]:
                ecs.deregister_task_definition(taskDefinition=task)
    current = ignore_missing(cf.get_distribution_config, Id=s["distribution_id"])
    if current:
        d = current["DistributionConfig"]
        if d["Enabled"]:
            d["Enabled"] = False
            cf.update_distribution(Id=s["distribution_id"], IfMatch=current["ETag"], DistributionConfig=d)
        print("Waiting for CloudFront disable to propagate...", flush=True)
        cf.get_waiter("distribution_deployed").wait(Id=s["distribution_id"])
        current = cf.get_distribution_config(Id=s["distribution_id"])
        cf.delete_distribution(Id=s["distribution_id"], IfMatch=current["ETag"])
    origin = ignore_missing(cf.get_vpc_origin, Id=s["vpc_origin_id"])
    if origin:
        cf.delete_vpc_origin(Id=s["vpc_origin_id"], IfMatch=origin["ETag"])
    oac = ignore_missing(cf.get_origin_access_control, Id=s["oac_id"])
    if oac:
        cf.delete_origin_access_control(Id=s["oac_id"], IfMatch=oac["ETag"])
    ignore_missing(elb.delete_load_balancer, LoadBalancerArn=s["alb_arn"])
    for _ in range(60):
        try:
            ignore_missing(elb.delete_target_group, TargetGroupArn=s["target_group"])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUse":
                raise
            time.sleep(5)
    cognito = AWS.client("cognito-idp", config=Config(use_fips_endpoint=True))
    ignore_missing(cognito.delete_user_pool_domain, Domain=s["prefix"], UserPoolId=s["user_pool"])
    ignore_missing(cognito.delete_user_pool, UserPoolId=s["user_pool"])
    s3 = AWS.resource("s3")
    try:
        s3.Bucket(s["bucket"]).objects.all().delete()
        s3.Bucket(s["bucket"]).delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    ignore_missing(AWS.client("ecr").delete_repository, repositoryName=s["prefix"], force=True)
    ignore_missing(AWS.client("dynamodb").delete_table, TableName=s["table"])
    ignore_missing(AWS.client("secretsmanager").delete_secret, SecretId=s["config_secret"], RecoveryWindowInDays=7)
    ignore_missing(AWS.client("logs").delete_log_group, logGroupName=s["log_group"])
    if s.get("gateway_log_delivery"):
        logs = AWS.client("logs")
        ignore_missing(logs.delete_delivery, id=s["gateway_log_delivery"])
        ignore_missing(logs.delete_delivery_source, name=s["prefix"] + "-gateway")
        ignore_missing(logs.delete_delivery_destination, name=s["prefix"] + "-gateway")
        ignore_missing(logs.delete_log_group, logGroupName=s["gateway_log_group"])
    iam = AWS.client("iam")
    for key, arn in s.items():
        if not key.endswith("_role") or not isinstance(arn, str):
            continue
        name = arn.rsplit("/", 1)[-1]
        if not name.startswith(s["prefix"] + "-"):
            raise ValueError("Refusing unrelated IAM role")
        r = ignore_missing(iam.list_role_policies, RoleName=name)
        if r:
            for policy in r["PolicyNames"]:
                iam.delete_role_policy(RoleName=name, PolicyName=policy)
            iam.delete_role(RoleName=name)
    for key in ["app_sg", "alb_sg", "runtime_sg"]:
        if not s.get(key):
            continue
        for attempt in range(120):
            try:
                ignore_missing(ec2.delete_security_group, GroupId=s[key])
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 119:
                    raise
                time.sleep(5)
    print("Demo resources removed. Existing VPC, EKS, NAT and shared endpoints retained.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    state = load()
    if not state["prefix"].startswith("acs-paysec-") or state["namespace"] != "acsecurity-payments":
        raise ValueError("Unexpected deployment scope")
    if AWS.client("sts").get_caller_identity()["Account"] != state["account"]:
        raise ValueError("Wrong AWS account")
    print("Cleanup scope:", state["prefix"], "| Existing VPC / EKS will be retained.")
    if args.execute:
        remove(state)
    else:
        print("Preview only. Run with --execute to remove the deployed demo.")
