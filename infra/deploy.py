"""Direct AWS API deployment. No CloudFormation, CDK, or Terraform."""
import base64
import copy
import json
import mimetypes
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
import tempfile

import boto3
from botocore.exceptions import ClientError
from botocore.config import Config
import requests

ROOT = Path(__file__).resolve().parents[1]
STATE_DIR = ROOT / ".deployment"
STATE_DIR.mkdir(mode=0o700, exist_ok=True)
STATE_FILE = STATE_DIR / "state.json"
SECRET_FILE = STATE_DIR / "secrets.json"
REGION = "us-east-1"
AWS = boto3.Session(region_name=REGION)


def write_private(path, obj):
    path.write_text(json.dumps(obj, indent=2))
    path.chmod(0o600)


def load():
    if STATE_FILE.exists():
        return json.loads(STATE_FILE.read_text())
    s = {
        "region": REGION, "account": AWS.client("sts").get_caller_identity()["Account"],
        "prefix": "acs-paysec-" + secrets.token_hex(3),
        "vpc_id": "vpc-0c036c30b82b3703f", "eks_cluster": "ping-cluster",
        "subnets": ["subnet-0b1b7db3a6600fbe1", "subnet-0e96679f4b53229bd"],
        "namespace": "acsecurity-payments",
    }
    save(s)
    return s


def save(s):
    write_private(STATE_FILE, s)


def secret_values():
    if SECRET_FILE.exists():
        values = json.loads(SECRET_FILE.read_text())
        if "baseline_api_key" not in values:
            values["baseline_api_key"] = "demo_" + secrets.token_urlsafe(32)
            write_private(SECRET_FILE, values)
        return values
    d = {x: secrets.token_urlsafe(40) for x in ["origin_secret", "internal_secret", "wallet_secret"]}
    d["users"] = {u: "Acs!" + secrets.token_urlsafe(18) + "9a" for u in ["alice", "bob"]}
    d["baseline_api_key"] = "demo_" + secrets.token_urlsafe(32)
    write_private(SECRET_FILE, d)
    return d


def tags(s):
    return [{"Key": "Project", "Value": s["prefix"]}, {"Key": "ManagedBy", "Value": "DirectAWSAPI"}]


def wait(label, getter, predicate, timeout=1200):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        value = getter()
        if predicate(value):
            print(label + ": ready", flush=True)
            return value
        print(label + ": waiting", flush=True)
        time.sleep(15)
    raise TimeoutError(label)


def role(s, suffix, service, statements):
    iam = AWS.client("iam")
    name = s["prefix"] + "-" + suffix
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": s["account"]}}}]}
    try:
        arn = iam.get_role(RoleName=name)["Role"]["Arn"]
    except iam.exceptions.NoSuchEntityException:
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=tags(s))["Role"]["Arn"]
    iam.update_assume_role_policy(RoleName=name, PolicyDocument=json.dumps(trust))
    iam.put_role_policy(RoleName=name, PolicyName="demo-scope", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": statements}))
    s[suffix + "_role"] = arn
    save(s)
    return arn


def allow(actions, resources):
    return {"Effect": "Allow", "Action": actions, "Resource": resources}


def group(s, suffix):
    ec2 = AWS.client("ec2")
    key = suffix + "_sg"
    if key not in s:
        s[key] = ec2.create_security_group(GroupName=s["prefix"] + "-" + suffix,
            Description="ACSecurity payment demo " + suffix, VpcId=s["vpc_id"],
            TagSpecifications=[{"ResourceType": "security-group", "Tags": tags(s)}])["GroupId"]
        save(s)
    return s[key]


def ingress(sg, port, source_sg=None, cidr=None):
    permission = {"IpProtocol": "tcp", "FromPort": port, "ToPort": port}
    if source_sg:
        permission["UserIdGroupPairs"] = [{"GroupId": source_sg}]
    else:
        permission["IpRanges"] = [{"CidrIp": cidr}]
    try:
        AWS.client("ec2").authorize_security_group_ingress(GroupId=sg, IpPermissions=[permission])
    except ClientError as e:
        if e.response["Error"]["Code"] != "InvalidPermission.Duplicate":
            raise


def prepare(s):
    sec = secret_values()
    logs, ddb, sm, ecr, ecs, elb, cf, s3 = [AWS.client(x) for x in
        ["logs", "dynamodb", "secretsmanager", "ecr", "ecs", "elbv2", "cloudfront", "s3"]]
    s.setdefault("table", s["prefix"])
    try:
        ddb.describe_table(TableName=s["table"])
    except ddb.exceptions.ResourceNotFoundException:
        ddb.create_table(TableName=s["table"], BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}], Tags=tags(s),
            SSESpecification={"Enabled": True})
        ddb.get_waiter("table_exists").wait(TableName=s["table"])
        ddb.update_time_to_live(TableName=s["table"], TimeToLiveSpecification={"Enabled": True, "AttributeName": "ttl"})
    if "config_secret" not in s:
        s["config_secret"] = sm.create_secret(Name=s["prefix"] + "/config", SecretString="{}", Tags=tags(s))["ARN"]
    s.setdefault("log_group", "/acsecurity/" + s["prefix"])
    try:
        logs.create_log_group(logGroupName=s["log_group"], tags={x["Key"]: x["Value"] for x in tags(s)})
    except logs.exceptions.ResourceAlreadyExistsException:
        pass
    logs.put_retention_policy(logGroupName=s["log_group"], retentionInDays=7)
    if "repository" not in s:
        repo = ecr.create_repository(repositoryName=s["prefix"], imageScanningConfiguration={"scanOnPush": True},
            tags=tags(s))["repository"]
        s["repository"] = repo["repositoryUri"]
    s.setdefault("ecs_cluster", s["prefix"])
    ecs.create_cluster(clusterName=s["ecs_cluster"], tags=[{"key": x["Key"], "value": x["Value"]} for x in tags(s)])
    save(s)
    albsg, appsg = group(s, "alb"), group(s, "app")
    # CloudFront VPC origins create a service-managed SG. Start with VPC-only access.
    ingress(albsg, 80, cidr="172.31.0.0/16")
    ingress(appsg, 8000, source_sg=albsg)
    if "alb_arn" not in s:
        lb = elb.create_load_balancer(Name=s["prefix"], Type="application", Scheme="internal",
            Subnets=s["subnets"], SecurityGroups=[albsg], Tags=tags(s))["LoadBalancers"][0]
        s.update(alb_arn=lb["LoadBalancerArn"], alb_dns=lb["DNSName"])
        save(s)
    if "target_group" not in s:
        s["target_group"] = elb.create_target_group(Name=s["prefix"], Protocol="HTTP", Port=8000,
            VpcId=s["vpc_id"], TargetType="ip", HealthCheckPath="/health", HealthCheckIntervalSeconds=15,
            HealthyThresholdCount=2, Tags=tags(s))["TargetGroups"][0]["TargetGroupArn"]
        s["listener"] = elb.create_listener(LoadBalancerArn=s["alb_arn"], Protocol="HTTP", Port=80,
            DefaultActions=[{"Type": "forward", "TargetGroupArn": s["target_group"]}])["Listeners"][0]["ListenerArn"]
        save(s)
    s.setdefault("bucket", s["prefix"] + "-" + s["account"])
    try:
        s3.head_bucket(Bucket=s["bucket"])
    except ClientError:
        s3.create_bucket(Bucket=s["bucket"])
    s3.put_public_access_block(Bucket=s["bucket"], PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_encryption(Bucket=s["bucket"], ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_bucket_tagging(Bucket=s["bucket"], Tagging={"TagSet": tags(s)})
    if "oac_id" not in s:
        s["oac_id"] = cf.create_origin_access_control(OriginAccessControlConfig={
            "Name": s["prefix"], "SigningProtocol": "sigv4", "SigningBehavior": "always",
            "OriginAccessControlOriginType": "s3"})["OriginAccessControl"]["Id"]
        save(s)
    if "distribution_id" not in s:
        d = cf.create_distribution(DistributionConfig={
            "CallerReference": s["prefix"], "Comment": s["prefix"] + " | EKS vs AgentCore payment security",
            "Enabled": True, "DefaultRootObject": "index.html",
            "Origins": {"Quantity": 1, "Items": [{"Id": "web", "DomainName": f"{s['bucket']}.s3.{REGION}.amazonaws.com",
                "S3OriginConfig": {"OriginAccessIdentity": ""}, "OriginAccessControlId": s["oac_id"]}]},
            "DefaultCacheBehavior": {"TargetOriginId": "web", "ViewerProtocolPolicy": "redirect-to-https",
                "CachePolicyId": "658327ea-f89d-4fab-a63d-7e88639e58f6",
                "TrustedSigners": {"Enabled": False, "Quantity": 0}, "Compress": True},
            "ViewerCertificate": {"CloudFrontDefaultCertificate": True}, "HttpVersion": "http2",
            "PriceClass": "PriceClass_100",
        })["Distribution"]
        s.update(distribution_id=d["Id"], frontend_url="https://" + d["DomainName"])
        save(s)
    s3.put_bucket_policy(Bucket=s["bucket"], Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "cloudfront.amazonaws.com"}, "Action": "s3:GetObject",
         "Resource": f"arn:aws:s3:::{s['bucket']}/*", "Condition": {"StringEquals": {
             "AWS:SourceArn": f"arn:aws:cloudfront::{s['account']}:distribution/{s['distribution_id']}"}}},
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*",
         "Resource": [f"arn:aws:s3:::{s['bucket']}", f"arn:aws:s3:::{s['bucket']}/*"],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}))
    wait("Internal ALB", lambda: elb.describe_load_balancers(LoadBalancerArns=[s["alb_arn"]])["LoadBalancers"][0],
        lambda x: x["State"]["Code"] == "active")
    if "vpc_origin_id" not in s:
        s["vpc_origin_id"] = cf.create_vpc_origin(VpcOriginEndpointConfig={
            "Name": s["prefix"], "Arn": s["alb_arn"], "HTTPPort": 80, "HTTPSPort": 443,
            "OriginProtocolPolicy": "http-only", "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]}},
            Tags={"Items": tags(s)})["VpcOrigin"]["Id"]
        save(s)
    print("Foundation created; CloudFront:", s["frontend_url"], flush=True)


def auth(s):
    c = AWS.client("cognito-idp", config=Config(use_fips_endpoint=True))
    sec = secret_values()
    if "user_pool" not in s:
        s["user_pool"] = c.create_user_pool(PoolName=s["prefix"], DeletionProtection="INACTIVE",
            Policies={"PasswordPolicy": {"MinimumLength": 12, "RequireUppercase": True, "RequireLowercase": True,
                "RequireNumbers": True, "RequireSymbols": True}},
            AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
            UserPoolTags={x["Key"]: x["Value"] for x in tags(s)})["UserPool"]["Id"]
        save(s)
    s["issuer"] = f"https://cognito-idp.{REGION}.amazonaws.com/{s['user_pool']}"
    s["oauth_domain"] = f"https://{s['prefix']}.auth.{REGION}.amazoncognito.com"
    try:
        c.create_user_pool_domain(Domain=s["prefix"], UserPoolId=s["user_pool"])
    except c.exceptions.InvalidParameterException as e:
        if "already" not in str(e).lower():
            raise
    try:
        c.create_resource_server(UserPoolId=s["user_pool"], Identifier="payments", Name="Payment demo",
            Scopes=[{"ScopeName": "execute", "ScopeDescription": "Access payment demo tools on your behalf"}])
    except c.exceptions.InvalidParameterException as e:
        if "already" not in str(e).lower():
            raise
    for kind in ["login", "agentcore_oauth"]:
        if kind + "_client" in s:
            continue
        callback = s["frontend_url"] + "/api/auth/callback"
        client = c.create_user_pool_client(UserPoolId=s["user_pool"], ClientName=s["prefix"] + "-" + kind,
            GenerateSecret=kind != "login", AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["code"],
            AllowedOAuthScopes=["openid", "profile"] + (["payments/execute"] if kind != "login" else []),
            CallbackURLs=[callback], LogoutURLs=[s["frontend_url"] + "/"], SupportedIdentityProviders=["COGNITO"],
            ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
            PreventUserExistenceErrors="ENABLED", AccessTokenValidity=30, IdTokenValidity=30,
            TokenValidityUnits={"AccessToken": "minutes", "IdToken": "minutes", "RefreshToken": "days"})["UserPoolClient"]
        s[kind + "_client"] = client["ClientId"]
        if "ClientSecret" in client:
            sec[kind + "_secret"] = client["ClientSecret"]
        save(s)
        write_private(SECRET_FILE, sec)
    for username, password in sec["users"].items():
        try:
            c.admin_create_user(UserPoolId=s["user_pool"], Username=username, MessageAction="SUPPRESS",
                UserAttributes=[{"Name": "email", "Value": username + "@acsecurity.demo.invalid"},
                    {"Name": "email_verified", "Value": "true"}])
        except c.exceptions.UsernameExistsException:
            pass
        c.admin_set_user_password(UserPoolId=s["user_pool"], Username=username, Password=password, Permanent=True)
    managed_login(s)
    save(s)
    print("Cognito user login and dedicated OAuth clients ready (credentials kept locally)", flush=True)


def managed_login(s):
    c = AWS.client("cognito-idp", config=Config(use_fips_endpoint=True))
    for key in ["login_client", "agentcore_oauth_client"]:
        try:
            c.create_managed_login_branding(UserPoolId=s["user_pool"], ClientId=s[key],
                UseCognitoProvidedValues=True)
        except c.exceptions.ManagedLoginBrandingExistsException:
            pass
    c.update_user_pool_domain(Domain=s["prefix"], UserPoolId=s["user_pool"], ManagedLoginVersion=2)
    print("Cognito Managed Login v2 configured (prompt=login supported)", flush=True)


def config(s):
    sec = secret_values()
    public = {k: s[k] for k in ["region", "table", "frontend_url", "user_pool", "issuer", "oauth_domain",
        "login_client", "agentcore_oauth_client"]}
    public.update({k: s.get(k, "") for k in ["gateway_url", "gateway_id", "runtime_arn", "runtime_id", "eks_url",
        "provider_arn", "model_id"]})
    public["model_id"] = s.get("model_id", "amazon.nova-micro-v1:0")
    # Resolve demo subjects at deploy time; runtime roles get no Cognito admin access.
    cognito = AWS.client("cognito-idp", config=Config(use_fips_endpoint=True))
    public["demo_users"] = {}
    for username in ["alice", "bob"]:
        user = cognito.admin_get_user(UserPoolId=s["user_pool"], Username=username)
        public["demo_users"][username] = next(a["Value"] for a in user["UserAttributes"] if a["Name"] == "sub")
    conf = {**public, **{k: v for k, v in sec.items() if k != "users"}}
    AWS.client("secretsmanager").put_secret_value(SecretId=s["config_secret"], SecretString=json.dumps(conf))
    return conf


class Kubernetes:
    def __init__(self, s):
        cluster = AWS.client("eks").describe_cluster(name=s["eks_cluster"])["cluster"]
        self.endpoint = cluster["endpoint"]
        self.ca = STATE_DIR / "eks-ca.pem"
        self.ca.write_bytes(base64.b64decode(cluster["certificateAuthority"]["data"]))
        token = json.loads(subprocess.check_output(["aws", "eks", "get-token", "--cluster-name", s["eks_cluster"],
            "--region", REGION]))["status"]["token"]
        self.session = requests.Session()
        self.session.headers["Authorization"] = "Bearer " + token

    def call(self, method, path, body=None, content_type="application/json"):
        r = self.session.request(method, self.endpoint + path, json=body,
            headers={"Content-Type": content_type}, verify=str(self.ca), timeout=35)
        if r.status_code not in [200, 201, 202, 204]:
            raise RuntimeError(f"Kubernetes {method} {path}: {r.status_code} {r.text[:250]}")
        return r.json() if r.content else {}

    def apply(self, obj):
        plurals = {"Namespace": "namespaces", "ServiceAccount": "serviceaccounts", "Secret": "secrets",
            "Deployment": "deployments", "Service": "services", "NetworkPolicy": "networkpolicies"}
        group = "/api/v1" if obj["apiVersion"] == "v1" else "/apis/" + obj["apiVersion"]
        ns = obj["metadata"].get("namespace")
        path = group + ("/namespaces/" + ns if ns else "") + "/" + plurals[obj["kind"]] + "/" + obj["metadata"]["name"]
        return self.call("PATCH", path + "?fieldManager=acsecurity", obj, "application/apply-patch+yaml")


def frontend(s):
    cf = AWS.client("cloudfront")
    wait("CloudFront VPC origin", lambda: cf.get_vpc_origin(Id=s["vpc_origin_id"])["VpcOrigin"],
        lambda x: x["Status"] == "Deployed")
    ec2 = AWS.client("ec2")
    origin_groups = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [s["vpc_id"]]},
        {"Name": "group-name", "Values": ["CloudFront-VPCOrigins-Service-SG"]}])["SecurityGroups"]
    for origin_group in origin_groups:
        ingress(s["alb_sg"], 80, source_sg=origin_group["GroupId"])
    if origin_groups:
        try:
            ec2.revoke_security_group_ingress(GroupId=s["alb_sg"], IpPermissions=[{
                "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": "172.31.0.0/16"}]}])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidPermission.NotFound":
                raise
    current = cf.get_distribution_config(Id=s["distribution_id"])
    d = current["DistributionConfig"]
    d["DefaultCacheBehavior"]["ResponseHeadersPolicyId"] = "67f7725c-6f97-4210-82d7-5512b31e9d03"
    d["Origins"]["Items"] = [d["Origins"]["Items"][0], {"Id": "api", "DomainName": s["alb_dns"],
        "OriginPath": "", "CustomHeaders": {"Quantity": 1, "Items": [
            {"HeaderName": "X-ACSecurity-Origin", "HeaderValue": secret_values()["origin_secret"]}]},
        "VpcOriginConfig": {"VpcOriginId": s["vpc_origin_id"], "OriginReadTimeout": 60}}]
    d["Origins"]["Quantity"] = 2
    behavior = {
        "TargetOriginId": "api", "ViewerProtocolPolicy": "https-only",
        "AllowedMethods": {"Quantity": 7, "Items": ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"],
            "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}},
        "CachePolicyId": "4135ea2d-6df8-44a3-9df3-4b5a84be39ad",
        "OriginRequestPolicyId": "b689b0a8-53d0-40ab-baf2-68738e2966ac",
        "TrustedSigners": {"Enabled": False, "Quantity": 0}, "Compress": True, "SmoothStreaming": False,
        "TrustedKeyGroups": {"Enabled": False, "Quantity": 0},
        "LambdaFunctionAssociations": {"Quantity": 0}, "FunctionAssociations": {"Quantity": 0},
        "FieldLevelEncryptionId": "",
        "ResponseHeadersPolicyId": "67f7725c-6f97-4210-82d7-5512b31e9d03",
    }
    d["CacheBehaviors"] = {"Quantity": 2, "Items": [
        {**behavior, "PathPattern": "/api/*"}, {**behavior, "PathPattern": "/tools/*"}]}
    cf.update_distribution(Id=s["distribution_id"], IfMatch=current["ETag"], DistributionConfig=d)
    publish(s)
    print("Frontend distribution configured", flush=True)


def publish(s):
    for p in (ROOT / "frontend").rglob("*"):
        if p.is_file():
            AWS.client("s3").put_object(Bucket=s["bucket"], Key=str(p.relative_to(ROOT / "frontend")),
                Body=p.read_bytes(), ContentType=mimetypes.guess_type(p.name)[0] or "application/octet-stream",
                CacheControl="no-cache")
    AWS.client("s3").put_object(Bucket=s["bucket"], Key="proposal.html",
        Body=(ROOT / "doc/payment-security-demo.html").read_bytes(),
        ContentType="text/html", CacheControl="no-cache")
    AWS.client("cloudfront").create_invalidation(DistributionId=s["distribution_id"],
        InvalidationBatch={"Paths": {"Quantity": 1, "Items": ["/*"]}, "CallerReference": str(time.time())})


def build(s):
    ecr = AWS.client("ecr")
    auth = ecr.get_authorization_token()["authorizationData"][0]
    username, password = base64.b64decode(auth["authorizationToken"]).decode().split(":", 1)
    version = str(int(time.time()))
    with tempfile.TemporaryDirectory(prefix="acsecurity-docker-") as docker_config:
        cmd = ["docker", "--config", docker_config]
        subprocess.run(cmd + ["login", "--username", username, "--password-stdin", auth["proxyEndpoint"]],
            input=password.encode(), stdout=subprocess.DEVNULL, check=True)
        for arch in ["arm64", "amd64"]:
            image = s["repository"] + ":" + version + "-" + arch
            subprocess.run(cmd + ["build", "--platform", "linux/" + arch, "-t", image, "."], cwd=ROOT, check=True)
            subprocess.run(cmd + ["push", image], check=True)
            image_digest = ecr.describe_images(repositoryName=s["prefix"], imageIds=[
                {"imageTag": version + "-" + arch}])["imageDetails"][0]["imageDigest"]
            s["image_" + arch] = s["repository"] + "@" + image_digest
            save(s)


def ecs(s):
    config(s)
    execution = role(s, "ecs_execution", "ecs-tasks.amazonaws.com", [
        allow("ecr:GetAuthorizationToken", "*"),
        allow(["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"],
            f"arn:aws:ecr:{REGION}:{s['account']}:repository/{s['prefix']}"),
        allow(["logs:CreateLogStream", "logs:PutLogEvents"], f"arn:aws:logs:{REGION}:{s['account']}:log-group:{s['log_group']}:*"),
        allow("secretsmanager:GetSecretValue", s["config_secret"])])
    task_role = role(s, "ecs_task", "ecs-tasks.amazonaws.com", [
        allow(["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"],
            f"arn:aws:dynamodb:{REGION}:{s['account']}:table/{s['table']}"),
        allow("bedrock-agentcore:CompleteResourceTokenAuth", "*"),
        allow("secretsmanager:GetSecretValue", s["provider_secret_arn"])])
    client = AWS.client("ecs")
    task = client.register_task_definition(family=s["prefix"], networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], cpu="512", memory="1024",
        executionRoleArn=execution, taskRoleArn=task_role,
        runtimePlatform={"cpuArchitecture": "ARM64", "operatingSystemFamily": "LINUX"},
        containerDefinitions=[{"name": "api", "image": s["image_arm64"], "essential": True,
            "readonlyRootFilesystem": True,
            "portMappings": [{"containerPort": 8000, "protocol": "tcp"}],
            "environment": [{"name": "APP_MODE", "value": "api"}],
            "secrets": [{"name": "CONFIG_JSON", "valueFrom": s["config_secret"]}],
            "logConfiguration": {"logDriver": "awslogs", "options": {"awslogs-group": s["log_group"],
                "awslogs-region": REGION, "awslogs-stream-prefix": "ecs"}},
            "linuxParameters": {"initProcessEnabled": True, "capabilities": {"drop": ["ALL"]}}}],
        tags=[{"key": x["Key"], "value": x["Value"]} for x in tags(s)])["taskDefinition"]["taskDefinitionArn"]
    s["task_definition"] = task
    services = client.describe_services(cluster=s["ecs_cluster"], services=["api"])["services"]
    if services and services[0]["status"] != "INACTIVE":
        client.update_service(cluster=s["ecs_cluster"], service="api", taskDefinition=task, desiredCount=1,
            forceNewDeployment=True)
    else:
        client.create_service(cluster=s["ecs_cluster"], serviceName="api", taskDefinition=task,
            desiredCount=1, launchType="FARGATE", platformVersion="LATEST",
            networkConfiguration={"awsvpcConfiguration": {"subnets": s["subnets"],
                "securityGroups": [s["app_sg"]], "assignPublicIp": "DISABLED"}},
            loadBalancers=[{"targetGroupArn": s["target_group"], "containerName": "api", "containerPort": 8000}],
            healthCheckGracePeriodSeconds=60,
            deploymentConfiguration={"deploymentCircuitBreaker": {"enable": True, "rollback": True},
                "maximumPercent": 200, "minimumHealthyPercent": 100})
    save(s)
    print("ECS backend deployment started", flush=True)


def eks(s):
    # Baseline has no Cognito, Secrets Manager, Identity, Gateway, or Policy dependency.
    conf = {"region": REGION, "frontend_url": s["frontend_url"],
        "internal_secret": secret_values()["internal_secret"],
        "model_id": s.get("model_id", "amazon.nova-micro-v1:0"),
        "baseline_destination": "http://" + s["alb_dns"]}
    iam, ek = AWS.client("iam"), AWS.client("eks")
    cluster = ek.describe_cluster(name=s["eks_cluster"])["cluster"]
    issuer = cluster["identity"]["oidc"]["issuer"]
    provider = f"arn:aws:iam::{s['account']}:oidc-provider/" + issuer.removeprefix("https://")
    try:
        iam.get_open_id_connect_provider(OpenIDConnectProviderArn=provider)
    except iam.exceptions.NoSuchEntityException:
        iam.create_open_id_connect_provider(Url=issuer, ClientIDList=["sts.amazonaws.com"], Tags=tags(s))
    role_name = s["prefix"] + "-eks-model"
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": provider},
        "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {
            issuer.removeprefix("https://") + ":aud": "sts.amazonaws.com",
            issuer.removeprefix("https://") + ":sub": "system:serviceaccount:" + s["namespace"] + ":agent"}}}]}
    try:
        arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
    except iam.exceptions.NoSuchEntityException:
        arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=tags(s))["Role"]["Arn"]
    iam.put_role_policy(RoleName=role_name, PolicyName="invoke-model-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [allow("bedrock:InvokeModel",
            f"arn:aws:bedrock:{REGION}::foundation-model/{conf['model_id']}")]}))
    s["eks_role"] = arn
    k, ns = Kubernetes(s), s["namespace"]
    k.apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns,
        "labels": {"pod-security.kubernetes.io/enforce": "privileged", "project": s["prefix"]}}})
    k.apply({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "agent", "namespace": ns,
        "annotations": {"eks.amazonaws.com/role-arn": arn}}})
    limited = conf
    k.apply({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "agent-config", "namespace": ns},
        "type": "Opaque", "stringData": {"CONFIG_JSON": json.dumps(limited)}})
    k.apply({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "sidecar-credentials", "namespace": ns},
        "type": "Opaque", "stringData": {"api-key": secret_values()["baseline_api_key"]}})
    security = {"runAsNonRoot": True, "runAsUser": 10001, "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}}
    containers = []
    for name, mode, port in [("agent", "agent", 8080), ("sidecar", "sidecar", 8081)]:
        containers.append({"name": name, "image": s["image_amd64"], "imagePullPolicy": "IfNotPresent",
            "env": [{"name": "APP_MODE", "value": mode}, {"name": "AWS_REGION", "value": REGION},
                {"name": "CONFIG_JSON", "valueFrom": {"secretKeyRef": {"name": "agent-config", "key": "CONFIG_JSON"}}}],
            "ports": [{"containerPort": port}], "securityContext": {**security, "runAsUser": 10002 if name == "sidecar" else 10001},
            "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"cpu": "700m", "memory": "512Mi"}},
            "readinessProbe": {"httpGet": {"path": "/health", "port": port}, "initialDelaySeconds": 5, "periodSeconds": 5}})
        if name == "sidecar":
            containers[-1]["env"] = [{"name": "APP_MODE", "value": "sidecar"},
                {"name": "CONFIG_JSON", "value": json.dumps({"frontend_url": s["frontend_url"]})}]
            containers[-1]["volumeMounts"] = [{"name": "credentials", "mountPath": "/run/sidecar-credentials", "readOnly": True}]
    k.apply({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "agent", "namespace": ns},
        "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "acsecurity-agent"}},
            "template": {"metadata": {"labels": {"app": "acsecurity-agent"},
                "annotations": {"eks.amazonaws.com/skip-containers": "sidecar,traffic-redirect"}},
                "spec": {"serviceAccountName": "agent", "nodeSelector": {"kubernetes.io/arch": "amd64"},
                    "securityContext": {"fsGroup": 10002},
                    "initContainers": [{"name": "traffic-redirect", "image": "public.ecr.aws/docker/library/alpine:3.22",
                        "command": ["/bin/sh", "-ec", "apk add --no-cache iptables >/dev/null && "
                            "iptables -t nat -A OUTPUT -p tcp --dport 80 -m owner --uid-owner 10001 "
                            "-j REDIRECT --to-ports 8081 && echo 'Original baseline: OUTPUT TCP/80 UID10001 -> Sidecar8081'"],
                        "securityContext": {"runAsUser": 0, "capabilities": {"add": ["NET_ADMIN"]},
                            "allowPrivilegeEscalation": False}}],
                    "volumes": [{"name": "credentials", "secret": {"secretName": "sidecar-credentials", "defaultMode": 288}}],
                    "containers": containers}}}})
    k.apply({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "agent", "namespace": ns,
        "annotations": {"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal",
            "service.beta.kubernetes.io/aws-load-balancer-nlb-target-type": "ip",
            "service.beta.kubernetes.io/aws-load-balancer-subnets": ",".join(s["subnets"]),
            "service.beta.kubernetes.io/aws-load-balancer-healthcheck-path": "/health",
            "service.beta.kubernetes.io/aws-load-balancer-healthcheck-protocol": "HTTP",
            "service.beta.kubernetes.io/aws-load-balancer-additional-resource-tags": "Project=" + s["prefix"],
            "service.beta.kubernetes.io/aws-load-balancer-attributes": "load_balancing.cross_zone.enabled=true"}},
        "spec": {"type": "LoadBalancer", "loadBalancerClass": "eks.amazonaws.com/nlb",
            "loadBalancerSourceRanges": ["172.31.0.0/16"], "selector": {"app": "acsecurity-agent"},
            "ports": [{"port": 80, "targetPort": 8080}]}})
    wait("EKS agent + sidecar", lambda: k.call("GET", f"/apis/apps/v1/namespaces/{ns}/deployments/agent"),
        lambda x: x.get("status", {}).get("observedGeneration", 0) >= x["metadata"]["generation"]
        and x.get("status", {}).get("updatedReplicas", 0) == 1
        and x.get("status", {}).get("availableReplicas", 0) >= 1
        and x.get("status", {}).get("replicas", 0) == 1)
    service = wait("EKS internal NLB", lambda: k.call("GET", f"/api/v1/namespaces/{ns}/services/agent"),
        lambda x: bool(x.get("status", {}).get("loadBalancer", {}).get("ingress")))
    s["eks_url"] = "http://" + service["status"]["loadBalancer"]["ingress"][0]["hostname"]
    save(s)
    # Pod readiness alone does not mean the NLB has started routing to it.
    elb = AWS.client("elbv2")
    load_balancer = next(lb for lb in elb.describe_load_balancers()["LoadBalancers"]
        if lb["DNSName"] == s["eks_url"].removeprefix("http://"))
    target_groups = elb.describe_target_groups(LoadBalancerArn=load_balancer["LoadBalancerArn"])["TargetGroups"]
    pod_ips = {p["status"]["podIP"] for p in
        k.call("GET", f"/api/v1/namespaces/{ns}/pods?labelSelector=app%3Dacsecurity-agent")["items"]
        if not p["metadata"].get("deletionTimestamp") and p["status"].get("podIP")}
    wait("EKS NLB current Pod targets",
        lambda: [item for group in target_groups for item in
            elb.describe_target_health(TargetGroupArn=group["TargetGroupArn"])["TargetHealthDescriptions"]],
        lambda targets: bool(pod_ips) and pod_ips.issubset({
            item["Target"]["Id"] for item in targets if item["TargetHealth"]["State"] == "healthy"}))


def gateway(s):
    c, cognito = AWS.client("bedrock-agentcore-control"), AWS.client("cognito-idp", config=Config(use_fips_endpoint=True))
    sec = secret_values()
    if "provider_arn" not in s:
        p = c.create_oauth2_credential_provider(name=s["prefix"] + "-payment-oauth",
            credentialProviderVendor="CustomOauth2", oauth2ProviderConfigInput={"customOauth2ProviderConfig": {
                "clientId": s["agentcore_oauth_client"], "clientSecret": sec["agentcore_oauth_secret"],
                "oauthDiscovery": {"authorizationServerMetadata": {"issuer": s["issuer"],
                    "authorizationEndpoint": s["oauth_domain"] + "/oauth2/authorize",
                    "tokenEndpoint": s["oauth_domain"] + "/oauth2/token",
                    "responseTypes": ["code"], "tokenEndpointAuthMethods": ["client_secret_basic", "client_secret_post"]}}}},
            tags={x["Key"]: x["Value"] for x in tags(s)})
        s["provider_arn"] = p["credentialProviderArn"]
        s["provider_callback"] = p["callbackUrl"]
        s["provider_secret_arn"] = p.get("clientSecretArn", {}).get("secretArn", "") if isinstance(p.get("clientSecretArn"), dict) else p.get("clientSecretArn", "")
        save(s)
    existing = cognito.describe_user_pool_client(UserPoolId=s["user_pool"], ClientId=s["agentcore_oauth_client"])["UserPoolClient"]
    cognito.update_user_pool_client(UserPoolId=s["user_pool"], ClientId=s["agentcore_oauth_client"],
        CallbackURLs=[s["provider_callback"]], LogoutURLs=existing["LogoutURLs"],
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["code"],
        AllowedOAuthScopes=["openid", "profile", "payments/execute"], SupportedIdentityProviders=["COGNITO"],
        AccessTokenValidity=30, IdTokenValidity=30,
        TokenValidityUnits={"AccessToken": "minutes", "IdToken": "minutes", "RefreshToken": "days"})
    identity_root = f"arn:aws:bedrock-agentcore:{REGION}:{s['account']}:"
    gateway_role = role(s, "gateway", "bedrock-agentcore.amazonaws.com", [
        allow(["bedrock-agentcore:GetWorkloadAccessToken", "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
            "bedrock-agentcore:GetWorkloadAccessTokenForUserId"], [
            identity_root + "workload-identity-directory/default",
            identity_root + "workload-identity-directory/default/workload-identity/" + s.get("gateway_id", "*")]),
        allow("bedrock-agentcore:GetResourceOauth2Token", [s["provider_arn"],
            identity_root + "token-vault/default", identity_root + "workload-identity-directory/default",
            identity_root + "workload-identity-directory/default/workload-identity/" + s.get("gateway_id", "*")]),
        *([allow("secretsmanager:GetSecretValue", s["provider_secret_arn"])] if s.get("provider_secret_arn") else [])])
    if "gateway_id" not in s:
        g = c.create_gateway(name=s["prefix"], roleArn=gateway_role, protocolType="MCP",
            protocolConfiguration={"mcp": {"supportedVersions": ["2025-11-25"]}},
            authorizerType="CUSTOM_JWT", authorizerConfiguration={"customJWTAuthorizer": {
                "discoveryUrl": s["issuer"] + "/.well-known/openid-configuration",
                "allowedClients": [s["login_client"]]}},
            description="ACSecurity: fixed payment tools with user-delegated OAuth",
            tags={x["Key"]: x["Value"] for x in tags(s)})
        s.update(gateway_id=g["gatewayId"], gateway_arn=g["gatewayArn"], gateway_url=g["gatewayUrl"])
        save(s)
    wait("AgentCore Gateway", lambda: c.get_gateway(gatewayIdentifier=s["gateway_id"]),
        lambda x: x["status"] == "READY")
    ec2 = AWS.client("ec2")
    for endpoint in ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": [s["vpc_id"]]}])["VpcEndpoints"]:
        if endpoint.get("ServiceName") == "com.amazonaws." + REGION + ".bedrock-agentcore.gateway" and endpoint.get("PrivateDnsEnabled"):
            runtime_sg = group(s, "runtime")
            endpoint_sg = endpoint["Groups"][0]["GroupId"]
            if "shared_gateway_ingress_rule" not in s:
                created = ec2.authorize_security_group_ingress(GroupId=endpoint_sg, IpPermissions=[{
                    "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                    "UserIdGroupPairs": [{"GroupId": runtime_sg, "Description": s["prefix"] + " runtime to own gateway"}]}])
                s["shared_gateway_ingress_rule"] = {
                    "group_id": endpoint_sg, "rule_id": created["SecurityGroupRules"][0]["SecurityGroupRuleId"]}
                save(s)
            policy = json.loads(endpoint.get("PolicyDocument", "{}"))
            sid = "ACSecurity" + s["prefix"].rsplit("-", 1)[1]
            statements = policy.setdefault("Statement", [])
            if not any(x.get("Sid") == sid for x in statements):
                statements.append({"Sid": sid, "Effect": "Allow", "Principal": "*",
                    "Action": "bedrock-agentcore:InvokeGateway", "Resource": s["gateway_arn"]})
                ec2.modify_vpc_endpoint(VpcEndpointId=endpoint["VpcEndpointId"], PolicyDocument=json.dumps(policy))
            s["shared_gateway_endpoint_rule"] = {"endpoint_id": endpoint["VpcEndpointId"], "sid": sid}
            save(s)
    c.update_workload_identity(name=s["gateway_id"],
        allowedResourceOauth2ReturnUrls=[s["frontend_url"] + "/api/oauth/agentcore/callback"])
    schema = {"openapi": "3.0.3", "info": {"title": "ACSecurity Payment API", "version": "1.0.0"},
        "servers": [{"url": s["frontend_url"]}], "paths": {}}
    properties = {"intent_id": {"type": "string"}, "recipient": {"type": "string"},
        "amount_units": {"type": "integer", "format": "int64"}, "chain_id": {"type": "integer"}, "asset": {"type": "string"},
        "user_id": {"type": "string", "description": "Untrusted claimed user; Payment API verifies against signed token and order owner"}}
    for path, op in [("/tools/prepare", "preparePayment"), ("/tools/execute", "executePayment")]:
        schema["paths"][path] = {"post": {"operationId": op, "description": "Validate and " + op,
            "requestBody": {"required": True, "content": {"application/json": {"schema": {
                "type": "object", "properties": properties, "required": [key for key in properties if key != "user_id"]}}}},
            "responses": {"200": {"description": "Payment authorization result", "content": {"application/json": {
                "schema": {"type": "object", "properties": {"state": {"type": "string"}, "code": {"type": "string"},
                    "intent_id": {"type": "string"}, "receipt": {"type": "object"}}}}}}}}}
    (STATE_DIR / "payment-openapi.json").write_text(json.dumps(schema, indent=2))
    if "gateway_target" not in s:
        target = c.create_gateway_target(gatewayIdentifier=s["gateway_id"], name="payments",
            targetConfiguration={"mcp": {"openApiSchema": {"inlinePayload": json.dumps(schema)}}},
            credentialProviderConfigurations=[{"credentialProviderType": "OAUTH", "credentialProvider": {
                "oauthCredentialProvider": {"providerArn": s["provider_arn"], "scopes": ["openid", "profile", "payments/execute"],
                    "grantType": "AUTHORIZATION_CODE", "defaultReturnUrl": s["frontend_url"] + "/api/oauth/agentcore/callback",
                    "customParameters": {"prompt": "login"}}}}])
        s["gateway_target"] = target["targetId"]
        save(s)
    else:
        current_target = c.get_gateway_target(gatewayIdentifier=s["gateway_id"], targetId=s["gateway_target"])
        c.update_gateway_target(gatewayIdentifier=s["gateway_id"], targetId=s["gateway_target"],
            name=current_target["name"],
            targetConfiguration={"mcp": {"openApiSchema": {"inlinePayload": json.dumps(schema)}}},
            credentialProviderConfigurations=current_target["credentialProviderConfigurations"])
    wait("Gateway target", lambda: c.get_gateway_target(gatewayIdentifier=s["gateway_id"], targetId=s["gateway_target"]),
        lambda x: x["status"] == "READY")
    if "policy_engine" not in s:
        engine = c.create_policy_engine(name=s["prefix"].replace("-", "_"), description="Payment tool authorization")
        s.update(policy_engine=engine["policyEngineId"], policy_engine_arn=engine["policyEngineArn"])
        save(s)
    wait("Policy engine", lambda: c.get_policy_engine(policyEngineId=s["policy_engine"]), lambda x: x["status"] == "ACTIVE")
    if "policy_ids" not in s:
        s["policy_ids"] = []
        for op in ["preparePayment", "executePayment"]:
            statement = f'''permit(principal, action == AgentCore::Action::"payments___{op}",
                resource == AgentCore::Gateway::"{s['gateway_arn']}")
                when {{ context.input.recipient == "0x1111111111111111111111111111111111111001" &&
                context.input.amount_units > 0 && context.input.amount_units <= 5000000000 &&
                context.input.chain_id == 84532 && context.input.asset == "USDC" }};'''
            p = c.create_policy(policyEngineId=s["policy_engine"], name="allow_" + op,
                definition={"cedar": {"statement": statement}}, validationMode="FAIL_ON_ANY_FINDINGS")
            s["policy_ids"].append(p["policyId"])
            save(s)
    AWS.client("iam").put_role_policy(RoleName=s["prefix"] + "-gateway", PolicyName="native-policy-engine",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            allow(["bedrock-agentcore:GetPolicyEngine", "bedrock-agentcore:AuthorizeAction",
                "bedrock-agentcore:PartiallyAuthorizeActions"], [s["policy_engine_arn"], s["gateway_arn"]])]}))
    time.sleep(5)
    current = c.get_gateway(gatewayIdentifier=s["gateway_id"])
    for attempt in range(6):
        try:
            c.update_gateway(gatewayIdentifier=s["gateway_id"], name=current["name"], roleArn=gateway_role,
                protocolType="MCP", authorizerType=current["authorizerType"], authorizerConfiguration=current["authorizerConfiguration"],
                protocolConfiguration={"mcp": {"supportedVersions": ["2025-11-25"]}},
                policyEngineConfiguration={"arn": s["policy_engine_arn"], "mode": "ENFORCE"})
            break
        except c.exceptions.ValidationException as exc:
            if "GetPolicyEngine" not in str(exc) or attempt == 5:
                raise
            print("Waiting for Gateway IAM policy propagation", flush=True)
            time.sleep(20)
    print("Gateway + Identity + native Policy ENFORCE configured", flush=True)


def runtime(s):
    c = AWS.client("bedrock-agentcore-control")
    conf = config(s)
    runtime_role = role(s, "runtime", "bedrock-agentcore.amazonaws.com", [
        allow("ecr:GetAuthorizationToken", "*"),
        allow(["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"], f"arn:aws:ecr:{REGION}:{s['account']}:repository/{s['prefix']}"),
        allow(["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
            f"arn:aws:logs:{REGION}:{s['account']}:log-group:/aws/bedrock-agentcore/runtimes/*"),
        allow("bedrock:InvokeModel", f"arn:aws:bedrock:{REGION}::foundation-model/{conf['model_id']}"),
        allow(["ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DeleteNetworkInterface",
            "ec2:DescribeSubnets", "ec2:DescribeSecurityGroups", "ec2:DescribeVpcs"], "*")])
    sg = group(s, "runtime")
    limited = {k: conf[k] for k in ["region", "issuer", "login_client", "frontend_url", "gateway_url", "model_id"]}
    arguments = {"agentRuntimeArtifact": {"containerConfiguration": {"containerUri": s["image_arm64"]}},
        "roleArn": runtime_role, "networkConfiguration": {"networkMode": "VPC",
            "networkModeConfig": {"subnets": s["subnets"], "securityGroups": [sg]}},
        "authorizerConfiguration": {"customJWTAuthorizer": {
            "discoveryUrl": s["issuer"] + "/.well-known/openid-configuration", "allowedClients": [s["login_client"]]}},
        "environmentVariables": {"APP_MODE": "runtime", "CONFIG_JSON": json.dumps(limited)}}
    if "runtime_id" not in s:
        for attempt in range(6):
            try:
                result = c.create_agent_runtime(agentRuntimeName=s["prefix"].replace("-", "_"), **arguments)
                break
            except c.exceptions.ValidationException as exc:
                if "Role validation" not in str(exc) or attempt == 5:
                    raise
                print("Waiting for Runtime execution role propagation", flush=True)
                time.sleep(20)
        s.update(runtime_id=result["agentRuntimeId"], runtime_arn=result["agentRuntimeArn"])
    else:
        c.update_agent_runtime(agentRuntimeId=s["runtime_id"], **arguments)
    save(s)
    print("AgentCore Runtime deployment started", flush=True)


def gateway_logs(s):
    c = AWS.client("logs")
    name = s["prefix"] + "-gateway"
    group_name = "/acsecurity/" + name
    try:
        c.create_log_group(logGroupName=group_name)
    except c.exceptions.ResourceAlreadyExistsException:
        pass
    c.put_retention_policy(logGroupName=group_name, retentionInDays=7)
    c.put_delivery_source(name=name, resourceArn=s["gateway_arn"], logType="APPLICATION_LOGS")
    destination = c.put_delivery_destination(name=name, deliveryDestinationConfiguration={
        "destinationResourceArn": f"arn:aws:logs:{REGION}:{s['account']}:log-group:{group_name}"})
    if "gateway_log_delivery" not in s:
        delivery = c.create_delivery(deliverySourceName=name,
            deliveryDestinationArn=destination["deliveryDestination"]["arn"])
        s["gateway_log_delivery"] = delivery["delivery"]["id"]
    s["gateway_log_group"] = group_name
    save(s)
    print("Gateway application logs enabled", flush=True)


if __name__ == "__main__":
    state = load()
    globals()[sys.argv[1]](state)
