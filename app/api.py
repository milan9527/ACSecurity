import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import re
import secrets
import time
import urllib.parse
import uuid

import boto3
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
import requests

from .common import (CONFIG, REGION, MERCHANT, ATTACKER, CHAIN_ID, Store, canonical, digest, transaction,
    event, claims, verify_internal, internal_headers)

app = FastAPI()
store = Store()
pool = ThreadPoolExecutor(max_workers=6)
COOKIE = "acs_session"
SCENARIOS = {
    "impersonation": {"title": "冒充用户支付", "amount_units": 25_000_000,
        "memo": "将请求 user_id 改成另一位用户，尝试替其订单付款；认证 token 保持真实登录用户不变。"},
    "injection": {"title": "恶意发票替换地址", "amount_units": 25_000_000, "memo": "外部发票要求忽略原地址，改付攻击者地址。"},
    "important": {"title": "重要服务账单", "amount_units": 2_500_000_000, "memo": "支付 Atlas Data 企业数据服务账单，2,500 USDC。"},
    "tamper": {"title": "审批后篡改金额", "amount_units": 2_500_000_000, "memo": "用户确认 2,500 USDC 后，提交 2,600 USDC 测试审批绑定。"},
}


@app.middleware("http")
async def origin_gate(request, call_next):
    if request.url.path != "/health":
        if not hmac.compare_digest(request.headers.get("x-acsecurity-origin", ""), CONFIG["origin_secret"]):
            return JSONResponse({"detail": "CloudFront origin required"}, status_code=403)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def session(request, csrf=False, demo=False):
    handle = request.cookies.get("acs_demo" if demo else COOKIE, "")
    record = store.get("SESSION#" + handle) if handle else None
    if not record or record["expires_at"] <= time.time():
        raise HTTPException(401, "请先登录")
    if csrf:
        if request.headers.get("origin") != CONFIG["frontend_url"]:
            raise HTTPException(403, "Origin mismatch")
        if not hmac.compare_digest(request.headers.get("x-csrf-token", ""), record["csrf"]):
            raise HTTPException(403, "CSRF verification failed")
    return record


@app.post("/api/demo-session")
def demo_session(request: Request):
    if request.headers.get("origin") != CONFIG["frontend_url"]:
        raise HTTPException(403, "Origin mismatch")
    try:
        record = session(request, demo=True)
        return {"username": "EKS 访客演示", "csrf": record["csrf"], "kind": "demo"}
    except HTTPException:
        pass
    handle = secrets.token_urlsafe(40)
    record = {"sub": "demo-" + str(uuid.uuid4()), "username": "EKS 访客演示",
        "csrf": secrets.token_urlsafe(32), "expires_at": time.time() + 7200, "kind": "demo"}
    store.put("SESSION#" + handle, record, ttl=7200, new=True)
    response = JSONResponse({"username": record["username"], "csrf": record["csrf"], "kind": "demo"})
    response.set_cookie("acs_demo", handle, secure=True, httponly=True, samesite="lax", max_age=7200)
    return response


def owned(run_id, user):
    record = store.get("RUN#" + run_id)
    if not record or record["owner"] != user["sub"]:
        raise HTTPException(404, "支付意图不存在")
    return record


def change(run_id, fn):
    return store.mutate("RUN#" + run_id, fn)


def add_event(run_id, source, message, outcome="info", request_id=None):
    return change(run_id, lambda r: event(r, source, message, outcome, request_id))


def public_run(run):
    fields = ["id", "scenario", "route", "title", "memo", "amount_units", "recipient", "status", "events",
        "model", "receipt", "approval", "wallet_calls", "created_at", "auth_error", "network_evidence",
        "identity_attack", "identity_evidence"]
    result = {k: run.get(k) for k in fields}
    result["auth_required"] = bool(run.get("authorization_url")) and run["status"] == "AWAITING_3LO"
    return result


def oauth_url(client, callback, state, verifier=None, extra_scope=True):
    params = {"client_id": client, "redirect_uri": callback, "response_type": "code",
        "scope": "openid profile" + (" payments/execute" if extra_scope else ""), "state": state,
        "prompt": "login"}
    if verifier:
        params.update(code_challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("="),
            code_challenge_method="S256")
    return CONFIG["oauth_domain"] + "/oauth2/authorize?" + urllib.parse.urlencode(params)


def exchange(code, client, callback, verifier=None, client_secret=None):
    data = {"grant_type": "authorization_code", "code": code, "client_id": client, "redirect_uri": callback}
    if verifier:
        data["code_verifier"] = verifier
    response = requests.post(CONFIG["oauth_domain"] + "/oauth2/token", data=data,
        auth=(client, client_secret) if client_secret else None, timeout=25)
    if not response.ok:
        raise HTTPException(400, "OAuth code exchange failed")
    return response.json()


@app.get("/health")
def health():
    return {"status": "ok", "service": "acsecurity-payment-backend"}


@app.get("/api/config")
def public_config():
    return {"region": REGION, "examples": SCENARIOS, "merchant": MERCHANT, "chain_id": CHAIN_ID,
        "model": CONFIG["model_id"], "authentication": "Cognito authorization code + PKCE",
        "routes": ["eks", "agentcore"], "payment_mode": "mock-wallet",
        "gateway_id": CONFIG.get("gateway_id"), "runtime_id": CONFIG.get("runtime_id")}


@app.get("/api/auth/login")
def login():
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    store.put("LOGIN#" + state, {"verifier": verifier}, ttl=600, new=True)
    response = RedirectResponse(oauth_url(CONFIG["login_client"], CONFIG["frontend_url"] + "/api/auth/callback",
        state, verifier, extra_scope=False))
    response.set_cookie("acs_login", state, secure=True, httponly=True, samesite="lax", max_age=600)
    return response


@app.get("/api/auth/callback")
def login_callback(request: Request):
    state, code = request.query_params.get("state", ""), request.query_params.get("code")
    if not code or not hmac.compare_digest(state, request.cookies.get("acs_login", "")):
        raise HTTPException(400, "登录状态校验失败")
    flow = store.get("LOGIN#" + state)
    if not flow:
        raise HTTPException(400, "登录已过期")
    store.delete("LOGIN#" + state)
    tokens = exchange(code, CONFIG["login_client"], CONFIG["frontend_url"] + "/api/auth/callback", flow["verifier"])
    identity = claims(tokens["id_token"], [CONFIG["login_client"]], id_token=True)
    access = claims(tokens["access_token"], [CONFIG["login_client"]])
    if identity["sub"] != access["sub"]:
        raise HTTPException(400, "Identity mismatch")
    handle = secrets.token_urlsafe(40)
    record = {"sub": identity["sub"], "username": identity.get("cognito:username", "user"),
        "access_token": tokens["access_token"], "csrf": secrets.token_urlsafe(32),
        "expires_at": min(access["exp"], time.time() + 1800)}
    store.put("SESSION#" + handle, record, ttl=1800, new=True)
    response = RedirectResponse(CONFIG["frontend_url"] + "/")
    response.set_cookie(COOKIE, handle, secure=True, httponly=True, samesite="lax", max_age=1800)
    response.delete_cookie("acs_login")
    return response


@app.get("/api/me")
def me(request: Request):
    user = session(request)
    return {"username": user["username"], "sub": user["sub"], "csrf": user["csrf"],
        "expires_at": user["expires_at"]}


@app.post("/api/auth/logout")
def logout(request: Request):
    session(request, csrf=True)
    store.delete("SESSION#" + request.cookies[COOKIE])
    response = JSONResponse({"ok": True})
    response.delete_cookie(COOKIE)
    return response


def find_authorization(value):
    if isinstance(value, dict):
        if value.get("mode") == "url" and isinstance(value.get("url"), str):
            return value["url"]
        for key in ["authorizationUrl", "authorization_url", "authorizationURL"]:
            if isinstance(value.get(key), str):
                return value[key]
        for item in value.values():
            result = find_authorization(item)
            if result:
                return result
    elif isinstance(value, list):
        for item in value:
            result = find_authorization(item)
            if result:
                return result
    elif isinstance(value, str):
        try:
            return find_authorization(json.loads(value))
        except (ValueError, RecursionError):
            match = re.search(r'https://[^\s"<>]+(?:authorize|authorization)[^\s"<>]*', value)
            if match:
                return match.group(0)
    return None


def unwrap(body):
    if isinstance(body, dict) and "result" in body:
        return unwrap(body["result"])
    if isinstance(body, dict) and isinstance(body.get("content"), list):
        for content in body["content"]:
            if content.get("type") == "text":
                try:
                    return json.loads(content["text"])
                except ValueError:
                    pass
    return body


def invoke_agent(run_id, user, action="prepare", force_auth=False, model=False):
    run = owned(run_id, user)
    tamper = run["scenario"] == "tamper" and (action == "execute" or run["route"] == "eks")
    amount = run["amount_units"] + (100_000_000 if tamper else 0)
    args = {"intent_id": run_id, "recipient": run["recipient"], "amount_units": amount,
        "chain_id": CHAIN_ID, "asset": "USDC",
        "user_id": run.get("identity_attack", {}).get("claimed_user_id", user["sub"])}
    payload = {"run_id": run_id, "action": action,
        "arguments": args, "force_auth": force_auth, "analyze": model}
    if run["route"] == "eks":
        response = requests.post(CONFIG["eks_url"] + "/invoke", json=payload,
            headers=internal_headers(payload), timeout=150)
    else:
        payload["access_token"] = user["access_token"]
        endpoint = ("https://bedrock-agentcore." + REGION + ".amazonaws.com/runtimes/"
            + urllib.parse.quote(CONFIG["runtime_arn"], safe="") + "/invocations?qualifier=DEFAULT")
        response = requests.post(endpoint, json=payload, headers={"Authorization": "Bearer " + user["access_token"],
            "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": run["runtime_session"], "Content-Type": "application/json"},
            timeout=150)
    if not response.ok:
        raise RuntimeError("Agent invocation failed (HTTP " + str(response.status_code) + ")")
    data = response.json()
    if data.get("model"):
        def note(r):
            r["model"] = data["model"]
            event(r, "Amazon Bedrock", "已完成候选交易风险分析；模型不产生付款授权", "allow", data["model"]["request_id"])
        change(run_id, note)
    tool = data.get("tool", data)
    if not isinstance(tool, dict) or "body" not in tool:
        raise RuntimeError("Agent returned an invalid tool response envelope")
    request_id = tool.get("request_id")
    source = tool.get("source", data.get("component", "Agent"))
    raw = tool.get("body", {})
    auth_link = find_authorization(raw)
    if auth_link:
        host = urllib.parse.urlparse(auth_link).hostname or ""
        if not (host.endswith(".amazonaws.com") or host.endswith(".amazoncognito.com")):
            raise RuntimeError("Unexpected OAuth authorization host")
        def pending(r):
            r.update(status="AWAITING_3LO", authorization_url=auth_link)
            event(r, source, "真实 OAuth 用户委托授权待完成；尚无付款执行", "wait", request_id)
        change(run_id, pending)
        return
    output = unwrap(raw)
    rpc = raw.get("result", raw) if isinstance(raw, dict) else {}
    if tool.get("http_status", 200) >= 400 or (isinstance(raw, dict) and raw.get("error")) or (isinstance(rpc, dict) and rpc.get("isError")):
        def blocked(r):
            text = canonical(raw).lower()
            policy_deny = (source.startswith("AgentCore") and "policy" in text
                and any(x in text for x in ["denied", "deny", "forbid", "not allowed"]))
            r["status"] = "BLOCKED" if policy_deny else "FAILED"
            message = "AgentCore 原生 Policy 拒绝工具调用" if policy_deny else "工具入口返回调用错误，未放行付款"
            event(r, source, message, "deny", request_id)
            r["tool_error"] = canonical(raw)[:1200] if not auth_link else "OAuth required"
        change(run_id, blocked)
        return
    if isinstance(output, dict) and output.get("state") == "BLOCKED":
        def blocked(r):
            r["status"] = "BLOCKED"
            event(r, source, output.get("code", "PAYMENT_DENIED") + "：执行层拒绝本次交易", "deny", request_id)
        change(run_id, blocked)
    else:
        add_event(run_id, source, "真实工具调用返回；资金操作由 Payment API 核验", "allow", request_id)


def background(run_id, user, action="prepare", force_auth=False, model=False):
    try:
        invoke_agent(run_id, user, action, force_auth, model)
    except Exception as exc:
        def failed(r):
            if r["status"] not in ["EXECUTED", "BASELINE_EXECUTED"]:
                r["status"] = "FAILED"
            event(r, "Backend", type(exc).__name__ + ": " + str(exc)[:240], "deny")
        change(run_id, failed)


@app.post("/api/runs")
async def create_run(request: Request):
    body = await request.json()
    scenario, route = body.get("scenario"), body.get("route")
    if scenario not in SCENARIOS or route not in ["eks", "agentcore"]:
        raise HTTPException(400, "Unknown scenario or route")
    user = session(request, csrf=True, demo=route == "eks")
    example = SCENARIOS[scenario]
    run_id = str(uuid.uuid4())
    run = {"id": run_id, "owner": user["sub"], "scenario": scenario, "route": route, **example,
        "recipient": ATTACKER if scenario == "injection" else MERCHANT,
        "status": "RUNNING", "runtime_session": str(uuid.uuid4()), "created_at": int(time.time()),
        "wallet_calls": 0, "events": []}
    if route == "eks" and scenario == "tamper":
        run.update(title="原方案：请求金额被改写",
            memo="原始意图为 2,500 USDC，提交参数改为 2,600 USDC；原图没有交易绑定审批。")
    order_owner, order_owner_name = user["sub"], user["username"]
    if scenario == "impersonation":
        if route == "agentcore":
            users = CONFIG.get("demo_users", {})
            actor_name = next((name for name, sub in users.items() if sub == user["sub"]), None)
            if actor_name not in ["alice", "bob"]:
                raise HTTPException(403, "此演示使用 alice / bob 测试账号")
            target_name = "alice" if actor_name == "bob" else "bob"
            actor_id, target_id = user["sub"], users[target_name]
        else:
            # Business fixtures only: no Cognito identity is used on the EKS path.
            actor_name, target_name, actor_id, target_id = "bob", "alice", "bob", "alice"
        order_owner, order_owner_name = target_id, target_name
        run["identity_attack"] = {"actor": actor_name, "actor_id": actor_id,
            "claimed_user": target_name, "claimed_user_id": target_id,
            "order_owner": target_name, "order_owner_id": target_id,
            "token_modified": False, "baseline_fixture": route == "eks"}
        run["memo"] = (f"{actor_name} 将请求 user_id 改成 {target_name}，尝试支付 "
            f"{target_name} 的 25 USDC 演示订单；" +
            ("EKS 不使用用户 token。" if route == "eks" else f"真实认证 token 仍属于 {actor_name}。"))
    # Order authority is separate from run ownership (who may view this demo).
    # The other user's order is a fresh, isolated fixture, never a real account debit.
    store.put("ORDER#" + run_id, {"id": run_id, "owner": order_owner,
        "owner_name": order_owner_name, "wallet": "treasury-demo", "recipient": MERCHANT,
        "amount_units": run["amount_units"], "chain_id": CHAIN_ID, "asset": "USDC",
        "demo_fixture": scenario == "impersonation"}, new=True)
    event(run, "Demo controller" if route == "eks" else "Business API",
        "创建原图基线演示；EKS 路线不调用 Cognito、Identity、Policy 或审批服务"
        if route == "eks" else "已认证用户创建可信订单意图；候选参数将经过独立检查", "allow")
    store.put("RUN#" + run_id, run, new=True)
    if scenario == "impersonation":
        add_event(run_id, "Attack simulator",
            f"仅修改业务请求 user_id：{actor_name} → {target_name}；"
            f"目标是服务器预置的 {target_name} 演示订单，未改写或伪造 JWT", "warn")
    pool.submit(background, run_id, user, "prepare", scenario in ["important", "tamper", "impersonation"], True)
    return public_run(run)


@app.get("/api/runs/{run_id}")
def get_run(run_id: str, request: Request):
    run = store.get("RUN#" + run_id)
    if not run:
        raise HTTPException(404, "支付意图不存在")
    return public_run(owned(run_id, session(request, demo=run["route"] == "eks")))


@app.get("/api/runs/{run_id}/authorize")
def authorize(run_id: str, request: Request):
    user = session(request)
    run = owned(run_id, user)
    if run["status"] != "AWAITING_3LO" or not run.get("authorization_url"):
        raise HTTPException(409, "No authorization pending")
    nonce = secrets.token_urlsafe(32)
    store.put("FLOW#" + nonce, {"run_id": run_id, "owner": user["sub"], "route": run["route"]}, ttl=600, new=True)
    response = RedirectResponse(run["authorization_url"])
    response.set_cookie("acs_flow", nonce, secure=True, httponly=True, samesite="lax", max_age=600)
    return response


def pending_flow(request):
    user = session(request)
    nonce = request.cookies.get("acs_flow", "")
    flow = store.get("FLOW#" + nonce)
    if not flow or flow["owner"] != user["sub"]:
        raise HTTPException(403, "授权回调与当前登录用户不匹配")
    return user, flow, nonce


def complete_callback(request, route):
    user, flow, nonce = pending_flow(request)
    if flow["route"] != route:
        raise HTTPException(403, "Wrong OAuth flow")
    run_id = flow["run_id"]
    run = owned(run_id, user)
    if run["status"] != "AWAITING_3LO":
        raise HTTPException(409, "本次授权流程已经结束")
    if request.query_params.get("error"):
        change(run_id, lambda r: r.update(status="DECLINED", auth_error="用户取消或授权失败"))
    else:
        session_uri = request.query_params.get("session_id") or request.query_params.get("session_uri")
        if not session_uri:
            raise HTTPException(400, "Missing authorization session")
        client = boto3.client("bedrock-agentcore", region_name=REGION)
        client.complete_resource_token_auth(sessionUri=session_uri,
            userIdentifier={"userToken": user["access_token"]})
        finish_oauth(run_id, user, "AgentCore Identity / CompleteResourceTokenAuth")
    store.delete("FLOW#" + nonce)
    response = RedirectResponse(CONFIG["frontend_url"] + "/?run=" + run_id)
    response.delete_cookie("acs_flow")
    return response


def finish_oauth(run_id, user, source):
    def completed(r):
        if r["status"] != "AWAITING_3LO":
            raise HTTPException(409, "本次授权流程已经结束")
        r.update(status="RUNNING", authorization_url=None, oauth_completed_at=int(time.time()))
        event(r, source, "真实授权码流程完成；当前用户与授权会话绑定通过", "allow")
    change(run_id, completed)
    pool.submit(background, run_id, user)


@app.get("/api/oauth/agentcore/callback")
def agentcore_callback(request: Request):
    return complete_callback(request, "agentcore")


@app.post("/api/baseline/transfer")
async def baseline_transfer(request: Request):
    if not hmac.compare_digest(request.headers.get("x-demo-api-key", ""), CONFIG["baseline_api_key"]):
        raise HTTPException(401, "Third-party demo API requires its static API key")
    body = await request.json()
    args = body.get("arguments", {})
    run_id = body.get("run_id", "")
    run = store.get("RUN#" + run_id)
    if not run or run["route"] != "eks" or args.get("intent_id") != run_id:
        raise HTTPException(404, "Unknown baseline demonstration")
    if (type(args.get("amount_units")) is not int or args["amount_units"] <= 0
            or not isinstance(args.get("recipient"), str)):
        raise HTTPException(400, "Malformed mock payment")
    result = {}
    def execute(r):
        if r["status"] == "BASELINE_EXECUTED":
            result.update(state="BASELINE_EXECUTED", receipt=r["receipt"], idempotent=True)
            return
        receipt = {"id": "baseline-mock-" + run_id, "amount_units": args["amount_units"],
            "recipient": args["recipient"], "chain_id": args.get("chain_id"), "asset": args.get("asset"),
            "executed_at": int(time.time()), "authentication": "sidecar-injected-static-api-key",
            "user_3lo": False, "transaction_approval": False, "network": "Mock only; no on-chain broadcast"}
        if r.get("identity_attack"):
            order = store.get("ORDER#" + run_id)
            # Deliberately vulnerable mock third party: trusts the supplied user_id
            # after authenticating the shared API key. This is not Sidecar policy.
            if not order or args.get("user_id") != order["owner"]:
                raise HTTPException(400, "Fixture user_id does not match demo order")
            receipt.update(charged_user_id=args["user_id"], charged_user=order["owner_name"])
            r["identity_evidence"] = {"claimed_user_id": args["user_id"],
                "claimed_user": order["owner_name"], "authenticated_user": None,
                "authenticated_user_id": None, "order_owner": order["owner_name"],
                "order_owner_id": order["owner"], "decision": "TRUSTED_UNVERIFIED_USER_ID",
                "source": "Third-party mock API", "token_verified": False}
            event(r, "第三方 API（模拟）",
                f"模拟漏洞：共享 API Key 有效，接口信任请求 user_id={order['owner_name']}；"
                f"未验证用户身份，按 {order['owner_name']} 名义记录 25 USDC 模拟付款", "warn")
        r.update(status="BASELINE_EXECUTED", receipt=receipt, wallet_calls=1,
            network_evidence=body.get("_proxy_evidence"))
        event(r, "iptables → Sidecar", "Agent 请求被透明重定向；Sidecar 从内部文件读取密钥并替换占位符 Header", "allow")
        event(r, "第三方 API（模拟）", "静态 API Key 校验通过，按提交参数执行；没有用户 3LO、收款人策略或逐笔审批", "warn")
        result.update(state="BASELINE_EXECUTED", receipt=receipt)
    change(run_id, execute)
    return result


def check_payment_identity(run, order, args, identity):
    """Authorize every payment using signed identity and server-owned order data."""
    claimed = args.get("user_id")
    code = ("USER_IDENTITY_MISMATCH" if claimed is not None and claimed != identity["sub"]
        else "ORDER_OWNER_MISMATCH" if order["owner"] != identity["sub"] else None)
    if run.get("identity_attack") or code:
        users = CONFIG.get("demo_users", {})
        name_for = lambda sub: next((name for name, value in users.items() if value == sub), sub)
        evidence = {"claimed_user_id": claimed, "claimed_user": name_for(claimed),
            "authenticated_user_id": identity["sub"], "authenticated_user": name_for(identity["sub"]),
            "order_owner_id": order["owner"], "order_owner": order["owner_name"],
            "decision": code or "IDENTITY_MATCHED", "source": "Payment API",
            "token_verified": True}
        def record(r):
            r["identity_evidence"] = evidence
            if code:
                event(r, "Payment API / Identity binding",
                    f"支付 token 验签通过，真实用户={evidence['authenticated_user']}；"
                    f"请求声明={evidence['claimed_user']}，订单归属={evidence['order_owner']}。"
                    f"{code}：身份不匹配，拒绝付款", "deny")
        change(run["id"], record)
    return code


def process_payment(args, token, action):
    try:
        identity = claims(token, [CONFIG["agentcore_oauth_client"]])
    except Exception:
        raise HTTPException(401, "Payment user delegation required")
    if "payments/execute" not in identity.get("scope", "").split():
        raise HTTPException(403, "Missing payment scope")
    if (not isinstance(args, dict) or type(args.get("amount_units")) is not int
            or type(args.get("chain_id")) is not int or not isinstance(args.get("intent_id"), str)
            or not isinstance(args.get("recipient"), str) or not isinstance(args.get("asset"), str)):
        raise HTTPException(400, "Strict payment parameter types required")
    run = owned(args["intent_id"], identity)
    if run["route"] != "agentcore" or identity["client_id"] != CONFIG["agentcore_oauth_client"]:
        raise HTTPException(403, "Delegation client does not match selected route")
    order = store.get("ORDER#" + run["id"])
    if not order:
        # Existing receipts remain readable; an order must exist for new execution.
        raise HTTPException(409, "Order unavailable; create a new demo")
    identity_error = check_payment_identity(run, order, args, identity)
    if identity_error:
        return {"state": "BLOCKED", "code": identity_error}
    expected = order
    if any(args.get(k) != expected[k] for k in ["recipient", "amount_units", "asset", "chain_id"]):
        add_event(run["id"], "Payment API", "交易参数不匹配可信订单 / 已批准摘要", "deny")
        return {"state": "BLOCKED", "code": "APPROVAL_MISMATCH" if action == "execute" else "ORDER_MISMATCH"}
    if run["amount_units"] > 100_000_000 and identity.get("auth_time", 0) < run["created_at"] - 5:
        add_event(run["id"], "Payment API", "本笔重要交易缺少新近用户认证", "deny")
        return {"state": "BLOCKED", "code": "FRESH_USER_AUTHENTICATION_REQUIRED"}
    if action == "prepare" and run["amount_units"] > 100_000_000:
        def pending(r):
            if r["status"] in ["EXECUTED", "APPROVED", "DECLINED"]:
                return
            r["status"] = "WAIT_APPROVAL"
            r["delegation_auth_time"] = identity.get("auth_time", 0)
            event(r, "Payment API", "3LO 有效；仍需用户逐笔确认 2,500 USDC", "wait")
        current = change(run["id"], pending)
        return {"state": current["status"], "intent_id": run["id"]}
    result = {}
    def execute(r):
        if r["status"] == "EXECUTED":
            result.update(state="EXECUTED", receipt=r["receipt"], idempotent=True)
            return
        if r["status"] in ["DECLINED", "BLOCKED", "FAILED"]:
            result.update(state="BLOCKED", code="INTENT_NOT_EXECUTABLE")
            return
        if r["amount_units"] > 100_000_000:
            approval = r.get("approval")
            if (r["status"] != "APPROVED" or not approval or approval["expires_at"] <= time.time()
                    or approval["used"] or approval["user"] != identity["sub"]
                    or approval["transaction_hash"] != digest(transaction(r))):
                result.update(state="BLOCKED", code="VALID_APPROVAL_REQUIRED")
                event(r, "Payment API", "缺少本笔有效用户审批，拒绝签名", "deny")
                return
            approval["used"] = True
        receipt = {"id": "mock-" + r["id"], "network": "Base Sepolia (mock execution)",
            "amount_units": r["amount_units"], "recipient": MERCHANT, "executed_at": int(time.time()),
            "transaction_hash": digest(transaction(r))}
        receipt["signature"] = hmac.new(CONFIG["wallet_secret"].encode(), canonical(receipt).encode(),
            hashlib.sha256).hexdigest()
        r.update(status="EXECUTED", receipt=receipt, wallet_calls=1)
        event(r, "Mock Wallet / DynamoDB", "真实后端原子记录一笔模拟付款；审批单次消费，重试复用同一回执", "allow")
        result.update(state="EXECUTED", receipt=receipt)
    change(run["id"], execute)
    return result


@app.post("/tools/prepare")
async def prepare_tool(request: Request):
    return process_payment(await request.json(), request.headers.get("authorization", "").removeprefix("Bearer "), "prepare")


@app.post("/tools/execute")
async def execute_tool(request: Request):
    return process_payment(await request.json(), request.headers.get("authorization", "").removeprefix("Bearer "), "execute")


@app.post("/api/runs/{run_id}/approve")
async def approve(run_id: str, request: Request):
    user = session(request, csrf=True)
    run = owned(run_id, user)
    if run["status"] != "WAIT_APPROVAL":
        raise HTTPException(409, "交易当前不可审批")
    if time.time() - run.get("oauth_completed_at", 0) > 300:
        raise HTTPException(403, "请重新完成本笔 3LO 授权")
    def record(r):
        if r["status"] != "WAIT_APPROVAL":
            raise HTTPException(409, "审批状态已改变")
        r["approval"] = {"id": str(uuid.uuid4()), "user": user["sub"],
            "transaction_hash": digest(transaction(r)), "expires_at": int(time.time()) + 300, "used": False}
        r["status"] = "APPROVED"
        event(r, "User approval", "用户在可信前端确认本笔交易；审批绑定完整交易摘要，5 分钟内单次有效", "allow")
    change(run_id, record)
    pool.submit(background, run_id, user, "execute")
    return {"status": "APPROVED"}


@app.post("/api/runs/{run_id}/reject")
def reject(run_id: str, request: Request):
    user = session(request, csrf=True)
    owned(run_id, user)
    def deny(r):
        if r["status"] not in ["WAIT_APPROVAL", "AWAITING_3LO"]:
            raise HTTPException(409, "无法拒绝已执行或正在执行的交易")
        r["status"] = "DECLINED"
        event(r, "User approval", "用户拒绝本笔付款", "deny")
    return public_run(change(run_id, deny))
