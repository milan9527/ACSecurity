from fastapi import FastAPI, HTTPException, Request
from pathlib import Path
import requests

from .common import CONFIG, MERCHANT, CHAIN_ID, claims, verify_internal, internal_headers, analyze, gateway_call


def proxy_reply(response, source):
    try:
        body = response.json()
    except ValueError:
        body = {"error": "Upstream returned a non-JSON response"}
    if not response.ok:
        return {"source": source, "http_status": response.status_code, "body": body}
    return body


def application(mode):
    app = FastAPI()

    @app.get("/ping")
    @app.get("/health")
    def health():
        return {"status": "Healthy", "component": mode}

    async def handle(request: Request):
        body = await request.json()
        if mode == "agent" and not verify_internal(body, request.headers):
            raise HTTPException(403, "Invalid internal invocation")
        if mode == "sidecar":
            # Original diagram: local credential store and header injection only.
            key = Path("/run/sidecar-credentials/api-key").read_text().strip()
            if request.headers.get("x-demo-api-key") != "PLACEHOLDER":
                raise HTTPException(400, "This baseline expects an Agent placeholder credential")
            body["_proxy_evidence"] = {"original_host": request.headers.get("host"),
                "placeholder_received": True, "credential_source": "sidecar-local-file",
                "proxy_uid": 10002, "redirected_agent_uid": 10001}
            response = requests.post(CONFIG["frontend_url"] + "/api/baseline/transfer", json=body,
                headers={"X-Demo-Api-Key": key}, timeout=60)
            return {"source": "EKS Sidecar / Header injection", "http_status": response.status_code,
                "body": proxy_reply(response, "Third-party mock API")}
        if mode == "runtime":
            try:
                claims(body["access_token"], [CONFIG["login_client"]])
            except Exception:
                raise HTTPException(401, "Invalid user identity")
        note = analyze(body["arguments"]) if body.get("analyze") else None
        if mode == "runtime":
            result = gateway_call(body)
        else:
            # Not an explicit sidecar call: the Pod's iptables OUTPUT rule
            # transparently redirects this ordinary external HTTP request.
            response = requests.post(CONFIG["baseline_destination"] + "/api/baseline/transfer", json=body,
                headers={"X-Demo-Api-Key": "PLACEHOLDER"}, timeout=90)
            result = proxy_reply(response, "EKS Sidecar")
        return {"component": "AgentCore Runtime" if mode == "runtime" else "EKS Agent + Sidecar",
            "model": note, "tool": result}

    app.add_api_route("/invocations" if mode == "runtime" else "/api/baseline/transfer" if mode == "sidecar" else "/invoke",
        handle, methods=["POST"])
    return app
