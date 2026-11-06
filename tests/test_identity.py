"""Payment authorization tests: real JWT verification, in-memory order/receipt store."""
import copy
import importlib
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException

from app import common


class MemoryStore:
    def __init__(self):
        self.items = {}

    def get(self, key):
        return copy.deepcopy(self.items.get(key))

    def mutate(self, key, fn, **kwargs):
        record = self.get(key)
        result = fn(record)
        self.items[key] = copy.deepcopy(result if result is not None else record)
        return self.get(key)


class PaymentIdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with patch.object(common, "Store"):
            cls.api = importlib.import_module("app.api")

    def setUp(self):
        self.memory = MemoryStore()
        self.addCleanup(patch.stopall)
        patch.object(self.api, "store", self.memory).start()
        patch.dict(common.CONFIG, {
            "agentcore_oauth_client": "payment-client", "issuer": "https://issuer.example",
            "wallet_secret": "unit-test-only", "demo_users": {"alice": "alice-sub", "bob": "bob-sub"}
        }).start()
        keys = SimpleNamespace(get_signing_key_from_jwt=lambda token: SimpleNamespace(key=self.key.public_key()))
        patch.object(common, "_jwks", keys).start()
        self.memory.items["RUN#test-intent"] = {
            "id": "test-intent", "owner": "bob-sub", "route": "agentcore",
            # Deliberately no impersonation scenario flag: authorization must be generic.
            "scenario": "important", "amount_units": 25_000_000, "status": "RUNNING",
            "created_at": int(time.time()), "wallet_calls": 0, "events": []}
        self.memory.items["ORDER#test-intent"] = {
            "owner": "alice-sub", "owner_name": "alice", "recipient": common.MERCHANT,
            "amount_units": 25_000_000, "chain_id": common.CHAIN_ID, "asset": "USDC"}
        self.args = {"intent_id": "test-intent", "user_id": "alice-sub",
            "recipient": common.MERCHANT, "amount_units": 25_000_000,
            "chain_id": common.CHAIN_ID, "asset": "USDC"}

    def token(self, key=None, **overrides):
        now = int(time.time())
        return jwt.encode({"sub": "bob-sub", "iss": common.CONFIG["issuer"],
            "client_id": "payment-client", "token_use": "access", "scope": "payments/execute",
            "iat": now, "exp": now + 300, "auth_time": now, **overrides},
            key or self.key, algorithm="RS256")

    def assert_blocked(self, code):
        result = self.api.process_payment(self.args, self.token(), "prepare")
        self.assertEqual(result, {"state": "BLOCKED", "code": code})
        run = self.memory.get("RUN#test-intent")
        self.assertEqual(run["wallet_calls"], 0)
        self.assertNotIn("receipt", run)

    def test_forged_user_id_with_valid_bob_token_is_rejected(self):
        self.assert_blocked("USER_IDENTITY_MISMATCH")
        evidence = self.memory.get("RUN#test-intent")["identity_evidence"]
        self.assertEqual(evidence["authenticated_user"], "bob")
        self.assertEqual(evidence["claimed_user"], "alice")
        self.assertTrue(evidence["token_verified"])

    def test_own_user_id_does_not_authorize_another_users_order(self):
        self.args["user_id"] = "bob-sub"
        self.assert_blocked("ORDER_OWNER_MISMATCH")

    def test_omitting_user_id_cannot_bypass_order_ownership(self):
        del self.args["user_id"]
        self.assert_blocked("ORDER_OWNER_MISMATCH")

    def test_valid_owner_can_pay_and_retry_without_second_payment(self):
        self.memory.items["RUN#test-intent"]["owner"] = "alice-sub"
        token = self.token(sub="alice-sub")
        first = self.api.process_payment(self.args, token, "prepare")
        second = self.api.process_payment(self.args, token, "prepare")
        self.assertEqual(first["state"], "EXECUTED")
        self.assertEqual(first["receipt"], second["receipt"])
        self.assertTrue(second["idempotent"])
        self.assertEqual(self.memory.get("RUN#test-intent")["wallet_calls"], 1)

    def test_correct_identity_still_requires_matching_order_amount(self):
        self.memory.items["RUN#test-intent"]["owner"] = "alice-sub"
        self.args["amount_units"] += 1
        result = self.api.process_payment(self.args, self.token(sub="alice-sub"), "prepare")
        self.assertEqual(result["code"], "ORDER_MISMATCH")
        self.assertEqual(self.memory.get("RUN#test-intent")["wallet_calls"], 0)

    def test_forged_signature_is_rejected_before_identity_comparison(self):
        wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with self.assertRaises(HTTPException) as caught:
            self.api.process_payment(self.args, self.token(key=wrong_key, sub="alice-sub"), "prepare")
        self.assertEqual(caught.exception.status_code, 401)
        self.assertNotIn("identity_evidence", self.memory.get("RUN#test-intent"))

    def test_wrong_client_is_rejected(self):
        with self.assertRaises(HTTPException) as caught:
            self.api.process_payment(self.args, self.token(client_id="other-client"), "prepare")
        self.assertEqual(caught.exception.status_code, 401)

    def test_missing_payment_scope_is_rejected(self):
        with self.assertRaises(HTTPException) as caught:
            self.api.process_payment(self.args, self.token(scope="openid"), "prepare")
        self.assertEqual(caught.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
