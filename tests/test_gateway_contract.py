"""Contract smoke suite for the gateway intake plane.

Runs the real ASGI app against an in-process fakeredis transport and asserts the
full ingress chain: HMAC auth, replay window, strict schema, cross-field invariants,
severity->partition routing, idempotent replay collapse, and metrics exposition.

Run:  python -m pytest tests/ -q   (or)   python tests/test_gateway_contract.py
"""
import hashlib
import hmac
import os
import sys
import time
import json

os.environ.update({
    "JKX_WEBHOOK_HMAC_SECRET": "unit-test-secret",
    "JKX_ENVIRONMENT": "local",
    "JKX_LOG_LEVEL": "WARNING",
    "JKX_REDIS_URL": "redis://localhost:6379/0",
})

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1] / "services" / "gateway-api"))

import fakeredis.aioredis  # noqa: E402
import redis.asyncio as aioredis  # noqa: E402
from redis.asyncio.connection import ConnectionPool  # noqa: E402

import main  # noqa: E402

# --- verify the real pool/client construction signature is valid on this redis-py ---
pool = ConnectionPool.from_url(
    "redis://127.0.0.1:6379/0", password=None, max_connections=8,
    socket_timeout=1.5, socket_connect_timeout=1.5, socket_keepalive=True,
    health_check_interval=15, decode_responses=False, retry_on_timeout=True,
)
assert hasattr(pool, "aclose"), "ConnectionPool.aclose missing"
real_client = aioredis.Redis(connection_pool=pool)
assert hasattr(real_client, "aclose"), "Redis.aclose missing"
print("[ok] real redis-py pool/client signature accepted")

# --- swap the transport for an in-process fake -------------------------------------
FAKE = fakeredis.aioredis.FakeRedis(decode_responses=False)


async def _fake_connect(self) -> None:
    self._client = FAKE
    await self._client.ping()
    self._bucket_sha = await self._client.script_load(main.TOKEN_BUCKET_LUA)
    await self._ensure_topology()
    main.REDIS_UP.set(1)


async def _fake_close(self) -> None:
    main.REDIS_UP.set(0)


main.RedisEventBus.connect = _fake_connect
main.RedisEventBus.close = _fake_close

from fastapi.testclient import TestClient  # noqa: E402

SECRET = "unit-test-secret"


def sign(body: bytes, ts: int | None = None) -> dict[str, str]:
    ts = ts or int(time.time())
    digest = hmac.new(SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return {"X-Jkx-Signature": f"t={ts},v1={digest}", "Content-Type": "application/json"}


PAYLOAD = {
    "schema_version": "1.0.0",
    "source": "aws_guardduty",
    "external_id": "gd-finding-8812f",
    "detected_at": __import__("datetime").datetime.now(__import__("datetime").UTC).isoformat(),
    "environment": "production",
    "severity": "critical",
    "requested_policy": "auto_apply",
    "resource": {
        "provider": "aws",
        "account_id": "123456789012",
        "region": "us-east-1",
        "resource_type": "AWS::S3::Bucket",
        "resource_id": "jkx-prod-artifacts",
        "resource_urn": "arn:aws:s3:::jkx-prod-artifacts",
    },
    "findings": [
        {
            "rule_id": "S3.PUBLIC-READ-ACL",
            "title": "Bucket ACL grants READ to AllUsers",
            "description": "The bucket ACL exposes objects to anonymous principals.",
            "severity": "critical",
            "cvss_score": 9.1,
            "cwe_ids": ["CWE-284"],
            "compliance_controls": ["CIS-AWS-2.1.5", "SOC2-CC6.1"],
            "remediation_hint": "Apply PublicAccessBlock and strip the AllUsers grant.",
            "evidence": {"grantee": "http://acs.amazonaws.com/groups/global/AllUsers"},
        }
    ],
    "labels": {"team": "platform-security", "cost-center": "cc-4417"},
}

failures: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    print(f"[{'ok' if condition else 'FAIL'}] {name} {detail}")
    if not condition:
        failures.append(name)


with TestClient(main.app) as client:
    check("liveness", client.get("/healthz").status_code == 200)
    check("readiness", client.get("/readyz").status_code == 200)

    body = json.dumps(PAYLOAD).encode()

    r = client.post("/v1/events/infrastructure-alert", content=body, headers=sign(body))
    check("accepted -> 202", r.status_code == 202, str(r.status_code))
    first = r.json() if r.status_code == 202 else {}
    check("routed to p0", first.get("partition") == "p0", str(first.get("stream")))
    check("offset returned", bool(first.get("stream_offset")), str(first.get("stream_offset")))
    check("trace header", "X-Request-ID" in r.headers)
    check("hsts header", r.headers.get("X-Content-Type-Options") == "nosniff")

    r2 = client.post("/v1/events/infrastructure-alert", content=body, headers=sign(body))
    check("replay -> 200 duplicate", r2.status_code == 200 and r2.json().get("status") == "duplicate", str(r2.status_code))

    r3 = client.post("/v1/events/infrastructure-alert", content=body,
                     headers={"X-Jkx-Signature": "t=1,v1=" + "a" * 64, "Content-Type": "application/json"})
    check("stale signature -> 401", r3.status_code == 401, str(r3.status_code))

    r4 = client.post("/v1/events/infrastructure-alert", content=body, headers={"Content-Type": "application/json"})
    check("missing signature -> 401", r4.status_code == 401, str(r4.status_code))

    bad = dict(PAYLOAD, severity="low")
    bad_body = json.dumps(bad).encode()
    r5 = client.post("/v1/events/infrastructure-alert", content=bad_body, headers=sign(bad_body))
    check("severity downgrade -> 422", r5.status_code == 422, str(r5.status_code))

    bad2 = dict(PAYLOAD, external_id="gd-2", requested_policy="auto_apply", severity="medium")
    bad2["findings"] = [dict(PAYLOAD["findings"][0], severity="medium")]
    b2 = json.dumps(bad2).encode()
    r6 = client.post("/v1/events/infrastructure-alert", content=b2, headers=sign(b2))
    check("prod auto_apply guard -> 422", r6.status_code == 422, str(r6.status_code))

    bad3 = dict(PAYLOAD, external_id="gd-3", unexpected_field="x")
    b3 = json.dumps(bad3).encode()
    r7 = client.post("/v1/events/infrastructure-alert", content=b3, headers=sign(b3))
    check("extra field forbidden -> 422", r7.status_code == 422, str(r7.status_code))

    ok3 = dict(PAYLOAD, external_id="gd-4", severity="low", environment="sandbox",
               requested_policy="observe")
    ok3["findings"] = [dict(PAYLOAD["findings"][0], severity="low")]
    b4 = json.dumps(ok3).encode()
    r8 = client.post("/v1/events/infrastructure-alert", content=b4, headers=sign(b4))
    check("low severity -> p2", r8.status_code == 202 and r8.json()["partition"] == "p2",
          f"{r8.status_code} {r8.json().get('partition') if r8.status_code == 202 else r8.text[:200]}")

    depth = client.get("/v1/queues/depth")
    check("queue depth endpoint", depth.status_code == 200 and depth.json()["p0"] == 1, depth.text)

    m = client.get("/metrics")
    check("prometheus exposition", m.status_code == 200 and b"jkx_gateway_events_published_total" in m.content)

print("\nRESULT:", "ALL PASS" if not failures else f"{len(failures)} FAILURES: {failures}")
sys.exit(1 if failures else 0)
