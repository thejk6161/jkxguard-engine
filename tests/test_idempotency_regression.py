"""Regression test for the idempotency bug: retries with a refreshed detected_at
must collapse to the same event_id and return status="duplicate"."""
import hashlib, hmac, json, os, sys, time
from datetime import UTC, datetime, timedelta

os.environ.update({
    "JKX_WEBHOOK_HMAC_SECRET": "unit-test-secret",
    "JKX_ENVIRONMENT": "local",
    "JKX_LOG_LEVEL": "WARNING",
})
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1] / "services" / "gateway-api"))

import fakeredis.aioredis
import main

FAKE = fakeredis.aioredis.FakeRedis(decode_responses=False)

async def _fake_connect(self):
    self._client = FAKE
    await self._client.ping()
    self._bucket_sha = await self._client.script_load(main.TOKEN_BUCKET_LUA)
    await self._ensure_topology()
    main.REDIS_UP.set(1)

async def _fake_close(self): main.REDIS_UP.set(0)
main.RedisEventBus.connect = _fake_connect
main.RedisEventBus.close = _fake_close

from fastapi.testclient import TestClient

SECRET = "unit-test-secret"

def sign(body: bytes) -> dict:
    ts = int(time.time())
    digest = hmac.new(SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return {"X-Jkx-Signature": f"t={ts},v1={digest}", "Content-Type": "application/json"}

def build(detected_at: str) -> dict:
    return {
        "source": "aws_guardduty", "external_id": "gd-retry-42",
        "detected_at": detected_at, "environment": "production", "severity": "critical",
        "requested_policy": "auto_apply",
        "resource": {"provider": "aws", "account_id": "123456789012", "region": "us-east-1",
                     "resource_type": "AWS::S3::Bucket", "resource_id": "b",
                     "resource_urn": "arn:aws:s3:::b"},
        "findings": [{"rule_id": "S3.PUBLIC-READ-ACL", "title": "Public ACL",
                      "description": "AllUsers grant.", "severity": "critical"}],
    }

fails = []
def check(name, cond, detail=""):
    print(f"[{'ok' if cond else 'FAIL'}] {name} {detail}")
    if not cond: fails.append(name)

with TestClient(main.app) as c:
    # First delivery
    now = datetime.now(UTC)
    body1 = json.dumps(build(now.isoformat())).encode()
    r1 = c.post("/v1/events/infrastructure-alert", content=body1, headers=sign(body1))
    check("first delivery -> 202 accepted",
          r1.status_code == 202 and r1.json()["status"] == "accepted",
          f"code={r1.status_code} status={r1.json().get('status')}")
    id1 = r1.json()["event_id"]

    # Retry 200ms later with refreshed timestamp (real emitter behaviour)
    time.sleep(0.2)
    body2 = json.dumps(build((now + timedelta(milliseconds=200)).isoformat())).encode()
    check("retry body actually differs", body1 != body2)
    r2 = c.post("/v1/events/infrastructure-alert", content=body2, headers=sign(body2))
    check("retry -> 200 duplicate (BUG FIX)",
          r2.status_code == 200 and r2.json()["status"] == "duplicate",
          f"code={r2.status_code} status={r2.json().get('status')}")
    check("same event_id across retries", r2.json()["event_id"] == id1,
          f"{id1} vs {r2.json()['event_id']}")

    # Verify only one entry landed on p0
    async def depth():
        return int(await FAKE.xlen("jkx.events.p0"))
    import asyncio
    d = asyncio.get_event_loop().run_until_complete(depth())
    check("stream p0 depth == 1 (no double-publish)", d == 1, f"depth={d}")

    # Different external_id -> different event_id
    p3 = build(datetime.now(UTC).isoformat()); p3["external_id"] = "gd-different"
    body3 = json.dumps(p3).encode()
    r3 = c.post("/v1/events/infrastructure-alert", content=body3, headers=sign(body3))
    check("different external_id -> new accepted",
          r3.status_code == 202 and r3.json()["event_id"] != id1,
          f"code={r3.status_code}")

print("\nRESULT:", "ALL PASS" if not fails else f"FAIL: {fails}")
sys.exit(1 if fails else 0)
