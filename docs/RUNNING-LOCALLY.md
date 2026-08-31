# theJkxguard engine — running it on your machine

This is a step-by-step guide to get Phase 1 running locally with Docker. Read
before you type. If a step fails, stop and ask — don't guess.

## What you'll have when this is done

- Redis running in a container, isolated from the internet
- The Gateway API running in a container, reachable at `http://localhost:8080`
- A test script that sends signed security alerts and shows them landing in Redis

Total time: ~10 minutes if Docker is already working.

## Prerequisites (check these first)

Open a terminal and run each command. All three must succeed.

```bash
docker --version           # need Docker 24+ (Docker Desktop is fine)
docker compose version     # need Compose v2 (comes with Docker Desktop)
git --version              # any recent version
```

If `docker` says "permission denied" on Linux, add yourself to the docker group:
`sudo usermod -aG docker $USER`, then log out and back in.

## Step 1 — get the code onto your machine

You already have the files. Put the whole `jkxguard-engine/` folder somewhere
you can find it (e.g. `~/projects/jkxguard-engine`). Open that folder in VS Code:

```bash
cd ~/projects/jkxguard-engine
code .
```

## Step 2 — generate local secrets

The compose file expects three secret files that don't exist yet. Generate them:

```bash
./infrastructure/secrets/bootstrap-secrets.sh
```

You should see `[ok] generated 3 secret files`. If it says the files already
exist, that's fine — it won't overwrite them.

These files are in `.gitignore`, so they will never be committed. Rotating means
`rm infrastructure/secrets/redis_password infrastructure/secrets/webhook_hmac_secret infrastructure/secrets/redis_auth.conf`
then re-running the script.

## Step 3 — build and start the stack

From the repo root:

```bash
docker compose -f infrastructure/docker-compose.yml up -d --build
```

First run takes 2–3 minutes (pip install inside the builder image). Subsequent
runs use the cache and start in seconds.

Check both containers are healthy:

```bash
docker compose -f infrastructure/docker-compose.yml ps
```

Expected output includes `jkx-gateway-api` (State: `running`, Status: `healthy`)
and `jkx-redis` (`running`, `healthy`). If either says `unhealthy`, jump to the
troubleshooting section.

## Step 4 — confirm the gateway responds

```bash
curl http://localhost:8080/healthz
curl http://localhost:8080/readyz
```

Both should return JSON with `"status":"alive"` and `"status":"ready"`.

Then look at the empty priority queues:

```bash
curl http://localhost:8080/v1/queues/depth
# {"p0":0,"p1":0,"p2":0}
```

## Step 5 — send a real signed alert

The gateway rejects any request without a valid HMAC signature, so you need the
signing script. It reads the same secret file the container uses.

Save this as `tools/emit.py` in the repo (create the `tools/` folder):

```python
#!/usr/bin/env python3
"""Sign and POST a test infrastructure alert to the local gateway."""
import hashlib, hmac, json, pathlib, sys, time, urllib.request, urllib.error
from datetime import datetime, timezone

SECRET = pathlib.Path("infrastructure/secrets/webhook_hmac_secret").read_text().strip()
URL = "http://localhost:8080/v1/events/infrastructure-alert"

payload = {
    "source": "aws_guardduty",
    "external_id": sys.argv[1] if len(sys.argv) > 1 else "manual-test-001",
    "detected_at": datetime.now(timezone.utc).isoformat(),
    "environment": "production",
    "severity": "critical",
    "requested_policy": "propose_only",
    "resource": {
        "provider": "aws", "account_id": "123456789012", "region": "us-east-1",
        "resource_type": "AWS::S3::Bucket", "resource_id": "my-test-bucket",
        "resource_urn": "arn:aws:s3:::my-test-bucket",
    },
    "findings": [{
        "rule_id": "S3.PUBLIC-READ-ACL",
        "title": "Bucket ACL grants READ to AllUsers",
        "description": "The bucket ACL exposes objects to anonymous principals.",
        "severity": "critical", "cvss_score": 9.1, "cwe_ids": ["CWE-284"],
    }],
}

body = json.dumps(payload).encode()
ts = int(time.time())
sig = hmac.new(SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
req = urllib.request.Request(URL, data=body, method="POST", headers={
    "Content-Type": "application/json",
    "X-Jkx-Signature": f"t={ts},v1={sig}",
})
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        print(f"HTTP {r.status}")
        print(r.read().decode())
except urllib.error.HTTPError as e:
    print(f"HTTP {e.code}")
    print(e.read().decode())
```

Run it:

```bash
python3 tools/emit.py
```

Expected: `HTTP 202` with a JSON body containing `"status":"accepted"`,
`"partition":"p0"`, and a `stream_offset`.

Run it a second time immediately:

```bash
python3 tools/emit.py
```

Expected: `HTTP 200` with `"status":"duplicate"`. Same delivery id → same event
id → the gateway suppresses the replay instead of double-publishing. This is
the fix from earlier.

## Step 6 — see what's actually in Redis

Redis has no host port (deliberate — the broker is unreachable from your
laptop's network). To poke at it you go through docker:

```bash
docker compose -f infrastructure/docker-compose.yml exec jkx-redis \
  sh -c 'redis-cli -a "$(awk "/^requirepass/{print \$2}" /run/secrets/redis_auth.conf)" xlen jkx.events.p0'
```

Expected: `(integer) 1` (the accepted alert; the duplicate did not add anything).

## Step 7 — try things that should FAIL

Confirming the safety rails actually catch bad input matters more than a green
happy path. Each of these should be rejected:

```bash
# Missing signature -> 401
curl -i -X POST http://localhost:8080/v1/events/infrastructure-alert \
  -H "Content-Type: application/json" -d '{}'

# Malformed JSON -> 500 / schema error
curl -i -X POST http://localhost:8080/v1/events/infrastructure-alert \
  -H "Content-Type: application/json" \
  -H "X-Jkx-Signature: t=1,v1=deadbeef" -d 'not json'
```

Both must fail. If either succeeds, the container isn't running your latest code
— rebuild with `--build --no-cache`.

## Step 8 — stop the stack

```bash
docker compose -f infrastructure/docker-compose.yml down
```

To also wipe the Redis data volume (deletes the queue):

```bash
docker compose -f infrastructure/docker-compose.yml down -v
```

## Troubleshooting

- **`jkx-redis` unhealthy:** check `docker compose logs jkx-redis`. Usually means
  the secret file wasn't generated (Step 2).
- **`jkx-gateway-api` unhealthy:** check `docker compose logs jkx-gateway-api`.
  Look for `"redis data plane ready"` — if you don't see it, the gateway can't
  reach Redis on the `jkx-data` network.
- **Port 8080 already in use:** set `JKX_GATEWAY_PORT=8090` (or any free port)
  in a `.env` file at the repo root before `up`.
- **Docker Desktop on Windows/macOS:** file paths in secrets must use
  Docker-visible paths. The bootstrap script uses paths inside the repo, which
  Docker Desktop shares by default — you should be fine.

## What to do next

Do NOT jump to Phase 2 immediately. Instead:

1. Read `docs/data-contract.md` end to end. It explains what each field on a
   security event means and why the schema is closed.
2. Read `services/gateway-api/main.py` in this order: the config block, the
   Pydantic models, the `RedisEventBus` class, then the request handler.
   Understand *why* each step exists before adding more.
3. Run the emitter script with different payloads. Break things on purpose.
   Send low severity, medium severity, wrong severity, expired timestamps.
   Watch the logs (`docker compose logs -f jkx-gateway-api`).

Only after you can explain what happens on each of those paths without looking
at the code — then Phase 2 makes sense to build.
