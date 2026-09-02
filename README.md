<div align="center">

# jkxguard engine

**Autonomous DevSecOps Orchestration Platform**

A distributed, multi-service security platform that continuously scans cloud infrastructure, triages findings by severity, auto-remediates vulnerabilities, and surfaces everything through a real-time dashboard.

[![Python](https://img.shields.io/badge/python-3.12-blue)](https://python.org)
[![FastAPI](https://img.shields.io/badge/fastapi-0.119-009688)](https://fastapi.tiangolo.com)
[![Redis](https://img.shields.io/badge/redis-7.4-DC382D)](https://redis.io)
[![Docker](https://img.shields.io/badge/docker-compose-2496ED)](https://docker.com)
[![AWS](https://img.shields.io/badge/aws-SecurityAudit-FF9900)](https://aws.amazon.com)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

</div>

---

## What it does

jkxguard engine watches your AWS account for security problems and fixes them — automatically, continuously, with a human-in-the-loop for production.

```
Scanner finds problem → Gateway validates → Queue prioritizes →
Auditor investigates → Remediator fixes → Dashboard shows everything
```

**Live demo:** the system found a real S3 bucket with PublicAccessBlock disabled, scored it risk 65, and auto-applied the fix within one scan cycle.

---

## Quick start (anyone can run this)

### Prerequisites

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (v24+)
- [Git](https://git-scm.com/)
- Python 3.x (for the emit tool)

### 1. Clone the repo

```bash
git clone https://github.com/thejk6161/jkxguard-engine.git
cd jkxguard-engine
```

### 2. Create your environment file

```bash
cp .env.example .env
```

Open `.env` and fill it in:

```env
# Leave these blank for simulated mode (no AWS needed)
JKX_AWS_ENABLED=false
AWS_DEFAULT_REGION=us-east-2
AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=

# Optional — for real notifications
JKX_DISCORD_WEBHOOK_URL=
JKX_SLACK_WEBHOOK_URL=

# How often the scanner runs (seconds)
JKX_SCAN_INTERVAL_S=300

# Keep this true until you're ready to fix real resources
JKX_DRY_RUN=true
```

> **No AWS account?** Leave `JKX_AWS_ENABLED=false`. The scanner generates realistic simulated findings so you can see the full pipeline work end-to-end.

### 3. Start the stack

```bash
docker compose --env-file .env -f infrastructure/docker-compose.dev.yml up -d --build
```

First build takes 3-5 minutes (downloading Python packages). After that it's fast.

### 4. Verify everything is running

```bash
docker compose --env-file .env -f infrastructure/docker-compose.dev.yml ps
```

All 7 services should show `(healthy)`:

```
NAME               STATUS                   PORTS
jkx-gateway-api    Up (healthy)   0.0.0.0:8080->8080/tcp
jkx-redis          Up (healthy)   0.0.0.0:6379->6379/tcp
jkx-cloud-auditor  Up (healthy)
jkx-dashboard      Up (healthy)   0.0.0.0:8082->8082/tcp
jkx-auto-scanner   Up (healthy)
jkx-notifier       Up (healthy)
jkx-remediator     Up (healthy)
```

### 5. Open the dashboard

```
http://localhost:8082
```

The auto-scanner runs every 5 minutes and populates the dashboard automatically. You don't need to do anything else.

### 6. Send a manual alert (optional)

```bash
python3 tools/emit.py critical test-001
```

Watch it appear on the dashboard within seconds.

### 7. Stop the stack

```bash
docker compose --env-file .env -f infrastructure/docker-compose.dev.yml down
```

---

## Connect your real AWS account

### Step 1 — Create a read-only IAM user

1. Go to [AWS IAM Console](https://console.aws.amazon.com/iam/)
2. **Users → Create user** → name it `jkxguard-scanner`
3. **Attach policies directly** → search for `SecurityAudit` → check it → **Create user**
4. **Security credentials tab → Create access key → Application running outside AWS**
5. Copy both the Access Key ID and Secret Access Key

### Step 2 — Add remediation permissions (optional)

If you want the remediator to actually fix problems (not just simulate), create a second policy named `JkxguardRemediation`:

```json
{
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": [
            "s3:PutBucketPublicAccessBlock",
            "s3:PutBucketAcl",
            "ec2:RevokeSecurityGroupIngress"
        ],
        "Resource": "*"
    }]
}
```

Attach it to the same `jkxguard-scanner` user.

### Step 3 — Update your .env

```env
JKX_AWS_ENABLED=true
AWS_DEFAULT_REGION=us-east-2        # your region
AWS_ACCESS_KEY_ID=AKIA...
AWS_SECRET_ACCESS_KEY=...
JKX_DRY_RUN=true                    # change to false when ready to auto-fix
```

### Step 4 — Restart the scanner and auditor

```bash
docker compose --env-file .env -f infrastructure/docker-compose.dev.yml up -d --force-recreate jkx-auto-scanner jkx-cloud-auditor jkx-remediator
```

The dashboard will now show real findings from your account.

---

## Architecture

Seven services, each in its own container, communicating through Redis Streams:

| Service | Role | Port |
|---|---|---|
| **Gateway API** | Validates alerts (HMAC auth, Pydantic schema, idempotency) | 8080 |
| **Redis** | Priority-partitioned queues (p0 critical → p2 low) | 6379 |
| **Cloud Auditor** | Reads queue, checks AWS, scores risk (0-100), decides action | 8081 |
| **Dashboard** | Real-time web UI with charts, system health, approval workflow | 8082 |
| **Auto Scanner** | Walks AWS account every 5 min, feeds findings to gateway | 8083 |
| **Notifier** | Sends Discord/Slack alerts for critical findings | 8084 |
| **Remediator** | Executes approved fixes on AWS resources | 8085 |

## AWS Security Checks (15 total)

| Service | Check | Severity |
|---|---|---|
| S3 | Public ACL grants | Critical |
| S3 | PublicAccessBlock disabled | Medium |
| S3 | No default encryption | Medium |
| S3 | Versioning disabled | Low |
| EC2 | Security group open to 0.0.0.0/0 | Critical/High |
| EC2 | Unencrypted EBS volumes | Medium |
| EC2 | Instances with public IPs | Low |
| RDS | Publicly accessible database | Critical |
| RDS | Unencrypted storage | High |
| IAM | User with no MFA | High |
| IAM | Access key older than 90 days | Medium |
| IAM | Admin policy (`*:*`) | High |
| IAM | Weak/missing password policy | Medium |
| IAM | Root account keys or no MFA | Critical |
| CloudTrail | Not enabled or not logging | High |

## Tech stack

- **Python 3.12** — async throughout (asyncio, FastAPI)
- **FastAPI + Pydantic v2** — strict contract validation, HMAC-SHA256 auth
- **Redis 7.4 Streams** — ordered, durable, exactly-once message delivery
- **boto3** — AWS SDK (read-only SecurityAudit policy)
- **Docker Compose** — 7-service orchestration

## Roadmap

- [ ] Multi-cloud (GCP, Azure)
- [ ] GitHub webhook — catch bad Terraform before merge
- [ ] Dashboard authentication
- [ ] Terraform IaC for cloud deployment
- [ ] Plugin system for custom scanners
- [ ] Multi-account support (AWS Organizations)

## License

MIT — free to use, modify, and build on.

Built by [Jasun Khadka](https://github.com/thejk6161)
