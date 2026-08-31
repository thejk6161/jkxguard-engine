<div align="center">

# jkxguard engine

**Autonomous DevSecOps Orchestration Platform**

A distributed, multi-service security platform that continuously scans cloud infrastructure, triages findings by severity, and surfaces actionable security intelligence through a real-time dashboard.

[![Built with Python](https://img.shields.io/badge/python-3.12-blue)](https://python.org)
[![FastAPI](https://img.shields.io/badge/fastapi-0.119-009688)](https://fastapi.tiangolo.com)
[![Redis Streams](https://img.shields.io/badge/redis-streams-DC382D)](https://redis.io)
[![Docker](https://img.shields.io/badge/docker-compose-2496ED)](https://docker.com)
[![AWS](https://img.shields.io/badge/aws-SecurityAudit-FF9900)](https://aws.amazon.com)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

</div>

---

## What it does

jkxguard engine watches your cloud infrastructure for security problems and tells you about them — automatically, continuously, and with context.

It answers one question: **"What's wrong in my cloud right now, and how bad is it?"**

```
Scanner finds problem → Gateway validates → Queue prioritizes →
Auditor investigates → Notifier alerts → Dashboard shows everything
```

## Architecture

Six services, each in its own container, communicating through Redis Streams:

| Service | Role | Port |
|---------|------|------|
| **Gateway API** | Validates and queues incoming security alerts | 8080 |
| **Redis** | Priority queue (p0 critical → p2 low) | 6379 |
| **Cloud Auditor** | Reads queue, checks AWS, scores risk, decides action | 8081 |
| **Dashboard** | Real-time web UI with charts and system health | 8082 |
| **Auto Scanner** | Walks AWS account every 5 min, feeds findings to gateway | 8083 |
| **Notifier** | Sends Discord/Slack alerts for critical findings | 8084 |

### Data flow

```
┌─────────────┐     ┌─────────────┐     ┌──────────────────┐
│ Auto Scanner │────▶│ Gateway API │────▶│ Redis Streams    │
│ (or webhook) │     │ HMAC + validate   │ p0: critical     │
└─────────────┘     └─────────────┘     │ p1: medium       │
                                         │ p2: low          │
                                         └────────┬─────────┘
                                                   │
                          ┌────────────────────────┤
                          ▼                        ▼
                   ┌──────────────┐      ┌──────────────┐
                   │Cloud Auditor │      │  Notifier    │
                   │ AWS check    │      │  Discord/    │
                   │ Risk score   │      │  Slack alert │
                   │ Decision     │      └──────────────┘
                   └──────┬───────┘
                          │
                          ▼
                   ┌──────────────┐
                   │  Dashboard   │
                   │  localhost:  │
                   │    8082      │
                   └──────────────┘
```

### Security features

- **HMAC-SHA256 signature verification** on every incoming alert
- **Replay attack prevention** with timestamp windowing (300s)
- **Idempotent processing** — duplicate alerts are detected and suppressed
- **Priority routing** — critical findings get 5-minute SLA, low gets 6 hours
- **Severity validation** — emitters can't downgrade a critical finding to dodge the fast lane
- **Read-only AWS scanning** — SecurityAudit policy, no write permissions
- **Dead letter queue** — poison messages are isolated, never block the pipeline
- **Backpressure** — gateway sheds low-priority traffic before the queue saturates

### What the scanner checks

| Check | Severity | Description |
|-------|----------|-------------|
| S3 public ACL | Critical | Buckets with AllUsers or AuthenticatedUsers grants |
| S3 no PublicAccessBlock | Medium | Buckets without PublicAccessBlock configured |
| Security group open ingress | Critical/High | 0.0.0.0/0 on dangerous ports (SSH, RDP, DB) |
| IAM no MFA | High | IAM users without multi-factor authentication |
| IAM old access keys | Medium | Active access keys older than 90 days |

## Quick start

### Prerequisites

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (v24+)
- [Git](https://git-scm.com/)
- An AWS account (optional — works with simulated data without one)

### 1. Clone and start

```bash
git clone https://github.com/YOUR_USERNAME/jkxguard-engine.git
cd jkxguard-engine
cp .env.example .env
docker compose -f infrastructure/docker-compose.dev.yml up -d --build
```

### 2. Wait for health checks (~40 seconds)

```bash
docker compose -f infrastructure/docker-compose.dev.yml ps
```

All six services should show `(healthy)`.

### 3. Open the dashboard

```
http://localhost:8082
```

The scanner runs every 5 minutes and populates the dashboard automatically with simulated findings.

### 4. Connect your real AWS account (optional)

Create an IAM user with the `SecurityAudit` managed policy (read-only). Then edit `.env`:

```env
JKX_AWS_ENABLED=true
AWS_DEFAULT_REGION=us-east-2
AWS_ACCESS_KEY_ID=your-key-id
AWS_SECRET_ACCESS_KEY=your-secret-key
```

Restart the scanner and auditor:

```bash
docker compose -f infrastructure/docker-compose.dev.yml up -d --force-recreate jkx-auto-scanner jkx-cloud-auditor
```

The dashboard will show real findings from your account.

### 5. Send a manual alert

```bash
python tools/emit.py critical test-001
```

### 6. Enable Discord/Slack notifications

Add your webhook URL to `.env`:

```env
JKX_DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/YOUR/WEBHOOK
```

Restart the notifier:

```bash
docker compose -f infrastructure/docker-compose.dev.yml up -d --force-recreate jkx-notifier
```

## Project structure

```
jkxguard-engine/
├── services/
│   ├── gateway-api/          # FastAPI intake gateway
│   │   ├── main.py           # HMAC auth, Pydantic validation, Redis publish
│   │   └── Dockerfile
│   ├── cloud-auditor/        # Queue consumer, AWS checker, risk scorer
│   │   ├── audit_engine.py
│   │   └── Dockerfile
│   ├── dashboard/            # Real-time web dashboard with charts
│   │   ├── dashboard.py
│   │   └── Dockerfile
│   ├── auto-scanner/         # Scheduled AWS account scanner
│   │   ├── scanner.py
│   │   └── Dockerfile
│   └── notifier/             # Discord/Slack alert dispatcher
│       ├── notifier.py
│       └── Dockerfile
├── infrastructure/
│   ├── docker-compose.dev.yml
│   └── redis/
│       └── redis.conf
├── docs/
│   ├── data-contract.md      # JSON schemas and stream topology
│   ├── architecture-map.html # Visual system diagram
│   └── RUNNING-LOCALLY.md    # Detailed setup guide
├── tests/
│   ├── test_gateway_contract.py
│   └── test_idempotency_regression.py
├── .env.example
├── .gitignore
└── requirements.txt
```

## Tech stack

- **Python 3.12** — async throughout (asyncio, FastAPI)
- **FastAPI** — gateway API with Pydantic v2 strict validation
- **Redis Streams** — priority-partitioned work queues with consumer groups
- **boto3** — AWS SDK for read-only security scanning
- **Docker Compose** — local multi-container orchestration
- **Canvas API** — dashboard charts (no external chart libraries)

## Roadmap

- [ ] Multi-cloud support (GCP Security Command Center, Azure Defender)
- [ ] GitHub/GitLab webhook integration (catch bad Terraform pre-merge)
- [ ] Historical trend charts (findings over time)
- [ ] Authentication on the dashboard
- [ ] Terraform IaC for cloud deployment
- [ ] Plugin system for custom scanners
- [ ] Public demo instance

## Contributing

Contributions welcome. Please open an issue first to discuss what you'd like to change.

## License

MIT
