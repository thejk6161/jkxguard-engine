"""theJkxguard engine — Dashboard v2.

Enhanced dashboard with:
  - Real-time stats cards
  - Risk score distribution chart (canvas)
  - Severity breakdown donut chart
  - Decision timeline
  - System health panel (all services)
  - Auto-refresh every 8 seconds
  - Responsive layout

GET /           → HTML dashboard
GET /api/stats  → JSON summary
GET /api/events → JSON event list with verdicts
GET /api/health → System health (all services)
GET /healthz    → Container health check
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import time
import urllib.request
import urllib.error
from datetime import UTC, datetime
from typing import Any, Final

import redis.asyncio as aioredis
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

SERVICE_NAME: Final[str] = os.getenv("JKX_SERVICE_NAME", "jkx-dashboard")
REDIS_URL: Final[str] = os.getenv("JKX_REDIS_URL", "redis://jkx-redis:6379/0")
LOG_LEVEL: Final[str] = os.getenv("JKX_LOG_LEVEL", "INFO")
STREAM_PREFIX: Final[str] = os.getenv("JKX_STREAM_PREFIX", "jkx.events")
VERDICT_PREFIX: Final[str] = os.getenv("JKX_VERDICT_PREFIX", "jkx.verdicts")
DLQ_PREFIX: Final[str] = os.getenv("JKX_DLQ_PREFIX", "jkx.dlq")
MAX_EVENTS: Final[int] = int(os.getenv("JKX_DASHBOARD_MAX_EVENTS", "200"))

logging.basicConfig(
    stream=sys.stdout,
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format='{"ts":"%(asctime)s","level":"%(levelname)s","service":"' + SERVICE_NAME + '","msg":"%(message)s"}',
    datefmt="%Y-%m-%dT%H:%M:%S",
)
LOG: Final[logging.Logger] = logging.getLogger(SERVICE_NAME)

_client: aioredis.Redis | None = None


async def get_redis() -> aioredis.Redis:
    global _client
    if _client is None:
        _client = aioredis.from_url(REDIS_URL, decode_responses=False, socket_timeout=10.0)
        await _client.ping()
    return _client


def decode_fields(fields: dict[bytes, bytes]) -> dict[str, str]:
    return {
        (k.decode() if isinstance(k, bytes) else k): (v.decode() if isinstance(v, bytes) else v)
        for k, v in fields.items()
    }


async def get_stream_entries(stream: str, count: int = 50) -> list[dict[str, Any]]:
    r = await get_redis()
    try:
        raw = await r.xrevrange(stream, count=count)
    except Exception:
        return []
    entries = []
    for msg_id, fields in raw:
        decoded = decode_fields(fields)
        decoded["_msg_id"] = msg_id.decode() if isinstance(msg_id, bytes) else msg_id
        decoded["_stream"] = stream
        entries.append(decoded)
    return entries


async def get_stream_len(stream: str) -> int:
    r = await get_redis()
    try:
        return int(await r.xlen(stream))
    except Exception:
        return 0


app = FastAPI(title="theJkxguard Dashboard", version="2.0.0")


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "alive", "service": SERVICE_NAME}


@app.get("/api/stats")
async def api_stats() -> JSONResponse:
    partitions = ["p0", "p1", "p2"]
    event_depths, verdict_depths, dlq_depths = {}, {}, {}
    for p in partitions:
        event_depths[p] = await get_stream_len(f"{STREAM_PREFIX}.{p}")
        verdict_depths[p] = await get_stream_len(f"{VERDICT_PREFIX}.{p}")
        dlq_depths[p] = await get_stream_len(f"{DLQ_PREFIX}.{p}")

    decision_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {}
    risk_scores: list[int] = []
    resource_types: dict[str, int] = {}

    for p in partitions:
        entries = await get_stream_entries(f"{VERDICT_PREFIX}.{p}", count=500)
        for e in entries:
            d = e.get("decision", "unknown")
            decision_counts[d] = decision_counts.get(d, 0) + 1
            verdict_raw = e.get("verdict")
            if verdict_raw:
                try:
                    v = json.loads(verdict_raw)
                    rs = v.get("risk_score")
                    if rs is not None:
                        risk_scores.append(int(rs))
                    params = v.get("actions", [{}])[0].get("parameters", {}) if v.get("actions") else {}
                    sev = params.get("severity", "unknown")
                    severity_counts[sev] = severity_counts.get(sev, 0) + 1
                except json.JSONDecodeError:
                    pass

    for p in partitions:
        entries = await get_stream_entries(f"{STREAM_PREFIX}.{p}", count=500)
        for e in entries:
            payload_str = e.get("payload")
            if payload_str:
                try:
                    envelope = json.loads(payload_str)
                    inner = envelope.get("payload", envelope)
                    rt = inner.get("resource", {}).get("resource_type", "unknown")
                    short = rt.split("::")[-1] if "::" in rt else rt
                    resource_types[short] = resource_types.get(short, 0) + 1
                except json.JSONDecodeError:
                    pass

    avg_risk = round(sum(risk_scores) / len(risk_scores), 1) if risk_scores else 0
    max_risk = max(risk_scores) if risk_scores else 0

    # Risk distribution buckets
    risk_dist = {"0-20": 0, "21-40": 0, "41-60": 0, "61-80": 0, "81-100": 0}
    for s in risk_scores:
        if s <= 20: risk_dist["0-20"] += 1
        elif s <= 40: risk_dist["21-40"] += 1
        elif s <= 60: risk_dist["41-60"] += 1
        elif s <= 80: risk_dist["61-80"] += 1
        else: risk_dist["81-100"] += 1

    return JSONResponse({
        "events": event_depths,
        "verdicts": verdict_depths,
        "dlq": dlq_depths,
        "total_events": sum(event_depths.values()),
        "total_verdicts": sum(verdict_depths.values()),
        "total_dlq": sum(dlq_depths.values()),
        "decisions": decision_counts,
        "severities": severity_counts,
        "risk_distribution": risk_dist,
        "risk_scores": risk_scores[-50:],
        "avg_risk": avg_risk,
        "max_risk": max_risk,
        "resource_types": resource_types,
        "timestamp": datetime.now(UTC).isoformat(),
    })


@app.get("/api/events")
async def api_events() -> JSONResponse:
    partitions = ["p0", "p1", "p2"]
    verdict_map: dict[str, dict[str, Any]] = {}
    for p in partitions:
        entries = await get_stream_entries(f"{VERDICT_PREFIX}.{p}", count=MAX_EVENTS)
        for e in entries:
            eid = e.get("event_id", "")
            verdict_data = e.get("verdict")
            if verdict_data:
                try:
                    verdict_map[eid] = json.loads(verdict_data)
                except json.JSONDecodeError:
                    verdict_map[eid] = {"decision": e.get("decision", "unknown"), "risk_score": e.get("risk_score", "0")}
            elif eid:
                verdict_map[eid] = {"decision": e.get("decision", "unknown"), "risk_score": e.get("risk_score", "0")}

    combined: list[dict[str, Any]] = []
    for p in partitions:
        entries = await get_stream_entries(f"{STREAM_PREFIX}.{p}", count=MAX_EVENTS)
        for e in entries:
            eid = e.get("event_id", "")
            payload_str = e.get("payload")
            payload = {}
            if payload_str:
                try:
                    envelope = json.loads(payload_str)
                    payload = envelope.get("payload", envelope)
                except json.JSONDecodeError:
                    pass
            resource = payload.get("resource", {})
            findings = payload.get("findings", [])
            verdict = verdict_map.get(eid, {})
            combined.append({
                "event_id": eid,
                "severity": e.get("severity", payload.get("severity", "unknown")),
                "source": e.get("source", payload.get("source", "unknown")),
                "environment": e.get("environment", payload.get("environment", "unknown")),
                "partition": e.get("partition", p),
                "stream_offset": e.get("_msg_id", ""),
                "provider": resource.get("provider", "unknown"),
                "resource_type": resource.get("resource_type", "unknown"),
                "resource_id": resource.get("resource_id", "unknown"),
                "resource_urn": resource.get("resource_urn", ""),
                "finding_count": len(findings),
                "first_finding_title": findings[0].get("title", "") if findings else "",
                "first_finding_desc": findings[0].get("description", "") if findings else "",
                "decision": verdict.get("decision", "pending"),
                "risk_score": verdict.get("risk_score"),
                "confidence": verdict.get("confidence"),
                "finding_live": verdict.get("aws_check", {}).get("finding_live") if isinstance(verdict.get("aws_check"), dict) else None,
                "handler": verdict.get("actions", [{}])[0].get("handler", "") if verdict.get("actions") else "",
                "evaluated_at": verdict.get("evaluated_at", ""),
            })

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4, "unknown": 5}
    combined.sort(key=lambda x: (sev_rank.get(x["severity"], 5),))
    return JSONResponse(combined)


@app.get("/api/health")
async def api_health() -> JSONResponse:
    services = [
        {"name": "gateway-api", "url": "http://jkx-gateway-api:8080/healthz", "port": 8080},
        {"name": "cloud-auditor", "url": "http://jkx-cloud-auditor:8081/", "port": 8081},
        {"name": "dashboard", "url": None, "port": 8082},
        {"name": "auto-scanner", "url": "http://jkx-auto-scanner:8083/", "port": 8083},
        {"name": "notifier", "url": "http://jkx-notifier:8084/", "port": 8084},
    ]
    results = []
    for svc in services:
        if svc["url"] is None:
            results.append({"name": svc["name"], "status": "healthy", "port": svc["port"]})
            continue
        try:
            req = urllib.request.Request(svc["url"], method="GET")
            with urllib.request.urlopen(req, timeout=3) as r:
                data = json.loads(r.read().decode())
                results.append({"name": svc["name"], "status": "healthy", "port": svc["port"], "detail": data})
        except Exception as exc:
            results.append({"name": svc["name"], "status": "unhealthy", "port": svc["port"], "error": str(exc)})

    # Redis
    try:
        rr = await get_redis()
        info = await rr.info("server")
        results.append({"name": "redis", "status": "healthy", "port": 6379,
                         "detail": {"version": info.get("redis_version", "?"), "uptime_s": info.get("uptime_in_seconds", 0)}})
    except Exception as exc:
        results.append({"name": "redis", "status": "unhealthy", "port": 6379, "error": str(exc)})

    return JSONResponse({"services": results, "timestamp": datetime.now(UTC).isoformat()})


@app.get("/api/approvals")
async def api_approvals() -> JSONResponse:
    """List pending remediation approvals."""
    r = await get_redis()
    try:
        pending_ids = await r.smembers("jkx:approvals:pending")
    except Exception:
        return JSONResponse([])

    approvals = []
    for aid_bytes in pending_ids:
        aid = aid_bytes.decode() if isinstance(aid_bytes, bytes) else aid_bytes
        data = await r.hgetall(f"jkx:approvals:pending:{aid}")
        if data:
            decoded = {
                (k.decode() if isinstance(k, bytes) else k): (v.decode() if isinstance(v, bytes) else v)
                for k, v in data.items()
            }
            if decoded.get("status") == "pending":
                approvals.append(decoded)
    approvals.sort(key=lambda x: float(x.get("risk_score", 0)), reverse=True)
    return JSONResponse(approvals)


@app.post("/api/approvals/{approval_id}/approve")
async def approve_action(approval_id: str) -> JSONResponse:
    """Approve a pending remediation action."""
    r = await get_redis()
    key = f"jkx:approvals:pending:{approval_id}"
    exists = await r.exists(key)
    if not exists:
        return JSONResponse({"error": "approval not found"}, status_code=404)
    await r.hset(key, "status", "approved")
    await r.hset(key, "approved_at", datetime.now(UTC).isoformat())
    await r.sadd("jkx:approvals:done", approval_id)
    return JSONResponse({"status": "approved", "approval_id": approval_id})


@app.post("/api/approvals/{approval_id}/reject")
async def reject_action(approval_id: str) -> JSONResponse:
    """Reject a pending remediation action."""
    r = await get_redis()
    key = f"jkx:approvals:pending:{approval_id}"
    exists = await r.exists(key)
    if not exists:
        return JSONResponse({"error": "approval not found"}, status_code=404)
    await r.hset(key, "status", "rejected")
    await r.srem("jkx:approvals:pending", approval_id)
    return JSONResponse({"status": "rejected", "approval_id": approval_id})


@app.get("/api/remediations")
async def api_remediations() -> JSONResponse:
    """List recent remediation actions."""
    entries = await get_stream_entries("jkx.remediations", count=50)
    results = []
    for e in entries:
        result_raw = e.get("result")
        result = {}
        if result_raw:
            try:
                result = json.loads(result_raw)
            except json.JSONDecodeError:
                pass
        results.append({
            "event_id": e.get("event_id", ""),
            "handler": e.get("handler", ""),
            "target": e.get("target", ""),
            "resource_id": e.get("resource_id", ""),
            "status": e.get("status", ""),
            "action_taken": result.get("action_taken", e.get("action_taken", "")),
            "risk_score": e.get("risk_score", ""),
            "decision": e.get("decision", ""),
            "executed_at": e.get("executed_at", ""),
            "dry_run": e.get("dry_run", ""),
        })
    return JSONResponse(results)


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>jkxguard dashboard</title>
<style>
:root {
  --bg: #0B0E14;
  --surface: #141921;
  --surface-2: #1A2030;
  --surface-3: #1E2738;
  --border: #2A3545;
  --border-2: #354050;
  --text: #D0D8E0;
  --text-dim: #7A8A9A;
  --text-bright: #F0F4F8;
  --accent: #4C9EFF;
  --accent-dim: rgba(76,158,255,0.15);
  --critical: #FF5252;
  --critical-bg: rgba(255,82,82,0.12);
  --high: #FF8C42;
  --high-bg: rgba(255,140,66,0.12);
  --medium: #FFB822;
  --medium-bg: rgba(255,184,34,0.12);
  --low: #4CAF50;
  --low-bg: rgba(76,175,80,0.12);
  --info: #7A8A9A;
  --green: #4CAF50;
  --red: #FF5252;
  --radius: 10px;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--text);
  font-family: 'Inter', -apple-system, system-ui, sans-serif;
  font-size: 14px;
  line-height: 1.5;
  min-height: 100vh;
}
.app { max-width: 1440px; margin: 0 auto; padding: 20px 24px 60px; }

/* Header */
.hdr {
  display: flex; justify-content: space-between; align-items: center;
  padding: 16px 0 20px; border-bottom: 1px solid var(--border); margin-bottom: 20px;
}
.hdr h1 { font-size: 22px; font-weight: 700; color: var(--text-bright); letter-spacing: -0.02em; }
.hdr h1 span { color: var(--accent); }
.hdr-right { display: flex; align-items: center; gap: 16px; }
.live-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--green); animation: pulse 2s infinite; }
@keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.3} }
.hdr-time { font-size: 12px; color: var(--text-dim); }
.version { font-size: 11px; color: var(--text-dim); background: var(--surface-2); padding: 2px 8px; border-radius: 3px; }

/* Grid layouts */
.stats-row { display: grid; grid-template-columns: repeat(6, 1fr); gap: 12px; margin-bottom: 16px; }
.charts-row { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 12px; margin-bottom: 16px; }
.bottom-row { display: grid; grid-template-columns: 1fr 300px; gap: 12px; margin-bottom: 16px; }

/* Cards */
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px;
}
.card-title {
  font-size: 10px; font-weight: 600; color: var(--text-dim);
  text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: 8px;
}
.big-num { font-size: 32px; font-weight: 800; color: var(--text-bright); line-height: 1; }
.sub-text { font-size: 11px; color: var(--text-dim); margin-top: 6px; }
.big-num.accent { color: var(--accent); }
.big-num.green { color: var(--green); }
.big-num.red { color: var(--red); }

/* Severity pills */
.sev { display:inline-block; padding:2px 8px; border-radius:3px; font-size:11px; font-weight:600; text-transform:uppercase; letter-spacing:.03em; }
.sev.critical { background:var(--critical-bg); color:var(--critical); }
.sev.high { background:var(--high-bg); color:var(--high); }
.sev.medium { background:var(--medium-bg); color:var(--medium); }
.sev.low { background:var(--low-bg); color:var(--low); }
.sev.informational { background:rgba(122,138,154,.12); color:var(--info); }

/* Decision pills */
.dec { display:inline-block; padding:2px 8px; border-radius:3px; font-size:11px; font-weight:600; }
.dec.escalate_human,.dec.escalate{ background:var(--critical-bg); color:var(--critical); }
.dec.ticket_only,.dec.ticket{ background:var(--medium-bg); color:var(--medium); }
.dec.suppress{ background:var(--low-bg); color:var(--low); }
.dec.remediate{ background:var(--accent-dim); color:var(--accent); }
.dec.pending{ background:rgba(122,138,154,.12); color:var(--info); }
.dec.quarantine{ background:var(--high-bg); color:var(--high); }

/* Chart containers */
.chart-box { height: 180px; position: relative; }
canvas { width: 100% !important; height: 100% !important; }

/* Service health */
.svc-list { display: flex; flex-direction: column; gap: 6px; }
.svc-item { display: flex; align-items: center; justify-content: space-between; padding: 8px 10px; background: var(--surface-2); border-radius: 6px; font-size: 12px; }
.svc-name { font-weight: 600; color: var(--text); font-family: monospace; }
.svc-status { display:flex; align-items:center; gap:6px; }
.svc-dot { width:7px; height:7px; border-radius:50%; }
.svc-dot.up { background:var(--green); }
.svc-dot.down { background:var(--red); }
.svc-port { color:var(--text-dim); font-family:monospace; font-size:11px; }

/* Table */
.tbl-wrap { background:var(--surface); border:1px solid var(--border); border-radius:var(--radius); overflow:hidden; }
.tbl-hdr { padding:12px 16px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; }
.tbl-hdr h2 { font-size:14px; font-weight:600; color:var(--text-bright); }
.tbl-hdr .count { font-size:12px; color:var(--text-dim); }
.btn { background:var(--surface-2); border:1px solid var(--border); color:var(--accent); padding:4px 12px; border-radius:4px; cursor:pointer; font-size:12px; }
.btn:hover { background:var(--border); }
table { width:100%; border-collapse:collapse; }
th { text-align:left; padding:8px 14px; font-size:10px; color:var(--text-dim); text-transform:uppercase; letter-spacing:.05em; border-bottom:1px solid var(--border); background:var(--surface-2); }
td { padding:9px 14px; border-bottom:1px solid var(--border); font-size:13px; }
tr:last-child td { border-bottom:none; }
tr:hover { background:var(--surface-2); }
.mono { font-family:'Cascadia Code',monospace; font-size:11px; color:var(--text-dim); }
.resource-name { font-weight:500; color:var(--text); font-size:13px; }
.risk-bar { display:flex; align-items:center; gap:6px; }
.risk-num { font-weight:700; font-size:13px; min-width:24px; }
.bar-bg { width:50px; height:5px; background:var(--surface-3); border-radius:3px; overflow:hidden; }
.bar-fill { height:100%; border-radius:3px; }

/* Decision badges row */
.dec-row { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:16px; }
.dec-badge { background:var(--surface); border:1px solid var(--border); border-radius:6px; padding:8px 14px; font-size:12px; display:flex; align-items:center; gap:8px; }
.dec-badge .num { font-weight:800; font-size:20px; color:var(--text-bright); }

.empty { text-align:center; padding:40px; color:var(--text-dim); }

@media(max-width:1100px) {
  .stats-row { grid-template-columns: repeat(3,1fr); }
  .charts-row { grid-template-columns: 1fr; }
  .bottom-row { grid-template-columns: 1fr; }
}
@media(max-width:600px) {
  .stats-row { grid-template-columns: repeat(2,1fr); }
}
</style>
</head>
<body>
<div class="app">
  <div class="hdr">
    <h1><span>jkx</span>guard <span style="font-weight:400;color:var(--text-dim)">engine</span></h1>
    <div class="hdr-right">
      <span class="version">v2.0</span>
      <div class="live-dot"></div>
      <span class="hdr-time" id="lastUpdate">loading...</span>
    </div>
  </div>

  <div class="stats-row" id="statsRow"></div>
  <div class="dec-row" id="decRow"></div>
  <div class="charts-row" id="chartsRow">
    <div class="card"><div class="card-title">Risk Score Distribution</div><div class="chart-box"><canvas id="riskChart"></canvas></div></div>
    <div class="card"><div class="card-title">Findings by Severity</div><div class="chart-box"><canvas id="sevChart"></canvas></div></div>
    <div class="card"><div class="card-title">Resources Scanned</div><div class="chart-box"><canvas id="resChart"></canvas></div></div>
  </div>
  <div class="bottom-row">
    <div class="tbl-wrap">
      <div class="tbl-hdr">
        <div style="display:flex;align-items:center;gap:12px">
          <h2>Security Events</h2>
          <span class="count" id="eventCount"></span>
        </div>
        <button class="btn" onclick="refresh()">Refresh</button>
      </div>
      <div id="tableBody"></div>
    </div>
    <div>
      <div class="card" style="margin-bottom:12px">
        <div class="card-title">System Health</div>
        <div class="svc-list" id="healthList"></div>
      </div>
      <div class="card">
        <div class="card-title">Queue Status</div>
        <div id="queueStatus"></div>
      </div>
    </div>
  </div>
</div>

<script>
const API = window.location.origin;
const COLORS = {critical:'#FF5252',high:'#FF8C42',medium:'#FFB822',low:'#4CAF50',informational:'#7A8A9A',unknown:'#555'};
const DEC_LABELS = {escalate_human:'Escalate',ticket_only:'Ticket',suppress:'Suppressed',remediate:'Remediate',quarantine:'Quarantine'};
const DEC_COLORS = {escalate_human:'#FF5252',ticket_only:'#FFB822',suppress:'#4CAF50',remediate:'#4C9EFF',quarantine:'#FF8C42'};

function riskColor(s){return s>=80?'#FF5252':s>=60?'#FF8C42':s>=40?'#FFB822':'#4CAF50'}

function drawBar(canvas, data, colors, labels) {
  const ctx = canvas.getContext('2d');
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.parentElement.getBoundingClientRect();
  canvas.width = rect.width * dpr;
  canvas.height = rect.height * dpr;
  ctx.scale(dpr, dpr);
  const W = rect.width, H = rect.height;
  const vals = Object.values(data);
  const keys = Object.keys(data);
  const max = Math.max(...vals, 1);
  const barW = Math.min(40, (W - 40) / keys.length - 8);
  const startX = (W - (barW + 8) * keys.length) / 2;
  ctx.clearRect(0, 0, W, H);
  keys.forEach((k, i) => {
    const x = startX + i * (barW + 8);
    const h = (vals[i] / max) * (H - 50);
    const c = colors[i] || '#4C9EFF';
    ctx.fillStyle = c;
    ctx.beginPath();
    ctx.roundRect(x, H - 30 - h, barW, h, 3);
    ctx.fill();
    ctx.fillStyle = '#7A8A9A';
    ctx.font = '10px Inter, system-ui';
    ctx.textAlign = 'center';
    ctx.fillText(labels[i] || k, x + barW/2, H - 14);
    ctx.fillStyle = '#D0D8E0';
    ctx.font = '11px Inter, system-ui';
    ctx.fillText(vals[i], x + barW/2, H - 34 - h);
  });
}

function drawDonut(canvas, data, colors) {
  const ctx = canvas.getContext('2d');
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.parentElement.getBoundingClientRect();
  canvas.width = rect.width * dpr;
  canvas.height = rect.height * dpr;
  ctx.scale(dpr, dpr);
  const W = rect.width, H = rect.height;
  const cx = W/2, cy = H/2 - 5;
  const R = Math.min(cx, cy) - 15;
  const r = R * 0.55;
  const total = Object.values(data).reduce((a,b) => a+b, 0) || 1;
  const keys = Object.keys(data);
  let angle = -Math.PI / 2;
  ctx.clearRect(0, 0, W, H);
  keys.forEach((k, i) => {
    const slice = (data[k] / total) * Math.PI * 2;
    ctx.beginPath();
    ctx.arc(cx, cy, R, angle, angle + slice);
    ctx.arc(cx, cy, r, angle + slice, angle, true);
    ctx.closePath();
    ctx.fillStyle = colors[k] || '#555';
    ctx.fill();
    if (data[k] > 0) {
      const mid = angle + slice / 2;
      const lx = cx + (R + 14) * Math.cos(mid);
      const ly = cy + (R + 14) * Math.sin(mid);
      ctx.fillStyle = '#D0D8E0';
      ctx.font = '10px Inter, system-ui';
      ctx.textAlign = mid > Math.PI/2 || mid < -Math.PI/2 ? 'right' : 'left';
      ctx.fillText(`${k} (${data[k]})`, lx, ly);
    }
    angle += slice;
  });
  ctx.fillStyle = '#D0D8E0';
  ctx.font = 'bold 20px Inter, system-ui';
  ctx.textAlign = 'center';
  ctx.fillText(total, cx, cy + 7);
}

function renderStats(s) {
  document.getElementById('statsRow').innerHTML = `
    <div class="card"><div class="card-title">Total Events</div><div class="big-num">${s.total_events}</div><div class="sub-text">p0:${s.events.p0} p1:${s.events.p1} p2:${s.events.p2}</div></div>
    <div class="card"><div class="card-title">Verdicts</div><div class="big-num accent">${s.total_verdicts}</div><div class="sub-text">p0:${s.verdicts.p0} p1:${s.verdicts.p1} p2:${s.verdicts.p2}</div></div>
    <div class="card"><div class="card-title">Processing</div><div class="big-num green">${s.total_events>0?Math.round(s.total_verdicts/s.total_events*100):0}%</div><div class="sub-text">${s.total_verdicts} of ${s.total_events}</div></div>
    <div class="card"><div class="card-title">Avg Risk</div><div class="big-num" style="color:${riskColor(s.avg_risk)}">${s.avg_risk}</div><div class="sub-text">max: ${s.max_risk}</div></div>
    <div class="card"><div class="card-title">Dead Letters</div><div class="big-num ${s.total_dlq>0?'red':''}">${s.total_dlq}</div><div class="sub-text">failed processing</div></div>
    <div class="card"><div class="card-title">Resource Types</div><div class="big-num">${Object.keys(s.resource_types||{}).length}</div><div class="sub-text">${Object.keys(s.resource_types||{}).join(', ')||'none'}</div></div>
  `;
  // Decision badges
  const decs = s.decisions || {};
  document.getElementById('decRow').innerHTML = Object.entries(decs)
    .sort((a,b)=>b[1]-a[1])
    .map(([k,v])=>`<div class="dec-badge" style="border-left:3px solid ${DEC_COLORS[k]||'#555'}"><span class="num">${v}</span><span>${DEC_LABELS[k]||k}</span></div>`)
    .join('');
  // Charts
  drawBar(document.getElementById('riskChart'), s.risk_distribution||{},
    ['#4CAF50','#4CAF50','#FFB822','#FF8C42','#FF5252'],
    ['0-20','21-40','41-60','61-80','81-100']);
  drawDonut(document.getElementById('sevChart'), s.severities||{}, COLORS);
  drawBar(document.getElementById('resChart'), s.resource_types||{},
    Object.keys(s.resource_types||{}).map((_,i)=>['#4C9EFF','#FF8C42','#FFB822','#4CAF50','#FF5252'][i%5]),
    Object.keys(s.resource_types||{}));
}

function renderEvents(events) {
  const el = document.getElementById('tableBody');
  document.getElementById('eventCount').textContent = events.length + ' events';
  if(!events.length){el.innerHTML='<div class="empty">No events yet</div>';return;}
  el.innerHTML = `<table><thead><tr>
    <th>Severity</th><th>Resource</th><th>Finding</th><th>Provider</th><th>Env</th><th>Risk</th><th>Decision</th><th>Handler</th>
  </tr></thead><tbody>${events.map(e=>{
    const s=e.risk_score!==null?parseInt(e.risk_score):null;
    const sh=s!==null?`<div class="risk-bar"><span class="risk-num" style="color:${riskColor(s)}">${s}</span><div class="bar-bg"><div class="bar-fill" style="width:${s}%;background:${riskColor(s)}"></div></div></div>`:'<span class="mono">-</span>';
    const rt=e.resource_type.includes('::')?e.resource_type.split('::').pop():e.resource_type;
    return `<tr>
      <td><span class="sev ${e.severity}">${e.severity}</span></td>
      <td><div class="resource-name">${rt}</div><div class="mono">${e.resource_id}</div></td>
      <td style="max-width:240px">${e.first_finding_title||'-'}</td>
      <td><span class="mono">${e.provider}</span></td>
      <td><span class="mono">${e.environment}</span></td>
      <td>${sh}</td>
      <td><span class="dec ${e.decision}">${(e.decision||'').replace('_',' ')}</span></td>
      <td><span class="mono">${e.handler?e.handler.replace('.','. '):'—'}</span></td>
    </tr>`;
  }).join('')}</tbody></table>`;
}

function renderHealth(data) {
  const el = document.getElementById('healthList');
  el.innerHTML = (data.services||[]).map(s=>`
    <div class="svc-item">
      <span class="svc-name">${s.name}</span>
      <div class="svc-status">
        <span class="svc-port">:${s.port}</span>
        <div class="svc-dot ${s.status==='healthy'?'up':'down'}"></div>
      </div>
    </div>
  `).join('');
}

function renderQueues(stats) {
  const el = document.getElementById('queueStatus');
  const qs = [
    {name:'p0 critical',events:stats.events?.p0||0,verdicts:stats.verdicts?.p0||0},
    {name:'p1 medium',events:stats.events?.p1||0,verdicts:stats.verdicts?.p1||0},
    {name:'p2 low',events:stats.events?.p2||0,verdicts:stats.verdicts?.p2||0},
  ];
  el.innerHTML = qs.map(q=>`
    <div class="svc-item" style="margin-bottom:4px">
      <span class="svc-name" style="font-size:11px">${q.name}</span>
      <span class="mono">${q.events} in / ${q.verdicts} out</span>
    </div>
  `).join('');
}

async function refresh() {
  try {
    const [sr, er, hr] = await Promise.all([
      fetch(API+'/api/stats'), fetch(API+'/api/events'), fetch(API+'/api/health')
    ]);
    const stats=await sr.json(), events=await er.json(), health=await hr.json();
    renderStats(stats);
    renderEvents(events);
    renderHealth(health);
    renderQueues(stats);
    document.getElementById('lastUpdate').textContent=new Date().toLocaleTimeString();
  } catch(e) {
    document.getElementById('lastUpdate').textContent='Error: '+e.message;
  }
}
refresh();
setInterval(refresh, 8000);
</script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> HTMLResponse:
    return HTMLResponse(content=DASHBOARD_HTML)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("dashboard:app", host="0.0.0.0", port=8082, log_config=None, access_log=False)
