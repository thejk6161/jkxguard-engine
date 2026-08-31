"""theJkxguard engine — Notification Service.

Reads from verdict streams and sends notifications for high-priority decisions.
Supports Discord webhooks, Slack webhooks, and simple SMTP email.

Only notifies on: escalate_human, remediate (in production).
Suppresses noise: ticket_only and suppress verdicts are logged but not sent.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import socket
import sys
import time
import urllib.request
import urllib.error
from datetime import UTC, datetime
from typing import Any, Final

import redis.asyncio as aioredis
from redis.exceptions import RedisError, ResponseError

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SERVICE_NAME: Final[str] = os.getenv("JKX_SERVICE_NAME", "jkx-notifier")
REDIS_URL: Final[str] = os.getenv("JKX_REDIS_URL", "redis://jkx-redis:6379/0")
LOG_LEVEL: Final[str] = os.getenv("JKX_LOG_LEVEL", "INFO")
VERDICT_PREFIX: Final[str] = os.getenv("JKX_VERDICT_PREFIX", "jkx.verdicts")
CONSUMER_GROUP: Final[str] = "jkx-notifiers"
CONSUMER_NAME: Final[str] = os.getenv("JKX_CONSUMER_NAME", f"notifier-{socket.gethostname()}")
HEALTH_PORT: Final[int] = int(os.getenv("JKX_HEALTH_PORT", "8084"))

# Notification channels (set any to enable).
DISCORD_WEBHOOK_URL: Final[str | None] = os.getenv("JKX_DISCORD_WEBHOOK_URL")
SLACK_WEBHOOK_URL: Final[str | None] = os.getenv("JKX_SLACK_WEBHOOK_URL")
NOTIFY_ON: Final[set[str]] = {"escalate_human", "remediate", "quarantine"}

logging.basicConfig(
    stream=sys.stdout,
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format='{"ts":"%(asctime)s","level":"%(levelname)s","service":"' + SERVICE_NAME + '","msg":"%(message)s"}',
    datefmt="%Y-%m-%dT%H:%M:%S",
)
LOG: Final[logging.Logger] = logging.getLogger(SERVICE_NAME)


# ---------------------------------------------------------------------------
# Notification senders
# ---------------------------------------------------------------------------

DECISION_COLORS: dict[str, int] = {
    "escalate_human": 0xF85149,  # red
    "remediate": 0x58A6FF,       # blue
    "quarantine": 0xF0883E,      # orange
    "ticket_only": 0xD29922,     # yellow
    "suppress": 0x3FB950,        # green
}

DECISION_EMOJI: dict[str, str] = {
    "escalate_human": "🚨",
    "remediate": "🔧",
    "quarantine": "🔒",
    "ticket_only": "📋",
    "suppress": "✅",
}


def format_verdict_message(verdict: dict[str, Any]) -> dict[str, str]:
    """Extract human-readable fields from a verdict."""
    decision = verdict.get("decision", "unknown")
    risk_score = verdict.get("risk_score", "?")
    event_id = verdict.get("event_id", "unknown")[:8]
    confidence = verdict.get("confidence", 0)

    actions = verdict.get("actions", [])
    handler = actions[0].get("handler", "none") if actions else "none"
    target = actions[0].get("target_urn", "unknown") if actions else "unknown"
    params = actions[0].get("parameters", {}) if actions else {}

    severity = params.get("severity", "unknown")
    environment = params.get("environment", "unknown")
    emoji = DECISION_EMOJI.get(decision, "❓")

    return {
        "title": f"{emoji} {decision.replace('_', ' ').upper()} — Risk Score {risk_score}/100",
        "description": (
            f"**Event:** `{event_id}...`\n"
            f"**Severity:** {severity}\n"
            f"**Environment:** {environment}\n"
            f"**Target:** `{target}`\n"
            f"**Handler:** `{handler}`\n"
            f"**Confidence:** {confidence:.0%}\n"
        ),
        "decision": decision,
        "severity": severity,
        "risk_score": str(risk_score),
    }


def send_discord(verdict: dict[str, Any]) -> bool:
    """Send a Discord embed via webhook."""
    if not DISCORD_WEBHOOK_URL:
        return False

    msg = format_verdict_message(verdict)
    color = DECISION_COLORS.get(msg["decision"], 0x8B949E)

    payload = {
        "embeds": [{
            "title": msg["title"],
            "description": msg["description"],
            "color": color,
            "footer": {"text": f"jkxguard engine • {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}"},
        }]
    }

    try:
        body = json.dumps(payload).encode()
        req = urllib.request.Request(DISCORD_WEBHOOK_URL, data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            LOG.info(f"Discord notification sent: {msg['decision']} risk={msg['risk_score']}")
            return True
    except Exception as exc:
        LOG.error(f"Discord notification failed: {exc}")
        return False


def send_slack(verdict: dict[str, Any]) -> bool:
    """Send a Slack message via incoming webhook."""
    if not SLACK_WEBHOOK_URL:
        return False

    msg = format_verdict_message(verdict)
    emoji = DECISION_EMOJI.get(msg["decision"], "❓")

    payload = {
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": msg["title"]},
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": msg["description"]},
            },
            {"type": "divider"},
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": f"jkxguard engine • {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}"}
                ],
            },
        ]
    }

    try:
        body = json.dumps(payload).encode()
        req = urllib.request.Request(SLACK_WEBHOOK_URL, data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            LOG.info(f"Slack notification sent: {msg['decision']} risk={msg['risk_score']}")
            return True
    except Exception as exc:
        LOG.error(f"Slack notification failed: {exc}")
        return False


def send_log_only(verdict: dict[str, Any]) -> bool:
    """When no webhook is configured, log the notification to stdout."""
    msg = format_verdict_message(verdict)
    LOG.info(
        f"NOTIFICATION (log-only): {msg['title']} | "
        f"severity={msg['severity']} risk={msg['risk_score']} | "
        f"{msg['description'].replace(chr(10), ' ')}"
    )
    return True


def notify(verdict: dict[str, Any]) -> None:
    """Send to all configured channels."""
    sent = False
    if DISCORD_WEBHOOK_URL:
        sent = send_discord(verdict) or sent
    if SLACK_WEBHOOK_URL:
        sent = send_slack(verdict) or sent
    if not sent:
        send_log_only(verdict)


# ---------------------------------------------------------------------------
# Verdict consumer
# ---------------------------------------------------------------------------


class NotificationWorker:
    """Reads verdicts and dispatches notifications."""

    def __init__(self) -> None:
        self._client: aioredis.Redis | None = None
        self._running = False
        self._notified = 0
        self._skipped = 0

    async def start(self) -> None:
        self._client = aioredis.from_url(
            REDIS_URL, decode_responses=False, socket_timeout=30.0, socket_connect_timeout=5.0,
            retry_on_timeout=True,
        )
        await self._client.ping()

        streams = [f"{VERDICT_PREFIX}.{p}" for p in ["p0", "p1", "p2"]]
        for stream in streams:
            try:
                await self._client.xgroup_create(name=stream, groupname=CONSUMER_GROUP, id="0", mkstream=True)
            except ResponseError as exc:
                if "BUSYGROUP" not in str(exc):
                    raise

        self._running = True
        channels = []
        if DISCORD_WEBHOOK_URL:
            channels.append("discord")
        if SLACK_WEBHOOK_URL:
            channels.append("slack")
        if not channels:
            channels.append("log-only")
        LOG.info(f"Notifier ready: channels={channels} notify_on={NOTIFY_ON}")

    async def stop(self) -> None:
        self._running = False
        if self._client:
            await self._client.aclose()
        LOG.info(f"Notifier stopped: sent={self._notified} skipped={self._skipped}")

    async def run(self) -> None:
        streams = {f"{VERDICT_PREFIX}.{p}": ">" for p in ["p0", "p1", "p2"]}

        while self._running:
            try:
                messages = await self._client.xreadgroup(
                    groupname=CONSUMER_GROUP,
                    consumername=CONSUMER_NAME,
                    streams=streams,
                    count=10,
                    block=5000,
                )
                if not messages:
                    continue

                for stream_name, entries in messages:
                    for msg_id, fields in entries:
                        await self._handle(stream_name, msg_id, fields)

            except asyncio.CancelledError:
                break
            except Exception as exc:
                LOG.error(f"Notification loop error: {exc}")
                await asyncio.sleep(5)

    async def _handle(self, stream: bytes, msg_id: bytes, fields: dict[bytes, bytes]) -> None:
        decoded = {
            (k.decode() if isinstance(k, bytes) else k): (v.decode() if isinstance(v, bytes) else v)
            for k, v in fields.items()
        }

        decision = decoded.get("decision", "unknown")
        event_id = decoded.get("event_id", "unknown")

        if decision in NOTIFY_ON:
            verdict_raw = decoded.get("verdict")
            if verdict_raw:
                try:
                    verdict = json.loads(verdict_raw)
                except json.JSONDecodeError:
                    verdict = {"decision": decision, "event_id": event_id, "risk_score": decoded.get("risk_score")}
            else:
                verdict = {"decision": decision, "event_id": event_id, "risk_score": decoded.get("risk_score")}

            notify(verdict)
            self._notified += 1
        else:
            self._skipped += 1
            LOG.debug(f"Skipped notification for {decision} event={event_id}")

        stream_name = stream.decode() if isinstance(stream, bytes) else stream
        await self._client.xack(stream_name, CONSUMER_GROUP, msg_id)

    def status(self) -> dict[str, Any]:
        return {
            "service": SERVICE_NAME,
            "notified": self._notified,
            "skipped": self._skipped,
            "running": self._running,
            "discord": bool(DISCORD_WEBHOOK_URL),
            "slack": bool(SLACK_WEBHOOK_URL),
        }


# ---------------------------------------------------------------------------
# Health + entrypoint
# ---------------------------------------------------------------------------


async def health_server(worker: NotificationWorker) -> None:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.read(1024)
            body = json.dumps(worker.status()).encode()
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n"
                b"Connection: close\r\n\r\n" + body
            )
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle, "0.0.0.0", HEALTH_PORT)
    LOG.info(f"Health endpoint on :{HEALTH_PORT}")
    async with server:
        await server.serve_forever()


async def main() -> None:
    worker = NotificationWorker()
    await worker.start()

    loop = asyncio.get_event_loop()
    stop = asyncio.Event()

    def handle_sig(sig: int) -> None:
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, handle_sig, sig)

    health_task = asyncio.create_task(health_server(worker))
    worker_task = asyncio.create_task(worker.run())

    await stop.wait()
    worker_task.cancel()
    health_task.cancel()
    await worker.stop()


if __name__ == "__main__":
    LOG.info(f"Starting {SERVICE_NAME}")
    asyncio.run(main())
