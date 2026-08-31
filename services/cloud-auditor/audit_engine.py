"""theJkxguard engine â€” Cloud Auditor (Phase 2).

Responsibilities
----------------
1. Drain the three priority streams (p0 > p1 > p2) via XREADGROUP.
2. Deserialize each JkxEventEnvelope and validate it against the internal contract.
3. Call AWS APIs (read-only, SecurityAudit policy) to verify the finding is still live.
4. Score the risk, decide on an action (remediate / ticket / suppress), and write an
   AuditVerdict to the verdict stream.
5. XACK on success; on terminal failure, move the message to the dead-letter stream.

The auditor holds ONLY read-only cloud credentials. It cannot modify any resource.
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
import uuid
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Final

import redis.asyncio as aioredis
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError, ResponseError
from redis.exceptions import TimeoutError as RedisTimeoutError

# ---------------------------------------------------------------------------
# Configuration (12-factor, from environment)
# ---------------------------------------------------------------------------

SERVICE_NAME: Final[str] = os.getenv("JKX_SERVICE_NAME", "jkx-cloud-auditor")
REDIS_URL: Final[str] = os.getenv("JKX_REDIS_URL", "redis://jkx-redis:6379/0")
REDIS_PASSWORD: Final[str | None] = os.getenv("JKX_REDIS_PASSWORD")
CONSUMER_GROUP: Final[str] = os.getenv("JKX_CONSUMER_GROUP", "jkx-auditors")
CONSUMER_NAME: Final[str] = os.getenv("JKX_CONSUMER_NAME", f"auditor-{socket.gethostname()}")
LOG_LEVEL: Final[str] = os.getenv("JKX_LOG_LEVEL", "INFO")
ENVIRONMENT: Final[str] = os.getenv("JKX_ENVIRONMENT", "local")

# Streams to consume, in priority order (p0 is drained first).
STREAM_PREFIX: Final[str] = os.getenv("JKX_STREAM_PREFIX", "jkx.events")
PRIORITY_STREAMS: Final[list[str]] = [
    f"{STREAM_PREFIX}.p0",
    f"{STREAM_PREFIX}.p1",
    f"{STREAM_PREFIX}.p2",
]
VERDICT_PREFIX: Final[str] = os.getenv("JKX_VERDICT_PREFIX", "jkx.verdicts")
DLQ_PREFIX: Final[str] = os.getenv("JKX_DLQ_PREFIX", "jkx.dlq")

# Tuning knobs.
BATCH_SIZE: Final[int] = int(os.getenv("JKX_BATCH_SIZE", "10"))
BLOCK_MS: Final[int] = int(os.getenv("JKX_BLOCK_MS", "5000"))
MAX_DELIVERY_COUNT: Final[int] = int(os.getenv("JKX_MAX_DELIVERY_COUNT", "5"))
CLAIM_IDLE_MS: Final[int] = int(os.getenv("JKX_CLAIM_IDLE_MS", "60000"))
HEALTH_PORT: Final[int] = int(os.getenv("JKX_HEALTH_PORT", "8081"))

# AWS configuration (read-only).
AWS_REGION: Final[str] = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
AWS_ENABLED: Final[bool] = os.getenv("JKX_AWS_ENABLED", "false").lower() == "true"

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    stream=sys.stdout,
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format='{"ts":"%(asctime)s","level":"%(levelname)s","service":"' + SERVICE_NAME + '","message":"%(message)s"}',
    datefmt="%Y-%m-%dT%H:%M:%S",
)
LOG: Final[logging.Logger] = logging.getLogger(SERVICE_NAME)


# ---------------------------------------------------------------------------
# Domain types
# ---------------------------------------------------------------------------


class AuditDecision(StrEnum):
    REMEDIATE = "remediate"
    QUARANTINE = "quarantine"
    TICKET_ONLY = "ticket_only"
    SUPPRESS = "suppress"
    ESCALATE_HUMAN = "escalate_human"


class BlastRadius(StrEnum):
    SINGLE_RESOURCE = "single_resource"
    ACCOUNT_SCOPED = "account_scoped"
    ORG_SCOPED = "org_scoped"


# ---------------------------------------------------------------------------
# AWS Scanner (read-only)
# ---------------------------------------------------------------------------


class AWSScanner:
    """Thin wrapper over boto3 that checks whether a finding is still live.

    Uses ONLY read-only API calls. The IAM policy attached to the auditor's
    credentials must be SecurityAudit (AWS managed) â€” nothing more.

    When AWS is disabled (JKX_AWS_ENABLED=false, the default for local dev),
    every check returns a simulated result so the pipeline can be tested
    end-to-end without real credentials.
    """

    def __init__(self, enabled: bool = False, region: str = "us-east-1") -> None:
        self._enabled = enabled
        self._region = region
        self._s3_client: Any = None
        self._ec2_client: Any = None

    async def connect(self) -> None:
        if not self._enabled:
            LOG.info("AWS scanning DISABLED â€” using simulated results for local dev")
            return
        try:
            import boto3
            session = boto3.Session(region_name=self._region)
            self._s3_client = session.client("s3")
            self._ec2_client = session.client("ec2")
            # Verify credentials work with a cheap call.
            sts = session.client("sts")
            identity = sts.get_caller_identity()
            LOG.info(
                "AWS connected",
                extra={"account": identity["Account"], "arn": identity["Arn"], "region": self._region},
            )
        except Exception as exc:
            LOG.error(f"AWS connection failed: {exc} â€” falling back to simulated mode")
            self._enabled = False

    async def check_s3_public_access(self, bucket_name: str) -> dict[str, Any]:
        """Check if an S3 bucket has public access. Read-only: GetBucketAcl + GetPublicAccessBlock."""
        if not self._enabled:
            return self._simulate_s3_check(bucket_name)
        try:
            loop = asyncio.get_event_loop()
            acl = await loop.run_in_executor(
                None, lambda: self._s3_client.get_bucket_acl(Bucket=bucket_name)
            )
            public_grants = [
                g for g in acl.get("Grants", [])
                if g.get("Grantee", {}).get("URI", "") in (
                    "http://acs.amazonaws.com/groups/global/AllUsers",
                    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
                )
            ]
            try:
                pab = await loop.run_in_executor(
                    None, lambda: self._s3_client.get_public_access_block(Bucket=bucket_name)
                )
                block_config = pab.get("PublicAccessBlockConfiguration", {})
                all_blocked = all(block_config.get(k, False) for k in [
                    "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"
                ])
            except self._s3_client.exceptions.NoSuchPublicAccessBlockConfiguration:
                all_blocked = False

            return {
                "finding_live": len(public_grants) > 0 or not all_blocked,
                "public_grants": len(public_grants),
                "public_access_block_enabled": all_blocked,
                "source": "aws_api",
                "checked_at": datetime.now(UTC).isoformat(),
            }
        except Exception as exc:
            LOG.warning(f"S3 check failed for {bucket_name}: {exc}")
            return {"finding_live": True, "error": str(exc), "source": "aws_api_error"}

    async def check_security_group(self, group_id: str) -> dict[str, Any]:
        """Check if a security group has dangerous ingress rules. Read-only: DescribeSecurityGroups."""
        if not self._enabled:
            return self._simulate_sg_check(group_id)
        try:
            loop = asyncio.get_event_loop()
            resp = await loop.run_in_executor(
                None, lambda: self._ec2_client.describe_security_groups(GroupIds=[group_id])
            )
            sg = resp["SecurityGroups"][0] if resp["SecurityGroups"] else {}
            dangerous_rules = []
            for rule in sg.get("IpPermissions", []):
                for ip_range in rule.get("IpRanges", []):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        dangerous_rules.append({
                            "protocol": rule.get("IpProtocol", "all"),
                            "from_port": rule.get("FromPort", 0),
                            "to_port": rule.get("ToPort", 65535),
                            "cidr": "0.0.0.0/0",
                        })
            return {
                "finding_live": len(dangerous_rules) > 0,
                "dangerous_rules": dangerous_rules,
                "total_ingress_rules": len(sg.get("IpPermissions", [])),
                "source": "aws_api",
                "checked_at": datetime.now(UTC).isoformat(),
            }
        except Exception as exc:
            LOG.warning(f"SG check failed for {group_id}: {exc}")
            return {"finding_live": True, "error": str(exc), "source": "aws_api_error"}

    def _simulate_s3_check(self, bucket_name: str) -> dict[str, Any]:
        """Local dev: pretend the finding is live so the full pipeline exercises."""
        return {
            "finding_live": True,
            "public_grants": 1,
            "public_access_block_enabled": False,
            "source": "simulated",
            "checked_at": datetime.now(UTC).isoformat(),
            "note": f"Simulated result for '{bucket_name}' â€” set JKX_AWS_ENABLED=true to check for real",
        }

    def _simulate_sg_check(self, group_id: str) -> dict[str, Any]:
        return {
            "finding_live": True,
            "dangerous_rules": [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"}],
            "source": "simulated",
            "checked_at": datetime.now(UTC).isoformat(),
            "note": f"Simulated result for '{group_id}' â€” set JKX_AWS_ENABLED=true to check for real",
        }

    async def check_finding(self, resource_type: str, resource_id: str) -> dict[str, Any]:
        """Route to the right checker based on resource type."""
        rt = resource_type.lower()
        if "s3" in rt and "bucket" in rt:
            return await self.check_s3_public_access(resource_id)
        elif "securitygroup" in rt or "security_group" in rt:
            return await self.check_security_group(resource_id)
        else:
            return {
                "finding_live": True,
                "source": "no_checker",
                "checked_at": datetime.now(UTC).isoformat(),
                "note": f"No specific checker for resource type '{resource_type}' â€” treating as live",
            }


# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------

SEVERITY_SCORES: Final[dict[str, int]] = {
    "critical": 95,
    "high": 75,
    "medium": 50,
    "low": 25,
    "informational": 10,
}

ENVIRONMENT_MULTIPLIERS: Final[dict[str, float]] = {
    "production": 1.0,
    "staging": 0.7,
    "development": 0.4,
    "sandbox": 0.2,
}


def score_risk(
    severity: str,
    environment: str,
    finding_live: bool,
    cvss_score: float | None = None,
) -> tuple[int, float]:
    """Return (risk_score 0-100, confidence 0-1)."""
    base = SEVERITY_SCORES.get(severity, 50)
    multiplier = ENVIRONMENT_MULTIPLIERS.get(environment, 0.5)

    if cvss_score is not None:
        base = int((base * 0.6) + (cvss_score * 10 * 0.4))

    if not finding_live:
        base = max(5, base // 4)

    score = min(100, max(0, int(base * multiplier)))
    confidence = 0.95 if finding_live else 0.6
    return score, confidence


def decide_action(
    risk_score: int,
    environment: str,
    requested_policy: str,
    finding_live: bool,
) -> AuditDecision:
    """Determine what should happen to this finding."""
    if not finding_live:
        return AuditDecision.SUPPRESS

    if requested_policy == "observe":
        return AuditDecision.TICKET_ONLY

    if requested_policy == "quarantine":
        return AuditDecision.QUARANTINE

    if risk_score >= 80 and environment == "production":
        return AuditDecision.ESCALATE_HUMAN

    if risk_score >= 60:
        if requested_policy == "auto_apply" and environment != "production":
            return AuditDecision.REMEDIATE
        return AuditDecision.TICKET_ONLY

    return AuditDecision.TICKET_ONLY


def determine_handler(resource_type: str, decision: AuditDecision) -> str:
    """Map resource type + decision to a remediation handler name."""
    rt = resource_type.lower()
    if decision in (AuditDecision.SUPPRESS, AuditDecision.TICKET_ONLY, AuditDecision.ESCALATE_HUMAN):
        return "noop.log_only"
    if "s3" in rt and "bucket" in rt:
        return "aws_s3.block_public_access"
    if "securitygroup" in rt or "security_group" in rt:
        return "aws_ec2.revoke_dangerous_ingress"
    return "generic.propose_fix"


# ---------------------------------------------------------------------------
# Verdict builder
# ---------------------------------------------------------------------------


def build_verdict(
    event_id: str,
    trace_id: str,
    payload: dict[str, Any],
    aws_result: dict[str, Any],
    elapsed_ms: int,
) -> dict[str, Any]:
    """Construct an AuditVerdict from the payload and AWS check result."""
    severity = payload.get("severity", "medium")
    environment = payload.get("environment", "development")
    requested_policy = payload.get("requested_policy", "propose_only")
    finding_live = aws_result.get("finding_live", True)
    resource = payload.get("resource", {})
    resource_type = resource.get("resource_type", "unknown")
    resource_urn = resource.get("resource_urn", resource.get("resource_id", "unknown"))

    first_finding = payload.get("findings", [{}])[0]
    cvss = first_finding.get("cvss_score")

    risk_score, confidence = score_risk(severity, environment, finding_live, cvss)
    decision = decide_action(risk_score, environment, requested_policy, finding_live)
    handler = determine_handler(resource_type, decision)

    action_id = str(uuid.uuid4())

    return {
        "verdict_version": "1.0.0",
        "event_id": event_id,
        "trace_id": trace_id,
        "decision": decision.value,
        "risk_score": risk_score,
        "confidence": confidence,
        "evaluated_at": datetime.now(UTC).isoformat(),
        "auditor_instance": CONSUMER_NAME,
        "sdk_latency_ms": elapsed_ms,
        "aws_check": aws_result,
        "actions": [
            {
                "action_id": action_id,
                "handler": handler,
                "target_urn": resource_urn,
                "parameters": {
                    "severity": severity,
                    "environment": environment,
                    "finding_count": len(payload.get("findings", [])),
                },
                "reversible": handler != "noop.log_only",
                "rollback_token": None,
                "blast_radius": "single_resource",
                "requires_human_approval": environment == "production" and decision == AuditDecision.REMEDIATE,
                "idempotency_key": f"{event_id}:{action_id}",
            }
        ],
    }


# ---------------------------------------------------------------------------
# Stream consumer
# ---------------------------------------------------------------------------


class AuditorWorker:
    """XREADGROUP consumer with priority ordering and dead-letter promotion."""

    def __init__(self) -> None:
        self._client: aioredis.Redis | None = None
        self._scanner = AWSScanner(enabled=AWS_ENABLED, region=AWS_REGION)
        self._running = False
        self._processed = 0
        self._errors = 0

    # -- lifecycle ------------------------------------------------------------

    async def start(self) -> None:
        self._client = aioredis.from_url(
            REDIS_URL,
            password=REDIS_PASSWORD,
            decode_responses=False,
            socket_timeout=30.0,  # must be > BLOCK_MS/1000
            socket_connect_timeout=5.0,
            retry_on_timeout=True,
        )
        await self._client.ping()
        LOG.info(f"Redis connected: {REDIS_URL}")

        await self._ensure_consumer_groups()
        await self._scanner.connect()
        self._running = True
        LOG.info(
            f"Auditor ready â€” consumer={CONSUMER_NAME} group={CONSUMER_GROUP} "
            f"streams={PRIORITY_STREAMS} aws_enabled={AWS_ENABLED}"
        )

    async def stop(self) -> None:
        self._running = False
        if self._client:
            await self._client.aclose()
        LOG.info(f"Auditor stopped â€” processed={self._processed} errors={self._errors}")

    async def _ensure_consumer_groups(self) -> None:
        """Idempotently create consumer groups on all streams + verdict streams."""
        all_streams = PRIORITY_STREAMS + [
            f"{VERDICT_PREFIX}.{p}" for p in ["p0", "p1", "p2"]
        ] + [
            f"{DLQ_PREFIX}.{p}" for p in ["p0", "p1", "p2"]
        ]
        for stream in all_streams:
            try:
                await self._client.xgroup_create(
                    name=stream, groupname=CONSUMER_GROUP, id="0", mkstream=True,
                )
                LOG.info(f"Consumer group created: {stream}/{CONSUMER_GROUP}")
            except ResponseError as exc:
                if "BUSYGROUP" not in str(exc):
                    raise
                LOG.debug(f"Consumer group exists: {stream}/{CONSUMER_GROUP}")

    # -- main loop ------------------------------------------------------------

    async def run(self) -> None:
        """Priority-ordered consumption loop.

        Drains p0 completely before touching p1, and p1 before p2.
        On each cycle, also reclaims idle messages from crashed consumers.
        """
        LOG.info("Consumption loop starting")
        while self._running:
            try:
                processed_any = False
                for stream in PRIORITY_STREAMS:
                    count = await self._consume_stream(stream)
                    if count > 0:
                        processed_any = True
                        break  # Go back to p0 after processing any batch.

                # Reclaim orphaned messages from crashed consumers.
                for stream in PRIORITY_STREAMS:
                    await self._reclaim_idle(stream)

                if not processed_any:
                    # Nothing in any queue â€” block-wait on all streams.
                    await self._block_read()

            except (RedisConnectionError, RedisTimeoutError) as exc:
                LOG.error(f"Redis connection lost: {exc} â€” reconnecting in 5s")
                await asyncio.sleep(5)
                try:
                    await self._client.ping()
                except Exception:
                    pass  # Will retry on next loop iteration.
            except asyncio.CancelledError:
                LOG.info("Consumption loop cancelled")
                break
            except Exception as exc:
                self._errors += 1
                LOG.exception(f"Unexpected error in consumption loop: {exc}")
                await asyncio.sleep(2)

    async def _consume_stream(self, stream: str) -> int:
        """Read and process up to BATCH_SIZE messages from one stream."""
        try:
            messages = await self._client.xreadgroup(
                groupname=CONSUMER_GROUP,
                consumername=CONSUMER_NAME,
                streams={stream: ">"},
                count=BATCH_SIZE,
                # No block param = non-blocking. block=0 means block FOREVER in Redis.
            )
        except ResponseError as exc:
            if "NOGROUP" in str(exc):
                await self._ensure_consumer_groups()
                return 0
            raise

        if not messages:
            return 0

        count = 0
        for stream_name, entries in messages:
            for msg_id, fields in entries:
                await self._process_message(stream, msg_id, fields)
                count += 1
        return count

    async def _block_read(self) -> None:
        """Block on all streams when all queues are empty."""
        streams = {s: ">" for s in PRIORITY_STREAMS}
        try:
            messages = await self._client.xreadgroup(
                groupname=CONSUMER_GROUP,
                consumername=CONSUMER_NAME,
                streams=streams,
                count=BATCH_SIZE,
                block=BLOCK_MS,
            )
            if messages:
                for stream_name, entries in messages:
                    stream_str = stream_name.decode() if isinstance(stream_name, bytes) else stream_name
                    for msg_id, fields in entries:
                        await self._process_message(stream_str, msg_id, fields)
        except ResponseError as exc:
            if "NOGROUP" in str(exc):
                await self._ensure_consumer_groups()

    async def _reclaim_idle(self, stream: str) -> None:
        """Pick up messages abandoned by crashed consumers (idle > CLAIM_IDLE_MS)."""
        try:
            result = await self._client.xautoclaim(
                name=stream,
                groupname=CONSUMER_GROUP,
                consumername=CONSUMER_NAME,
                min_idle_time=CLAIM_IDLE_MS,
                start_id="0-0",
                count=BATCH_SIZE,
            )
            if result and len(result) >= 2:
                claimed = result[1]
                for msg_id, fields in claimed:
                    if fields:
                        LOG.info(f"Reclaimed idle message: {stream}/{msg_id.decode() if isinstance(msg_id, bytes) else msg_id}")
                        await self._process_message(stream, msg_id, fields)
        except (ResponseError, RedisError) as exc:
            LOG.debug(f"XAUTOCLAIM not available or failed: {exc}")

    # -- message processing ---------------------------------------------------

    async def _process_message(
        self, stream: str, msg_id: bytes | str, fields: dict[bytes, bytes] | dict[str, str],
    ) -> None:
        """Process a single message: deserialize, check AWS, score, verdict, ACK."""
        msg_id_str = msg_id.decode() if isinstance(msg_id, bytes) else msg_id
        started = time.monotonic()

        try:
            # Decode fields.
            decoded: dict[str, str] = {}
            for k, v in fields.items():
                key = k.decode() if isinstance(k, bytes) else k
                val = v.decode() if isinstance(v, bytes) else v
                decoded[key] = val

            event_id = decoded.get("event_id", "unknown")
            trace_id = decoded.get("trace_id", "unknown")
            severity = decoded.get("severity", "unknown")
            partition = decoded.get("partition", "unknown")
            attempt_str = decoded.get("attempt", "1")

            LOG.info(
                f"Processing: event_id={event_id} severity={severity} "
                f"partition={partition} stream={stream} msg_id={msg_id_str}"
            )

            # Parse the full envelope from the 'payload' field.
            raw_payload = decoded.get("payload")
            if not raw_payload:
                LOG.error(f"Message {msg_id_str} has no 'payload' field â€” sending to DLQ")
                await self._dead_letter(stream, msg_id, msg_id_str, decoded, "missing payload field")
                return

            envelope = json.loads(raw_payload)
            inner_payload = envelope.get("payload", envelope)

            resource = inner_payload.get("resource", {})
            resource_type = resource.get("resource_type", "unknown")
            resource_id = resource.get("resource_id", "unknown")

            # Check with AWS (or simulate).
            aws_start = time.monotonic()
            aws_result = await self._scanner.check_finding(resource_type, resource_id)
            aws_ms = int((time.monotonic() - aws_start) * 1000)

            # Build verdict.
            elapsed_ms = int((time.monotonic() - started) * 1000)
            verdict = build_verdict(event_id, trace_id, inner_payload, aws_result, elapsed_ms)

            # Write verdict to the verdict stream.
            verdict_stream = f"{VERDICT_PREFIX}.{partition}"
            await self._client.xadd(
                name=verdict_stream,
                fields={
                    b"event_id": event_id.encode(),
                    b"trace_id": trace_id.encode(),
                    b"decision": verdict["decision"].encode(),
                    b"risk_score": str(verdict["risk_score"]).encode(),
                    b"confidence": str(verdict["confidence"]).encode(),
                    b"verdict": json.dumps(verdict).encode(),
                },
                maxlen=500_000,
                approximate=True,
            )

            # ACK â€” message is done.
            await self._client.xack(stream, CONSUMER_GROUP, msg_id)
            self._processed += 1

            elapsed_ms = int((time.monotonic() - started) * 1000)
            LOG.info(
                f"Verdict: event_id={event_id} decision={verdict['decision']} "
                f"risk_score={verdict['risk_score']} confidence={verdict['confidence']} "
                f"finding_live={aws_result.get('finding_live')} aws_ms={aws_ms}ms "
                f"total_ms={elapsed_ms}ms stream={verdict_stream}"
            )

        except json.JSONDecodeError as exc:
            LOG.error(f"Malformed JSON in message {msg_id_str}: {exc}")
            await self._dead_letter(stream, msg_id, msg_id_str, {}, f"json decode error: {exc}")
        except Exception as exc:
            self._errors += 1
            LOG.exception(f"Failed to process {msg_id_str}: {exc}")
            # Don't ACK â€” the message stays in the PEL and will be retried or
            # reclaimed after CLAIM_IDLE_MS.

    async def _dead_letter(
        self, stream: str, msg_id: bytes | str, msg_id_str: str,
        fields: dict[str, str], reason: str,
    ) -> None:
        """Move a poison message to the dead-letter stream and ACK the original."""
        partition = stream.rsplit(".", 1)[-1] if "." in stream else "unknown"
        dlq_stream = f"{DLQ_PREFIX}.{partition}"
        try:
            await self._client.xadd(
                name=dlq_stream,
                fields={
                    b"original_stream": stream.encode(),
                    b"original_msg_id": msg_id_str.encode(),
                    b"reason": reason.encode(),
                    b"event_id": fields.get("event_id", "unknown").encode(),
                    b"dead_lettered_at": datetime.now(UTC).isoformat().encode(),
                },
                maxlen=100_000,
                approximate=True,
            )
            await self._client.xack(stream, CONSUMER_GROUP, msg_id)
            LOG.warning(f"Dead-lettered: {msg_id_str} -> {dlq_stream} reason={reason}")
        except RedisError as exc:
            LOG.error(f"Failed to dead-letter {msg_id_str}: {exc}")

    # -- status ---------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        return {
            "service": SERVICE_NAME,
            "consumer": CONSUMER_NAME,
            "group": CONSUMER_GROUP,
            "processed": self._processed,
            "errors": self._errors,
            "running": self._running,
            "aws_enabled": AWS_ENABLED,
        }


# ---------------------------------------------------------------------------
# Health check server (simple TCP for container healthcheck)
# ---------------------------------------------------------------------------


async def health_server(worker: AuditorWorker) -> None:
    """Minimal HTTP health endpoint on HEALTH_PORT for Docker healthcheck."""
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.read(1024)
            status = worker.status()
            body = json.dumps(status).encode()
            response = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n"
                b"Connection: close\r\n\r\n" + body
            )
            writer.write(response)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle, "0.0.0.0", HEALTH_PORT)
    LOG.info(f"Health endpoint listening on :{HEALTH_PORT}")
    async with server:
        await server.serve_forever()


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------


async def main() -> None:
    worker = AuditorWorker()
    await worker.start()

    loop = asyncio.get_event_loop()
    stop_event = asyncio.Event()

    def handle_signal(sig: int) -> None:
        LOG.info(f"Received signal {sig} â€” shutting down")
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, handle_signal, sig)

    health_task = asyncio.create_task(health_server(worker))
    worker_task = asyncio.create_task(worker.run())

    await stop_event.wait()
    worker_task.cancel()
    health_task.cancel()
    await worker.stop()


if __name__ == "__main__":
    LOG.info(f"Starting {SERVICE_NAME} consumer={CONSUMER_NAME}")
    asyncio.run(main())
