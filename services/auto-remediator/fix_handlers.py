"""theJkxguard engine — Auto Remediator (Phase 3).

Reads verdicts from the verdict streams. For findings marked as remediate
(or approved by a human via the dashboard), executes the actual fix on AWS.

Safety controls:
  - Production requires explicit human approval via the dashboard API
  - Non-production can auto-fix if the verdict says remediate
  - Every action is logged with a before/after snapshot
  - Propose-only mode (default) shows what would happen without doing it
  - All actions are single-resource scoped (no account-wide changes)

Supported remediation handlers:
  - aws_s3.block_public_access  — enables PublicAccessBlock on a bucket
  - aws_s3.remove_public_acl    — removes AllUsers/AuthenticatedUsers grants
  - aws_ec2.revoke_dangerous_ingress — removes 0.0.0.0/0 rules on dangerous ports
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
from datetime import UTC, datetime
from typing import Any, Final

import redis.asyncio as aioredis
from redis.exceptions import RedisError, ResponseError

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SERVICE_NAME: Final[str] = os.getenv("JKX_SERVICE_NAME", "jkx-remediator")
REDIS_URL: Final[str] = os.getenv("JKX_REDIS_URL", "redis://jkx-redis:6379/0")
LOG_LEVEL: Final[str] = os.getenv("JKX_LOG_LEVEL", "INFO")
VERDICT_PREFIX: Final[str] = os.getenv("JKX_VERDICT_PREFIX", "jkx.verdicts")
CONSUMER_GROUP: Final[str] = "jkx-remediators"
CONSUMER_NAME: Final[str] = os.getenv("JKX_CONSUMER_NAME", f"remediator-{socket.gethostname()}")
HEALTH_PORT: Final[int] = int(os.getenv("JKX_HEALTH_PORT", "8085"))
AWS_ENABLED: Final[bool] = os.getenv("JKX_AWS_ENABLED", "false").lower() == "true"
AWS_REGION: Final[str] = os.getenv("AWS_DEFAULT_REGION", "us-east-2")
DRY_RUN: Final[bool] = os.getenv("JKX_DRY_RUN", "true").lower() == "true"
AUTO_FIX_NON_PROD: Final[bool] = os.getenv("JKX_AUTO_FIX_NON_PROD", "true").lower() == "true"

# Redis keys for the approval queue
APPROVAL_QUEUE: Final[str] = "jkx:approvals:pending"
APPROVAL_DONE: Final[str] = "jkx:approvals:done"
REMEDIATION_LOG: Final[str] = "jkx.remediations"

logging.basicConfig(
    stream=sys.stdout,
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format='{"ts":"%(asctime)s","level":"%(levelname)s","service":"' + SERVICE_NAME + '","msg":"%(message)s"}',
    datefmt="%Y-%m-%dT%H:%M:%S",
)
LOG: Final[logging.Logger] = logging.getLogger(SERVICE_NAME)


# ---------------------------------------------------------------------------
# AWS Remediation Handlers (write operations)
# ---------------------------------------------------------------------------


class AWSRemediator:
    """Executes remediation actions on AWS resources.

    Requires a policy with specific write permissions:
      - s3:PutBucketPublicAccessBlock
      - s3:PutBucketAcl
      - ec2:RevokeSecurityGroupIngress

    These are the ONLY write actions the remediator ever calls.
    """

    def __init__(self, enabled: bool, region: str, dry_run: bool) -> None:
        self._enabled = enabled
        self._region = region
        self._dry_run = dry_run
        self._s3 = None
        self._ec2 = None

    async def connect(self) -> None:
        if not self._enabled:
            LOG.info("AWS remediation DISABLED — using simulated mode")
            return
        try:
            import boto3
            session = boto3.Session(region_name=self._region)
            self._s3 = session.client("s3")
            self._ec2 = session.client("ec2")
            sts = session.client("sts")
            identity = sts.get_caller_identity()
            mode = "DRY RUN" if self._dry_run else "LIVE"
            LOG.info(f"AWS connected ({mode}): account={identity['Account']} region={self._region}")
        except Exception as exc:
            LOG.error(f"AWS connection failed: {exc} — falling back to simulated mode")
            self._enabled = False

    async def execute(self, handler: str, target_urn: str, resource_id: str,
                      parameters: dict[str, Any]) -> dict[str, Any]:
        """Route to the correct handler and execute the fix."""
        handler_map = {
            "aws_s3.block_public_access": self._fix_s3_public_access,
            "aws_s3.remove_public_acl": self._fix_s3_public_acl,
            "aws_ec2.revoke_dangerous_ingress": self._fix_ec2_open_ingress,
        }

        func = handler_map.get(handler)
        if func is None:
            return {
                "status": "skipped",
                "reason": f"No implementation for handler '{handler}'",
                "handler": handler,
                "target": target_urn,
                "timestamp": datetime.now(UTC).isoformat(),
            }

        if not self._enabled:
            return self._simulate(handler, target_urn, resource_id)

        if self._dry_run:
            return self._dry_run_result(handler, target_urn, resource_id)

        loop = asyncio.get_event_loop()
        try:
            result = await loop.run_in_executor(None, lambda: func(resource_id, parameters))
            return result
        except Exception as exc:
            LOG.error(f"Remediation failed: handler={handler} target={target_urn} error={exc}")
            return {
                "status": "failed",
                "handler": handler,
                "target": target_urn,
                "error": str(exc),
                "timestamp": datetime.now(UTC).isoformat(),
            }

    # -- S3 handlers --------------------------------------------------------

    def _fix_s3_public_access(self, bucket_name: str, params: dict) -> dict[str, Any]:
        """Enable PublicAccessBlock on a bucket — blocks all public access."""
        # Capture before state
        try:
            before = self._s3.get_public_access_block(Bucket=bucket_name)
            before_config = before.get("PublicAccessBlockConfiguration", {})
        except Exception:
            before_config = {"status": "not_configured"}

        # Apply fix
        self._s3.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        )

        LOG.info(f"REMEDIATED: S3 PublicAccessBlock enabled on '{bucket_name}'")
        return {
            "status": "success",
            "handler": "aws_s3.block_public_access",
            "target": f"arn:aws:s3:::{bucket_name}",
            "resource_id": bucket_name,
            "action_taken": "Enabled PublicAccessBlock (all four settings set to True)",
            "before": before_config,
            "after": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
            "reversible": True,
            "rollback_instruction": "Set all PublicAccessBlock settings to False",
            "timestamp": datetime.now(UTC).isoformat(),
        }

    def _fix_s3_public_acl(self, bucket_name: str, params: dict) -> dict[str, Any]:
        """Remove public grants from bucket ACL."""
        acl = self._s3.get_bucket_acl(Bucket=bucket_name)
        owner = acl["Owner"]
        original_grants = acl.get("Grants", [])

        public_uris = {
            "http://acs.amazonaws.com/groups/global/AllUsers",
            "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
        }

        cleaned_grants = [
            g for g in original_grants
            if g.get("Grantee", {}).get("URI", "") not in public_uris
        ]

        removed_count = len(original_grants) - len(cleaned_grants)

        if removed_count > 0:
            self._s3.put_bucket_acl(
                Bucket=bucket_name,
                AccessControlPolicy={
                    "Owner": owner,
                    "Grants": cleaned_grants,
                }
            )

        LOG.info(f"REMEDIATED: Removed {removed_count} public ACL grants from '{bucket_name}'")
        return {
            "status": "success",
            "handler": "aws_s3.remove_public_acl",
            "target": f"arn:aws:s3:::{bucket_name}",
            "resource_id": bucket_name,
            "action_taken": f"Removed {removed_count} public grants from bucket ACL",
            "grants_removed": removed_count,
            "before": {"grant_count": len(original_grants)},
            "after": {"grant_count": len(cleaned_grants)},
            "reversible": False,
            "rollback_instruction": "Re-add public grants manually (not recommended)",
            "timestamp": datetime.now(UTC).isoformat(),
        }

    # -- EC2 handlers -------------------------------------------------------

    def _fix_ec2_open_ingress(self, sg_id: str, params: dict) -> dict[str, Any]:
        """Revoke 0.0.0.0/0 ingress rules on dangerous ports."""
        dangerous_ports = {22, 3389, 3306, 5432, 6379, 27017, 9200, 8080, 8443}

        resp = self._ec2.describe_security_groups(GroupIds=[sg_id])
        sg = resp["SecurityGroups"][0] if resp["SecurityGroups"] else None
        if not sg:
            return {"status": "failed", "error": f"Security group {sg_id} not found"}

        rules_to_revoke = []
        for rule in sg.get("IpPermissions", []):
            from_port = rule.get("FromPort", 0)
            to_port = rule.get("ToPort", 65535)
            protocol = rule.get("IpProtocol", "-1")

            dangerous_ranges = [
                r for r in rule.get("IpRanges", [])
                if r.get("CidrIp") == "0.0.0.0/0"
            ]

            if not dangerous_ranges:
                continue

            is_all_traffic = protocol == "-1"
            hits_dangerous = any(from_port <= p <= to_port for p in dangerous_ports)

            if is_all_traffic or hits_dangerous:
                revoke_rule = {
                    "IpProtocol": protocol,
                    "IpRanges": dangerous_ranges,
                }
                if protocol != "-1":
                    revoke_rule["FromPort"] = from_port
                    revoke_rule["ToPort"] = to_port
                rules_to_revoke.append(revoke_rule)

        if not rules_to_revoke:
            return {
                "status": "success",
                "handler": "aws_ec2.revoke_dangerous_ingress",
                "target": sg_id,
                "action_taken": "No dangerous 0.0.0.0/0 rules found to revoke",
                "rules_revoked": 0,
                "timestamp": datetime.now(UTC).isoformat(),
            }

        self._ec2.revoke_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=rules_to_revoke,
        )

        LOG.info(f"REMEDIATED: Revoked {len(rules_to_revoke)} dangerous ingress rules from '{sg_id}'")
        return {
            "status": "success",
            "handler": "aws_ec2.revoke_dangerous_ingress",
            "target": sg_id,
            "resource_id": sg_id,
            "action_taken": f"Revoked {len(rules_to_revoke)} ingress rules allowing 0.0.0.0/0 on dangerous ports",
            "rules_revoked": len(rules_to_revoke),
            "before": {"dangerous_rules": len(rules_to_revoke)},
            "after": {"dangerous_rules": 0},
            "reversible": True,
            "rollback_instruction": f"Re-add the revoked ingress rules to {sg_id}",
            "timestamp": datetime.now(UTC).isoformat(),
        }

    # -- Simulation / Dry-run -----------------------------------------------

    def _simulate(self, handler: str, target: str, resource_id: str) -> dict[str, Any]:
        return {
            "status": "simulated",
            "handler": handler,
            "target": target,
            "resource_id": resource_id,
            "action_taken": f"[SIMULATED] Would execute {handler} on {resource_id}",
            "note": "Set JKX_AWS_ENABLED=true and JKX_DRY_RUN=false for real remediation",
            "timestamp": datetime.now(UTC).isoformat(),
        }

    def _dry_run_result(self, handler: str, target: str, resource_id: str) -> dict[str, Any]:
        actions = {
            "aws_s3.block_public_access": f"Would enable PublicAccessBlock on bucket '{resource_id}'",
            "aws_s3.remove_public_acl": f"Would remove public ACL grants from bucket '{resource_id}'",
            "aws_ec2.revoke_dangerous_ingress": f"Would revoke 0.0.0.0/0 ingress rules from security group '{resource_id}'",
        }
        return {
            "status": "dry_run",
            "handler": handler,
            "target": target,
            "resource_id": resource_id,
            "action_taken": actions.get(handler, f"Would execute {handler} on {resource_id}"),
            "note": "Set JKX_DRY_RUN=false to execute for real",
            "timestamp": datetime.now(UTC).isoformat(),
        }


# ---------------------------------------------------------------------------
# Remediation Worker
# ---------------------------------------------------------------------------


class RemediationWorker:
    """Reads verdicts and executes approved remediation actions."""

    def __init__(self) -> None:
        self._client: aioredis.Redis | None = None
        self._remediator = AWSRemediator(enabled=AWS_ENABLED, region=AWS_REGION, dry_run=DRY_RUN)
        self._running = False
        self._executed = 0
        self._skipped = 0
        self._failed = 0

    async def start(self) -> None:
        self._client = aioredis.from_url(
            REDIS_URL, decode_responses=False, socket_timeout=30.0,
            socket_connect_timeout=5.0, retry_on_timeout=True,
        )
        await self._client.ping()

        # Create consumer groups on verdict streams
        for p in ["p0", "p1", "p2"]:
            try:
                await self._client.xgroup_create(
                    name=f"{VERDICT_PREFIX}.{p}",
                    groupname=CONSUMER_GROUP, id="0", mkstream=True,
                )
            except ResponseError as exc:
                if "BUSYGROUP" not in str(exc):
                    raise

        # Create remediation log stream
        try:
            await self._client.xgroup_create(
                name=REMEDIATION_LOG, groupname=CONSUMER_GROUP,
                id="0", mkstream=True,
            )
        except ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

        await self._remediator.connect()
        self._running = True
        mode = "DRY RUN" if DRY_RUN else ("LIVE" if AWS_ENABLED else "SIMULATED")
        LOG.info(
            f"Remediator ready: mode={mode} auto_fix_non_prod={AUTO_FIX_NON_PROD} "
            f"consumer={CONSUMER_NAME}"
        )

    async def stop(self) -> None:
        self._running = False
        if self._client:
            await self._client.aclose()
        LOG.info(f"Remediator stopped: executed={self._executed} skipped={self._skipped} failed={self._failed}")

    async def run(self) -> None:
        """Main loop: read verdicts, check approval, execute fixes."""
        streams = {f"{VERDICT_PREFIX}.{p}": ">" for p in ["p0", "p1", "p2"]}

        while self._running:
            try:
                # Check for approved actions from the dashboard
                await self._process_approvals()

                # Read new verdicts
                messages = await self._client.xreadgroup(
                    groupname=CONSUMER_GROUP,
                    consumername=CONSUMER_NAME,
                    streams=streams,
                    count=10,
                    block=5000,
                )
                if messages:
                    for stream_name, entries in messages:
                        for msg_id, fields in entries:
                            stream_str = stream_name.decode() if isinstance(stream_name, bytes) else stream_name
                            await self._handle_verdict(stream_str, msg_id, fields)

            except asyncio.CancelledError:
                break
            except Exception as exc:
                LOG.error(f"Remediation loop error: {exc}")
                await asyncio.sleep(5)

    async def _handle_verdict(self, stream: str, msg_id: bytes, fields: dict) -> None:
        """Process a verdict and decide whether to auto-remediate or queue for approval."""
        decoded = {
            (k.decode() if isinstance(k, bytes) else k): (v.decode() if isinstance(v, bytes) else v)
            for k, v in fields.items()
        }

        decision = decoded.get("decision", "unknown")
        event_id = decoded.get("event_id", "unknown")

        # Parse the full verdict
        verdict_raw = decoded.get("verdict")
        if not verdict_raw:
            await self._client.xack(stream, CONSUMER_GROUP, msg_id)
            self._skipped += 1
            return

        try:
            verdict = json.loads(verdict_raw)
        except json.JSONDecodeError:
            await self._client.xack(stream, CONSUMER_GROUP, msg_id)
            self._skipped += 1
            return

        actions = verdict.get("actions", [])
        if not actions:
            await self._client.xack(stream, CONSUMER_GROUP, msg_id)
            self._skipped += 1
            return

        action = actions[0]
        handler = action.get("handler", "noop.log_only")
        target_urn = action.get("target_urn", "unknown")
        resource_id = target_urn.split("/")[-1] if "/" in target_urn else target_urn.split(":::")[-1] if ":::" in target_urn else target_urn
        params = action.get("parameters", {})
        environment = params.get("environment", "unknown")
        requires_approval = action.get("requires_human_approval", False)

        # Skip noop handlers
        if handler == "noop.log_only" or handler == "generic.propose_fix":
            await self._client.xack(stream, CONSUMER_GROUP, msg_id)
            self._skipped += 1
            return

        # Decision logic
        if decision == "remediate" and not requires_approval:
            if environment == "production":
                # Production always needs approval
                await self._queue_for_approval(event_id, verdict, action)
                LOG.info(f"Queued for approval: event={event_id} handler={handler} target={resource_id} (production)")
            elif AUTO_FIX_NON_PROD:
                # Non-production: auto-fix
                result = await self._execute_fix(event_id, verdict, action)
                LOG.info(f"Auto-fixed: event={event_id} handler={handler} status={result['status']}")
            else:
                await self._queue_for_approval(event_id, verdict, action)
                LOG.info(f"Queued for approval: event={event_id} handler={handler}")
        elif decision in ("escalate_human", "quarantine"):
            # Always queue for human review
            await self._queue_for_approval(event_id, verdict, action)
            LOG.info(f"Queued for approval: event={event_id} decision={decision} handler={handler}")
        else:
            self._skipped += 1

        await self._client.xack(stream, CONSUMER_GROUP, msg_id)

    async def _execute_fix(self, event_id: str, verdict: dict, action: dict) -> dict[str, Any]:
        """Execute a remediation action."""
        handler = action.get("handler", "unknown")
        target_urn = action.get("target_urn", "unknown")
        resource_id = target_urn.split("/")[-1] if "/" in target_urn else target_urn.split(":::")[-1] if ":::" in target_urn else target_urn
        params = action.get("parameters", {})

        result = await self._remediator.execute(handler, target_urn, resource_id, params)

        # Log the remediation
        log_entry = {
            "event_id": event_id,
            "handler": handler,
            "target": target_urn,
            "resource_id": resource_id,
            "status": result.get("status", "unknown"),
            "action_taken": result.get("action_taken", ""),
            "risk_score": str(verdict.get("risk_score", 0)),
            "decision": verdict.get("decision", "unknown"),
            "executed_at": datetime.now(UTC).isoformat(),
            "executed_by": CONSUMER_NAME,
            "dry_run": str(DRY_RUN),
            "result": json.dumps(result),
        }

        try:
            await self._client.xadd(
                REMEDIATION_LOG,
                {k.encode(): v.encode() for k, v in log_entry.items()},
                maxlen=100_000,
                approximate=True,
            )
        except RedisError as exc:
            LOG.error(f"Failed to log remediation: {exc}")

        if result["status"] in ("success", "simulated", "dry_run"):
            self._executed += 1
        else:
            self._failed += 1

        return result

    async def _queue_for_approval(self, event_id: str, verdict: dict, action: dict) -> None:
        """Add an action to the approval queue for human review via dashboard."""
        approval = {
            "approval_id": str(uuid.uuid4()),
            "event_id": event_id,
            "handler": action.get("handler", "unknown"),
            "target_urn": action.get("target_urn", "unknown"),
            "resource_id": action.get("target_urn", "").split("/")[-1] if "/" in action.get("target_urn", "") else action.get("target_urn", "").split(":::")[-1] if ":::" in action.get("target_urn", "") else action.get("target_urn", ""),
            "risk_score": str(verdict.get("risk_score", 0)),
            "decision": verdict.get("decision", "unknown"),
            "severity": action.get("parameters", {}).get("severity", "unknown"),
            "environment": action.get("parameters", {}).get("environment", "unknown"),
            "queued_at": datetime.now(UTC).isoformat(),
            "status": "pending",
            "verdict_json": json.dumps(verdict),
            "action_json": json.dumps(action),
        }
        try:
            await self._client.hset(
                f"{APPROVAL_QUEUE}:{approval['approval_id']}",
                mapping={k: v for k, v in approval.items()},
            )
            await self._client.sadd(APPROVAL_QUEUE, approval["approval_id"])
            LOG.info(f"Approval queued: id={approval['approval_id']} event={event_id}")
        except RedisError as exc:
            LOG.error(f"Failed to queue approval: {exc}")

    async def _process_approvals(self) -> None:
        """Check for approved actions from the dashboard."""
        try:
            approved_ids = await self._client.smembers(APPROVAL_DONE)
            if not approved_ids:
                return

            for aid_bytes in approved_ids:
                aid = aid_bytes.decode() if isinstance(aid_bytes, bytes) else aid_bytes
                key = f"{APPROVAL_QUEUE}:{aid}"
                data = await self._client.hgetall(key)
                if not data:
                    await self._client.srem(APPROVAL_DONE, aid)
                    continue

                decoded = {
                    (k.decode() if isinstance(k, bytes) else k): (v.decode() if isinstance(v, bytes) else v)
                    for k, v in data.items()
                }

                if decoded.get("status") != "approved":
                    continue

                verdict = json.loads(decoded.get("verdict_json", "{}"))
                action = json.loads(decoded.get("action_json", "{}"))
                event_id = decoded.get("event_id", "unknown")

                LOG.info(f"Processing approved action: id={aid} event={event_id}")
                result = await self._execute_fix(event_id, verdict, action)

                # Update status
                await self._client.hset(key, "status", "executed" if result["status"] in ("success", "simulated", "dry_run") else "failed")
                await self._client.hset(key, "executed_at", datetime.now(UTC).isoformat())
                await self._client.hset(key, "result_json", json.dumps(result))
                await self._client.srem(APPROVAL_DONE, aid)
                await self._client.srem(APPROVAL_QUEUE, aid)

        except RedisError as exc:
            LOG.error(f"Error processing approvals: {exc}")

    def status(self) -> dict[str, Any]:
        return {
            "service": SERVICE_NAME,
            "consumer": CONSUMER_NAME,
            "executed": self._executed,
            "skipped": self._skipped,
            "failed": self._failed,
            "running": self._running,
            "aws_enabled": AWS_ENABLED,
            "dry_run": DRY_RUN,
            "mode": "dry_run" if DRY_RUN else ("live" if AWS_ENABLED else "simulated"),
        }


# ---------------------------------------------------------------------------
# Health endpoint
# ---------------------------------------------------------------------------


async def health_server(worker: RemediationWorker) -> None:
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


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------


async def main() -> None:
    worker = RemediationWorker()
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
