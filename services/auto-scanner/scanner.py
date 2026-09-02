"""theJkxguard engine â€” Auto Scanner.

Runs on a configurable schedule (default: every 5 minutes). Walks the AWS
account looking for security problems, then feeds each finding into the
gateway as a signed alert. The gateway validates, deduplicates, and queues
them like any other source.

When AWS is disabled (default for local dev), generates realistic simulated
findings so the full pipeline exercises end-to-end.

Supported checks (read-only, SecurityAudit policy):
  - S3: public bucket ACLs, missing PublicAccessBlock
  - EC2: security groups open to 0.0.0.0/0 on dangerous ports
  - IAM: users with no MFA enabled
  - IAM: access keys older than 90 days
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import random
import signal
import socket
import sys
import time
import urllib.request
import urllib.error
from datetime import UTC, datetime, timedelta
from typing import Any, Final

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SERVICE_NAME: Final[str] = os.getenv("JKX_SERVICE_NAME", "jkx-auto-scanner")
GATEWAY_URL: Final[str] = os.getenv("JKX_GATEWAY_URL", "http://jkx-gateway-api:8080")
HMAC_SECRET: Final[str] = os.getenv("JKX_WEBHOOK_HMAC_SECRET", "dev-local-hmac-secret-do-not-use-anywhere-else")
SCAN_INTERVAL_S: Final[int] = int(os.getenv("JKX_SCAN_INTERVAL_S", "300"))
LOG_LEVEL: Final[str] = os.getenv("JKX_LOG_LEVEL", "INFO")
AWS_ENABLED: Final[bool] = os.getenv("JKX_AWS_ENABLED", "false").lower() == "true"
AWS_REGION: Final[str] = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
AWS_ACCOUNT_ID: Final[str] = os.getenv("AWS_ACCOUNT_ID", "000000000000")
HEALTH_PORT: Final[int] = int(os.getenv("JKX_HEALTH_PORT", "8083"))

logging.basicConfig(
    stream=sys.stdout,
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format='{"ts":"%(asctime)s","level":"%(levelname)s","service":"' + SERVICE_NAME + '","msg":"%(message)s"}',
    datefmt="%Y-%m-%dT%H:%M:%S",
)
LOG: Final[logging.Logger] = logging.getLogger(SERVICE_NAME)

# ---------------------------------------------------------------------------
# Alert emitter (sends signed alerts to the gateway)
# ---------------------------------------------------------------------------


def emit_alert(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Sign and POST an alert to the gateway. Returns (status_code, response_body)."""
    url = f"{GATEWAY_URL}/v1/events/infrastructure-alert"
    body = json.dumps(payload).encode()
    ts = int(time.time())
    sig = hmac.new(HMAC_SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()

    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "X-Jkx-Signature": f"t={ts},v1={sig}",
    })
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            resp = json.loads(e.read().decode())
        except Exception:
            resp = {"error": str(e)}
        return e.code, resp
    except Exception as e:
        return 0, {"error": str(e)}


def build_alert(
    external_id: str,
    severity: str,
    resource_type: str,
    resource_id: str,
    resource_urn: str,
    rule_id: str,
    title: str,
    description: str,
    environment: str = "production",
    cvss_score: float | None = None,
    cwe_ids: list[str] | None = None,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a well-formed SecurityEventIngress payload."""
    return {
        "source": "container_scanner",
        "external_id": external_id,
        "detected_at": datetime.now(UTC).isoformat(),
        "environment": environment,
        "severity": severity,
        "requested_policy": "propose_only",
        "resource": {
            "provider": "aws",
            "account_id": AWS_ACCOUNT_ID,
            "region": AWS_REGION,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "resource_urn": resource_urn,
        },
        "findings": [{
            "rule_id": rule_id,
            "title": title,
            "description": description,
            "severity": severity,
            "cvss_score": cvss_score,
            "cwe_ids": cwe_ids or [],
            "evidence": evidence or {},
        }],
        "labels": {"scanner": "jkx-auto-scanner", "scan_time": datetime.now(UTC).isoformat()},
    }


# ---------------------------------------------------------------------------
# AWS Scanners (read-only)
# ---------------------------------------------------------------------------


class AWSAccountScanner:
    """Walks an AWS account and returns a list of alert payloads."""

    def __init__(self, enabled: bool, region: str, account_id: str) -> None:
        self._enabled = enabled
        self._region = region
        self._account_id = account_id
        self._s3 = None
        self._ec2 = None
        self._iam = None

    async def connect(self) -> None:
        if not self._enabled:
            LOG.info("AWS scanning DISABLED â€” will generate simulated findings")
            return
        try:
            import boto3
            session = boto3.Session(region_name=self._region)
            self._s3 = session.client("s3")
            self._ec2 = session.client("ec2")
            self._iam = session.client("iam")
            sts = session.client("sts")
            identity = sts.get_caller_identity()
            self._account_id = identity["Account"]
            LOG.info(f"AWS connected: account={self._account_id} region={self._region}")
        except Exception as exc:
            LOG.error(f"AWS connection failed: {exc} â€” using simulated findings")
            self._enabled = False

    async def scan(self) -> list[dict[str, Any]]:
        """Run all checks and return alert payloads."""
        if not self._enabled:
            return self._simulated_findings()

        findings: list[dict[str, Any]] = []
        loop = asyncio.get_event_loop()

        try:
            s3_findings = await loop.run_in_executor(None, self._scan_s3)
            findings.extend(s3_findings)
        except Exception as exc:
            LOG.error(f"S3 scan failed: {exc}")

        try:
            sg_findings = await loop.run_in_executor(None, self._scan_security_groups)
            findings.extend(sg_findings)
        except Exception as exc:
            LOG.error(f"SecurityGroup scan failed: {exc}")

        try:
            iam_findings = await loop.run_in_executor(None, self._scan_iam)
            findings.extend(iam_findings)
        except Exception as exc:
            LOG.error(f"IAM scan failed: {exc}")

        return findings

    # -- S3 -----------------------------------------------------------------

    def _scan_s3(self) -> list[dict[str, Any]]:
        alerts = []
        buckets = self._s3.list_buckets().get("Buckets", [])
        for bucket in buckets:
            name = bucket["Name"]
            try:
                acl = self._s3.get_bucket_acl(Bucket=name)
                public_grants = [
                    g for g in acl.get("Grants", [])
                    if g.get("Grantee", {}).get("URI", "") in (
                        "http://acs.amazonaws.com/groups/global/AllUsers",
                        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
                    )
                ]
                if public_grants:
                    alerts.append(build_alert(
                        external_id=f"s3-public-acl-{name}",
                        severity="critical",
                        resource_type="AWS::S3::Bucket",
                        resource_id=name,
                        resource_urn=f"arn:aws:s3:::{name}",
                        rule_id="S3.PUBLIC-ACL",
                        title=f"Bucket '{name}' has public ACL grants",
                        description=f"The bucket ACL grants access to {len(public_grants)} public groups.",
                        cvss_score=9.1,
                        cwe_ids=["CWE-284"],
                        evidence={"public_grant_count": len(public_grants)},
                    ))
            except Exception as exc:
                LOG.debug(f"Skipping bucket {name}: {exc}")

            try:
                pab = self._s3.get_public_access_block(Bucket=name)
                config = pab.get("PublicAccessBlockConfiguration", {})
                all_blocked = all(config.get(k, False) for k in ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"])
                if not all_blocked:
                    alerts.append(build_alert(
                        external_id=f"s3-public-block-disabled-{name}",
                        severity="medium",
                        resource_type="AWS::S3::Bucket",
                        resource_id=name,
                        resource_urn=f"arn:aws:s3:::{name}",
                        rule_id="S3.PUBLIC-BLOCK-DISABLED",
                        title=f"Bucket '{name}' has PublicAccessBlock disabled",
                        description="PublicAccessBlock is configured but one or more settings are disabled, leaving the bucket potentially exposed.",
                        cvss_score=5.0,
                        cwe_ids=["CWE-284"],
                        evidence=config,
                    ))
            except self._s3.exceptions.NoSuchPublicAccessBlockConfiguration:
                alerts.append(build_alert(
                    external_id=f"s3-no-public-block-{name}",
                    severity="medium",
                    resource_type="AWS::S3::Bucket",
                    resource_id=name,
                    resource_urn=f"arn:aws:s3:::{name}",
                    rule_id="S3.NO-PUBLIC-BLOCK",
                    title=f"Bucket '{name}' has no PublicAccessBlock",
                    description="PublicAccessBlock is not configured, leaving the bucket potentially exposed.",
                    cvss_score=5.0,
                    cwe_ids=["CWE-284"],
                ))
            except Exception:
                pass

        LOG.info(f"S3 scan complete: {len(buckets)} buckets, {len(alerts)} findings")
        return alerts

    # -- Security Groups ---------------------------------------------------

    def _scan_security_groups(self) -> list[dict[str, Any]]:
        alerts = []
        dangerous_ports = {22, 3389, 3306, 5432, 6379, 27017, 9200, 8080, 8443}
        paginator = self._ec2.get_paginator("describe_security_groups")

        for page in paginator.paginate():
            for sg in page.get("SecurityGroups", []):
                sg_id = sg["GroupId"]
                sg_name = sg.get("GroupName", "unnamed")

                for rule in sg.get("IpPermissions", []):
                    from_port = rule.get("FromPort", 0)
                    to_port = rule.get("ToPort", 65535)
                    protocol = rule.get("IpProtocol", "-1")

                    for ip_range in rule.get("IpRanges", []):
                        if ip_range.get("CidrIp") == "0.0.0.0/0":
                            is_all_traffic = protocol == "-1"
                            hits_dangerous = any(from_port <= p <= to_port for p in dangerous_ports) if not is_all_traffic else True

                            if is_all_traffic or hits_dangerous:
                                severity = "critical" if is_all_traffic or from_port == 22 or from_port == 3389 else "high"
                                alerts.append(build_alert(
                                    external_id=f"sg-open-{sg_id}-{from_port}-{to_port}",
                                    severity=severity,
                                    resource_type="AWS::EC2::SecurityGroup",
                                    resource_id=sg_id,
                                    resource_urn=f"arn:aws:ec2:{self._region}:{self._account_id}:security-group/{sg_id}",
                                    rule_id="EC2.SG-OPEN-INGRESS",
                                    title=f"Security group '{sg_name}' ({sg_id}) allows 0.0.0.0/0 on port {from_port}-{to_port}",
                                    description=f"Ingress rule allows unrestricted access from the internet on {'all ports' if is_all_traffic else f'ports {from_port}-{to_port}'}.",
                                    cvss_score=9.8 if is_all_traffic else 7.5,
                                    cwe_ids=["CWE-284"],
                                    evidence={"protocol": protocol, "from_port": from_port, "to_port": to_port, "cidr": "0.0.0.0/0"},
                                ))

        LOG.info(f"SecurityGroup scan complete: {len(alerts)} findings")
        return alerts

    # -- IAM ---------------------------------------------------------------

    def _scan_iam(self) -> list[dict[str, Any]]:
        alerts = []
        users = self._iam.list_users().get("Users", [])

        for user in users:
            username = user["UserName"]
            user_arn = user["Arn"]

            # Check MFA
            mfa_devices = self._iam.list_mfa_devices(UserName=username).get("MFADevices", [])
            if not mfa_devices:
                alerts.append(build_alert(
                    external_id=f"iam-no-mfa-{username}",
                    severity="high",
                    resource_type="AWS::IAM::User",
                    resource_id=username,
                    resource_urn=user_arn,
                    rule_id="IAM.NO-MFA",
                    title=f"IAM user '{username}' has no MFA enabled",
                    description="Multi-factor authentication is not enabled, increasing the risk of account compromise.",
                    cvss_score=7.0,
                    cwe_ids=["CWE-308"],
                ))

            # Check old access keys
            keys = self._iam.list_access_keys(UserName=username).get("AccessKeyMetadata", [])
            for key in keys:
                if key.get("Status") != "Active":
                    continue
                created = key.get("CreateDate")
                if created and (datetime.now(UTC) - created.replace(tzinfo=UTC)) > timedelta(days=90):
                    alerts.append(build_alert(
                        external_id=f"iam-old-key-{username}-{key['AccessKeyId'][:8]}",
                        severity="medium",
                        resource_type="AWS::IAM::AccessKey",
                        resource_id=key["AccessKeyId"],
                        resource_urn=user_arn,
                        rule_id="IAM.OLD-ACCESS-KEY",
                        title=f"IAM user '{username}' has an access key older than 90 days",
                        description=f"Access key {key['AccessKeyId'][:8]}... was created on {created.isoformat()} and should be rotated.",
                        cvss_score=5.5,
                        cwe_ids=["CWE-262"],
                        evidence={"key_id_prefix": key["AccessKeyId"][:8], "created": created.isoformat()},
                    ))

        LOG.info(f"IAM scan complete: {len(users)} users, {len(alerts)} findings")
        return alerts

    # -- Simulated findings ------------------------------------------------

    def _simulated_findings(self) -> list[dict[str, Any]]:
        """Generate realistic-looking findings for local dev testing."""
        scan_id = datetime.now(UTC).strftime("%Y%m%d%H%M")
        findings = [
            build_alert(
                external_id=f"sim-s3-public-{scan_id}",
                severity="critical",
                resource_type="AWS::S3::Bucket",
                resource_id="jkx-prod-data-exports",
                resource_urn="arn:aws:s3:::jkx-prod-data-exports",
                rule_id="S3.PUBLIC-ACL",
                title="Bucket 'jkx-prod-data-exports' has public ACL grants",
                description="The bucket ACL grants READ access to AllUsers, exposing production data exports.",
                cvss_score=9.1,
                cwe_ids=["CWE-284"],
                evidence={"grantee": "AllUsers", "permission": "READ"},
            ),
            build_alert(
                external_id=f"sim-sg-ssh-{scan_id}",
                severity="critical",
                resource_type="AWS::EC2::SecurityGroup",
                resource_id="sg-0a1b2c3d4e5f",
                resource_urn=f"arn:aws:ec2:{AWS_REGION}:{AWS_ACCOUNT_ID}:security-group/sg-0a1b2c3d4e5f",
                rule_id="EC2.SG-OPEN-INGRESS",
                title="Security group 'web-servers' allows SSH from 0.0.0.0/0",
                description="Port 22 is open to the entire internet, allowing brute-force SSH attacks.",
                cvss_score=9.8,
                cwe_ids=["CWE-284"],
                evidence={"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"},
            ),
            build_alert(
                external_id=f"sim-iam-mfa-{scan_id}",
                severity="high",
                resource_type="AWS::IAM::User",
                resource_id="developer-jane",
                resource_urn=f"arn:aws:iam::{AWS_ACCOUNT_ID}:user/developer-jane",
                rule_id="IAM.NO-MFA",
                title="IAM user 'developer-jane' has no MFA enabled",
                description="Multi-factor authentication is not enabled on this IAM user account.",
                cvss_score=7.0,
                cwe_ids=["CWE-308"],
            ),
            build_alert(
                external_id=f"sim-iam-key-{scan_id}",
                severity="medium",
                resource_type="AWS::IAM::AccessKey",
                resource_id="AKIA1234XXXX",
                resource_urn=f"arn:aws:iam::{AWS_ACCOUNT_ID}:user/svc-deploy",
                rule_id="IAM.OLD-ACCESS-KEY",
                title="IAM user 'svc-deploy' has an access key older than 90 days",
                description="Access key AKIA1234... was created 147 days ago and should be rotated.",
                cvss_score=5.5,
                cwe_ids=["CWE-262"],
                evidence={"key_age_days": 147},
            ),
            build_alert(
                external_id=f"sim-s3-noblock-{scan_id}",
                severity="medium",
                resource_type="AWS::S3::Bucket",
                resource_id="jkx-staging-logs",
                resource_urn="arn:aws:s3:::jkx-staging-logs",
                rule_id="S3.NO-PUBLIC-BLOCK",
                title="Bucket 'jkx-staging-logs' has no PublicAccessBlock",
                description="PublicAccessBlock is not configured on this staging bucket.",
                cvss_score=5.0,
                cwe_ids=["CWE-284"],
                environment="staging",
            ),
        ]
        LOG.info(f"Simulated scan: generated {len(findings)} findings")
        return findings


# ---------------------------------------------------------------------------
# Health endpoint
# ---------------------------------------------------------------------------

_scan_count = 0
_last_scan: str | None = None
_last_findings = 0


async def health_server() -> None:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.read(1024)
            body = json.dumps({
                "service": SERVICE_NAME,
                "status": "alive",
                "scans_completed": _scan_count,
                "last_scan": _last_scan,
                "last_findings": _last_findings,
                "aws_enabled": AWS_ENABLED,
                "scan_interval_s": SCAN_INTERVAL_S,
            }).encode()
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
    LOG.info(f"Health endpoint listening on :{HEALTH_PORT}")
    async with server:
        await server.serve_forever()


# ---------------------------------------------------------------------------
# Main scan loop
# ---------------------------------------------------------------------------


async def scan_loop() -> None:
    global _scan_count, _last_scan, _last_findings

    scanner = AWSAccountScanner(enabled=AWS_ENABLED, region=AWS_REGION, account_id=AWS_ACCOUNT_ID)
    await scanner.connect()

    # Run first scan immediately, then on schedule.
    while True:
        LOG.info(f"Starting scan #{_scan_count + 1}")
        try:
            findings = await scanner.scan()
            _last_findings = len(findings)
            _last_scan = datetime.now(UTC).isoformat()

            accepted = 0
            duplicates = 0
            errors = 0

            for alert in findings:
                status_code, response = emit_alert(alert)
                if status_code == 202:
                    accepted += 1
                    LOG.info(f"Accepted: {alert['findings'][0]['rule_id']} on {alert['resource']['resource_id']} -> {response.get('partition')}")
                elif status_code == 200 and response.get("status") == "duplicate":
                    duplicates += 1
                else:
                    errors += 1
                    LOG.warning(f"Rejected ({status_code}): {alert['findings'][0]['rule_id']} -> {response}")

            _scan_count += 1
            LOG.info(
                f"Scan #{_scan_count} complete: {len(findings)} findings, "
                f"{accepted} accepted, {duplicates} duplicates, {errors} errors"
            )

        except Exception as exc:
            LOG.exception(f"Scan failed: {exc}")

        LOG.info(f"Next scan in {SCAN_INTERVAL_S}s")
        await asyncio.sleep(SCAN_INTERVAL_S)


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------


async def main() -> None:
    loop = asyncio.get_event_loop()
    stop = asyncio.Event()

    def handle_sig(sig: int) -> None:
        LOG.info(f"Signal {sig} â€” stopping")
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, handle_sig, sig)

    health_task = asyncio.create_task(health_server())
    scan_task = asyncio.create_task(scan_loop())

    await stop.wait()
    scan_task.cancel()
    health_task.cancel()


if __name__ == "__main__":
    LOG.info(f"Starting {SERVICE_NAME}")
    asyncio.run(main())
