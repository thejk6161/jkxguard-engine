"""theJkxguard engine — Gateway API (intake plane).

Responsibilities
----------------
1. Terminate untrusted infrastructure-alert webhooks at the DMZ edge.
2. Authenticate each request with a replay-resistant HMAC-SHA256 envelope signature.
3. Enforce a distributed token-bucket rate limit (single-round-trip Lua, EVALSHA).
4. Validate the payload strictly (Pydantic v2, ``extra="forbid"``, closed enums).
5. Deduplicate via a deterministic UUIDv5 event identity + Redis ``SET NX`` guard.
6. Publish a canonical envelope onto a priority-partitioned Redis Stream and return
   ``202 Accepted`` with sub-millisecond p50 handler time.

The gateway never performs analysis, never touches a cloud SDK, and never holds
cloud credentials. It is a hardened, stateless, horizontally scalable shim.

Target runtime: Python 3.12+, uvicorn[standard] with uvloop + httptools.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import random
import socket
import sys
import time
import uuid
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any, AsyncIterator, Final, Literal

import orjson
import redis.asyncio as aioredis
from fastapi import Depends, FastAPI, Header, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import ORJSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram, generate_latest
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict
from redis.asyncio.connection import ConnectionPool
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import NoScriptError, RedisError, ResponseError
from redis.exceptions import TimeoutError as RedisTimeoutError

# --------------------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------------------

SCHEMA_VERSION: Final[str] = "1.0.0"
SERVICE_VERSION: Final[str] = os.getenv("JKX_BUILD_SHA", "0.1.0-phase1")
CONSUMER_GROUP: Final[str] = "jkx-auditors"

#: Deterministic namespace for cross-service idempotent event identity (UUIDv5).
JKX_EVENT_NAMESPACE: Final[uuid.UUID] = uuid.UUID("6f4d1c1e-2b3a-5c7d-8e9f-0a1b2c3d4e5f")

#: Distributed token bucket. Returns {allowed, remaining_tokens, retry_after_ms}.
TOKEN_BUCKET_LUA: Final[str] = """
local key       = KEYS[1]
local capacity  = tonumber(ARGV[1])
local refill    = tonumber(ARGV[2])
local now_ms    = tonumber(ARGV[3])
local cost      = tonumber(ARGV[4])

local state  = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(state[1])
local ts     = tonumber(state[2])

if tokens == nil or ts == nil then
  tokens = capacity
  ts = now_ms
end

local elapsed_ms = now_ms - ts
if elapsed_ms < 0 then elapsed_ms = 0 end
tokens = math.min(capacity, tokens + (elapsed_ms / 1000.0) * refill)

local allowed = 0
local retry_after_ms = 0
if tokens >= cost then
  tokens = tokens - cost
  allowed = 1
else
  retry_after_ms = math.ceil(((cost - tokens) / refill) * 1000)
end

redis.call('HSET', key, 'tokens', tokens, 'ts', now_ms)
redis.call('PEXPIRE', key, math.ceil((capacity / refill) * 1000) + 2000)
return {allowed, math.floor(tokens), retry_after_ms}
"""

# --------------------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------------------


class Settings(BaseSettings):
    """Immutable process configuration sourced from the environment (12-factor)."""

    model_config = SettingsConfigDict(
        env_prefix="JKX_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    service_name: str = "jkx-gateway-api"
    environment: Literal["local", "dev", "staging", "prod"] = "local"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    # --- Redis transport -------------------------------------------------------------
    redis_url: str = "redis://jkx-redis:6379/0"
    redis_password: SecretStr | None = None
    redis_max_connections: int = Field(default=128, ge=8, le=4096)
    redis_socket_timeout_s: float = Field(default=1.5, gt=0.0, le=30.0)
    redis_connect_timeout_s: float = Field(default=1.5, gt=0.0, le=30.0)
    redis_health_check_interval_s: int = Field(default=15, ge=0, le=300)

    # --- Stream topology -------------------------------------------------------------
    stream_prefix: str = "jkx.events"
    stream_maxlen: int = Field(default=1_000_000, ge=1_000)
    backpressure_threshold: int = Field(default=750_000, ge=100)
    backpressure_retry_after_s: int = Field(default=5, ge=1, le=300)

    # --- Delivery semantics ----------------------------------------------------------
    idempotency_ttl_s: int = Field(default=86_400, ge=60, le=604_800)
    publish_max_attempts: int = Field(default=3, ge=1, le=10)
    publish_backoff_base_ms: int = Field(default=25, ge=1, le=1_000)

    # --- Edge authentication ---------------------------------------------------------
    webhook_hmac_secret: SecretStr = SecretStr("change-me-in-secrets-manager")
    hmac_max_skew_s: int = Field(default=300, ge=30, le=3_600)
    require_signature: bool = True

    # --- Ingress guards --------------------------------------------------------------
    max_body_bytes: int = Field(default=524_288, ge=1_024, le=8_388_608)
    rate_limit_capacity: int = Field(default=500, ge=1)
    rate_limit_refill_per_s: float = Field(default=250.0, gt=0.0)

    @property
    def priority_streams(self) -> dict[str, str]:
        return {
            "p0": f"{self.stream_prefix}.p0",
            "p1": f"{self.stream_prefix}.p1",
            "p2": f"{self.stream_prefix}.p2",
        }


settings: Final[Settings] = Settings()

# --------------------------------------------------------------------------------------
# Structured logging (JSON lines, correlation-aware)
# --------------------------------------------------------------------------------------

_trace_id_ctx: ContextVar[str] = ContextVar("jkx_trace_id", default="-")


class JsonLogFormatter(logging.Formatter):
    """Emits single-line JSON records suitable for Fluent Bit / CloudWatch / Stackdriver."""

    _RESERVED: Final[frozenset[str]] = frozenset(
        {
            "args", "asctime", "created", "exc_info", "exc_text", "filename", "funcName",
            "levelname", "levelno", "lineno", "module", "msecs", "message", "msg", "name",
            "pathname", "process", "processName", "relativeCreated", "stack_info",
            "thread", "threadName", "taskName",
        }
    )

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "service": settings.service_name,
            "env": settings.environment,
            "version": SERVICE_VERSION,
            "host": socket.gethostname(),
            "trace_id": _trace_id_ctx.get(),
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in self._RESERVED and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return orjson.dumps(payload, default=str).decode("utf-8")


def _configure_logging() -> logging.Logger:
    handler = logging.StreamHandler(stream=sys.stdout)
    handler.setFormatter(JsonLogFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(settings.log_level)
    for noisy in ("uvicorn.access", "uvicorn.error", "asyncio"):
        logging.getLogger(noisy).handlers.clear()
        logging.getLogger(noisy).propagate = True
    return logging.getLogger(settings.service_name)


LOG: Final[logging.Logger] = _configure_logging()

# --------------------------------------------------------------------------------------
# Metrics
# --------------------------------------------------------------------------------------

REGISTRY: Final[CollectorRegistry] = CollectorRegistry()

REQUESTS_TOTAL = Counter(
    "jkx_gateway_requests_total", "HTTP requests by route and status class.",
    ["route", "method", "status"], registry=REGISTRY,
)
REQUEST_LATENCY = Histogram(
    "jkx_gateway_request_latency_seconds", "End-to-end handler latency.",
    ["route", "method"],
    buckets=(0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5),
    registry=REGISTRY,
)
EVENTS_PUBLISHED = Counter(
    "jkx_gateway_events_published_total", "Envelopes committed to Redis Streams.",
    ["stream", "severity", "source"], registry=REGISTRY,
)
EVENTS_REJECTED = Counter(
    "jkx_gateway_events_rejected_total", "Rejected ingress attempts.",
    ["reason"], registry=REGISTRY,
)
PUBLISH_LATENCY = Histogram(
    "jkx_gateway_publish_latency_seconds", "XADD round-trip latency.",
    ["stream"],
    buckets=(0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.5),
    registry=REGISTRY,
)
QUEUE_DEPTH = Gauge(
    "jkx_gateway_stream_depth", "Observed stream depth at publish time.",
    ["stream"], registry=REGISTRY,
)
REDIS_UP = Gauge("jkx_gateway_redis_up", "1 when the Redis data plane is reachable.", registry=REGISTRY)

# --------------------------------------------------------------------------------------
# Domain enums
# --------------------------------------------------------------------------------------


class CloudProvider(StrEnum):
    AWS = "aws"
    GCP = "gcp"
    AZURE = "azure"
    IBM = "ibm"
    ON_PREM = "on_prem"


class EventSource(StrEnum):
    GITHUB_WEBHOOK = "github_webhook"
    GITLAB_WEBHOOK = "gitlab_webhook"
    AWS_SECURITY_HUB = "aws_security_hub"
    AWS_GUARDDUTY = "aws_guardduty"
    GCP_SCC = "gcp_scc"
    IBM_SCC = "ibm_scc"
    TERRAFORM_PLAN = "terraform_plan"
    CONTAINER_SCANNER = "container_scanner"
    IAC_LINTER = "iac_linter"
    MANUAL_OPERATOR = "manual_operator"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class DeploymentEnvironment(StrEnum):
    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"
    SANDBOX = "sandbox"


class RemediationPolicy(StrEnum):
    AUTO_APPLY = "auto_apply"
    PROPOSE_ONLY = "propose_only"
    QUARANTINE = "quarantine"
    OBSERVE = "observe"


#: Severity -> stream partition. p0 is drained by the hot auditor pool.
_SEVERITY_PARTITION: Final[dict[Severity, str]] = {
    Severity.CRITICAL: "p0",
    Severity.HIGH: "p0",
    Severity.MEDIUM: "p1",
    Severity.LOW: "p2",
    Severity.INFORMATIONAL: "p2",
}

# --------------------------------------------------------------------------------------
# Constrained scalar types
# --------------------------------------------------------------------------------------

ExternalId = Annotated[str, StringConstraints(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9._:\-/]+$")]
AccountId = Annotated[str, StringConstraints(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._\-]+$")]
RegionStr = Annotated[str, StringConstraints(min_length=2, max_length=64, pattern=r"^[a-z0-9\-]+$")]
ResourceType = Annotated[str, StringConstraints(min_length=2, max_length=128, pattern=r"^[A-Za-z0-9:._\-/]+$")]
ResourceId = Annotated[str, StringConstraints(min_length=1, max_length=512)]
RuleId = Annotated[str, StringConstraints(min_length=2, max_length=128, pattern=r"^[A-Z0-9._\-]+$")]
ShortText = Annotated[str, StringConstraints(min_length=1, max_length=512)]
LongText = Annotated[str, StringConstraints(min_length=1, max_length=4096)]
LabelKey = Annotated[str, StringConstraints(min_length=1, max_length=63, pattern=r"^[a-z0-9]([a-z0-9._\-]*[a-z0-9])?$")]
LabelValue = Annotated[str, StringConstraints(max_length=256)]

# --------------------------------------------------------------------------------------
# Ingress contract (untrusted input)
# --------------------------------------------------------------------------------------


class StrictModel(BaseModel):
    """Base model: closed schema, immutable, whitespace-normalised."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
        validate_assignment=True,
        populate_by_name=True,
    )


class CloudResourceRef(StrictModel):
    """Canonical pointer to the asset under evaluation."""

    provider: CloudProvider
    account_id: AccountId = Field(description="AWS account id, GCP project id, or IBM account guid.")
    region: RegionStr = Field(default="global")
    resource_type: ResourceType = Field(description="e.g. 'AWS::S3::Bucket', 'gcp.compute.Firewall'.")
    resource_id: ResourceId
    resource_urn: str | None = Field(default=None, max_length=1024, description="ARN / fully-qualified GCP name / CRN.")

    @field_validator("resource_urn")
    @classmethod
    def _validate_urn(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.startswith(("arn:", "crn:", "//", "projects/", "/subscriptions/")):
            raise ValueError("resource_urn must be an ARN, IBM CRN, Azure scope, or GCP full resource name")
        return value


class SecurityFinding(StrictModel):
    """A single normalised control violation."""

    rule_id: RuleId
    title: ShortText
    description: LongText
    severity: Severity
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cwe_ids: list[Annotated[str, StringConstraints(pattern=r"^CWE-\d{1,4}$")]] = Field(default_factory=list, max_length=16)
    compliance_controls: list[ShortText] = Field(default_factory=list, max_length=32)
    remediation_hint: LongText | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)

    @field_validator("evidence")
    @classmethod
    def _bound_evidence(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(value) > 64:
            raise ValueError("evidence supports at most 64 keys; upload bulk artefacts to object storage")
        encoded = orjson.dumps(value, default=str)
        if len(encoded) > 65_536:
            raise ValueError("evidence exceeds the 64 KiB inline budget")
        return value


class SecurityEventIngress(StrictModel):
    """Wire contract accepted at ``POST /v1/events/infrastructure-alert``."""

    schema_version: Literal["1.0.0"] = SCHEMA_VERSION
    source: EventSource
    external_id: ExternalId = Field(description="Emitter-side delivery id; drives idempotent identity.")
    detected_at: datetime = Field(description="RFC3339 timestamp, timezone-aware.")
    environment: DeploymentEnvironment
    severity: Severity
    resource: CloudResourceRef
    findings: list[SecurityFinding] = Field(min_length=1, max_length=50)
    requested_policy: RemediationPolicy = RemediationPolicy.PROPOSE_ONLY
    correlation_hint: str | None = Field(default=None, max_length=128)
    labels: dict[LabelKey, LabelValue] = Field(default_factory=dict)

    @field_validator("detected_at")
    @classmethod
    def _enforce_tz_and_bounds(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("detected_at must be timezone-aware (RFC3339 with offset)")
        normalised = value.astimezone(UTC)
        now = datetime.now(tz=UTC)
        if normalised > now + timedelta(minutes=5):
            raise ValueError("detected_at is more than 5 minutes in the future; check emitter clock skew")
        if normalised < now - timedelta(days=30):
            raise ValueError("detected_at is older than the 30 day ingestion window")
        return normalised

    @field_validator("labels")
    @classmethod
    def _bound_labels(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 32:
            raise ValueError("at most 32 labels are permitted")
        return value

    @model_validator(mode="after")
    def _severity_must_dominate_findings(self) -> SecurityEventIngress:
        rank = {
            Severity.INFORMATIONAL: 0, Severity.LOW: 1, Severity.MEDIUM: 2,
            Severity.HIGH: 3, Severity.CRITICAL: 4,
        }
        worst = max(rank[f.severity] for f in self.findings)
        if rank[self.severity] < worst:
            raise ValueError("envelope severity must be >= the highest finding severity")
        return self

    @model_validator(mode="after")
    def _guard_production_auto_apply(self) -> SecurityEventIngress:
        if self.environment is DeploymentEnvironment.PRODUCTION and self.requested_policy is RemediationPolicy.AUTO_APPLY:
            if self.severity not in (Severity.CRITICAL, Severity.HIGH):
                raise ValueError("auto_apply in production is restricted to critical/high severity events")
        return self


# --------------------------------------------------------------------------------------
# Internal contract (trusted, published to the queue)
# --------------------------------------------------------------------------------------


class IngressProvenance(StrictModel):
    """Non-repudiable record of how the event entered the platform."""

    gateway_instance: str
    gateway_version: str
    received_at: datetime
    source_ip: str
    user_agent: str | None = None
    signature_fingerprint: str = Field(description="First 16 hex chars of the verified HMAC digest.")
    body_sha256: str = Field(min_length=64, max_length=64)


class RoutingDirective(StrictModel):
    """Queue placement + delivery policy consumed by the auditor pool."""

    stream: str
    partition: Literal["p0", "p1", "p2"]
    consumer_group: str = CONSUMER_GROUP
    max_attempts: int = Field(default=5, ge=1, le=20)
    visibility_timeout_ms: int = Field(default=30_000, ge=1_000)
    sla_deadline: datetime


class JkxEventEnvelope(StrictModel):
    """Canonical internal message: Gateway -> Redis Stream -> Cloud Auditor."""

    envelope_version: Literal["1.0.0"] = SCHEMA_VERSION
    event_id: uuid.UUID
    trace_id: str
    attempt: int = Field(default=1, ge=1)
    payload: SecurityEventIngress
    routing: RoutingDirective
    provenance: IngressProvenance


class EventAcceptedResponse(StrictModel):
    """``202`` intake receipt returned to the emitter."""

    event_id: uuid.UUID
    status: Literal["accepted", "duplicate"]
    stream: str
    partition: Literal["p0", "p1", "p2"]
    stream_offset: str | None
    trace_id: str
    received_at: datetime
    sla_deadline: datetime


class ErrorResponse(StrictModel):
    error: str
    detail: str
    trace_id: str
    hint: str | None = None


# --------------------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------------------


class GatewayError(Exception):
    """Base class carrying an HTTP contract."""

    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    error_code: str = "internal_error"

    def __init__(self, detail: str, *, hint: str | None = None, headers: dict[str, str] | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        self.hint = hint
        self.headers = headers or {}


class SignatureVerificationError(GatewayError):
    status_code = status.HTTP_401_UNAUTHORIZED
    error_code = "signature_invalid"


class PayloadTooLargeError(GatewayError):
    status_code = 413  # integer literal: the starlette constant was renamed across versions
    error_code = "payload_too_large"


class RateLimitedError(GatewayError):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    error_code = "rate_limited"


class BackpressureError(GatewayError):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    error_code = "queue_saturated"


class DataPlaneUnavailableError(GatewayError):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    error_code = "data_plane_unavailable"


# --------------------------------------------------------------------------------------
# Redis data-plane adapter
# --------------------------------------------------------------------------------------


class RedisEventBus:
    """Async publisher for the priority-partitioned Redis Stream topology."""

    def __init__(self, config: Settings) -> None:
        self._cfg = config
        self._pool: ConnectionPool | None = None
        self._client: aioredis.Redis | None = None
        self._bucket_sha: str | None = None

    # -- lifecycle --------------------------------------------------------------------

    async def connect(self) -> None:
        self._pool = ConnectionPool.from_url(
            self._cfg.redis_url,
            password=self._cfg.redis_password.get_secret_value() if self._cfg.redis_password else None,
            max_connections=self._cfg.redis_max_connections,
            socket_timeout=self._cfg.redis_socket_timeout_s,
            socket_connect_timeout=self._cfg.redis_connect_timeout_s,
            socket_keepalive=True,
            health_check_interval=self._cfg.redis_health_check_interval_s,
            decode_responses=False,
            retry_on_timeout=True,
        )
        self._client = aioredis.Redis(connection_pool=self._pool)
        await self._client.ping()
        self._bucket_sha = await self._client.script_load(TOKEN_BUCKET_LUA)
        await self._ensure_topology()
        REDIS_UP.set(1)
        LOG.info("redis data plane ready", extra={"streams": list(self._cfg.priority_streams.values())})

    async def close(self) -> None:
        REDIS_UP.set(0)
        if self._client is not None:
            await self._client.aclose()
        if self._pool is not None:
            await self._pool.aclose()
        LOG.info("redis data plane closed")

    @property
    def client(self) -> aioredis.Redis:
        if self._client is None:
            raise DataPlaneUnavailableError("redis client not initialised")
        return self._client

    async def _ensure_topology(self) -> None:
        """Idempotently create every stream and its auditor consumer group."""
        for stream in self._cfg.priority_streams.values():
            try:
                await self.client.xgroup_create(name=stream, groupname=CONSUMER_GROUP, id="0", mkstream=True)
                LOG.info("consumer group created", extra={"stream": stream, "group": CONSUMER_GROUP})
            except ResponseError as exc:
                if "BUSYGROUP" not in str(exc):
                    raise
                LOG.debug("consumer group already present", extra={"stream": stream})

    # -- health -----------------------------------------------------------------------

    async def ping(self) -> bool:
        try:
            await asyncio.wait_for(self.client.ping(), timeout=self._cfg.redis_socket_timeout_s)
            REDIS_UP.set(1)
            return True
        except (RedisError, asyncio.TimeoutError, OSError) as exc:
            REDIS_UP.set(0)
            LOG.error("redis ping failed", extra={"error": str(exc)})
            return False

    # -- rate limiting ----------------------------------------------------------------

    async def consume_token(self, bucket_key: str, cost: int = 1) -> tuple[bool, int, int]:
        """Single-round-trip token bucket. Fails open on data-plane errors."""
        now_ms = int(time.time() * 1000)
        args = [self._cfg.rate_limit_capacity, self._cfg.rate_limit_refill_per_s, now_ms, cost]
        try:
            if self._bucket_sha is None:
                self._bucket_sha = await self.client.script_load(TOKEN_BUCKET_LUA)
            try:
                raw = await self.client.evalsha(self._bucket_sha, 1, bucket_key, *args)
            except NoScriptError:
                self._bucket_sha = await self.client.script_load(TOKEN_BUCKET_LUA)
                raw = await self.client.evalsha(self._bucket_sha, 1, bucket_key, *args)
        except (RedisConnectionError, RedisTimeoutError, RedisError) as exc:
            LOG.warning("rate limiter degraded, failing open", extra={"error": str(exc), "bucket": bucket_key})
            return True, -1, 0
        allowed, remaining, retry_after_ms = int(raw[0]), int(raw[1]), int(raw[2])
        return bool(allowed), remaining, retry_after_ms

    # -- idempotency ------------------------------------------------------------------

    async def claim_event(self, event_id: uuid.UUID, body_sha256: str) -> tuple[bool, str | None]:
        """Attempt to win the publish race for ``event_id``.

        Returns ``(claimed, prior_body_sha256)``. When ``claimed`` is False the
        prior digest is returned so the caller can distinguish a benign replay
        from a *mutated* payload reusing the same emitter delivery id.
        """
        key = f"jkx:idem:{event_id}"
        try:
            claimed = await self.client.set(
                key, body_sha256.encode(), nx=True, ex=self._cfg.idempotency_ttl_s,
            )
            if claimed:
                return True, None
            prior = await self.client.get(key)
        except RedisError as exc:
            raise DataPlaneUnavailableError(f"idempotency guard unavailable: {exc}") from exc
        return False, prior.decode() if isinstance(prior, bytes) else prior

    async def release_claim(self, event_id: uuid.UUID) -> None:
        """Compensating action so a failed publish never poisons future retries."""
        try:
            await self.client.delete(f"jkx:idem:{event_id}")
        except RedisError as exc:  # best effort; TTL is the backstop
            LOG.error("failed to release idempotency claim", extra={"event_id": str(event_id), "error": str(exc)})

    # -- publishing -------------------------------------------------------------------

    async def stream_depth(self, stream: str) -> int:
        try:
            depth = int(await self.client.xlen(stream))
        except RedisError as exc:
            raise DataPlaneUnavailableError(f"unable to read stream depth: {exc}") from exc
        QUEUE_DEPTH.labels(stream=stream).set(depth)
        return depth

    async def publish(self, envelope: JkxEventEnvelope) -> str:
        """XADD with bounded exponential backoff + jitter. Returns the stream offset."""
        stream = envelope.routing.stream
        fields: dict[bytes, bytes] = {
            b"envelope_version": envelope.envelope_version.encode(),
            b"event_id": str(envelope.event_id).encode(),
            b"trace_id": envelope.trace_id.encode(),
            b"partition": envelope.routing.partition.encode(),
            b"severity": envelope.payload.severity.value.encode(),
            b"source": envelope.payload.source.value.encode(),
            b"environment": envelope.payload.environment.value.encode(),
            b"attempt": str(envelope.attempt).encode(),
            b"sla_deadline": envelope.routing.sla_deadline.isoformat().encode(),
            b"payload": envelope.model_dump_json(by_alias=True).encode("utf-8"),
        }

        last_error: Exception | None = None
        for attempt in range(1, self._cfg.publish_max_attempts + 1):
            started = time.perf_counter()
            try:
                offset = await self.client.xadd(
                    name=stream, fields=fields, maxlen=self._cfg.stream_maxlen, approximate=True,
                )
                PUBLISH_LATENCY.labels(stream=stream).observe(time.perf_counter() - started)
                return offset.decode() if isinstance(offset, bytes) else str(offset)
            except (RedisConnectionError, RedisTimeoutError) as exc:
                last_error = exc
                backoff_ms = self._cfg.publish_backoff_base_ms * (2 ** (attempt - 1))
                jitter_ms = random.uniform(0, backoff_ms * 0.25)
                LOG.warning(
                    "transient publish failure, retrying",
                    extra={"attempt": attempt, "stream": stream, "backoff_ms": backoff_ms, "error": str(exc)},
                )
                await asyncio.sleep((backoff_ms + jitter_ms) / 1000.0)
            except RedisError as exc:
                LOG.error("non-retryable publish failure", extra={"stream": stream, "error": str(exc)})
                raise DataPlaneUnavailableError(f"stream publish rejected: {exc}") from exc

        REDIS_UP.set(0)
        raise DataPlaneUnavailableError(
            f"publish to {stream} failed after {self._cfg.publish_max_attempts} attempts: {last_error}"
        )


BUS: Final[RedisEventBus] = RedisEventBus(settings)

# --------------------------------------------------------------------------------------
# Security helpers
# --------------------------------------------------------------------------------------


def parse_signature_header(header_value: str) -> tuple[int, str]:
    """Parse ``t=<unix_ts>,v1=<hex_digest>``. Raises on any malformation."""
    timestamp: int | None = None
    digest: str | None = None
    for part in header_value.split(","):
        key, _, value = part.strip().partition("=")
        if key == "t":
            try:
                timestamp = int(value)
            except ValueError as exc:
                raise SignatureVerificationError("signature timestamp is not an integer") from exc
        elif key == "v1":
            digest = value.strip().lower()
    if timestamp is None or not digest:
        raise SignatureVerificationError("signature header must contain both 't' and 'v1' components")
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise SignatureVerificationError("v1 component must be a 64-character hex sha256 digest")
    return timestamp, digest


def verify_hmac_signature(raw_body: bytes, header_value: str | None) -> str:
    """Constant-time HMAC-SHA256 verification with replay windowing.

    Returns the first 16 hex chars of the verified digest for provenance logging.
    """
    if not settings.require_signature:
        return "unverified-dev-mode"
    if not header_value:
        raise SignatureVerificationError(
            "missing X-Jkx-Signature header",
            hint="sign as HMAC_SHA256(secret, f'{unix_ts}.' + raw_body) and send 't=<ts>,v1=<hex>'",
        )

    timestamp, provided_digest = parse_signature_header(header_value)
    skew = abs(int(time.time()) - timestamp)
    if skew > settings.hmac_max_skew_s:
        raise SignatureVerificationError(
            f"signature timestamp outside the {settings.hmac_max_skew_s}s replay window (skew={skew}s)"
        )

    signed_payload = f"{timestamp}.".encode("utf-8") + raw_body
    expected = hmac.new(
        settings.webhook_hmac_secret.get_secret_value().encode("utf-8"), signed_payload, hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(expected, provided_digest):
        raise SignatureVerificationError("signature mismatch")
    return expected[:16]


def derive_event_id(source: EventSource, external_id: str) -> uuid.UUID:
    """Deterministic UUIDv5 identity for an emitter delivery.

    Identity is ``(source, external_id)`` ONLY. The body digest is deliberately
    excluded: emitters routinely regenerate volatile fields (``detected_at``,
    envelope timestamps) on retry, so folding the digest in would mint a fresh
    identity for every retry and defeat deduplication entirely. The digest is
    still recorded in provenance and compared against the stored claim, so a
    *mutated* body reusing a delivery id is detected and logged.
    """
    return uuid.uuid5(JKX_EVENT_NAMESPACE, f"{source.value}:{external_id}")


def client_ip(request: Request) -> str:
    """Left-most XFF hop when behind a trusted L7 balancer, else the socket peer."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        candidate = forwarded.split(",")[0].strip()
        if candidate:
            return candidate[:64]
    return request.client.host if request.client else "unknown"


def sla_for(severity: Severity, anchor: datetime) -> datetime:
    budget_s: dict[Severity, int] = {
        Severity.CRITICAL: 300, Severity.HIGH: 900, Severity.MEDIUM: 3_600,
        Severity.LOW: 21_600, Severity.INFORMATIONAL: 86_400,
    }
    return anchor + timedelta(seconds=budget_s[severity])


# --------------------------------------------------------------------------------------
# Dependencies
# --------------------------------------------------------------------------------------


async def enforce_rate_limit(request: Request) -> None:
    bucket = f"jkx:rl:{client_ip(request)}"
    allowed, remaining, retry_after_ms = await BUS.consume_token(bucket)
    request.state.rate_remaining = remaining
    if not allowed:
        EVENTS_REJECTED.labels(reason="rate_limited").inc()
        raise RateLimitedError(
            "ingress rate limit exceeded for this source address",
            headers={
                "Retry-After": str(max(1, retry_after_ms // 1000)),
                "X-RateLimit-Limit": str(settings.rate_limit_capacity),
                "X-RateLimit-Remaining": "0",
            },
        )


async def read_bounded_body(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > settings.max_body_bytes:
                EVENTS_REJECTED.labels(reason="payload_too_large").inc()
                raise PayloadTooLargeError(f"declared body exceeds {settings.max_body_bytes} bytes")
        except ValueError as exc:
            raise PayloadTooLargeError("malformed Content-Length header") from exc

    body = await request.body()
    if len(body) > settings.max_body_bytes:
        EVENTS_REJECTED.labels(reason="payload_too_large").inc()
        raise PayloadTooLargeError(f"body exceeds {settings.max_body_bytes} bytes")
    if not body:
        EVENTS_REJECTED.labels(reason="empty_body").inc()
        raise GatewayError("request body is empty")
    return body


# --------------------------------------------------------------------------------------
# Application lifecycle
# --------------------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    LOG.info("gateway starting", extra={"version": SERVICE_VERSION, "env": settings.environment})
    try:
        await BUS.connect()
    except Exception as exc:
        LOG.critical("failed to initialise the redis data plane", extra={"error": str(exc)}, exc_info=True)
        raise
    app.state.ready = True
    try:
        yield
    finally:
        app.state.ready = False
        await BUS.close()
        LOG.info("gateway stopped")


app: Final[FastAPI] = FastAPI(
    title="theJkxguard engine — Gateway API",
    description="Hardened intake plane for the autonomous DevSecOps orchestration platform.",
    version=SERVICE_VERSION,
    default_response_class=ORJSONResponse,
    lifespan=lifespan,
    docs_url="/docs" if settings.environment != "prod" else None,
    redoc_url=None,
    openapi_url="/openapi.json" if settings.environment != "prod" else None,
)


@app.middleware("http")
async def observability_and_hardening(request: Request, call_next: Any) -> Response:
    trace_id = request.headers.get("x-request-id") or uuid.uuid4().hex
    token = _trace_id_ctx.set(trace_id)
    request.state.trace_id = trace_id
    route = request.url.path
    started = time.perf_counter()
    try:
        response: Response = await call_next(request)
    except Exception:
        REQUESTS_TOTAL.labels(route=route, method=request.method, status="500").inc()
        LOG.exception("unhandled error in middleware chain", extra={"route": route})
        response = ORJSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=ErrorResponse(
                error="internal_error", detail="unexpected gateway failure", trace_id=trace_id,
            ).model_dump(mode="json"),
        )
    finally:
        _trace_id_ctx.reset(token)

    elapsed = time.perf_counter() - started
    REQUEST_LATENCY.labels(route=route, method=request.method).observe(elapsed)
    REQUESTS_TOTAL.labels(route=route, method=request.method, status=str(response.status_code)).inc()

    response.headers["X-Request-ID"] = trace_id
    response.headers["X-Response-Time-Ms"] = f"{elapsed * 1000:.3f}"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return response


# --------------------------------------------------------------------------------------
# Exception handlers
# --------------------------------------------------------------------------------------


@app.exception_handler(GatewayError)
async def handle_gateway_error(request: Request, exc: GatewayError) -> ORJSONResponse:
    trace_id = getattr(request.state, "trace_id", "-")
    LOG.warning(
        "request rejected", extra={"error_code": exc.error_code, "detail": exc.detail, "path": request.url.path},
    )
    return ORJSONResponse(
        status_code=exc.status_code,
        headers=exc.headers,
        content=ErrorResponse(
            error=exc.error_code, detail=exc.detail, trace_id=trace_id, hint=exc.hint,
        ).model_dump(mode="json"),
    )


@app.exception_handler(RequestValidationError)
async def handle_request_validation(request: Request, exc: RequestValidationError) -> ORJSONResponse:
    EVENTS_REJECTED.labels(reason="schema_violation").inc()
    trace_id = getattr(request.state, "trace_id", "-")
    return ORJSONResponse(
        status_code=422,
        content={
            "error": "schema_violation",
            "detail": "payload failed strict contract validation",
            "trace_id": trace_id,
            "violations": orjson.loads(orjson.dumps(exc.errors(), default=str)),
        },
    )


@app.exception_handler(Exception)
async def handle_unexpected(request: Request, exc: Exception) -> ORJSONResponse:
    trace_id = getattr(request.state, "trace_id", "-")
    LOG.exception("unhandled exception", extra={"path": request.url.path, "error": str(exc)})
    return ORJSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=ErrorResponse(
            error="internal_error", detail="unexpected gateway failure", trace_id=trace_id,
        ).model_dump(mode="json"),
    )


# --------------------------------------------------------------------------------------
# Routes — intake
# --------------------------------------------------------------------------------------


@app.post(
    "/v1/events/infrastructure-alert",
    response_model=EventAcceptedResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Ingest, authenticate, validate and enqueue an infrastructure security alert.",
    responses={
        401: {"model": ErrorResponse}, 413: {"model": ErrorResponse},
        422: {"model": ErrorResponse}, 429: {"model": ErrorResponse}, 503: {"model": ErrorResponse},
    },
)
async def ingest_infrastructure_alert(
    request: Request,
    response: Response,
    _rate_limit: Annotated[None, Depends(enforce_rate_limit)],
    raw_body: Annotated[bytes, Depends(read_bounded_body)],
    x_jkx_signature: Annotated[str | None, Header(alias="X-Jkx-Signature")] = None,
) -> EventAcceptedResponse:
    trace_id: str = request.state.trace_id
    received_at = datetime.now(tz=UTC)

    # 1) Authenticate the envelope before spending cycles on parsing.
    try:
        signature_fingerprint = verify_hmac_signature(raw_body, x_jkx_signature)
    except SignatureVerificationError:
        EVENTS_REJECTED.labels(reason="signature_invalid").inc()
        raise

    body_sha256 = hashlib.sha256(raw_body).hexdigest()

    # 2) Strict contract validation.
    try:
        payload = SecurityEventIngress.model_validate_json(raw_body)
    except ValidationError as exc:
        EVENTS_REJECTED.labels(reason="schema_violation").inc()
        LOG.warning("contract violation", extra={"violations": exc.error_count(), "body_sha256": body_sha256})
        raise RequestValidationError(exc.errors()) from exc
    except orjson.JSONDecodeError as exc:
        EVENTS_REJECTED.labels(reason="malformed_json").inc()
        raise GatewayError("request body is not valid JSON") from exc

    # 3) Deterministic identity + duplicate suppression.
    event_id = derive_event_id(payload.source, payload.external_id)
    partition = _SEVERITY_PARTITION[payload.severity]
    stream = settings.priority_streams[partition]
    deadline = sla_for(payload.severity, received_at)

    claimed, prior_sha = await BUS.claim_event(event_id, body_sha256)
    if not claimed:
        mutated = prior_sha is not None and prior_sha != body_sha256
        EVENTS_REJECTED.labels(reason="mutated_replay" if mutated else "duplicate").inc()
        if mutated:
            # Same delivery id, different bytes. Benign when the emitter refreshed a
            # timestamp; a tampering signal when it did not. Always surfaced.
            LOG.warning(
                "mutated replay suppressed",
                extra={
                    "event_id": str(event_id), "source": payload.source.value,
                    "external_id": payload.external_id,
                    "prior_body_sha256": prior_sha, "body_sha256": body_sha256,
                },
            )
        else:
            LOG.info("duplicate suppressed", extra={"event_id": str(event_id), "source": payload.source.value})
        response.status_code = status.HTTP_200_OK
        return EventAcceptedResponse(
            event_id=event_id, status="duplicate", stream=stream, partition=partition,
            stream_offset=None, trace_id=trace_id, received_at=received_at, sla_deadline=deadline,
        )

    # 4) Backpressure: shed load before the queue becomes unrecoverable.
    try:
        depth = await BUS.stream_depth(stream)
    except DataPlaneUnavailableError:
        await BUS.release_claim(event_id)
        raise
    if depth >= settings.backpressure_threshold and partition != "p0":
        await BUS.release_claim(event_id)
        EVENTS_REJECTED.labels(reason="queue_saturated").inc()
        raise BackpressureError(
            f"stream {stream} is saturated ({depth} pending)",
            hint="retry with exponential backoff; p0 critical traffic is never shed",
            headers={"Retry-After": str(settings.backpressure_retry_after_s)},
        )

    # 5) Build the canonical internal envelope.
    envelope = JkxEventEnvelope(
        event_id=event_id,
        trace_id=trace_id,
        attempt=1,
        payload=payload,
        routing=RoutingDirective(
            stream=stream,
            partition=partition,  # type: ignore[arg-type]
            consumer_group=CONSUMER_GROUP,
            max_attempts=5,
            visibility_timeout_ms=30_000,
            sla_deadline=deadline,
        ),
        provenance=IngressProvenance(
            gateway_instance=socket.gethostname(),
            gateway_version=SERVICE_VERSION,
            received_at=received_at,
            source_ip=client_ip(request),
            user_agent=(request.headers.get("user-agent") or "")[:256] or None,
            signature_fingerprint=signature_fingerprint,
            body_sha256=body_sha256,
        ),
    )

    # 6) Commit. On failure, release the idempotency claim so the emitter can retry.
    try:
        offset = await BUS.publish(envelope)
    except DataPlaneUnavailableError:
        await BUS.release_claim(event_id)
        EVENTS_REJECTED.labels(reason="publish_failed").inc()
        raise

    EVENTS_PUBLISHED.labels(
        stream=stream, severity=payload.severity.value, source=payload.source.value,
    ).inc()
    LOG.info(
        "event enqueued",
        extra={
            "event_id": str(event_id), "stream": stream, "offset": offset,
            "severity": payload.severity.value, "environment": payload.environment.value,
            "provider": payload.resource.provider.value, "findings": len(payload.findings),
            "queue_depth": depth,
        },
    )

    response.headers["Location"] = f"/v1/events/{event_id}"
    return EventAcceptedResponse(
        event_id=event_id, status="accepted", stream=stream, partition=partition,  # type: ignore[arg-type]
        stream_offset=offset, trace_id=trace_id, received_at=received_at, sla_deadline=deadline,
    )


# --------------------------------------------------------------------------------------
# Routes — operations
# --------------------------------------------------------------------------------------


@app.get("/healthz", summary="Liveness probe: process is scheduled and responsive.")
async def healthz() -> dict[str, str]:
    return {"status": "alive", "service": settings.service_name, "version": SERVICE_VERSION}


@app.get("/readyz", summary="Readiness probe: the Redis data plane is reachable.")
async def readyz(response: Response) -> dict[str, Any]:
    healthy = await BUS.ping()
    ready = healthy and bool(getattr(app.state, "ready", False))
    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return {"status": "ready" if ready else "degraded", "redis": healthy, "version": SERVICE_VERSION}


@app.get("/v1/queues/depth", summary="Observed depth of every priority partition.")
async def queue_depth() -> dict[str, int]:
    depths: dict[str, int] = {}
    for partition, stream in settings.priority_streams.items():
        depths[partition] = await BUS.stream_depth(stream)
    return depths


@app.get("/metrics", summary="Prometheus exposition endpoint.")
async def metrics() -> Response:
    return Response(content=generate_latest(REGISTRY), media_type=CONTENT_TYPE_LATEST)


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run(
        "main:app",
        host="0.0.0.0",  # noqa: S104 — bound inside an isolated container network namespace
        port=8080,
        log_config=None,
        access_log=False,
        loop="uvloop",
        http="httptools",
        timeout_keep_alive=15,
        limit_concurrency=2048,
    )
