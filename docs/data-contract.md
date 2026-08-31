# theJkxguard engine — Phase 1 Data Contract (v1.0.0)

## 1. Flow topology

```
  emitter (GuardDuty / SCC / IBM SCC / CI runner)
        │  POST /v1/events/infrastructure-alert
        │  X-Jkx-Signature: t=<unix>,v1=<hmac_sha256(secret, "<t>." + raw_body)>
        ▼
  ┌──────────────────────────── zone: jkx-edge (DMZ) ────────────────────────────┐
  │ gateway-api                                                                  │
  │  1. token bucket (EVALSHA, 1 RTT)      → 429 + Retry-After                   │
  │  2. bounded body read (512 KiB)        → 413                                 │
  │  3. HMAC verify + replay window (300s) → 401                                 │
  │  4. Pydantic strict validate           → 422 + violation vector              │
  │  5. event_id = uuidv5(ns, src:ext_id:sha256(body))                           │
  │  6. SET NX jkx:idem:<event_id>         → 200 {status:"duplicate"}            │
  │  7. XLEN backpressure gate             → 429 (p1/p2 shed, p0 never shed)     │
  │  8. XADD MAXLEN~ <stream>              → 202 {status:"accepted", offset}      │
  └──────────────────────────────────────────────────────────────────────────────┘
        │  JkxEventEnvelope (field "payload", UTF-8 JSON)
        ▼
  ┌──────────────────────── zone: jkx-data (internal, no egress) ────────────────┐
  │ redis 7.4 · maxmemory-policy noeviction · AOF everysec                       │
  │   jkx.events.p0  critical|high        SLA  300s / 900s                       │
  │   jkx.events.p1  medium               SLA 3600s                              │
  │   jkx.events.p2  low|informational    SLA 21600s / 86400s                    │
  │   consumer group: jkx-auditors  (XREADGROUP → XACK, XAUTOCLAIM for PEL)      │
  └──────────────────────────────────────────────────────────────────────────────┘
        │  XREADGROUP GROUP jkx-auditors <consumer> COUNT 32 BLOCK 5000
        ▼
  cloud-auditor (zone: jkx-data + jkx-egress) → AuditVerdict → jkx.verdicts.*
        │
        ▼
  auto-remediator (zone: jkx-data + jkx-egress) → cloud control-plane mutation
```

**Delivery semantics:** at-least-once with exactly-once *effect*, enforced by the
UUIDv5 identity + `SET NX` guard at the gateway and by an idempotency key carried
on every downstream cloud mutation. Failed `XADD` triggers a compensating
`DEL jkx:idem:<event_id>` so the emitter's retry is not swallowed.

## 2. Redis keyspace

| Key / stream | Type | TTL | Purpose |
|---|---|---|---|
| `jkx.events.p0` \| `.p1` \| `.p2` | stream | `MAXLEN ~ 1_000_000` | Priority-partitioned work queue |
| `jkx.verdicts.<partition>` | stream | `MAXLEN ~ 500_000` | Auditor → remediator handoff (Phase 2) |
| `jkx.dlq.<partition>` | stream | none | Poison messages after `max_attempts` |
| `jkx:idem:<event_id>` | string | 86 400 s | Duplicate suppression |
| `jkx:rl:<source_ip>` | hash | `capacity/refill + 2s` | Token-bucket state |

Stream entry fields are flat and byte-typed: `envelope_version`, `event_id`,
`trace_id`, `partition`, `severity`, `source`, `environment`, `attempt`,
`sla_deadline`, and `payload` (the full envelope, UTF-8 JSON). The scalar fields
let a consumer triage without deserializing the body.

## 3. Schema A — `SecurityEventIngress` (untrusted wire input)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://schemas.jkxguard.io/v1/security-event-ingress.json",
  "title": "SecurityEventIngress",
  "type": "object",
  "additionalProperties": false,
  "required": ["source", "external_id", "detected_at", "environment", "severity", "resource", "findings"],
  "properties": {
    "schema_version": { "const": "1.0.0", "default": "1.0.0" },
    "source": {
      "enum": ["github_webhook", "gitlab_webhook", "aws_security_hub", "aws_guardduty",
               "gcp_scc", "ibm_scc", "terraform_plan", "container_scanner",
               "iac_linter", "manual_operator"]
    },
    "external_id": { "type": "string", "minLength": 1, "maxLength": 256, "pattern": "^[A-Za-z0-9._:\\-/]+$" },
    "detected_at": { "type": "string", "format": "date-time",
                     "description": "RFC3339 with offset. Rejected if >5min future or >30d past." },
    "environment": { "enum": ["production", "staging", "development", "sandbox"] },
    "severity":    { "enum": ["critical", "high", "medium", "low", "informational"] },
    "requested_policy": { "enum": ["auto_apply", "propose_only", "quarantine", "observe"],
                          "default": "propose_only" },
    "correlation_hint": { "type": "string", "maxLength": 128 },
    "labels": {
      "type": "object", "maxProperties": 32,
      "propertyNames": { "pattern": "^[a-z0-9]([a-z0-9._\\-]*[a-z0-9])?$", "maxLength": 63 },
      "additionalProperties": { "type": "string", "maxLength": 256 }
    },
    "resource": { "$ref": "#/$defs/CloudResourceRef" },
    "findings": { "type": "array", "minItems": 1, "maxItems": 50,
                  "items": { "$ref": "#/$defs/SecurityFinding" } }
  },
  "$defs": {
    "CloudResourceRef": {
      "type": "object",
      "additionalProperties": false,
      "required": ["provider", "account_id", "resource_type", "resource_id"],
      "properties": {
        "provider":      { "enum": ["aws", "gcp", "azure", "ibm", "on_prem"] },
        "account_id":    { "type": "string", "maxLength": 128, "pattern": "^[A-Za-z0-9._\\-]+$" },
        "region":        { "type": "string", "default": "global", "pattern": "^[a-z0-9\\-]+$" },
        "resource_type": { "type": "string", "maxLength": 128, "pattern": "^[A-Za-z0-9:._\\-/]+$" },
        "resource_id":   { "type": "string", "maxLength": 512 },
        "resource_urn":  { "type": ["string", "null"], "maxLength": 1024,
                           "description": "ARN, IBM CRN, Azure scope, or GCP full resource name." }
      }
    },
    "SecurityFinding": {
      "type": "object",
      "additionalProperties": false,
      "required": ["rule_id", "title", "description", "severity"],
      "properties": {
        "rule_id":     { "type": "string", "maxLength": 128, "pattern": "^[A-Z0-9._\\-]+$" },
        "title":       { "type": "string", "minLength": 1, "maxLength": 512 },
        "description": { "type": "string", "minLength": 1, "maxLength": 4096 },
        "severity":    { "enum": ["critical", "high", "medium", "low", "informational"] },
        "cvss_score":  { "type": ["number", "null"], "minimum": 0, "maximum": 10 },
        "cwe_ids":     { "type": "array", "maxItems": 16,
                         "items": { "type": "string", "pattern": "^CWE-\\d{1,4}$" } },
        "compliance_controls": { "type": "array", "maxItems": 32,
                                 "items": { "type": "string", "maxLength": 512 } },
        "remediation_hint": { "type": ["string", "null"], "maxLength": 4096 },
        "evidence": { "type": "object", "maxProperties": 64,
                      "description": "Inline budget: 64 KiB serialized. Bulk artefacts go to object storage." }
      }
    }
  }
}
```

**Cross-field invariants** (enforced by `@model_validator`, not expressible in plain JSON Schema):

1. `severity` must be ≥ the highest `findings[*].severity` — an emitter cannot downgrade an envelope to dodge the p0 lane.
2. `requested_policy == "auto_apply"` in `production` is rejected unless `severity ∈ {critical, high}`.
3. `detected_at` must be timezone-aware and inside `[now-30d, now+5m]`.

## 4. Schema B — `JkxEventEnvelope` (trusted internal message)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://schemas.jkxguard.io/v1/jkx-event-envelope.json",
  "title": "JkxEventEnvelope",
  "type": "object",
  "additionalProperties": false,
  "required": ["envelope_version", "event_id", "trace_id", "attempt", "payload", "routing", "provenance"],
  "properties": {
    "envelope_version": { "const": "1.0.0" },
    "event_id": { "type": "string", "format": "uuid",
                  "description": "uuidv5(JKX_NS, '<source>:<external_id>:<sha256(body)>')" },
    "trace_id": { "type": "string", "maxLength": 64 },
    "attempt":  { "type": "integer", "minimum": 1 },
    "payload":  { "$ref": "https://schemas.jkxguard.io/v1/security-event-ingress.json" },
    "routing": {
      "type": "object",
      "additionalProperties": false,
      "required": ["stream", "partition", "consumer_group", "max_attempts", "visibility_timeout_ms", "sla_deadline"],
      "properties": {
        "stream":         { "type": "string", "examples": ["jkx.events.p0"] },
        "partition":      { "enum": ["p0", "p1", "p2"] },
        "consumer_group": { "type": "string", "default": "jkx-auditors" },
        "max_attempts":   { "type": "integer", "minimum": 1, "maximum": 20, "default": 5 },
        "visibility_timeout_ms": { "type": "integer", "minimum": 1000, "default": 30000 },
        "sla_deadline":   { "type": "string", "format": "date-time" }
      }
    },
    "provenance": {
      "type": "object",
      "additionalProperties": false,
      "required": ["gateway_instance", "gateway_version", "received_at", "source_ip",
                   "signature_fingerprint", "body_sha256"],
      "properties": {
        "gateway_instance": { "type": "string" },
        "gateway_version":  { "type": "string" },
        "received_at":      { "type": "string", "format": "date-time" },
        "source_ip":        { "type": "string", "maxLength": 64 },
        "user_agent":       { "type": ["string", "null"], "maxLength": 256 },
        "signature_fingerprint": { "type": "string", "maxLength": 16,
                                   "description": "First 16 hex chars of the verified HMAC digest." },
        "body_sha256":      { "type": "string", "minLength": 64, "maxLength": 64 }
      }
    }
  }
}
```

## 5. Schema C — `AuditVerdict` (auditor → remediator, Phase 2 forward contract)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://schemas.jkxguard.io/v1/audit-verdict.json",
  "title": "AuditVerdict",
  "type": "object",
  "additionalProperties": false,
  "required": ["verdict_version", "event_id", "trace_id", "decision", "risk_score",
               "evaluated_at", "auditor_instance", "actions"],
  "properties": {
    "verdict_version": { "const": "1.0.0" },
    "event_id": { "type": "string", "format": "uuid" },
    "trace_id": { "type": "string", "maxLength": 64 },
    "decision": { "enum": ["remediate", "quarantine", "ticket_only", "suppress", "escalate_human"] },
    "risk_score": { "type": "number", "minimum": 0, "maximum": 100 },
    "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
    "evaluated_at": { "type": "string", "format": "date-time" },
    "auditor_instance": { "type": "string" },
    "sdk_latency_ms": { "type": "integer", "minimum": 0 },
    "actions": {
      "type": "array", "maxItems": 25,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["action_id", "handler", "target_urn", "parameters", "reversible", "blast_radius"],
        "properties": {
          "action_id":    { "type": "string", "format": "uuid" },
          "handler":      { "type": "string", "pattern": "^[a-z0-9_]+\\.[a-z0-9_]+$",
                            "examples": ["aws_s3.block_public_access", "gcp_firewall.revoke_ingress"] },
          "target_urn":   { "type": "string", "maxLength": 1024 },
          "parameters":   { "type": "object" },
          "reversible":   { "type": "boolean" },
          "rollback_token": { "type": ["string", "null"], "maxLength": 256 },
          "blast_radius": { "enum": ["single_resource", "account_scoped", "org_scoped"] },
          "requires_human_approval": { "type": "boolean", "default": false },
          "idempotency_key": { "type": "string", "maxLength": 128 }
        }
      }
    },
    "attestation": {
      "type": "object",
      "required": ["signed_by", "signature"],
      "properties": {
        "signed_by": { "type": "string" },
        "signature": { "type": "string", "description": "Detached HMAC/Sigstore signature over the canonical verdict." }
      }
    }
  }
}
```

**Guardrail:** the remediator refuses any action where
`blast_radius != "single_resource"` **and** `payload.environment == "production"`
unless `requires_human_approval` has been satisfied by an out-of-band approval record.

## 6. Response contract

| Status | Body `error` | Cause |
|---|---|---|
| `202` | — | Enqueued. Returns `event_id`, `stream`, `stream_offset`, `sla_deadline`. |
| `200` | — | `status: "duplicate"` — idempotent replay, no new work created. |
| `401` | `signature_invalid` | Missing/malformed/stale/mismatched HMAC. |
| `413` | `payload_too_large` | Body exceeds `JKX_MAX_BODY_BYTES`. |
| `422` | `schema_violation` | Includes a `violations` vector from Pydantic. |
| `429` | `rate_limited` \| `queue_saturated` | Token bucket exhausted, or p1/p2 shedding. `Retry-After` set. |
| `503` | `data_plane_unavailable` | Redis unreachable after bounded retry. |

Every response carries `X-Request-ID` (the trace id) and `X-Response-Time-Ms`.
