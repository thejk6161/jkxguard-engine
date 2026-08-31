import hashlib, hmac, json, sys, time, urllib.request, urllib.error
from datetime import datetime, timezone

SECRET = "dev-local-hmac-secret-do-not-use-anywhere-else"
URL = "http://localhost:8080/v1/events/infrastructure-alert"

sev = sys.argv[1] if len(sys.argv) > 1 else "critical"
ext = sys.argv[2] if len(sys.argv) > 2 else "test-001"

payload = {
    "source": "aws_guardduty",
    "external_id": ext,
    "detected_at": datetime.now(timezone.utc).isoformat(),
    "environment": "production",
    "severity": sev,
    "requested_policy": "propose_only",
    "resource": {
        "provider": "aws",
        "account_id": "123456789012",
        "region": "us-east-1",
        "resource_type": "AWS::S3::Bucket",
        "resource_id": "my-test-bucket",
        "resource_urn": "arn:aws:s3:::my-test-bucket"
    },
    "findings": [{
        "rule_id": "S3.PUBLIC-READ-ACL",
        "title": "Bucket ACL grants READ to AllUsers",
        "description": "The bucket ACL exposes objects to anonymous principals.",
        "severity": sev,
        "cvss_score": 9.1,
        "cwe_ids": ["CWE-284"]
    }]
}

body = json.dumps(payload).encode()
ts = int(time.time())
sig = hmac.new(SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
req = urllib.request.Request(URL, data=body, method="POST", headers={
    "Content-Type": "application/json",
    "X-Jkx-Signature": "t=" + str(ts) + ",v1=" + sig
})
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        print("HTTP " + str(r.status))
        print(json.dumps(json.loads(r.read().decode()), indent=2))
except urllib.error.HTTPError as e:
    print("HTTP " + str(e.code))
    print(e.read().decode())
