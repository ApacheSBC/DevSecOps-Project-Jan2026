#!/usr/bin/env bash
# Scan only. The temporary source is never imported, the package is never installed,
# and the Terraform fixture is never initialised, planned or applied.
set -euo pipefail
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p reports
rc=0
case "${1:-}" in
  bandit)
    cat > "$tmp/fixture.py" <<'PY'
import pickle
def decode(data):
    return pickle.loads(data)
PY
    bandit -r "$tmp" -ll -ii -f json -o reports/negative-bandit.json || rc=$?
    ;;
  pip-audit)
    printf 'urllib3==1.26.5\n' > "$tmp/requirements.txt"
    pip-audit --strict --no-deps --disable-pip -r "$tmp/requirements.txt" -f json -o reports/negative-pip-audit.json || rc=$?
    ;;
  trivy)
    cat > "$tmp/fixture.tf" <<'HCL'
resource "aws_s3_bucket" "fixture" {
  bucket = "isolated-negative-fixture"
}
resource "aws_s3_bucket_public_access_block" "fixture" {
  bucket                  = aws_s3_bucket.fixture.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}
HCL
    trivy config --severity HIGH,CRITICAL --exit-code 1 --format json --output reports/negative-trivy.json "$tmp" || rc=$?
    ;;
  *) echo "Usage: $0 bandit|pip-audit|trivy" >&2; exit 2 ;;
esac
python scripts/verify_rejection.py "$1" "$rc" "reports/negative-$1.json"
