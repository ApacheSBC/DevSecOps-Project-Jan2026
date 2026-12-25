# January DevSecOps Lab — secure application and storage design

A portfolio demonstration of shifting application and infrastructure security checks into GitHub Actions. The Flask reference API uses synthetic data, and the Terraform storage design is verified with a mocked AWS provider. There is no live application or AWS deployment in the proposed pipeline.

[![Flask security enforcement](https://github.com/ApacheSBC/DevSecOps-Project-Jan2026/actions/workflows/SAST%20Scan%20Project%203.yml/badge.svg)](https://github.com/ApacheSBC/DevSecOps-Project-Jan2026/actions/workflows/SAST%20Scan%20Project%203.yml)
[![AWS IaC validation](https://github.com/ApacheSBC/DevSecOps-Project-Jan2026/actions/workflows/AWS%20Automation%20Project%201.yml/badge.svg)](https://github.com/ApacheSBC/DevSecOps-Project-Jan2026/actions/workflows/AWS%20Automation%20Project%201.yml)

## Architecture

```mermaid
flowchart LR
    A["Pull request or main push"] --> B["Flask regression tests + Bandit"]
    A --> C["pip-audit: pinned dependencies"]
    A --> D["Trivy: candidate secrets and Terraform"]
    A --> E["Terraform validate + mocked AWS plan"]
    B --> F["CI status and evidence artifacts"]
    C --> F
    D --> F
    E --> F
    G["Isolated scan-only negative controls"] --> B
    G --> C
    G --> D
```

The Python and Terraform examples are independent; the pipeline does not deploy Flask into S3 or any other AWS service. The storage design specifies a private S3 bucket, owner-enforced ACL handling, versioning, customer-managed KMS encryption with rotation, and a policy denying non-TLS requests. The local Terraform lockfile pins the AWS provider; CI does not configure a remote state backend or AWS credentials.

## Reproduce the safe reference

CI uses Python 3.13. On a local machine with Python and pip:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt -r requirements-security.txt
python -m unittest discover -s tests -v
flask --app app run --host 127.0.0.1
```

Use the Flask development server on loopback only. Public endpoints return JSON; protected endpoints deny access unless an operator supplies local Werkzeug-generated password hashes in `LAB_ADMIN_HASH` or `LAB_READER_HASH`. There are no built-in credentials. Tests configure random per-run values and use the Flask test client without starting a network service.

| Endpoint | Access |
|---|---|
| GET / | Public synthetic service description |
| GET /greet?name=Demo | Public, bounded JSON response |
| GET /admin | Admin only |
| GET /get_user/1 | Admin only, synthetic read-only record |
| POST /parse | Authenticated admin or reader, bounded JSON schema |

To optionally test authenticated behavior on loopback, set a password hash in the shell before launching Flask. The password itself is entered interactively and is not committed.

```bash
export LAB_ADMIN_HASH="$(python -c 'from getpass import getpass; from werkzeug.security import generate_password_hash; print(generate_password_hash(getpass("Local demo password: ")))')"
flask --app app run --host 127.0.0.1
```

In a separate terminal, `curl --user admin http://127.0.0.1:5000/admin` prompts for the local demo password. Basic authentication is only a local teaching mechanism; production transport, account lifecycle, and rate limiting are outside this lab.

## Security policies and evidence

| Check | Blocking condition or test |
|---|---|
| Bandit SAST | Medium/high severity and medium/high confidence findings in application code |
| pip-audit SCA | Any known advisory for pinned application dependencies; fail on skipped packages or tool errors |
| Trivy IaC | High/critical Terraform misconfigurations |
| Trivy secret | Any finding in tracked candidate snapshot; report values and snippets removed |
| Terraform | Formatting, provider-schema validity and mock-plan assertions for storage controls |
| Regression tests | Access decisions, input limits, error handling, logging, protected data and report-verification behavior |

The original CodeQL reporting workflow is replaced by a blocking Bandit gate with verifiable rejection. A vulnerable source fragment, outdated package manifest and insecure S3 fixture are produced in temporary directories, scanned only, and discarded. They are never imported, installed, planned or applied. The verifier requires structured findings and the expected nonzero status, rather than treating scanner errors as proof of detection.

```bash
mkdir -p reports
bandit -r app.py -ll -ii -f json -o reports/bandit.json
pip-audit --strict --no-deps --disable-pip -r requirements.txt -f json -o reports/pip-audit.json
bash scripts/test_negative.sh bandit
bash scripts/test_negative.sh pip-audit
```

For offline-cloud Terraform verification (provider download still requires network access), use Terraform 1.9.8 with the committed provider lock:

```bash
terraform fmt -check -recursive
terraform init -backend=false -input=false -lockfile=readonly
terraform validate
terraform test
```

The test file uses `mock_provider "aws"` and exclusively `command = plan`. No real cloud plan, apply, state migration, AWS authentication or resource creation is part of the CI workflow. Trivy is installed via a pinned release archive and verified checksum in CI. The CI token is read-only and Actions are commit-pinned. Each job uploads structured evidence with 30-day retention; see the linked Actions runs for actual results. Passing CI does not by itself establish mandatory branch protection.

## What changed from the original exercise

- Removed executable destructive examples and unsafe deserialization, raw password hashing, XML entity examples, unprotected pretend deletion, outbound request and token generation routes. JSON parsing and bounded synthetic records replace them; the previous SQL example was already parameterised, not proof of SQL injection.
- Replaced obsolete deployment-on-push with mock-only validation. The historical remote-state configuration is not migrated, contacted or removed from AWS. Existing AWS account state, if any, is outside this review.
- Replaced hardcoded login and signing values with operator-supplied password hashes, default-off privileged access and role checks. Historical credential-like strings remain in Git history; current-tree scanning does not prove historical clearance or external incident closure. Rotate or revoke any genuine or reused value.

## Scope limits

This is a deliberately bounded educational lab, not a production service or a cloud compliance certification. The repository does not establish operational AWS services, real data, KMS access policy adequacy, log delivery, organisational controls or production incident monitoring. S3 access logging, lifecycle retention, remote state governance and a production deployment are separate design decisions; no such controls are claimed. Advisory checks are point-in-time and their thresholds are documented above. No automatic remediation or branch settings are claimed.
