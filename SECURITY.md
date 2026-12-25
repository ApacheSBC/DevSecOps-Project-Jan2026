# Security scope

This repository is a synthetic educational lab. Do not deploy the example or use actual customer data. Run only the replacement reference API on loopback; the old commits contain unsafe example code and must not be executed.

The current candidate has no built-in authentication credentials. Historical commits contain demonstration credential-like strings, including login and signing values and a labelled fake key. Their presence does not establish whether the values were ever used elsewhere. Any genuine or reused credential must be rotated or revoked. Git history is not rewritten, external alert status is not independently verified, and current-tree scanning does not clear historical findings.

CI uses read-only permissions, no AWS credentials, no deployment, mock-provider plan tests, and isolated scan-only negative inputs. Secret reports retain finding identifiers and locations without matched values. Report security issues through a private channel to the repository owner; do not include secret values in public issues.
