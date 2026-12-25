"""Verify policy rejection, not just scanner failure."""
import json
import sys
from pathlib import Path


def verify(scanner, code, report):
    if code != 1:
        raise ValueError(f"{scanner}: expected rejection exit 1, got {code}")
    if scanner == "bandit":
        findings = [item for item in report["results"]
                    if item.get("test_id") in {"B301", "B403"}
                    and item.get("issue_severity") in {"MEDIUM", "HIGH"}
                    and item.get("issue_confidence") in {"MEDIUM", "HIGH"}]
    elif scanner == "pip-audit":
        findings = [v for dep in report["dependencies"]
                    if dep.get("name", "").lower() == "urllib3"
                    for v in dep.get("vulns", [])]
    elif scanner == "trivy":
        findings = [item for result in report["Results"]
                    for item in result.get("Misconfigurations", []) or []
                    if item.get("Status") == "FAIL"
                    and item.get("Severity") in {"HIGH", "CRITICAL"}
                    and item.get("ID")]
    else:
        raise ValueError("unknown scanner")
    if not findings:
        raise ValueError(f"{scanner}: no expected structured findings")
    return len(findings)


if __name__ == "__main__":
    scanner, code, path = sys.argv[1:]
    try:
        count = verify(scanner, int(code), json.loads(Path(path).read_text()))
    except (ValueError, KeyError, OSError) as exc:
        raise SystemExit(str(exc)) from exc
    print(f"{scanner}: confirmed rejection ({count} qualifying findings)")
