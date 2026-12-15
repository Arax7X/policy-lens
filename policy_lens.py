#!/usr/bin/env python3
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Iterable


def as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def finding(category: str, severity: str, path: str, evidence: str, recommendation: str) -> dict:
    return {
        "category": category,
        "severity": severity,
        "path": path,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def audit_policy(document: dict, source: str) -> dict:
    findings = []
    statements = document.get("Statement", document.get("statements", []))
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return {
            "file": source,
            "score": 0,
            "findings": [finding(
                "structure",
                "high",
                "$",
                "Statement is not an object or array",
                "Provide one or more policy statements as objects.",
            )],
        }

    for index, statement in enumerate(statements):
        if not isinstance(statement, dict):
            findings.append(finding(
                "structure",
                "high",
                f"Statement[{index}]",
                "Statement is not an object",
                "Replace non-object statements with valid policy objects.",
            ))
            continue

        prefix = f"Statement[{index}]"
        effect = str(statement.get("Effect", statement.get("effect", ""))).lower()
        actions = as_list(statement.get("Action", statement.get("actions", [])))
        resources = as_list(statement.get("Resource", statement.get("resources", [])))
        principals = as_list(statement.get("Principal", statement.get("principal", [])))
        condition = statement.get("Condition", statement.get("condition"))

        for action in actions:
            action = str(action)
            if action == "*" or action.endswith(":*"):
                findings.append(finding(
                    "permissions",
                    "high",
                    f"{prefix}.Action",
                    f"Wildcard action: {action}",
                    "Replace wildcard actions with the minimum explicit actions required.",
                ))

        for resource in resources:
            resource = str(resource)
            if resource == "*" or resource.endswith(":*"):
                findings.append(finding(
                    "permissions",
                    "high",
                    f"{prefix}.Resource",
                    f"Wildcard resource: {resource}",
                    "Scope resource access to specific identifiers or narrowly defined patterns.",
                ))

        for principal in principals:
            principal = str(principal)
            if principal == "*" or principal == "everyone":
                findings.append(finding(
                    "identity",
                    "high",
                    f"{prefix}.Principal",
                    "Broad principal wildcard",
                    "Replace public or broad principals with named identities, roles, or groups.",
                ))

        if effect == "allow" and not condition:
            if "*" in [str(action) for action in actions] or "*" in [str(resource) for resource in resources]:
                findings.append(finding(
                    "permissions",
                    "high",
                    f"{prefix}.Condition",
                    "Wildcard allow statement has no condition",
                    "Remove the wildcard grant or require a documented conditional restriction.",
                ))

        if effect in {"allow", "deny"} and not actions:
            findings.append(finding(
                "structure",
                "medium",
                f"{prefix}.Action",
                f"{effect} statement has no action",
                "Define explicit actions for the statement.",
            ))

        if effect not in {"allow", "deny"}:
            findings.append(finding(
                "structure",
                "medium",
                f"{prefix}.Effect",
                f"Missing or invalid effect: {effect or 'none'}",
                "Set the effect explicitly to Allow or Deny.",
            ))

    score = 100
    score -= sum({"high": 15, "medium": 8, "low": 3}[item["severity"]] for item in findings)
    score = max(score, 0)
    return {"file": source, "score": score, "findings": findings}


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline authorization policy linter.")
    parser.add_argument("files", nargs="+")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args()

    reports = []
    try:
        for name in args.files:
            path = Path(name)
            document = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(document, dict):
                raise ValueError(f"{path}: policy must be a JSON object")
            reports.append(audit_policy(document, str(path)))
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(reports, indent=2))
    else:
        for report in reports:
            print(f"{report['file']}: score {report['score']}/100")
            if not report["findings"]:
                print("  No risky patterns found")
            for item in report["findings"]:
                print(f"  [{item['severity']}] {item['path']} — {item['evidence']}")
                print(f"    {item['recommendation']}")
    return 1 if any(
        item["severity"] == "high"
        for report in reports
        for item in report["findings"]
    ) else 0


if __name__ == "__main__":
    raise SystemExit(main())
