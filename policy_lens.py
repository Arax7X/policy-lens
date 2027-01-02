#!/usr/bin/env python3
import argparse
import json
import os
import re
import sys
from collections import Counter
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote, unquote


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


def principal_names(value):
    """AWS writes principals as {"AWS": "*"} as often as "*"."""
    for item in as_list(value):
        if isinstance(item, dict):
            for inner in item.values():
                yield from principal_names(inner)
        else:
            yield str(item)


def broad_resource(resource: str) -> bool:
    """True when the pattern covers a whole service, not one named thing.

    ARNs such as CloudWatch log groups end in ":*" after a full name, which is narrow.
    """
    parts = resource.split(":", 5)
    name = parts[5] if parts[0] == "arn" and len(parts) == 6 else resource
    # "*/*" is every object of every bucket. "table/*" is every table, but in S3
    # "bucket/*" stays inside one bucket.
    if name == "*/*" or (parts[2:3] != ["s3"] and re.fullmatch(r"[\w-]+/\*", name)):
        return True
    return re.fullmatch(r"([\w-]+:)?\*", name) is not None


def every_identity(resources) -> bool:
    """True for "*" and for ARNs such as role/* that name every role or user."""
    return any(re.fullmatch(r"\*|arn:[^:]*:(?:iam|\*)::[^:]*:(?:\*|(?:role|user|group|policy)/\*)", str(r))
               for r in resources)


def grants(actions, dangerous) -> bool:
    """True when any action, wildcards included, covers one of the dangerous ones."""
    patterns = [str(action).lower() for action in actions]
    return any(fnmatchcase(name, pattern) for pattern in patterns for name in dangerous)


# AWS accepts only "*" as the resource for these, so there is nothing to narrow.
NEEDS_ANY_RESOURCE = (
    "ecr:getauthorizationtoken", "sts:getcalleridentity", "s3:listallmybuckets",
    "ec2:describe*", "elasticloadbalancing:describe*", "cloudwatch:putmetricdata",
    "cloudwatch:getmetricdata", "cloudwatch:listmetrics",
    "xray:puttracesegments", "xray:puttelemetryrecords",
)


def needs_any_resource(actions) -> bool:
    return bool(actions) and all(
        any(fnmatchcase(str(action).lower(), pattern) for pattern in NEEDS_ANY_RESOURCE)
        for action in actions)


# Condition keys that tie a public principal to one account, organisation or network.
LIMITING_KEYS = {
    "aws:principalorgid", "aws:principalaccount", "aws:principalarn", "aws:sourceaccount",
    "aws:sourcearn", "aws:sourceowner", "aws:sourcevpc", "aws:sourcevpce",
    "aws:principalorgpaths", "aws:sourceorgid", "kms:calleraccount", "s3:dataaccesspointaccount",
    "aws:sourceip",
    "aws:userid", "s3:dataaccesspointarn",
}


def condition_values(condition, key_test):
    """Values of matching condition keys, leaving out negated and IfExists tests."""
    for operator, pairs in condition.items() if isinstance(condition, dict) else []:
        if "not" in operator.lower() or "ifexists" in operator.lower() or operator == "Null":
            continue
        for key, value in pairs.items() if isinstance(pairs, dict) else []:
            if key_test(key.lower()):
                yield from map(str, as_list(value))


def limited(condition) -> bool:
    values = list(condition_values(condition, LIMITING_KEYS.__contains__))
    # EFS does not count a file system as public when clients must come through its mount targets.
    mounted = condition_values(condition, "elasticfilesystem:accessedviamounttarget".__eq__)
    if any(value.lower() == "true" for value in mounted):
        return True
    # An address range that holds every address limits nothing.
    # Nor does an ARN that matches every role or user of every account.
    every = any(re.fullmatch(r"arn:[^:]*:[^:]*:[^:]*:\*:(?:\*|(?:role|user)/\*)", value) for value in values)
    return bool(values) and not every and not {"*", "0.0.0.0/0", "::/0"}.intersection(values)


# What "aws iam get-account-authorization-details" lists: who, name field, inline policies.
ACCOUNT_LISTS = (
    ("UserDetailList", "User", "UserName", "UserPolicyList"),
    ("GroupDetailList", "Group", "GroupName", "GroupPolicyList"),
    ("RoleDetailList", "Role", "RoleName", "RolePolicyList"),
)


def account_policies(document: dict):
    """(owner, policy) for every policy in an account that its owner can change."""
    def entries(value):
        return [item for item in as_list(value) if isinstance(item, dict)]

    for key, kind, name_key, inline_key in ACCOUNT_LISTS:
        for item in entries(document.get(key)):
            # Roles that AWS services create for themselves are locked.
            if str(item.get("Path", "")).startswith("/aws-service-role/"):
                continue
            owner = f"{kind}/{item.get(name_key, 'unnamed')}"
            if "AssumeRolePolicyDocument" in item:
                yield f"{owner} trust", item["AssumeRolePolicyDocument"]
            for policy in entries(item.get(inline_key)):
                yield f"{owner} policy {policy.get('PolicyName', 'unnamed')}", policy.get("PolicyDocument")
    for item in entries(document.get("Policies")):
        # AWS writes and updates its own managed policies.
        if str(item.get("Arn", "")).split(":")[4:5] == ["aws"]:
            continue
        for version in entries(item.get("PolicyVersionList")):
            if version.get("IsDefaultVersion"):
                yield f"Policy/{item.get('PolicyName', 'unnamed')}", version.get("Document")


def audit_account(document: dict, source: str) -> dict:
    findings = []
    for owner, policy in account_policies(document):
        # The CLI writes policies as objects; the API itself sends them URL-encoded.
        if isinstance(policy, str):
            policy = json.loads(unquote(policy))
        if not isinstance(policy, dict):
            raise ValueError(f"{owner} has no readable policy document")
        for item in audit_policy(policy, source)["findings"]:
            findings.append({**item, "path": f"{owner} {item['path']}"})
    score = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}[item["severity"]] for item in findings))
    return {"file": source, "score": score, "findings": findings}


def is_template(document: dict) -> bool:
    """A CloudFormation template written in JSON, as "cdk synth" produces."""
    resources = document.get("Resources")
    return isinstance(resources, dict) and any(
        isinstance(item, dict) and str(item.get("Type", "")).startswith("AWS::") for item in resources.values())


PSEUDO = {"AWS::AccountId": "123456789012", "AWS::Partition": "aws", "AWS::Region": "REGION"}


def plain(value):
    """A template value with Fn::Sub written out and both sides of every Fn::If kept."""
    if isinstance(value, list):
        items = []
        for item in value:
            result = plain(item)
            items += result if isinstance(result, list) and isinstance(item, dict) else [result]
        return items
    if not isinstance(value, dict):
        return value
    if value == {"Ref": "AWS::NoValue"}:
        return []
    if "Fn::Sub" in value:
        text = as_list(value["Fn::Sub"])[:1]
        if text and isinstance(text[0], str):
            return re.sub(r"\$\{(AWS::\w+)\}", lambda m: PSEUDO.get(m.group(1), m.group(0)), text[0])
    branches = value.get("Fn::If")
    if isinstance(branches, list) and len(branches) == 3:
        return [item for branch in branches[1:] for item in as_list(plain(branch))]
    return {key: plain(inner) for key, inner in value.items()}


def embedded(value, place: str):
    """(place, policy) for every policy found anywhere inside a value."""
    if isinstance(value, dict):
        # Web firewall rules also have a "Statement", which is not a permission.
        if any(isinstance(item, dict) and ("Effect" in item or "Fn::If" in item or "Action" in item)
               for item in as_list(value.get("Statement"))):
            yield place, value
            return
        for key, inner in value.items():
            yield from embedded(inner, f"{place}.{key}")
    elif isinstance(value, list):
        for index, inner in enumerate(value):
            yield from embedded(inner, f"{place}[{index}]")


def audit_found(policies, source: str) -> dict:
    """One report for the (place, policy) pairs found inside a larger file."""
    findings = []
    for place, policy in policies:
        for item in audit_policy(policy, source)["findings"]:
            findings.append({**item, "path": f"{place} {item['path']}"})
    score = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}[item["severity"]] for item in findings))
    return {"file": source, "score": score, "findings": findings}


def planned_resources(module):
    if not isinstance(module, dict):
        return
    for item in as_list(module.get("resources")):
        # Data sources only repeat, or look up, what is checked where it is used.
        if isinstance(item, dict) and item.get("mode") != "data":
            yield item
    for child in as_list(module.get("child_modules")):
        yield from planned_resources(child)


def written_policies(value, place: str):
    """(place, policy) for every policy that Terraform holds as a string of JSON."""
    if isinstance(value, str) and value.lstrip().startswith("{") and '"Statement"' in value:
        try:
            policy = json.loads(value)
        except ValueError:
            return
        if isinstance(policy, dict) and "Statement" in policy:
            yield place, policy
    elif isinstance(value, dict):
        for key, inner in value.items():
            yield from written_policies(inner, f"{place}.{key}")
    elif isinstance(value, list):
        for index, inner in enumerate(value):
            yield from written_policies(inner, f"{place}[{index}]")


def audit_terraform(document: dict, source: str) -> dict:
    """The output of "terraform show -json", for a plan or for the state."""
    values = document.get("planned_values") or document.get("values") or {}
    report = audit_found(
        (found for item in planned_resources(values.get("root_module") if isinstance(values, dict) else None)
         for found in written_policies(item.get("values"), str(item.get("address", "resource")))), source)
    for change in as_list(document.get("resource_changes")):
        detail = change.get("change") if isinstance(change, dict) else None
        unknown = detail.get("after_unknown") if isinstance(detail, dict) else None
        for key in ("policy", "assume_role_policy"):
            if isinstance(unknown, dict) and unknown.get(key) is True:
                report["findings"].append(finding(
                    "structure",
                    "low",
                    f"{change.get('address', 'resource')}.{key}",
                    "Policy is not known until apply, so it was not checked",
                    "Check the state after applying, with terraform show -json.",
                ))
                report["score"] = max(0, report["score"] - 3)
    return report


def audit_bindings(document: dict, source: str) -> dict:
    """A Google Cloud IAM policy, as "gcloud projects get-iam-policy --format=json" prints it."""
    findings = []
    for index, binding in enumerate(as_list(document.get("bindings"))):
        if not isinstance(binding, dict):
            continue
        role = str(binding.get("role", ""))
        members = [str(m) for m in as_list(binding.get("members"))]
        place = f"bindings[{index}]"
        public = sorted({m for m in members if m in {"allUsers", "allAuthenticatedUsers"}})
        if public:
            findings.append(finding("identity", "high", f"{place}.members",
                                    f"{role} is granted to {', '.join(public)}",
                                    "Remove public members and name the accounts that need access."))
        personal = [m for m in members if m.startswith("user:") and m.endswith("@gmail.com")]
        if personal and role in {"roles/owner", "roles/editor"}:
            findings.append(finding("identity", "medium", f"{place}.members",
                                    f"{len(personal)} personal Gmail account(s) hold {role}",
                                    "Use company accounts, which you can switch off when someone leaves."))
        if members and role in {"roles/iam.securityAdmin", "roles/resourcemanager.projectIamAdmin",
                                "roles/resourcemanager.organizationAdmin", "roles/resourcemanager.folderIamAdmin"}:
            findings.append(finding("privilege", "medium", f"{place}.role",
                                    f"{role} lets its holders give themselves any role",
                                    "Keep it for the few people who manage access."))
        if role in {"roles/owner", "roles/editor"}:
            robots = [m for m in members if m.startswith("serviceAccount:")]
            if robots:
                findings.append(finding("privilege", "high", f"{place}.role",
                                        f"{len(robots)} service account(s) hold {role}",
                                        "Grant a narrow predefined role instead of a basic role."))
        elif role in {"roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser",
                      "roles/iam.serviceAccountKeyAdmin"}:
            findings.append(finding("privilege", "medium", f"{place}.role",
                                    f"{role} is granted on the whole project",
                                    "Grant it on the single service account that is needed."))
    score = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}[item["severity"]] for item in findings))
    return {"file": source, "score": score, "findings": findings}


def azure_role(document: dict):
    """(actions, scopes) of an Azure role definition in either of its two shapes, else None."""
    body = document.get("properties") if isinstance(document.get("properties"), dict) else document
    lower = {str(key).lower(): value for key, value in body.items()}
    if "assignablescopes" not in lower:
        return None
    actions = as_list(lower.get("actions", []))
    for item in as_list(lower.get("permissions", [])):
        if isinstance(item, dict):
            actions += as_list(item.get("actions", []))
    return [str(a).lower() for a in actions], [str(s) for s in as_list(lower["assignablescopes"])]


def audit_azure(actions, scopes, source: str) -> dict:
    findings = []
    broad = any(s == "/" or s.lower().startswith("/providers/microsoft.management/") for s in scopes)
    if "*" in actions:
        findings.append(finding("privilege", "high", "actions", "Role allows every action",
                                "List the operations the role really needs."))
    elif any(a in {"microsoft.authorization/*", "microsoft.authorization/*/write",
                   "microsoft.authorization/roleassignments/write",
                   "microsoft.authorization/roleassignments/*"} for a in actions):
        findings.append(finding("privilege", "high", "actions", "Role can give out access, including to itself",
                                "Remove Microsoft.Authorization write actions."))
    if "*" not in actions and any(a in {"microsoft.compute/*", "microsoft.compute/virtualmachines/*",
                                         "microsoft.compute/virtualmachines/runcommand/action"} for a in actions):
        findings.append(finding("privilege", "high", "actions", "Role can run commands on virtual machines",
                                "Give run command only to the people who administer those machines."))
    if broad:
        findings.append(finding("resource", "medium", "assignableScopes",
                                "Role can be assigned across a management group or everywhere",
                                "Limit it to the subscription or resource group that needs it."))
    score = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}[item["severity"]] for item in findings))
    return {"file": source, "score": score, "findings": findings}


def audit_role_list(roles: list, source: str) -> dict:
    """The array that "az role definition list" prints, each finding named by its role."""
    findings = []
    for index, role in enumerate(roles):
        body = role.get("properties") if isinstance(role.get("properties"), dict) else role
        name = body.get("roleName") or body.get("Name") or f"[{index}]"
        findings += [{**item, "path": f"{name} {item['path']}"}
                     for item in audit_azure(*azure_role(role), source)["findings"]]
    score = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}[item["severity"]] for item in findings))
    return {"file": source, "score": score, "findings": findings}


def audit_policy(document: dict, source: str) -> dict:
    if any(key in document for key, *_ in ACCOUNT_LISTS):
        return audit_account(document, source)
    if "Statement" not in document and is_template(document):
        return audit_found((found for name, item in document["Resources"].items() if isinstance(item, dict)
                            for found in embedded(plain(item.get("Properties")), f"Resources.{name}.Properties")),
                           source)
    if "format_version" in document and ("planned_values" in document or "values" in document):
        return audit_terraform(document, source)
    if "Statement" not in document and isinstance(document.get("bindings"), list):
        return audit_bindings(document, source)
    if "Statement" not in document and (role := azure_role(document)) is not None:
        return audit_azure(*role, source)
    findings = []
    statements = document.get("Statement", document.get("statements", []))
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        return {
            "file": source,
            "score": 0,
            "findings": [finding(
                "structure",
                "high",
                "$",
                "No policy statements found",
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
        principals = list(principal_names(statement.get("Principal", statement.get("principal"))))
        condition = statement.get("Condition", statement.get("condition"))

        # A wildcard in a Deny takes access away, so only grants are reported.
        for action in actions if effect != "deny" else []:
            action = str(action)
            if action == "*" or action.endswith(":*"):
                findings.append(finding(
                    "permissions",
                    "high",
                    f"{prefix}.Action",
                    f"Wildcard action: {action}",
                    "Replace wildcard actions with the minimum explicit actions required.",
                ))

        # In a KMS key policy, the only kind with KMS actions and a principal, "*" is that one key.
        own_key = bool(principals) and bool(actions) and all(
            str(action).lower().startswith("kms:") for action in actions)
        narrowable = effect != "deny" and not own_key and not needs_any_resource(actions)
        for resource in resources if narrowable else []:
            resource = str(resource)
            if broad_resource(resource):
                findings.append(finding(
                    "permissions",
                    "high",
                    f"{prefix}.Resource",
                    f"Wildcard resource: {resource}",
                    "Scope resource access to specific identifiers or narrowly defined patterns.",
                ))

        for principal in principals if effect != "deny" and not limited(condition) else []:
            # "arn:aws:iam::*:root" is every AWS account there is.
            if principal in ("*", "everyone") or re.fullmatch(r"arn:[^:]*:iam::\*:(?:root|\*)", principal):
                findings.append(finding(
                    "identity",
                    "high",
                    f"{prefix}.Principal",
                    "Broad principal wildcard",
                    "Replace public or broad principals with named identities, roles, or groups.",
                ))

        if effect == "allow" and not condition and not needs_any_resource(actions):
            if "*" in [str(action) for action in actions] or (
                    not own_key and "*" in [str(resource) for resource in resources]):
                findings.append(finding(
                    "permissions",
                    "high",
                    f"{prefix}.Condition",
                    "Wildcard allow statement has no condition",
                    "Remove the wildcard grant or require a documented conditional restriction.",
                ))

        for key in ("NotAction", "NotResource", "NotPrincipal"):
            if effect == "allow" and key in statement:
                findings.append(finding(
                    "permissions",
                    "high",
                    f"{prefix}.{key}",
                    f"Allow with {key} grants everything except what is listed",
                    "List what is allowed instead of what is excluded.",
                ))

        if effect in {"allow", "deny"} and not actions and "NotAction" not in statement:
            findings.append(finding(
                "structure",
                "medium",
                f"{prefix}.Action",
                f"{effect} statement has no action",
                "Define explicit actions for the statement.",
            ))

        if effect == "allow" and grants(actions, ["iam:passrole"]) and every_identity(resources):
            findings.append(finding(
                "permissions",
                "high",
                f"{prefix}.Resource",
                "iam:PassRole on every role",
                "Name the roles that may be passed.",
            ))

        if effect == "allow" and grants(actions, ["iam:createpolicyversion", "iam:attachuserpolicy", "iam:attachrolepolicy", "iam:putuserpolicy", "iam:putrolepolicy", "iam:updateassumerolepolicy", "iam:createaccesskey", "iam:deleteuserpermissionsboundary", "iam:deleterolepermissionsboundary",
                                                "iam:setdefaultpolicyversion", "iam:attachgrouppolicy", "iam:putgrouppolicy",
                                                "iam:addusertogroup", "iam:createloginprofile", "iam:updateloginprofile"]) and every_identity(resources):
            findings.append(finding(
                "permissions",
                "high",
                f"{prefix}.Action",
                "Can raise its own permissions",
                "Limit the resources these IAM actions apply to.",
            ))

        if effect == "allow" and grants(actions, ["cloudtrail:stoplogging", "cloudtrail:deletetrail", "guardduty:deletedetector",
                                                "cloudtrail:puteventselectors", "config:stopconfigurationrecorder",
                                                "config:deleteconfigurationrecorder"]):
            findings.append(finding(
                "permissions",
                "high",
                f"{prefix}.Action",
                "Can switch off audit logging",
                "Keep this for a break-glass role only.",
            ))

        if effect == "allow" and not condition and grants(actions, ["secretsmanager:getsecretvalue", "ssm:getparameter", "ssm:getparameters", "ssm:getparametersbypath"]) and "*" in map(str, resources):
            findings.append(finding(
                "permissions",
                "high",
                f"{prefix}.Action",
                "Can read every secret",
                "Name the secrets or parameters that may be read.",
            ))

        if effect == "allow" and not condition and grants(actions, ["s3:putbucketpolicy", "s3:putbucketacl", "s3:putbucketpublicaccessblock", "s3:putaccountpublicaccessblock"]) and "*" in map(str, resources):
            findings.append(finding(
                "permissions",
                "high",
                f"{prefix}.Action",
                "Can make any bucket public",
                "Name the buckets, or leave these actions to administrators.",
            ))

        # In a key policy "*" is that one key, so only other policies count.
        if (effect == "allow" and not condition and not own_key and "*" in map(str, resources)
                and grants(actions, ["kms:schedulekeydeletion", "kms:disablekey"])):
            findings.append(finding(
                "permissions",
                "high",
                f"{prefix}.Action",
                "Can disable or delete every encryption key",
                "Keep key deletion for a break-glass role and name the keys.",
            ))

        if effect == "allow" and not condition and "*" in map(str, resources) and grants(actions, [
                "ssm:sendcommand", "ssm:startsession"]):
            findings.append(finding(
                "permissions",
                "high",
                f"{prefix}.Action",
                "Can run commands on every server",
                "Name the instances, or require a tag in a condition.",
            ))

        if effect == "allow" and not condition and "*" in map(str, resources) and grants(actions, [
                "lambda:updatefunctioncode"]):
            findings.append(finding(
                "permissions",
                "high",
                f"{prefix}.Action",
                "Can change the code of every function",
                "Name the functions a deploy may update.",
            ))

        if effect == "allow" and not condition and "*" in map(str, resources) and grants(actions, [
                "backup:deleterecoverypoint", "backup:deletebackupvault", "rds:deletedbsnapshot", "rds:deletedbclustersnapshot", "ec2:deletesnapshot", "dynamodb:deletebackup"]):
            findings.append(finding(
                "permissions",
                "high",
                f"{prefix}.Action",
                "Can delete backups and snapshots",
                "Keep backup deletion for a break-glass role.",
            ))

        if effect == "allow" and not condition and "*" in map(str, resources) and grants(actions, [
                "ec2:modifysnapshotattribute", "ec2:modifyimageattribute", "rds:modifydbsnapshotattribute", "rds:modifydbclustersnapshotattribute"]):
            findings.append(finding(
                "permissions",
                "high",
                f"{prefix}.Action",
                "Can share disk and database snapshots with other accounts",
                "Name the snapshots, or remove the sharing action.",
            ))

        if effect == "allow" and not condition and "*" in map(str, resources) and grants(actions, [
                "s3:deletebucket", "dynamodb:deletetable", "rds:deletedbinstance", "rds:deletedbcluster"]):
            findings.append(finding(
                "permissions",
                "high",
                f"{prefix}.Action",
                "Can delete every database or bucket",
                "Name the resources, or keep deletion for an administrator.",
            ))

        if effect == "allow" and not condition and "*" in map(str, resources) and grants(actions, [
                "organizations:leaveorganization", "organizations:closeaccount"]):
            findings.append(finding(
                "permissions",
                "high",
                f"{prefix}.Action",
                "Can leave or close the AWS organisation account",
                "Deny this action; only the management account should decide it.",
            ))

        if effect == "allow" and not condition and "*" in map(str, resources) and grants(actions, [
                "logs:deleteloggroup", "logs:deletelogstream", "ec2:deleteflowlogs", "securityhub:disablesecurityhub", "guardduty:disassociatefrommasteraccount"]):
            findings.append(finding(
                "permissions",
                "high",
                f"{prefix}.Action",
                "Can delete logs and switch off security monitoring",
                "Keep this for a break-glass role only.",
            ))

        if effect == "allow" and grants(actions, ["sts:assumerole"]) and every_identity(resources):
            findings.append(finding(
                "identity",
                "high",
                f"{prefix}.Resource",
                "Can assume every role",
                "List the role ARNs that may be assumed.",
            ))

        if (effect == "allow" and grants(actions, ["sts:assumerolewithwebidentity"])
                and any("token.actions.githubusercontent.com" in p for p in principals)):
            subjects = list(condition_values(condition, "token.actions.githubusercontent.com:sub".__eq__))
            if not subjects or any(s == "*" or s.startswith("repo:*") for s in subjects):
                findings.append(finding(
                    "identity",
                    "high",
                    f"{prefix}.Condition",
                    "Any GitHub repository can assume this role",
                    "Require token.actions.githubusercontent.com:sub to name your repository.",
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


def read_text(path: Path) -> str:
    """UTF-8, or the UTF-16 that Windows PowerShell writes for "aws ... > file.json"."""
    data = path.read_bytes()
    return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")


def unwrap(document):
    """The policy inside the output of common AWS CLI "get" commands."""
    if not isinstance(document, dict) or "Statement" in document or "statements" in document:
        return document
    for outer in ("PolicyVersion", "Role"):
        if isinstance(document.get(outer), dict):
            document = document[outer]
    # SQS and SNS put the policy among the other attributes.
    if isinstance(document.get("Attributes"), dict):
        document = document["Attributes"]
    for key in ("Document", "AssumeRolePolicyDocument", "PolicyDocument", "Policy",
                "ResourcePolicy", "policyText"):  # Secrets Manager and ECR
        inner = document.get(key)
        if isinstance(inner, str):
            inner = json.loads(inner)
        if isinstance(inner, dict):
            return inner
    return document


def expand(names):
    """Files as given, and every matching file inside any folder."""
    found = []
    for name in names:
        path = Path(name)
        if not path.is_dir():
            found.append(name)
            continue
        inside = sorted(str(p) for p in path.rglob("*")
                        if p.is_file() and (p.suffix == ".json"))
        if not inside:
            raise ValueError(f"no JSON files in {name}")
        found += inside
    return found


def rows(reports):
    """(file, line or None, place, finding) for each finding."""
    for report in reports:
        for item in report["findings"]:
            yield report["file"], None, f"{report['file']} {item['path']}", item


def markdown(found):
    cell = lambda text: str(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    table = [f"| {item['severity']} | {cell(place)} | {cell(item['evidence'])} | {cell(item['recommendation'])} |"
             for _, _, place, item in found]
    if not table:
        return "No risky patterns found."
    return "\n".join(["| Severity | Where | Finding | What to do |", "|---|---|---|---|", *table])


def annotations(found):
    """GitHub Actions workflow commands, so findings show up on the pull request."""
    def escape(text, extra=""):
        for char in "%\r\n" + extra:
            text = text.replace(char, f"%{ord(char):02X}")
        return text

    for file, line, place, item in found:
        where = "file=" + escape(file, ":,") + (f",line={line}" if line else "")
        level = {"high": "error", "medium": "warning"}.get(item["severity"], "notice")
        yield f"::{level} {where}::{escape(place + ': ' + item['evidence'])}"


def sarif(found):
    """SARIF 2.1.0, which GitHub code scanning and most security dashboards read."""
    rules, results = {}, []
    for file, line, place, item in found:
        # The advice is the same for every hit of one check, so it names the rule.
        rule = re.sub(r"[^a-z0-9]+", "-", item["recommendation"].lower()).strip("-")[:60]
        rules[rule] = {"id": rule, "shortDescription": {"text": item["recommendation"]}}
        location = {"artifactLocation": {"uri": quote("stdin" if file == "-" else Path(file).as_posix())}}
        location["region"] = {"startLine": line or 1}
        results.append({
            "ruleId": rule,
            "level": {"high": "error", "medium": "warning"}.get(item["severity"], "note"),
            "message": {"text": f"{place}: {item['evidence']}"},
            "locations": [{"physicalLocation": location}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "policy-lens", "rules": list(rules.values())}}, "results": results}],
    }


def finding_key(file, item):
    """What makes a finding the same one next week: line numbers are left out, as they move."""
    evidence = re.sub(r" on line \d+$", "", item["evidence"])
    return (file.replace("\\", "/").removeprefix("./"), steady(item["path"]), evidence)


def steady(place):
    """A place without statement numbers, which shift when one is added above."""
    place = re.sub(r":\d+$", "", place.replace("\\", "/"))
    return re.sub(r"\[\d+\]", "", place).removeprefix("./")


def read_baseline(path):
    try:
        entries = json.loads(Path(path).read_text(encoding="utf-8"))
        # Files written by earlier versions still hold the statement numbers.
        return Counter((str(file), steady(str(place)), str(evidence)) for file, place, evidence in entries)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{path} is not a baseline file: {error}") from None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Offline authorization policy linter.")
    parser.add_argument("files", nargs="+")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", dest="as_json")
    output.add_argument("--markdown", action="store_true", help="a table for pull requests and reports")
    output.add_argument("--github", action="store_true", help="GitHub Actions annotations")
    output.add_argument("--sarif", action="store_true", help="for code scanning dashboards")
    parser.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="high",
                        help="lowest severity that gives exit status 1")
    parser.add_argument("--ignore", action="append", default=[], metavar="TEXT",
                        help="leave out findings whose path or evidence contains TEXT (repeatable)")
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument("--write-baseline", metavar="FILE", help="record today's findings, then exit")
    baseline.add_argument("--baseline", metavar="FILE", help="report only findings that are not in FILE")
    args = parser.parse_args(argv)

    reports = []
    failed = False
    try:
        names = expand(args.files)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    for name in names:
        path = Path(name)
        # One unreadable file, such as an unfilled template, must not hide the rest.
        try:
            text = sys.stdin.read().lstrip("\ufeff") if name == "-" else read_text(path)
            document = unwrap(json.loads(text))
            if isinstance(document, list) and document and all(
                    isinstance(role, dict) and azure_role(role) for role in document):
                reports.append(audit_role_list(document, str(path)))
                continue
            if not isinstance(document, dict):
                raise ValueError("policy must be a JSON object")
            reports.append(audit_policy(document, str(path)))
        except (OSError, ValueError, RecursionError) as error:
            print(f"Error: {path}: {error}", file=sys.stderr)
            failed = True
    if failed and not reports:
        return 2

    if args.ignore:
        ignored = 0
        for report in reports:
            kept = [f for f in report["findings"]
                    if not any(text in f"{f['path']} {f['evidence']}" for text in args.ignore if text)]
            removed = len(report["findings"]) - len(kept)
            if removed:
                ignored += removed
                report["findings"] = kept
                report["score"] = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}[f["severity"]] for f in kept))
        print(f"Ignored {ignored} finding(s)", file=sys.stderr)
    if args.write_baseline:
        if failed:
            print("Error: no baseline written, because a file could not be read", file=sys.stderr)
            return 2
        keys = sorted(finding_key(report["file"], item) for report in reports for item in report["findings"])
        try:
            Path(args.write_baseline).write_text(json.dumps(keys, indent=2) + "\n", encoding="utf-8")
        except OSError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        print(f"Recorded {len(keys)} finding(s) in {args.write_baseline}", file=sys.stderr)
        return 0
    if args.baseline:
        try:
            known = read_baseline(args.baseline)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        for report in reports:
            new = []
            for item in report["findings"]:
                key = finding_key(report["file"], item)
                # Each record covers one finding, so a second identical one is still new.
                if known[key] > 0:
                    known[key] -= 1
                else:
                    new.append(item)
            report["findings"] = new
            report["score"] = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}.get(f["severity"], 0) for f in new))
    if args.as_json:
        print(json.dumps(reports, indent=2))
    elif args.sarif:
        print(json.dumps(sarif(rows(reports)), indent=2))
    elif args.github:
        for command in annotations(rows(reports)):
            print(command)
    elif args.markdown:
        print(markdown(rows(reports)))
    else:
        for report in reports:
            print(f"{report['file']}: score {report['score']}/100")
            if not report["findings"]:
                print("  No risky patterns found")
            for item in report["findings"]:
                print(f"  [{item['severity']}] {item['path']} — {item['evidence']}")
                print(f"    {item['recommendation']}")
    levels = {"high": {"high"}, "medium": {"high", "medium"},
              "low": {"high", "medium", "low"}, "never": set()}[args.fail_on]
    # An unread file means the audit is incomplete, whatever the others showed.
    if failed:
        return 2
    return 1 if any(item["severity"] in levels for item in [item for report in reports for item in report["findings"]]) else 0


def run():
    """main(), but quiet when the reader of a pipe stops early, as `head` does."""
    # Redirected output on Windows cannot hold every letter that a name can.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = main()
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Send what is still buffered nowhere, so that exiting stays quiet too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    raise SystemExit(run())
