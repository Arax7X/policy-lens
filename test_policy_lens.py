import contextlib
import io
import json
import tempfile
from pathlib import Path
import unittest
from urllib.parse import quote

import policy_lens


class PolicyLensTests(unittest.TestCase):
    def test_wildcard_policy_finding(self):
        report = policy_lens.audit_policy({
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "*",
                "Resource": "*",
            }],
        }, "test.json")
        categories = {item["category"] for item in report["findings"]}
        self.assertIn("identity", categories)
        self.assertIn("permissions", categories)

    def test_scoped_policy_is_clean(self):
        report = policy_lens.audit_policy({
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::123456789012:role/App"},
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::bucket/file",
                "Condition": {"StringEquals": {"AWS:Username": "app"}},
            }],
        }, "test.json")
        self.assertEqual(report["findings"], [])

    def test_missing_effect_finding(self):
        report = policy_lens.audit_policy({
            "Statement": [{"Action": "s3:GetObject", "Resource": "*"}],
        }, "test.json")
        self.assertTrue(report["findings"])

class Regressions(unittest.TestCase):
    def evidence(self, document):
        return " | ".join(f["evidence"] for f in policy_lens.audit_policy(document, "x")["findings"])

    def one(self, **statement):
        return self.evidence({"Statement": [statement]})

    def test_public_principal_written_as_object(self):
        text = self.one(Effect="Allow", Principal={"AWS": ["*"]}, Action="s3:GetObject",
                        Resource="arn:aws:s3:::b/x")
        self.assertIn("Broad principal", text)

    def test_wildcard_deny_is_not_a_risk(self):
        self.assertEqual(self.one(Effect="Deny", Action="*", Resource="*"), "")

    def test_allow_with_not_action(self):
        self.assertIn("NotAction", self.one(Effect="Allow", NotAction="iam:*", Resource="x"))

    def test_policy_without_statements_is_not_clean(self):
        for document in ({}, {"Statement": []}):
            self.assertIn("No policy statements", self.evidence(document))

class PassRole(unittest.TestCase):
    def test_rule(self):
        report = policy_lens.audit_policy({"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}, "p.json")
        self.assertIn("iam:PassRole on every role", [f["evidence"] for f in report["findings"]])

class Escalation(unittest.TestCase):
    def test_rule(self):
        report = policy_lens.audit_policy({"Statement": [{"Effect": "Allow", "Action": "iam:AttachUserPolicy", "Resource": "*"}]}, "p.json")
        self.assertIn("Can raise its own permissions", [f["evidence"] for f in report["findings"]])

class Audit(unittest.TestCase):
    def test_rule(self):
        report = policy_lens.audit_policy({"Statement": [{"Effect": "Allow", "Action": "cloudtrail:StopLogging", "Resource": "arn:aws:cloudtrail:x:1:trail/a"}]}, "p.json")
        self.assertIn("Can switch off audit logging", [f["evidence"] for f in report["findings"]])

class Assume(unittest.TestCase):
    def test_rule(self):
        report = policy_lens.audit_policy({"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}]}, "p.json")
        self.assertIn("Can assume every role", [f["evidence"] for f in report["findings"]])

class FailOn(unittest.TestCase):
    def test_option_is_checked(self):
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            policy_lens.main(["--fail-on", "sometimes", "x"])

class Folders(unittest.TestCase):
    def test_empty_folder_is_an_error(self):
        import tempfile
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(ValueError):
            policy_lens.expand([folder])

class Ignore(unittest.TestCase):
    def test_empty_text_hides_nothing(self):
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            policy_lens.main(["--ignore", "", "--fail-on", "never", __file__ + ".missing"])
        self.assertNotIn("Ignored 1", err.getvalue())

class DeeplyNested(unittest.TestCase):
    def test_no_crash(self):
        import contextlib, io, sys, tempfile, policy_lens
        from pathlib import Path
        from unittest import mock
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stderr(io.StringIO()):
            path = Path(folder) / "p.json"
            path.write_text("[" * 100000)
            self.assertEqual(policy_lens.main([str(path)]), 2)


class LogGroupArns(unittest.TestCase):
    def test_named_log_group_is_not_a_wildcard(self):
        self.assertFalse(policy_lens.broad_resource("arn:aws:logs:eu-west-1:123456789012:log-group:/aws/lambda/app:*"))

    def test_whole_service_is_still_reported(self):
        for resource in ("*", "arn:aws:s3:::*", "arn:aws:logs:eu-west-1:1:log-group:*", "arn:aws:iam::1:*"):
            self.assertTrue(policy_lens.broad_resource(resource), resource)


class WildcardActions(unittest.TestCase):
    def test_partial_wildcard_covers_dangerous_actions(self):
        report = policy_lens.audit_policy({"Statement": [{"Effect": "Allow", "Action": "iam:Attach*", "Resource": "*"}]}, "p.json")
        self.assertIn("Can raise its own permissions", [f["evidence"] for f in report["findings"]])

    def test_read_only_wildcard_does_not(self):
        report = policy_lens.audit_policy({"Statement": [{"Effect": "Allow", "Action": "iam:Get*", "Resource": "*"}]}, "p.json")
        self.assertNotIn("Can raise its own permissions", [f["evidence"] for f in report["findings"]])


class CliOutput(unittest.TestCase):
    statement = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/x"}]}

    def test_get_policy_version(self):
        self.assertEqual(policy_lens.unwrap({"PolicyVersion": {"Document": self.statement}}), self.statement)

    def test_get_role(self):
        self.assertEqual(policy_lens.unwrap({"Role": {"AssumeRolePolicyDocument": self.statement}}), self.statement)

    def test_get_bucket_policy_string(self):
        import json
        self.assertEqual(policy_lens.unwrap({"Policy": json.dumps(self.statement)}), self.statement)

class EveryRole(unittest.TestCase):
    def evidence(self, action, resource):
        report = policy_lens.audit_policy({"Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]}, "p")
        return [f["evidence"] for f in report["findings"]]

    def test_an_arn_naming_every_role(self):
        arn = "arn:aws:iam::123456789012:role/*"
        self.assertIn("iam:PassRole on every role", self.evidence("iam:PassRole", arn))
        self.assertIn("Can assume every role", self.evidence("sts:AssumeRole", "arn:aws:iam::*:role/*"))
        self.assertIn("Can raise its own permissions", self.evidence("iam:PutRolePolicy", arn))
        self.assertEqual(self.evidence("iam:PassRole", "arn:aws:iam::123456789012:role/app-*"), [])
class BroadArns(unittest.TestCase):
    def test_every_object_of_a_kind(self):
        for arn in ("arn:aws:s3:::*/*", "arn:aws:dynamodb:*:*:table/*", "arn:aws:ssm:us-east-1:123456789012:parameter/*"):
            self.assertTrue(policy_lens.broad_resource(arn), arn)
        for arn in ("arn:aws:s3:::reports/*", "arn:aws:dynamodb:*:*:table/orders", "arn:aws:s3:::reports/2026/*"):
            self.assertFalse(policy_lens.broad_resource(arn), arn)
class ActionsThatNeedStar(unittest.TestCase):
    def findings(self, actions):
        return policy_lens.audit_policy({"Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}, "p")["findings"]

    def test_star_is_fine_when_aws_requires_it(self):
        self.assertEqual(self.findings(["ecr:GetAuthorizationToken", "ec2:DescribeInstances"]), [])
        self.assertTrue(self.findings(["ecr:GetAuthorizationToken", "ecr:BatchGetImage"]))
        self.assertTrue(self.findings("ec2:*"))
class LimitedPrincipals(unittest.TestCase):
    def found(self, condition):
        statement = {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sns:Publish",
                     "Resource": "arn:aws:sns:us-east-1:123456789012:t", "Condition": condition}
        return [f["evidence"] for f in policy_lens.audit_policy({"Statement": [statement]}, "p")["findings"]]

    def test_a_condition_that_names_the_owner(self):
        self.assertEqual(self.found({"StringEquals": {"AWS:SourceOwner": "123456789012"}}), [])
        self.assertEqual(self.found({"StringEquals": {"aws:PrincipalOrgID": "o-example"}}), [])

    def test_conditions_that_do_not_limit_who(self):
        for condition in ({"Bool": {"aws:SecureTransport": "true"}},
                          {"StringNotEquals": {"aws:SourceAccount": "123456789012"}},
                          {"StringLike": {"aws:PrincipalArn": "*"}}):
            self.assertEqual(self.found(condition), ["Broad principal wildcard"], condition)
class GitHubTrust(unittest.TestCase):
    provider = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"

    def found(self, pairs):
        statement = {"Effect": "Allow", "Principal": {"Federated": self.provider},
                     "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringLike": pairs}}
        return [f["evidence"] for f in policy_lens.audit_policy({"Statement": [statement]}, "p")["findings"]]

    def test_the_repository_must_be_named(self):
        warning = ["Any GitHub repository can assume this role"]
        key = "token.actions.githubusercontent.com:sub"
        self.assertEqual(self.found({"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}), warning)
        self.assertEqual(self.found({key: "repo:*"}), warning)
        self.assertEqual(self.found({key: "repo:example-org/app:*"}), [])


class MoreEscalationTests(unittest.TestCase):
    def evidence(self, action):
        document = {"Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]}
        return [f["evidence"] for f in policy_lens.audit_policy(document, "p")["findings"]]

    def test_permission_raising_actions(self):
        for action in ("iam:AddUserToGroup", "iam:UpdateLoginProfile", "iam:SetDefaultPolicyVersion"):
            self.assertIn("Can raise its own permissions", self.evidence(action), action)

    def test_audit_recording(self):
        self.assertIn("Can switch off audit logging", self.evidence("config:StopConfigurationRecorder"))


class MarkdownTests(unittest.TestCase):
    def output(self, *flags):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "p.json"
            target.write_text('{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                policy_lens.main([str(target), *flags])
        return out.getvalue()

    def test_table(self):
        out = self.output("--markdown")
        self.assertTrue(out.startswith("| Severity | Where |"), out)
        self.assertGreater(len(out.splitlines()), 2)


class AnnotationTests(unittest.TestCase):
    def output(self, *flags):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "p.json"
            target.write_text('{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                policy_lens.main([str(target), *flags])
        return out.getvalue()

    def test_commands(self):
        lines = self.output("--github").splitlines()
        self.assertTrue(lines)
        for line in lines:
            self.assertRegex(line, r"^::(error|warning|notice) file=[^\n]+::")


class SarifTests(unittest.TestCase):
    def output(self, *flags):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "p.json"
            target.write_text('{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                policy_lens.main([str(target), *flags])
        return out.getvalue()

    def test_shape(self):
        import json
        run = json.loads(self.output("--sarif"))["runs"][0]
        rules = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        self.assertTrue(run["results"])
        for result in run["results"]:
            self.assertIn(result["ruleId"], rules)
            self.assertGreaterEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 1)


class StdinTests(unittest.TestCase):
    def test_dash_reads_the_pipe(self):
        import contextlib, io, json, sys
        from unittest import mock
        with mock.patch.object(sys, "stdin", io.StringIO('{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}')):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                policy_lens.main(["-", "--json"])
        self.assertTrue(json.loads(out.getvalue())[0]["findings"])


class BaselineTests(unittest.TestCase):
    def test_known_findings_are_hidden_and_new_ones_are_not(self):
        import contextlib, io, json, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            target = folder / "p.json"
            target.write_text('{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}', encoding="utf-8")
            known = str(folder / "baseline.json")

            def run(*flags):
                with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                    code = policy_lens.main([str(target), *flags])
                return code, out.getvalue()

            self.assertEqual(run("--write-baseline", known)[0], 0)
            code, out = run("--baseline", known, "--json")
            self.assertEqual(code, 0)
            reports = json.loads(out)
            self.assertEqual((reports[0])["findings"], [])
            entries = json.loads(Path(known).read_text())
            Path(known).write_text(json.dumps(entries[1:]))
            code, out = run("--baseline", known, "--json", "--fail-on", "low")
            self.assertEqual(code, 1)
            Path(known).write_text("not json")
            self.assertEqual(run("--baseline", known)[0], 2)


class UnreadableFileTests(unittest.TestCase):
    def test_the_other_files_are_still_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "a.json").write_text('{"Statement": [%{ for x }]}', encoding="utf-8")
            (folder / "b.json").write_text(
                '{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}', encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = policy_lens.main([directory])
            self.assertEqual(code, 2)
            self.assertIn("Wildcard action", out.getvalue())
            self.assertIn("a.json", err.getvalue())


class NetworkLimitTests(unittest.TestCase):
    def public(self, condition):
        report = policy_lens.audit_policy({"Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::site/a", "Condition": condition}]}, "p")
        return [f for f in report["findings"] if f["category"] == "identity"]

    def test_address_ranges_and_caller_accounts_limit_a_public_principal(self):
        self.assertEqual(self.public({"IpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}}), [])
        self.assertEqual(self.public({"StringEquals": {"kms:CallerAccount": "123456789012"}}), [])
        self.assertTrue(self.public({"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}))
        self.assertTrue(self.public({"NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"}}))


class KeyPolicyTests(unittest.TestCase):
    def evidence(self, **statement):
        report = policy_lens.audit_policy(
            {"Statement": [{"Effect": "Allow", "Resource": "*", **statement}]}, "p")
        return [f["evidence"] for f in report["findings"]]

    def test_star_means_this_key(self):
        root = {"AWS": "arn:aws:iam::123456789012:root"}
        self.assertEqual(self.evidence(Principal=root, Action=["kms:Encrypt", "kms:Decrypt"]), [])
        self.assertEqual(self.evidence(Principal=root, Action="kms:*"), ["Wildcard action: kms:*"])
        # An identity policy has no principal, so there "*" is every key.
        self.assertIn("Wildcard resource: *", self.evidence(Action="kms:Decrypt"))


class BaselineOrderTests(unittest.TestCase):
    def test_a_new_first_statement_does_not_bring_old_findings_back(self):
        import json
        old = {"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::b/x"}
        new = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/y"}
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "p.json"
            known = Path(directory) / "baseline.json"

            def run(statements, *flags):
                target.write_text(json.dumps({"Statement": statements}), encoding="utf-8")
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    return policy_lens.main([str(target), *flags])

            run([old], "--write-baseline", str(known))
            self.assertEqual(run([new, old], "--baseline", str(known)), 0)
            # A second copy of a known finding is still new.
            self.assertEqual(run([old, old], "--baseline", str(known)), 1)
            # A baseline written before numbers were left out.
            known.write_text(known.read_text().replace("Statement.", "Statement[0]."), encoding="utf-8")
            self.assertEqual(run([new, old], "--baseline", str(known)), 0)


class AccountDetailsTests(unittest.TestCase):
    def test_every_policy_of_an_account_is_checked_and_named(self):
        wide = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::logs/*"}]}
        document = {
            "UserDetailList": [{"UserName": "ana", "UserPolicyList": [{"PolicyName": "own", "PolicyDocument": wide}]}],
            "GroupDetailList": [],
            "RoleDetailList": [
                {"RoleName": "open", "Path": "/", "RolePolicyList": [], "AssumeRolePolicyDocument": {
                    "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}},
                {"RoleName": "AWSServiceRoleForX", "Path": "/aws-service-role/x.amazonaws.com/",
                 "RolePolicyList": [{"PolicyName": "locked", "PolicyDocument": wide}]},
            ],
            "Policies": [
                {"PolicyName": "mine", "Arn": "arn:aws:iam::123456789012:policy/mine", "PolicyVersionList": [
                    {"IsDefaultVersion": False, "Document": wide},
                    {"IsDefaultVersion": True, "Document": quote(json.dumps(wide))}]},
                {"PolicyName": "AdministratorAccess", "Arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                 "PolicyVersionList": [{"IsDefaultVersion": True, "Document": wide}]},
            ],
        }
        report = policy_lens.audit_policy(document, "account.json")
        self.assertEqual([f["path"] for f in report["findings"]], [
            "User/ana policy own Statement[0].Action",
            "Role/open trust Statement[0].Principal",
            "Policy/mine Statement[0].Action",
        ])


class NotPublic(unittest.TestCase):
    def public(self, condition):
        document = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Condition": condition,
                                   "Action": "elasticfilesystem:ClientMount", "Resource": "arn:aws:s3:::b/k"}]}
        return any(f["category"] == "identity" for f in policy_lens.audit_policy(document, "p.json")["findings"])

    def test_more_conditions_that_aws_counts_as_not_public(self):
        self.assertFalse(self.public({"Bool": {"elasticfilesystem:AccessedViaMountTarget": "true"}}))
        self.assertFalse(self.public({"StringLike": {"aws:userid": "AROAEXAMPLE:*"}}))
        self.assertFalse(self.public({"ArnLike": {"s3:DataAccessPointArn": "arn:aws:s3:us-east-1:123456789012:accesspoint/a"}}))
        self.assertTrue(self.public({"Bool": {"elasticfilesystem:AccessedViaMountTarget": "false"}}))


class MoreCliOutput(unittest.TestCase):
    def test_policies_from_secrets_manager_ecr_sqs_and_sns(self):
        policy = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage",
                                            "Resource": "arn:aws:sqs:us-east-1:123456789012:q"}]})
        for output in ({"ResourcePolicy": policy}, {"policyText": policy},
                       {"Attributes": {"Policy": policy, "QueueArn": "x"}}):
            report = policy_lens.audit_policy(policy_lens.unwrap(output), "o.json")
            self.assertEqual([f["category"] for f in report["findings"]], ["identity"], output)


class EverySecret(unittest.TestCase):
    def found(self, actions, resource):
        report = policy_lens.audit_policy({'Statement': [{'Effect': 'Allow', 'Action': actions, 'Resource': resource}]}, 'p.json')
        return 'Can read every secret' in [f['evidence'] for f in report['findings']]

    def test_it(self):
        self.assertTrue(self.found('secretsmanager:GetSecretValue', '*'))
        self.assertFalse(self.found('secretsmanager:GetSecretValue', 'arn:aws:secretsmanager:eu-west-1:123456789012:secret:app-abc'))
        self.assertFalse(self.found('s3:GetObject', '*'))


class BucketsPublic(unittest.TestCase):
    def found(self, actions, resource):
        report = policy_lens.audit_policy({'Statement': [{'Effect': 'Allow', 'Action': actions, 'Resource': resource}]}, 'p.json')
        return 'Can make any bucket public' in [f['evidence'] for f in report['findings']]

    def test_it(self):
        self.assertTrue(self.found('s3:PutBucketPolicy', '*'))
        self.assertFalse(self.found('s3:PutBucketPolicy', 'arn:aws:s3:::reports'))
        self.assertFalse(self.found('s3:GetObject', '*'))


class Boundary(unittest.TestCase):
    def found(self, actions, resource):
        report = policy_lens.audit_policy({'Statement': [{'Effect': 'Allow', 'Action': actions, 'Resource': resource}]}, 'p.json')
        return 'Can raise its own permissions' in [f['evidence'] for f in report['findings']]

    def test_it(self):
        self.assertTrue(self.found('iam:DeleteRolePermissionsBoundary', '*'))
        self.assertFalse(self.found('iam:DeleteRolePermissionsBoundary', 'arn:aws:iam::123456789012:role/one'))
        self.assertFalse(self.found('s3:GetObject', '*'))


class KeyDeletion(unittest.TestCase):
    def found(self, resource, **extra):
        statement = {"Effect": "Allow", "Action": "kms:ScheduleKeyDeletion", "Resource": resource, **extra}
        report = policy_lens.audit_policy({"Statement": [statement]}, "p.json")
        return "Can disable or delete every encryption key" in [f["evidence"] for f in report["findings"]]

    def test_it(self):
        self.assertTrue(self.found("*"))
        self.assertFalse(self.found("arn:aws:kms:eu-west-1:123456789012:key/abc"))
        self.assertFalse(self.found("*", Principal={"AWS": "arn:aws:iam::123456789012:root"}))


if __name__ == "__main__":
    unittest.main()
