# Changelog

## Unreleased

- Google Cloud roles that can give themselves any role, such as `roles/resourcemanager.projectIamAdmin`, are reported.
- A condition such as `aws:PrincipalArn: arn:aws:iam::*:role/*`, which every account matches, no longer counts as a limit.
- A principal such as `arn:aws:iam::*:root`, which is every AWS account, is reported.
- Checks the whole list that `az role definition list` prints, naming the role in each finding.
- Redirected output on Windows no longer crashes on names with letters outside its codepage.
- Cutting the output short, as with `| head`, no longer ends in an error.
- Azure roles that can run commands on virtual machines are reported.
- Gmail accounts with the owner or editor role are reported.
- README lists the supported clouds.
- Azure role definitions are checked for wildcard and access-granting actions.
- Google Cloud IAM policies are checked for public members and broad roles.
- Checks the policies in Terraform plans and state, from `terraform show -json`.
- Checks every policy inside a CloudFormation template written in JSON.
- Reads UTF-16 files, which Windows PowerShell writes.
- Report deleting logs and security monitoring.
- Report leaving the AWS organisation.
- Report deletion of any database or bucket.
- Report sharing snapshots with other accounts.
- Report deletion of backups and snapshots.
- Report code changes to every function.
- Report commands on every server.
- Deleting or disabling any KMS key is reported.
- Removing permissions boundaries from any identity is reported.
- Changing the policy or public access of any bucket is reported.
- Access to every secret or parameter is reported.
- Reads the output of the Secrets Manager, ECR, SQS and SNS commands that show a policy.
- A public principal limited by `aws:userid`, `s3:DataAccessPointArn` or EFS mount targets is no longer reported.
- Checks a whole account from the output of `aws iam get-account-authorization-details`, naming the user, group, role or policy in each finding.
- Adding a statement above others no longer makes `--baseline` report old findings again. Existing baseline files still work.
- In a KMS key policy, `"Resource": "*"` means the key itself and is no longer reported as a wildcard.
- A `"*"` principal limited by `aws:SourceIp`, `kms:CallerAccount` or a similar condition is no longer reported as public.
- One file that cannot be parsed no longer hides the findings of the others, and the error names it. Exit status is still 2.
- Can run as a pre-commit hook.
- `--write-baseline` and `--baseline` report only findings that are new.
- Can be used as a GitHub Action.
- Can be installed with pipx or pip, which adds a `policy-lens` command.
- `-` reads from standard input.
- `--sarif` writes a report for GitHub code scanning.
- `--github` prints GitHub Actions annotations.
- `--markdown` prints a table of findings.
- More ways to raise permissions are reported, such as `iam:AddUserToGroup` and `iam:UpdateLoginProfile`, and more ways to switch off audit records.
- Flags a GitHub Actions trust policy that does not say which repository may assume the role.
- A `"*"` principal limited by a condition such as `aws:SourceOwner` or `aws:PrincipalOrgID`, as in default SNS topic policies, is no longer reported as public.
- `"Resource": "*"` is no longer reported when every action in the statement only works that way, such as `ecr:GetAuthorizationToken`.
- `arn:aws:s3:::*/*`, `table/*` and similar are reported as wildcard resources.
- `iam:PassRole`, `sts:AssumeRole` and escalation checks also apply to ARNs such as `role/*`.
- Reads the output of `aws iam get-policy-version`, `aws iam get-role` and `aws s3api get-bucket-policy` directly.
- Partial wildcards such as `iam:Attach*` are now matched against the dangerous actions.
- A log group ARN ending in `:*` is no longer reported as a wildcard resource.
- Very deeply nested input is reported as invalid instead of crashing.
- `--ignore TEXT` leaves out accepted findings.
- Flags `sts:AssumeRole` on every role.
- Flags actions that switch off audit logging.
- Flags IAM actions that allow privilege escalation.
- Flags `iam:PassRole` on every role.

## 0.1.0

- Initial wildcard and principal policy auditor
- JSON structure, effect, action, resource, and condition checks
- Text and JSON reports
