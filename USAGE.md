# PolicyLens

PolicyLens is an offline authorization-policy linter for identifying broad permissions before deployment.

## Checks

- Wildcard actions and resources
- Public or broad principals
- Allow statements without conditions
- Missing effects and actions
- JSON policy structure

## Usage

```bash
python3 policy_lens.py policy.json
python3 policy_lens.py policy.json --json
```

PolicyLens is read-only and does not execute policy code or call cloud APIs.

## Development

```bash
python3 -m unittest test_policy_lens.py
python3 -m py_compile policy_lens.py
```

## Newer checks

Also flags `iam:PassRole` on every role, IAM actions that raise permissions, actions that switch off audit logging, and GitHub Actions trust policies that do not name a repository.

## In pipelines

```sh
policy-lens policies/ --fail-on never
```

`--fail-on` sets the lowest severity that gives exit status 1: high (default), medium, low or never.

## Accepted findings

`--ignore TEXT` leaves out findings whose path or evidence contains the text, and recalculates the score. Repeat it for more than one. The number left out is printed to standard error.

## AWS CLI output

The output of `aws iam get-policy-version`, `aws iam get-role`, `aws s3api get-bucket-policy` and the Secrets Manager, ECR, SQS and SNS commands that show a resource policy can be checked as saved; the policy inside is found automatically.

## Azure role lists

```sh
az role definition list --custom-role-only true > roles.json
python3 policy_lens.py roles.json
```

Every role in the list is checked and named.

## CloudFormation templates

Every policy inside a JSON template, including the ones `cdk synth` writes to `cdk.out`, is checked and named by its resource. `Fn::Sub` is written out and both sides of `Fn::If` are checked; other functions are not worked out. YAML templates are not read.

## Terraform plans and state

```sh
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
python3 policy_lens.py plan.json
```

Every policy in the planned resources is checked and named by its address. A policy that Terraform cannot know until apply is listed as not checked (low). The plan can hold secrets, so keep it out of git.

## A whole AWS account

```sh
aws iam get-account-authorization-details > account.json
python3 policy_lens.py account.json
```

Every inline policy, trust policy and your own managed policies (default version) are checked, and each finding names the user, group, role or policy. AWS managed policies and the locked roles of AWS services are left out, as you cannot change them. The file describes your account, so keep it out of git.

## Markdown report

`--markdown` prints the findings as a table, ready for a pull request comment or a ticket.

## GitHub annotations

In a GitHub Actions step, `--github` marks each finding on the run and the pull request.

## GitHub code scanning

`--sarif --fail-on never` writes SARIF 2.1.0 for your policy files. Upload the file with `github/codeql-action/upload-sarif` to see findings under code scanning. The job needs the `security-events: write` permission.

## Reading from a pipe

Use `-` as the file name:

```sh
aws iam get-policy-version --policy-arn "$ARN" --version-id v1 | python3 policy_lens.py -
```

## Install as a command

```sh
pipx install git+https://github.com/Arax7X/policy-lens
policy-lens --help
```

`pip install` works too, inside a virtual environment.

## As a GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: Arax7X/policy-lens@main
  with:
    path: policies
    fail-on: high
```

Findings show up on the pull request. For a fixed version, use a commit SHA instead of `main`.

## Only fail on new findings

Record the current findings once, commit the file, and later runs report only what is new:

```sh
python3 policy_lens.py --write-baseline baseline.json policies
python3 policy_lens.py --baseline baseline.json policies
```

Run both from the same folder, so the file names match.

## As a pre-commit hook

Add this to `.pre-commit-config.yaml`, then run `pre-commit autoupdate --bleeding-edge` to pin the newest commit (the older version tags have no hook):

```yaml
repos:
  - repo: https://github.com/Arax7X/policy-lens
    rev: main
    hooks:
      - id: policy-lens
```

By default it checks files matching `(^|/)(iam|policies)/.*\.json$`; set `files:` to change that.
