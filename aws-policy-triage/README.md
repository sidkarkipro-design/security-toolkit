# aws-policy-triage

AWS policies are easy to read one at a time and painful to read a hundred at a
time. The dangerous ones also look normal: a bucket with `Principal: "*"` and a
condition that only checks for HTTPS, or a GitHub Actions role that trusts
`repo:acme*`, which also matches an organization called `acme-evil`. So I wrote this.

`aws-policy-triage` reads policies you already saved with the AWS CLI and tells
you who can get in and what they could do next. It's fully offline, needs no
credentials and never calls AWS.

## What it checks

| Check | Why it matters |
|---|---|
| `Principal: "*"` | Public access. HIGH, or MEDIUM if it only allows S3 reads |
| Conditions that don't protect | HTTPS-only, `Referer`, `0.0.0.0/0`, wildcards, `...IfExists` and negated operators still let strangers in |
| `Allow` with `NotPrincipal` | Gives access to everyone except the listed ones |
| GitHub OIDC trust | Missing or loose `sub`, rated by who matches: anyone, one owner, or one repository |
| GitLab, Terraform Cloud, EKS, Cognito trust | Same problem, a missing `sub` or `aud` condition |
| External accounts | Vendor roles without an `ExternalId` |
| AWS services as principal | No `aws:SourceArn` or `aws:SourceAccount` (confused deputy) |
| Privilege escalation | 15 IAM, Lambda and SSM actions on wide resources, plus `iam:PassRole` with a service that runs code |
| Account-wide reads | Secrets, parameters, S3 objects and DynamoDB tables |

## Usage

No dependencies, just Python 3.8+. It understands the AWS CLI output as it is,
including policies stored as a string inside the JSON.

```bash
# everything in IAM: users, groups, roles and policies
aws iam get-account-authorization-details > iam.json
python3 aws_policy_triage.py iam.json

# one bucket, piped
aws s3api get-bucket-policy --bucket my-bucket | python3 aws_policy_triage.py -

# a folder of saved policies, with the target's account ID
python3 aws_policy_triage.py policies/ --account 111122223333

# one JSON object per policy
python3 aws_policy_triage.py iam.json --json > findings.jsonl
```

Example output (made-up policies from the `examples` folder):

```
examples/bucket.json
  HIGH   [Uploads] anyone can call s3:GetObject, s3:PutObject

examples/roles.json  github-deploy (trust policy)
  HIGH   [#1] sub repo:example-shop* also matches GitHub owners that an attacker can register

examples/roles.json  vendor-monitoring (trust policy)
  MEDIUM [Vendor] external account 444455556666 can assume this role without an ExternalId, a problem if it belongs to a vendor

3 policies reviewed: 2 HIGH, 1 MEDIUM, 0 LOW, 0 INFO
```

Other options: `--min-severity` (use `info` to see public statements that a
condition limits), `--no-color`. Exit code is `1` if anything HIGH is found, `2` if
something can't be read, otherwise `0`.

## Tips

- Pass `--account` for resource policies. In IAM output the account is taken from
  the ARN, but a bucket policy doesn't say who owns the bucket.
- Look at the trust policy and the permissions of a role together. A loose trust on
  a role that can only read one log group is not the same bug as on a deploy role.
- For GitHub roles, a wildcard after the repository (`repo:acme/app:*`) is only LOW,
  but it includes every branch. Check who can push to that repository.
- It reads one policy at a time. `Deny` statements, permission boundaries, SCPs and
  S3 Block Public Access can still stop something it reports, and `iam:PassRole` in
  one policy with `lambda:CreateFunction` in another is only a LOW here. Confirm
  before you report.
- AWS managed policies and old policy versions are skipped on purpose.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

They run offline on small policies built in the tests.

## Disclaimer

For authorized security testing only: your own AWS accounts, or targets in scope of
a bug bounty program / pentest engagement you have written permission for.
Don't use it on anything else.
