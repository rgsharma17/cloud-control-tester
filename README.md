# Cloud Control Tester

Tests an AWS account against 10 security controls and writes the results the way an auditor would: criteria, condition, risk and recommendation. Each control is mapped to NIST 800-53 and ISO/IEC 27001:2022.

See a [sample report](sample_report.md) built from made-up evidence.

## Why it works this way

- **Missing evidence is never a pass.** If a file is missing or unreadable, the control is marked `NOT TESTED`, with the reason.
- **Exceptions expire.** Each one needs a reason, an approver and an end date. After that date, the finding reopens.
- **Collection and testing are separate.** The tester works offline from saved files, so someone else can rerun it and get the same result.
- **Evidence is traceable.** The report lists the SHA-256 hash of every file it used.

## Try it

You need Python 3.9 or later. There is nothing to install and no AWS account is required.

```bash
python3 -m control_tester sample_evidence --exceptions sample_exceptions.json
```

## Use it on an AWS account

Only test accounts you are authorized to assess. You need the AWS CLI, signed in.

```bash
bash collect_evidence.sh evidence us-east-1
python3 -m control_tester evidence --output report.md
```

The collector doesn't change any resources. It needs these permissions:

`iam:GetAccountSummary`, `iam:GenerateCredentialReport`, `iam:GetCredentialReport`, `iam:GetAccountPasswordPolicy`, `ec2:DescribeSecurityGroups`, `ec2:DescribeVolumes`, `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `s3:GetAccountPublicAccessBlock`

Evidence and reports contain sensitive details. `.gitignore` excludes the file names used above.

| Exit code | Meaning |
| --- | --- |
| 0 | No open findings |
| 1 | At least one control failed |
| 2 | Nothing failed, but a control was not tested, or the run had an error |

## Controls

| ID | Test | NIST 800-53 | ISO 27001:2022 |
| --- | --- | --- | --- |
| IAM-01 | Root user has MFA enabled | IA-2(1), AC-6 | A.8.2, A.8.5 |
| IAM-02 | Root user has no access keys | AC-6, IA-5 | A.8.2 |
| IAM-03 | Console users have MFA enabled | IA-2(1), IA-2(2) | A.8.5 |
| IAM-04 | Active access keys are rotated within 90 days | IA-5 | A.5.17 |
| IAM-05 | Credentials unused for more than 45 days are disabled | AC-2(3) | A.5.18 |
| IAM-06 | Password policy requires at least 14 characters | IA-5(1) | A.5.17 |
| NET-01 | Security groups do not expose SSH or RDP to the internet | SC-7, AC-17 | A.8.20, A.8.22 |
| LOG-01 | An active multi-region CloudTrail validates its log files | AU-9, AU-12 | A.8.15 |
| DAT-01 | S3 Block Public Access is fully enabled for the account | AC-3, SC-7 | A.8.3 |
| DAT-02 | EBS volumes are encrypted at rest | SC-28(1) | A.8.24 |

The mappings and finding text are in [controls.json](controls.json), and the test logic is in [checks.py](control_tester/checks.py). The mappings are my interpretation, not an official crosswalk.

## Limits

- A pass covers only the setting tested. It does not show that the whole NIST or ISO control is met.
- Results describe one moment, not whether a control worked over a period.
- EC2 evidence comes from one region per run.
- The network test reads security group rules. It does not check whether an instance is actually reachable.
- The CloudTrail test does not check which events a trail records.

## Run the tests

```bash
python3 -m unittest
```
