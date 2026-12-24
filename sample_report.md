# AWS control test report

**Account:** 111122223333  
**Region:** us-east-1 (EC2 evidence covers this region only)  
**Evidence collected:** 2026-12-01T09:00:00Z  
**Tested as of:** 2026-12-01

## Summary

| Result | Controls |
| --- | --- |
| FAIL | 6 |
| EXCEPTION | 1 |
| NOT TESTED | 0 |
| PASS | 3 |
| NOT APPLICABLE | 0 |

| Control | Test | Severity | NIST 800-53 | ISO 27001:2022 | Tested | Result |
| --- | --- | --- | --- | --- | --- | --- |
| IAM-01 | Root user has MFA enabled | Critical | IA-2(1), AC-6 | A.8.2, A.8.5 | 1 | PASS |
| IAM-02 | Root user has no access keys | Critical | AC-6, IA-5 | A.8.2 | 1 | PASS |
| IAM-03 | Console users have MFA enabled | High | IA-2(1), IA-2(2) | A.8.5 | 2 | FAIL |
| IAM-04 | Active access keys are rotated within 90 days | Medium | IA-5 | A.5.17 | 2 | EXCEPTION |
| IAM-05 | Credentials unused for more than 45 days are disabled | Medium | AC-2(3) | A.5.18 | 4 | FAIL |
| IAM-06 | Password policy requires at least 14 characters | Medium | IA-5(1) | A.5.17 | 1 | FAIL |
| NET-01 | Security groups do not expose SSH or RDP to the internet | High | SC-7, AC-17 | A.8.20, A.8.22 | 2 | FAIL |
| LOG-01 | An active multi-region CloudTrail validates its log files | High | AU-9, AU-12 | A.8.15 | 1 | PASS |
| DAT-01 | S3 Block Public Access is fully enabled for the account | High | AC-3, SC-7 | A.8.3 | 1 | FAIL |
| DAT-02 | EBS volumes are encrypted at rest | Medium | SC-28(1) | A.8.24 | 2 | FAIL |

## Findings

### IAM-03: Console users have MFA enabled (High)

**Criteria:** NIST 800-53 IA-2(1), IA-2(2); ISO 27001:2022 A.8.5

**Condition:** 1 open deviation(s), 2 item(s) tested.

| Resource | Observation |
| --- | --- |
| ben | Console password without MFA |

**Risk:** Accounts protected only by a password are exposed to phishing and password reuse.

**Recommendation:** Enroll the users in MFA, or move them to single sign-on that enforces it.

### NET-01: Security groups do not expose SSH or RDP to the internet (High)

**Criteria:** NIST 800-53 SC-7, AC-17; ISO 27001:2022 A.8.20, A.8.22

**Condition:** 1 open deviation(s), 2 item(s) tested.

| Resource | Observation |
| --- | --- |
| sg-0bbb2222 | SSH (22) open to the internet |

**Risk:** Internet-facing admin ports attract brute-force attempts and exploitation of unpatched services.

**Recommendation:** Restrict the rule to known addresses, or use Session Manager instead of open ports.

### DAT-01: S3 Block Public Access is fully enabled for the account (High)

**Criteria:** NIST 800-53 AC-3, SC-7; ISO 27001:2022 A.8.3

**Condition:** 1 open deviation(s), 1 item(s) tested.

| Resource | Observation |
| --- | --- |
| s3-account-settings | Not enabled: BlockPublicPolicy, RestrictPublicBuckets |

**Risk:** One bucket policy or ACL mistake could expose data publicly.

**Recommendation:** Turn on all four account-level settings after confirming no bucket is public by design.

### IAM-05: Credentials unused for more than 45 days are disabled (Medium)

**Criteria:** NIST 800-53 AC-2(3); ISO 27001:2022 A.5.18

**Condition:** 1 open deviation(s), 4 item(s) tested.

| Resource | Observation |
| --- | --- |
| old-vendor/key-1 | Never used; set 72 days ago |

**Risk:** Dormant credentials widen the attack surface, and misuse is less likely to be noticed.

**Recommendation:** Confirm the owner no longer needs the credential, then disable it.

### IAM-06: Password policy requires at least 14 characters (Medium)

**Criteria:** NIST 800-53 IA-5(1); ISO 27001:2022 A.5.17

**Condition:** 1 open deviation(s), 1 item(s) tested.

| Resource | Observation |
| --- | --- |
| password-policy | Minimum length is 8 |

**Risk:** Short passwords are easier to guess or crack.

**Recommendation:** Set the minimum length to 14 or more in the account password policy.

### DAT-02: EBS volumes are encrypted at rest (Medium)

**Criteria:** NIST 800-53 SC-28(1); ISO 27001:2022 A.8.24

**Condition:** 1 open deviation(s), 2 item(s) tested.

| Resource | Observation |
| --- | --- |
| vol-0bbb2222 | Volume is not encrypted (exception expired 2026-10-31) |

**Risk:** Data on unencrypted volumes and their snapshots is readable by anyone who gains access to them.

**Recommendation:** Copy the snapshot with encryption, replace the volume, and turn on encryption by default.

## Approved exceptions

| Control | Resource | Observation | Reason | Approved by | Expires |
| --- | --- | --- | --- | --- | --- |
| IAM-04 | deploy-bot/key-1 | Key is 275 days old | Migration to an IAM role is scheduled for January | Head of Platform | 2027-01-31 |

## Evidence

| File | SHA-256 |
| --- | --- |
| account_summary.json | `1d0f0fccba08fc9bbafd1da6ab2680afb18cba6eac53c386378778d4c4da2fbd` |
| credential_report.csv | `a0a7a812f6e5ea6b47d8c6afdba65a02a988055d68889e025f4691132233b223` |
| password_policy.json | `1c5abb8a80ee6bc0f2c543ff00de46435b64bb7534b4a5042b7bb14411cfd5e6` |
| s3_public_access.json | `7b77284d6be6707c7c526b5dfacfd384b12c84690d9e15ef7f9b2ada03374cdf` |
| scope.json | `4a720c0c7402990688d83113f0ad40dee4a9345ee41cc5f14a35858e8d04622d` |
| security_groups.json | `bb33cbf73136d5adf226f6e03714b90ff77b63b373599ac3e73e16b22caf7973` |
| trail_status.json | `4d2445053dfff299ed197e3a99b3268f0a9370e46182b90de5b936786e013e05` |
| trails.json | `5d3bbc56d120c8d52bbcdb7a7faf33d84dfe036dd924f21c2af5e176c2ced6b9` |
| volumes.json | `7e18d12ae46d0e350838c3266ae7d67f9d26296080d87b28009221b83f58617f` |
