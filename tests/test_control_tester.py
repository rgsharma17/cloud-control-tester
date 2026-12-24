import csv
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date
from io import StringIO
from pathlib import Path

from control_tester.__main__ import main
from control_tester.checks import CHECKS, Evidence
from control_tester.evaluate import evaluate, load_exceptions

ROOT = Path(__file__).resolve().parent.parent
AS_OF = date(2026, 12, 1)
CONTROLS = json.loads((ROOT / "controls.json").read_text())


class Case(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.folder = self.temp / "evidence"
        shutil.copytree(ROOT / "sample_evidence", self.folder)

    def write(self, name, data):
        (self.folder / name).write_text(json.dumps(data))

    def result(self, control_id, exceptions=None):
        control = [c for c in CONTROLS if c["id"] == control_id]
        return evaluate(control, Evidence(self.folder), AS_OF, exceptions)[0]

    def set_user(self, name, **changes):
        path = self.folder / "credential_report.csv"
        with open(path, newline="") as handle:
            rows = list(csv.DictReader(handle))
        for row in rows:
            if row["user"] == name:
                row.update(changes)
        with open(path, "w", newline="") as handle:
            writer = csv.DictWriter(handle, rows[0])
            writer.writeheader()
            writer.writerows(rows)

    def run_cli(self, *args):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([str(self.folder), *args])
        return code, out.getvalue(), err.getvalue()


class ChecksTest(Case):
    def test_every_control_has_a_check(self):
        self.assertEqual({c["id"] for c in CONTROLS}, set(CHECKS))

    def test_root_user(self):
        self.assertEqual(self.result("IAM-01")["status"], "PASS")
        self.assertEqual(self.result("IAM-02")["status"], "PASS")
        self.write("account_summary.json",
                   {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1}})
        self.assertEqual(self.result("IAM-01")["status"], "FAIL")
        self.assertEqual(self.result("IAM-02")["status"], "FAIL")

    def test_console_mfa_ignores_users_without_a_password(self):
        result = self.result("IAM-03")
        self.assertEqual(result["population"], 2)
        self.assertEqual([r for r, _ in result["open"]], ["ben"])

    def test_key_age_limit_is_inclusive(self):
        self.set_user("deploy-bot", access_key_1_last_rotated="2026-09-02T00:00:00+00:00")  # 90 days
        self.assertEqual(self.result("IAM-04")["status"], "PASS")
        self.set_user("deploy-bot", access_key_1_last_rotated="2026-09-01T00:00:00+00:00")  # 91 days
        self.assertEqual(self.result("IAM-04")["status"], "FAIL")

    def test_never_used_key_is_counted_from_creation(self):
        self.assertEqual(self.result("IAM-05")["open"],
                         [("old-vendor/key-1", "Never used; set 72 days ago")])

    def test_missing_password_policy_fails(self):
        self.write("password_policy.json", {"PasswordPolicy": None})
        self.assertEqual(self.result("IAM-06")["status"], "FAIL")

    def test_admin_ports(self):
        def status(**rule):
            self.write("security_groups.json",
                       {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [rule]}]})
            return self.result("NET-01")["status"]

        anywhere = [{"CidrIp": "0.0.0.0/0"}]
        self.assertEqual(status(IpProtocol="tcp", FromPort=20, ToPort=30, IpRanges=anywhere), "FAIL")
        self.assertEqual(status(IpProtocol="-1", IpRanges=anywhere), "FAIL")
        self.assertEqual(status(IpProtocol="tcp", FromPort=3389, ToPort=3389,
                                Ipv6Ranges=[{"CidrIpv6": "::/0"}]), "FAIL")
        self.assertEqual(status(IpProtocol="tcp", FromPort=22, ToPort=22,
                                IpRanges=[{"CidrIp": "10.0.0.0/8"}]), "PASS")
        self.assertEqual(status(IpProtocol="tcp", FromPort=443, ToPort=443, IpRanges=anywhere), "PASS")

    def test_trail_that_is_not_logging_fails(self):
        self.assertEqual(self.result("LOG-01")["status"], "PASS")
        arn = "arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail"
        self.write("trail_status.json", {arn: {"IsLogging": False}})
        self.assertEqual(self.result("LOG-01")["status"], "FAIL")

    def test_s3_settings_never_configured_fails(self):
        self.write("s3_public_access.json", {"PublicAccessBlockConfiguration": None})
        self.assertEqual(self.result("DAT-01")["status"], "FAIL")


class ConclusionTest(Case):
    def test_missing_or_malformed_evidence_is_not_a_pass(self):
        (self.folder / "volumes.json").unlink()
        self.assertEqual(self.result("DAT-02")["status"], "NOT TESTED")
        for content in ("not json", "{}", "[]", '{"Volumes": [{"VolumeId": "vol-1"}]}'):
            (self.folder / "volumes.json").write_text(content)
            self.assertEqual(self.result("DAT-02")["status"], "NOT TESTED", content)

    def test_empty_population_is_not_a_pass(self):
        self.write("volumes.json", {"Volumes": []})
        self.assertEqual(self.result("DAT-02")["status"], "NOT APPLICABLE")

    def test_exceptions_apply_until_they_expire(self):
        register = load_exceptions(ROOT / "sample_exceptions.json")
        self.assertEqual(self.result("IAM-04", register)["status"], "EXCEPTION")
        expired = self.result("DAT-02", register)
        self.assertEqual(expired["status"], "FAIL")
        self.assertIn("exception expired 2026-10-31", expired["open"][0][1])

    def test_exception_without_approver_is_rejected(self):
        path = self.temp / "exceptions.json"
        path.write_text(json.dumps([{"control": "DAT-02", "resource": "vol-1",
                                     "reason": "x", "expires": "2027-01-01"}]))
        with self.assertRaisesRegex(ValueError, "approved_by"):
            load_exceptions(path)


class CommandLineTest(Case):
    def test_sample_report_is_current(self):
        code, out, _ = self.run_cli("--exceptions", str(ROOT / "sample_exceptions.json"))
        self.assertEqual(code, 1)
        self.assertEqual(out, (ROOT / "sample_report.md").read_text())

    def test_missing_scope_is_an_error(self):
        (self.folder / "scope.json").unlink()
        code, _, err = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("scope.json was not collected", err)


FAKE_AWS = r"""#!/usr/bin/env bash
case "$*" in
  "sts get-caller-identity"*) echo 111122223333 ;;
  "iam get-account-summary"*) cat "$SAMPLE/account_summary.json" ;;
  "iam generate-credential-report"*) echo COMPLETE ;;
  "iam get-credential-report"*) openssl base64 -A <"$SAMPLE/credential_report.csv" ;;
  "iam get-account-password-policy"*) echo "An error occurred (NoSuchEntity)" >&2; exit 254 ;;
  "ec2 describe-security-groups"*) cat "$SAMPLE/security_groups.json" ;;
  "ec2 describe-volumes"*) echo "An error occurred (UnauthorizedOperation)" >&2; exit 254 ;;
  "cloudtrail describe-trails --query"*) echo arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail ;;
  "cloudtrail describe-trails"*) cat "$SAMPLE/trails.json" ;;
  "cloudtrail get-trail-status"*) echo '{"IsLogging": true}' ;;
  "s3control get-public-access-block"*) cat "$SAMPLE/s3_public_access.json" ;;
  *) echo "unexpected call: $*" >&2; exit 1 ;;
esac
"""


class CollectorTest(Case):
    def test_collector_output_feeds_the_tester(self):
        """Runs the real script against a stand-in for the AWS CLI."""
        fake = self.temp / "bin" / "aws"
        fake.parent.mkdir()
        fake.write_text(FAKE_AWS)
        fake.chmod(0o755)
        self.folder = self.temp / "collected"
        env = dict(os.environ, PATH=f"{fake.parent}{os.pathsep}{os.environ['PATH']}",
                   SAMPLE=str(ROOT / "sample_evidence"))
        run = subprocess.run(["bash", str(ROOT / "collect_evidence.sh"), str(self.folder), "us-east-1"],
                             env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(run.returncode, 1, run.stderr)  # one denied call
        self.assertIn("FAILED     volumes.json", run.stderr)
        self.assertEqual(self.result("DAT-02")["status"], "NOT TESTED")
        self.assertEqual(self.result("IAM-06")["status"], "FAIL")
        self.assertEqual(self.result("LOG-01")["status"], "PASS")
        self.assertEqual(self.result("IAM-03")["population"], 2)


if __name__ == "__main__":
    unittest.main()
