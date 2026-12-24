"""Control tests.

Each test receives an Evidence object and the as-of date. It returns the size
of the population it tested and a list of (resource, condition) deviations.
"""
import csv
import hashlib
import json
from datetime import date
from pathlib import Path

MAX_KEY_AGE_DAYS = 90
MAX_UNUSED_DAYS = 45
MIN_PASSWORD_LENGTH = 14
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
NO_DATE = {"", "N/A", "no_information", "not_supported"}


class EvidenceError(Exception):
    """Evidence is missing or unusable, so the control cannot be tested."""


class Evidence:
    """Reads evidence files and records a hash of each one that is used."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.hashes = {}

    def _read(self, name):
        try:
            raw = (self.folder / name).read_bytes()
        except OSError:
            raise EvidenceError(f"{name} was not collected")
        self.hashes[name] = hashlib.sha256(raw).hexdigest()
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise EvidenceError(f"{name} is not UTF-8 text")

    def json(self, name):
        try:
            return json.loads(self._read(name))
        except json.JSONDecodeError:
            raise EvidenceError(f"{name} is not valid JSON")

    def iam_users(self):
        """Credential report rows, without the root user."""
        rows = list(csv.DictReader(self._read("credential_report.csv").splitlines()))
        if not rows:
            raise EvidenceError("credential_report.csv is empty")
        return [row for row in rows if row["user"] != "<root_account>"]


def days_since(value, as_of):
    """Whole days from an AWS timestamp to as_of, or None if there is no date."""
    if value in NO_DATE:
        return None
    return (as_of - date.fromisoformat(value[:10])).days


def active_keys(user):
    return [n for n in ("1", "2") if user[f"access_key_{n}_active"] == "true"]


def root_mfa(evidence, as_of):
    summary = evidence.json("account_summary.json")["SummaryMap"]
    if summary["AccountMFAEnabled"] == 1:
        return 1, []
    return 1, [("root", "MFA is not enabled")]


def root_access_keys(evidence, as_of):
    summary = evidence.json("account_summary.json")["SummaryMap"]
    if summary["AccountAccessKeysPresent"] == 0:
        return 1, []
    return 1, [("root", "Access keys exist")]


def console_mfa(evidence, as_of):
    users = [u for u in evidence.iam_users() if u["password_enabled"] == "true"]
    return len(users), [
        (u["user"], "Console password without MFA")
        for u in users if u["mfa_active"] != "true"
    ]


def key_rotation(evidence, as_of):
    population, deviations = 0, []
    for user in evidence.iam_users():
        for n in active_keys(user):
            population += 1
            age = days_since(user[f"access_key_{n}_last_rotated"], as_of)
            if age is None:
                raise EvidenceError(f"no rotation date for {user['user']} key {n}")
            if age > MAX_KEY_AGE_DAYS:
                deviations.append((f"{user['user']}/key-{n}", f"Key is {age} days old"))
    return population, deviations


def unused_credentials(evidence, as_of):
    population, deviations = 0, []
    for user in evidence.iam_users():
        credentials = []
        if user["password_enabled"] == "true":
            credentials.append(("password", user["password_last_used"], user["password_last_changed"]))
        for n in active_keys(user):
            credentials.append((f"key-{n}", user[f"access_key_{n}_last_used_date"],
                                user[f"access_key_{n}_last_rotated"]))
        for name, last_used, last_set in credentials:
            population += 1
            idle, verb = days_since(last_used, as_of), "Last used"
            if idle is None:  # never used: count from when it was set
                idle, verb = days_since(last_set, as_of), "Never used; set"
            if idle is None:
                raise EvidenceError(f"no usable date for {user['user']} {name}")
            if idle > MAX_UNUSED_DAYS:
                deviations.append((f"{user['user']}/{name}", f"{verb} {idle} days ago"))
    return population, deviations


def password_policy(evidence, as_of):
    policy = evidence.json("password_policy.json")["PasswordPolicy"]
    if policy is None:
        return 1, [("password-policy", "No custom password policy is set")]
    length = policy["MinimumPasswordLength"]
    if length >= MIN_PASSWORD_LENGTH:
        return 1, []
    return 1, [("password-policy", f"Minimum length is {length}")]


def open_admin_ports(evidence, as_of):
    groups = evidence.json("security_groups.json")["SecurityGroups"]
    deviations = []
    for group in groups:
        exposed = set()
        for rule in group["IpPermissions"]:
            public = (
                any(r["CidrIp"] == "0.0.0.0/0" for r in rule.get("IpRanges", []))
                or any(r["CidrIpv6"] == "::/0" for r in rule.get("Ipv6Ranges", []))
            )
            if not public:
                continue
            if rule["IpProtocol"] == "-1":  # all protocols and ports
                exposed.update(ADMIN_PORTS)
            elif rule["IpProtocol"] == "tcp":
                exposed.update(p for p in ADMIN_PORTS if rule["FromPort"] <= p <= rule["ToPort"])
        if exposed:
            ports = ", ".join(f"{ADMIN_PORTS[p]} ({p})" for p in sorted(exposed))
            deviations.append((group["GroupId"], f"{ports} open to the internet"))
    return len(groups), deviations


def cloudtrail(evidence, as_of):
    trails = evidence.json("trails.json")["trailList"]
    statuses = evidence.json("trail_status.json")
    for trail in trails:
        if (trail["IsMultiRegionTrail"] and trail["LogFileValidationEnabled"]
                and statuses[trail["TrailARN"]]["IsLogging"]):
            return 1, []
    return 1, [("cloudtrail", f"None of {len(trails)} trail(s) meets all three requirements")]


def s3_public_access(evidence, as_of):
    config = evidence.json("s3_public_access.json")["PublicAccessBlockConfiguration"] or {}
    settings = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    off = [s for s in settings if not config.get(s)]
    if not off:
        return 1, []
    return 1, [("s3-account-settings", "Not enabled: " + ", ".join(off))]


def ebs_encryption(evidence, as_of):
    volumes = evidence.json("volumes.json")["Volumes"]
    return len(volumes), [
        (v["VolumeId"], "Volume is not encrypted") for v in volumes if not v["Encrypted"]
    ]


CHECKS = {
    "IAM-01": root_mfa,
    "IAM-02": root_access_keys,
    "IAM-03": console_mfa,
    "IAM-04": key_rotation,
    "IAM-05": unused_credentials,
    "IAM-06": password_policy,
    "NET-01": open_admin_ports,
    "LOG-01": cloudtrail,
    "DAT-01": s3_public_access,
    "DAT-02": ebs_encryption,
}
