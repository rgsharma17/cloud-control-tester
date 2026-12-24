#!/usr/bin/env bash
# Collect read-only AWS evidence for control_tester.
# Usage: bash collect_evidence.sh OUTPUT_FOLDER [REGION]
set -uo pipefail

if [ $# -lt 1 ] || [ -z "$1" ]; then
  echo "Usage: $0 OUTPUT_FOLDER [REGION]" >&2
  exit 2
fi
out=$1
region=${2:-$(aws configure get region)}
if [ -z "$region" ]; then
  echo "No region given and none configured." >&2
  exit 2
fi
if [ -e "$out" ]; then
  echo "$out already exists. Use a new folder so old and new evidence do not mix." >&2
  exit 2
fi
export AWS_DEFAULT_REGION=$region AWS_REGION=$region AWS_DEFAULT_OUTPUT=json AWS_PAGER=""

account=$(aws sts get-caller-identity --query Account --output text) || exit 2
umask 077 # evidence is sensitive: owner access only
mkdir -p "$out" || exit 2
failed=0

report_failure() {
  rm -f "${out:?}/${1:?}"
  echo "FAILED     $1: $(tr '\n' ' ' <"$out/error.tmp")" >&2
  failed=1
}

# save FILE COMMAND...: keep the output only if the command succeeds
save() {
  local file=$1
  shift
  if "$@" >"$out/$file" 2>"$out/error.tmp"; then
    echo "collected  $file"
  else
    report_failure "$file"
  fi
}

# save_or_none FILE KEY ERROR_CODE COMMAND...: as save, but if AWS answers
# ERROR_CODE the setting does not exist, which is itself evidence: {KEY: null}
save_or_none() {
  local file=$1 key=$2 code=$3
  shift 3
  if "$@" >"$out/$file" 2>"$out/error.tmp"; then
    echo "collected  $file"
  elif grep -q "$code" "$out/error.tmp"; then
    printf '{"%s": null}\n' "$key" >"$out/$file"
    echo "collected  $file (not configured)"
  else
    report_failure "$file"
  fi
}

credential_report() {
  local state="" content
  for _ in $(seq 1 15); do
    state=$(aws iam generate-credential-report --query State --output text) || return 1
    [ "$state" = "COMPLETE" ] && break
    sleep 2
  done
  [ "$state" = "COMPLETE" ] || { echo "report was not ready in time" >&2; return 1; }
  content=$(aws iam get-credential-report --query Content --output text) || return 1
  printf '%s' "$content" | openssl base64 -d -A
}

trail_status() {
  local arns arn status separator=""
  arns=$(aws cloudtrail describe-trails --query 'trailList[].TrailARN' --output text) || return 1
  printf '{'
  for arn in $arns; do
    status=$(aws cloudtrail get-trail-status --name "$arn") || return 1
    printf '%s"%s": %s' "$separator" "$arn" "$status"
    separator=", "
  done
  printf '}\n'
}

printf '{"account": "%s", "region": "%s", "collected_at": "%s"}\n' \
  "$account" "$region" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$out/scope.json"

save account_summary.json aws iam get-account-summary
save credential_report.csv credential_report
save security_groups.json aws ec2 describe-security-groups
save volumes.json aws ec2 describe-volumes
save trails.json aws cloudtrail describe-trails
save trail_status.json trail_status
save_or_none password_policy.json PasswordPolicy NoSuchEntity \
  aws iam get-account-password-policy
save_or_none s3_public_access.json PublicAccessBlockConfiguration \
  NoSuchPublicAccessBlockConfiguration \
  aws s3control get-public-access-block --account-id "$account"

rm -f "${out:?}/error.tmp"
[ "$failed" -eq 0 ] || echo "Some evidence is missing. Those controls will be NOT TESTED." >&2
exit "$failed"
