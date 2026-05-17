# Detection and Response Playbook: Exposed Cloud Credential in GitHub

## Executive Summary

This repository contains a step-by-step incident response playbook for investigating an exposed cloud credential in GitHub. The scenario is written for a penetration tester, cloud security engineer, SOC analyst, or incident responder working in an authorized organization-owned environment.

The playbook focuses on a realistic fintech risk: an AWS access key is accidentally committed to GitHub and may have been copied or used by an unauthorized party. The response goal is to contain the credential, prove whether it was used, determine cloud blast radius, recover safely, and improve preventive controls.

This is defensive guidance. All commands assume you are working inside your own lab, company account, or an explicitly authorized environment.

## Why This Matters in Fintech

A leaked cloud credential in a fintech environment can become a business-critical incident because cloud identities often reach sensitive systems:

- Customer PII and KYC documents
- Bank account metadata
- Payment tokens or payment processor credentials
- Transaction history and settlement records
- Fraud monitoring data
- Data warehouse exports
- CI/CD deployment pipelines
- Production logs containing sensitive fields
- Secrets Manager or SSM Parameter Store values
- Cross-account roles used by production workloads

Even if no data was accessed, the exposure may trigger audit, compliance, legal, privacy, and customer-impact review.

## Scenario

A developer accidentally committed an AWS access key to a GitHub repository. GitHub secret scanning generated an alert shortly after the commit was pushed.

The response team must answer:

1. What exactly was exposed?
2. Where was it exposed?
3. Is the credential active?
4. Who or what owns the credential?
5. What permissions does it have?
6. Was it used after exposure?
7. Was any sensitive data accessed?
8. What systems depend on this credential?
9. How do we rotate safely?
10. What controls failed and how do we prevent recurrence?

## Safety and Scope

### Authorized Scope

Use this playbook only for:

- Your own GitHub organization or repository
- Your own AWS account or lab account
- A customer environment where you have written authorization
- A controlled training lab using synthetic credentials

### Out of Scope

Do not use this playbook to:

- Test leaked credentials from public repositories you do not own
- Access third-party AWS accounts
- Pull, copy, or view sensitive data unnecessarily
- Bypass authentication or authorization
- Establish persistence
- Disable logging except under approved emergency response
- Publish real secrets, account IDs, internal hostnames, or customer data

## Response Principles

- Treat exposed credentials as compromised.
- Disable first when risk is high, then investigate.
- Preserve evidence before making broad changes where practical.
- Do not paste secrets into tickets, chats, screenshots, or third-party tools.
- Record every action with timestamp, actor, command, and result.
- Prefer short-lived credentials and OIDC over static access keys.
- Tie technical findings to business impact and control improvement.

## Required Tools

### Local Workstation

```bash
sudo apt update
sudo apt install -y git jq ripgrep python3 python3-pip
```

Optional secret scanners:

```bash
# gitleaks
curl -sSfL https://raw.githubusercontent.com/gitleaks/gitleaks/master/install.sh | sh -s -- -b /usr/local/bin

# trufflehog, using pipx if available
sudo apt install -y pipx
pipx install trufflehog
```

### CLIs

```bash
# GitHub CLI
sudo apt install -y gh

# AWS CLI
sudo apt install -y awscli
```

Authenticate to GitHub:

```bash
gh auth login
```

Authenticate to AWS using an approved responder role. Do not use the leaked credential.

```bash
aws sts get-caller-identity
```

Expected result:

```json
{
  "UserId": "AROAXAMPLE:responder",
  "Account": "123456789012",
  "Arn": "arn:aws:sts::123456789012:assumed-role/SecurityResponder/responder"
}
```

Evidence to capture:

```bash
mkdir -p evidence
aws sts get-caller-identity | tee evidence/aws-responder-identity.json
```

## Case Folder Setup

Create a case folder before collecting evidence.

```bash
CASE_ID="IR-2026-001"
mkdir -p "$CASE_ID"/{github,aws,evidence,timeline,notes,reports}
date -u +"%Y-%m-%dT%H:%M:%SZ" | tee "$CASE_ID/timeline/start-time.txt"
```

Create a working timeline file.

```bash
cat > "$CASE_ID/timeline/timeline.md" <<'EOF'
# Incident Timeline

| Time UTC | Event | Source | Analyst | Notes |
| --- | --- | --- | --- | --- |
EOF
```

Add your first entry.

```bash
printf '| %s | Case opened | Analyst workstation | YOUR_NAME | Initial triage started |\n' \
  "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" \
  >> "$CASE_ID/timeline/timeline.md"
```

## Phase 1: Confirm the Alert

### Objective

Confirm that the alert is real, identify the repository location, and avoid spreading the secret further.

### Step 1.1: Capture Repository Metadata

```bash
ORG="example-org"
REPO="example-repo"
CASE_ID="IR-2026-001"

gh repo view "$ORG/$REPO" \
  --json nameWithOwner,visibility,isFork,parent,pushedAt,defaultBranchRef,url \
  | tee "$CASE_ID/github/repo-metadata.json"
```

Expected result:

- Repository name
- Visibility: public, private, or internal
- Default branch
- Fork status
- Parent repository if forked
- Repository URL

Evidence value:

- Public repositories increase exposure risk.
- Forks increase difficulty of cleanup.
- Recent push time helps bound the exposure window.

### Step 1.2: Capture Alert Metadata

If GitHub secret scanning is available through the UI, record:

- Alert ID
- Secret type
- Repository
- File path
- Commit SHA
- Branch
- Alert creation time
- Alert state
- Whether push protection was bypassed

If using GitHub API, list secret scanning alerts:

```bash
gh api "/repos/$ORG/$REPO/secret-scanning/alerts" \
  | jq . \
  | tee "$CASE_ID/github/secret-scanning-alerts.json"
```

To inspect a specific alert:

```bash
ALERT_NUMBER="1"

gh api "/repos/$ORG/$REPO/secret-scanning/alerts/$ALERT_NUMBER" \
  | jq . \
  | tee "$CASE_ID/github/secret-scanning-alert-$ALERT_NUMBER.json"
```

Decision:

- If the alert is a real cloud credential format, continue containment.
- If it is a test key or known false positive, document the reason and close according to process.

### Step 1.3: Review the Commit Without Exposing the Secret

```bash
COMMIT_SHA="replace_with_commit_sha"

git clone "https://github.com/$ORG/$REPO.git" "$CASE_ID/github/repo-copy"
cd "$CASE_ID/github/repo-copy"

git show --summary "$COMMIT_SHA" | tee "../commit-summary.txt"
git show --name-only "$COMMIT_SHA" | tee "../commit-files.txt"
```

Do not print full diffs if the secret will be displayed in your terminal recording, screenshots, or logs.

If you must inspect the diff, redact output immediately:

```bash
git show "$COMMIT_SHA" \
  | sed -E 's/AKIA[0-9A-Z]{16}/AKIA****************/g' \
  | tee "../commit-redacted.diff"
```

Evidence to capture:

- Redacted commit diff
- Commit metadata
- Affected file path
- Commit author and timestamp

## Phase 2: Preserve Evidence

### Objective

Collect enough evidence for response, audit, and root cause analysis without exposing the secret more widely.

### Step 2.1: Record Initial Facts

```bash
cat > "$CASE_ID/notes/initial-facts.md" <<EOF
# Initial Facts

- Case ID: $CASE_ID
- Repository: $ORG/$REPO
- Alert source: GitHub secret scanning
- Secret type: AWS access key
- Commit SHA: $COMMIT_SHA
- Repository visibility: TBD
- First known exposure time: TBD
- Responder: YOUR_NAME
- Time opened UTC: $(date -u +"%Y-%m-%dT%H:%M:%SZ")
EOF
```

### Step 2.2: Preserve GitHub Run Context

If the secret may have been used in CI/CD, collect workflow runs around the exposure time.

```bash
gh run list --repo "$ORG/$REPO" --limit 20 \
  | tee "$CASE_ID/github/actions-runs.txt"
```

For a specific run:

```bash
RUN_ID="replace_with_run_id"

gh run view "$RUN_ID" --repo "$ORG/$REPO" \
  | tee "$CASE_ID/github/actions-run-$RUN_ID.txt"
```

Only export logs if approved, because logs may contain secrets.

```bash
gh run view "$RUN_ID" --repo "$ORG/$REPO" --log \
  | sed -E 's/AKIA[0-9A-Z]{16}/AKIA****************/g' \
  | tee "$CASE_ID/github/actions-run-$RUN_ID-redacted.log"
```

Evidence value:

- CI logs can reveal whether the secret was printed.
- Workflow files can show where the credential was used.
- Failed jobs after containment can identify dependencies.

## Phase 3: Identify the AWS Principal

### Objective

Map the exposed Access Key ID to an IAM user and determine whether it is active.

### Step 3.1: Use `get-access-key-last-used`

Use only the Access Key ID, not the secret access key.

```bash
ACCESS_KEY_ID="AKIA_REDACTED_KEY_ID"
CASE_ID="IR-2026-001"

aws iam get-access-key-last-used \
  --access-key-id "$ACCESS_KEY_ID" \
  | tee "$CASE_ID/aws/access-key-last-used.json"
```

Expected result:

```json
{
  "UserName": "ci-deploy-user",
  "AccessKeyLastUsed": {
    "LastUsedDate": "2026-05-18T03:18:22+00:00",
    "ServiceName": "s3",
    "Region": "us-east-1"
  }
}
```

Interpretation:

- `UserName` identifies the IAM user.
- `LastUsedDate` helps determine whether it was used recently.
- `ServiceName` and `Region` provide initial blast-radius direction.

Decision:

- If AWS cannot find the key, verify the account and organization scope.
- If the key exists and is active, proceed to containment.
- If the key was recently used after exposure, increase severity.

### Step 3.2: List Access Keys for the IAM User

```bash
IAM_USER="ci-deploy-user"

aws iam list-access-keys \
  --user-name "$IAM_USER" \
  | tee "$CASE_ID/aws/iam-user-access-keys.json"
```

Review:

- Key status: `Active` or `Inactive`
- Creation date
- Whether multiple keys exist

Decision:

- If the exposed key is active, disable it.
- If the user has another active key, determine whether it is legitimate.
- If both keys are old, plan rotation and move to short-lived credentials.

### Step 3.3: Capture IAM User Metadata

```bash
aws iam get-user \
  --user-name "$IAM_USER" \
  | tee "$CASE_ID/aws/iam-user.json"
```

Look for:

- User creation date
- Tags
- Path
- Naming convention

Evidence value:

- Tags may identify service owner.
- Creation date may show legacy credential usage.
- Naming may reveal CI/CD dependency.

## Phase 4: Immediate Containment

### Objective

Prevent further use of the exposed credential.

### Step 4.1: Notify Owner Before Action if Required

If the key may support production deployment, payment processing, fraud pipelines, or settlement jobs, notify:

- Incident commander
- Cloud security owner
- Platform owner
- Application owner
- On-call engineer

Record the decision:

```bash
printf '| %s | Containment approved for exposed key | Incident command | YOUR_NAME | Key will be set inactive |\n' \
  "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" \
  >> "$CASE_ID/timeline/timeline.md"
```

### Step 4.2: Disable the Key

```bash
aws iam update-access-key \
  --user-name "$IAM_USER" \
  --access-key-id "$ACCESS_KEY_ID" \
  --status Inactive
```

### Step 4.3: Validate the Key Is Inactive

```bash
aws iam list-access-keys \
  --user-name "$IAM_USER" \
  | tee "$CASE_ID/aws/iam-user-access-keys-after-disable.json"
```

Expected result:

```json
{
  "AccessKeyMetadata": [
    {
      "UserName": "ci-deploy-user",
      "AccessKeyId": "AKIA_REDACTED_KEY_ID",
      "Status": "Inactive"
    }
  ]
}
```

Decision:

- If status is `Inactive`, continue investigation.
- If disabling fails, escalate immediately to cloud administrators.
- If production breaks, continue incident process and rotate safely.

### Step 4.4: Record Containment

```bash
printf '| %s | Exposed AWS access key disabled | AWS IAM | YOUR_NAME | Status set to Inactive |\n' \
  "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" \
  >> "$CASE_ID/timeline/timeline.md"
```

## Phase 5: Permission Review and Blast Radius

### Objective

Determine what the exposed credential could access during the exposure window.

### Step 5.1: List Direct Managed Policies

```bash
aws iam list-attached-user-policies \
  --user-name "$IAM_USER" \
  | tee "$CASE_ID/aws/user-attached-policies.json"
```

For each attached policy, capture the policy document.

```bash
POLICY_ARN="arn:aws:iam::123456789012:policy/example-policy"

aws iam get-policy \
  --policy-arn "$POLICY_ARN" \
  | tee "$CASE_ID/aws/policy-metadata.json"
```

Extract default version:

```bash
POLICY_VERSION="v1"

aws iam get-policy-version \
  --policy-arn "$POLICY_ARN" \
  --version-id "$POLICY_VERSION" \
  | tee "$CASE_ID/aws/policy-document-$POLICY_VERSION.json"
```

### Step 5.2: List Inline User Policies

```bash
aws iam list-user-policies \
  --user-name "$IAM_USER" \
  | tee "$CASE_ID/aws/user-inline-policy-names.json"
```

For each inline policy:

```bash
INLINE_POLICY="example-inline-policy"

aws iam get-user-policy \
  --user-name "$IAM_USER" \
  --policy-name "$INLINE_POLICY" \
  | tee "$CASE_ID/aws/user-inline-policy-$INLINE_POLICY.json"
```

### Step 5.3: Check Group Membership

```bash
aws iam list-groups-for-user \
  --user-name "$IAM_USER" \
  | tee "$CASE_ID/aws/user-groups.json"
```

For each group:

```bash
GROUP_NAME="example-group"

aws iam list-attached-group-policies \
  --group-name "$GROUP_NAME" \
  | tee "$CASE_ID/aws/group-$GROUP_NAME-attached-policies.json"

aws iam list-group-policies \
  --group-name "$GROUP_NAME" \
  | tee "$CASE_ID/aws/group-$GROUP_NAME-inline-policy-names.json"
```

### Step 5.4: Look for High-Risk Permissions

Review all collected policy documents for:

```text
iam:*
sts:AssumeRole
secretsmanager:GetSecretValue
ssm:GetParameter
ssm:GetParameters
kms:Decrypt
s3:GetObject
s3:ListBucket
dynamodb:Scan
dynamodb:Query
rds:*
lambda:UpdateFunctionCode
ecs:RunTask
ecr:GetAuthorizationToken
ec2:RunInstances
cloudtrail:StopLogging
guardduty:*
organizations:*
```

Quick local search:

```bash
rg -n "iam:\*|sts:AssumeRole|secretsmanager:GetSecretValue|ssm:GetParameter|kms:Decrypt|s3:GetObject|dynamodb:Scan|cloudtrail:StopLogging|ec2:RunInstances" "$CASE_ID/aws"
```

### Step 5.5: Create a Blast-Radius Summary

```bash
cat > "$CASE_ID/reports/blast-radius-summary.md" <<EOF
# Blast Radius Summary

## IAM Principal
- IAM user: $IAM_USER
- Access key: $ACCESS_KEY_ID

## High-Risk Permissions Observed
- TBD

## Potentially Affected Services
- TBD

## Potentially Affected Data
- TBD

## Initial Blast-Radius Rating
- Low / Medium / High / Critical

## Rationale
- TBD
EOF
```

Decision guide:

| Finding | Severity Impact |
| --- | --- |
| Read-only to non-sensitive dev resources | Lower |
| S3 read to logs, exports, or customer data | High |
| Secrets Manager or SSM read | High |
| IAM write permissions | Critical |
| STS AssumeRole into production | Critical |
| CloudTrail or GuardDuty tampering | Critical |

## Phase 6: CloudTrail Investigation

### Objective

Determine whether the exposed key was used, from where, and for what actions.

### Step 6.1: Define the Exposure Window

Use the commit timestamp, alert timestamp, and containment timestamp.

```bash
START_TIME="2026-05-18T00:00:00Z"
END_TIME="2026-05-18T06:00:00Z"
```

If unsure, widen the window:

- 24 hours before exposure
- Until at least 24 hours after containment

### Step 6.2: Lookup Events by Access Key ID

```bash
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=AccessKeyId,AttributeValue="$ACCESS_KEY_ID" \
  --start-time "$START_TIME" \
  --end-time "$END_TIME" \
  | tee "$CASE_ID/aws/cloudtrail-access-key-events.json"
```

Expected result:

- Zero or more events tied to the key.
- Each event includes `CloudTrailEvent` as a JSON string.

### Step 6.3: Extract a Human-Readable Event Table

```bash
jq -r '
  .Events[]
  | .CloudTrailEvent
  | fromjson
  | [
      .eventTime,
      .eventSource,
      .eventName,
      .awsRegion,
      .sourceIPAddress,
      .userAgent,
      (.errorCode // "OK")
    ]
  | @tsv
' "$CASE_ID/aws/cloudtrail-access-key-events.json" \
  | tee "$CASE_ID/aws/cloudtrail-access-key-events.tsv"
```

Review the table:

```bash
column -t -s $'\t' "$CASE_ID/aws/cloudtrail-access-key-events.tsv" | less -S
```

### Step 6.4: Identify Suspicious Source IPs

```bash
jq -r '
  .Events[]
  | .CloudTrailEvent
  | fromjson
  | .sourceIPAddress
' "$CASE_ID/aws/cloudtrail-access-key-events.json" \
  | sort -u \
  | tee "$CASE_ID/aws/source-ips.txt"
```

Compare against approved ranges:

- Corporate VPN egress
- CI/CD runner IPs
- NAT gateways
- Office IPs
- Known vendor ranges

Decision:

- Unknown IP after exposure is suspicious.
- Cloud provider IP unrelated to your CI/CD may indicate automated credential testing.
- Known CI/CD IP before exposure may be normal.

### Step 6.5: Identify Suspicious API Calls

```bash
jq -r '
  .Events[]
  | .CloudTrailEvent
  | fromjson
  | .eventName
' "$CASE_ID/aws/cloudtrail-access-key-events.json" \
  | sort \
  | uniq -c \
  | sort -nr \
  | tee "$CASE_ID/aws/event-name-counts.txt"
```

High-risk event names:

```text
GetCallerIdentity
ListBuckets
GetObject
GetSecretValue
GetParameter
GetParameters
AssumeRole
CreateAccessKey
UpdateAccessKey
AttachUserPolicy
PutUserPolicy
CreatePolicyVersion
RunInstances
StopLogging
DeleteTrail
DisableAlarmActions
```

Interpretation:

- `GetCallerIdentity` alone may indicate credential validation.
- `ListBuckets` indicates discovery.
- `GetObject` may indicate data access.
- `GetSecretValue` or `kms:Decrypt` is high risk.
- IAM modification is critical.

### Step 6.6: Review Specific Event Detail

Pull the full event for a suspicious call:

```bash
EVENT_NAME="ListBuckets"

jq -r --arg EVENT_NAME "$EVENT_NAME" '
  .Events[]
  | .CloudTrailEvent
  | fromjson
  | select(.eventName == $EVENT_NAME)
' "$CASE_ID/aws/cloudtrail-access-key-events.json" \
  | jq . \
  | tee "$CASE_ID/aws/suspicious-$EVENT_NAME-events.json"
```

Look for:

- Source IP
- User agent
- Region
- Request parameters
- Response metadata
- Error code

Decision:

- Successful sensitive reads require deeper data-access review.
- Failed attempts still matter because they show intent or automated testing.

## Phase 7: Data Access Review

### Objective

Determine whether sensitive data was accessed or modified.

### Step 7.1: Review S3 Access

Search for S3 events:

```bash
jq -r '
  .Events[]
  | .CloudTrailEvent
  | fromjson
  | select(.eventSource == "s3.amazonaws.com")
  | [
      .eventTime,
      .eventName,
      .requestParameters.bucketName,
      .requestParameters.key,
      .sourceIPAddress,
      (.errorCode // "OK")
    ]
  | @tsv
' "$CASE_ID/aws/cloudtrail-access-key-events.json" \
  | tee "$CASE_ID/aws/s3-events.tsv"
```

If S3 data events are not enabled, note the telemetry gap:

```markdown
S3 management events were available. S3 object-level data events were / were not enabled. This limits / supports confidence in object access assessment.
```

### Step 7.2: Review Secrets Manager Access

```bash
jq -r '
  .Events[]
  | .CloudTrailEvent
  | fromjson
  | select(.eventSource == "secretsmanager.amazonaws.com")
  | [
      .eventTime,
      .eventName,
      .requestParameters.secretId,
      .sourceIPAddress,
      (.errorCode // "OK")
    ]
  | @tsv
' "$CASE_ID/aws/cloudtrail-access-key-events.json" \
  | tee "$CASE_ID/aws/secretsmanager-events.tsv"
```

If `GetSecretValue` succeeded:

- Treat downstream credentials as exposed.
- Rotate the accessed secret.
- Investigate systems that use the secret.
- Review whether the secret grants database, payment processor, or API access.

### Step 7.3: Review STS Role Assumption

```bash
jq -r '
  .Events[]
  | .CloudTrailEvent
  | fromjson
  | select(.eventSource == "sts.amazonaws.com" and .eventName == "AssumeRole")
  | [
      .eventTime,
      .requestParameters.roleArn,
      .requestParameters.roleSessionName,
      .sourceIPAddress,
      (.errorCode // "OK")
    ]
  | @tsv
' "$CASE_ID/aws/cloudtrail-access-key-events.json" \
  | tee "$CASE_ID/aws/assume-role-events.tsv"
```

Decision:

- If role assumption succeeded, investigate the assumed role session separately.
- Search CloudTrail for the role session ARN or principal ID.
- Expand scope to target account if cross-account access occurred.

### Step 7.4: Review IAM Changes

```bash
jq -r '
  .Events[]
  | .CloudTrailEvent
  | fromjson
  | select(.eventSource == "iam.amazonaws.com")
  | [
      .eventTime,
      .eventName,
      .sourceIPAddress,
      (.requestParameters.userName // .requestParameters.roleName // .requestParameters.policyArn // ""),
      (.errorCode // "OK")
    ]
  | @tsv
' "$CASE_ID/aws/cloudtrail-access-key-events.json" \
  | tee "$CASE_ID/aws/iam-events.tsv"
```

Critical IAM events:

- `CreateUser`
- `CreateAccessKey`
- `AttachUserPolicy`
- `PutUserPolicy`
- `CreatePolicyVersion`
- `UpdateAssumeRolePolicy`
- `AddUserToGroup`

If any succeeded, escalate to a broader cloud compromise review.

## Phase 8: GitHub Exposure Review

### Objective

Determine everywhere the secret appeared in GitHub.

### Step 8.1: Search Current Working Tree

```bash
cd "$CASE_ID/github/repo-copy"

rg -n "AKIA[0-9A-Z]{16}" . \
  | sed -E 's/AKIA[0-9A-Z]{16}/AKIA****************/g' \
  | tee "../current-tree-secret-search.txt"
```

Expected result:

- No matches after cleanup.
- If matches remain, remove them immediately and rotate any related secrets.

### Step 8.2: Search Full Git History

```bash
git log --all -S "$ACCESS_KEY_ID" --source --decorate \
  | tee "../git-history-search-access-key-id.txt"
```

Search for generic AWS key format:

```bash
git grep -n "AKIA[0-9A-Z]\{16\}" $(git rev-list --all) \
  | sed -E 's/AKIA[0-9A-Z]{16}/AKIA****************/g' \
  | tee "../git-history-secret-patterns-redacted.txt"
```

### Step 8.3: Run Secret Scanners

Run Gitleaks:

```bash
gitleaks detect \
  --source . \
  --redact \
  --report-format json \
  --report-path "../gitleaks-report.json"
```

Run TruffleHog:

```bash
trufflehog git file://. --json \
  | tee "../trufflehog-report.json"
```

Decision:

- Additional secrets require separate containment and rotation.
- Verified active secrets are higher priority than historical inactive test data.

### Step 8.4: Check Forks and Visibility

```bash
gh repo view "$ORG/$REPO" --json visibility,isFork,parent \
  | tee "../repo-visibility.json"

gh api "/repos/$ORG/$REPO/forks" \
  | jq '.[].full_name' \
  | tee "../repo-forks.txt"
```

Decision:

- Public repo with forks means history cleanup cannot guarantee full removal.
- Credential invalidation remains the most important mitigation.

## Phase 9: Remove Secret and Rotate Dependencies

### Objective

Remove the secret from active files and replace credential usage with a safer pattern.

### Step 9.1: Remove Current Secret Reference

Edit the affected file and replace hardcoded secrets with environment variables or secret manager references.

Bad pattern:

```python
AWS_ACCESS_KEY_ID = "AKIA..."
AWS_SECRET_ACCESS_KEY = "..."
```

Better pattern:

```python
import os

AWS_ACCESS_KEY_ID = os.environ.get("AWS_ACCESS_KEY_ID")
```

Best pattern:

- Do not handle static AWS keys in app code.
- Use IAM roles for workloads.
- Use GitHub Actions OIDC for CI/CD.
- Use AWS Secrets Manager or SSM Parameter Store for application secrets.

### Step 9.2: Commit Cleanup

```bash
git status --short
git add path/to/affected-file
git commit -m "Remove exposed cloud credential"
git push
```

### Step 9.3: Decide Whether to Rewrite History

History rewrite does not make a real leaked credential safe. Rotate first.

Use history rewrite only if:

- Legal/security policy requires cleanup.
- The repo is private and clone/fork exposure is limited.
- Maintainers approve force-push impact.
- All collaborators are informed.

Example with `git filter-repo`:

```bash
git filter-repo --path path/to/affected-file --invert-paths
```

Push rewritten history only with approval:

```bash
git push --force-with-lease
```

Decision:

- If public exposure occurred, assume copies exist elsewhere.
- Do not treat history cleanup as containment.

## Phase 10: Replace Static AWS Keys With GitHub OIDC

### Objective

Remove the need for long-lived AWS credentials in GitHub.

### Step 10.1: Create an AWS IAM OIDC Provider

Check if the provider already exists:

```bash
aws iam list-open-id-connect-providers \
  | tee "$CASE_ID/aws/oidc-providers.json"
```

If not present, create it through approved infrastructure-as-code. Avoid one-off console changes in production.

Provider URL:

```text
https://token.actions.githubusercontent.com
```

Audience:

```text
sts.amazonaws.com
```

### Step 10.2: Create a Role Trust Policy

Create `github-actions-trust-policy.json`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"
        },
        "StringLike": {
          "token.actions.githubusercontent.com:sub": "repo:ORG/REPO:ref:refs/heads/main"
        }
      }
    }
  ]
}
```

Create the role:

```bash
aws iam create-role \
  --role-name github-actions-deploy \
  --assume-role-policy-document file://github-actions-trust-policy.json
```

### Step 10.3: Attach Least-Privilege Policy

Avoid broad policies like:

```text
AdministratorAccess
PowerUserAccess
*
```

Attach an approved minimal policy:

```bash
aws iam attach-role-policy \
  --role-name github-actions-deploy \
  --policy-arn arn:aws:iam::123456789012:policy/github-actions-deploy-minimal
```

### Step 10.4: Update GitHub Actions Workflow

```yaml
name: deploy

on:
  push:
    branches:
      - main

permissions:
  id-token: write
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@v4

      - name: Configure AWS credentials
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-actions-deploy
          aws-region: us-east-1

      - name: Deploy
        run: ./deploy.sh
```

### Step 10.5: Remove Old GitHub Secrets

List repository secrets:

```bash
gh secret list --repo "$ORG/$REPO" \
  | tee "$CASE_ID/github/repo-secrets-after-oidc.txt"
```

Delete static AWS secrets only after OIDC deployment is validated:

```bash
gh secret delete AWS_ACCESS_KEY_ID --repo "$ORG/$REPO"
gh secret delete AWS_SECRET_ACCESS_KEY --repo "$ORG/$REPO"
```

## Phase 11: Validate Remediation

### Step 11.1: Confirm Leaked Key Is Inactive or Deleted

```bash
aws iam list-access-keys \
  --user-name "$IAM_USER" \
  | tee "$CASE_ID/aws/final-access-key-status.json"
```

Pass condition:

- Exposed key is `Inactive` or absent.

### Step 11.2: Confirm No CloudTrail Use After Containment

```bash
CONTAINMENT_TIME="2026-05-18T03:07:00Z"
VALIDATION_END="2026-05-18T12:00:00Z"

aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=AccessKeyId,AttributeValue="$ACCESS_KEY_ID" \
  --start-time "$CONTAINMENT_TIME" \
  --end-time "$VALIDATION_END" \
  | tee "$CASE_ID/aws/post-containment-cloudtrail.json"
```

Pass condition:

- No successful events after containment.

### Step 11.3: Confirm Repo Has No Current Secrets

```bash
cd "$CASE_ID/github/repo-copy"
git pull

rg -n "AKIA[0-9A-Z]{16}|AWS_SECRET_ACCESS_KEY|aws_secret_access_key" . \
  | sed -E 's/AKIA[0-9A-Z]{16}/AKIA****************/g' \
  | tee "../final-current-tree-secret-search.txt"
```

Run scanners again:

```bash
gitleaks detect --source . --redact
trufflehog git file://. --json
```

Pass condition:

- No active high-confidence secrets in the current tree.

### Step 11.4: Confirm CI/CD Works Without Static Key

```bash
gh run list --repo "$ORG/$REPO" --limit 10
```

Review latest run:

```bash
LATEST_RUN="replace_with_run_id"
gh run view "$LATEST_RUN" --repo "$ORG/$REPO"
```

Pass condition:

- Deployment or pipeline succeeds using OIDC role.
- No static AWS key is stored in GitHub secrets.

## Phase 12: Detection Engineering

### GitHub Preventive Controls

Enable:

- Secret scanning
- Push protection
- Branch protection
- Required pull request reviews
- CODEOWNERS for infrastructure and workflow files
- Restricted GitHub Actions permissions
- Required status checks

Suggested policy:

- Developers cannot bypass push protection without security review.
- `.github/workflows/*` changes require platform/security review.
- Production deploy workflows are restricted to protected branches.

### AWS Detection Ideas

Alert on:

- `GetCallerIdentity` from unusual IPs
- `ListBuckets` from unusual IPs
- `GetSecretValue` by CI users
- `AssumeRole` from unexpected principals
- New access key creation
- Access key use after deactivation window
- CloudTrail stop/delete actions
- GuardDuty credential compromise findings

Example Sigma-style rule:

```yaml
title: Exposed AWS Access Key Used After GitHub Secret Alert
status: experimental
description: Detects AWS API activity from an access key known to be exposed in GitHub.
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    userIdentity.accessKeyId: AKIA_REDACTED_KEY_ID
  condition: selection
fields:
  - eventTime
  - eventSource
  - eventName
  - sourceIPAddress
  - userAgent
  - awsRegion
  - errorCode
level: high
```

Behavioral detection logic:

```text
IF userIdentity.accessKeyId belongs to CI/CD
AND sourceIPAddress not in approved CI/CD or corporate ranges
AND eventName in (GetCallerIdentity, ListBuckets, GetSecretValue, AssumeRole, GetObject)
THEN alert high
```

## Phase 13: Fintech-Specific Impact Review

Answer these questions with evidence:

1. Could the key access production?
2. Could it access customer PII?
3. Could it access KYC documents?
4. Could it read payment processor secrets?
5. Could it modify payment or ledger workflows?
6. Could it access transaction exports?
7. Could it deploy code?
8. Could it assume roles into regulated environments?
9. Could it disable monitoring or logging?
10. Does the incident meet legal or regulatory notification thresholds?

Create an impact table:

| Asset | Access Possible | Access Observed | Evidence | Impact |
| --- | --- | --- | --- | --- |
| Customer PII S3 bucket | TBD | TBD | CloudTrail/S3 logs | High |
| Payment API deploy role | TBD | TBD | IAM/CloudTrail | Critical |
| Secrets Manager payment secret | TBD | TBD | CloudTrail | Critical |
| Fraud model data | TBD | TBD | S3/DynamoDB logs | Medium/High |

## Phase 14: Root Cause Analysis

Use this structure:

| Category | Finding | Evidence | Fix |
| --- | --- | --- | --- |
| Process | Secret committed to repository | Commit SHA | Secure coding training |
| Tooling | Push protection not enabled | GitHub settings | Enable push protection |
| IAM | Static long-lived key used | IAM metadata | Move to OIDC |
| Permissions | Key had broad access | Policy review | Least privilege |
| Monitoring | No alert for unusual key use | SIEM review | CloudTrail detection |

Example root cause statement:

> A long-lived AWS IAM access key used by CI/CD was accidentally committed to source control. GitHub secret scanning detected the exposure after push, but push protection was not enabled to block the commit. The IAM principal had broader permissions than required, increasing potential blast radius. The long-term fix is to remove static AWS credentials from GitHub and use GitHub Actions OIDC with a least-privilege role.

## Phase 15: Final Report Template

```markdown
# Incident Report: Exposed AWS Access Key in GitHub

## Executive Summary

On DATE, an AWS access key was exposed in ORG/REPO. The exposed key belonged to IAM_USER and was disabled at TIME. Investigation found NO CONFIRMED UNAUTHORIZED USE / SUSPICIOUS USE OBSERVED. The key had access to SERVICES, creating potential risk to ASSETS.

## Scope

- GitHub repository:
- AWS account:
- IAM principal:
- Exposure window:
- Investigation window:

## Timeline

| Time UTC | Event | Source |
| --- | --- | --- |
|  |  |  |

## Evidence

- Secret scanning alert:
- Commit SHA:
- Affected file:
- IAM key status:
- CloudTrail events:
- Source IPs:
- Services accessed:

## Blast Radius

- Permissions:
- Potentially affected services:
- Potentially affected data:
- Cross-account access:
- Data access observed:

## Actions Taken

- Disabled exposed key:
- Rotated dependent secrets:
- Removed secret from active files:
- Reviewed Git history:
- Reviewed CloudTrail:
- Validated CI/CD:

## Business Impact

- Customer impact:
- Payment impact:
- Compliance impact:
- Operational impact:

## Root Cause

Explain why the secret reached GitHub and why controls did not prevent it.

## Remediation Plan

| Priority | Action | Owner | SLA | Status |
| --- | --- | --- | --- | --- |
| P0 | Disable exposed key | Cloud Sec | Immediate | Done |
| P0 | Rotate credential | Platform | Immediate | Done |
| P1 | Move CI/CD to OIDC | Platform | 7 days | Open |
| P1 | Enable push protection | AppSec | 7 days | Open |
| P2 | Add detection rules | SecOps | 14 days | Open |

## Residual Risk

Even after rotation, public exposure means the credential must be treated as permanently compromised. If the repository had forks or external clones, complete removal from all copies cannot be guaranteed. The primary risk reduction is credential invalidation, least privilege, OIDC migration, and improved detection.
```

## Lessons Learned

1. Static cloud credentials are a high-value target.
2. Push protection is stronger than alert-only secret scanning.
3. Credential invalidation is more important than Git history cleanup.
4. CloudTrail must be enabled and queryable before incidents happen.
5. S3 data events and Secrets Manager events matter for blast-radius confidence.
6. CI/CD should use short-lived federated credentials.
7. Least privilege limits incident impact.
8. Fintech environments need evidence-ready logging for payment, customer, and transaction systems.

## Repository Value for Portfolio

This writeup demonstrates:

- Incident response discipline
- Cloud IAM knowledge
- GitHub security awareness
- Detection engineering
- Fintech risk thinking
- Evidence collection
- Containment and recovery planning
- Secure CI/CD architecture improvement

## Conclusion

An exposed cloud credential is not just a developer mistake. In a fintech environment, it can become a cloud compromise, data exposure, fraud risk, compliance issue, and business continuity event.

A strong response requires fast containment, careful evidence handling, CloudTrail-driven investigation, permission-aware blast-radius analysis, safe rotation, and long-term control improvement.

The best fix is not only removing the secret from GitHub. The best fix is eliminating long-lived credentials, enforcing push protection, reducing IAM permissions, and building detections that catch suspicious use quickly.
