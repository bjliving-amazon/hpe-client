# AWS Organization Account Migration Tool

Transfers AWS accounts directly between organizations using the direct transfer capability (November 2025+). Accounts move without a standalone phase, maintaining governance coverage throughout.

## Prerequisites

- Python 3.10+
- AWS CLI v2 configured with profiles for source and destination management accounts
- A cross-account IAM role in each member account (or CLI profiles for each)
- boto3, pyyaml, rich (see requirements.txt)

## Setup

```bash
cd scripts/org_migration
pip install -r requirements.txt
cp config.example.yaml config.yaml
# Edit config.yaml with your values
```

## Usage

### Dry Run (validate and preview)

```bash
python migrate.py --config config.yaml --dry-run
```

This will:
1. Authenticate to source and destination org management accounts
2. Verify cross-account role access to each member account
3. Confirm each account is ACTIVE and eligible (≥4 days old)
4. Validate the target OU exists
5. Print a detailed report of what will happen

### Execute

```bash
python migrate.py --config config.yaml --execute
```

Runs validation, then prompts for confirmation before proceeding through:
- Phase 1: Send invitations from destination org
- Phase 2: Accept invitations from member accounts
- Phase 3: Move accounts to target OU
- Phase 4: Verify final state

### Resume (after interruption)

```bash
python migrate.py --config config.yaml --resume
```

Reads `migration_state.json` and picks up where it left off. Each account's progress is tracked individually, so a failure on one account doesn't block others on retry.

### Check Status

```bash
python migrate.py --config config.yaml --status
```

Shows the current state of an in-progress migration.

## Authentication

The tool needs three levels of access:

| Target | Permissions Required |
|--------|---------------------|
| Source org management account | `organizations:DescribeOrganization`, `organizations:DescribeAccount`, `sts:AssumeRole` |
| Destination org management account | `organizations:InviteAccountToOrganization`, `organizations:ListRoots`, `organizations:MoveAccount`, `organizations:DescribeOrganizationalUnit`, `organizations:DescribeAccount`, `organizations:ListParents` |
| Each member account | `organizations:AcceptHandshake`, `organizations:ListHandshakesForAccount` |

### Member account auth methods

**assume_role** (recommended): The tool assumes a role in each member account from the source management account. The default `OrganizationAccountAccessRole` works if accounts were created in the org.

**profile_pattern**: Use pre-configured AWS CLI profiles for each member account. Set `profile_pattern: "member-{account_id}"` and configure matching profiles.

## State File

`migration_state.json` tracks progress per-account. Account statuses:

- `invited` — invitation sent successfully
- `accepted` — handshake accepted, account transferred
- `moved` — account placed in target OU
- `verified` — confirmed in destination org
- `error` / `accept_error` / `move_error` — failed (check error field)

## Post-Transfer Checklist

After migration completes:

- [ ] Verify GuardDuty delegated admin detected new members
- [ ] Verify Security Hub standards applied
- [ ] Verify AWS Config recording and rules deployed
- [ ] Confirm CloudTrail org trail covers new accounts
- [ ] Delete `OrganizationAccountAccessRole` (trusts old management account)
- [ ] Update IAM policies referencing old org ID (`aws:PrincipalOrgID`)
- [ ] Re-activate cost allocation tags in new org
- [ ] Configure IAM Identity Center permission sets
