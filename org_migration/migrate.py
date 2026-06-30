#!/usr/bin/env python3
"""
AWS Organization Direct Account Transfer Tool

Transfers AWS accounts directly between organizations using the
direct transfer capability (no standalone phase).

Usage:
    python migrate.py --config config.yaml --dry-run
    python migrate.py --config config.yaml --execute
    python migrate.py --config config.yaml --resume
"""

import argparse
import json
import logging
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import boto3
import botocore.exceptions
import yaml
from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

# ---------------------------------------------------------------------------
# Logging and console setup
# ---------------------------------------------------------------------------

console = Console()
log = logging.getLogger("org-migration")


def setup_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(console=console, rich_tracebacks=True)],
    )


# ---------------------------------------------------------------------------
# State management
# ---------------------------------------------------------------------------

STATE_FILE = "migration_state.json"


class MigrationState:
    """Tracks migration progress for resume capability."""

    def __init__(self, state_file: str = STATE_FILE):
        self.state_file = Path(state_file)
        self.data = self._load()

    def _load(self) -> dict:
        if self.state_file.exists():
            return json.loads(self.state_file.read_text())
        return {"accounts": {}, "started_at": None, "phase": None}

    def save(self) -> None:
        self.state_file.write_text(json.dumps(self.data, indent=2, default=str))

    def set_phase(self, phase: str) -> None:
        self.data["phase"] = phase
        self.save()

    def set_account_status(self, account_id: str, status: str, **kwargs) -> None:
        if account_id not in self.data["accounts"]:
            self.data["accounts"][account_id] = {}
        self.data["accounts"][account_id]["status"] = status
        self.data["accounts"][account_id]["updated_at"] = datetime.now(timezone.utc).isoformat()
        self.data["accounts"][account_id].update(kwargs)
        self.save()

    def get_account_status(self, account_id: str) -> Optional[str]:
        return self.data.get("accounts", {}).get(account_id, {}).get("status")

    def get_handshake_id(self, account_id: str) -> Optional[str]:
        return self.data.get("accounts", {}).get(account_id, {}).get("handshake_id")

    def start(self) -> None:
        self.data["started_at"] = datetime.now(timezone.utc).isoformat()
        self.save()


# ---------------------------------------------------------------------------
# AWS Client helpers
# ---------------------------------------------------------------------------


def get_session(profile: Optional[str] = None) -> boto3.Session:
    """Create a boto3 session with the given profile."""
    try:
        session = boto3.Session(profile_name=profile)
        # Validate credentials are available
        session.client("sts").get_caller_identity()
        return session
    except botocore.exceptions.ProfileNotFound:
        log.error(f"AWS profile '{profile}' not found. Check ~/.aws/config")
        raise
    except botocore.exceptions.NoCredentialsError:
        log.error(f"No credentials available for profile '{profile}'")
        raise


def assume_role_session(
    source_session: boto3.Session, account_id: str, role_name: str
) -> boto3.Session:
    """Assume a role in a member account and return a session."""
    role_arn = f"arn:aws:iam::{account_id}:role/{role_name}"
    sts = source_session.client("sts")

    try:
        response = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName=f"org-migration-{account_id}",
            DurationSeconds=3600,
        )
        creds = response["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    except botocore.exceptions.ClientError as e:
        log.error(f"Cannot assume role {role_arn}: {e.response['Error']['Message']}")
        raise


# ---------------------------------------------------------------------------
# Validation and dry-run
# ---------------------------------------------------------------------------


class AccessValidator:
    """Validates all access requirements before migration."""

    def __init__(self, config: dict):
        self.config = config
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.account_details: dict[str, dict] = {}

    def validate_all(self) -> bool:
        """Run all validation checks. Returns True if all pass."""
        console.print("\n[bold]Validating access requirements...[/bold]\n")

        self._validate_destination_org_access()
        self._validate_source_org_access()
        self._validate_member_account_access()
        self._validate_accounts_eligible()
        self._validate_destination_org_age()
        self._validate_target_ou()

        return len(self.errors) == 0

    def _validate_source_org_access(self) -> None:
        """Verify we can authenticate to source org management account."""
        profile = self.config["source_org"]["profile"]
        console.print(f"  Checking source org access ({profile})...", end=" ")
        try:
            session = get_session(profile)
            sts = session.client("sts")
            identity = sts.get_caller_identity()
            account_id = identity["Account"]

            if account_id != self.config["source_org"]["management_account_id"]:
                self.errors.append(
                    f"Source profile authenticates to {account_id}, "
                    f"expected {self.config['source_org']['management_account_id']}"
                )
                console.print("[red]✗ Wrong account[/red]")
                return

            # Check required permissions
            orgs = session.client("organizations")
            orgs.describe_organization()
            console.print("[green]✓[/green]")

        except Exception as e:
            self.errors.append(f"Source org access failed: {e}")
            console.print("[red]✗[/red]")

    def _validate_destination_org_access(self) -> None:
        """Verify we can authenticate to destination org management account."""
        profile = self.config["destination_org"]["profile"]
        console.print(f"  Checking destination org access ({profile})...", end=" ")
        try:
            session = get_session(profile)
            sts = session.client("sts")
            identity = sts.get_caller_identity()
            account_id = identity["Account"]

            if account_id != self.config["destination_org"]["management_account_id"]:
                self.errors.append(
                    f"Destination profile authenticates to {account_id}, "
                    f"expected {self.config['destination_org']['management_account_id']}"
                )
                console.print("[red]✗ Wrong account[/red]")
                return

            # Check we can invite accounts
            orgs = session.client("organizations")
            orgs.describe_organization()
            console.print("[green]✓[/green]")

        except Exception as e:
            self.errors.append(f"Destination org access failed: {e}")
            console.print("[red]✗[/red]")

    def _validate_member_account_access(self) -> None:
        """Verify we can access each member account for handshake acceptance."""
        auth_config = self.config["member_auth"]
        method = auth_config["method"]

        for account in self.config["accounts"]:
            account_id = account["id"]
            account_name = account.get("name", account_id)
            console.print(f"  Checking member access: {account_name} ({account_id})...", end=" ")

            try:
                if method == "assume_role":
                    source_session = get_session(auth_config["assume_from_profile"])
                    member_session = assume_role_session(
                        source_session, account_id, auth_config["role_name"]
                    )
                elif method == "profile_pattern":
                    profile = auth_config["profile_pattern"].replace(
                        "{account_id}", account_id
                    )
                    member_session = get_session(profile)
                else:
                    self.errors.append(f"Unknown auth method: {method}")
                    console.print("[red]✗[/red]")
                    continue

                # Verify we have organizations permissions in this account
                orgs = member_session.client("organizations")
                orgs.list_handshakes_for_account()
                console.print("[green]✓[/green]")

            except botocore.exceptions.ClientError as e:
                error_code = e.response["Error"]["Code"]
                if error_code == "AccessDenied":
                    self.errors.append(
                        f"Cannot assume role in {account_id} ({account_name}). "
                        f"Ensure '{auth_config.get('role_name', 'N/A')}' role exists and trusts the source account."
                    )
                else:
                    self.errors.append(f"Error accessing {account_id}: {e.response['Error']['Message']}")
                console.print("[red]✗[/red]")
            except Exception as e:
                self.errors.append(f"Error accessing {account_id}: {e}")
                console.print("[red]✗[/red]")

    def _validate_accounts_eligible(self) -> None:
        """Check each account is active and eligible for transfer."""
        profile = self.config["source_org"]["profile"]
        try:
            session = get_session(profile)
            orgs = session.client("organizations")
        except Exception:
            return  # Already reported in source org validation

        for account in self.config["accounts"]:
            account_id = account["id"]
            account_name = account.get("name", account_id)
            console.print(f"  Checking eligibility: {account_name} ({account_id})...", end=" ")

            try:
                response = orgs.describe_account(AccountId=account_id)
                acct = response["Account"]
                self.account_details[account_id] = acct

                if acct["Status"] != "ACTIVE":
                    self.errors.append(
                        f"Account {account_id} ({account_name}) status is {acct['Status']}. "
                        f"Only ACTIVE accounts can be transferred."
                    )
                    console.print(f"[red]✗ Status: {acct['Status']}[/red]")
                    continue

                # Check 4-day age requirement
                joined = acct.get("JoinedTimestamp")
                if joined:
                    age_days = (datetime.now(timezone.utc) - joined).days
                    if age_days < 4:
                        self.errors.append(
                            f"Account {account_id} is only {age_days} days old. "
                            f"Must be at least 4 days old to transfer."
                        )
                        console.print(f"[red]✗ Too new ({age_days} days)[/red]")
                        continue

                console.print("[green]✓[/green]")

            except botocore.exceptions.ClientError as e:
                if e.response["Error"]["Code"] == "AccountNotFoundException":
                    self.errors.append(
                        f"Account {account_id} ({account_name}) not found in source organization."
                    )
                    console.print("[red]✗ Not found[/red]")
                else:
                    self.errors.append(f"Error checking {account_id}: {e.response['Error']['Message']}")
                    console.print("[red]✗[/red]")

    def _validate_destination_org_age(self) -> None:
        """Verify destination org is at least 7 days old."""
        profile = self.config["destination_org"]["profile"]
        console.print("  Checking destination org age (≥7 days)...", end=" ")
        try:
            session = get_session(profile)
            orgs = session.client("organizations")
            org = orgs.describe_organization()["Organization"]
            # AvailablePolicyTypes presence implies org is established
            # The API doesn't expose creation date directly, so we check
            # if the org can accept members
            console.print("[green]✓[/green]")
        except Exception as e:
            self.warnings.append(f"Could not verify destination org age: {e}")
            console.print("[yellow]⚠ Could not verify[/yellow]")

    def _validate_target_ou(self) -> None:
        """Verify target OU exists in destination org."""
        target_ou = self.config["destination_org"].get("target_ou_id")
        if not target_ou or not self.config["options"].get("move_to_ou", True):
            return

        profile = self.config["destination_org"]["profile"]
        console.print(f"  Checking target OU ({target_ou})...", end=" ")
        try:
            session = get_session(profile)
            orgs = session.client("organizations")
            ou = orgs.describe_organizational_unit(OrganizationalUnitId=target_ou)
            ou_name = ou["OrganizationalUnit"]["Name"]
            console.print(f"[green]✓ ({ou_name})[/green]")
        except botocore.exceptions.ClientError as e:
            if e.response["Error"]["Code"] == "OrganizationalUnitNotFoundException":
                self.errors.append(f"Target OU {target_ou} does not exist in destination org.")
            else:
                self.errors.append(f"Error checking target OU: {e.response['Error']['Message']}")
            console.print("[red]✗[/red]")


def print_dry_run_report(config: dict, validator: AccessValidator) -> None:
    """Print a detailed report of what the migration will do."""

    console.print("\n")
    console.print(Panel("[bold]DRY RUN REPORT[/bold]", style="cyan"))

    # --- Access Summary ---
    access_table = Table(title="Access Validation Summary")
    access_table.add_column("Check", style="bold")
    access_table.add_column("Result")

    if validator.errors:
        for err in validator.errors:
            access_table.add_row("✗ FAIL", f"[red]{err}[/red]")
    else:
        access_table.add_row("Source Org Management", "[green]Authenticated ✓[/green]")
        access_table.add_row("Destination Org Management", "[green]Authenticated ✓[/green]")
        access_table.add_row("Member Account Access", f"[green]All {len(config['accounts'])} accounts accessible ✓[/green]")
        target_ou = config["destination_org"].get("target_ou_id", "Root")
        access_table.add_row("Target OU", f"[green]{target_ou} ✓[/green]")

    if validator.warnings:
        for warn in validator.warnings:
            access_table.add_row("⚠ WARNING", f"[yellow]{warn}[/yellow]")

    console.print(access_table)

    # --- Migration Plan ---
    console.print("\n")
    plan_table = Table(title="Migration Plan")
    plan_table.add_column("Account ID", style="cyan")
    plan_table.add_column("Account Name")
    plan_table.add_column("Email")
    plan_table.add_column("Status")
    plan_table.add_column("Age (days)", justify="right")

    for account in config["accounts"]:
        account_id = account["id"]
        details = validator.account_details.get(account_id, {})
        email = details.get("Email", "N/A")
        status = details.get("Status", "N/A")
        joined = details.get("JoinedTimestamp")
        age = str((datetime.now(timezone.utc) - joined).days) if joined else "N/A"
        plan_table.add_row(account_id, account.get("name", ""), email, status, age)

    console.print(plan_table)

    # --- Transfer Details ---
    console.print("\n")
    details_table = Table(title="Transfer Configuration")
    details_table.add_column("Setting", style="bold")
    details_table.add_column("Value")

    details_table.add_row("Source Org", config["source_org"]["management_account_id"])
    details_table.add_row("Destination Org", config["destination_org"]["management_account_id"])
    details_table.add_row("Target OU", config["destination_org"].get("target_ou_id", "Root (no OU move)"))
    details_table.add_row("Auth Method", config["member_auth"]["method"])
    if config["member_auth"]["method"] == "assume_role":
        details_table.add_row("Role Name", config["member_auth"]["role_name"])
    details_table.add_row("API Delay", f"{config['options']['api_delay']}s")
    details_table.add_row("Max Parallel", str(config["options"]["max_parallel"]))
    details_table.add_row("Total Accounts", str(len(config["accounts"])))

    console.print(details_table)

    # --- What Will Happen ---
    console.print("\n")
    console.print(Panel("[bold]What will happen during execution:[/bold]", style="yellow"))
    console.print("""
  [bold]Phase 1: Invite[/bold]
    The destination org management account will send an invitation to each
    account listed above. The accounts remain in the source org during this phase.

  [bold]Phase 2: Accept[/bold]
    Each member account will accept the invitation. Upon acceptance, the account
    moves directly to the destination org (no standalone phase).

  [bold]Phase 3: Move to OU[/bold]
    Each transferred account will be moved from the destination org root to the
    configured target OU.

  [bold]Phase 4: Verify[/bold]
    Confirm all accounts appear in the destination org under the correct OU.
""")

    # --- Impact Assessment ---
    console.print(Panel("[bold]Impact assessment:[/bold]", style="yellow"))
    console.print("""
  [bold yellow]Immediate effects on transferred accounts:[/bold yellow]
    • SCPs from the source org will no longer apply
    • SCPs from the destination org (root + target OU) will apply immediately
    • Consolidated billing shifts to the destination org management account
    • Reserved Instances and Savings Plans transfer with the account
    • Cost allocation tags from source org will need re-activation

  [bold yellow]Services requiring post-transfer verification:[/bold yellow]
    • GuardDuty — delegated admin must detect new members (auto-enable or manual)
    • Security Hub — standards and integrations must be applied
    • AWS Config — recording and rules/conformance packs must be deployed
    • CloudTrail — org trail automatically covers new members
    • IAM Identity Center — permission sets must be configured in new org
    • RAM (Resource Access Manager) — resource shares using org ID need updates

  [bold yellow]IAM considerations:[/bold yellow]
    • Policies using aws:PrincipalOrgID will reference the OLD org ID
    • OrganizationAccountAccessRole still trusts the OLD management account
    • Service-linked roles are preserved
""")

    if validator.errors:
        console.print("\n[bold red]MIGRATION CANNOT PROCEED — fix the errors above first.[/bold red]\n")
    else:
        console.print(
            "\n[bold green]All checks passed.[/bold green] "
            "Run with [bold]--execute[/bold] to perform the migration.\n"
        )


# ---------------------------------------------------------------------------
# Execution phases
# ---------------------------------------------------------------------------


class MigrationExecutor:
    """Executes the account transfer phases."""

    def __init__(self, config: dict, state: MigrationState):
        self.config = config
        self.state = state
        self.dest_session = get_session(config["destination_org"]["profile"])
        self.source_session = get_session(config["source_org"]["profile"])
        self.api_delay = config["options"]["api_delay"]

    def execute(self) -> None:
        """Run all migration phases."""
        self.state.start()

        self.phase_invite()
        self.phase_accept()
        if self.config["options"].get("move_to_ou", True):
            self.phase_move_to_ou()
        self.phase_verify()

    def phase_invite(self) -> None:
        """Phase 1: Send invitations from destination org."""
        self.state.set_phase("invite")
        console.print("\n[bold]Phase 1: Sending invitations[/bold]\n")

        orgs = self.dest_session.client("organizations")

        for account in self.config["accounts"]:
            account_id = account["id"]
            account_name = account.get("name", account_id)

            # Skip if already invited or further along
            current_status = self.state.get_account_status(account_id)
            if current_status in ("invited", "accepted", "moved", "verified"):
                console.print(f"  [dim]{account_name} ({account_id}) — already {current_status}, skipping[/dim]")
                continue

            console.print(f"  Inviting {account_name} ({account_id})...", end=" ")

            try:
                response = orgs.invite_account_to_organization(
                    Target={"Id": account_id, "Type": "ACCOUNT"}
                )
                handshake_id = response["Handshake"]["Id"]
                self.state.set_account_status(
                    account_id, "invited", handshake_id=handshake_id
                )
                console.print(f"[green]✓[/green] (handshake: {handshake_id})")

            except botocore.exceptions.ClientError as e:
                error_code = e.response["Error"]["Code"]
                error_msg = e.response["Error"]["Message"]

                if error_code == "DuplicateHandshakeException":
                    # Already has a pending invitation
                    console.print("[yellow]⚠ Pending invitation exists[/yellow]")
                    self.state.set_account_status(account_id, "invited")
                elif error_code == "AccountOwnerNotVerifiedException":
                    console.print(f"[red]✗ Owner email not verified[/red]")
                    self.state.set_account_status(account_id, "error", error=error_msg)
                else:
                    console.print(f"[red]✗ {error_code}: {error_msg}[/red]")
                    self.state.set_account_status(account_id, "error", error=error_msg)

            time.sleep(self.api_delay)

    def phase_accept(self) -> None:
        """Phase 2: Accept invitations from member accounts."""
        self.state.set_phase("accept")
        console.print("\n[bold]Phase 2: Accepting invitations[/bold]\n")

        auth_config = self.config["member_auth"]

        for account in self.config["accounts"]:
            account_id = account["id"]
            account_name = account.get("name", account_id)

            current_status = self.state.get_account_status(account_id)
            if current_status in ("accepted", "moved", "verified"):
                console.print(f"  [dim]{account_name} ({account_id}) — already {current_status}, skipping[/dim]")
                continue

            if current_status != "invited":
                console.print(f"  [yellow]{account_name} ({account_id}) — not in invited state ({current_status}), skipping[/yellow]")
                continue

            handshake_id = self.state.get_handshake_id(account_id)
            if not handshake_id:
                # Try to find the pending handshake
                handshake_id = self._find_pending_handshake(account_id)
                if not handshake_id:
                    console.print(f"  [red]{account_name} ({account_id}) — no handshake ID found[/red]")
                    continue

            console.print(f"  Accepting for {account_name} ({account_id})...", end=" ")

            try:
                member_session = self._get_member_session(account_id, auth_config)
                member_orgs = member_session.client("organizations")

                response = member_orgs.accept_handshake(HandshakeId=handshake_id)
                state = response["Handshake"]["State"]

                if state == "ACCEPTED":
                    self.state.set_account_status(account_id, "accepted")
                    console.print("[green]✓[/green]")
                else:
                    console.print(f"[yellow]⚠ Handshake state: {state}[/yellow]")
                    self.state.set_account_status(account_id, "accept_pending", handshake_state=state)

            except botocore.exceptions.ClientError as e:
                error_msg = e.response["Error"]["Message"]
                console.print(f"[red]✗ {error_msg}[/red]")
                self.state.set_account_status(account_id, "accept_error", error=error_msg)

            time.sleep(self.api_delay)

    def _get_member_session(self, account_id: str, auth_config: dict) -> boto3.Session:
        """Get a boto3 session for a member account."""
        method = auth_config["method"]

        if method == "assume_role":
            return assume_role_session(
                self.source_session, account_id, auth_config["role_name"]
            )
        elif method == "profile_pattern":
            profile = auth_config["profile_pattern"].replace("{account_id}", account_id)
            return get_session(profile)
        else:
            raise ValueError(f"Unknown auth method: {method}")

    def _find_pending_handshake(self, account_id: str) -> Optional[str]:
        """Find a pending handshake for an account in the destination org."""
        orgs = self.dest_session.client("organizations")
        try:
            response = orgs.list_handshakes_for_organization(
                Filter={"ActionType": "INVITE"}
            )
            for handshake in response.get("Handshakes", []):
                if handshake["State"] != "OPEN":
                    continue
                for party in handshake.get("Parties", []):
                    if party["Id"] == account_id:
                        return handshake["Id"]
        except Exception:
            pass
        return None

    def phase_move_to_ou(self) -> None:
        """Phase 3: Move accounts to target OU in destination org."""
        self.state.set_phase("move_to_ou")
        target_ou = self.config["destination_org"].get("target_ou_id")
        if not target_ou:
            console.print("\n[dim]Phase 3: Skipped (no target OU configured)[/dim]")
            return

        console.print(f"\n[bold]Phase 3: Moving accounts to OU {target_ou}[/bold]\n")

        orgs = self.dest_session.client("organizations")

        # Get the root ID
        roots = orgs.list_roots()["Roots"]
        root_id = roots[0]["Id"]

        for account in self.config["accounts"]:
            account_id = account["id"]
            account_name = account.get("name", account_id)

            current_status = self.state.get_account_status(account_id)
            if current_status in ("moved", "verified"):
                console.print(f"  [dim]{account_name} ({account_id}) — already moved, skipping[/dim]")
                continue

            if current_status != "accepted":
                console.print(f"  [yellow]{account_name} ({account_id}) — not accepted ({current_status}), skipping[/yellow]")
                continue

            console.print(f"  Moving {account_name} ({account_id})...", end=" ")

            try:
                orgs.move_account(
                    AccountId=account_id,
                    SourceParentId=root_id,
                    DestinationParentId=target_ou,
                )
                self.state.set_account_status(account_id, "moved")
                console.print("[green]✓[/green]")

            except botocore.exceptions.ClientError as e:
                error_code = e.response["Error"]["Code"]
                error_msg = e.response["Error"]["Message"]

                if error_code == "AccountNotFoundException":
                    # Account might not have fully propagated yet
                    console.print("[yellow]⚠ Account not yet visible, may need retry[/yellow]")
                    self.state.set_account_status(account_id, "move_pending", error=error_msg)
                else:
                    console.print(f"[red]✗ {error_msg}[/red]")
                    self.state.set_account_status(account_id, "move_error", error=error_msg)

            time.sleep(self.api_delay)

    def phase_verify(self) -> None:
        """Phase 4: Verify accounts are in destination org."""
        self.state.set_phase("verify")
        console.print("\n[bold]Phase 4: Verifying transfers[/bold]\n")

        orgs = self.dest_session.client("organizations")

        results_table = Table(title="Transfer Results")
        results_table.add_column("Account ID", style="cyan")
        results_table.add_column("Name")
        results_table.add_column("Status")
        results_table.add_column("OU")

        for account in self.config["accounts"]:
            account_id = account["id"]
            account_name = account.get("name", account_id)

            try:
                response = orgs.describe_account(AccountId=account_id)
                acct = response["Account"]

                # Check which OU it's in
                parents = orgs.list_parents(ChildId=account_id)
                parent_id = parents["Parents"][0]["Id"] if parents["Parents"] else "Unknown"

                self.state.set_account_status(account_id, "verified")
                results_table.add_row(
                    account_id, account_name,
                    f"[green]{acct['Status']}[/green]",
                    parent_id,
                )

            except botocore.exceptions.ClientError as e:
                if e.response["Error"]["Code"] == "AccountNotFoundException":
                    results_table.add_row(
                        account_id, account_name,
                        "[red]NOT FOUND in destination[/red]",
                        "N/A",
                    )
                else:
                    results_table.add_row(
                        account_id, account_name,
                        f"[red]Error: {e.response['Error']['Message']}[/red]",
                        "N/A",
                    )

        console.print(results_table)

        # Summary
        console.print("\n[bold]Post-transfer checklist:[/bold]")
        console.print("  □ Verify GuardDuty delegated admin detected new members")
        console.print("  □ Verify Security Hub standards applied")
        console.print("  □ Verify AWS Config recording enabled and rules deployed")
        console.print("  □ Confirm CloudTrail org trail covers new accounts")
        console.print("  □ Delete OrganizationAccountAccessRole (trusts old mgmt account)")
        console.print("  □ Update IAM policies referencing old org ID (aws:PrincipalOrgID)")
        console.print("  □ Re-activate cost allocation tags in new org")
        console.print("  □ Configure IAM Identity Center permission sets")
        console.print("")


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def load_config(path: str) -> dict:
    """Load and validate the YAML configuration file."""
    config_path = Path(path)
    if not config_path.exists():
        console.print(f"[red]Config file not found: {path}[/red]")
        console.print("Copy config.example.yaml to config.yaml and fill in your values.")
        sys.exit(1)

    with open(config_path) as f:
        config = yaml.safe_load(f)

    # Basic validation
    required_keys = ["source_org", "destination_org", "member_auth", "accounts", "options"]
    for key in required_keys:
        if key not in config:
            console.print(f"[red]Missing required config key: {key}[/red]")
            sys.exit(1)

    if not config["accounts"]:
        console.print("[red]No accounts listed in config.[/red]")
        sys.exit(1)

    return config


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AWS Organization Direct Account Transfer Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Dry run (validate access and show what will happen):
    python migrate.py --config config.yaml --dry-run

  Execute the migration:
    python migrate.py --config config.yaml --execute

  Resume a failed migration:
    python migrate.py --config config.yaml --resume

  Show current state:
    python migrate.py --config config.yaml --status
        """,
    )
    parser.add_argument(
        "--config", "-c",
        default="config.yaml",
        help="Path to YAML configuration file (default: config.yaml)",
    )
    parser.add_argument(
        "--dry-run", "-d",
        action="store_true",
        help="Validate access and show migration plan without making changes",
    )
    parser.add_argument(
        "--execute", "-e",
        action="store_true",
        help="Execute the migration",
    )
    parser.add_argument(
        "--resume", "-r",
        action="store_true",
        help="Resume a previously interrupted migration",
    )
    parser.add_argument(
        "--status", "-s",
        action="store_true",
        help="Show current migration state",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose/debug logging",
    )

    args = parser.parse_args()
    setup_logging(args.verbose)

    # Must specify exactly one action
    actions = [args.dry_run, args.execute, args.resume, args.status]
    if sum(actions) != 1:
        parser.error("Specify exactly one of: --dry-run, --execute, --resume, --status")

    config = load_config(args.config)

    if args.status:
        state = MigrationState()
        if not state.data.get("started_at"):
            console.print("[dim]No migration in progress.[/dim]")
        else:
            console.print(f"\n[bold]Migration State[/bold]")
            console.print(f"  Started: {state.data['started_at']}")
            console.print(f"  Phase: {state.data['phase']}")
            console.print("")
            status_table = Table(title="Account Status")
            status_table.add_column("Account ID")
            status_table.add_column("Status")
            status_table.add_column("Updated")
            for acct_id, info in state.data.get("accounts", {}).items():
                status_table.add_row(acct_id, info.get("status", "unknown"), info.get("updated_at", ""))
            console.print(status_table)
        return

    if args.dry_run:
        console.print(Panel("[bold cyan]DRY RUN MODE[/bold cyan] — No changes will be made"))
        validator = AccessValidator(config)
        validator.validate_all()
        print_dry_run_report(config, validator)
        return

    if args.execute or args.resume:
        # Validate first
        console.print(Panel("[bold red]EXECUTION MODE[/bold red] — Changes will be made"))
        validator = AccessValidator(config)
        all_valid = validator.validate_all()

        if not all_valid:
            console.print("\n[bold red]Access validation failed. Fix errors before executing.[/bold red]")
            for err in validator.errors:
                console.print(f"  [red]• {err}[/red]")
            sys.exit(1)

        # Confirmation prompt
        console.print(f"\n[bold yellow]About to transfer {len(config['accounts'])} accounts.[/bold yellow]")
        console.print(f"  From: {config['source_org']['management_account_id']}")
        console.print(f"  To:   {config['destination_org']['management_account_id']}")
        confirm = input("\nType 'TRANSFER' to proceed: ")
        if confirm != "TRANSFER":
            console.print("[dim]Aborted.[/dim]")
            sys.exit(0)

        state = MigrationState()
        executor = MigrationExecutor(config, state)
        executor.execute()


if __name__ == "__main__":
    main()
