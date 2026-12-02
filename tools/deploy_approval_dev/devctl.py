#!/usr/bin/env python3
"""Safe local controls for the real Deploy Approval Python application."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone, timedelta
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import stat
import subprocess
import sys
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_DIR = Path.home() / ".config/phanthymotus-dev/server-snapshot"
OFFICIAL_REPOSITORIES = (
    "4paradigm/phanthymotus",
    "4paradigm/phanthymotus-driver",
)
TARGET_ACTOR = "Haohao-end"
DEV_SCOPE_KEYS = (
    "DEPLOY_APPROVAL_MODE",
    "DEPLOY_APPROVAL_DEV_PR",
    "DEPLOY_APPROVAL_DEV_MACHINE",
    "DEPLOY_APPROVAL_DEV_ACTOR",
    "DEPLOY_APPROVAL_DEV_EVIDENCE_URL",
)
ENV_ALLOWLIST = frozenset({
    "DEPLOY_APPROVAL_CONFIG_DIR", *DEV_SCOPE_KEYS,
    "GITHUB_APP_ID", "GITHUB_INSTALLATION_ID", "GITHUB_APP_PRIVATE_KEY_FILE",
    "GITHUB_REPOS", "GITHUB_WEBHOOK_SECRET", "WEBHOOK_ENABLED",
    "POLL_ENABLED", "POLL_INTERVAL_SECONDS", "AGENT_CORE_TLS_MODE",
    "APP_HOST", "APP_PORT", "EVIDENCE_INGRESS_PORT",
    "EVIDENCE_TUNNEL_METRICS_PORT", "MAX_RESPONSE_BYTES",
})
_ASSIGNMENT_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_DEV_PR_RE = re.compile(r"^([^/#]+/[^#]+)#([1-9][0-9]*)$")
_TEST_ONLY = re.compile(r"\bTEST[ -]ONLY\b", re.IGNORECASE)


class DevToolError(RuntimeError):
    pass


def _config_dir_from_environment() -> Path:
    raw = os.environ.get("DEPLOY_APPROVAL_CONFIG_DIR", str(DEFAULT_CONFIG_DIR))
    path = Path(os.path.expanduser(raw))
    if not path.is_absolute() or ".." in path.parts:
        raise DevToolError("DEPLOY_APPROVAL_CONFIG_DIR must be an absolute safe path")
    return path


def _parse_snapshot_environment(path: Path, config_dir: Path) -> dict[str, str]:
    """Map the private server env.json onto this Mac's allowlisted runtime env."""
    if not path.exists():
        return {}
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != os.getuid() or info.st_mode & 0o077
                or info.st_size > 1024 * 1024):
            raise DevToolError("server-snapshot/env.json must be a private regular file")
        rows = json.loads(path.read_text(encoding="utf-8"))
    except DevToolError:
        raise
    except Exception:
        raise DevToolError("server-snapshot/env.json is unreadable or invalid") from None
    if not isinstance(rows, list):
        raise DevToolError("server-snapshot/env.json must contain an environment list")
    values: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, str) or "=" not in row:
            continue
        key, value = row.split("=", 1)
        if key in ENV_ALLOWLIST:
            if key in values:
                raise DevToolError(f"server-snapshot/env.json contains duplicate {key}")
            values[key] = value
    if values.get("GITHUB_APP_PRIVATE_KEY_FILE"):
        values["GITHUB_APP_PRIVATE_KEY_FILE"] = str(
            config_dir / "github-app-private-key.pem",
        )
    values["DEPLOY_APPROVAL_CONFIG_DIR"] = str(config_dir)
    # PATH, Python version and image-only values from env.json are intentionally
    # ignored; the launcher keeps the Mac shell environment and Python runtime.
    return values


def _parse_env_file(path: Path) -> dict[str, str]:
    """Read a small dotenv file without evaluating shell expressions."""
    if not path.exists():
        return {}
    if path.is_symlink() or not path.is_file():
        raise DevToolError(f"environment file must be a regular file: {path.name}")
    info = path.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise DevToolError(f"environment file must be user-owned and private: {path.name}")
    values: dict[str, str] = {}
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        match = _ASSIGNMENT_RE.fullmatch(text)
        if not match:
            raise DevToolError(f"invalid environment assignment at {path.name}:{line_number}")
        key, value = match.groups()
        if key not in ENV_ALLOWLIST:
            continue
        # In dotenv, an unquoted `#` begins a comment only when preceded by
        # whitespace. PR selectors such as `owner/repo#number` must stay intact.
        comment_at = None
        quote = None
        escaped = False
        for index, char in enumerate(value):
            if escaped:
                escaped = False
                continue
            if char == "\\" and quote != "'":
                escaped = True
                continue
            if quote:
                if char == quote:
                    quote = None
                continue
            if char in {"'", '"'}:
                quote = char
            elif char == "#" and index > 0 and value[index - 1].isspace():
                comment_at = index
                break
        if comment_at is not None:
            value = value[:comment_at].rstrip()
        try:
            parts = shlex.split(value, comments=False, posix=True)
        except ValueError:
            raise DevToolError(f"invalid value syntax at {path.name}:{line_number}") from None
        if len(parts) > 1:
            raise DevToolError(f"environment value must be one shell word at {path.name}:{line_number}")
        parsed = parts[0] if parts else ""
        values[key] = parsed
    return values


def _resolve_env_paths(values: dict[str, str], config_dir: Path) -> dict[str, str]:
    result = dict(values)
    key_path = result.get("GITHUB_APP_PRIVATE_KEY_FILE", "")
    key_path = key_path.replace("${DEPLOY_APPROVAL_CONFIG_DIR}", str(config_dir))
    key_path = key_path.replace("$DEPLOY_APPROVAL_CONFIG_DIR", str(config_dir))
    if key_path:
        result["GITHUB_APP_PRIVATE_KEY_FILE"] = os.path.expanduser(key_path)
    result["DEPLOY_APPROVAL_CONFIG_DIR"] = str(config_dir)
    return result


def _load_runtime_environment(
    *, require_dev: bool, require_machine: bool = False,
) -> dict[str, str]:
    config_dir = _config_dir_from_environment()
    file_values = _parse_snapshot_environment(config_dir / "env.json", config_dir)
    file_values.update(_parse_env_file(config_dir / "production.env"))
    file_values.update(_parse_env_file(config_dir / "dev.env"))
    file_values = _resolve_env_paths(file_values, config_dir)
    # Explicit shell values win over local env files.
    result = dict(file_values)
    result.update({key: value for key, value in os.environ.items()
                   if key in ENV_ALLOWLIST})
    result = _resolve_env_paths(result, config_dir)
    if require_dev:
        result["DEPLOY_APPROVAL_MODE"] = "dev"
        required = ["DEPLOY_APPROVAL_DEV_PR", "DEPLOY_APPROVAL_DEV_ACTOR"]
        if require_machine:
            required.append("DEPLOY_APPROVAL_DEV_MACHINE")
        missing = [key for key in required if not result.get(key, "").strip()]
        if missing:
            raise DevToolError(
                "dev scope is incomplete; set these keys in the shell or private dev.env: "
                + ", ".join(missing)
            )
        match = _DEV_PR_RE.fullmatch(result["DEPLOY_APPROVAL_DEV_PR"])
        if match is None:
            raise DevToolError("DEPLOY_APPROVAL_DEV_PR must be owner/repository#number")
        repo, pr_text = match.groups()
        if repo.casefold() not in {item.casefold() for item in OFFICIAL_REPOSITORIES}:
            raise DevToolError("local takeover is restricted to the two official repositories")
        if (result["DEPLOY_APPROVAL_DEV_ACTOR"].casefold()
                != TARGET_ACTOR.casefold()):
            raise DevToolError("DEPLOY_APPROVAL_DEV_ACTOR must be Haohao-end")
        result["WEBHOOK_ENABLED"] = "false"
        result["APP_HOST"] = "127.0.0.1"
        result["APP_PORT"] = "25011"
        result["DEPLOY_APPROVAL_DEV_PR"] = f"{repo}#{int(pr_text)}"
    return result


def _activate_environment(values: dict[str, str]) -> None:
    for key, value in values.items():
        os.environ[key] = value
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"


def _import_application():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from agents.deploy_approval.config import load_config
    return load_config()


def _runtime(config):
    from agents import github_app_auth
    from agents.deploy_approval.github_client import GitHubClient
    from agents.deploy_approval.github_state_proxy import GitHubStateProxy
    from agents.deploy_approval.policy import Policy
    from agents.deploy_approval.service import DeployController
    from agents.deploy_approval.feishu_machine_source import FeishuMachineSource

    auth = github_app_auth.create_github_app_auth()
    github = GitHubClient(config, token_provider=auth.get_installation_token)
    proxy = GitHubStateProxy(config, github, github_app_id=auth.app_id)
    policy = Policy(config)
    feishu = FeishuMachineSource(config)
    policy.set_feishu_machine_source(feishu)
    controller = DeployController(config, proxy, policy, github, agent_core_factory=None)
    return auth, github, proxy, policy, feishu, controller


async def _close_runtime(runtime) -> None:
    if not runtime:
        return
    auth, github, _proxy, _policy, feishu, controller = runtime
    for operation in (
        feishu.aclose,
        controller.aclose,
        github.http.aclose,
        auth.close,
    ):
        try:
            await operation()
        except Exception:
            pass


async def _live_feishu_sync(source) -> tuple[bool, str]:
    """Use the normal Feishu refresh path; OAuth rotation is allowed here."""
    try:
        synced = await asyncio.wait_for(source.sync(), timeout=45)
        return bool(synced), "current Wiki/device snapshot synchronized" if synced else "Wiki/device synchronization failed"
    except asyncio.TimeoutError:
        return False, "Feishu synchronization timed out"
    except Exception as exc:
        return False, f"Feishu synchronization failed ({type(exc).__name__})"


async def _cos_bucket_readiness(config) -> tuple[bool, str]:
    """Perform a read-only authenticated HEAD against the configured COS bucket."""
    if not all((config.cos_region, config.cos_bucket,
                config.cos_secret_id, config.cos_secret_key)):
        return False, "COS region, bucket, or credentials are missing"
    try:
        from qcloud_cos import CosConfig, CosS3Client

        client = CosS3Client(CosConfig(
            Region=config.cos_region,
            SecretId=config.cos_secret_id,
            SecretKey=config.cos_secret_key,
            Scheme="https",
            Token=None,
            VerifySSL=True,
        ))
        await asyncio.wait_for(
            asyncio.to_thread(client.head_bucket, Bucket=config.cos_bucket),
            timeout=12,
        )
        return True, "authenticated read-only bucket HEAD succeeded"
    except asyncio.TimeoutError:
        return False, "COS bucket HEAD timed out"
    except Exception as exc:
        status = None
        try:
            status = exc.get_status_code()
        except Exception:
            pass
        if status == 403:
            reason = "COS denied bucket access (HTTP 403)"
        elif status == 404:
            reason = "configured COS bucket was not found (HTTP 404)"
        elif isinstance(status, int) and status >= 500:
            reason = f"COS service returned HTTP {status}"
        else:
            reason = f"COS bucket access failed ({type(exc).__name__})"
        return False, reason


async def _review_components_for_snapshot(controller, repo: str, pr_number: int, pr: dict,
                                          comments: list[dict]) -> tuple[list[dict], str]:
    head = (pr.get("head") or {}).get("sha") if isinstance(pr, dict) else None
    if not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{40}", head):
        return [], "current PR HEAD is unavailable"
    reasons: list[str] = []
    evidence = await controller._review_evidence_from_comments(
        repo, pr_number, head, comments,
        recheck_latest_comments=True,
        require_exact_pr_context=True,
        failure_reason=reasons,
    )
    if (evidence is None or not evidence.run_binding_valid
            or evidence.test_results_block_deployment):
        return [], reasons[0] if reasons else "Review evidence is incomplete or untrusted"
    builds = controller._review_build_infos(repo, evidence)
    snapshot = await controller._build_component_snapshot(repo, pr_number, head, builds)
    components = snapshot or []
    if not components:
        return [], "trusted Review evidence has no deployable component snapshot"
    return components, "current trusted Review components"


def _local_policy_checks(config, config_dir: Path) -> list[tuple[str, bool, str]]:
    from agents.deploy_approval.config import _load_secrets_config
    from agents.deploy_approval.config import parse_test_reviewers_yaml
    from agents.deploy_approval.policy import parse_machines_yaml

    results: list[tuple[str, bool, str]] = []
    for name, path, parser in (
        ("policy core machines.yaml", config_dir / "policy-candidates/core/machines.yaml", parse_machines_yaml),
        ("policy core test_reviewers.yaml", config_dir / "policy-candidates/core/test_reviewers.yaml", parse_test_reviewers_yaml),
        ("policy driver machines.yaml", config_dir / "policy-candidates/driver/machines.yaml", parse_machines_yaml),
        ("policy driver test_reviewers.yaml", config_dir / "policy-candidates/driver/test_reviewers.yaml", parse_test_reviewers_yaml),
    ):
        try:
            if path.is_symlink() or not path.is_file():
                raise ValueError("missing or unsafe file")
            parser(path.read_bytes())
            results.append((name, True, "valid"))
        except Exception as exc:
            results.append((name, False, type(exc).__name__))
    try:
        _load_secrets_config(config.secrets_file)
        results.append(("secrets.yaml", True, "valid; values withheld"))
    except Exception as exc:
        results.append(("secrets.yaml", False, type(exc).__name__))
    return results


def _load_config_for_doctor(values: dict[str, str]):
    scoped = dict(values)
    scoped["DEPLOY_APPROVAL_MODE"] = "production"
    for key in DEV_SCOPE_KEYS[1:]:
        scoped.pop(key, None)
        os.environ.pop(key, None)
    _activate_environment(scoped)
    return _import_application()


async def _doctor() -> int:
    checks: list[tuple[str, bool, str]] = []
    checks.append((
        "Python",
        sys.version_info[:3] == (3, 12, 14),
        f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
    ))
    for module in (
        "fastapi", "uvicorn", "httpx", "pydantic", "yaml",
        "cryptography", "qcloud_cos",
    ):
        try:
            present = importlib.util.find_spec(module) is not None
        except (ImportError, ValueError):
            present = False
        checks.append((f"dependency {module}", present, "available" if present else "missing"))

    values = _load_runtime_environment(require_dev=False)
    config_dir = Path(values["DEPLOY_APPROVAL_CONFIG_DIR"])
    try:
        config = _load_config_for_doctor(values)
        checks.append(("production.env and Deploy Approval config", True, "parsed; secret values withheld"))
    except Exception as exc:
        config = None
        checks.append(("production.env and Deploy Approval config", False, type(exc).__name__))

    if config is not None:
        checks.extend(_local_policy_checks(config, config_dir))
        oauth_file = Path(config.feishu_oauth_file)
        try:
            if oauth_file.is_symlink() or not oauth_file.is_file():
                checks.append((
                    "Feishu OAuth credentials", False,
                    "private OAuth file missing; a separate local Feishu grant is required",
                ))
                source = None
            else:
                source = None
            if source is None and oauth_file.is_file() and not oauth_file.is_symlink():
                from agents.deploy_approval.feishu_machine_source import FeishuMachineSource
                source = FeishuMachineSource(config)
                state = source._read_oauth_state()
                expires = FeishuMachineSource._timestamp(state["access_expires_at"])
                access_fresh = expires > datetime.now(timezone.utc) + timedelta(minutes=3)
                checks.append((
                    "Feishu OAuth credentials", True,
                    "valid private file; access token " + ("usable" if access_fresh else "needs rotation"),
                ))
                await source.aclose()
        except Exception as exc:
            checks.append(("Feishu OAuth credentials", False, type(exc).__name__))

        cos_ready = bool(config.deploy_evidence_enabled and all((
            config.cos_region, config.cos_bucket, config.cos_secret_id, config.cos_secret_key,
        )))
        checks.append(("COS configuration", cos_ready, "credentials and bucket configured" if cos_ready else "incomplete"))

        runtime = None
        try:
            runtime = _runtime(config)
            auth, github, _proxy, policy, feishu, controller = runtime
            repos = await github.list_installation_repositories()
            authorized_repos = [
                repo for repo in OFFICIAL_REPOSITORIES
                if any(isinstance(item, str) and item.casefold() == repo.casefold()
                       for item in repos)
            ]
            for official_repo in OFFICIAL_REPOSITORIES:
                authorized = official_repo in authorized_repos
                checks.append((
                    f"GitHub App authorization {official_repo}", authorized,
                    "repository is installed" if authorized else "repository is not in the installation",
                ))
            if authorized_repos:
                config.active_repos = authorized_repos
                config.policy_active_repos = authorized_repos
                config.auth_valid = True
                feishu_ok, feishu_message = await _live_feishu_sync(feishu)
                checks.append(("Feishu read-only Wiki connectivity", feishu_ok, feishu_message))
                dev_scope = values.get("DEPLOY_APPROVAL_DEV_PR", "")
                pr_match = _DEV_PR_RE.fullmatch(dev_scope)
                machine_alias = values.get("DEPLOY_APPROVAL_DEV_MACHINE", "")
                if (pr_match and machine_alias
                        and pr_match.group(1).casefold()
                        in {item.casefold() for item in authorized_repos}):
                    repo_name = pr_match.group(1)
                    machine = policy.get_machine(machine_alias, repo=repo_name)
                    identity = policy.machine_identity(machine, repo_name) if machine else {}
                    if (machine is None or identity.get("confirmed") is not True
                            or identity.get("stale") is not False):
                        checks.append((
                            "Agent Core connectivity", False,
                            "selected machine is absent from current policy or Feishu identity is not confirmed",
                        ))
                    else:
                        try:
                            core = await controller._core_for_node(
                                machine.node_id, repo_name, timeout=8,
                                record_machine_health=False,
                            )
                            await core.aclose()
                            checks.append(("Agent Core connectivity", True, "authenticated GET /api/auth/verify succeeded"))
                        except Exception as exc:
                            checks.append(("Agent Core connectivity", False, type(exc).__name__))
                else:
                    checks.append((
                        "Agent Core connectivity", False,
                        "set an authorized DEPLOY_APPROVAL_DEV_PR and select a current compatible machine with dev.sh machines",
                    ))
        except Exception as exc:
            checks.append(("GitHub App installation authorization", False, type(exc).__name__))
            checks.append(("Feishu read-only Wiki connectivity", False, "GitHub/repository context unavailable"))
            checks.append(("Agent Core connectivity", False, "GitHub/repository context unavailable"))
        finally:
            await _close_runtime(runtime)

    failed = False
    for name, ok, detail in checks:
        print(f"{'OK' if ok else 'BLOCKED'}  {name}: {detail}")
        failed = failed or not ok
    return 1 if failed else 0


def _scope(config) -> tuple[str, int]:
    match = _DEV_PR_RE.fullmatch(str(getattr(config, "dev_pr", "")))
    if match is None:
        raise DevToolError("configured test PR is invalid")
    return match.group(1), int(match.group(2))


async def _machines() -> int:
    values = _load_runtime_environment(require_dev=True)
    # FeishuMachineSource serializes OAuth refreshes through its private
    # cross-process lock, so discovery can coexist with the local Controller.
    _activate_environment(values)
    config = _import_application()
    runtime = None
    try:
        runtime, repo, pr_number = await _prepare_read_context(config)
        _auth, github, _proxy, policy, feishu, controller = runtime
        try:
            await policy.refresh_if_due(repo, github)
        except Exception as exc:
            raise DevToolError(
                f"current repository policy could not be read ({type(exc).__name__})"
            ) from None
        policy_status = policy.repo_policy_status(repo)
        if (not isinstance(policy_status, dict)
                or policy_status.get("authorized") is not True
                or policy_status.get("machines_yaml_status") != "valid"):
            raise DevToolError("current repository machine policy is not valid and authorized")

        feishu_ok, feishu_reason = await _live_feishu_sync(feishu)
        pr = await github.get_pr(repo, pr_number)
        comments = await github.get_issue_comments(repo, pr_number)
        if not isinstance(pr, dict) or not isinstance(comments, list):
            raise DevToolError("current GitHub PR/Review snapshot is incomplete")
        components, review_reason = await _review_components_for_snapshot(
            controller, repo, pr_number, pr, comments,
        )
        groups = controller._get_machine_groups_for_components(components, repo)
        verified_groups = await controller._machine_groups_verify_endpoints(
            groups, repo, components, force_refresh=True,
        )
        groups_by_alias = {
            str(row.get("alias", "")): row for row in groups
            if isinstance(row, dict) and isinstance(row.get("alias"), str)
        }
        verified_by_alias = {
            str(row.get("alias", "")): row for row in verified_groups
            if isinstance(row, dict) and isinstance(row.get("alias"), str)
        }
        actor = str(config.dev_actor).casefold()
        requested = {
            item.get("component_id") for item in components
            if isinstance(item, dict) and isinstance(item.get("component_id"), str)
        }
        eligible: list[str] = []
        scope_candidates: list[str] = []
        rows = policy.get_machines(repo=repo)
        print(f"PR: {repo}#{pr_number}")
        print(f"Repository policy: {policy_status.get('status', 'valid')}")
        print(f"Feishu identity source: {'current' if feishu_ok else feishu_reason}")
        print(f"Review compatibility basis: {review_reason}")
        for machine in rows:
            alias = str(getattr(machine, "alias", "") or "")
            owners = list(getattr(machine, "owners", []) or [])
            identity = policy.machine_identity(machine, repo)
            addresses = identity.get("addresses", [])
            current_ips = sorted({
                item.get("ip") for item in addresses if isinstance(item, dict)
                and isinstance(item.get("ip"), str)
                and item.get("ip") and item.get("ambiguous") not in (True, "true")
            })
            group = groups_by_alias.get(alias, {})
            verified_group = verified_by_alias.get(alias, {})
            compatible_ids = set(group.get("compatible_component_ids", []))
            components_match = bool(requested) and requested.issubset(compatible_ids)
            owner_authorized = any(
                isinstance(owner, str) and owner.casefold() == actor for owner in owners
            )
            identity_ok = bool(
                feishu_ok and identity.get("confirmed") is True
                and identity.get("stale") is False and current_ips
                and group.get("identity_confirmed") is True
                and group.get("repo_authorized") is True
                and verified_group.get("repo_authorized") is True
                and verified_group.get("identity_confirmed") is True
            )
            endpoint_rows = verified_group.get("verified_endpoints", [])
            if not isinstance(endpoint_rows, list):
                endpoint_rows = []
            complete_endpoints = [
                item for item in endpoint_rows if isinstance(item, dict)
                and isinstance(item.get("ip"), str)
                and requested.issubset(set(item.get("component_ids", [])))
            ]
            approvable = bool(
                owner_authorized and identity_ok and components_match
                and complete_endpoints and verified_group.get("approval_available") is True
            )
            # The dev machine setting bounds the local writer to one currently
            # authorized, identity-confirmed machine compatible with this PR.
            # It does not grant deployment approval: each command still needs
            # fresh endpoint and Agent Core runtime verification in Controller.
            if owner_authorized and identity_ok and components_match:
                scope_candidates.append(alias)
            diagnostics = verified_group.get("endpoint_diagnostics", [])
            diagnostic_reasons = [
                str(item.get("reason")) for item in diagnostics
                if isinstance(item, dict) and item.get("reason")
            ] if isinstance(diagnostics, list) else []
            blocking_reasons = verified_group.get("blocking_reasons", [])
            if approvable:
                connection = "connected; complete runtime/component verification passed"
            elif not owner_authorized:
                connection = "not probed (current account is not a configured owner)"
            elif diagnostic_reasons:
                connection = "; ".join(dict.fromkeys(diagnostic_reasons))
            elif isinstance(blocking_reasons, (list, tuple)) and blocking_reasons:
                connection = ", ".join(str(item) for item in blocking_reasons)
            elif endpoint_rows:
                connection = "verified endpoint did not cover every current Review component"
            else:
                connection = "not verified (Review, Feishu identity, or repository authorization unavailable)"
            if approvable:
                eligible.append(alias)
            compatible_components = [
                "/".join(str(value) for value in (
                    item.get("target", "unknown"),
                    item.get("driver_path") or "core",
                    item.get("variant") or "default",
                ))
                for item in components
                if isinstance(item, dict)
                and item.get("component_id") in compatible_ids
            ]
            print(
                f"- alias={alias}; current_feishu_ip={','.join(current_ips) or 'unavailable'}; "
                f"verified_approvable_ip={','.join(item['ip'] for item in complete_endpoints) or 'none'}; "
                f"owner={','.join(str(item) for item in owners) or 'unconfigured'}; "
                f"components={','.join(compatible_components) or 'none'}; "
                f"platforms={','.join(str(item) for item in getattr(machine, 'platforms', []) or [])}; "
                f"connection={connection}; approvable={'yes' if approvable else 'no'}"
            )
        if len(eligible) == 1:
            _set_dev_machine(Path(config.config_dir), eligible[0])
            print(f"Selected the only current account-authorized compatible machine: {eligible[0]}")
            return 0
        if len(eligible) > 1:
            print("Multiple current eligible machines; choose one of these aliases in private dev.env:")
            for alias in eligible:
                print(f"- {alias}")
            return 0
        configured_alias = str(getattr(config, "dev_machine", "") or "")
        if configured_alias and configured_alias in scope_candidates:
            _set_dev_machine(Path(config.config_dir), configured_alias)
            print(
                "Retained the configured test-machine scope after current owner, identity, "
                "repository authorization, and Review-component checks."
            )
            print(
                "This is not deployment readiness; the Controller still requires a fresh "
                "successful endpoint and Agent Core runtime check for every approval."
            )
            return 0
        if len(scope_candidates) == 1:
            selected = scope_candidates[0]
            _set_dev_machine(Path(config.config_dir), selected)
            print(
                "Selected the only current owner-authorized, identity-confirmed machine "
                "compatible with the configured Review components for the isolated dev scope."
            )
            print(
                "This does not mark the machine approvable; each deployment still requires "
                "fresh endpoint and Agent Core runtime verification."
            )
            return 0
        if scope_candidates:
            print("Multiple current machines match the isolated dev scope; set one alias in private dev.env:")
            for alias in scope_candidates:
                print(f"- {alias}")
            return 1
        print("No current account-authorized machine passed current identity, endpoint, and runtime-component verification.")
        return 1
    finally:
        await _close_runtime(runtime)


def _test_only_pr(pr: dict) -> bool:
    labels = pr.get("labels") if isinstance(pr, dict) else None
    label_match = any(
        isinstance(item, dict) and isinstance(item.get("name"), str)
        and _TEST_ONLY.search(item["name"])
        for item in (labels if isinstance(labels, list) else [])
    )
    text = " ".join(str(pr.get(key, "") or "") for key in ("title", "body"))
    return label_match or bool(_TEST_ONLY.search(text))


def _review_comment_fingerprint(comments: list[dict], config) -> str:
    trusted_id = str(getattr(config, "review_comment_author_id", ""))
    trusted_login = str(getattr(config, "review_comment_author_login", ""))
    rows = []
    for item in comments:
        if not isinstance(item, dict):
            continue
        user = item.get("user") if isinstance(item.get("user"), dict) else {}
        if (str(user.get("id", "")) != trusted_id
                or user.get("login") != trusted_login):
            continue
        rows.append({
            "id": item.get("id"), "body": str(item.get("body", "") or ""),
            "created_at": item.get("created_at"), "updated_at": item.get("updated_at"),
        })
    encoded = json.dumps(rows, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


async def _prepare_read_context(config):
    runtime = _runtime(config)
    auth, github, proxy, policy, feishu, controller = runtime
    repo, pr_number = _scope(config)
    if (repo.casefold() not in {item.casefold() for item in OFFICIAL_REPOSITORIES}
            or repo.casefold() not in {item.casefold() for item in config.github_repos}):
        raise DevToolError("configured test PR repository is outside the official repository allowlist")
    installed_repos = await github.list_installation_repositories()
    if not any(isinstance(item, str) and item.casefold() == repo.casefold() for item in installed_repos):
        raise DevToolError("GitHub App installation is not authorized for the configured test repository")
    test_pr = await github.get_pr(repo, pr_number)
    author = test_pr.get("user") if isinstance(test_pr, dict) else None
    author_login = author.get("login") if isinstance(author, dict) else None
    author_id = author.get("id") if isinstance(author, dict) else None
    if (not _test_only_pr(test_pr)
            or test_pr.get("state") != "open"
            or test_pr.get("merged") is not False
            or test_pr.get("draft") is True
            or not isinstance(author_login, str)
            or author_login.casefold() != str(config.dev_actor).casefold()
            or isinstance(author_id, bool)
            or not isinstance(author_id, int)
            or author_id <= 0):
        raise DevToolError(
            "configured PR must be open, unmerged, TEST ONLY, and authored by the configured test account"
        )
    config.dev_actor_id = str(author_id)
    config.active_repos = [repo]
    config.auth_valid = True
    config.policy_active_repos = [
        official for official in OFFICIAL_REPOSITORIES
        if any(isinstance(item, str) and item.casefold() == official.casefold()
               for item in installed_repos)
    ]
    return runtime, repo, pr_number


async def _business_preflight(runtime, config, repo: str) -> dict[str, tuple[bool, str]]:
    _auth, github, _proxy, policy, feishu, controller = runtime
    result: dict[str, tuple[bool, str]] = {}
    try:
        await policy.refresh_if_due(repo, github)
    except Exception as exc:
        result["repository policy refresh"] = (False, f"refresh failed ({type(exc).__name__})")
    feishu_ok, feishu_reason = await _live_feishu_sync(feishu)
    result["Feishu"] = (feishu_ok, feishu_reason)
    policy_status = policy.repo_policy_status(repo)
    machine_policy_ok = bool(
        isinstance(policy_status, dict)
        and policy_status.get("authorized") is True
        and policy_status.get("machines_yaml_status") == "valid"
    )
    reviewer_policy_ok = bool(
        isinstance(policy_status, dict)
        and policy_status.get("authorized") is True
        and policy_status.get("test_reviewers_yaml_status") == "valid"
    )
    result["machine authorization policy"] = (
        machine_policy_ok,
        str(policy_status.get("blocking_reason") or policy_status.get("status") or "policy unavailable"),
    )
    result["acceptance reviewer policy"] = (
        reviewer_policy_ok,
        str(policy_status.get("status") or "reviewer policy unavailable"),
    )
    config_match = _DEV_PR_RE.fullmatch(str(getattr(config, "dev_pr", "")))
    try:
        pr_number = int(config_match.group(2)) if config_match else 0
        pr = await github.get_pr(repo, pr_number)
        comments = await github.get_issue_comments(repo, pr_number)
        components, review_reason = await _review_components_for_snapshot(
            controller, repo, pr_number, pr, comments,
        ) if pr_number and isinstance(comments, list) else ([], "current Review context unavailable")
    except Exception as exc:
        components, review_reason = [], f"current Review context unavailable ({type(exc).__name__})"
    machine = policy.get_machine(config.dev_machine, repo=repo) if config.dev_machine else None
    candidate_rows = [machine] if machine is not None else policy.get_machines(repo=repo)
    actor = str(getattr(config, "dev_actor", TARGET_ACTOR)).casefold()
    owner_candidates = [row for row in candidate_rows if row is not None and any(
        isinstance(owner, str) and owner.casefold() == actor
        for owner in (getattr(row, "owners", []) or [])
    )]
    core_ok = False
    core_reason = review_reason
    if feishu_ok and machine_policy_ok and components and owner_candidates:
        try:
            groups = controller._get_machine_groups_for_components(components, repo)
            verified = await controller._machine_groups_verify_endpoints(
                groups, repo, components, force_refresh=True,
            )
            requested = {
                item.get("component_id") for item in components
                if isinstance(item, dict) and isinstance(item.get("component_id"), str)
            }
            allowed_aliases = {str(getattr(row, "alias", "")) for row in owner_candidates}
            for group in verified:
                if not isinstance(group, dict) or group.get("alias") not in allowed_aliases:
                    continue
                if (group.get("repo_authorized") is not True
                        or group.get("identity_confirmed") is not True):
                    continue
                endpoints = group.get("verified_endpoints", [])
                if any(isinstance(endpoint, dict) and isinstance(endpoint.get("ip"), str)
                       and requested.issubset(set(endpoint.get("component_ids", [])))
                       for endpoint in endpoints if isinstance(endpoints, list)):
                    core_ok = True
                    core_reason = "a currently authorized machine endpoint passed production runtime/component verification"
                    break
                diagnostics = group.get("endpoint_diagnostics", [])
                if isinstance(diagnostics, list):
                    core_reason = "; ".join(dict.fromkeys(
                        str(row.get("reason")) for row in diagnostics
                        if isinstance(row, dict) and row.get("reason")
                    )) or core_reason
            if not core_ok and not core_reason:
                core_reason = "no configured-owner machine endpoint passed full runtime/component verification"
        except Exception as exc:
            core_reason = f"full Agent Core runtime verification failed ({type(exc).__name__})"
    elif not feishu_ok:
        core_reason = "current Feishu device snapshot is unavailable"
    elif not machine_policy_ok:
        core_reason = "current repository machine authorization is unavailable"
    elif not components:
        core_reason = review_reason
    elif not owner_candidates:
        core_reason = "no machine is authorized for the configured development actor"
    result["Agent Core runtime/component compatibility"] = (core_ok, core_reason)
    cos_ok = bool(config.deploy_evidence_enabled and all((
        config.cos_region, config.cos_bucket,
        config.cos_secret_id, config.cos_secret_key,
    )))
    result["evidence storage configuration"] = (
        cos_ok,
        "evidence storage configuration is complete" if cos_ok else "incomplete",
    )
    cos_access_ok, cos_access_reason = await _cos_bucket_readiness(config)
    result["COS bucket access"] = (cos_access_ok, cos_access_reason)
    return result


async def _diagnose_or_verify(*, verify: bool) -> int:
    values = _load_runtime_environment(require_dev=False)
    scope = values.get("DEPLOY_APPROVAL_DEV_PR", "")
    match = _DEV_PR_RE.fullmatch(scope)
    if match is None:
        raise DevToolError(
            "set an explicit DEPLOY_APPROVAL_DEV_PR before diagnose or verify; no PR is assumed"
        )
    if match.group(1).casefold() not in {item.casefold() for item in OFFICIAL_REPOSITORIES}:
        raise DevToolError("diagnose/verify is limited to the two official repositories")
    actor = values.get("DEPLOY_APPROVAL_DEV_ACTOR", TARGET_ACTOR)
    if actor.casefold() != TARGET_ACTOR.casefold():
        raise DevToolError("the development actor must be Haohao-end")
    values["DEPLOY_APPROVAL_DEV_ACTOR"] = TARGET_ACTOR
    values["DEPLOY_APPROVAL_DEV_MACHINE"] = values.get("DEPLOY_APPROVAL_DEV_MACHINE", "")
    values["DEPLOY_APPROVAL_DEV_EVIDENCE_URL"] = values.get(
        "DEPLOY_APPROVAL_DEV_EVIDENCE_URL", "",
    )
    config = _load_config_for_doctor(values)
    config.deploy_approval_mode = "dev"
    config.dev_pr = scope
    config.dev_machine = values["DEPLOY_APPROVAL_DEV_MACHINE"]
    config.dev_actor = TARGET_ACTOR
    config.dev_evidence_url = values["DEPLOY_APPROVAL_DEV_EVIDENCE_URL"]
    config.webhook_enabled = False
    config.host = "127.0.0.1"
    config.port = 25011
    runtime = None
    try:
        runtime, repo, pr_number = await _prepare_read_context(config)
        _auth, github, proxy, policy, feishu, controller = runtime
        business_preflight = await _business_preflight(runtime, config, repo)
        pr_before = await github.get_pr(repo, pr_number)
        comments_before = await github.get_issue_comments(repo, pr_number)
        if not isinstance(pr_before, dict) or not isinstance(comments_before, list):
            raise DevToolError("GitHub did not return a complete PR/comment snapshot")
        head = (pr_before.get("head") or {}).get("sha")
        if not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{40}", head):
            raise DevToolError("current PR HEAD is unavailable")
        state = await proxy.read_hidden_state(repo, pr_number)
        state_fingerprint_before = hashlib.sha256(json.dumps(
            state, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            default=str,
        ).encode("utf-8")).hexdigest()
        review_fingerprint_before = _review_comment_fingerprint(comments_before, config)
        reason: list[str] = []
        review_evidence = await controller._review_evidence_from_comments(
            repo, pr_number, head, comments_before,
            recheck_latest_comments=True,
            require_exact_pr_context=True,
            failure_reason=reason,
        )
        evidence_ok = bool(
            review_evidence is not None
            and getattr(review_evidence, "run_binding_valid", False)
            and not getattr(review_evidence, "test_results_block_deployment", True)
        )
        build_infos = (
            controller._review_build_infos(repo, review_evidence)
            if review_evidence is not None else []
        )
        builds_ok = bool(build_infos) and all(
            item.success and item.deployable for item in build_infos
        )
        if not build_infos:
            build_summary = "no current Build Result rows"
        else:
            build_summary = "; ".join(
                f"{str(item.target or 'unknown')}: success={'yes' if item.success else 'no'}, "
                f"deployable={'yes' if item.deployable else 'no'}"
                for item in build_infos
            )
        test_only = _test_only_pr(pr_before)
        stage = str(state.get("status", "uninitialized")) if isinstance(state, dict) else "uninitialized"
        blockers: list[str] = []
        if not test_only:
            blockers.append("PR lacks a TEST ONLY title, body, or label")
        if pr_before.get("state") != "open" or pr_before.get("merged") is not False:
            blockers.append("PR is not open and unmerged")
        if not evidence_ok:
            blockers.append(reason[0] if reason else "Review evidence is incomplete or untrusted")
        if not builds_ok:
            blockers.append("current Review Run has no complete deployable Build Result")
        if isinstance(state, dict) and state.get("head_sha") not in (None, head):
            blockers.append("persisted lifecycle HEAD differs from the live PR HEAD")
        # These are read-only dependency diagnostics. In particular, a
        # missing public attachment origin is not a Review/command blocker.
        if not verify:
            for name, (ok, dependency_reason) in business_preflight.items():
                print(f"Dependency {name}: {'ready' if ok else dependency_reason}")

        pr_after = await github.get_pr(repo, pr_number)
        comments_after = await github.get_issue_comments(repo, pr_number)
        state_after = await proxy.read_hidden_state(repo, pr_number)
        state_fingerprint_after = hashlib.sha256(json.dumps(
            state_after, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            default=str,
        ).encode("utf-8")).hexdigest()
        head_after = (pr_after.get("head") or {}).get("sha") if isinstance(pr_after, dict) else None
        review_fingerprint_after = (
            _review_comment_fingerprint(comments_after, config)
            if isinstance(comments_after, list) else ""
        )
        lifecycle_preserved = state_fingerprint_after == state_fingerprint_before
        review_snapshot_preserved = (
            head_after == head
            and review_fingerprint_after == review_fingerprint_before
        )
        if not review_snapshot_preserved:
            blockers.append("PR HEAD or trusted Review comments changed during read-only verification")
        dependencies_ready = all(ok for ok, _detail in business_preflight.values())
        review_validation_ok = bool(
            test_only and pr_before.get("state") == "open"
            and pr_before.get("merged") is False and evidence_ok and builds_ok
            and head_after == head
            and review_fingerprint_after == review_fingerprint_before
        )
        final_state = state_after if isinstance(state_after, dict) else {}
        final_head = head_after if isinstance(head_after, str) else ""
        deployments = final_state.get("deployments", [])
        components = final_state.get("components", [])
        deployed_evidence = bool(
            final_state.get("head_sha") == final_head
            and final_state.get("status") == "succeeded"
            and controller._all_required_components_deployed(final_state, repo)
        )
        component_images = {
            component.get("component_id"): component.get("image_ref")
            for component in components if isinstance(component, dict)
            and isinstance(component.get("component_id"), str)
            and isinstance(component.get("image_ref"), str)
        } if isinstance(components, list) else {}
        deployed_component_ids = {
            component_id for deployment in deployments
            if isinstance(deployment, dict) and deployment.get("phase") == "deployed"
            for component_id in deployment.get("component_ids", [])
            if isinstance(component_id, str)
        } if isinstance(deployments, list) else set()
        image_checks: set[str] = set()
        attempts = final_state.get("approve_attempts", [])
        for attempt in attempts if isinstance(attempts, list) else []:
            if not isinstance(attempt, dict) or attempt.get("outcome") != "deployed":
                continue
            for health in attempt.get("health", []):
                if not isinstance(health, dict) or health.get("verified") is not True:
                    continue
                component_id = health.get("component_id")
                expected_image = component_images.get(component_id)
                driver_match = (
                    health.get("target_image") == expected_image
                    and health.get("running_image") == expected_image
                    and health.get("status") == "running"
                )
                core_match = (
                    health.get("target_tag") == expected_image
                    and health.get("current_tag") == expected_image
                )
                if (isinstance(component_id, str) and expected_image
                        and (driver_match or core_match)):
                    image_checks.add(component_id)
        image_consistency = bool(
            deployed_evidence and deployed_component_ids
            and deployed_component_ids.issubset(image_checks)
        )
        cos_metadata = final_state.get("cos", {})
        attachment_evidence = bool(
            deployed_evidence and final_state.get("test_result") == "pass"
            and isinstance(cos_metadata, dict)
            and controller._valid_cos_metadata(
                repo, pr_number, final_head, cos_metadata,
            )
        )
        acceptance = final_state.get("acceptance_request")
        acceptance_comment = None
        if (isinstance(acceptance, dict)
                and acceptance.get("status") == "completed"
                and acceptance.get("result") == "pass"
                and acceptance.get("head_sha") == final_head
                and acceptance.get("round_id") == final_state.get("round_id")
                and final_state.get("status") == "succeeded"
                and final_state.get("test_result") == "pass"):
            acceptance_comment = next((comment for comment in comments_after
                                       if isinstance(comment, dict)
                                       and comment.get("id") == acceptance.get("acceptance_comment_id")), None)
        try:
            acceptance_evidence = bool(
                deployed_evidence and attachment_evidence
                and image_consistency and isinstance(final_state.get("command"), dict)
                and acceptance_comment is not None
                and await controller._restart_record_test_comment_is_current(
                    repo, final_state, acceptance_comment, consumed=True,
                )
            )
        except Exception:
            acceptance_evidence = False
        full_acceptance = bool(
            review_validation_ok and dependencies_ready and not blockers
            and deployed_evidence and image_consistency
            and attachment_evidence and acceptance_evidence
        )
        preflight_ready = review_validation_ok and dependencies_ready and not blockers
        final_stage = (
            str(state_after.get("status", "uninitialized"))
            if isinstance(state_after, dict) else "uninitialized"
        )
        if verify:
            print(f"PR: {repo}#{pr_number}")
            print(f"HEAD preserved: {'yes' if head_after == head else 'no'}")
            print(f"Review comments preserved: {'yes' if review_fingerprint_after == review_fingerprint_before else 'no'}")
            print(f"Lifecycle snapshot stable: {'yes' if lifecycle_preserved else 'no'}")
            if not lifecycle_preserved:
                print("Lifecycle snapshot advanced or changed during read-only verification; verify wrote no state (the Watcher may progress concurrently).")
            print("Review command sent: no")
            print("Watcher reconciliation: not invoked; the single Watcher remains the only business writer")
            print(f"TEST ONLY marker: {'yes' if test_only else 'no'}")
            print(f"Review validation: {'PASS' if review_validation_ok else 'BLOCKED'}; evidence={'valid' if evidence_ok else (reason[0] if reason else 'blocked')}; builds={'deployable' if builds_ok else 'blocked'} ({build_summary})")
            for name, (ok, dependency_reason) in business_preflight.items():
                print(f"{name}: {'ready' if ok else dependency_reason}")
            print(f"Dependency readiness: {'PASS' if dependencies_ready else 'BLOCKED'}")
            print(f"Actual deployment evidence: {'PASS' if deployed_evidence else 'BLOCKED'}")
            print(f"Image consistency evidence: {'PASS' if image_consistency else 'BLOCKED'}")
            print(f"Attachment evidence: {'PASS' if attachment_evidence else 'BLOCKED'}")
            print(f"Acceptance evidence: {'PASS' if acceptance_evidence else 'BLOCKED'}")
            print(f"Complete business acceptance: {'PASS' if full_acceptance else 'BLOCKED'}")
            if not full_acceptance and preflight_ready:
                print("Preflight result: READY_FOR_LIVE_ACCEPTANCE")
            print(f"Lifecycle stage: {stage} (read-only final snapshot: {final_stage})")
            if blockers:
                print("Blocking reasons:")
                for blocker in blockers:
                    print(f"- {blocker}")
            print("Call path: read-only GitHub PR/comments + GitHubStateProxy.read_hidden_state + DeployController._review_evidence_from_comments")
        else:
            print(f"PR: {repo}#{pr_number}")
            print(f"Stage: {stage}")
            print(f"Live HEAD: {head}")
            print(f"TEST ONLY marker: {'present' if test_only else 'missing'}")
            print(f"Review evidence: {'valid for current HEAD' if evidence_ok else (reason[0] if reason else 'incomplete or untrusted')}")
            print(f"Build Results: {'deployable' if builds_ok else 'blocked'} ({build_summary})")
            for name, (ok, dependency_reason) in business_preflight.items():
                print(f"{name}: {'ready' if ok else dependency_reason}")
            print(f"Review YAML: {policy.repo_policy_status(repo)}")
            machine = policy.get_machine(config.dev_machine, repo=repo)
            if machine is None:
                print("Test machine: not authorized by current repository policy")
            else:
                identity = policy.machine_identity(machine, repo)
                print(f"Test machine identity: {identity.get('status')} ({identity.get('reason') or 'current identity verified'})")
            if blockers:
                print("Blocking reasons:")
                for blocker in blockers:
                    print(f"- {blocker}")
            elif stage == "reviewing":
                print("Blocking reason: evidence is valid; current lifecycle still needs the normal Watcher reconcile pass")
            print("Business writer path: GitHubCommandWatcher._poll_once -> _drain_priority_prs -> _process_scheduled_pr -> _process_pr -> DeployController.reconcile_pr")
            print("Diagnostic path: GitHub PR/comments + GitHubStateProxy.read_hidden_state + DeployController._review_evidence_from_comments (read-only)")

        return 0 if (not verify or full_acceptance or preflight_ready) else 1
    finally:
        await _close_runtime(runtime)


def _open_private_directory(path: Path, *, create: bool = False) -> int:
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        before = path.lstat()
        if (not stat.S_ISDIR(before.st_mode) or before.st_uid != os.getuid()
                or before.st_mode & 0o077):
            raise DevToolError(f"private config directory is unsafe: {path}")
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        after = os.fstat(fd)
        if (not stat.S_ISDIR(after.st_mode) or after.st_uid != os.getuid()
                or after.st_mode & 0o077):
            os.close(fd)
            raise DevToolError(f"private config directory is unsafe: {path}")
        return fd
    except DevToolError:
        raise
    except OSError:
        raise DevToolError(f"private config directory is unavailable: {path}") from None


def _read_private_json(path: Path) -> dict[str, Any] | None:
    directory_fd = _open_private_directory(path.parent)
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path.name, flags, dir_fd=directory_fd)
        except OSError:
            return None
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077):
                return None
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                fd = -1
                value = json.load(handle)
            return value if isinstance(value, dict) else None
        finally:
            if fd >= 0:
                os.close(fd)
    finally:
        os.close(directory_fd)


def _write_private_json(path: Path, value: dict[str, Any]) -> None:
    directory_fd = _open_private_directory(path.parent, create=True)
    temporary = f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(temporary, flags, 0o600, dir_fd=directory_fd)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(
            temporary, path.name,
            src_dir_fd=directory_fd, dst_dir_fd=directory_fd,
        )
        os.fsync(directory_fd)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
        os.close(directory_fd)


def _set_dev_machine(config_dir: Path, alias: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", alias):
        raise DevToolError("selected machine alias is invalid")
    path = config_dir / "dev.env"
    if path.exists() and (path.is_symlink() or not path.is_file()):
        raise DevToolError("dev.env must be a regular private file")
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    output = []
    replaced = False
    assignment = re.compile(r"^(?:export\s+)?DEPLOY_APPROVAL_DEV_MACHINE\s*=")
    for line in lines:
        if assignment.match(line.strip()):
            if not replaced:
                output.append(f"DEPLOY_APPROVAL_DEV_MACHINE={shlex.quote(alias)}")
                replaced = True
        else:
            output.append(line)
    if not replaced:
        output.append(f"DEPLOY_APPROVAL_DEV_MACHINE={shlex.quote(alias)}")
    directory_fd = _open_private_directory(config_dir)
    temporary = f".dev.env.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(temporary, flags, 0o600, dir_fd=directory_fd)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("\n".join(output) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path.name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        os.fsync(directory_fd)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
        os.close(directory_fd)


def _open_private_log(path: Path) -> int:
    directory_fd = _open_private_directory(path.parent, create=True)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path.name, flags, 0o600, dir_fd=directory_fd)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077):
            os.close(fd)
            raise DevToolError("local Controller log is not a private regular file")
        return fd
    finally:
        os.close(directory_fd)


def _local_controller_active() -> bool:
    try:
        result = subprocess.run(
            ["ps", "-axo", "uid=,command="],
            capture_output=True, text=True, encoding="utf-8", errors="surrogateescape", timeout=5, check=False,
        )
        for line in result.stdout.splitlines():
            fields = line.strip().split(maxsplit=1)
            if len(fields) != 2 or not fields[0].isdigit() or int(fields[0]) != os.getuid():
                continue
            if _is_server_module(fields[1]):
                return True
    except (OSError, subprocess.TimeoutExpired):
        return True
    return False


def _is_server_module(command: str) -> bool:
    try:
        argv = shlex.split(command)
    except ValueError:
        return False
    return any(
        argv[index] == "-m" and index + 1 < len(argv)
        and argv[index + 1] == "agents.deploy_approval.server"
        for index in range(len(argv))
    )


def _probe_process(pid: int) -> dict[str, Any]:
    """Read one PID's identity in a single ps call and never signal it.

    Returning every field from one invocation matters: the previous split probes
    (lstart, command, uid) could observe different states while a process was
    exiting and misreport that race as an identity change.
    """
    if pid <= 1:
        return {"state": "absent"}
    try:
        result = subprocess.run(
            ["ps", "-p", str(pid), "-o", "uid=", "-o", "stat=",
             "-o", "lstart=", "-o", "command="],
            capture_output=True, text=True, encoding="utf-8", errors="surrogateescape", timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {"state": "unknown"}
    if result.returncode == 1 and not result.stdout.strip() and not result.stderr.strip():
        return {"state": "absent"}
    if result.returncode != 0 or not result.stdout.strip():
        return {"state": "unknown"}
    # uid, stat, five lstart tokens ("Mon Nov 30 03:45:42 2026"), then command.
    fields = result.stdout.strip().split(None, 7)
    if len(fields) < 8 or not fields[0].isdigit():
        return {"state": "unknown"}
    uid = int(fields[0])
    stat_flag = fields[1]
    lstart = " ".join(fields[2:7])
    command = fields[7]
    # An exiting process is reported as an unreaped <defunct> record: kill(pid, 0)
    # still succeeds, but it can never run again, so it is treated as stopped.
    if stat_flag.startswith("Z"):
        return {"state": "zombie", "uid": uid}
    return {
        "state": "alive",
        "uid": uid,
        "lstart": lstart,
        "is_controller": _is_server_module(command),
    }


def _pid_state(pid: int) -> str:
    """Return alive/zombie/absent/unknown without signaling a process."""
    return _probe_process(pid)["state"]


def _recorded_identity_state(pid: int, expected_lstart: str) -> str:
    """Classify a receipt PID as ours/absent/reused/unknown without signaling."""
    probe = _probe_process(pid)
    if probe["state"] in {"absent", "zombie"}:
        return "absent"
    if probe["state"] == "unknown":
        return "unknown"
    if (probe["uid"] == os.getuid() and probe["is_controller"]
            and probe["lstart"] == expected_lstart):
        return "ours"
    return "reused"


def _port_listener_pids() -> set[int] | None:
    """Read the local Controller port owner; None means it could not be verified."""
    try:
        result = subprocess.run(
            ["lsof", "-nP", "-t", "-iTCP:25011", "-sTCP:LISTEN"],
            capture_output=True, text=True, encoding="utf-8", errors="surrogateescape", timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode == 1 and not result.stdout.strip() and not result.stderr.strip():
        return set()
    if result.returncode != 0:
        return None
    try:
        return {int(line) for line in result.stdout.splitlines() if line.strip()}
    except ValueError:
        return None


def _verified_local_controller_listener() -> dict[str, Any] | None:
    """Identify a Controller on this port only when its user, module, and cwd match."""
    listeners = _port_listener_pids()
    if listeners is None or len(listeners) != 1:
        return None
    pid = next(iter(listeners))
    probe = _probe_process(pid)
    if (probe["state"] != "alive" or probe["uid"] != os.getuid()
            or not probe["is_controller"]):
        return None
    try:
        result = subprocess.run(
            ["lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn"],
            capture_output=True, text=True, encoding="utf-8", errors="surrogateescape", timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    cwd = next((line[1:] for line in result.stdout.splitlines()
                if line.startswith("n") and len(line) > 1), "")
    if not cwd or Path(cwd).resolve() != ROOT.resolve():
        return None
    return {"pid": pid, "process_started_at": probe["lstart"]}


def _adopt_local_controller(
    config_dir: Path, target: str, identity: dict[str, Any],
) -> dict[str, Any]:
    state = {
        "pid": identity["pid"],
        "target": target,
        "process_started_at": identity["process_started_at"],
    }
    _write_private_json(_process_state_path(config_dir), state)
    return state


def _process_state_path(config_dir: Path) -> Path:
    return config_dir / "dev-controller-process.json"


def _read_process_state(config_dir: Path) -> dict[str, Any] | None:
    try:
        return _read_private_json(_process_state_path(config_dir))
    except Exception:
        return None


def _process_matches(pid: int, expected_lstart: str | None = None) -> bool:
    if not isinstance(expected_lstart, str) or not expected_lstart:
        return False
    return _recorded_identity_state(pid, expected_lstart) == "ours"


def _start(values: dict[str, str]) -> int:
    _activate_environment(values)
    config = _import_application()
    target = config.dev_pr
    config_dir = Path(config.config_dir)
    if config.deploy_approval_mode != "dev":
        raise DevToolError("DEPLOY_APPROVAL_MODE is not dev")
    state_path = _process_state_path(config_dir)
    state = _read_process_state(config_dir)
    if isinstance(state, dict):
        try:
            recorded_pid = int(state.get("pid", 0))
        except (TypeError, ValueError):
            recorded_pid = 0
        expected_start = state.get("process_started_at")
        if recorded_pid <= 1 or not isinstance(expected_start, str) or not expected_start:
            active = _verified_local_controller_listener()
            if active is not None:
                _adopt_local_controller(config_dir, target, active)
                print(f"Local dev Controller receipt recovered (pid {active['pid']}).")
                return 0
            raise DevToolError("local process receipt is invalid; refusing to replace it")
        if (recorded_pid > 1
                and _process_matches(recorded_pid, expected_start)):
            print(f"Local dev Controller is already running (pid {recorded_pid}).")
            return 0
        active = _verified_local_controller_listener()
        if active is not None:
            _adopt_local_controller(config_dir, target, active)
            print(f"Local dev Controller receipt recovered (pid {active['pid']}).")
            return 0
        recorded_state = _recorded_identity_state(recorded_pid, expected_start)
        if recorded_state == "absent":
            state_path.unlink(missing_ok=True)
            print("Removed stale local Controller process receipt.")
        elif recorded_state == "unknown":
            raise DevToolError("could not verify the recorded local process; refusing to replace it")
        else:
            # recorded_state == "reused": our Controller is gone and the PID now
            # belongs to an unrelated process we must never signal or replace.
            if _local_controller_active():
                raise DevToolError(
                    "the recorded Controller exited, but another Controller has an unverified identity"
                )
            listeners = _port_listener_pids()
            if listeners is None:
                raise DevToolError("could not verify whether local port 25011 is available")
            if listeners:
                raise DevToolError(
                    "the recorded Controller exited, but local port 25011 is occupied by an unverified process"
                )
            state_path.unlink(missing_ok=True)
            print("Removed stale local Controller process receipt (PID was reused).")
    elif state_path.exists():
        active = _verified_local_controller_listener()
        if active is None:
            raise DevToolError("local process receipt is unsafe or invalid; refusing to replace it")
        _adopt_local_controller(config_dir, target, active)
        print(f"Local dev Controller receipt recovered (pid {active['pid']}).")
        return 0

    active = _verified_local_controller_listener()
    if active is not None:
        _adopt_local_controller(config_dir, target, active)
        print(f"Local dev Controller receipt recovered (pid {active['pid']}).")
        return 0
    if _local_controller_active():
        raise DevToolError("a local Deploy Approval Controller is running but its identity cannot be verified")
    listeners = _port_listener_pids()
    if listeners is None:
        raise DevToolError("could not verify whether local port 25011 is available")
    if listeners:
        raise DevToolError(
            "local port 25011 is occupied by an unverified process; no process was signaled"
        )

    env = os.environ.copy()
    env.update(values)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    log_path = config_dir / "dev-controller.log"
    log_fd = _open_private_log(log_path)
    with os.fdopen(log_fd, "ab", buffering=0) as log_handle:
        process = subprocess.Popen(
            [sys.executable, "-m", "agents.deploy_approval.server"],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )
    try:
        time.sleep(0.5)
        if process.poll() is not None:
            raise DevToolError("local Python Controller exited during startup; inspect dev-controller.log")
        result = subprocess.run(
            ["ps", "-p", str(process.pid), "-o", "lstart="],
            capture_output=True, text=True, encoding="utf-8", errors="surrogateescape", timeout=5, check=False,
        )
        started = result.stdout.strip()
        if result.returncode != 0 or not started:
            raise DevToolError("could not record the local Controller process start time")
        _write_private_json(state_path, {
            "pid": process.pid, "target": target, "process_started_at": started,
        })
        # The server binds 25011 a few seconds after exec (Feishu/policy init runs
        # first) and only then evaluates business readiness. Confirm this exact
        # PID owns the port so reload does not report success against a still-
        # closing old listener; Agent Core 401/timeout must not affect binding.
        listen_deadline = time.monotonic() + 30
        while time.monotonic() < listen_deadline:
            if process.poll() is not None:
                state_path.unlink(missing_ok=True)
                raise DevToolError("local Python Controller exited during startup; inspect dev-controller.log")
            listeners = _port_listener_pids()
            if listeners == {process.pid}:
                break
            if listeners:
                state_path.unlink(missing_ok=True)
                raise DevToolError(
                    "local port 25011 was taken by an unverified process during startup"
                )
            time.sleep(0.2)
        else:
            state_path.unlink(missing_ok=True)
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
            raise DevToolError(
                "local Python Controller did not listen on 127.0.0.1:25011 during startup; inspect dev-controller.log"
            )
    except BaseException:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
        raise
    print(f"Local dev Controller started on 127.0.0.1:25011 (pid {process.pid}).")
    print("Run `dev.sh readyz` to check live business readiness; logs remain in the private config directory.")
    return 0


def _stop(config_dir: Path) -> int:
    state_path = _process_state_path(config_dir)
    state = _read_process_state(config_dir)
    if not isinstance(state, dict):
        active = _verified_local_controller_listener()
        if active is not None:
            state = _adopt_local_controller(config_dir, "", active)
        elif state_path.exists():
            raise DevToolError("local process receipt is unsafe or invalid; refusing to replace it")
        else:
            if _local_controller_active():
                raise DevToolError(
                    "an unrecorded local Deploy Approval Controller is running; refusing to signal it"
                )
            listeners = _port_listener_pids()
            if listeners is None:
                raise DevToolError("could not verify whether local port 25011 is in use")
            if listeners:
                raise DevToolError(
                    "local port 25011 is occupied by an unverified process; no process was signaled"
                )
            print("Local dev Controller is not running.")
            return 0
    try:
        pid = int(state.get("pid", 0))
    except (TypeError, ValueError):
        raise DevToolError("local process receipt is invalid") from None
    expected_start = state.get("process_started_at")
    if pid <= 1 or not isinstance(expected_start, str) or not expected_start:
        raise DevToolError("local process receipt is invalid")
    if not _process_matches(pid, expected_start):
        active = _verified_local_controller_listener()
        if active is not None:
            state = _adopt_local_controller(
                config_dir, str(state.get("target", "") or ""), active,
            )
            pid = int(state["pid"])
            expected_start = state["process_started_at"]
        else:
            recorded_state = _recorded_identity_state(pid, expected_start)
            if recorded_state == "absent":
                state_path.unlink(missing_ok=True)
                print("Removed stale local Controller process receipt; Controller is stopped.")
                return 0
            if recorded_state == "unknown":
                raise DevToolError("could not verify the recorded local process; no process was signaled")
            # recorded_state == "reused": the PID is now a different process.
            state_path.unlink(missing_ok=True)
            if _local_controller_active():
                raise DevToolError(
                    "the recorded Controller exited, but another Controller is unverified; no process was signaled"
                )
            listeners = _port_listener_pids()
            if listeners is None:
                raise DevToolError("could not verify local port 25011; no process was signaled")
            if listeners:
                raise DevToolError(
                    "the recorded Controller exited; local port 25011 is occupied by an unverified process"
                )
            print("Removed stale local Controller process receipt (PID was reused).")
            return 0
    # Re-verify with one fresh probe immediately before signaling so a PID reuse
    # between the check above and os.kill can never receive SIGTERM.
    if _recorded_identity_state(pid, expected_start) != "ours":
        if _pid_state(pid) in {"absent", "zombie"}:
            state_path.unlink(missing_ok=True)
            print("Local dev Controller exited before stop; stale process receipt was cleared.")
            return 0
        raise DevToolError("process identity changed before stop; no process was signaled")
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        state_path.unlink(missing_ok=True)
        print("Local dev Controller exited before stop; stale process receipt was cleared.")
        return 0
    # Uvicorn shutdown waits for the serial Watcher to finish its current safe
    # unit. Give that graceful boundary time; never escalate to SIGKILL.
    # After SIGTERM the original process may legitimately: exit to "absent",
    # linger as an unreaped "zombie", or be gone while the PID is "reused" by an
    # unrelated process. Only a PID still owned by the same Controller (with the
    # matching start time) keeps polling; anything else ends the wait cleanly.
    #
    # Uvicorn drains the serial Watcher before exiting, and one in-flight
    # machine_projection unit can chain Agent Core calls whose per-call timeout
    # is 60s (config total_timeout). A 30s ceiling therefore reported BLOCKED
    # while a healthy shutdown was still draining. Allow enough for two chained
    # Agent Core timeouts plus Watcher bookkeeping; still never SIGKILL.
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        state = _probe_process(pid)
        if state["state"] in {"absent", "zombie"}:
            state_path.unlink(missing_ok=True)
            print("Local dev Controller stopped.")
            return 0
        if state["state"] == "unknown":
            raise DevToolError("could not verify the local process after SIGTERM; no further signal was sent")
        if state["lstart"] != expected_start or not state["is_controller"]:
            # The original Controller is gone; the PID now runs something else.
            state_path.unlink(missing_ok=True)
            print("Local dev Controller stopped; stale process receipt was cleared.")
            return 0
        time.sleep(0.2)
    raise DevToolError("local Controller did not exit after SIGTERM; no other process was signaled")


def _readyz(config_dir: Path) -> int:
    import urllib.error
    import urllib.request

    request = urllib.request.Request("http://127.0.0.1:25011/readyz", method="GET")
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            body = response.read(64 * 1024)
            payload = json.loads(body)
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0 if payload.get("status") == "ready" else 1
    except urllib.error.HTTPError as exc:
        print(f"readyz returned HTTP {exc.code}")
        try:
            print(exc.read(64 * 1024).decode("utf-8", errors="replace"))
        except Exception:
            pass
        return 1
    except Exception as exc:
        raise DevToolError(f"local /readyz is unavailable ({type(exc).__name__})") from None


def _status(config_dir: Path) -> int:
    state_path = _process_state_path(config_dir)
    state = _read_process_state(config_dir)
    running = False
    if isinstance(state, dict):
        try:
            running = _process_matches(
                int(state.get("pid", 0)), state.get("process_started_at"),
            )
        except (TypeError, ValueError):
            running = False
    if not running:
        active = _verified_local_controller_listener()
        if active is not None:
            target = str(state.get("target", "") or "") if isinstance(state, dict) else ""
            state = _adopt_local_controller(config_dir, target, active)
            running = True
        elif isinstance(state, dict):
            try:
                recorded_pid = int(state.get("pid", 0))
            except (TypeError, ValueError):
                recorded_pid = 0
            expected_start = state.get("process_started_at")
            if (recorded_pid > 1 and isinstance(expected_start, str)
                    and expected_start):
                recorded_state = _recorded_identity_state(recorded_pid, expected_start)
                if recorded_state == "absent":
                    state_path.unlink(missing_ok=True)
                    state = None
                    print("Removed stale local Controller process receipt.")
                elif recorded_state == "reused":
                    state_path.unlink(missing_ok=True)
                    state = None
                    print("Removed stale local Controller process receipt (PID was reused).")
    if running:
        print(f"Local Python Controller: running (pid {state['pid']})")
        readyz_result = _readyz(config_dir)
    else:
        if _local_controller_active():
            print("Local Python Controller: running without a valid local process receipt")
        else:
            listeners = _port_listener_pids()
            if listeners is None:
                print("Local Python Controller: stopped; port 25011 could not be verified")
            elif listeners:
                print("Local Python Controller: stopped; port 25011 is occupied by an unverified process")
            elif state_path.exists():
                print("Local Python Controller: stopped; process receipt is invalid and was preserved")
            else:
                print("Local Python Controller: stopped")
        readyz_result = 1
    diagnostic_result = asyncio.run(_diagnose_or_verify(verify=False))
    return 0 if running and readyz_result == 0 and diagnostic_result == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(prog="dev.sh")
    parser.add_argument(
        "command",
        choices=(
            "doctor", "start", "stop", "reload", "status", "diagnose",
            "verify", "machines", "readyz",
        ),
    )
    args = parser.parse_args()
    try:
        if args.command == "doctor":
            return asyncio.run(_doctor())
        if args.command == "stop":
            return _stop(_config_dir_from_environment())
        if args.command == "status":
            return _status(_config_dir_from_environment())
        if args.command == "readyz":
            return _readyz(_config_dir_from_environment())
        if args.command in {"diagnose", "verify"}:
            return asyncio.run(_diagnose_or_verify(verify=args.command == "verify"))
        if args.command == "machines":
            return asyncio.run(_machines())
        values = _load_runtime_environment(
            require_dev=True,
            require_machine=args.command in {"start", "reload"},
        )
        if args.command == "start":
            return _start(values)
        if args.command == "reload":
            config_dir = Path(values["DEPLOY_APPROVAL_CONFIG_DIR"])
            _stop(config_dir)
            return _start(values)
    except DevToolError as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        return 130
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
