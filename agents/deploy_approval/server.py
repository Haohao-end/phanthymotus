"""FastAPI application entry point for the Deploy Approval Agent (stateless).

Runtime persistence is solely the GitHub lifecycle comment hidden state.
Single writer: only GitHubCommandWatcher mutates deploy state.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from .config import Config, DEFAULT_GITHUB_REPOS, load_config, validate_repository_names
from .github_state_proxy import (
    HISTORY_ARCHIVE_MARKER_PREFIX,
    HIDDEN_STATE_MARKER,
    _ALLOWED_STATUS_LABELS,
)
from .github_client import GitHubClient
from .github_client import GitHubError
from agents import github_app_auth
from .github_state_proxy import GitHubStateProxy
from .github_command_watcher import GitHubCommandWatcher
from .policy import Policy
from .router_webhook import router as webhook_router
from .service import DeployController
from .evidence_api import router as evidence_router
from .evidence_auth import disabled_reason
from .evidence_store import CosAttachmentStore
from .feishu_machine_source import (
    FeishuMachineSource,
    FeishuSyncError,
    FEISHU_SYNC_INTERVAL_SECONDS,
    FEISHU_TOKEN_MAINTENANCE_INTERVAL_SECONDS,
)

# Install logsafe before any logging to prevent control chars from corrupting container logs.
# This must run before logging.basicConfig and uvicorn startup.
try:
    from agents.deploy_approval import logsafe
except ImportError:
    # logsafe.py is a required module for secure logging.
    # Cannot start without it.
    raise SystemExit(
        "logsafe.py is required but not found in agents.deploy_approval. "
        "Ensure logsafe.py is deployed alongside the server module."
    )
# Install logsafe before any logging to prevent control chars from corrupting container logs.
# This must run before logging.basicConfig and uvicorn startup.
logsafe.install()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


_DEV_PR_SCOPE_RE = re.compile(r"^([^/#]+/[^#]+)#([1-9][0-9]*)$")
_DEV_MENTION_RE = re.compile(r"(?<![A-Za-z0-9_.+-])@([A-Za-z0-9][A-Za-z0-9_-]{0,38})(?!:)")
_TEST_ONLY_RE = re.compile(r"\bTEST[ -]ONLY\b", re.IGNORECASE)


def _development_scope(config) -> tuple[str, int] | None:
    if getattr(config, "deploy_approval_mode", "production") != "dev":
        return None
    value = getattr(config, "dev_pr", "")
    match = _DEV_PR_SCOPE_RE.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError("dev mode requires a valid owner/repository#number scope")
    return match.group(1).casefold(), int(match.group(2))


def _within_development_scope(config, repo: str, pr_number: int) -> bool:
    scope = _development_scope(config)
    return scope is None or (scope[0] == repo.casefold() and scope[1] == pr_number)


def _install_dev_pr_read_scope(github: GitHubClient, config) -> None:
    """Keep the local dev Watcher and its reads on the one configured test PR."""
    if getattr(config, "deploy_approval_mode", "production") != "dev":
        return
    target_repo, target_pr = _development_scope(config)
    original_get_pr = github.get_pr
    original_get_comments = github.get_issue_comments
    original_get_labels = github.get_issue_labels

    def require_scope(repo: str, pr_number: int) -> None:
        if not _within_development_scope(config, repo, pr_number):
            raise GitHubError("PR is outside the configured local development scope")

    async def scoped_get_pr(repo: str, pr_number: int):
        require_scope(repo, pr_number)
        return await original_get_pr(repo, pr_number)

    async def scoped_get_comments(repo: str, pr_number: int):
        require_scope(repo, pr_number)
        return await original_get_comments(repo, pr_number)

    async def scoped_get_labels(repo: str, issue_number: int):
        require_scope(repo, issue_number)
        return await original_get_labels(repo, issue_number)

    async def scoped_list_open_prs(repo: str):
        if not isinstance(repo, str) or repo.casefold() != target_repo:
            return []
        pr = await scoped_get_pr(target_repo, target_pr)
        if (not isinstance(pr, dict) or pr.get("state") != "open"
                or pr.get("merged") is not False):
            return []
        return [pr]

    async def scoped_list_recent_comments(repo: str, *, limit: int = 100):
        # Repo-wide comment discovery would reveal out-of-scope PRs. The normal
        # scan reads the one permitted PR's complete comment history instead.
        return []

    github.get_pr = scoped_get_pr
    github.get_issue_comments = scoped_get_comments
    github.get_issue_labels = scoped_get_labels
    github.list_open_prs = scoped_list_open_prs
    github.list_recent_issue_comments = scoped_list_recent_comments


def _is_test_only_pr(pr: dict) -> bool:
    labels = pr.get("labels") if isinstance(pr, dict) else None
    if any(
        isinstance(label, dict) and isinstance(label.get("name"), str)
        and _TEST_ONLY_RE.search(label["name"])
        for label in (labels if isinstance(labels, list) else [])
    ):
        return True
    return bool(_TEST_ONLY_RE.search(" ".join(
        str(pr.get(key, "") or "") for key in ("title", "body")
    )))


def _sanitize_visible_notification(body: str, actor: str) -> str:
    """Restrict @mentions in visible prose without editing protocol data."""
    if not isinstance(body, str):
        return body
    # Historical archive comments preserve captured user content verbatim.
    if HISTORY_ARCHIVE_MARKER_PREFIX in body:
        return body
    evidence_marker = "<!-- deploy-approval-evidence:v1"
    protocol_marker = evidence_marker if evidence_marker in body else HIDDEN_STATE_MARKER
    visible, marker, hidden = body.partition(protocol_marker)
    if not marker and visible.lstrip().startswith(("{", "[")):
        return body
    def sanitize_prose(text: str) -> str:
        pieces = []
        position = 0
        for match in re.finditer(r"https?://[^\s)\]>]+|<!--.*?-->", text, re.IGNORECASE | re.DOTALL):
            pieces.append(_DEV_MENTION_RE.sub(
                lambda mention: mention.group(0)
                if mention.group(1).casefold() == actor
                else mention.group(1),
                text[position:match.start()],
            ))
            pieces.append(match.group(0))
            position = match.end()
        pieces.append(_DEV_MENTION_RE.sub(
            lambda mention: mention.group(0)
            if mention.group(1).casefold() == actor
            else mention.group(1),
            text[position:],
        ))
        return "".join(pieces)

    lines = visible.splitlines(keepends=True)
    result = []
    in_fence = False
    for line in lines:
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            result.append(line)
        elif in_fence:
            result.append(line)
        else:
            result.append(sanitize_prose(line))
    safe_visible = "".join(result)
    return safe_visible + (marker + hidden if marker else "")


def _install_dev_write_guards(
    github: GitHubClient, config, proxy: GitHubStateProxy,
) -> None:
    """Constrain dev GitHub writes to the configured TEST ONLY PR."""
    if getattr(config, "deploy_approval_mode", "production") != "dev":
        return
    target_repo, target_pr = _development_scope(config)
    actor = str(getattr(config, "dev_actor", "") or "").casefold()
    original_post = github.post_issue_comment
    original_update = github.update_comment
    original_get_comment = github.get_comment
    original_add_label = github.add_issue_label
    original_remove_label = github.remove_issue_label
    original_get_git_ref = github.get_git_ref
    original_get_git_commit = github.get_git_commit
    original_create_blob = github.create_git_blob
    original_create_tree = github.create_git_tree
    original_create_commit = github.create_git_commit
    original_create_ref = github.create_git_ref
    original_update_ref = github.update_git_ref
    evidence_ref = f"notes/deploy-approval-evidence-v1/pr-{target_pr}"
    evidence_blobs: set[str] = set()
    evidence_blob_paths: dict[str, str] = {}
    evidence_trees: set[str] = set()
    evidence_commits: set[str] = set()
    evidence_commit_parents: dict[str, tuple[str, ...]] = {}
    evidence_base_commits: set[str] = set()
    evidence_base_trees: set[str] = set()
    latest_evidence_base_commit: str | None = None
    latest_evidence_base_tree: str | None = None

    async def scoped_evidence_document(repo: str, content: str) -> bool:
        if not isinstance(repo, str) or repo.casefold() != target_repo:
            return False
        try:
            document = json.loads(content)
        except (TypeError, ValueError):
            return False
        if not isinstance(document, dict):
            return False
        if document.get("version") == 1:
            evidence = document
            kind, key, data = (
                evidence.get("kind"), evidence.get("key"), evidence.get("data"),
            )
            if (not isinstance(evidence.get("repo"), str)
                    or evidence["repo"].casefold() != target_repo
                    or evidence.get("pr_number") != target_pr
                    or not isinstance(evidence.get("sha256"), str)):
                return False
        else:
            kind, key, data = (
                document.get("kind"), document.get("key"), document.get("data"),
            )
        if (kind not in {"round", "operation", "attachment"}
                or not isinstance(key, str) or not key
                or not isinstance(data, dict)
                or not isinstance(data.get("repo"), str)
                or data["repo"].casefold() != target_repo
                or type(data.get("pr_number")) is not int
                or data.get("pr_number") != target_pr):
            return False
        head = data.get("head_sha")
        round_id = data.get("round_id")
        if (not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{40}", head)
                or not isinstance(round_id, str)
                or not re.fullmatch(re.escape(head) + r"-[0-9]+", round_id)):
            return False
        if document.get("version") == 1:
            try:
                digest = hashlib.sha256(
                    proxy._canonical_evidence_data(data),
                ).hexdigest()
            except (TypeError, ValueError, UnicodeEncodeError):
                return False
            if (document.get("head_sha") != head
                    or document.get("round_id") != round_id
                    or document.get("sha256") != digest):
                return False
        try:
            pr = await github.get_pr(repo, target_pr)
            if (not isinstance(pr, dict) or pr.get("state") not in {"open", "closed"}
                    or pr.get("merged") is not False or pr.get("draft") is not False):
                return False
            if kind == "round":
                # Immutable round snapshots are archival and may describe a
                # previous HEAD; GitHubStateProxy validates the same PR scope.
                return True
            if (pr.get("head") or {}).get("sha") != head:
                return False
            state = await proxy.read_hidden_state(repo, target_pr)
            from .evidence_models import round_id_for_state
            return bool(
                isinstance(state, dict) and state.get("head_sha") == head
                and round_id_for_state(state) == round_id
            )
        except Exception:
            return False

    async def scoped_create_blob(repo: str, content: str):
        if not await scoped_evidence_document(repo, content):
            raise GitHubError("dev mode Git Notes write is not bound to the current test PR round")
        document = json.loads(content)
        evidence = document
        result = await original_create_blob(repo, content)
        sha = result.get("sha") if isinstance(result, dict) else None
        if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha):
            evidence_blobs.add(sha)
            target_raw = proxy._canonical_evidence_data({
                "kind": evidence.get("kind"),
                "key": evidence.get("key"),
                "data": evidence.get("data"),
            })
            evidence_blob_paths[sha] = hashlib.sha1(
                b"blob " + str(len(target_raw)).encode("ascii") + b"\0" + target_raw
            ).hexdigest()
        else:
            raise GitHubError("dev mode Git Notes blob identity was not confirmed")
        return result

    async def scoped_get_git_ref(repo: str, ref: str):
        nonlocal latest_evidence_base_commit
        result = await original_get_git_ref(repo, ref)
        if repo.casefold() == target_repo and ref == evidence_ref:
            target = result.get("object") if isinstance(result, dict) else None
            sha = target.get("sha") if isinstance(target, dict) else None
            if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha):
                evidence_base_commits.add(sha)
                latest_evidence_base_commit = sha
        return result

    async def scoped_get_git_commit(repo: str, sha: str):
        nonlocal latest_evidence_base_tree
        result = await original_get_git_commit(repo, sha)
        if repo.casefold() == target_repo and sha in evidence_base_commits:
            tree = result.get("tree") if isinstance(result, dict) else None
            tree_sha = tree.get("sha") if isinstance(tree, dict) else None
            if isinstance(tree_sha, str) and re.fullmatch(r"[0-9a-f]{40}", tree_sha):
                evidence_base_trees.add(tree_sha)
                if sha == latest_evidence_base_commit:
                    latest_evidence_base_tree = tree_sha
        return result

    async def scoped_create_tree(repo: str, tree: list[dict], *, base_tree: str | None = None):
        allowed = (
            repo.casefold() == target_repo and isinstance(tree, list) and len(tree) == 1
            and isinstance(tree[0], dict)
            and tree[0].get("type") == "blob" and tree[0].get("mode") == "100644"
            and isinstance(tree[0].get("path"), str)
            and re.fullmatch(r"[0-9a-f]{40}", tree[0]["path"])
            and tree[0].get("sha") in evidence_blobs
            and evidence_blob_paths.get(tree[0].get("sha")) == tree[0].get("path")
            and (
                base_tree == latest_evidence_base_tree
                if latest_evidence_base_commit is not None
                else base_tree is None
            )
        )
        if not allowed:
            raise GitHubError("dev mode Git Notes tree write is outside the test PR evidence ref")
        result = await original_create_tree(repo, tree, base_tree=base_tree)
        sha = result.get("sha") if isinstance(result, dict) else None
        if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha):
            evidence_trees.add(sha)
        else:
            raise GitHubError("dev mode Git Notes tree identity was not confirmed")
        return result

    async def scoped_create_commit(repo: str, message: str, tree: str, parents: list[str]):
        allowed = (
            repo.casefold() == target_repo
            and message == "Store Deploy Approval evidence record"
            and tree in evidence_trees and isinstance(parents, list)
            and (parents == [] or len(parents) == 1 and parents[0] in evidence_base_commits)
        )
        if not allowed:
            raise GitHubError("dev mode Git Notes commit is outside the test PR evidence ref")
        result = await original_create_commit(repo, message, tree, parents)
        sha = result.get("sha") if isinstance(result, dict) else None
        if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha):
            evidence_commits.add(sha)
            evidence_commit_parents[sha] = tuple(parents)
        else:
            raise GitHubError("dev mode Git Notes commit identity was not confirmed")
        return result

    def _check_evidence_ref_write(repo: str, ref: str, sha: str) -> None:
        if (repo.casefold() != target_repo or ref != evidence_ref
                or sha not in evidence_commits
                or evidence_commit_parents.get(sha) != (
                    (latest_evidence_base_commit,)
                    if latest_evidence_base_commit is not None else ()
                )):
            raise GitHubError("dev mode ref write is outside the test PR evidence ref")

    async def scoped_create_ref(repo: str, ref: str, sha: str):
        _check_evidence_ref_write(repo, ref, sha)
        return await original_create_ref(repo, ref, sha)

    async def scoped_update_ref(repo: str, ref: str, sha: str):
        _check_evidence_ref_write(repo, ref, sha)
        return await original_update_ref(repo, ref, sha)

    async def scoped_post(repo: str, pr_number: int, body: str):
        if not _within_development_scope(config, repo, pr_number):
            raise GitHubError("dev mode write rejected outside the configured test PR")
        return await original_post(
            repo, pr_number, _sanitize_visible_notification(body, actor),
        )

    async def scoped_update(repo: str, comment_id: int, body: str):
        if repo.casefold() != target_repo.casefold():
            raise GitHubError("dev mode update rejected outside the configured test PR")
        comment = await original_get_comment(repo, comment_id)
        issue_url = comment.get("issue_url") if isinstance(comment, dict) else None
        expected = f"{config.github_api_url.rstrip('/')}/repos/{target_repo}/issues/{target_pr}"
        if (not isinstance(issue_url, str) or issue_url.rstrip("/").casefold()
                != expected.casefold()):
            raise GitHubError("dev mode update rejected outside the configured test PR")
        return await original_update(
            repo, comment_id, _sanitize_visible_notification(body, actor),
        )

    async def scoped_add_label(repo: str, pr_number: int, label: str):
        if not _within_development_scope(config, repo, pr_number):
            raise GitHubError("dev mode label write rejected outside the configured test PR")
        return await original_add_label(repo, pr_number, label)

    async def scoped_remove_label(repo: str, pr_number: int, label: str):
        if not _within_development_scope(config, repo, pr_number):
            raise GitHubError("dev mode label write rejected outside the configured test PR")
        return await original_remove_label(repo, pr_number, label)

    async def blocked_repository_write(*_args, **_kwargs):
        raise GitHubError("repository-wide GitHub writes are disabled in dev mode")

    github.post_issue_comment = scoped_post
    github.update_comment = scoped_update
    github.add_issue_label = scoped_add_label
    github.remove_issue_label = scoped_remove_label
    github.create_repository_label = blocked_repository_write
    github.get_git_ref = scoped_get_git_ref
    github.get_git_commit = scoped_get_git_commit
    github.create_git_blob = scoped_create_blob
    github.create_git_tree = scoped_create_tree
    github.create_git_commit = scoped_create_commit
    github.create_git_ref = scoped_create_ref
    github.update_git_ref = scoped_update_ref


_STATUS_LABEL_SPECS = (
    (
        "status: review-required",
        "D93F0B",
        "Deploy Approval: current HEAD requires review",
    ),
    (
        "status: reviewing",
        "5319E7",
        "Deploy Approval: current HEAD is being reviewed",
    ),
    (
        "status: deploy-ready",
        "0E8A16",
        "Deploy Approval: reviewed HEAD is ready for deploy request",
    ),
    (
        "status: deploy-requested",
        "FBCA04",
        "Deploy Approval: Machine Owner action required",
    ),
    (
        "status: deploying",
        "1D76DB",
        "Deploy Approval: deployment in progress",
    ),
    (
        "status: testing",
        "1D76DB",
        "Deploy Approval: deployment complete; human testing required",
    ),
    (
        "status: acceptance-required",
        "FBCA04",
        "Deploy Approval: testing complete; independent acceptance required",
    ),
    (
        "status: succeeded",
        "0E8A16",
        "Deploy Approval: human validation passed",
    ),
    (
        "status: failed",
        "B60205",
        "Deploy Approval: deployment or validation failed",
    ),
)


def _validate_label_namespace(repo: str, labels: list[dict]) -> dict[str, dict]:
    if not isinstance(labels, list):
        raise ValueError(f"repository {repo}: labels response must be a list")
    exact: dict[str, dict] = {}
    for label in labels:
        if not isinstance(label, dict):
            raise ValueError(f"repository {repo}: label record must be an object")
        name = label.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"repository {repo}: label name must be a non-empty string")
        name = name.strip()
        if name in exact:
            raise ValueError(
                f"repository {repo}: duplicate label record {name!r}"
            )
        exact[name] = label
        # GitHub label names are case-insensitive. Keep the first spelling as
        # the preferred existing name instead of aborting bootstrap when an
        # older deployment created, for example, "Status: reviewing".
    return exact


_LABEL_SPECS: dict[str, tuple[str, str]] = {
    "status: review-required": ("D93F0B", "Deploy Approval: current HEAD requires review"),
    "status: reviewing": ("5319E7", "Deploy Approval: current HEAD is being reviewed"),
    "status: deploy-ready": ("0E8A16", "Deploy Approval: reviewed HEAD is ready for deploy request"),
    "status: deploy-requested": ("FBCA04", "Deploy Approval: Machine Owner action required"),
    "status: deploying": ("1D76DB", "Deploy Approval: deployment in progress"),
    "status: testing": ("1D76DB", "Deploy Approval: deployment complete; human testing required"),
    "status: acceptance-required": ("FBCA04", "Deploy Approval: testing complete; independent acceptance required"),
    "status: succeeded": ("0E8A16", "Deploy Approval: human validation passed"),
    "status: failed": ("B60205", "Deploy Approval: deployment or validation failed"),
}


async def _bootstrap_status_labels(github: GitHubClient, repos: list[str] | None = None) -> dict:
    """Best-effort bootstrap of canonical status labels.

    Label bootstrap is **optional UI projection only**.  Any label API
    permission failure (403, 404, permission denied, etc.) is logged as a
    warning and **never** raises or blocks startup.

    Returns a summary dict keyed by repo name.
    """
    if repos is None:
        cfg = getattr(github, "config", None)
        repos = (list(cfg.active_repos) if cfg.auth_valid else []) if cfg is not None else list(DEFAULT_GITHUB_REPOS)
    summary: dict = {}

    for repo in repos:
        repo_summary: dict[str, list] = {"available": [], "missing": [], "errors": []}
        try:
            labels = await github.list_repository_labels(repo)
        except Exception as exc:
            logger.warning(
                "label bootstrap list failed for %s: %s",
                repo, type(exc).__name__,
            )
            repo_summary["errors"].append(type(exc).__name__)
            summary[repo] = repo_summary
            continue

        try:
            exact = _validate_label_namespace(repo, labels)
        except Exception as exc:
            logger.warning(
                "label bootstrap validate failed for %s: %s",
                repo, type(exc).__name__,
            )
            repo_summary["errors"].append(type(exc).__name__)
            summary[repo] = repo_summary
            continue

        repo_summary["available"] = list(exact.keys())
        lower_names = {}
        for name in exact:
            lower_names.setdefault(name.casefold(), name)

        # Attempt to create any missing labels.
        for name, (color, description) in _LABEL_SPECS.items():
            if name in exact:
                continue
            conflicting = lower_names.get(name.casefold())
            if conflicting is not None:
                logger.info(
                    "repository %s: reusing case-insensitive status label %s for %s",
                    repo, conflicting, name,
                )
                repo_summary["available"].append(conflicting)
                continue
            try:
                await github.create_repository_label(repo, name, color, description)
                repo_summary["available"].append(name)
            except Exception as exc:
                # Race-safety: fresh check before giving up.
                try:
                    fresh_labels = await github.list_repository_labels(repo)
                    fresh_exact = _validate_label_namespace(repo, fresh_labels)
                    fresh_equivalent = next(
                        (existing_name for existing_name in fresh_exact
                         if existing_name.casefold() == name.casefold()), None,
                    )
                    if fresh_equivalent is not None:
                        repo_summary["available"].append(fresh_equivalent)
                        continue
                except Exception:
                    pass
                logger.warning(
                    "label bootstrap create failed for %s %s: %s",
                    repo, name, type(exc).__name__,
                )
                repo_summary["errors"].append(name)

        # Final check -- missing labels are WARNING only, never raise.
        known_folds = {name.casefold() for name in exact}
        known_folds.update(name.casefold() for name in repo_summary["available"])
        for name in _ALLOWED_STATUS_LABELS:
            if name.casefold() not in known_folds:
                if name not in repo_summary["missing"]:
                    repo_summary["missing"].append(name)
                logger.warning(
                    "repository %s: status label %s is missing (label bootstrap is best-effort)",
                    repo, name,
                )

        summary[repo] = repo_summary

    return summary


async def _resolve_active_repos(
    github: GitHubClient, desired_repos: list[str], config: Config | None = None,
) -> list[str]:
    """Resolve watch and official-policy authorization from one snapshot.

    Installation permissions never expand the PR watch allowlist. The full
    snapshot is separately intersected with official repositories for policy
    reads, even when only user-owned forks are watched.
    """
    authorized_names = await github.list_installation_repositories()
    authorized = {
        name.lower() for name in validate_repository_names(
            authorized_names,
            label="installation repositories",
            allow_empty=True,
        )
    }
    desired = validate_repository_names(desired_repos)
    active = [repo for repo in desired if repo in authorized]
    policy_active = [
        repo for repo in DEFAULT_GITHUB_REPOS if repo.lower() in authorized
    ]
    target_config = config or getattr(github, "config", None)
    if target_config is not None:
        from .config import scoped_repos
        active = scoped_repos(target_config, active)
        target_config.policy_active_repos = scoped_repos(target_config, policy_active)
    inactive = [repo for repo in desired_repos if repo.lower() not in active]
    logger.info("github desired repos: %s", desired_repos)
    logger.info("github authorized desired repos: %s", active)
    logger.info("official policy repositories authorized: %s", policy_active)
    if inactive:
        logger.info("github inactive desired repos: %s", inactive)
    return active


async def _readyz_review_components(
    controller, repo: str, pr_number: int, pr, comments,
) -> tuple[list[dict], str]:
    """Resolve the components approved by the current PR Review evidence.

    Mirrors the local diagnostic tool: only trusted Review evidence bound to the
    current HEADS yields a deployable component snapshot. Returns an empty list
    plus a reason when the snapshot is unavailable.
    """
    head = (pr.get("head") or {}).get("sha") if isinstance(pr, dict) else None
    if not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{40}", head):
        return [], "current PR HEAD is unavailable"
    if not isinstance(comments, list):
        return [], "current Review context is unavailable"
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
    components = await controller._build_component_snapshot(
        repo, pr_number, head, builds,
    ) or []
    if not components:
        return [], "trusted Review evidence has no deployable component snapshot"
    return components, "current trusted Review components"


async def _lifespan_cleanup(
    watcher, controller, github, github_auth, *, background_tasks=(), feishu_source=None,
):
    """Best-effort cleanup for every lifespan exit path.

    Each step is independently try/except so that a cleanup failure
    never masks the original startup or shutdown exception.
    """
    for task in background_tasks:
        if task is not None:
            task.cancel()
    if background_tasks:
        await asyncio.gather(*background_tasks, return_exceptions=True)

    try:
        if feishu_source is not None:
            await feishu_source.aclose()
    except Exception as exc:
        logger.warning("lifespan cleanup Feishu source close failed: %s", type(exc).__name__)

    try:
        await watcher.stop()
    except Exception as exc:
        logger.warning("lifespan cleanup watcher.stop failed: %s", type(exc).__name__)

    try:
        close = getattr(controller, "aclose", None)
        if close is not None:
            await close()
    except Exception as exc:
        logger.warning("lifespan cleanup controller.aclose failed: %s", type(exc).__name__)

    try:
        http = getattr(github, "http", None)
        aclose = getattr(http, "aclose", None)
        if aclose is not None:
            await aclose()
    except Exception as exc:
        logger.warning("lifespan cleanup github http close failed: %s", type(exc).__name__)

    try:
        await github_auth.close()
    except Exception as exc:
        logger.warning("lifespan cleanup github_auth.close failed: %s", type(exc).__name__)


def create_app(config: Config | None = None):
    """Build the FastAPI app.

    Single writer: only GitHubCommandWatcher is started.
    No Poller, no second mutation loop.

    GitHub App auth is created first, then injected into GitHubClient
    and GitHubStateProxy.  No startup bot-identity lookup.
    """
    config = config or load_config()
    config.github_repos = validate_repository_names(config.github_repos)
    development_scope = _development_scope(config)
    if development_scope is not None:
        target_repo, _target_pr = development_scope
        if target_repo not in config.github_repos:
            raise ValueError("dev test PR repository is not in the configured GitHub allowlist")
        if str(getattr(config, "dev_actor", "")).casefold() != "haohao-end":
            raise ValueError("dev mode actor must be Haohao-end")
        if not str(getattr(config, "dev_machine", "") or "").strip():
            raise ValueError("dev mode requires a machine selected from current authorized policy")
        # Keep production configuration validation and independent policy
        # refresh for both official repositories, but let the Watcher poll
        # only the one explicitly selected TEST ONLY PR repository. Its
        # authorization refresh intersects this runtime allowlist and must not
        # expand local development to other installed repositories.
        config.github_repos = [target_repo]
        config.host = "127.0.0.1"
        config.port = 25011
        config.webhook_enabled = False
        config.evidence_public_base_url = str(
            getattr(config, "dev_evidence_url", "") or "",
        ).rstrip("/")
    policy = Policy(config)
    feishu_source = FeishuMachineSource(config)
    policy.set_feishu_machine_source(feishu_source)
    # Repository authorization is loaded independently from each official
    # repository's main branch. Never seed Policy's legacy global list from the
    # shared local machines.yaml mount when PRs come from user-owned forks.

    # Create shared GitHub App auth provider first
    github_auth = github_app_auth.create_github_app_auth()

    # GitHubClient MUST receive async token_provider; fail closed if missing
    github = GitHubClient(
        config,
        token_provider=github_auth.get_installation_token,
    )
    _install_dev_pr_read_scope(github, config)
    # GitHubStateProxy receives github_app_id for lazy provenance check
    proxy = GitHubStateProxy(
        config, github, github_app_id=github_auth.app_id,
    )
    _install_dev_write_guards(github, config, proxy)

    controller = DeployController(
        config, proxy, policy, github,
        agent_core_factory=None,
    )

    store = CosAttachmentStore(config)
    evidence_service = None
    reason = disabled_reason(config)
    if not reason:
        from .evidence_service import EvidenceService
        evidence_service = EvidenceService(
            config=config, github=github, proxy=proxy, policy=policy,
            controller=controller, store=store,
        )
        # A's existing serial watcher calls controller.project_evidence().
        controller.evidence_service = evidence_service
    else:
        # C emits stable upload links only with a usable public base. Missing
        # credentials must not advertise an upload feature that cannot work.
        config.evidence_public_base_url = ""
        logger.info("browser evidence disabled: %s", reason)

    # Single serial command watcher
    watcher = GitHubCommandWatcher(config, proxy, controller, github=github, github_auth=github_auth)
    if evidence_service is not None:
        watcher.evidence_service = evidence_service
        # Ready-attachment reconciliation is scheduled through the single
        # serial writer. The service only enqueues a bounded repo/PR hint; the
        # watcher re-reads persisted records and the live lifecycle state
        # before making any visible change.
        evidence_service.bind_ready_sync_scheduler(watcher.schedule_evidence_sync)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Resolve ACTIVE_REPOS at startup (fresh from installation) — must be inside
        # lifespan so we can properly await the async function.
        desired_repos = (
            [development_scope[0]]
            if development_scope is not None else list(config.github_repos)
        )
        config.auth_valid = False
        config.active_repos = []
        config.policy_active_repos = []
        background_tasks = []
        policy_repos: list[str] = []
        background_tasks.append(asyncio.create_task(
            _periodic_feishu_token_maintenance(feishu_source),
            name="deploy-approval-feishu-oauth-maintenance",
        ))
        # Queue the initial Feishu sync before GitHub repository discovery, so
        # the first read starts as soon as the lifespan yields to the loop.
        background_tasks.append(asyncio.create_task(
            _periodic_feishu_sync(feishu_source, policy, policy_repos),
            name="deploy-approval-feishu-machine-sync",
        ))
        try:
            active_repos = await _resolve_active_repos(
                github, desired_repos, config=config,
            )
            # Keep the configured allowlist separate from runtime authorization.
            config.active_repos = active_repos
            # _resolve_active_repos stores the formal-policy intersection from
            # that same complete Installation snapshot in policy_active_repos.
            config.auth_valid = True
            if development_scope is not None:
                repo, pr_number = development_scope
                if repo not in active_repos:
                    raise RuntimeError("GitHub App installation is not authorized for the configured test PR")
                test_pr = await github.get_pr(repo, pr_number)
                author = test_pr.get("user") if isinstance(test_pr, dict) else None
                author_login = author.get("login") if isinstance(author, dict) else None
                author_id = author.get("id") if isinstance(author, dict) else None
                if (not _is_test_only_pr(test_pr)
                        or test_pr.get("state") != "open"
                        or test_pr.get("merged") is not False
                        or test_pr.get("draft") is True
                        or not isinstance(author_login, str)
                        or author_login.casefold() != str(config.dev_actor).casefold()
                        or isinstance(author_id, bool)
                        or not isinstance(author_id, int)
                        or author_id <= 0):
                    raise RuntimeError(
                        "configured TEST ONLY PR is not open, unmerged, explicitly marked, "
                        "and authored by the configured test account"
                    )
                # Keep both official repository policy snapshots independent
                # during takeover; a transient failure in the other family
                # must not make the selected repository use stale cross-repo
                # policy.
                for policy_repo in tuple(config.policy_active_repos):
                    try:
                        await policy.refresh_if_due(policy_repo, github)
                    except Exception as exc:
                        if policy_repo == repo:
                            raise RuntimeError(
                                "current test repository policy could not be refreshed: "
                                f"{type(exc).__name__}"
                            ) from exc
                        logger.warning(
                            "other official repository policy refresh failed repo=%s reason=%s",
                            policy_repo, type(exc).__name__,
                        )
                policy_status = policy.repo_policy_status(repo)
                if (not isinstance(policy_status, dict)
                        or policy_status.get("authorized") is not True
                        or policy_status.get("machines_yaml_status") != "valid"
                        or policy_status.get("test_reviewers_yaml_status") != "valid"
                        or policy.get_machine(config.dev_machine, repo=repo) is None):
                    raise RuntimeError(
                        "configured test machine is not present in the currently valid repository policy"
                    )
                # Pin command authorization to the GitHub numeric identity
                # verified from this live PR. Login matching alone can be
                # ambiguous after account renames or identity reuse.
                config.dev_actor_id = str(author_id)
            # The watcher retains the existing independent 30-minute policy
            # refresh for each installation-authorized official repository.
            policy_repos.extend(config.policy_active_repos)
            watcher.mark_repos_pending_baseline(active_repos)
            if development_scope is None:
                try:
                    await _bootstrap_status_labels(github, repos=active_repos)
                except Exception as exc:
                    logger.warning(
                        "label bootstrap failed "
                        "(best-effort); watcher starting "
                        "without label projection: %s",
                        type(exc).__name__,
                    )
            watcher.start()
            yield
        finally:
            await _lifespan_cleanup(
                watcher,
                controller,
                github,
                github_auth,
                background_tasks=background_tasks,
                feishu_source=feishu_source,
            )

    app = FastAPI(title="Deploy Approval Agent", lifespan=lifespan)
    app.state.config = config
    app.state.policy = policy
    app.state.github = github
    app.state.controller = controller
    app.state.proxy = proxy
    app.state.watcher = watcher
    app.state.evidence_service = evidence_service
    app.state.evidence_store = store
    app.state.feishu_machine_source = feishu_source

    @app.get("/healthz")
    async def healthz():
        return {"status": "ok", "service": "deploy-approval"}

    @app.get("/readyz")
    async def readyz():
        """Report service dependencies separately from the PR's business stage."""
        checks: dict[str, dict] = {}

        def record(
            name: str, ok: bool, reason: str = "", *, blocking: bool = True,
        ) -> None:
            checks[name] = {
                "ok": bool(ok), "reason": reason, "blocking": bool(blocking),
            }

        if development_scope is None:
            active = bool(config.auth_valid and config.active_repos)
            record("github_installation", active,
                   "active installation repositories resolved" if active else "installation authorization is not ready")
            running = watcher._task is not None and not watcher._task.done()
            record("single_writer", running,
                   "serial Watcher running" if running else "Watcher is not running")
            # Business readiness must cover the two official default repos
            # (DEFAULT_GITHUB_REPOS), not the transient active set: a
            # repository that is active but temporarily unverified must not
            # erase the other official repository's verification, and full
            # readiness is meaningless unless both defaults are exercised.
            policy_statuses = []
            for repo in DEFAULT_GITHUB_REPOS:
                status = policy.repo_policy_status(repo)
                if isinstance(status, dict) and status.get("status") == "unsupported_repository":
                    logger.warning(
                        "repository_policy_status returned unsupported_repository "
                        "for repo=%s", repo
                    )
                policy_statuses.append((repo, status))
            # Machine authorization is required business readiness. The two
            # official repositories are independent, so at least one valid
            # machine policy is enough to serve deployments; per-repository
            # failures are reported instead of failing the whole service.
            machines_ok = {
                repo: (
                    isinstance(status, dict)
                    and status.get("authorized") is True
                    and status.get("machines_yaml_status") == "valid"
                )
                for repo, status in policy_statuses
            }
            # Per-repository readiness: independent, non-blocking diagnostic
            for repo, ok in machines_ok.items():
                record(
                    f"repository_policy:{repo}", ok,
                    "machine policy verified" if ok
                    else "machine policy unavailable",
                    blocking=False,
                )
            policy_ok = bool(machines_ok) and any(machines_ok.values())
            policy_full = bool(machines_ok) and all(machines_ok.values())
            if policy_ok and all(machines_ok.values()):
                policy_reason = (
                    "every active repository has verified machine policy"
                )
            elif policy_ok:
                policy_reason = "; ".join(
                    f"{repo}: machine policy is unavailable"
                    for repo, ok in machines_ok.items() if not ok
                )
            elif policy_statuses:
                policy_reason = "; ".join(
                    f"{repo}: "
                    + (
                        str(status.get("blocking_reason") or status.get("status"))
                        if isinstance(status, dict) else "policy unavailable"
                    )
                    for repo, status in policy_statuses
                )
            else:
                policy_reason = "installation authorization is not ready"
            record("repository_policy", policy_ok, policy_reason)
            if policy_full:
                policy_full_reason = "every active repository has verified machine policy (full readiness)"
            elif policy_ok:
                policy_full_reason = f"partial readiness: {policy_reason}; not all active repositories verified"
            else:
                policy_full_reason = f"not ready: {policy_reason}"
            record("repository_policy_full", policy_full, policy_full_reason)
            reviewers_ok = bool(policy_statuses) and all(
                isinstance(status, dict)
                and status.get("test_reviewers_yaml_status") == "valid"
                for _repo, status in policy_statuses
            )
            record(
                "repository_reviewers", reviewers_ok,
                "every active repository has a verified acceptance allowlist"
                if reviewers_ok else
                "an active repository has no verified acceptance allowlist; "
                "record_test acceptance is unavailable there",
                blocking=False,
            )
            # Per-repository reviewers status — diagnostic, not blocking.
            for repo, status in policy_statuses:
                reviewers_repo_ok = (
                    isinstance(status, dict)
                    and status.get("test_reviewers_yaml_status") == "valid"
                )
                record(
                    f"repository_reviewers:{repo}", reviewers_repo_ok,
                    "acceptance allowlist verified" if reviewers_repo_ok
                    else "acceptance allowlist unavailable",
                    blocking=False,
                )
            # Full business readiness requires the complete four configs
            # (machines.yaml + test_reviewers.yaml) for BOTH official
            # repositories from DEFAULT_GITHUB_REPOS, not the transient
            # active set. Missing either official repository or either of its
            # two configs must not report full readiness.
            missing_official = tuple(
                repo for repo, status in policy_statuses
                if isinstance(status, dict) and status.get("status") == "unsupported_repository"
            )
            repo_configs_ok = {}
            for repo, status in policy_statuses:
                repo_configs_ok[repo] = (
                    isinstance(status, dict)
                    and status.get("authorized") is True
                    and status.get("machines_yaml_status") == "valid"
                    and status.get("test_reviewers_yaml_status") == "valid"
                )
            if (not missing_official
                    and policy_full and reviewers_ok):
                readiness_full_reason = (
                    "both official repositories have verified machine policy "
                    "and acceptance allowlist (full business readiness)"
                )
                readiness_full_ok = True
            elif missing_official:
                readiness_full_reason = (
                    f"not ready: missing official repository "
                    f"{', '.join(missing_official)} from DEFAULT_GITHUB_REPOS; "
                    f"{policy_reason}"
                )
                readiness_full_ok = False
            elif any(repo_configs_ok.values()):
                partial = "; ".join(
                    f"{repo}: machines={machines_ok.get(repo, False)}, "
                    f"reviewers={repo_configs_ok.get(repo, False)}"
                    for repo, _status in policy_statuses
                    if repo_configs_ok.get(repo) is not True
                )
                readiness_full_reason = (
                    f"partial business readiness: {policy_reason}; "
                    f"reviewers check: {reviewers_ok if reviewers_ok else 'missing allowlist'}; "
                    f"{partial}"
                )
                readiness_full_ok = False
            else:
                readiness_full_reason = f"not ready: {policy_reason}"
                readiness_full_ok = False
            record("repository_readiness_full", readiness_full_ok,
                   readiness_full_reason)
            feishu_state = feishu_source.state
            record(
                "feishu",
                not feishu_state.stale and bool(feishu_state.last_success),
                "fresh OAuth-backed device snapshot" if not feishu_state.stale
                else feishu_source.last_error,
            )
            oauth_status = feishu_source.authorization_status()
            oauth_state = oauth_status.get("state", "")
            oauth_ok = (oauth_state == "ready"
                        and oauth_status.get("refresh_token_valid") is True)
            oauth_reason_parts = []
            if oauth_state == "reauthorization_required":
                oauth_reason_parts.append("user grant must be renewed")
            elif oauth_state == "temporary_failure":
                oauth_reason_parts.append("OAuth refresh temporarily unavailable")
            elif oauth_state == "in_flight":
                oauth_reason_parts.append("OAuth refresh in progress")
            elif oauth_state not in ("ready", ""):
                reason_raw = oauth_status.get("reason")
                if reason_raw:
                    oauth_reason_parts.append(str(reason_raw))
                else:
                    oauth_reason_parts.append(f"OAuth state={oauth_state!r}")
            oauth_access_valid = oauth_status.get("access_token_valid", False)
            oauth_refresh_valid = oauth_status.get("refresh_token_valid", False)
            oauth_detail = []
            if oauth_access_valid:
                oauth_detail.append("access token valid")
            else:
                oauth_detail.append("access token expired")
            if oauth_refresh_valid:
                oauth_detail.append("refresh token可续期")
            else:
                oauth_detail.append("refresh token不可续期")
            if not oauth_ok and not oauth_reason_parts:
                oauth_reason_parts.append(
                    "ready with a valid refresh token is the only usable state"
                )
            record(
                "feishu_oauth", oauth_ok,
                "; ".join(oauth_reason_parts) if oauth_reason_parts
                else f"OAuth usable ({'; '.join(oauth_detail)})",
                blocking=False,
            )
            # Agent Core reachability is verified per endpoint when a deployment
            # command runs; a readiness probe must stay read-only and must not
            # authenticate to or POST at any machine. Report only whether the
            # current policy projection can produce a confirmed endpoint.
            confirmed_endpoints = 0
            for repo in list(DEFAULT_GITHUB_REPOS):
                try:
                    machines = policy.get_machines(repo=repo)
                except Exception:
                    continue
                for machine in machines:
                    if (machine.feishu_identity_confirmed is True
                            and not machine.feishu_stale
                            and machine.node_hosts):
                        confirmed_endpoints += 1
            record(
                "agent_core", confirmed_endpoints > 0,
                f"{confirmed_endpoints} candidate endpoint(s) from verified "
                "machine policy; this is not a live connection test — "
                "reachability is verified per deployment command"
                if confirmed_endpoints else
                "no machine currently has a confirmed Feishu endpoint; "
                "reachability is verified per deployment command",
                blocking=False,
            )
            cos_ok = bool(config.deploy_evidence_enabled and all((
                config.cos_region, config.cos_bucket,
                config.cos_secret_id, config.cos_secret_key,
            )))
            record(
                "cos_configuration", cos_ok,
                "COS credentials and evidence bucket configured; "
                "existence is not an upload success test" if cos_ok
                else "attachment evidence is unavailable; review/command processing remains available",
                blocking=False,
            )
            record(
                "attachment_ingress", evidence_service is not None,
                "availability is checked when an attachment acceptance operation begins"
                if evidence_service is not None else "attachment evidence is disabled by configuration",
                blocking=False,
            )
            ready = all(
                item["ok"] for item in checks.values() if item["blocking"]
            )
            return JSONResponse(
                {"status": "ready" if ready else "not_ready", "checks": checks},
                status_code=200 if ready else 503,
            )

        repo, pr_number = development_scope
        record(
            "dev_scope",
            repo in config.github_repos
            and config.active_repos == [repo]
            and str(getattr(config, "dev_actor", "")).casefold() == "haohao-end",
            "one official test PR, one repository, actor Haohao-end",
        )
        active = (
            config.auth_valid is True
            and config.active_repos == [repo]
            and repo in config.github_repos
        )
        record("github_installation", active,
               "installation authorization resolved for the configured repository" if active else "test repository is not installation-authorized")
        running = watcher._task is not None and not watcher._task.done()
        record("single_writer", running,
               "one serial local Watcher running" if running else "local Watcher is not running")

        feishu_state = feishu_source.state
        record(
            "feishu",
            not feishu_state.stale and bool(feishu_state.last_success),
            "fresh OAuth-backed device snapshot" if not feishu_state.stale else feishu_source.last_error,
        )
        oauth_status = feishu_source.authorization_status()
        oauth_state = oauth_status.get("state", "")
        oauth_ok = (oauth_state == "ready"
                    and oauth_status.get("refresh_token_valid") is True)
        oauth_reason_parts = []
        if oauth_state == "reauthorization_required":
            oauth_reason_parts.append("user grant must be renewed")
        elif oauth_state == "temporary_failure":
            oauth_reason_parts.append("OAuth refresh temporarily unavailable")
        elif oauth_state == "in_flight":
            oauth_reason_parts.append("OAuth refresh in progress")
        elif oauth_state not in ("ready", ""):
            reason_raw = oauth_status.get("reason")
            if reason_raw:
                oauth_reason_parts.append(str(reason_raw))
            else:
                oauth_reason_parts.append(f"OAuth state={oauth_state!r}")
        oauth_access_valid = oauth_status.get("access_token_valid", False)
        oauth_refresh_valid = oauth_status.get("refresh_token_valid", False)
        oauth_detail = []
        if oauth_access_valid:
            oauth_detail.append("access token valid")
        else:
            oauth_detail.append("access token expired")
        if oauth_refresh_valid:
            oauth_detail.append("refresh token可续期")
        else:
            oauth_detail.append("refresh token不可续期")
        if not oauth_ok and not oauth_reason_parts:
            oauth_reason_parts.append(
                "ready with a valid refresh token is the only usable state"
            )
        record(
            "feishu_oauth", oauth_ok,
            "; ".join(oauth_reason_parts) if oauth_reason_parts
            else f"OAuth usable ({'; '.join(oauth_detail)})",
            blocking=False,
        )
        policy_status = policy.repo_policy_status(repo)
        policy_ok = (
            isinstance(policy_status, dict)
            and policy_status.get("authorized") is True
            and policy_status.get("machines_yaml_status") == "valid"
            and policy_status.get("test_reviewers_yaml_status") == "valid"
        )
        record("repository_policy", policy_ok,
               str(policy_status.get("blocking_reason") or policy_status.get("status") or "policy unavailable"))
        machine = policy.get_machine(config.dev_machine, repo=repo)
        machine_identity = policy.machine_identity(machine, repo) if machine is not None else {}
        identity_ok = bool(
            machine is not None
            and machine_identity.get("confirmed") is True
            and machine_identity.get("stale") is False
            and machine_identity.get("addresses")
        )
        record("test_machine_identity", identity_ok,
               str(machine_identity.get("reason") or machine_identity.get("status") or "machine not authorized"))

        pr_ok = False
        stage = "unavailable"
        pr_snapshot = None
        comments = None
        try:
            pr_snapshot = await github.get_pr(repo, pr_number)
            comments = await github.get_issue_comments(repo, pr_number)
            state = await proxy.read_hidden_state(repo, pr_number)
            stage = str(state.get("status", "uninitialized")) if isinstance(state, dict) else "uninitialized"
            head = (pr_snapshot.get("head") or {}).get("sha") if isinstance(pr_snapshot, dict) else None
            pr_ok = bool(
                isinstance(pr_snapshot, dict)
                and pr_snapshot.get("number") == pr_number
                and pr_snapshot.get("state") == "open"
                and pr_snapshot.get("merged") is False
                and pr_snapshot.get("draft") is False
                and _is_test_only_pr(pr_snapshot)
                and isinstance(head, str)
            )
            author = pr_snapshot.get("user") if isinstance(pr_snapshot, dict) else None
            author_login = author.get("login") if isinstance(author, dict) else None
            author_id = author.get("id") if isinstance(author, dict) else None
            actor_id = getattr(config, "dev_actor_id", None)
            if (not isinstance(author_login, str)
                    or author_login.casefold() != str(config.dev_actor).casefold()
                    or isinstance(author_id, bool)
                    or not isinstance(author_id, int)
                    or (actor_id is not None and str(author_id) != str(actor_id))):
                pr_ok = False
                config.dev_actor_id = None
            else:
                config.dev_actor_id = str(author_id)
            record("test_pr_scope", pr_ok,
                   "configured TEST ONLY PR is open and owned by the configured account"
                   if pr_ok else "configured PR failed ownership, lifecycle, or TEST ONLY validation")
        except Exception as exc:
            record("test_pr_scope", False, type(exc).__name__)

        agent_core_ok = False
        agent_core_reason = "test machine policy is unavailable"
        if machine is not None and identity_ok:
            # Probe every currently confirmed endpoint of the authorized test
            # machine, not just the primary node_host. A machine may publish
            # multiple Feishu addresses (e.g. 深圳/北京) and any single
            # unreachable one must not fail readiness while another endpoint
            # passes repository authorization, identity, authentication and
            # full component-compatibility verification.
            try:
                if isinstance(pr_snapshot, dict) and isinstance(comments, list):
                    components, component_reason = await _readyz_review_components(
                        controller, repo, pr_number, pr_snapshot, comments,
                    )
                else:
                    components, component_reason = (
                        [], "current Review context is unavailable",
                    )
                if not components:
                    agent_core_reason = component_reason
                else:
                    groups = controller._get_machine_groups_for_components(
                        components, repo,
                    )
                    # Scope strictly to the authorized test machine; never
                    # authenticate or probe another machine's endpoints.
                    target_group = next((
                        group for group in (groups if isinstance(groups, list) else [])
                        if isinstance(group, dict)
                        and str(group.get("alias", "")) == machine.alias
                    ), None)
                    requested_ids = {
                        item.get("component_id") for item in components
                        if isinstance(item, dict)
                        and isinstance(item.get("component_id"), str)
                    }
                    try:
                        endpoint_rows = controller._policy_machine_endpoints(
                            machine, repo,
                        )
                    except Exception:
                        endpoint_rows = []
                    endpoints = [
                        str(row.get("ip", "")) for row in endpoint_rows
                        if isinstance(row, dict) and row.get("ip")
                    ]
                    if target_group is None:
                        agent_core_reason = (
                            "the authorized test machine is not present in the "
                            "current repository machine policy"
                        )
                    elif not endpoints:
                        agent_core_reason = (
                            "the authorized test machine has no current confirmed "
                            "endpoint"
                        )
                    else:
                        async def _probe_one_endpoint(
                            endpoint_ip: str,
                        ) -> tuple[bool, str]:
                            # Probe exactly one endpoint through the existing
                            # verification method so each address is judged
                            # independently. A slow/unreachable endpoint (e.g.
                            # 北京) must not delay a reachable one (e.g. 深圳).
                            group_copy = dict(target_group)
                            group_copy["verification_endpoints"] = [endpoint_ip]
                            try:
                                result = await controller._machine_groups_verify_endpoints(
                                    [group_copy], repo, components,
                                    force_refresh=True,
                                )
                            except Exception as exc:
                                return False, type(exc).__name__
                            group = next((
                                item for item in result
                                if isinstance(item, dict)
                                and str(item.get("alias", "")) == machine.alias
                            ), None)
                            if group is None:
                                return False, "endpoint verification produced no result"
                            if (group.get("repo_authorized") is not True
                                    or group.get("identity_confirmed") is not True):
                                blocking = group.get("blocking_reasons", [])
                                return False, "; ".join(
                                    str(item) for item in blocking
                                    if item
                                ) or "machine identity or repository authorization is not confirmed"
                            covered = next((
                                item for item in group.get("verified_endpoints", [])
                                if isinstance(item, dict)
                                and requested_ids.issubset(
                                    set(item.get("component_ids", []))
                                )
                            ), None) if isinstance(
                                group.get("verified_endpoints"), list) else None
                            if covered is not None:
                                return True, ""
                            diagnostics = group.get("endpoint_diagnostics", [])
                            reasons = [
                                str(row.get("reason")) for row in diagnostics
                                if isinstance(row, dict) and row.get("reason")
                            ] if isinstance(diagnostics, list) else []
                            return False, "; ".join(dict.fromkeys(reasons)) or (
                                "endpoint did not pass full component compatibility "
                                "verification"
                            )

                        pending = {
                            asyncio.create_task(_probe_one_endpoint(endpoint_ip))
                            for endpoint_ip in endpoints
                        }
                        endpoint_reasons: list[str] = []
                        while pending:
                            done, pending = await asyncio.wait(
                                pending, return_when=asyncio.FIRST_COMPLETED,
                            )
                            for task in done:
                                try:
                                    endpoint_ok, endpoint_reason = task.result()
                                except Exception as exc:
                                    endpoint_ok, endpoint_reason = (
                                        False, type(exc).__name__,
                                    )
                                if endpoint_ok:
                                    agent_core_ok = True
                                    agent_core_reason = (
                                        "an authorized test machine endpoint passed "
                                        "repository, identity, authentication and "
                                        "full component compatibility verification"
                                    )
                                elif endpoint_reason:
                                    endpoint_reasons.append(endpoint_reason)
                            if agent_core_ok:
                                # Stop waiting on slower (e.g. unreachable)
                                # endpoints as soon as one endpoint verifies.
                                for task in pending:
                                    task.cancel()
                                if pending:
                                    await asyncio.gather(
                                        *pending, return_exceptions=True,
                                    )
                                pending = set()
                                break
                        if not agent_core_ok:
                            agent_core_reason = "; ".join(dict.fromkeys(
                                endpoint_reasons,
                            )) or (
                                "no authorized test machine endpoint passed full "
                                "verification"
                            )
            except Exception as exc:
                agent_core_reason = type(exc).__name__
        record("agent_core", agent_core_ok, agent_core_reason)
        cos_ok = bool(config.deploy_evidence_enabled and all((
            config.cos_region, config.cos_bucket,
            config.cos_secret_id, config.cos_secret_key,
        )))
        record(
            "cos_configuration", cos_ok,
            "COS credentials and evidence bucket configured" if cos_ok
            else "attachment evidence is unavailable; review/command processing remains available",
            blocking=False,
        )
        record(
            "attachment_ingress", evidence_service is not None,
            "availability is checked when an attachment acceptance operation begins"
            if evidence_service is not None else "attachment evidence is disabled by configuration",
            blocking=False,
        )

        ready = all(
            item["ok"] for item in checks.values() if item["blocking"]
        )
        return JSONResponse(
            {"status": "ready" if ready else "not_ready", "repository": repo,
             "pr": pr_number, "stage": stage, "checks": checks},
            status_code=200 if ready else 503,
        )

    @app.middleware("http")
    async def development_write_scope(request, call_next):
        if development_scope is None:
            return await call_next(request)
        if request.url.path == "/webhook":
            return JSONResponse({"detail": "webhook disabled in local dev mode"}, status_code=404)
        if request.url.path.startswith("/api/evidence/"):
            match = re.match(
                r"^/api/evidence/([^/]+)/([^/]+)/pulls/([1-9][0-9]*)(?:/|$)",
                request.url.path,
            )
            if match is None:
                return JSONResponse({"detail": "not found"}, status_code=404)
            request_repo = f"{match.group(1)}/{match.group(2)}"
            if not _within_development_scope(config, request_repo, int(match.group(3))):
                return JSONResponse({"detail": "not found"}, status_code=404)
        return await call_next(request)

    app.include_router(webhook_router)
    app.include_router(evidence_router)
    return app



async def _periodic_feishu_sync(
    source: FeishuMachineSource, policy: Policy, repos: list[str],
) -> None:
    # Start immediately in the background so Wiki downtime cannot hold up PR
    # comments, test results or attachment uploads during application startup.
    next_run = time.monotonic()
    while True:
        delay = next_run - time.monotonic()
        if delay > 0:
            await asyncio.sleep(delay)
        try:
            if await source.sync():
                # Each repository keeps its own main-branch policy snapshots.
                for repo in tuple(repos):
                    try:
                        policy.get_machines(repo=repo)
                    except Exception as exc:
                        logger.warning(
                            "Feishu policy identity projection failed repo=%s reason=%s",
                            repo, type(exc).__name__,
                        )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # A transient network, schema, or policy projection error must not
            # terminate the hourly sync loop.
            logger.warning("Feishu periodic sync iteration failed: %s", type(exc).__name__)
        next_run += FEISHU_SYNC_INTERVAL_SECONDS
        while next_run <= time.monotonic():
            next_run += FEISHU_SYNC_INTERVAL_SECONDS


async def _periodic_feishu_token_maintenance(source: FeishuMachineSource) -> None:
    """Maintain OAuth credentials separately from the hourly document read."""
    last_reported_error = None
    while True:
        try:
            await source.ensure_access_token()
            last_reported_error = None
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            reason = str(exc) if isinstance(exc, FeishuSyncError) else type(exc).__name__
            if reason != last_reported_error:
                logger.warning("FEISHU_OAUTH_MAINTENANCE_FAILED reason=%s", reason)
            last_reported_error = reason
        await asyncio.sleep(FEISHU_TOKEN_MAINTENANCE_INTERVAL_SECONDS)


def main():
    config = load_config()
    app = create_app(config)
    uvicorn.run(app, host=config.host, port=config.port, log_level="info")


if __name__ == "__main__":
    main()
