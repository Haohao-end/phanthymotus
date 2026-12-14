"""GitHub command watcher — polls PR comments using `POLL_INTERVAL_SECONDS`.

This is the ONLY active poller for Deploy Approval. It polls configured
repositories/open PRs, reads comments, identifies commands newer than the
hidden-state cursor, and dispatches them one at a time to the Deploy Controller.

No SQLite, no Redis, no local cursor file, no comment lease, no DB persistence.
Single serial worker — no asyncio.gather for mutating PR work.

Safety rules:
- Never write stale local hidden state over Controller output.
- Cursor-only mutation must fresh-read hidden state from GitHub and preserve
  exact visible markdown.
- After dispatching one valid command, stop processing that PR for this cycle.
- Next cycle starts with fresh GitHub state.
- Transient command failure -> no cursor advance and no later command processing
  in same PR cycle.
"""

from __future__ import annotations

import asyncio
import json
import time
import logging
import re
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlparse

from . import commands as commands_mod
from .config import Config, DEFAULT_GITHUB_REPOS, resolve_authorized_repos
from .github_client import (
    GitHubClient, GitHubError, GitHubRateLimitError, GitHubTransientError,
)
from .github_state_proxy import (
    HIDDEN_STATE_MARKER, GitHubStateProxy, GitHubStateProxyError,
    development_pr_scope, excluded_pr_scopes, pr_scope_allows,
)
from .review_comment_parser import (
    BUILD_HEADING, CODE_REVIEW_HEADING, PR_REVIEW_MARKER,
)

logger = logging.getLogger(__name__)
PR_RECONCILE_CACHE_SECONDS = 120.0
MACHINE_PROJECTION_REFRESH_SECONDS = 300.0
OPEN_PR_LIST_REFRESH_SECONDS = 30.0
OPEN_PR_SNAPSHOT_MAX_AGE_SECONDS = 120.0
OPEN_PR_LIST_QUERY_TIMEOUT_SECONDS = 300.0
OPEN_PR_LIST_FAILURE_MAX_BACKOFF_SECONDS = 300.0
PRIORITY_BASELINE_RETRY_BASE_SECONDS = 30.0
PRIORITY_BASELINE_RETRY_MAX_SECONDS = 300.0
# Ready-evidence reconcile pacing. Every item is one repo/PR hint, so the
# queue is bounded per PR and never scans the whole repository.
EVIDENCE_SYNC_RETRY_BASE_SECONDS = 30.0
EVIDENCE_SYNC_RETRY_MAX_SECONDS = 300.0
EVIDENCE_SYNC_QUEUE_MAX = 128
EVIDENCE_SYNC_STARTUP_SEED_PER_REPO = 32
# Bounded bookkeeping for recent-command notices, so a long-running watcher
# never grows these sets without limit.
RECENT_COMMAND_NOTICE_MAX = 1024
CANONICAL_STATUS_LABELS = frozenset({
    "status: review-required",
    "status: reviewing",
    "status: deploy-ready",
    "status: deploy-requested",
    "status: deploying",
    "status: testing",
    "status: acceptance-required",
    "status: succeeded",
    "status: failed",
})
ACTIVE_PROJECTION_STATUS_LABELS = frozenset({
    "status: reviewing",
    "status: deploy-ready",
    "status: deploy-requested",
    "status: deploying",
    "status: testing",
    "status: acceptance-required",
})


class DeployCommandError(Exception):
    """Raised when a command cannot be processed."""


def _github_failure_reason(exc: Exception) -> str:
    if isinstance(exc, GitHubRateLimitError):
        return "github_rate_limited"
    if isinstance(exc, GitHubTransientError):
        return "github_transient_or_timeout"
    if isinstance(exc, GitHubError) and exc.status_code is not None:
        return f"github_http_{exc.status_code}"
    return type(exc).__name__


_REJECTION_CODES = {
    "unknown_argument": "unknown_argument",
    "extra_parameter": "extra_parameter",
    "missing_machine_value": "invalid_parameter",
    "invalid_ip_format": "invalid_parameter",
    "missing_parameter": "missing_parameter",
    "invalid_parameter": "invalid_parameter",
    "duplicate_argument": "duplicate_argument",
    "invalid_arguments": "invalid_arguments",
    "parameter_error": "parameter_error",
    "command_not_found": "command_not_found",
    "unknown_command": "command_not_found",
    "machine_not_found": "machine_not_found",
    "machine_selector_not_found": "machine_not_found",
    "unknown_machine": "machine_not_found",
    "machine_not_unique": "machine_not_unique",
    "machine_ambiguous": "machine_not_unique",
    "ambiguous_machine": "machine_not_unique",
    "ambiguous_ip": "machine_not_unique",
    "permission_denied": "permission_denied",
    "machine_not_authorized": "permission_denied",
    "machine_unauthorized": "permission_denied",
    "unauthorized_machine": "permission_denied",
    "machine_permission_denied": "permission_denied",
    "machine_access_denied": "permission_denied",
    "machine_authorization_failed": "permission_denied",
    "owner_not_authorized": "permission_denied",
    "machine_owner_required": "permission_denied",
    "machine_owner_not_authorized": "permission_denied",
    "actor_not_machine_owner": "permission_denied",
    "machine_incompatible": "machine_incompatible",
    "incompatible_machine": "machine_incompatible",
    "component_incompatible": "machine_incompatible",
    "target_unsupported": "machine_incompatible",
    "platform_mismatch": "machine_incompatible",
    "head_changed": "head_changed",
    "round_changed": "head_changed",
    "pr_closed": "pr_closed",
    "pr_not_open": "pr_closed",
    "pr_merged": "pr_merged",
    "merged_pr": "pr_merged",
    "pr_draft": "pr_draft",
    "pr_is_draft": "pr_draft",
    "draft_pr": "pr_draft",
    "state_not_allowed": "state_not_allowed",
    "current_state_not_allowed": "state_not_allowed",
    "lifecycle_state_not_allowed": "state_not_allowed",
    "invalid_lifecycle_state": "state_not_allowed",
    "command_not_allowed_in_state": "state_not_allowed",
    "repository_policy_unavailable": "repository_policy_unavailable",
    "repo_policy_unavailable": "repository_policy_unavailable",
    "policy_unavailable": "repository_policy_unavailable",
    "repository_policy_missing": "repository_policy_unavailable",
    "repository_policy_not_configured": "repository_policy_unavailable",
    "repo_policy_missing": "repository_policy_unavailable",
    "machines_yaml_unavailable": "repository_policy_unavailable",
    "machine_policy_unavailable": "repository_policy_unavailable",
}

def _stable_error_code(value: str) -> str:
    """Normalize a stable code while retaining its stable suffix for display."""
    if not isinstance(value, str):
        return ""
    code = value.strip().split(":", 1)[0].strip().casefold().replace("-", "_")
    return code


def _exception_code(exc: Exception | None) -> str:
    if exc is None:
        return ""
    for name in ("code", "error_code", "stable_code"):
        value = getattr(exc, name, None)
        if isinstance(value, str) and value.strip():
            return value.strip()
    raw = str(exc).strip()
    code = _stable_error_code(raw)
    return raw if code in _REJECTION_CODES else ""


def _command_kind(cmd) -> str:
    """Public command name for a parsed/queued command (never empty)."""
    kind = getattr(cmd, "kind", "") or ""
    if kind and kind != "unknown":
        return kind
    return getattr(cmd, "intent", "") or "unknown"


def _needs_initial_comment_baseline(state: dict | None) -> bool:
    """Determine if a PR needs an initial comment baseline cycle.

    Returns True when:
    1. state is None (never observed)
    2. state exists but is the "empty reconcile" state:
       last_processed_comment_id == 0
       command.comment_id == 0
       command.kind == ""
       command.phase == "completed"
       command.args == {}

    This allows recovery when baseline persistence failed silently.
    """
    if state is None:
        return True
    if not isinstance(state, dict):
        return False
    if state.get("last_processed_comment_id") != 0:
        return False
    cmd = state.get("command")
    if not isinstance(cmd, dict):
        return False
    if cmd.get("comment_id") != 0:
        return False
    if cmd.get("kind") != "":
        return False
    if cmd.get("phase") != "completed":
        return False
    if cmd.get("args") != {}:
        return False
    return True


def _top_level_command(text: str, name: str) -> str:
    """Return a recognized top-level special command line, if present."""
    expected = "/" + name
    for line in commands_mod._iter_top_level_command_lines(text or ""):
        if line.split(None, 1)[0].lower() == expected:
            return line
    return ""


class GitHubCommandWatcher:
    """Polls PR comments using `POLL_INTERVAL_SECONDS` and dispatches commands.

    Exactly one serial command worker. Processes comments in ascending order.
    """

    def __init__(
        self,
        config: Config,
        proxy: GitHubStateProxy,
        controller: object,
        github: GitHubClient | None = None,
        github_auth: object | None = None,
    ):
        self.config = config
        self.proxy = proxy
        self.controller = controller
        self._github = github
        self._github_auth = github_auth
        self._auth_refresh_interval = 120  # seconds
        self._last_auth_refresh = -1.0  # never refreshed
        self._auth_refresh_in_progress = False
        self._monotonic = time.monotonic  # deterministic clock source
        self._task: asyncio.Task | None = None
        self._recent_discovery_task: asyncio.Task | None = None
        self._open_pr_listing_scheduler_task: asyncio.Task | None = None
        self._repository_policy_refresh_task: asyncio.Task | None = None
        self._repository_policy_refresh_repo_tasks: dict[str, asyncio.Task] = {}
        self._running = False
        # Repos newly (re)activated by an auth refresh.  Each is baselined
        # (cursor = max observed comment id, no dispatch) before normal
        # command processing resumes, so preexisting comments never execute
        # as fresh approvals.
        self._pending_baseline_repos: set[str] = set()
        # Fixed UTC boundary for each active authorization generation. A slow
        # baseline must not move the boundary forward and absorb new commands.
        self._repo_baseline_cutoff_utc: dict[str, datetime] = {}
        # Ready-for-review webhook times are transient scheduling boundaries;
        # successful baselining consumes them without adding persistent state.
        self._ready_for_review_at: dict[tuple[str, int], datetime] = {}
        # Per-repo set of PRs already baselined in the current
        # pending-generation. Prevents rebaselining PRs that
        # already succeeded this generation.
        self._baseline_progress: dict[str, set[int]] = {}
        # Bounded polling cursors: repository order rotates each cycle, while
        # each repository resumes its ordinary scan position in PR-number order.
        self._repo_poll_cursor = 0
        self._pr_scan_cursor: dict[str, int] = {}
        self._recent_pr_cursor: dict[str, int] = {}
        self._active_pr_cursor: dict[str, int] = {}
        self._draft_pr_cursor: dict[str, int] = {}
        self._normal_pr_lane_cursor: dict[str, int] = {}
        self._draft_label_attempts: dict[tuple[str, int], int] = {}
        self._draft_label_retry_after: dict[tuple[str, int], float] = {}
        self._ordinary_pr_scan_retries: dict[tuple[str, int], dict] = {}
        # Bounded backoff for request_deploy notice recovery. A committed
        # application whose owner-notice state cannot be confirmed must be
        # re-verified, but not by hammering GitHub every poll and not by
        # blocking other PRs. Keyed by (repo, pr, source comment).
        self._request_deploy_recovery_retry: dict[tuple[str, int, int], dict] = {}
        # Scheduling hints only. Selected PRs still pass through fresh
        # authorization, HEAD, cursor, and compare-and-swap checks.
        self._pr_reconcile_cache: dict[tuple[str, int], dict] = {}
        self._last_ordinary_pr_skips = 0
        self._priority_pr_queue: deque[tuple[str, int]] = deque()
        self._priority_pr_set: set[tuple[str, int]] = set()
        # Trusted review hints stay schedulable even when the bounded command
        # queue is full. They are still executed by the same serial writer.
        self._review_pr_pending: deque[tuple[str, int]] = deque()
        self._review_pr_pending_set: set[tuple[str, int]] = set()
        self._review_pr_failures: dict[tuple[str, int], int] = {}
        self._review_pr_retry_after: dict[tuple[str, int], float] = {}
        self._priority_source_repo_cursor: dict[str, int] = {}
        self._priority_pr_enqueued_at: dict[tuple[str, int], float] = {}
        self._priority_pr_sources: dict[tuple[str, int], str] = {}
        self._priority_generation = 0
        self._priority_baseline_failures: dict[tuple[str, int], int] = {}
        self._priority_pr_retry_after: dict[tuple[str, int], float] = {}
        # GitHub's server-provided Retry-After is a hard floor and must survive
        # command, Review, webhook, queue promotion, and baseline retry events.
        self._priority_pr_github_retry_after: dict[tuple[str, int], float] = {}
        self._priority_baseline_external_bypassed: set[tuple[str, int]] = set()
        self._new_pr_initialization_attempts: dict[tuple[str, int], int] = {}
        self._new_pr_initialization_retry_after: dict[tuple[str, int], float] = {}
        self._new_pr_initialization_snapshot: dict[tuple[str, int], tuple] = {}
        self._machine_projection_versions: dict[str, object] = {}
        self._machine_refresh_pending: dict[str, dict] = {}
        self._machine_refresh_pr_versions: dict[tuple[str, int], object] = {}
        self._machine_refresh_task_records: dict[tuple[str, int], dict] = {}
        self._machine_refresh_task_serial = 0
        self._machine_refresh_last_results: dict[tuple[str, int], dict] = {}
        self._machine_refresh_last_log: dict[tuple[str, int], dict] = {}
        self._machine_refresh_failures: dict[tuple[str, int], int] = {}
        self._machine_refresh_retry_after: dict[tuple[str, int], float] = {}
        self._machine_version_api_missing_repos: set[str] = set()
        self._machine_version_failure_log_at: dict[str, float] = {}
        self._repository_policy_fingerprints: dict[str, str] = {}
        self._repository_policy_last_success_at: dict[str, str] = {}
        self._repository_policy_failure_log_at: dict[str, float] = {}
        # Initialized in start() under the running event loop (Python 3.9 safe).
        self._wakeup = None
        self._last_successful_cycle = None
        self._last_completed_scan_at = None
        self._last_scan_duration = None
        self._last_scan_failure_reasons: list[str] = []
        self._last_scan_slow_reason = None
        self._current_scan_started = None
        self._current_scan_stage = None
        self._current_scan_repo = None
        self._current_scan_pr = None
        self._scan_failure_reasons: list[str] = []
        self._last_driver_poll = None
        self._repo_backlog: dict[str, dict] = {}
        self._last_pr_attempt: dict[tuple[str, int], dict] = {}
        self._recent_command_records: dict[tuple[str, int, int], dict] = {}
        self._latest_recent_command_key: tuple[str, int, int] | None = None
        self._recent_discovery_stats: dict[str, int] = {
            "recent_comments_received": 0,
            "foreign_bot_filtered": 0,
            "invalid_issue_url": 0,
            "invalid_timestamp": 0,
            "unknown_command": 0,
            "baseline_cutoff_filtered": 0,
            "baseline_cutoff_unavailable": 0,
            "baseline_rejection_notices": 0,
            "discovery_deferred": 0,
            "eligible_commands": 0,
            "newly_discovered_prs": 0,
            "priority_queued": 0,
            "priority_retry": 0,
        }
        self._priority_item_failures: dict[tuple[str, int], int] = {}
        # Insertion-ordered maps used as bounded sets: the oldest entry is
        # evicted first so a long-running watcher never grows without limit.
        self._posted_error_replies: dict[tuple[str, int, int], None] = {}
        self._confirmed_command_results: dict[tuple[str, int, int], str] = {}
        # Commands that arrived before the fixed authorization baseline. They
        # must never execute, but they are not silently dropped: each one gets
        # exactly one rejection notice after its PR baseline completes.
        self._pending_baseline_notices: dict[tuple[str, int, int], None] = {}
        self._recent_discovery_at: dict[str, str] = {}
        self._recent_discovery_monotonic: dict[str, float] = {}
        self._recent_discovery_last_failure: dict[str, str | None] = {}
        # The first successful recent-comment read seeds this watermark. Only
        # later comments with larger immutable GitHub IDs qualify as newly
        # arrived commands for the one-shot baseline retry exception.
        self._recent_comment_id_watermark: dict[str, int] = {}
        self._cycle_durations: deque[float] = deque(maxlen=100)
        self._pr_durations: deque[float] = deque(maxlen=200)
        self._last_evidence_projection: dict[tuple[str, int], tuple[str, float]] = {}
        self._evidence_projection_priority_deferred_this_cycle = False
        # Ready-evidence reconcile hints. One entry per repo/PR; the serial
        # worker decides what is missing from persisted records, so a hint is
        # only a scheduling nudge and never an instruction.
        self._evidence_sync_queue: deque[tuple[str, int]] = deque()
        self._evidence_sync_set: set[tuple[str, int]] = set()
        self._evidence_sync_active: set[tuple[str, int]] = set()
        self._evidence_sync_work: dict[tuple[str, int], dict] = {}
        self._evidence_sync_failures: dict[tuple[str, int], int] = {}
        self._evidence_sync_retry_after: dict[tuple[str, int], float] = {}
        self._evidence_sync_seeded_repos: set[str] = set()
        # Read-only full-list queries run independently per authorized repo.
        # Their immutable snapshots are only scheduling hints; the serial
        # writer still re-reads each selected PR before any lifecycle write.
        self._open_pr_listing_tasks: dict[str, asyncio.Task] = {}
        self._open_pr_listing_snapshots: dict[str, dict] = {}
        self._open_pr_listing_next_attempt: dict[str, float] = {}
        self._open_pr_listing_failures: dict[str, int] = {}
        self._open_pr_listing_generation: dict[str, int] = {}
        self._open_pr_listing_status: dict[str, dict] = {}

    async def _validated_current_summary_cos_links(self, repo: str, pr_number: int) -> set[str]:
        """Return one-year COS URLs present in the trusted current Summary."""
        store = getattr(getattr(self.controller, "evidence_service", None), "store", None)
        if store is None or not callable(getattr(store, "download_url_expiry", None)):
            return set()
        pr = await self.proxy.get_pr(repo, pr_number)
        state = await self.proxy.read_hidden_state(repo, pr_number)
        lifecycle = await self.proxy.find_trusted_lifecycle_comment(repo, pr_number)
        if (not isinstance(pr, dict) or pr.get("state") != "open" or pr.get("merged")
                or not isinstance(state, dict)
                or not isinstance(lifecycle, dict)
                or (pr.get("head") or {}).get("sha") != state.get("head_sha")):
            return set()
        body = lifecycle.get("body", "")
        if not isinstance(body, str) or HIDDEN_STATE_MARKER not in body:
            return set()
        visible = body.split(HIDDEN_STATE_MARKER, 1)[0]
        urls = set(re.findall(r"<(https://[^<>\s]+)>", visible))
        if not urls:
            return set()

        objects = []
        metadata = state.get("cos")
        if isinstance(metadata, dict):
            object_key = metadata.get("object_key", "")
            try:
                from .cos_client import CosClient
                CosClient.validate_object_key(repo, pr_number, state["head_sha"], object_key)
            except (KeyError, TypeError, ValueError):
                pass
            else:
                if (isinstance(metadata.get("sha256"), str)
                        and re.fullmatch(r"[0-9a-f]{64}", metadata["sha256"])
                        and type(metadata.get("size")) is int and metadata["size"] > 0):
                    objects.append((object_key, object_key.rsplit("/", 1)[-1], None))

        try:
            from .evidence_models import round_id_for_state
            from .evidence_store import build_attachment_key
            current_round = round_id_for_state(state)
            records = await self.proxy.read_evidence_records(repo, pr_number)
        except (GitHubStateProxyError, ValueError, TypeError):
            return set()
        for record in records:
            if record.get("kind") != "attachment":
                continue
            item = record.get("data")
            if (not isinstance(item, dict) or item.get("status") != "ready"
                    or item.get("actor_verified") is not True
                    or item.get("head_sha") != state.get("head_sha")
                    or item.get("round_id") != current_round
                    or not isinstance(item.get("sha256"), str)
                    or re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is None
                    or type(item.get("size")) is not int or item["size"] <= 0):
                continue
            attachment_id = item.get("attachment_id")
            filename = item.get("filename")
            try:
                expected_key = build_attachment_key(
                    repo, pr_number, state["head_sha"], current_round,
                    attachment_id, item.get("created_at", ""), filename,
                )
            except (TypeError, ValueError):
                continue
            if item.get("object_key") == expected_key:
                objects.append((expected_key, filename, attachment_id))

        valid = set()
        for url in urls:
            for key, filename, attachment_id in objects:
                if store.download_url_expiry(
                        url, key=key, filename=filename, attachment_id=attachment_id) is not None:
                    valid.add(url)
                    break
        return valid

    def enqueue_pr(
        self, repo: str, pr_number: int, *, action=None, event_updated_at=None,
    ) -> bool:
        """Prioritize an authorized PR using only validated webhook hints."""
        if (not isinstance(repo, str)
                or not getattr(self.config, "auth_valid", False)
                or repo not in self.config.active_repos
                or repo not in self.config.github_repos
                or type(pr_number) is not int
                or pr_number <= 0):
            return False
        item = (repo, pr_number)
        if action == "ready_for_review":
            ready_at = self._parse_comment_time(event_updated_at)
            if ready_at is None:
                reason = (
                    "missing" if event_updated_at is None
                    or isinstance(event_updated_at, str) and not event_updated_at.strip()
                    else "invalid"
                )
                ready_at = datetime.now(timezone.utc)
                logger.warning(
                    "watcher ready_for_review timestamp fallback reason=%s",
                    reason,
                )
            previous_ready_at = self._ready_for_review_at.get(item)
            if previous_ready_at is None or ready_at > previous_ready_at:
                self._ready_for_review_at[item] = ready_at
            while len(self._ready_for_review_at) > 4096:
                oldest = min(
                    self._ready_for_review_at,
                    key=self._ready_for_review_at.get,
                )
                self._ready_for_review_at.pop(oldest, None)
        elif action == "converted_to_draft":
            self._ready_for_review_at.pop(item, None)
            self._baseline_progress.get(repo, set()).discard(pr_number)
        was_queued = item in self._priority_pr_queue
        previous_source = self._priority_pr_sources.get(item)
        queued = self._queue_priority_pr(item, "webhook")
        priority_changed = queued and (
            not was_queued or previous_source != self._priority_pr_sources.get(item)
        )
        if priority_changed:
            self._priority_generation += 1
            self._signal_wakeup()
        return queued

    def _development_target(self) -> tuple[str, int] | None:
        if getattr(self.config, "deploy_approval_mode", "production") != "dev":
            return None
        scope = development_pr_scope(self.config)
        return scope if scope is not None else ("", -1)

    def _development_pr_allowed(self, repo: str, pr_number: int) -> bool:
        """One scope contract for both local dev and production exclusions.

        Dev mode handles exactly the designated PR. Production may exclude a
        PR that another environment is accepting locally, and every other PR
        stays eligible. This never relies on CAS or comment dedupe.
        """
        if getattr(self.config, "deploy_approval_mode", "production") == "dev":
            target = development_pr_scope(self.config)
            if target is None:
                return False
            return (target[0] == repo.casefold() and target[1] == pr_number)
        if not excluded_pr_scopes(self.config):
            return True
        return pr_scope_allows(self.config, repo, pr_number)

    def _development_actor_allowed(self, comment: dict) -> bool:
        if getattr(self.config, "deploy_approval_mode", "production") != "dev":
            return True
        user = comment.get("user") if isinstance(comment, dict) else None
        login = user.get("login") if isinstance(user, dict) else None
        user_id = user.get("id") if isinstance(user, dict) else None
        actor = getattr(self.config, "dev_actor", "")
        actor_id = getattr(self.config, "dev_actor_id", None)
        return (
            isinstance(login, str) and isinstance(actor, str) and bool(actor)
            and login.casefold() == actor.casefold()
            and isinstance(actor_id, str) and actor_id.isdigit()
            and not isinstance(user_id, bool) and str(user_id) == actor_id
        )

    def _queue_priority_pr(self, item: tuple[str, int], source: str) -> bool:
        """Requeue one PR hint without duplicates, preserving its strongest trigger."""
        if (isinstance(item, tuple) and len(item) == 2
                and isinstance(item[0], str)
                and type(item[1]) is int
                and not self._development_pr_allowed(item[0], item[1])):
            return False
        source_rank = self._priority_source_rank
        if source == "machine":
            # Machine projection has its own bounded pending scheduler and must
            # never acquire command-queue retry or cursor semantics.
            return False
        if source == "review":
            return self._queue_review_pr(item)
        if item in self._priority_pr_queue:
            current_source = self._priority_pr_sources.get(item, "webhook")
            if current_source == "review":
                # A command may promote the shared legacy hint, but the
                # independent Review responsibility remains schedulable.
                self._queue_review_pr(item)
            if source_rank(source) < source_rank(current_source):
                self._priority_pr_queue.remove(item)
                self._priority_pr_sources[item] = source
                insert_at = next((index for index, queued in enumerate(self._priority_pr_queue)
                                  if source_rank(
                                      self._priority_pr_sources.get(queued, "webhook"),
                                  ) > source_rank(source)), len(self._priority_pr_queue))
                self._priority_pr_queue.insert(insert_at, item)
            return True
        if len(self._priority_pr_queue) >= 128:
            evicted = next((queued for queued in reversed(self._priority_pr_queue)
                            if source_rank(
                                self._priority_pr_sources.get(queued, "webhook"),
                            ) > source_rank(source)), None)
            if evicted is None:
                return False
            self._priority_pr_queue.remove(evicted)
            self._priority_pr_set.discard(evicted)
            self._priority_pr_enqueued_at.pop(evicted, None)
            self._priority_pr_sources.pop(evicted, None)
            # Queue capacity is only a scheduling concern. Keep the retry
            # deadline so a later re-enqueue cannot make this PR run early.
        insert_at = next((index for index, queued in enumerate(self._priority_pr_queue)
                          if source_rank(
                              self._priority_pr_sources.get(queued, "webhook"),
                          ) > source_rank(source)), len(self._priority_pr_queue))
        self._priority_pr_queue.insert(insert_at, item)
        self._priority_pr_set.add(item)
        self._priority_pr_sources[item] = source
        self._priority_pr_enqueued_at[item] = self._monotonic()
        self._recent_discovery_stats["priority_queued"] += 1
        return True

    def _queue_review_pr(self, item: tuple[str, int]) -> bool:
        """Keep trusted review work recoverable outside the command queue cap."""
        if (isinstance(item, tuple) and len(item) == 2
                and isinstance(item[0], str)
                and type(item[1]) is int
                and not self._development_pr_allowed(item[0], item[1])):
            return False
        if item in self._review_pr_pending_set:
            return True
        if (not isinstance(item, tuple) or len(item) != 2
                or not isinstance(item[0], str) or type(item[1]) is not int
                or item[1] <= 0):
            return False
        # This independent queue is bounded. When full, leave the source
        # comment unmarked so recent discovery and the ordinary PR comment
        # scan can recover it after capacity becomes available.
        if len(self._review_pr_pending) >= RECENT_COMMAND_NOTICE_MAX:
            return False
        self._review_pr_pending.append(item)
        self._review_pr_pending_set.add(item)
        self._recent_discovery_stats["priority_queued"] += 1
        return True

    def _retry_review_pr(
        self, item: tuple[str, int], reason: str, *, retry_after: float = 0.0,
    ) -> None:
        failures = self._review_pr_failures.get(item, 0) + 1
        self._review_pr_failures[item] = failures
        base = max(2.0, float(self.config.poll_interval_seconds))
        delay = min(300.0, base * (2 ** min(failures - 1, 5)))
        self._review_pr_retry_after[item] = max(
            self._monotonic() + delay,
            self._monotonic() + max(0.0, retry_after),
        )
        if not self._queue_review_pr(item):
            # The ordinary open-PR scan remains the durable recovery source
            # when the independent trusted-review queue is at its bound.
            self._clear_review_retry(item)
            return
        if failures & (failures - 1) == 0:
            logger.info(
                "watcher review PR retry deferred repo=%s pr=%s reason=%s failures=%s delay_seconds=%.1f retry_after_seconds=%.1f",
                item[0], item[1], reason, failures, delay, retry_after,
            )

    def _clear_review_retry(self, item: tuple[str, int]) -> None:
        self._review_pr_failures.pop(item, None)
        self._review_pr_retry_after.pop(item, None)

    def _forget_review_pr(self, item: tuple[str, int]) -> None:
        self._review_pr_pending_set.discard(item)
        while item in self._review_pr_pending:
            self._review_pr_pending.remove(item)
        self._clear_review_retry(item)
        if (item not in self._priority_pr_queue
                and self._priority_pr_sources.get(item) == "review"):
            self._priority_pr_set.discard(item)
            self._priority_pr_enqueued_at.pop(item, None)
            self._priority_pr_sources.pop(item, None)
            self._clear_priority_baseline_retry(item)
            self._clear_priority_item_retry(item)

    def _take_review_pr(self, item: tuple[str, int]) -> None:
        self._review_pr_pending_set.discard(item)
        while item in self._review_pr_pending:
            self._review_pr_pending.remove(item)

    def _priority_pr_pending(self, item: tuple[str, int]) -> bool:
        """Whether another queued PR responsibility owns this PR for now."""
        if (
            item in self._priority_pr_set
            and self._priority_pr_sources.get(item) != "review"
        ):
            return True
        retry_after = self._priority_pr_retry_deadline(item)
        # The deadline belongs to the PR work hint, not just to the command
        # record that happened to create it. Keep ordinary scans and Review
        # hints from bypassing it after queue eviction or source promotion.
        return self._monotonic() < retry_after

    def _has_ready_review_pr(self) -> bool:
        now = self._monotonic()
        return any(
            item in self._review_pr_pending_set
            and not self._priority_pr_pending(item)
            and now >= self._review_pr_retry_after.get(item, 0.0)
            and item[0] in self.config.active_repos
            and item[0] in self.config.github_repos
            for item in self._review_pr_pending
        )

    @staticmethod
    def _priority_source_rank(source: str) -> int:
        return {
            "command": 0,
            "review": 1,
            "webhook": 2,
            "machine": 3,
            "recent": 4,
            "initialization": 5,
        }.get(source, 5)

    def _retry_priority_baseline(self, item: tuple[str, int], source: str) -> None:
        """Back off an incomplete baseline without dropping its priority hint."""
        failures = self._priority_baseline_failures.get(item, 0) + 1
        self._priority_baseline_failures[item] = failures
        self._recent_discovery_stats["priority_retry"] += 1
        base = max(PRIORITY_BASELINE_RETRY_BASE_SECONDS,
                   float(self.config.poll_interval_seconds))
        delay = min(PRIORITY_BASELINE_RETRY_MAX_SECONDS,
                    base * (2 ** min(failures - 1, 8)))
        self._priority_pr_retry_after[item] = max(
            self._priority_pr_retry_after.get(item, 0.0),
            self._monotonic() + delay,
        )
        # Retain the deadline and one-shot external-command latch even when a
        # full shared queue cannot hold the hint. Recent discovery and ordinary
        # PR rotation recover it after the retry window.
        self._queue_priority_pr(item, source)
        logger.info(
            "watcher baseline retry deferred repo=%s pr=%s failures=%s delay_seconds=%.1f",
            item[0], item[1], failures, delay,
        )

    def _clear_priority_baseline_retry(self, item: tuple[str, int]) -> None:
        self._priority_baseline_failures.pop(item, None)
        self._priority_pr_retry_after.pop(item, None)
        self._prune_expired_priority_github_retry(item)
        self._priority_baseline_external_bypassed.discard(item)

    def _retry_priority_item(self, item: tuple[str, int], source: str, reason: str = "") -> None:
        """Back off a failed priority PR without dropping it, preventing starvation."""
        failures = self._priority_item_failures.get(item, 0) + 1
        self._priority_item_failures[item] = failures
        self._recent_discovery_stats["priority_retry"] += 1
        base = max(2.0, float(self.config.poll_interval_seconds))
        delay = min(60.0, base * (2 ** min(failures - 1, 4)))
        self._priority_pr_retry_after[item] = max(
            self._priority_pr_retry_after.get(item, 0.0),
            self._monotonic() + delay,
        )
        self._queue_priority_pr(item, source)
        logger.info(
            "watcher priority PR retry deferred repo=%s pr=%s reason=%s failures=%s delay_seconds=%.1f",
            item[0], item[1], reason, failures, delay,
        )

    def _clear_priority_item_retry(self, item: tuple[str, int]) -> None:
        self._priority_item_failures.pop(item, None)
        self._priority_pr_retry_after.pop(item, None)
        self._prune_expired_priority_github_retry(item)

    def _prune_expired_priority_github_retry(self, item: tuple[str, int]) -> None:
        deadline = self._priority_pr_github_retry_after.get(item)
        if deadline is not None and deadline <= self._monotonic():
            self._priority_pr_github_retry_after.pop(item, None)

    def _priority_pr_retry_deadline(self, item: tuple[str, int]) -> float:
        self._prune_expired_priority_github_retry(item)
        return max(
            self._priority_pr_retry_after.get(item, 0.0),
            self._priority_pr_github_retry_after.get(item, 0.0),
        )

    def _remember_priority_github_retry(
        self, item: tuple[str, int], retry_after: float,
    ) -> None:
        now = self._monotonic()
        try:
            seconds = max(0.0, float(retry_after or 0.0))
        except (OverflowError, TypeError, ValueError):
            seconds = 0.0
        if seconds != seconds or seconds == float("inf"):
            return
        self._priority_pr_github_retry_after[item] = max(
            self._priority_pr_github_retry_after.get(item, 0.0),
            now + seconds,
        )

    def _prune_expired_priority_github_retries(self) -> None:
        now = self._monotonic()
        for item, deadline in list(self._priority_pr_github_retry_after.items()):
            if deadline <= now:
                self._priority_pr_github_retry_after.pop(item, None)

    def _retry_machine_projection_refresh(
        self, item: tuple[str, int], reason: str, *, retry_after: float = 0.0,
        expected_record: dict | None = None,
    ) -> bool:
        current = self._machine_refresh_task_records.get(item)
        if expected_record is not None and (
                not isinstance(current, dict)
                or current.get("task_generation")
                != expected_record.get("task_generation")
                or not self._machine_projection_task_is_current(item, expected_record)):
            return False
        failures = self._machine_refresh_failures.get(item, 0) + 1
        self._machine_refresh_failures[item] = failures
        base = max(2.0, float(self.config.poll_interval_seconds))
        delay = min(300.0, base * (2 ** min(failures - 1, 5)))
        now = self._monotonic()
        self._machine_refresh_retry_after[item] = max(
            now + delay, now + max(0.0, retry_after),
        )
        self._drop_machine_projection_task(item, expected_record=expected_record)
        if failures & (failures - 1) == 0:
            logger.info(
                "watcher machine projection retry deferred repo=%s pr=%s reason=%s failures=%s delay_seconds=%.1f retry_after_seconds=%.1f",
                item[0], item[1], reason, failures, delay, retry_after,
            )
        self._queue_machine_projection_refreshes(item[0], max_items=1)
        if self._has_ready_machine_projection_refresh():
            self._signal_wakeup()
        return True

    def _clear_machine_projection_retry(self, item: tuple[str, int]) -> None:
        self._machine_refresh_failures.pop(item, None)
        self._machine_refresh_retry_after.pop(item, None)

    def _prioritize_new_external_baseline_retry(
        self, item: tuple[str, int], *, source: str,
    ) -> bool:
        """Let one fresh developer command bypass an incomplete baseline delay.

        Other events only schedule work. The GitHub Retry-After floor is kept
        separately and cannot be bypassed by this limited baseline exception.
        """
        if (source != "command"
                or not self._authorization_baseline_required(*item)
                or item in self._priority_baseline_external_bypassed):
            return False
        if self._monotonic() < self._priority_pr_retry_after.get(item, 0.0):
            self._priority_baseline_external_bypassed.add(item)
            self._priority_baseline_failures.pop(item, None)
            self._priority_item_failures.pop(item, None)
            self._priority_pr_retry_after.pop(item, None)
            return True
        return False

    def _signal_wakeup(self) -> None:
        """Wake a started watcher; preserve queued hints before startup."""
        if self._wakeup is not None:
            self._wakeup.set()

    def _has_ready_developer_command(self) -> bool:
        if self.config.auth_valid is not True or self._github_backing_off():
            return False
        now = self._monotonic()
        return any(
            self._priority_pr_sources.get(item) == "command"
            and item[0] in self.config.active_repos
            and item[0] in self.config.github_repos
            and now >= self._priority_pr_retry_deadline(item)
            for item in self._priority_pr_queue
        )

    def _developer_command_waiting_for_other_pr(
        self, repo: str, pr_number: int,
    ) -> bool:
        if self.config.auth_valid is not True or self._github_backing_off():
            return False
        now = self._monotonic()
        return any(
            item != (repo, pr_number)
            and self._priority_pr_sources.get(item) == "command"
            and item[0] in self.config.active_repos
            and item[0] in self.config.github_repos
            and now >= self._priority_pr_retry_deadline(item)
            for item in self._priority_pr_queue
        )

    def _queue_evidence_sync_work(self, item: tuple[str, int]) -> bool:
        if item in self._evidence_sync_set:
            return True
        if len(self._evidence_sync_queue) >= EVIDENCE_SYNC_QUEUE_MAX:
            return False
        self._evidence_sync_queue.append(item)
        self._evidence_sync_set.add(item)
        return True

    def _fill_evidence_sync_queue(self) -> None:
        for item in self._evidence_sync_work:
            if len(self._evidence_sync_queue) >= EVIDENCE_SYNC_QUEUE_MAX:
                return
            if item not in self._evidence_sync_set and item not in self._evidence_sync_active:
                self._queue_evidence_sync_work(item)

    def schedule_evidence_sync(
        self, repo: str, pr_number: int, *, force_projection: bool = True,
        reconcile_ready: bool = True, clear_retry: bool = True,
    ) -> bool:
        """Queue one bounded ready-attachment reconcile hint for the writer.

        Called from the ready event and from read-only polls. The hint carries
        no attachment payload: the serial worker re-reads persisted records and
        the live lifecycle state before any write, so a stale hint is harmless.
        """
        item = (repo, pr_number)
        if (not isinstance(repo, str) or type(pr_number) is not int or pr_number <= 0
                or not getattr(self.config, "auth_valid", False)
                or not self._development_pr_allowed(repo, pr_number)
                or repo not in self.config.active_repos
                or repo not in self.config.github_repos):
            return False
        work = self._evidence_sync_work.get(item)
        if force_projection:
            self._last_evidence_projection.pop(item, None)
        if work is None:
            if (item not in self._evidence_sync_set
                    and item not in self._evidence_sync_active
                    and len(self._evidence_sync_queue) >= EVIDENCE_SYNC_QUEUE_MAX):
                # Make the PR eligible through the ordinary open-PR scheduler;
                # a full queue must not turn the upload callback into the only
                # recovery path for this persisted attachment.
                if reconcile_ready:
                    pending_cache = self._pr_reconcile_cache.setdefault(item, {})
                    pending_cache["requires_reconcile"] = True
                    pending_cache["evidence_reconcile_pending"] = True
                if reconcile_ready and clear_retry:
                    self._clear_evidence_sync_retry(item)
                logger.warning(
                    "watcher evidence sync queue full; hint was not queued repo=%s pr=%s",
                    repo, pr_number,
                )
                self._signal_wakeup()
                return False
            work = {
                "stage": "inspect", "force_projection": False,
                "reconcile_ready": False,
            }
            self._evidence_sync_work[item] = work
        elif reconcile_ready:
            # A fresh attachment can arrive after this queued task passed its
            # reconcile stage. Remember another pass in every task state, not
            # only while the writer is currently inside an await.
            work["reconcile_again"] = True
        work["reconcile_ready"] = bool(
            work.get("reconcile_ready") or reconcile_ready
        )
        if force_projection:
            work["force_projection"] = True
        if item in self._evidence_sync_active:
            # A second ready hint arrived while a previous safe unit was in
            # flight. Preserve it as another reconcile pass after that unit.
            if reconcile_ready:
                work["reconcile_again"] = True
            if force_projection:
                work["projection_again"] = True
            self._signal_wakeup()
            return True
        if item in self._evidence_sync_set:
            if reconcile_ready and clear_retry:
                self._clear_evidence_sync_retry(item)
            self._signal_wakeup()
            return True
        if not self._queue_evidence_sync_work(item):
            if reconcile_ready:
                pending_cache = self._pr_reconcile_cache.setdefault(item, {})
                pending_cache["requires_reconcile"] = True
                pending_cache["evidence_reconcile_pending"] = True
            self._signal_wakeup()
            return False
        if reconcile_ready and clear_retry:
            self._clear_evidence_sync_retry(item)
        self._signal_wakeup()
        return True

    def _retry_evidence_sync(
        self, item: tuple[str, int], *, retry_after: float = 0.0,
    ) -> None:
        """Keep a failed reconcile queued with capped exponential backoff."""
        failures = self._evidence_sync_failures.get(item, 0) + 1
        self._evidence_sync_failures[item] = failures
        base = max(EVIDENCE_SYNC_RETRY_BASE_SECONDS,
                   float(self.config.poll_interval_seconds))
        delay = min(EVIDENCE_SYNC_RETRY_MAX_SECONDS,
                    base * (2 ** min(failures - 1, 8)))
        try:
            retry_after = max(0.0, float(retry_after or 0.0))
        except (TypeError, ValueError):
            retry_after = 0.0
        now = self._monotonic()
        delay = max(delay, retry_after)
        self._evidence_sync_retry_after[item] = now + delay
        if item not in self._evidence_sync_set:
            if len(self._evidence_sync_queue) >= EVIDENCE_SYNC_QUEUE_MAX:
                # A retry just removed this item before other hints filled the
                # queue. Retain one overflow slot so this failure is not lost.
                logger.warning(
                    "watcher evidence retry retained beyond queue limit repo=%s pr=%s",
                    item[0], item[1],
                )
            self._evidence_sync_queue.append(item)
            self._evidence_sync_set.add(item)
        logger.warning(
            "watcher evidence sync deferred repo=%s pr=%s failures=%s delay_seconds=%.1f",
            item[0], item[1], failures, delay,
        )

    def _clear_evidence_sync_retry(self, item: tuple[str, int]) -> None:
        self._evidence_sync_failures.pop(item, None)
        self._evidence_sync_retry_after.pop(item, None)

    def _seed_evidence_sync_for_repo(self, repo: str, prs) -> None:
        """Seed restart recovery from the most recent open PRs only.

        Bounded per repository: an attachment verified before a restart is
        reconciled without scanning every PR. The reconcile itself decides
        from persisted records whether anything is actually missing.
        """
        if repo in self._evidence_sync_seeded_repos:
            return
        self._evidence_sync_seeded_repos.add(repo)
        candidates = []
        for item in prs or []:
            pr = item[1] if isinstance(item, tuple) and len(item) == 2 else item
            if not isinstance(pr, dict) or pr.get("draft") is True:
                continue
            number = pr.get("number")
            if type(number) is not int or number <= 0:
                continue
            if not self._development_pr_allowed(repo, number):
                # Development mode only reconciles the configured PR; seeding
                # any other open PR would be unrelated evidence work.
                continue
            candidates.append((str(pr.get("updated_at") or ""), number))
        candidates.sort(reverse=True)
        for _, number in candidates[:EVIDENCE_SYNC_STARTUP_SEED_PER_REPO]:
            self.schedule_evidence_sync(repo, number, clear_retry=False)

    async def _reconcile_ready_evidence(
        self, repo: str, pr_number: int, *,
        pr_data: dict | None = None, defer_projection: bool = False,
        reconcile_ready: bool = True,
    ) -> dict:
        """Run the bounded ready-evidence reconcile through the serial writer.

        The Summary is re-projected only when a verified ready attachment is
        not yet present in the trusted visible Summary. This does not depend on
        the PR ``updated_at`` version.
        """
        service = getattr(self, "evidence_service", None) or getattr(self.controller, "evidence_service", None)
        reconcile = getattr(service, "reconcile_ready_evidence", None)
        pr = pr_data if isinstance(pr_data, dict) else await self.proxy.get_pr(repo, pr_number)
        if (not isinstance(pr, dict) or pr.get("state") != "open"
                or pr.get("merged") or pr.get("draft")):
            return {"ok": True, "skip": True, "needs_projection": False, "pr": pr}
        if not reconcile_ready or not callable(reconcile):
            return {"ok": True, "needs_projection": False, "pr": pr}
        self._current_scan_stage = "evidence_sync"
        self._current_scan_repo = repo
        self._current_scan_pr = pr_number
        outcome = await reconcile(repo, pr_number)
        if not isinstance(outcome, dict):
            logger.warning(
                "watcher evidence reconcile returned malformed result %s#%s",
                repo, pr_number,
            )
            return {"ok": False, "needs_projection": False, "pr": pr}
        if outcome.get("error"):
            logger.warning(
                "watcher evidence reconcile unavailable %s#%s error=%s",
                repo, pr_number, outcome.get("error"),
            )
            return {"ok": False, "needs_projection": False, "pr": pr}
        if outcome.get("restore_pending"):
            logger.warning(
                "watcher evidence COS restore pending %s#%s count=%s",
                repo, pr_number, outcome.get("restore_pending"),
            )
        # The Summary link is the primary user-visible requirement, so it is
        # re-projected even when one comment still needs a retry.
        if outcome.get("needs_projection") and not defer_projection:
            self._current_scan_stage = "evidence_sync_projection"
            await self.controller.project_evidence(repo, pr_number)
            self._last_evidence_projection[(repo, pr_number)] = (
                str(pr.get("head", {}).get("sha") or ""),
                self._monotonic(),
            )
        return {
            "ok": not bool(outcome.get("pending") or outcome.get("failed")),
            "needs_projection": bool(outcome.get("needs_projection")),
            "pr": pr,
        }

    async def _drain_evidence_sync(self, *, max_items: int = 2) -> bool:
        """Run bounded, resumable evidence work units on the serial writer."""
        if self.config.auth_valid is not True or self._github_backing_off():
            return False
        cycle_ok = True
        processed_units = 0
        self._fill_evidence_sync_queue()
        while self._evidence_sync_queue and processed_units < max_items:
            if self._task is not None and not self._running:
                break
            item = self._evidence_sync_queue[0]
            if self._monotonic() < self._evidence_sync_retry_after.get(item, 0.0):
                # Rotate the queue so one backed-off PR cannot starve others.
                self._evidence_sync_queue.rotate(-1)
                if all(self._monotonic() < self._evidence_sync_retry_after.get(
                        queued, 0.0) for queued in self._evidence_sync_queue):
                    break
                continue
            self._evidence_sync_queue.popleft()
            self._evidence_sync_set.discard(item)
            repo, pr_number = item
            if (self.config.auth_valid is not True
                    or repo not in self.config.active_repos
                    or repo not in self.config.github_repos):
                self._clear_evidence_sync_retry(item)
                self._evidence_sync_work.pop(item, None)
                continue
            if not self._development_pr_allowed(repo, pr_number):
                # A persisted hint must not survive a scope change: evidence
                # reconcile writes records and the Summary, so an out-of-scope
                # PR is dropped before any GitHub read.
                self._clear_evidence_sync_retry(item)
                self._evidence_sync_work.pop(item, None)
                continue
            work = self._evidence_sync_work.setdefault(
                item, {
                    "stage": "inspect", "force_projection": False,
                    "reconcile_ready": False,
                },
            )
            stage = work.get("stage", "reconcile")
            unit_started = self._monotonic()
            self._current_scan_repo = repo
            self._current_scan_pr = pr_number
            self._current_scan_stage = f"evidence_sync_{stage}"
            self._evidence_sync_active.add(item)
            failed = False
            try:
                if stage == "inspect":
                    pr = await self.proxy.get_pr(repo, pr_number)
                    if (not isinstance(pr, dict) or pr.get("state") != "open"
                            or pr.get("merged") or pr.get("draft")):
                        work["stage"] = "done"
                    else:
                        work["pr_data"] = pr
                        work["stage"] = "reconcile"
                elif stage == "reconcile":
                    latest_pr = await self.proxy.get_pr(repo, pr_number)
                    if (not isinstance(latest_pr, dict)
                            or latest_pr.get("state") != "open"
                            or latest_pr.get("merged") or latest_pr.get("draft")):
                        work["stage"] = "done"
                    else:
                        head = latest_pr.get("head")
                        head_sha = head.get("sha") if isinstance(head, dict) else None
                        previous_head_sha = work.get("head_sha")
                        if (isinstance(previous_head_sha, str)
                                and isinstance(head_sha, str)
                                and previous_head_sha != head_sha):
                            work["force_projection"] = True
                            work["reconcile_ready"] = True
                        work["head_sha"] = head_sha
                        work["pr_data"] = latest_pr
                        result = await self._reconcile_ready_evidence(
                            repo, pr_number, pr_data=latest_pr,
                            defer_projection=True,
                            reconcile_ready=bool(work.get("reconcile_ready")),
                        )
                        if (not result.get("ok")
                                and not result.get("needs_projection")):
                            self._retry_evidence_sync(item)
                            cycle_ok = False
                            failed = True
                        elif result.get("skip"):
                            work["stage"] = "done"
                        else:
                            if not isinstance(head_sha, str) or not head_sha:
                                work["stage"] = "done"
                            else:
                                previous = self._last_evidence_projection.get(item)
                                now = self._monotonic()
                                full_projection_due = (
                                    bool(work.get("force_projection"))
                                    or previous is None
                                    or previous[0] != head_sha
                                    or now - previous[1] >= 6 * 24 * 60 * 60
                                )
                                if not result.get("ok"):
                                    # Preserve the ready-evidence retry while still
                                    # making its verified Summary link visible first.
                                    work["reconcile_again"] = True
                                    work["reconcile_ready"] = True
                                    work["retry_reconcile_after_maintenance"] = True
                                work["run_migrations"] = bool(
                                    full_projection_due or result.get("needs_projection")
                                )
                                work["stage"] = (
                                    "projection_inspect" if work["run_migrations"] else "remember_pr"
                                )
                elif stage == "projection_inspect":
                    pr = await self.proxy.get_pr(repo, pr_number)
                    if (not isinstance(pr, dict) or pr.get("state") != "open"
                            or pr.get("merged") or pr.get("draft")):
                        work["stage"] = "done"
                    else:
                        head = pr.get("head")
                        head_sha = head.get("sha") if isinstance(head, dict) else None
                        previous_head_sha = work.get("head_sha")
                        if isinstance(head_sha, str) and head_sha:
                            work["head_sha"] = head_sha
                        work["pr_data"] = pr
                        if (isinstance(previous_head_sha, str)
                                and isinstance(head_sha, str)
                                and previous_head_sha != head_sha):
                            # Reconcile lifecycle against the newly observed
                            # HEAD before projecting or migrating its Summary.
                            work["reconcile_ready"] = True
                            work["force_projection"] = True
                            work["stage"] = "reconcile"
                        else:
                            work["stage"] = "projection"
                elif stage == "projection":
                    # The stage may have waited behind a command after
                    # projection_inspect. Revalidate its HEAD and open state at
                    # the write boundary while retaining the completed stage.
                    latest_pr = await self.proxy.get_pr(repo, pr_number)
                    latest_head = (
                        latest_pr.get("head", {}).get("sha")
                        if isinstance(latest_pr, dict)
                        and isinstance(latest_pr.get("head"), dict) else None
                    )
                    expected_head = work.get("head_sha")
                    if (not isinstance(latest_pr, dict)
                            or latest_pr.get("state") != "open"
                            or latest_pr.get("merged") or latest_pr.get("draft")):
                        work["stage"] = "done"
                    elif (not isinstance(latest_head, str)
                          or latest_head != expected_head):
                        work["head_sha"] = latest_head
                        work["pr_data"] = latest_pr
                        work["force_projection"] = True
                        work["reconcile_ready"] = True
                        work["stage"] = "reconcile"
                    else:
                        await self.controller.project_evidence(repo, pr_number)
                        if isinstance(expected_head, str) and expected_head:
                            self._last_evidence_projection[item] = (
                                expected_head, self._monotonic(),
                            )
                        work["stage"] = (
                            "archive" if work.get("run_migrations") else "remember_pr"
                        )
                elif stage == "archive":
                    await self.proxy.ensure_visible_evidence_archive_comments(
                        repo, pr_number, limit=2,
                    )
                    work["stage"] = "retire_prepare"
                elif stage == "retire_prepare":
                    work["valid_cos_links"] = await self._validated_current_summary_cos_links(
                        repo, pr_number,
                    )
                    work["stage"] = "retire"
                elif stage == "retire":
                    await self.proxy.retire_legacy_evidence_link_replies(
                        repo, pr_number,
                        work.get("valid_cos_links", set()), limit=2,
                    )
                    work["stage"] = "remember_pr"
                elif stage == "remember_pr":
                    latest_pr = await self.proxy.get_pr(repo, pr_number)
                    if (isinstance(latest_pr, dict)
                            and latest_pr.get("state") == "open"
                            and not latest_pr.get("merged")
                            and not latest_pr.get("draft")):
                        work["pr_data"] = latest_pr
                        work["stage"] = "remember_state"
                    else:
                        work["stage"] = "done"
                elif stage == "remember_state":
                    pr_data = work.get("pr_data")
                    await self._remember_pr_schedule(
                        repo, pr_number,
                        pr_data if isinstance(pr_data, dict) else {},
                    )
                    work["stage"] = "done"
                else:
                    work["stage"] = "done"
            except GitHubRateLimitError as exc:
                self._remember_priority_github_retry(item, exc.retry_after_seconds)
                logger.warning(
                    "watcher rate limited during evidence sync unit repo=%s pr=%s stage=%s retry_after=%.1f",
                    repo, pr_number, stage, exc.retry_after_seconds,
                )
                self._retry_evidence_sync(item, retry_after=exc.retry_after_seconds)
                failed = True
            except asyncio.CancelledError:
                # Never cancel an in-flight persistence/projection operation.
                # Shutdown cancellation is propagated after leaving the work
                # hint recoverable at its current safe-unit boundary.
                self._queue_evidence_sync_work(item)
                raise
            except Exception as exc:
                logger.warning(
                    "watcher evidence sync unit failed repo=%s pr=%s stage=%s reason=%s",
                    repo, pr_number, stage, type(exc).__name__,
                )
                self._retry_evidence_sync(
                    item,
                    retry_after=getattr(exc, "retry_after_seconds", 0.0),
                )
                self._scan_failure_reasons.append(
                    f"evidence_sync:{repo}#{pr_number}:{stage}:{type(exc).__name__}",
                )
                cycle_ok = False
                failed = True
            finally:
                self._evidence_sync_active.discard(item)

            elapsed = max(0.0, self._monotonic() - unit_started)
            logger.info(
                "watcher nonurgent work unit repo=%s pr=%s kind=evidence_sync stage=%s duration_seconds=%.3f result=%s",
                repo, pr_number, stage, elapsed,
                "retry" if failed else "complete",
            )
            processed_units += 1
            if (work.pop("discard_after_unit", False)
                    or self.config.auth_valid is not True
                    or repo not in self.config.active_repos
                    or repo not in self.config.github_repos):
                self._evidence_sync_work.pop(item, None)
                self._evidence_sync_set.discard(item)
                while item in self._evidence_sync_queue:
                    self._evidence_sync_queue.remove(item)
                self._clear_evidence_sync_retry(item)
                continue
            if failed:
                cycle_ok = False
                if self._github_backing_off():
                    break
                continue

            if work.get("stage") == "done":
                if work.pop("reconcile_again", False):
                    retry_reconcile = work.pop(
                        "retry_reconcile_after_maintenance", False,
                    )
                    projection_again = work.pop("projection_again", False)
                    work.update({
                        "stage": "inspect",
                        "force_projection": bool(projection_again),
                        "reconcile_ready": True,
                    })
                    if retry_reconcile:
                        self._retry_evidence_sync(item)
                    else:
                        self._queue_evidence_sync_work(item)
                else:
                    self._evidence_sync_work.pop(item, None)
                    self._clear_evidence_sync_retry(item)
            else:
                # Round robin between PRs while retaining the exact next duty.
                self._queue_evidence_sync_work(item)
            self._fill_evidence_sync_queue()

            if self._task is not None and not self._running:
                # The current safe unit is complete and its next stage (if any)
                # is retained above. Shutdown must not select another PR.
                break

            if self._has_ready_developer_command():
                command_item = next((queued for queued in self._priority_pr_queue
                                     if self._priority_pr_sources.get(queued) == "command"
                                     and self._monotonic() >= self._priority_pr_retry_deadline(queued)), None)
                command_id, command_wait = self._pending_command_wait(*command_item) \
                    if command_item is not None else (None, None)
                logger.info(
                    "watcher yielded nonurgent work repo=%s pr=%s stage=%s reason=new_developer_command command_repo=%s command_pr=%s comment_id=%s command_wait_seconds=%s unit_duration_seconds=%.3f",
                    repo, pr_number, stage,
                    command_item[0] if command_item else None,
                    command_item[1] if command_item else None,
                    command_id, command_wait, elapsed,
                )
                break
        return cycle_ok


    def start(self) -> None:
        if self._running:
            return
        self._wakeup = asyncio.Event()
        self._running = True
        development = self._development_target()
        self._task = asyncio.create_task(self._poll_loop())
        if development is None:
            # Repository-level comment discovery is a production concern. In
            # local development it would read beyond the one configured TEST
            # ONLY PR, so it is never started there.
            self._recent_discovery_task = asyncio.create_task(
                self._recent_discovery_loop(),
            )
        # The listing scheduler always runs, but in development it is scoped
        # below to the single configured repository, so the only read it can
        # perform is the configured PR itself.
        self._open_pr_listing_scheduler_task = asyncio.create_task(
            self._open_pr_listing_refresh_loop(),
        )
        self._repository_policy_refresh_task = asyncio.create_task(
            self._repository_policy_refresh_loop(),
        )

    def mark_repos_pending_baseline(
        self, repos: list[str], *, startup: bool = True,
    ) -> None:
        """Seed the pending-baseline gate for externally resolved repos.

        Startup and authorization recovery both establish a new generation.
        This includes the configured primary repository: commands posted during
        an authorization outage must never become fresh approvals on recovery.
        """
        cutoff_utc = datetime.now(timezone.utc)
        for repo in repos:
            if repo not in self.config.github_repos or repo not in self.config.active_repos:
                continue
            self._pending_baseline_repos.add(repo)
            self._baseline_progress[repo] = set()
            self._repo_baseline_cutoff_utc[repo] = cutoff_utc
            self._machine_projection_versions.pop(repo, None)
            self._machine_refresh_pending.pop(repo, None)
            for mapping in (
                self._machine_refresh_pr_versions,
                self._machine_refresh_task_records,
                self._machine_refresh_last_results,
                self._machine_refresh_last_log,
                self._machine_refresh_failures,
                self._machine_refresh_retry_after,
            ):
                for item in [item for item in mapping if item[0] == repo]:
                    mapping.pop(item, None)
            self._invalidate_open_pr_listing_repo(
                repo, status="rebaseline_required",
            )

    async def stop(self) -> None:
        self._running = False
        self._signal_wakeup()
        if self._repository_policy_refresh_task is not None:
            self._repository_policy_refresh_task.cancel()
            try:
                await self._repository_policy_refresh_task
            except asyncio.CancelledError:
                pass
            self._repository_policy_refresh_task = None
        if self._open_pr_listing_scheduler_task is not None:
            self._open_pr_listing_scheduler_task.cancel()
            try:
                await self._open_pr_listing_scheduler_task
            except asyncio.CancelledError:
                pass
            self._open_pr_listing_scheduler_task = None
        if self._recent_discovery_task is not None:
            self._recent_discovery_task.cancel()
            try:
                await self._recent_discovery_task
            except asyncio.CancelledError:
                pass
            self._recent_discovery_task = None
        if self._task is not None:
            # The serial writer may be inside a deployment POST, lifecycle or
            # evidence persistence, or a cursor CAS. Let that safe operation
            # reach its own confirmation boundary before shutdown completes.
            await self._task
            self._task = None
        repo_policy_tasks = list(self._repository_policy_refresh_repo_tasks.values())
        for task in repo_policy_tasks:
            task.cancel()
        if repo_policy_tasks:
            await asyncio.gather(*repo_policy_tasks, return_exceptions=True)
        self._repository_policy_refresh_repo_tasks.clear()
        listing_tasks = list(self._open_pr_listing_tasks.values())
        for task in listing_tasks:
            task.cancel()
        if listing_tasks:
            await asyncio.gather(*listing_tasks, return_exceptions=True)
        self._open_pr_listing_tasks.clear()

    async def _recent_discovery_loop(self) -> None:
        """Discover new comments independently; this task never writes PR state."""
        if self._development_target() is not None:
            # Development mode is limited to one PR; the normal target-PR scan
            # reads that PR's comments, so no repository-level discovery runs.
            return
        interval = max(1.0, min(10.0, float(self.config.poll_interval_seconds)))
        next_run = self._monotonic()
        while self._running:
            if (self.config.auth_valid is True and not self._auth_refresh_in_progress
                    and not self._github_backing_off()):
                repos = list(dict.fromkeys(self.config.active_repos))
                if repos:
                    try:
                        await self._discover_recent_command_prs(repos)
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        logger.warning(
                            "watcher independent recent discovery failed reason=%s",
                            type(exc).__name__,
                        )
            next_run += interval
            now = self._monotonic()
            if next_run <= now - interval:
                next_run = now + interval
            await asyncio.sleep(max(0.0, next_run - now))

    async def _open_pr_listing_refresh_loop(self) -> None:
        """Schedule independent read-only repository listings on their cadence."""
        interval = max(1.0, min(5.0, float(self.config.poll_interval_seconds)))
        while self._running:
            if self.config.auth_valid is not True:
                self._invalidate_all_open_pr_listing_snapshots()
            else:
                try:
                    repos = self._authorized_watcher_repos()
                except (TypeError, ValueError, RuntimeError) as exc:
                    self.config.auth_valid = False
                    self._invalidate_all_open_pr_listing_snapshots()
                    logger.warning(
                        "watcher PR listing scheduler authorization invalid reason=%s",
                        type(exc).__name__,
                    )
                else:
                    self._sync_open_pr_listing_repos(repos)
                    self._schedule_open_pr_listing_refreshes(repos)
            await asyncio.sleep(interval)

    async def _poll_loop(self) -> None:
        while self._running:
            try:
                await self._refresh_active_repos_if_needed()
                await self._poll_once()
            except Exception as e:
                logger.error("command watcher poll cycle failed: %s", e)
                if isinstance(self._current_scan_started, (int, float)):
                    duration = max(0.0, self._monotonic() - self._current_scan_started)
                    self._last_completed_scan_at = datetime.now(timezone.utc).isoformat()
                    self._last_scan_duration = round(duration, 1)
                    self._last_scan_failure_reasons = [f"poll_loop:{type(e).__name__}"]
                    self._last_scan_slow_reason = (
                        f"slow_stage:{self._current_scan_stage or 'unknown'}"
                        if duration > 60.0 else None
                    )
                    self._cycle_durations.append(duration)
                    self._current_scan_started = None
                    self._current_scan_stage = None
                    self._current_scan_repo = None
                    self._current_scan_pr = None
            if not self._running:
                break
            try:
                await asyncio.wait_for(
                    self._wakeup.wait(), timeout=self.config.poll_interval_seconds,
                )
                self._wakeup.clear()
            except asyncio.TimeoutError:
                pass

    async def _repository_policy_refresh_loop(self) -> None:
        """Refresh repository policy independently from PR queue processing."""
        try:
            while self._running:
                try:
                    await self._refresh_active_repository_policies_if_due()
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._log_repository_policy_failure(
                        "*", "scheduled", type(exc).__name__,
                    )
                # The store's 1800-second freshness window decides whether a
                # GitHub file read is due. Polling this snapshot every 15 sec
                # makes authorization recovery and newly active repos prompt.
                await asyncio.sleep(15.0)
        finally:
            tasks = list(self._repository_policy_refresh_repo_tasks.values())
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            self._repository_policy_refresh_repo_tasks.clear()

    def _log_repository_policy_failure(
        self, repo: str, trigger: str, reason: str,
    ) -> None:
        now = self._monotonic()
        previous = self._repository_policy_failure_log_at.get(repo)
        if previous is not None and now - previous < 300.0:
            return
        self._repository_policy_failure_log_at[repo] = now
        logger.warning(
            "watcher repository policy refresh repo=%s trigger=%s result=error reason=%s last_success_at=%s",
            repo, trigger, reason,
            self._repository_policy_last_success_at.get(repo, "unavailable"),
        )

    def _repository_policy_snapshot(self, repo: str, policy) -> tuple[str | None, dict]:
        status_reader = getattr(policy, "repo_policy_status", None)
        if not callable(status_reader):
            return None, {}
        try:
            status = status_reader(repo)
        except Exception as exc:
            self._log_repository_policy_failure(
                repo, "status_snapshot", type(exc).__name__,
            )
            return None, {}
        if not isinstance(status, dict):
            return None, {}
        source_sha = status.get("source_sha")
        local_sha256 = status.get("local_sha256")
        payload = {
            "status": status.get("status"),
            "machines_configured": status.get("machines_configured"),
            "reviewers_configured": status.get("reviewers_configured"),
            "machines_yaml_status": status.get("machines_yaml_status"),
            "test_reviewers_yaml_status": status.get("test_reviewers_yaml_status"),
            "machines_source": status.get("machines_source"),
            "test_reviewers_source": status.get("test_reviewers_source"),
            "source_sha": source_sha if isinstance(source_sha, dict) else {},
            "local_sha256": local_sha256 if isinstance(local_sha256, dict) else {},
        }
        try:
            fingerprint = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), default=str,
            )
        except (TypeError, ValueError):
            return None, status
        return fingerprint, status

    @staticmethod
    def _repository_policy_requirement_status(
        status: dict, required_policy: str, *, result_status=None,
        refresh_error: str | None = None,
    ) -> str:
        """Classify only the policy file required by the current command."""
        fields = {
            "machines": (
                "machines.yaml", "machines_configured", "machines_yaml_status",
            ),
            "reviewers": (
                "test_reviewers.yaml", "reviewers_configured",
                "test_reviewers_yaml_status",
            ),
        }
        if required_policy is None:
            return "valid"
        selected = fields.get(required_policy)
        if selected is None:
            return "transient"
        if not isinstance(status, dict):
            return "transient"
        filename, configured_key, status_key = selected
        overall_status = status.get("status")
        known_overall_statuses = {
            "configured", "partially_configured", "unconfigured",
            "unauthorized", "unsupported_repository",
        }
        if (status.get("authorized") is False
                or overall_status in {"unauthorized", "unsupported_repository"}):
            return "unauthorized"
        if overall_status not in known_overall_statuses:
            return "transient"
        known_result_statuses = {
            "updated", "unchanged", "not_due", "missing_source",
            "partial_error", "network_error", "unauthorized",
            "unsupported_repository",
        }
        if result_status is not None and (
                not isinstance(result_status, str)
                or result_status not in known_result_statuses):
            return "transient"
        if configured_key not in status or status_key not in status:
            return "transient"
        file_status = status.get(status_key)
        if (file_status == "unauthorized"
                or result_status in {"unauthorized", "unsupported_repository"}):
            return "unauthorized"
        if status.get("authorized") is not True:
            return "transient"
        known_file_statuses = {
            "valid", "missing", "not_found", "missing_local", "unconfigured",
            "invalid", "invalid_schema", "invalid_local", "stale", "unavailable",
            "invalid_response", "local_read_error", "network_error", "unauthorized",
            "unsupported_repository",
        }
        if not isinstance(file_status, str) or file_status not in known_file_statuses:
            return "transient"
        if status.get(configured_key) is True and file_status == "valid":
            # RepositoryPolicyStore preserves an unexpired trusted snapshot
            # when the other file or a later network refresh fails.
            return "valid"
        if type(status.get(configured_key)) is not bool:
            return "transient"
        if file_status == "valid":
            # A valid file with a contradictory configured bit is an unreadable
            # policy snapshot, not proof that the policy is missing.
            return "transient"
        attempts = status.get("last_attempt_status")
        if not isinstance(attempts, dict) or filename not in attempts:
            return "transient"
        attempt = attempts.get(filename)
        known_attempt_statuses = known_file_statuses | {
            "local_fallback", "not_modified", "success",
        }
        if not isinstance(attempt, str) or attempt not in known_attempt_statuses:
            return "transient"
        if refresh_error is not None:
            return "transient"
        temporary_states = {
            "network_error", "unavailable", "stale", "invalid_response",
            "local_read_error",
        }
        if attempt == "unauthorized" or file_status == "unauthorized":
            return "unauthorized"
        if attempt in temporary_states or file_status in temporary_states:
            return "transient"
        if result_status == "network_error":
            return "transient"
        deterministic_states = {
            "missing", "not_found", "missing_local", "unconfigured", "invalid",
            "invalid_schema", "invalid_local",
        }
        if (result_status in {"missing_source", "partial_error", "not_due"}
                and attempt in deterministic_states
                and file_status in deterministic_states):
            return "missing"
        return "transient"

    async def _refresh_repo_policy_if_due(
        self, repo: str, *, trigger: str = "command",
        required_policy: str | None = None,
    ) -> bool | str:
        """Refresh one authorized repo; optionally classify one required file."""
        if self.config.auth_valid is not True:
            return "transient" if required_policy else False
        try:
            authorized_repos = resolve_authorized_repos(
                self.config.github_repos, self.config.active_repos,
            )
        except (TypeError, ValueError, RuntimeError) as exc:
            self._log_repository_policy_failure(
                repo, trigger, f"authorization_invalid:{type(exc).__name__}",
            )
            return "transient" if required_policy else False
        if repo.casefold() not in {name.casefold() for name in authorized_repos}:
            return "unauthorized" if required_policy else False

        policy = getattr(self.controller, "policy", None)
        previous_fingerprint, previous_status = self._repository_policy_snapshot(
            repo, policy,
        )
        cached_requirement = (
            self._repository_policy_requirement_status(
                previous_status, required_policy,
            ) if required_policy else None
        )
        if self._github_backing_off():
            if cached_requirement in {"valid", "unauthorized"}:
                return cached_requirement
            return "transient" if required_policy else False
        refresh = getattr(policy, "refresh_if_due", None)
        github_client = self._github or getattr(self.controller, "github", None)
        if not callable(refresh) or github_client is None:
            self._log_repository_policy_failure(
                repo, trigger, "refresh_api_unavailable",
            )
            if cached_requirement in {"valid", "unauthorized"}:
                return cached_requirement
            return "transient" if required_policy else False
        if previous_fingerprint is None:
            previous_fingerprint = self._repository_policy_fingerprints.get(repo)
        projection_version_before = self._machine_projection_version(repo)
        result = {}
        refresh_error = None
        try:
            result = await refresh(repo, github_client)
            if not isinstance(result, dict):
                result = {}
        except Exception as exc:
            # The policy store retains its last verified snapshot on fetch
            # errors; an unconfigured repo remains fail-closed in its getters.
            refresh_error = type(exc).__name__
        try:
            authorized_after_refresh = resolve_authorized_repos(
                self.config.github_repos, self.config.active_repos,
            )
        except (TypeError, ValueError, RuntimeError):
            authorized_after_refresh = []
        if (self.config.auth_valid is not True
                or repo.casefold() not in {
                    name.casefold() for name in authorized_after_refresh
                }):
            return "unauthorized" if required_policy else False
        current_fingerprint, policy_status = self._repository_policy_snapshot(
            repo, policy,
        )
        projection_version_after = self._machine_projection_version(repo)
        if current_fingerprint is not None:
            self._repository_policy_fingerprints[repo] = current_fingerprint
        updated = result.get("updated")
        policy_changed = (
            isinstance(updated, list) and bool(updated)
        ) or (
            previous_fingerprint is not None
            and current_fingerprint is not None
            and previous_fingerprint != current_fingerprint
        ) or (
            projection_version_before is not None
            and projection_version_after is not None
            and projection_version_before != projection_version_after
        )
        status_is_current = (
            policy_status.get("sync_status") == "current"
            and policy_status.get("machines_configured") is True
            and policy_status.get("reviewers_configured") is True
        )
        result_status = result.get("status")
        if (refresh_error is None and status_is_current
                and result_status in {"updated", "unchanged", "not_due"}):
            last_success_at = result.get("last_checked") or policy_status.get("last_checked")
            if isinstance(last_success_at, str) and last_success_at:
                self._repository_policy_last_success_at[repo] = last_success_at
        refresh_succeeded = (
            refresh_error is None
            and result_status in {"updated", "unchanged", "not_due"}
            and policy_status.get("sync_status", "unknown") != "error"
        )
        required_status = (
            self._repository_policy_requirement_status(
                policy_status, required_policy,
                result_status=result_status, refresh_error=refresh_error,
            )
            if required_policy else None
        )

        source_map = result.get("file_source")
        sha_map = result.get("source_sha")
        local_sha_map = result.get("local_sha256")
        if not isinstance(source_map, dict):
            source_map = {}
        if not isinstance(sha_map, dict):
            sha_map = {}
        if not isinstance(local_sha_map, dict):
            local_sha_map = {}

        def safe_source(filename: str) -> str:
            value = source_map.get(filename, policy_status.get(
                "machines_source" if filename == "machines.yaml"
                else "test_reviewers_source", "",
            ))
            if value == "local":
                return "local_fallback"
            return value if isinstance(value, str) and value in {
                "main", "local_fallback",
            } else "unknown"

        def safe_sha(filename: str) -> str:
            status_sha = policy_status.get("source_sha")
            value = sha_map.get(
                filename,
                status_sha.get(filename) if isinstance(status_sha, dict) else None,
            )
            if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", value):
                return "unavailable"
            return value.lower()

        def safe_local_sha(filename: str) -> str:
            status_local_sha = policy_status.get("local_sha256")
            value = local_sha_map.get(
                filename,
                status_local_sha.get(filename)
                if isinstance(status_local_sha, dict) else None,
            )
            if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
                return "unavailable"
            return value.lower()

        if result_status == "not_due" and refresh_succeeded:
            self._repository_policy_failure_log_at.pop(repo, None)
            if policy_changed:
                self._schedule_policy_change_projection(repo)
                self._priority_generation += 1
                self._signal_wakeup()
            return required_status or True
        if not refresh_succeeded:
            self._log_repository_policy_failure(
                repo, trigger, refresh_error or (
                    result_status if isinstance(result_status, str)
                    else "refresh_failed"
                ),
            )
        else:
            self._repository_policy_failure_log_at.pop(repo, None)
            logger.info(
                "watcher repository policy refresh repo=%s trigger=%s result=%s machines_status=%s reviewers_status=%s machines_source=%s machines_sha=%s machines_local_sha256=%s reviewers_source=%s reviewers_sha=%s reviewers_local_sha256=%s last_success_at=%s reason=%s",
                repo, trigger,
                result_status if isinstance(result_status, str) else "error",
                policy_status.get("machines_yaml_status", "unknown"),
                policy_status.get("test_reviewers_yaml_status", "unknown"),
                safe_source("machines.yaml"), safe_sha("machines.yaml"),
                safe_local_sha("machines.yaml"),
                safe_source("test_reviewers.yaml"), safe_sha("test_reviewers.yaml"),
                safe_local_sha("test_reviewers.yaml"),
                self._repository_policy_last_success_at.get(repo, "unavailable"),
                refresh_error or "none",
            )
        if policy_changed:
            self._schedule_policy_change_projection(repo)
            self._priority_generation += 1
            self._signal_wakeup()
        return required_status or refresh_succeeded

    def _schedule_policy_change_projection(self, repo: str) -> None:
        """Refresh the current eligible PR projection after policy changes."""
        if not self._open_pr_listing_repo_is_authorized(repo):
            return
        version = self._machine_projection_version(repo)
        if version is None:
            self._schedule_open_pr_listing_refreshes([repo])
            return
        self._machine_projection_versions[repo] = version
        snapshot = self._usable_open_pr_snapshot(repo)
        if snapshot is None:
            self._schedule_machine_projection_refreshes(repo, version, [])
            self._open_pr_listing_next_attempt[repo] = self._monotonic()
            self._schedule_open_pr_listing_refreshes([repo])
            valid_prs = []
        else:
            valid_prs = []
            for pr in snapshot.get("prs", []):
                if not isinstance(pr, dict):
                    continue
                try:
                    number = int(pr.get("number") or 0)
                except (TypeError, ValueError):
                    continue
                if (number > 0 and pr.get("state", "open") == "open"
                        and not pr.get("merged")
                        and self._development_pr_allowed(repo, number)):
                    valid_prs.append((number, pr))
            candidates = self._machine_projection_refresh_candidates(valid_prs)
            self._schedule_machine_projection_refreshes(repo, version, candidates)
        queued = self._queue_machine_projection_refreshes(repo, max_items=2)
        if queued:
            self._priority_generation += 1
            self._signal_wakeup()
        candidate_count = len(self._machine_projection_refresh_candidates(valid_prs))
        registered_count = sum(
            (repo, number) in self._machine_refresh_pr_versions
            for number, _pr in valid_prs
        )
        logger.info(
            "watcher policy change machine projection scheduled repo=%s candidates=%s registered=%s unregistered=%s",
            repo, candidate_count, registered_count,
            max(0, candidate_count - registered_count),
        )

    async def _cancel_repository_policy_refresh_tasks(
        self, *, keep_repos: set[str] | None = None,
    ) -> None:
        keep = {repo.casefold() for repo in keep_repos} if keep_repos is not None else None
        cancelled = []
        for repo, task in list(self._repository_policy_refresh_repo_tasks.items()):
            if keep is not None and repo.casefold() in keep:
                continue
            if not task.done():
                task.cancel()
            if self._repository_policy_refresh_repo_tasks.get(repo) is task:
                self._repository_policy_refresh_repo_tasks.pop(repo, None)
            cancelled.append(task)
        if cancelled:
            await asyncio.gather(*cancelled, return_exceptions=True)

    async def _refresh_active_repository_policies_if_due(self) -> bool:
        """Schedule independent policy refreshes for each authorized repo."""
        if self.config.auth_valid is not True:
            await self._cancel_repository_policy_refresh_tasks()
            return False
        try:
            authorized_repos = resolve_authorized_repos(
                self.config.github_repos, self.config.active_repos,
            )
        except (TypeError, ValueError, RuntimeError) as exc:
            await self._cancel_repository_policy_refresh_tasks()
            self._log_repository_policy_failure(
                "*", "scheduled", f"authorization_invalid:{type(exc).__name__}",
            )
            return False
        authorized = {repo.casefold() for repo in authorized_repos}
        await self._cancel_repository_policy_refresh_tasks(keep_repos=authorized)
        if self.config.auth_valid is not True:
            await self._cancel_repository_policy_refresh_tasks()
            return False
        try:
            authorized_repos = resolve_authorized_repos(
                self.config.github_repos, self.config.active_repos,
            )
        except (TypeError, ValueError, RuntimeError) as exc:
            await self._cancel_repository_policy_refresh_tasks()
            self._log_repository_policy_failure(
                "*", "scheduled", f"authorization_invalid:{type(exc).__name__}",
            )
            return False
        authorized = {repo.casefold() for repo in authorized_repos}
        if self._github_backing_off():
            return bool(authorized_repos)
        for repo, task in list(self._repository_policy_refresh_repo_tasks.items()):
            if repo.casefold() not in authorized:
                continue
            if task.done():
                self._repository_policy_refresh_repo_tasks.pop(repo, None)
                try:
                    task.result()
                except asyncio.CancelledError:
                    pass
                except Exception as exc:
                    self._log_repository_policy_failure(
                        repo, "scheduled", type(exc).__name__,
                    )
        for repo in authorized_repos:
            task = next((existing_task for existing_repo, existing_task
                         in self._repository_policy_refresh_repo_tasks.items()
                         if existing_repo.casefold() == repo.casefold()), None)
            if task is None:
                self._repository_policy_refresh_repo_tasks[repo] = asyncio.create_task(
                    self._refresh_repo_policy_if_due(repo, trigger="scheduled"),
                )
        return bool(authorized_repos)

    @property
    def recent_discovery_stats(self) -> dict[str, int]:
        return dict(self._recent_discovery_stats)

    def diagnostics(self) -> dict:
        now = self._monotonic()
        command_rows = [row for row in self._recent_command_records.values() if isinstance(row, dict)]
        last_success = max((row for row in command_rows
                            if row.get("status") == "handled"
                            and row.get("failure_reason") is None),
                           key=lambda row: row.get("processing_completed_at") or "", default=None)
        last_failure = max((row for row in command_rows if row.get("last_failure_reason")),
                           key=lambda row: row.get("last_failure_at") or "", default=None)
        pending_age = max((now - row["_discovered_monotonic"] for row in command_rows
                           if row.get("status") in {"discovered", "retry", "processing"}
                           and isinstance(row.get("_discovered_monotonic"), (int, float))),
                          default=0.0)
        oldest_age = max(
            (now - self._priority_pr_enqueued_at.get(item, now)
             for item in self._priority_pr_queue),
            default=0.0,
        )
        current_scan_seconds = (
            max(0.0, now - self._current_scan_started)
            if isinstance(self._current_scan_started, (int, float)) else None
        )
        return {
            "last_successful_cycle": self._last_successful_cycle,
            "last_completed_scan_at": self._last_completed_scan_at,
            "last_scan_duration_seconds": self._last_scan_duration,
            "last_scan_failure_count": len(self._last_scan_failure_reasons),
            "last_scan_failure_reasons": list(self._last_scan_failure_reasons),
            "last_scan_slow_reason": self._last_scan_slow_reason,
            "current_scan_duration_seconds": round(current_scan_seconds, 1)
            if current_scan_seconds is not None else None,
            "current_scan_stage": self._current_scan_stage,
            "current_scan_repo": self._current_scan_repo,
            "current_scan_pr": self._current_scan_pr,
            "last_driver_poll": self._last_driver_poll,
            "per_repo_backlog": {repo: dict(value) for repo, value in self._repo_backlog.items()},
            "priority_queue_length": len(self._priority_pr_queue),
            "oldest_queued_age_seconds": round(oldest_age, 1),
            "cycle_duration_seconds": round(self._cycle_durations[-1], 1) if self._cycle_durations else None,
            "cycle_duration_average_seconds": round(sum(self._cycle_durations) / len(self._cycle_durations), 1) if self._cycle_durations else None,
            "cycle_duration_p95_seconds": round(sorted(self._cycle_durations)[int((len(self._cycle_durations) - 1) * 0.95)], 1) if self._cycle_durations else None,
            "pr_duration_average_seconds": round(sum(self._pr_durations) / len(self._pr_durations), 1) if self._pr_durations else None,
            "pr_duration_p95_seconds": round(sorted(self._pr_durations)[int((len(self._pr_durations) - 1) * 0.95)], 1) if self._pr_durations else None,
            "recent_command": self._public_recent_command_metric(),
            "last_command_success": ({key: last_success.get(key) for key in
                                      ("processing_completed_at", "repo", "pr_number", "comment_id")}
                                     if last_success else None),
            "last_command_failure": ({key: last_failure.get(key) for key in
                                      ("last_failure_at", "repo", "pr_number", "comment_id",
                                       "last_failure_reason")}
                                     if last_failure else None),
            "oldest_pending_command_age_seconds": round(max(0.0, pending_age), 1),
            "ordinary_prs_skipped_last_cycle": self._last_ordinary_pr_skips,
            "open_pr_listing_by_repo": self._open_pr_listing_diagnostics(),
            "recent_command_discovery_at": dict(self._recent_discovery_at),
            "last_recent_command_discovery_at": max(
                self._recent_discovery_at.values(), default=None,
            ),
            "recent_command_discovery_last_failure": dict(self._recent_discovery_last_failure),
            "pr_442_last_attempt": dict(self._last_pr_attempt.get(("4paradigm/phanthymotus-driver", 442), {})),
            "recent_discovery_stats": dict(self._recent_discovery_stats),
            "recent_comments_received": self._recent_discovery_stats["recent_comments_received"],
            "foreign_bot_filtered": self._recent_discovery_stats["foreign_bot_filtered"],
            "invalid_issue_url": self._recent_discovery_stats["invalid_issue_url"],
            "invalid_timestamp": self._recent_discovery_stats["invalid_timestamp"],
            "unknown_command": self._recent_discovery_stats["unknown_command"],
            "baseline_cutoff_filtered": self._recent_discovery_stats["baseline_cutoff_filtered"],
            "baseline_cutoff_unavailable": self._recent_discovery_stats["baseline_cutoff_unavailable"],
            "baseline_rejection_notices": self._recent_discovery_stats["baseline_rejection_notices"],
            "baseline_notices_pending": len(self._pending_baseline_notices),
            "discovery_deferred": self._recent_discovery_stats["discovery_deferred"],
            "eligible_commands": self._recent_discovery_stats["eligible_commands"],
            "newly_discovered_prs": self._recent_discovery_stats["newly_discovered_prs"],
            "priority_queued": self._recent_discovery_stats["priority_queued"],
            "priority_retry": self._recent_discovery_stats["priority_retry"],
            "github_api": self._github.diagnostics() if callable(getattr(self._github, "diagnostics", None)) else {},
            "webhook_enabled": bool(getattr(self.config, "webhook_enabled", False)),
        }

    def _github_backing_off(self) -> bool:
        diagnostics = self._github.diagnostics() if callable(
            getattr(self._github, "diagnostics", None)
        ) else None
        if not isinstance(diagnostics, dict):
            return False
        return diagnostics.get(
            "authenticated_backing_off", diagnostics.get("backing_off", False),
        ) is True

    def _open_pr_listing_repo_is_authorized(self, repo: str) -> bool:
        repo_key = repo.casefold()
        active = {
            name.casefold() for name in self.config.active_repos
            if isinstance(name, str)
        }
        allowlist = {
            name.casefold() for name in self.config.github_repos
            if isinstance(name, str)
        }
        return (
            self.config.auth_valid is True
            and repo_key in active
            and repo_key in allowlist
        )

    def _authorized_watcher_repos(self) -> list[str]:
        authorized = set(resolve_authorized_repos(
            self.config.github_repos, self.config.active_repos,
        ))
        return [
            repo for repo in dict.fromkeys(self.config.active_repos)
            if repo.casefold() in authorized
        ]

    def _invalidate_open_pr_listing_repo(
        self, repo: str, *, status: str = "invalidated", remove: bool = False,
    ) -> None:
        self._open_pr_listing_generation[repo] = (
            self._open_pr_listing_generation.get(repo, 0) + 1
        )
        task = self._open_pr_listing_tasks.get(repo)
        if task is not None and not task.done():
            task.cancel()
        self._open_pr_listing_snapshots.pop(repo, None)
        self._open_pr_listing_failures.pop(repo, None)
        if remove:
            self._open_pr_listing_next_attempt.pop(repo, None)
            self._open_pr_listing_status.pop(repo, None)
            return
        self._open_pr_listing_next_attempt[repo] = self._monotonic()
        previous = self._open_pr_listing_status.get(repo, {})
        self._open_pr_listing_status[repo] = {
            "status": status,
            "last_attempt_at": previous.get("last_attempt_at"),
            "last_success_at": None,
            "duration_seconds": previous.get("duration_seconds"),
            "snapshot_count": 0,
            "failure_type": previous.get("failure_type")
            if status == "authorization_unavailable" else None,
        }

    def _clear_repo_transient_scheduling_state(self, repo: str) -> None:
        """Drop volatile work for an unauthorized repo without touching cursors."""
        self._machine_projection_versions.pop(repo, None)
        self._machine_refresh_pending.pop(repo, None)
        self._machine_version_api_missing_repos.discard(repo)
        self._repository_policy_fingerprints.pop(repo, None)
        self._repository_policy_last_success_at.pop(repo, None)
        self._repository_policy_failure_log_at.pop(repo, None)
        self._machine_version_failure_log_at.pop(repo, None)
        for item in [item for item in self._machine_refresh_task_records
                     if item[0] == repo]:
            self._machine_refresh_task_records.pop(item, None)
        for item in [item for item in self._machine_refresh_pr_versions
                     if item[0] == repo]:
            self._machine_refresh_pr_versions.pop(item, None)
        for mapping in (
            self._machine_refresh_last_results, self._machine_refresh_last_log,
        ):
            for item in [item for item in mapping if item[0] == repo]:
                mapping.pop(item, None)
        for mapping in (
            self._machine_refresh_failures, self._machine_refresh_retry_after,
        ):
            for item in [item for item in mapping if item[0] == repo]:
                mapping.pop(item, None)
        for item in [item for item in self._review_pr_pending_set
                     if item[0] == repo]:
            self._forget_review_pr(item)
        self._evidence_sync_seeded_repos.discard(repo)
        for item in [item for item in self._evidence_sync_set if item[0] == repo]:
            self._evidence_sync_set.discard(item)
            self._clear_evidence_sync_retry(item)
            while item in self._evidence_sync_queue:
                self._evidence_sync_queue.remove(item)
        for item in [item for item in self._evidence_sync_work if item[0] == repo]:
            if item in self._evidence_sync_active:
                self._evidence_sync_work[item]["discard_after_unit"] = True
            else:
                self._evidence_sync_work.pop(item, None)
                self._clear_evidence_sync_retry(item)
        for item in [item for item in self._last_evidence_projection
                     if item[0] == repo]:
            self._last_evidence_projection.pop(item, None)
        self._recent_discovery_monotonic.pop(repo, None)
        self._recent_discovery_at.pop(repo, None)
        self._recent_discovery_last_failure.pop(repo, None)
        for item in [item for item in self._priority_pr_queue if item[0] == repo]:
            self._priority_pr_queue.remove(item)
            self._priority_pr_set.discard(item)
            self._priority_pr_enqueued_at.pop(item, None)
            self._priority_pr_sources.pop(item, None)
        for mapping in (
            self._priority_baseline_failures,
            self._priority_pr_retry_after,
            self._priority_item_failures,
            self._priority_baseline_external_bypassed,
            self._new_pr_initialization_attempts,
            self._new_pr_initialization_retry_after,
            self._new_pr_initialization_snapshot,
            self._draft_label_attempts,
            self._draft_label_retry_after,
            self._ordinary_pr_scan_retries,
        ):
            if isinstance(mapping, set):
                for item in [item for item in mapping if item[0] == repo]:
                    mapping.discard(item)
            else:
                for item in [item for item in mapping if item[0] == repo]:
                    mapping.pop(item, None)
        self._priority_generation += 1

    def _clear_unauthorized_transient_scheduling_state(self) -> None:
        """Discard queued hints on auth loss; persisted command cursors stay intact."""
        repos = set(self.config.active_repos) | set(self.config.github_repos)
        repos.update(self._machine_projection_versions)
        repos.update(self._machine_refresh_pending)
        repos.update(repo for repo, _ in self._machine_refresh_pr_versions)
        repos.update(repo for repo, _ in self._machine_refresh_task_records)
        repos.update(repo for repo, _ in self._machine_refresh_last_results)
        repos.update(repo for repo, _ in self._machine_refresh_last_log)
        repos.update(repo for repo, _ in self._machine_refresh_failures)
        repos.update(repo for repo, _ in self._machine_refresh_retry_after)
        repos.update(repo for repo, _ in self._review_pr_pending_set)
        repos.update(repo for repo, _ in self._review_pr_failures)
        repos.update(repo for repo, _ in self._review_pr_retry_after)
        repos.update(repo for repo, _ in self._evidence_sync_set)
        repos.update(repo for repo, _ in self._evidence_sync_active)
        repos.update(repo for repo, _ in self._evidence_sync_work)
        repos.update(repo for repo, _ in self._evidence_sync_failures)
        repos.update(repo for repo, _ in self._evidence_sync_retry_after)
        repos.update(self._evidence_sync_seeded_repos)
        repos.update(self._recent_discovery_monotonic)
        repos.update(self._recent_discovery_at)
        repos.update(self._recent_discovery_last_failure)
        repos.update(repo for repo, _ in self._last_evidence_projection)
        repos.update(self._machine_version_api_missing_repos)
        repos.update(self._machine_version_failure_log_at)
        repos.update(self._repository_policy_fingerprints)
        repos.update(self._repository_policy_last_success_at)
        for mapping in (
            self._priority_baseline_failures,
            self._priority_pr_retry_after,
            self._priority_item_failures,
            self._priority_baseline_external_bypassed,
            self._new_pr_initialization_attempts,
            self._new_pr_initialization_retry_after,
            self._new_pr_initialization_snapshot,
            self._draft_label_attempts,
            self._draft_label_retry_after,
            self._ordinary_pr_scan_retries,
        ):
            repos.update(item[0] for item in mapping)
        repos.update(repo for repo, _ in self._priority_pr_queue)
        for repo in repos:
            self._clear_repo_transient_scheduling_state(repo)
        # A partially completed authorization generation is re-established by
        # mark_repos_pending_baseline() on recovery. Keep stored comment cursors
        # untouched so old commands cannot be replayed by queue cleanup.
        self._priority_pr_queue.clear()
        self._priority_pr_set.clear()
        self._priority_pr_enqueued_at.clear()
        self._priority_pr_sources.clear()
        self._priority_source_repo_cursor.clear()

    def _invalidate_all_open_pr_listing_snapshots(self) -> None:
        self._clear_unauthorized_transient_scheduling_state()
        repos = set(self._open_pr_listing_tasks)
        repos.update(self._open_pr_listing_snapshots)
        repos.update(self._open_pr_listing_status)
        repos.update(self._open_pr_listing_next_attempt)
        for repo in repos:
            task = self._open_pr_listing_tasks.get(repo)
            if (repo not in self._open_pr_listing_snapshots
                    and (task is None or task.done())
                    and self._open_pr_listing_status.get(repo, {}).get("status")
                    == "authorization_unavailable"):
                continue
            self._invalidate_open_pr_listing_repo(
                repo, status="authorization_unavailable",
            )

    def _sync_open_pr_listing_repos(self, repos: list[str]) -> None:
        authorized = set(repos)
        known = set(self._open_pr_listing_tasks)
        known.update(self._open_pr_listing_snapshots)
        known.update(self._open_pr_listing_status)
        known.update(self._open_pr_listing_next_attempt)
        known.update(self._machine_projection_versions)
        known.update(self._machine_refresh_pending)
        known.update(repo for repo, _ in self._machine_refresh_pr_versions)
        known.update(repo for repo, _ in self._machine_refresh_task_records)
        known.update(repo for repo, _ in self._machine_refresh_last_results)
        known.update(repo for repo, _ in self._machine_refresh_last_log)
        known.update(repo for repo, _ in self._machine_refresh_failures)
        known.update(repo for repo, _ in self._machine_refresh_retry_after)
        known.update(repo for repo, _ in self._review_pr_pending_set)
        known.update(repo for repo, _ in self._review_pr_failures)
        known.update(repo for repo, _ in self._review_pr_retry_after)
        known.update(repo for repo, _ in self._evidence_sync_set)
        known.update(repo for repo, _ in self._evidence_sync_active)
        known.update(repo for repo, _ in self._evidence_sync_work)
        known.update(repo for repo, _ in self._evidence_sync_failures)
        known.update(repo for repo, _ in self._evidence_sync_retry_after)
        known.update(self._evidence_sync_seeded_repos)
        known.update(self._recent_discovery_monotonic)
        known.update(self._recent_discovery_at)
        known.update(self._recent_discovery_last_failure)
        known.update(repo for repo, _ in self._last_evidence_projection)
        known.update(self._machine_version_api_missing_repos)
        known.update(self._machine_version_failure_log_at)
        known.update(self._repository_policy_fingerprints)
        known.update(self._repository_policy_last_success_at)
        for mapping in (
            self._priority_baseline_failures,
            self._priority_pr_retry_after,
            self._priority_item_failures,
            self._priority_baseline_external_bypassed,
            self._new_pr_initialization_attempts,
            self._new_pr_initialization_retry_after,
            self._new_pr_initialization_snapshot,
            self._draft_label_attempts,
            self._draft_label_retry_after,
            self._ordinary_pr_scan_retries,
        ):
            known.update(item[0] for item in mapping)
        known.update(repo for repo, _ in self._priority_pr_queue)
        for repo in known - authorized:
            self._invalidate_open_pr_listing_repo(repo, remove=True)
            self._clear_repo_transient_scheduling_state(repo)

    def _schedule_open_pr_listing_refreshes(self, repos: list[str]) -> None:
        if self._github_backing_off():
            return
        now = self._monotonic()
        for repo in repos:
            if not self._open_pr_listing_repo_is_authorized(repo):
                continue
            current = self._open_pr_listing_tasks.get(repo)
            if current is not None and not current.done():
                continue
            if current is not None:
                self._open_pr_listing_tasks.pop(repo, None)
            if now < self._open_pr_listing_next_attempt.get(repo, 0.0):
                continue
            previous = self._open_pr_listing_status.get(repo, {})
            snapshot = self._open_pr_listing_snapshots.get(repo)
            self._open_pr_listing_status[repo] = {
                "status": "running",
                "last_attempt_at": datetime.now(timezone.utc).isoformat(),
                "last_success_at": previous.get("last_success_at"),
                "duration_seconds": previous.get("duration_seconds"),
                "snapshot_count": len(snapshot.get("prs", []))
                if isinstance(snapshot, dict) else 0,
                "failure_type": previous.get("failure_type"),
            }
            generation = self._open_pr_listing_generation.get(repo, 0)
            task = asyncio.create_task(
                self._refresh_open_pr_listing(repo, generation),
            )
            self._open_pr_listing_tasks[repo] = task

    async def _refresh_open_pr_listing(self, repo: str, generation: int) -> None:
        task = asyncio.current_task()
        started = self._monotonic()
        returned_count = 0
        development = self._development_target()
        try:
            if development is not None:
                # Local development reads exactly one PR by number instead of a
                # repository-wide listing, so no out-of-scope PR is ever
                # requested from GitHub.
                if (development[0] == repo.casefold()
                        and self._open_pr_listing_repo_is_authorized(repo)):
                    pr = await asyncio.wait_for(
                        self.proxy.get_pr(repo, development[1]),
                        timeout=OPEN_PR_LIST_QUERY_TIMEOUT_SECONDS,
                    )
                    prs = [pr] if isinstance(pr, dict) and pr.get("number") else []
                else:
                    prs = []
            else:
                prs = await asyncio.wait_for(
                    self.proxy.get_open_prs(repo),
                    timeout=OPEN_PR_LIST_QUERY_TIMEOUT_SECONDS,
                )
            if not isinstance(prs, list):
                raise TypeError("open PR listing did not return a list")
            returned_count = len(prs)
            completed = self._monotonic()
            if generation != self._open_pr_listing_generation.get(repo, 0):
                return
            if not self._open_pr_listing_repo_is_authorized(repo):
                self._open_pr_listing_snapshots.pop(repo, None)
                state = self._open_pr_listing_status.get(repo, {})
                state.update({
                    "status": "authorization_unavailable",
                    "last_success_at": None,
                    "snapshot_count": 0,
                    "failure_type": None,
                })
                return
            completed_at = datetime.now(timezone.utc).isoformat()
            duration = max(0.0, completed - started)
            self._open_pr_listing_snapshots[repo] = {
                "prs": list(prs),
                "completed_monotonic": completed,
                "completed_at": completed_at,
            }
            self._open_pr_listing_failures.pop(repo, None)
            self._open_pr_listing_next_attempt[repo] = (
                completed + OPEN_PR_LIST_REFRESH_SECONDS
            )
            self._open_pr_listing_status[repo] = {
                "status": "succeeded",
                "last_attempt_at": self._open_pr_listing_status.get(repo, {}).get(
                    "last_attempt_at",
                ),
                "last_success_at": completed_at,
                "duration_seconds": round(duration, 1),
                "snapshot_count": returned_count,
                "failure_type": None,
            }
            valid_prs = []
            for pr in prs:
                if not isinstance(pr, dict):
                    continue
                try:
                    number = int(pr.get("number") or 0)
                except (TypeError, ValueError):
                    continue
                if (number > 0 and pr.get("state", "open") == "open"
                        and not pr.get("merged")
                        and self._development_pr_allowed(repo, number)):
                    valid_prs.append((number, pr))
            self._observe_machine_projection_change(repo, valid_prs)
            logger.info(
                "watcher open PR listing completed repo=%s duration_seconds=%.1f returned_count=%s",
                repo, duration, returned_count,
            )
        except asyncio.CancelledError:
            if (generation == self._open_pr_listing_generation.get(repo, 0)
                    and self._open_pr_listing_repo_is_authorized(repo)):
                state = self._open_pr_listing_status.get(repo, {})
                state["status"] = "cancelled"
                state["duration_seconds"] = round(
                    max(0.0, self._monotonic() - started), 1,
                )
                self._open_pr_listing_next_attempt[repo] = self._monotonic()
            raise
        except Exception as exc:
            if generation == self._open_pr_listing_generation.get(repo, 0):
                authorized = self._open_pr_listing_repo_is_authorized(repo)
                previous = self._open_pr_listing_status.get(repo, {})
                snapshot = self._open_pr_listing_snapshots.get(repo)
                failures = self._open_pr_listing_failures.get(repo, 0) + 1
                self._open_pr_listing_failures[repo] = failures
                delay = min(
                    OPEN_PR_LIST_FAILURE_MAX_BACKOFF_SECONDS,
                    OPEN_PR_LIST_REFRESH_SECONDS * (2 ** min(failures - 1, 8)),
                )
                retry_after = getattr(exc, "retry_after_seconds", 0.0)
                try:
                    retry_after = max(0.0, float(retry_after or 0.0))
                except (TypeError, ValueError):
                    retry_after = 0.0
                delay = max(delay, retry_after)
                self._open_pr_listing_next_attempt[repo] = self._monotonic() + delay
                if not authorized:
                    self._open_pr_listing_snapshots.pop(repo, None)
                    snapshot = None
                self._open_pr_listing_status[repo] = {
                    "status": "failed" if authorized else "authorization_unavailable",
                    "last_attempt_at": previous.get("last_attempt_at"),
                    "last_success_at": previous.get("last_success_at")
                    if authorized else None,
                    "duration_seconds": round(
                        max(0.0, self._monotonic() - started), 1,
                    ),
                    "snapshot_count": len(snapshot.get("prs", []))
                    if isinstance(snapshot, dict) else 0,
                    "failure_type": type(exc).__name__,
                }
            logger.warning(
                "watcher open PR listing failed repo=%s duration_seconds=%.1f returned_count=%s failure_type=%s",
                repo, max(0.0, self._monotonic() - started), returned_count,
                type(exc).__name__,
            )
        finally:
            if self._open_pr_listing_tasks.get(repo) is task:
                self._open_pr_listing_tasks.pop(repo, None)

    def _usable_open_pr_snapshot(self, repo: str) -> dict | None:
        snapshot = self._open_pr_listing_snapshots.get(repo)
        if not isinstance(snapshot, dict):
            return None
        age = self._monotonic() - snapshot.get("completed_monotonic", 0.0)
        if 0.0 <= age <= OPEN_PR_SNAPSHOT_MAX_AGE_SECONDS:
            return snapshot
        return None

    def _open_pr_listing_diagnostics(self) -> dict:
        result = {}
        repos = list(dict.fromkeys(self.config.active_repos))
        for repo in repos:
            state = self._open_pr_listing_status.get(repo, {})
            snapshot = self._open_pr_listing_snapshots.get(repo)
            age = None
            fresh = False
            snapshot_count = 0
            if isinstance(snapshot, dict):
                snapshot_count = len(snapshot.get("prs", []))
                age = max(
                    0.0,
                    self._monotonic() - snapshot.get("completed_monotonic", 0.0),
                )
                fresh = age <= OPEN_PR_SNAPSHOT_MAX_AGE_SECONDS
            result[repo] = {
                "status": state.get("status", "idle"),
                "last_attempt_at": state.get("last_attempt_at"),
                "last_success_at": state.get("last_success_at"),
                "snapshot_count": snapshot_count,
                "snapshot_age_seconds": round(age, 1) if age is not None else None,
                "snapshot_fresh": fresh,
                "failure_type": state.get("failure_type"),
            }
        return result

    def _public_recent_command_metric(self) -> dict | None:
        key = self._latest_recent_command_key
        item = self._recent_command_records.get(key) if key is not None else None
        if not isinstance(item, dict):
            return None
        metric = {name: value for name, value in item.items()
                  if not name.startswith("_")}
        created_to_processing = None
        discovery_delay = item.get("discovery_delay_seconds")
        discovery_to_processing = item.get("discovery_to_processing_seconds")
        if isinstance(discovery_delay, (int, float)):
            completed_delay = item.get("discovery_to_completion_seconds")
            if item.get("status") in {"discovered", "retry", "processing"}:
                created_to_processing = self._recent_command_latency(item)
            elif (item.get("status") in {"handled", "already_processed"}
                    and isinstance(completed_delay, (int, float))):
                created_to_processing = discovery_delay + completed_delay
            elif isinstance(discovery_to_processing, (int, float)):
                created_to_processing = discovery_delay + discovery_to_processing
        metric["created_to_processing_seconds"] = (
            round(created_to_processing, 3)
            if isinstance(created_to_processing, (int, float)) else None
        )
        metric["over_60_seconds"] = bool(
            isinstance(created_to_processing, (int, float))
            and created_to_processing > 60.0
        )
        metric["latency_seconds"] = (
            self._recent_command_latency(item)
            if item.get("status") in {"discovered", "retry", "processing"}
            else item.get("latency_seconds")
        )
        if metric["over_60_seconds"] and not item.get("_over_60_diagnostic_logged"):
            item["_over_60_diagnostic_logged"] = True
            logger.warning(
                "watcher recent command processing exceeded 60 seconds repo=%s pr=%s trigger=%s comment_id=%s status=%s command_wait_seconds=%.3f comment_created_at=%s discovered_at=%s queued_at=%s dispatch_started_at=%s dispatch_completed_at=%s failure_reason=%s",
                item.get("repo"), item.get("pr_number"), item.get("event_type"),
                item.get("comment_id"), item.get("status"),
                created_to_processing, item.get("comment_created_at"),
                item.get("discovered_at"), item.get("queued_at"),
                item.get("dispatch_started_at"), item.get("dispatch_completed_at"),
                item.get("failure_reason"),
            )
        return metric

    def _recent_command_latency(self, record: dict, *, now: float | None = None) -> float | None:
        discovery_delay = record.get("discovery_delay_seconds")
        discovered_mono = record.get("_discovered_monotonic")
        if not isinstance(discovery_delay, (int, float)) or not isinstance(
                discovered_mono, (int, float)):
            return None
        current = self._monotonic() if now is None else now
        return round(max(0.0, discovery_delay + current - discovered_mono), 3)

    def _pending_command_wait(self, repo: str, pr_number: int) -> tuple[int | None, float | None]:
        pending = [
            record for (record_repo, record_pr, _comment_id), record
            in self._recent_command_records.items()
            if record_repo == repo and record_pr == pr_number
            and isinstance(record, dict)
            and record.get("event_type") == "slash_command"
            and record.get("status") not in {"handled", "already_processed"}
        ]
        record = min(
            pending, key=lambda item: item.get("comment_id", 0), default=None,
        )
        if not isinstance(record, dict):
            return None, None
        return record.get("comment_id"), self._recent_command_latency(record)

    def _log_recent_command_diagnostic(self, event: str, record: dict) -> None:
        logger.info(
            "watcher recent command event=%s repo=%s pr=%s trigger=%s comment_id=%s comment_created_at=%s discovered_at=%s queued_at=%s processing_started_at=%s processing_completed_at=%s processing_duration_seconds=%s dispatch_started_at=%s dispatch_completed_at=%s command_wait_seconds=%s failure_reason=%s",
            event, record.get("repo"), record.get("pr_number"), record.get("event_type"),
            record.get("comment_id"), record.get("comment_created_at"),
            record.get("discovered_at"), record.get("queued_at"),
            record.get("processing_started_at"), record.get("processing_completed_at"),
            record.get("processing_duration_seconds"),
            record.get("dispatch_started_at"), record.get("dispatch_completed_at"),
            self._recent_command_latency(record), record.get("failure_reason"),
        )

    @staticmethod
    def _parse_comment_time(value) -> datetime | None:
        if not isinstance(value, str) or not value.strip():
            return None
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None
        return parsed.astimezone(timezone.utc)

    @staticmethod
    def _comment_cursor_through_cutoff(
        comments: list[dict], cutoff: datetime, lower_bound: int = 0,
    ) -> int | None:
        """Advance through the ordered comment prefix no newer than cutoff."""
        if (not isinstance(comments, list)
                or not isinstance(cutoff, datetime)
                or cutoff.tzinfo is None or cutoff.utcoffset() is None
                or not isinstance(lower_bound, int) or isinstance(lower_bound, bool)
                or lower_bound < 0
                or any(not isinstance(comment, dict) for comment in comments)):
            return None
        try:
            ordered_comments = sorted(comments, key=lambda comment: comment.get("id"))
        except (TypeError, ValueError):
            return None
        cursor = lower_bound
        cutoff_utc = cutoff.astimezone(timezone.utc)
        for comment in ordered_comments:
            comment_id = comment.get("id")
            if (not isinstance(comment_id, int) or isinstance(comment_id, bool)
                    or comment_id < 0):
                return None
            if comment_id <= cursor:
                continue
            created_at = GitHubCommandWatcher._parse_comment_time(
                comment.get("created_at")
            )
            if created_at is None:
                return None
            if created_at > cutoff_utc:
                break
            cursor = comment_id
        return cursor

    def _recent_comment_pr_number(self, repo: str, comment: dict) -> int | None:
        issue_url = comment.get("issue_url") if isinstance(comment, dict) else None
        if not isinstance(issue_url, str) or not issue_url.strip():
            return None
        parsed = urlparse(issue_url.strip())
        api = urlparse(self.config.github_api_url)
        if (parsed.scheme.lower() != api.scheme.lower()
                or parsed.netloc.lower() != api.netloc.lower()):
            return None
        match = re.search(
            r"/repos/" + re.escape(repo) + r"/issues/([1-9][0-9]*)/?$",
            parsed.path,
            re.IGNORECASE,
        )
        if match is None:
            return None
        try:
            return int(match.group(1))
        except (TypeError, ValueError):
            return None

    def _is_foreign_bot_comment(self, comment: dict) -> bool:
        """Detect any bot-authored comment that is not our own App comment.

        ``proxy.is_bot_comment`` deliberately matches only the configured App,
        because that provenance is what lifecycle writes trust. Command
        parsing needs the wider complement: another GitHub App or bot can post
        text that happens to look like a command, and it must never be read as
        a human instruction. Only an explicit ``type == "Bot"`` user or a
        ``performed_via_github_app`` block counts here, so ordinary human
        comments (which never carry either field) are unaffected.
        """
        if not isinstance(comment, dict):
            return False
        # The configured review-agent account is a trusted protocol author.
        # Its terminal Build/Code Review comment must still reach reconcile,
        # even when GitHub also attributes it to a Bot user or another App, so
        # this exemption is checked before the generic bot detection below.
        if self._is_trusted_review_completion(comment):
            return False
        if self.proxy.is_bot_comment(comment):
            return True
        user = comment.get("user")
        if isinstance(user, dict) and user.get("type") == "Bot":
            return True
        return isinstance(comment.get("performed_via_github_app"), dict)

    def _is_trusted_review_completion(self, comment: dict) -> bool:
        """Recognize review completion hints without trusting Markdown alone."""
        user = comment.get("user")
        if not isinstance(user, dict):
            return False
        author_id = str(user.get("id", ""))
        author_login = user.get("login")
        if (not self.config.review_comment_author_id
                or author_id != self.config.review_comment_author_id
                or author_login != self.config.review_comment_author_login):
            return False
        body = comment.get("body")
        if not isinstance(body, str) or PR_REVIEW_MARKER not in body:
            return False
        # Only terminal Build Result / Code Review protocol comments should
        # accelerate reconciliation. Progress, test output, and arbitrary
        # comments from the trusted account remain on the ordinary scan path.
        return ((BUILD_HEADING in body and "Build Result" in body)
                or (CODE_REVIEW_HEADING in body and "Code Review" in body))

    def _has_pending_review_completion(
        self, repo: str, pr_number: int, comments, cursor: int,
    ) -> bool:
        """Return True only when a trusted Review Completion still needs reconcile.

        A baseline must refresh the lifecycle after consuming the cursor *only*
        when a terminal Build/Code-Review comment newer than the persisted
        cursor is waiting to be reflected. When the HEAD and lifecycle are
        already current this is False, so a same-HEAD baseline neither
        reconciles a second time nor re-archives the round.
        """
        if not isinstance(cursor, int) or isinstance(cursor, bool):
            return False
        if isinstance(comments, list):
            for comment in comments:
                if not isinstance(comment, dict):
                    continue
                comment_id = comment.get("id")
                if (type(comment_id) is int and comment_id > cursor
                        and self._is_trusted_review_completion(comment)):
                    return True
        for (observed_repo, observed_pr, comment_id), record in self._recent_command_records.items():
            if (observed_repo == repo and observed_pr == pr_number
                    and comment_id > cursor
                    and isinstance(record, dict)
                    and record.get("event_type") == "review_completion"
                    and record.get("status") not in {"handled", "already_processed"}):
                return True
        return False

    def _observe_recent_command(self, repo, pr_number, comment, created_at):
        if (not self._development_pr_allowed(repo, pr_number)
                or (not self._is_trusted_review_completion(comment)
                    and not self._development_actor_allowed(comment))):
            return None
        comment_id = comment.get("id")
        if type(comment_id) is not int or comment_id <= 0:
            return None
        key = (repo, pr_number, comment_id)
        if key not in self._recent_command_records:
            is_review_completion = self._is_trusted_review_completion(comment)
            now_utc = datetime.now(timezone.utc)
            record = {
                "repo": repo, "pr_number": pr_number, "comment_id": comment_id,
                "event_type": "review_completion" if is_review_completion else "slash_command",
                "created_at": comment.get("created_at"),
                "comment_created_at": comment.get("created_at"),
                "discovered_at": now_utc.isoformat(),
                "discovery_delay_seconds": round(max(
                    0.0, (now_utc - created_at).total_seconds(),
                ), 3),
                "queued_at": None,
                "dispatch_started_at": None, "dispatch_completed_at": None,
                "latency_seconds": None,
                "processing_started_at": None, "processing_completed_at": None,
                "discovery_to_processing_seconds": None,
                "discovery_to_completion_seconds": None,
                "processing_duration_seconds": None,
                "failure_reason": None, "last_failure_reason": None,
                "status": "discovered",
                "_discovered_monotonic": self._monotonic(),
                "_created_sort": (created_at.timestamp(), comment_id),
            }
            self._recent_command_records[key] = record
            latest_key = self._latest_recent_command_key
            latest = self._recent_command_records.get(latest_key) if latest_key else None
            if latest is None or record["_created_sort"] >= latest.get("_created_sort", (0.0, 0)):
                self._latest_recent_command_key = key
            self._log_recent_command_diagnostic("discovered", record)
            if len(self._recent_command_records) > 512:
                # A record that still owes a one-time rejection notice must
                # survive eviction, otherwise the pre-baseline command would be
                # dropped without notice. Fall back to plain oldest-first only
                # if every record is pending.
                evictable = [
                    item for item in self._recent_command_records
                    if item not in self._pending_baseline_notices
                ] or list(self._recent_command_records)
                oldest = min(evictable,
                             key=lambda item: self._recent_command_records[item].get(
                                 "_discovered_monotonic", 0.0))
                self._recent_command_records.pop(oldest, None)
                if oldest == self._latest_recent_command_key:
                    self._latest_recent_command_key = max(
                        self._recent_command_records,
                        key=lambda item: self._recent_command_records[item].get("_created_sort", (0.0, 0)),
                        default=None,
                    )
        return key

    def _mark_recent_command_queued(self, repo, pr_number, comment_id, *, queued_at=None):
        record = self._recent_command_records.get((repo, pr_number, comment_id))
        if not isinstance(record, dict):
            return
        if not isinstance(record.get("queued_at"), str):
            record["queued_at"] = queued_at or datetime.now(timezone.utc).isoformat()
            self._log_recent_command_diagnostic("queued", record)

    def _mark_recent_command_processing(self, repo, pr_number, comment_id):
        key = (repo, pr_number, comment_id)
        record = self._recent_command_records.get(key)
        if not isinstance(record, dict):
            return
        started_at = datetime.now(timezone.utc).isoformat()
        elapsed = max(0.0, self._monotonic() - record.get("_discovered_monotonic", self._monotonic()))
        record.update(
            processing_started_at=started_at,
            processing_completed_at=None,
            dispatch_started_at=None, dispatch_completed_at=None,
            failure_reason=None, latency_seconds=None,
            discovery_to_processing_seconds=round(elapsed, 3),
            discovery_to_completion_seconds=None,
            processing_duration_seconds=None,
            _processing_started_monotonic=self._monotonic(),
            _processing_attempt_count=record.get("_processing_attempt_count", 0) + 1,
            status="processing",
        )
        self._log_recent_command_diagnostic("processing", record)

    def _mark_recent_command_dispatch_started(self, repo, pr_number, comment_id):
        record = self._recent_command_records.get((repo, pr_number, comment_id))
        if not isinstance(record, dict):
            return
        record["dispatch_started_at"] = datetime.now(timezone.utc).isoformat()
        self._log_recent_command_diagnostic("dispatch_started", record)

    def _mark_recent_command_dispatch_completed(self, repo, pr_number, comment_id):
        record = self._recent_command_records.get((repo, pr_number, comment_id))
        if not isinstance(record, dict):
            return
        record["dispatch_completed_at"] = datetime.now(timezone.utc).isoformat()

    def _finish_recent_command(
        self, repo, pr_number, comment_id, *, failure_reason=None, retryable=True,
    ):
        record = self._recent_command_records.get((repo, pr_number, comment_id))
        if not isinstance(record, dict):
            return
        if failure_reason is not None:
            record["last_failure_reason"] = failure_reason
            record["last_failure_at"] = datetime.now(timezone.utc).isoformat()
        record["failure_reason"] = failure_reason
        completed_mono = self._monotonic()
        record["processing_completed_at"] = datetime.now(timezone.utc).isoformat()
        if (record.get("dispatch_started_at") is not None
                and record.get("dispatch_completed_at") is None):
            record["dispatch_completed_at"] = record["processing_completed_at"]
        discovered_mono = record.get("_discovered_monotonic")
        if isinstance(discovered_mono, (int, float)):
            record["discovery_to_completion_seconds"] = round(
                max(0.0, completed_mono - discovered_mono), 3,
            )
        started_mono = record.get("_processing_started_monotonic")
        if isinstance(started_mono, (int, float)):
            record["processing_duration_seconds"] = round(
                max(0.0, completed_mono - started_mono), 3,
            )
        record["latency_seconds"] = self._recent_command_latency(
            record, now=completed_mono,
        )
        record["status"] = "retry" if failure_reason and retryable else "handled"
        self._log_recent_command_diagnostic(
            "dispatch_completed" if record.get("dispatch_started_at") else "finished",
            record,
        )

    def _mark_recent_command_already_processed(self, repo, pr_number, comment_id):
        record = self._recent_command_records.get((repo, pr_number, comment_id))
        if not isinstance(record, dict):
            return
        record.update(
            status="already_processed", failure_reason=None,
            processing_started_at=None, processing_completed_at=None,
            discovery_to_processing_seconds=None,
            discovery_to_completion_seconds=None,
            processing_duration_seconds=None,
        )

    def _remember_recent_command_already_processed(self, repo, pr_number, comment_id):
        key = (repo, pr_number, comment_id)
        if not isinstance(self._recent_command_records.get(key), dict):
            self._recent_command_records[key] = {
                "repo": repo,
                "pr_number": pr_number,
                "comment_id": comment_id,
                "event_type": "slash_command",
                "status": "discovered",
                "_created_sort": (float("-inf"), comment_id),
            }
            if len(self._recent_command_records) > 512:
                evictable = [
                    candidate for candidate in self._recent_command_records
                    if candidate != key
                    and candidate not in self._pending_baseline_notices
                ] or [
                    candidate for candidate in self._recent_command_records
                    if candidate != key
                ]
                if evictable:
                    oldest = min(
                        evictable,
                        key=lambda candidate: self._recent_command_records[
                            candidate
                        ].get("_discovered_monotonic", 0.0),
                    )
                    self._recent_command_records.pop(oldest, None)
        self._mark_recent_command_already_processed(repo, pr_number, comment_id)

    def _recent_command_notice_posted(self, repo, pr_number, comment_id, topic) -> bool:
        record = self._recent_command_records.get((repo, pr_number, comment_id))
        if not isinstance(record, dict):
            return False
        return topic in set(record.get("posted_notices") or ())

    def _mark_recent_command_notice_posted(self, repo, pr_number, comment_id, topic):
        record = self._recent_command_records.get((repo, pr_number, comment_id))
        if not isinstance(record, dict):
            return
        notices = set(record.get("posted_notices") or ())
        notices.add(topic)
        record["posted_notices"] = sorted(notices)

    @staticmethod
    def _is_progress_reply_body(body):
        visible = re.sub(r"<!--.*?-->", "", body, flags=re.DOTALL).casefold()
        progress_phrases = (
            "正在检查部署条件",
            "预检已通过，正在准备部署请求",
            "部署条件已通过，正在准备发送部署请求",
            "部署 post 已发送，正在确认运行镜像",
            "正在核对结果，请勿重复审批",
            "尚未发送部署 post",
        )
        return any(phrase in visible for phrase in progress_phrases)

    async def _read_final_command_result(
        self, repo, pr_number, comment_id, *, comments=None,
    ):
        """Confirm the Service's final result bound to the source comment ID."""
        key = (repo, pr_number, comment_id)
        cached = self._confirmed_command_results.get(key)
        if cached in {"accepted", "rejected"}:
            # A terminal outcome is durable: re-confirming it costs nothing,
            # and the watcher consumes the source on a confirmed terminal
            # result. An uncertain outcome is NOT a terminal outcome: a
            # request_deploy stays re-dispatchable until its guarded write is
            # either committed or truthfully rejected, so it is never cached
            # and the source is never consumed on uncertainty alone.
            return cached
        if comments is None:
            try:
                comments = await self.proxy.get_issue_comments(repo, pr_number)
            except Exception as exc:
                logger.warning(
                    "watcher final reply readback failed repo=%s pr=%s comment_id=%s reason=%s",
                    repo, pr_number, comment_id, _github_failure_reason(exc),
                )
                return None
        if not isinstance(comments, list):
            return None
        reply_marker = re.compile(
            r"<!--\s*deploy-approval-reply-to-comment:(\d+)\s*-->"
        )
        result_marker = re.compile(
            r"<!--\s*deploy-approval-result:([a-z-]+)\s*-->"
        )
        qa_marker = re.compile(
            r"<!--\s*deploy-approval-qa:(.*?)\s*-->", re.DOTALL,
        )
        bound = []
        for comment in comments:
            if not isinstance(comment, dict) or not self.proxy.is_bot_comment(comment):
                continue
            body = comment.get("body")
            if not isinstance(body, str):
                continue
            if self._is_progress_reply_body(body):
                continue
            ids = reply_marker.findall(body)
            if str(comment_id) in ids:
                bound.append((body, ids, result_marker.findall(body), qa_marker.findall(body)))
        if len(bound) != 1:
            return None
        body, ids, results, qa_payloads = bound[0]
        if (ids != [str(comment_id)] or len(results) != 1
                or results[0] not in {"accepted", "rejected", "uncertain"}):
            return None
        result = results[0]
        if result == "rejected":
            if len(qa_payloads) != 1:
                return None
            try:
                qa = json.loads(qa_payloads[0])
            except (TypeError, ValueError):
                return None
            if (not isinstance(qa, dict)
                    or not isinstance(qa.get("status"), str)
                    or not isinstance(qa.get("error"), str)
                    or not qa["error"].strip()
                    or not isinstance(qa.get("head"), str)
                    or re.fullmatch(r"[0-9a-f]{40}", qa["head"]) is None
                    or not isinstance(qa.get("labels"), list)
                    or any(not isinstance(label, str) for label in qa["labels"])
                    or not isinstance(qa.get("next_commands"), list)
                    or any(not isinstance(command, str)
                           for command in qa["next_commands"])):
                return None
            qa_status = qa["status"].strip()
            if qa_status.casefold().startswith("status:"):
                qa_status = qa_status.split(":", 1)[1].strip()
            status_labels = [
                label for label in qa["labels"]
                if label.casefold().startswith("status:")
            ]
            if (len(status_labels) != 1
                    or status_labels[0].casefold() not in CANONICAL_STATUS_LABELS
                    or qa_status.casefold()
                    != status_labels[0].split(":", 1)[1].strip().casefold()):
                return None
            visible_body = re.sub(r"<!--.*?-->", "", body, flags=re.DOTALL)
            visible_command_reader = getattr(
                self.controller, "_visible_command_lines", None,
            )
            if not callable(visible_command_reader):
                return None
            visible_commands = visible_command_reader(visible_body)
            if not isinstance(visible_commands, list):
                return None
            visible_commands = [item for item in visible_commands
                                if isinstance(item, str)]
            if qa["next_commands"] != visible_commands:
                return None
        if result in {"accepted", "rejected"}:
            self._confirmed_command_results[key] = result
        while len(self._confirmed_command_results) > RECENT_COMMAND_NOTICE_MAX:
            self._confirmed_command_results.pop(
                next(iter(self._confirmed_command_results)),
            )
        record = self._recent_command_records.get(key)
        if isinstance(record, dict):
            record["final_result"] = result
        return result

    async def _source_has_final_reply_marker(self, repo, pr_number, comment_id):
        """Distinguish a delayed/invalid final reply from a reply that is absent."""
        try:
            comments = await self.proxy.get_issue_comments(repo, pr_number)
        except Exception:
            return True  # Fail closed: never create a competing final reply.
        if not isinstance(comments, list):
            return True
        marker = re.compile(
            r"<!--\s*deploy-approval-reply-to-comment:(\d+)\s*-->"
        )
        return any(
            isinstance(comment, dict)
            and self.proxy.is_bot_comment(comment)
            and isinstance(comment.get("body"), str)
            and not self._is_progress_reply_body(comment["body"])
            and str(comment_id) in marker.findall(comment["body"])
            for comment in comments
        )

    async def _durable_rejected_approval_outcome(self, repo, pr_number, comment_id):
        """Recover a persisted pre-POST approval refusal without dispatching it again."""
        try:
            pr = await self.proxy.get_pr(repo, pr_number)
            state = await self.proxy.read_hidden_state(repo, pr_number)
        except Exception:
            return None
        head = (
            (pr.get("head") or {}).get("sha", "")
            if isinstance(pr, dict) else ""
        )
        if (not isinstance(head, str)
                or re.fullmatch(r"[0-9a-f]{40}", head) is None
                or not isinstance(state, dict)
                or state.get("head_sha") != head
                or state.get("status") not in {"deploy-ready", "deploy-requested"}
                or not isinstance(state.get("round_id"), str)
                or re.fullmatch(re.escape(head) + r"-[0-9]+", state["round_id"]) is None):
            return None
        command = state.get("command")
        if (not isinstance(command, dict)
                or command.get("comment_id") != comment_id
                or command.get("kind") != "approve_deploy"
                or command.get("phase") != "completed"):
            return None
        attempts = state.get("approve_attempts")
        if not isinstance(attempts, list):
            return None
        attempt = next((item for item in reversed(attempts)
                        if isinstance(item, dict)
                        and item.get("comment_id") == comment_id), None)
        if not isinstance(attempt, dict):
            return None
        if attempt.get("health") != []:
            return None
        outcome = attempt.get("outcome")
        if outcome == "approval_revoked":
            topic = "approve-deploy-approval-revoked"
            message = "审批命令已被删除或修改；这次没有发送部署请求。"
        elif outcome in {"preflight_unavailable", "blocked_occupied"}:
            topic = "deployment-preflight-failed"
            message = "部署前检查未通过；这次没有发送部署请求。"
        else:
            return None
        return {"result": "rejected", "topic": topic, "message": message}

    async def _consume_final_command_reply(self, repo, pr_number, comment_id):
        result = await self._read_final_command_result(repo, pr_number, comment_id)
        if result is None:
            return False
        if result == "uncertain":
            # Uncertain is not terminal. A ``request_deploy`` must stay
            # re-dispatchable and its source must stay below the cursor: it
            # is never consumed on uncertainty alone, only on a confirmed
            # accepted or rejected final result. An ``approve_deploy`` (and
            # other commands) keep their original safe behavior: the source
            # is consumed so the uncertain result is never re-sent. When the
            # original command cannot be read, no type is guessed — the
            # conservative default keeps the source below the cursor.
            kind = await self._source_command_kind(repo, pr_number, comment_id)
            if kind in {"", "request_deploy"}:
                return False
            return await self._consume_comment_cursor(repo, pr_number, comment_id)
        consumed = await self._consume_comment_cursor(repo, pr_number, comment_id)
        self._finish_recent_command(
            repo, pr_number, comment_id,
            failure_reason=(None if consumed else "cursor_persist_not_confirmed"),
            retryable=not consumed,
        )
        return consumed

    async def _bot_reply_masks_unresolved_source(
        self, repo, pr_number, bot_comment, state, bot_comment_id: int,
        comments=None,
    ) -> bool:
        """True when advancing to ``bot_comment_id`` would skip unmet work.

        Any bot comment (our own reply, a history archive, an informational
        notice) normally only needs its cursor advanced so the same history is
        not re-scanned forever. But when an EARLIER source command in
        ``(cursor, bot_comment_id)`` still has no confirmed terminal result,
        advancing to the bot comment id would move the cursor past that source
        and silently retire it. Detect that case so the caller can refuse the
        advance and let the lower-id source be retried first.

        The scan deliberately covers the whole interval, not only the source a
        reply marker points at: a reply bound to comment A can sit above an
        unrelated unresolved command B that was posted in between, and B must
        not be skipped either.
        """
        if not isinstance(bot_comment, dict):
            return False
        if isinstance(state, dict):
            cursor = state.get("last_processed_comment_id", 0)
        else:
            cursor = 0
        if type(cursor) is not int or cursor < 0:
            # No trustworthy cursor: do not block an advance we cannot judge.
            return False
        if bot_comment_id <= cursor:
            return False
        snapshot = comments
        if not isinstance(snapshot, list):
            try:
                snapshot = await self.proxy.get_issue_comments(repo, pr_number)
            except Exception:
                # A read failure means we cannot prove the interval is clear.
                # Treat the unresolved state as blocking: never let the cursor
                # jump over sources we failed to inspect.
                return True
            if not isinstance(snapshot, list):
                return True
        for item in snapshot:
            if not isinstance(item, dict):
                continue
            source_id = item.get("id")
            if (type(source_id) is not int or source_id <= cursor
                    or source_id >= bot_comment_id):
                continue
            if self.proxy.is_bot_comment(item):
                continue
            if self._is_trusted_review_completion(item):
                # A trusted Review Completion is not a developer command; it is
                # handled by reconcile and must not pin the cursor.
                continue
            body = item.get("body")
            if not isinstance(body, str) or not body.strip():
                continue
            try:
                parsed = commands_mod.parse_command(body, comment_id=source_id)
            except Exception:
                continue
            if not parsed.is_command:
                continue
            confirmed = await self._read_final_command_result(
                repo, pr_number, source_id, comments=snapshot,
            )
            kind = _command_kind(parsed)
            if (confirmed is None
                    and self._has_bound_reply(snapshot, source_id, self.proxy)):
                # A source-bound bot reply exists even though its result marker
                # could not be parsed (for example a truncated or malformed
                # result block). That is NOT a confirmed terminal answer: the
                # command still owes a well-formed final result. Refuse the
                # advance UNLESS the durable state already records this exact
                # command as completed — then its work is provably done and the
                # malformed reply must not pin the cursor (and starve newer
                # commands) forever.
                command = state.get("command") if isinstance(state, dict) else None
                source_completed = (
                    isinstance(command, dict)
                    and command.get("comment_id") == source_id
                    and command.get("kind") == kind
                    and command.get("phase") == "completed"
                )
                if not source_completed:
                    return True
                continue
            if confirmed in {"accepted", "rejected"}:
                # The source already reached a terminal result; it does not owe
                # work and must not pin the cursor below this bot comment.
                continue
            # Reuse the kind from the body already parsed above instead of a
            # second GitHub read: a transient read failure would otherwise turn
            # the kind into "" and wrongly pin the cursor.
            if kind != "request_deploy":
                if confirmed == "uncertain":
                    # For every non-redispatchable command (notably
                    # approve_deploy) the recorded ``uncertain`` notice IS the
                    # final answer, so it must not pin the cursor forever.
                    continue
                # Otherwise the source still needs its single final notice;
                # refuse the advance and let recovery finish it.
                return True
            # request_deploy: a COMMITTED application (the persisted round's
            # command IS this source and completed) is recovered by the
            # behind-cursor persisted branch, which delivers the idempotent
            # owner notice without needing the cursor kept low. Pinning the
            # cursor on it — notably when a legacy "uncertain" marker sits on
            # the source and can never be replaced — would block forever. An
            # UNCOMMITTED application was never saved, so it must be
            # re-dispatched under the service guards and must not be skipped.
            command = state.get("command") if isinstance(state, dict) else None
            committed = (
                isinstance(command, dict)
                and command.get("comment_id") == source_id
                and command.get("kind") == "request_deploy"
                and command.get("phase") == "completed"
            )
            if committed:
                continue
            return True
        return False

    @staticmethod
    def _has_bound_reply(comments, comment_id: int, proxy=None) -> bool:
        """Whether any trusted bot comment carries this source's reply marker."""
        marker_re = re.compile(
            r"<!--\s*deploy-approval-reply-to-comment:(\d+)\s*-->"
        )
        for item in comments if isinstance(comments, list) else []:
            if not isinstance(item, dict) or not isinstance(item.get("body"), str):
                continue
            if proxy is not None and not proxy.is_bot_comment(item):
                continue
            if str(comment_id) not in marker_re.findall(item["body"]):
                continue
            # A progress reply is not a final answer; ignore it.
            if GitHubCommandWatcher._is_progress_reply_body(item["body"]):
                continue
            return True
        return False

    async def _source_command_kind(self, repo, pr_number, comment_id) -> str:
        """Trusted kind of the original source command, read from GitHub.

        Used to distinguish command recovery policy: an ``approve_deploy`` may
        already have POSTed and must never be re-dispatched, while a
        ``request_deploy`` is a lifecycle-only application that can be safely
        re-applied under its existing CAS/HEAD/authorization guards.
        """
        try:
            origin = await self.proxy.get_comment(repo, comment_id)
        except Exception:
            return ""
        body = origin.get("body") if isinstance(origin, dict) else ""
        if not isinstance(body, str) or not body.strip():
            return ""
        try:
            parsed = commands_mod.parse_command(body, comment_id=comment_id)
        except Exception:
            return ""
        if parsed is None:
            return ""
        kind = _command_kind(parsed)
        return "" if kind == "unknown" else kind

    async def _source_request_deploy_valid(
        self, repo, pr_number, comment_id,
    ) -> str:
        """Whether the original source command still authorizes a re-dispatch.

        Returns ``"valid"``, ``"invalid"`` or ``"read_failed"``. A read failure
        is never treated as invalid: neither state can prove the write did or
        did not land, so the caller must keep verifying only.

        Authority is proven the same strict way the service validates a fresh
        request_deploy: the comment URL must be exactly the API URL for this
        repo+comment, the issue URL exactly the API URL for this repo+PR, the
        author ID must match and be a real user (not a bot), and the body must
        be an unedited, parseable ``request_deploy`` of the accepted form.
        PR ownership is NEVER inferred from a URL suffix.
        """
        try:
            origin = await self.proxy.get_comment(repo, comment_id)
        except Exception:
            return "read_failed"
        if not isinstance(origin, dict):
            return "read_failed"
        if origin.get("id") != comment_id:
            return "invalid"
        user = origin.get("user") or {}
        author_id = user.get("id")
        if (not isinstance(author_id, int) or author_id <= 0
                or isinstance(author_id, bool)
                or not isinstance(user.get("id"), int)
                or user.get("id") != author_id):
            return "invalid"
        # The command must come from the REAL PR author, not any random
        # positive user id. Cross-check against the PR's own author.
        try:
            pr = await self.proxy.get_pr(repo, pr_number)
        except Exception:
            return "read_failed"
        if (not isinstance(pr, dict)
                or not isinstance(pr.get("user"), dict)
                or pr.get("user").get("id") != author_id):
            return "invalid"
        body = origin.get("body")
        if not isinstance(body, str) or not body.strip():
            return "invalid"
        if not isinstance(origin.get("url"), str) or not origin.get("issue_url"):
            return "invalid"
        api_base = self.config.github_api_url.rstrip("/")
        if origin.get("url") != f"{api_base}/repos/{repo}/issues/comments/{comment_id}":
            return "invalid"
        if origin.get("issue_url") != f"{api_base}/repos/{repo}/issues/{pr_number}":
            return "invalid"
        created_at = origin.get("created_at")
        if not isinstance(created_at, str) or origin.get("updated_at") != created_at:
            # An edited command no longer matches what the developer issued.
            return "invalid"
        if self.proxy.is_bot_comment(origin):
            return "invalid"
        try:
            parsed = commands_mod.parse_command(body, comment_id=comment_id)
        except Exception:
            return "invalid"
        if parsed is None or _command_kind(parsed) != "request_deploy":
            return "invalid"
        return "valid"

    async def _original_round_commits(self, repo, pr_number, comment_id) -> str:
        """Whether the original round bound to this source command is committed.

        Proof comes ONLY from the immutable round archive (evidence kind
        "round") that the watcher's trusted commit recorded: the round's
        snapshot carries the ORIGINAL execution HEAD, a round_id binding the
        comment to that HEAD, and a completed command. The current PR HEAD and
        the current hidden state are never consulted, so the check survives
        restarts and head transitions. An incomplete or unreadable archive is
        never treated as proof the application was not submitted: read
        failures stay ``read_failed``, and a missing archive means no trusted
        original binding exists.
        """
        try:
            from .evidence_models import round_id_for_state
            records = await self.proxy.read_evidence_records(repo, pr_number)
        except Exception:
            return "read_failed"
        if not isinstance(records, list):
            return "read_failed"
        seen_corrupted = False
        seen_legal_round = False
        for record in records:
            # A malformed envelope cannot be inspected at all. It proves an
            # archive existed but cannot be trusted, so it is neither proof
            # of commitment nor proof of absence.
            if not isinstance(record, dict):
                seen_corrupted = True
                continue
            # A non-round evidence record (operation/attachment) is legal and
            # authoritative in its own right, but it is not a round archive:
            # it is never corrupted, and it is never evidence of absence
            # either. The round check comes AFTER this so a legal non-round
            # record can never block or corrupt the round scan.
            kind = record.get("kind")
            if kind != "round":
                continue
            # From here the record is a round archive and must be validated
            # strictly. A round envelope without a payload is unreadable: it
            # proves an archive existed but cannot be trusted.
            data = record.get("data")
            if not isinstance(data, dict):
                seen_corrupted = True
                continue
            if not isinstance(data.get("snapshot"), dict) \
                    or not isinstance(data.get("repo"), str) \
                    or not isinstance(data.get("pr_number"), int) \
                    or data.get("repo") != repo \
                    or data.get("pr_number") != pr_number:
                # Missing or mismatched round metadata: unreadable.
                seen_corrupted = True
                continue
            head = data.get("snapshot", {}).get("head_sha")
            if (not isinstance(head, str)
                    or not re.fullmatch(r"[0-9a-f]{40}", head)):
                # A round archive whose recorded HEAD is unverifiable.
                seen_corrupted = True
                continue
            seen_legal_round = True
            try:
                # round_id must bind THIS comment to THIS round's own HEAD.
                if round_id_for_state(data["snapshot"]) != data.get("round_id"):
                    seen_corrupted = True
                    continue
            except Exception:
                seen_corrupted = True
                continue
            command = data["snapshot"].get("command")
            if not isinstance(command, dict):
                seen_corrupted = True
                continue
            # A legal round belonging to a different source comment, a
            # different command kind, or a completed command whose notice was
            # already settled is an ordinary history record: it proves that
            # OTHER work exists, but it proves nothing about THIS application.
            if command.get("comment_id") != comment_id:
                continue
            if command.get("kind") != "request_deploy":
                continue
            if command.get("phase") != "completed":
                seen_corrupted = True
                continue
            # The archive marks the commit point: the command completed and
            # the round moved on through deploy-ready. A round still in
            # review-required never committed this application.
            status = data["snapshot"].get("status")
            if status in {"deploy-requested", "deploying",
                          "testing", "succeeded", "failed"}:
                return "committed"
            # Deploy-ready marks the round entered the request path, not the
            # successful completion of this application.
        if seen_corrupted:
            return "read_failed"
        # A matching complete round committed the application. A legal round
        # archive that never committed (review-required) proves no absence.
        if seen_legal_round:
            return "no"
        # No legal round archive exists at all.
        return "no"

    async def _request_deploy_still_unapplied(
        self, repo, pr_number, comment_id,
    ) -> str:
        """Classify a request_deploy whose dispatch outcome is unknown.

        Returns one of:

        * ``"committed"`` — the application is durably persisted for this
          command: the runtime round binds the ORIGINAL command, or the
          immutable evidence archive proves the original round committed.
          Recovery must confirm the notice, not retry the write.
        * ``"not_submitted"`` — ONLY returned when the application was never
          written: the runtime round is the untouched review round (so the
          CAS write never progressed it), the original command still
          authorizes, and no committed archive exists. Safe to re-dispatch
          under the service's CAS/HEAD/authorization guards.
        * ``"conflict"`` — a record exists in an inconsistent phase, the round
          already progressed (deploying/testing/succeeded/failed) or is in
          review-required, the original command is no longer valid, or no
          trusted binding can be established. Do NOT re-dispatch; keep
          verifying only.
        * ``"read_failed"`` — a read raised, or the evidence archive is
          unreadable or malformed. We cannot prove the write did or did not
          land, so do NOT re-dispatch; keep verifying only.

        Commitment is proven from the ORIGINAL execution context, never from
        the current PR HEAD or the current round alone. The watcher must not
        re-dispatch an application that may already exist, and must not let an
        unproven write block a legitimate re-dispatch.
        """
        try:
            pr = await self.proxy.get_pr(repo, pr_number)
            state = await self.proxy.read_hidden_state(repo, pr_number)
        except Exception:
            return "read_failed"
        if not isinstance(state, dict):
            return "read_failed"
        if not isinstance(pr, dict):
            return "read_failed"
        pr_head = (
            (pr.get("head") or {}).get("sha")
            if isinstance(pr.get("head"), dict) else None
        )
        if (not isinstance(pr_head, str)
                or re.fullmatch(r"[0-9a-f]{40}", pr_head) is None):
            return "read_failed"

        # The ORIGINAL HEAD is proven ONLY by the immutable evidence record
        # (evidence kind "round"): its snapshot carries the original execution
        # HEAD, a round_id binding THIS comment to that HEAD, and a completed
        # request_deploy command. state["round_archive"]["round_id"] must NOT
        # stand in for it — service.py _archive_round_unlocked (service.py
        # 13534) computes rid from the CURRENT state's round_id at archive
        # time, and drift rounds copy the archive verbatim (service.py
        # _new_runtime_redeploy_round, service.py 23044), so it records the
        # round that was archived, not necessarily the original dispatch HEAD.
        committed = await self._original_round_commits(
            repo, pr_number, comment_id,
        )
        if committed == "committed":
            return "committed"
        if committed == "read_failed":
            # An unreadable or malformed archive proves nothing: verify only,
            # never re-dispatch on an unproven write.
            return "read_failed"
        command = state.get("command")
        status = state.get("status")
        # No trusted evidence exists. The command can only be recovered when
        # the runtime state proves it is the untouched original round: the
        # round is deploy-ready (never progressed to deploy-requested), the
        # hidden command still binds THIS exact source comment with kind
        # request_deploy and phase completed, and the source command grammar
        # is still valid. A re-dispatch is then safe because any write that
        # landed in a different round fails the service's own CAS readback
        # (_request_deploy_retry_readback, service.py 2945).
        if status == "deploy-ready":
            if (isinstance(command, dict)
                    and command.get("comment_id") == comment_id
                    and command.get("kind") == "request_deploy"
                    and command.get("phase") == "completed"):
                valid = await self._source_request_deploy_valid(
                    repo, pr_number, comment_id,
                )
                if valid == "read_failed":
                    return "read_failed"
                if valid != "valid":
                    return "conflict"
                return "not_submitted"
            return "conflict"
        # Any other/unknown status: verify only, never re-execute.
        return "conflict"

    async def _recover_final_command_reply_delivery(
        self, repo, pr_number, comment_id, *, known_outcome=None,
    ):
        """Recover only a source-bound final notice; never re-dispatch its command."""
        record = self._recent_command_records.get((repo, pr_number, comment_id))
        if (isinstance(known_outcome, dict)
                and known_outcome.get("result") in {"accepted", "rejected", "uncertain"}
                and isinstance(record, dict)):
            record["reply_outcome"] = dict(known_outcome)
        elif isinstance(record, dict):
            cached_outcome = record.get("reply_outcome")
            if (isinstance(cached_outcome, dict)
                    and cached_outcome.get("result") in {
                        "accepted", "rejected", "uncertain",
                    }):
                known_outcome = dict(cached_outcome)
        result = await self._read_final_command_result(repo, pr_number, comment_id)
        if result is not None:
            if (isinstance(known_outcome, dict)
                    and known_outcome.get("result") == "rejected"
                    and result != "rejected"):
                logger.warning(
                    "watcher final reply conflicts with known rejection repo=%s pr=%s comment_id=%s",
                    repo, pr_number, comment_id,
                )
                return None
            return result
        if await self._source_has_final_reply_marker(repo, pr_number, comment_id):
            return None
        if not isinstance(known_outcome, dict):
            known_outcome = await self._durable_rejected_approval_outcome(
                repo, pr_number, comment_id,
            )
        if not isinstance(known_outcome, dict):
            # No known outcome exists. For an ``approve_deploy`` (or anything
            # else) it is safe to synthesize one neutral final notice, because
            # re-dispatch is forbidden. A ``request_deploy`` is different: it is
            # a lifecycle-only application that must stay re-dispatchable until
            # its guarded write is either committed or truthfully rejected.
            # Synthesizing an uncertain final result here would consume the
            # source and permanently lose the application, so return without a
            # reply and let the watcher re-dispatch it.
            kind = await self._source_command_kind(repo, pr_number, comment_id)
            if kind == "request_deploy":
                logger.info(
                    "watcher deferring request_deploy to re-dispatch repo=%s pr=%s comment_id=%s",
                    repo, pr_number, comment_id,
                )
                return None
        post_reply = getattr(self.controller, "_post_command_reply", None)
        if not callable(post_reply):
            return None
        uncertain_lead_builder = getattr(
            self.controller, "_uncertain_reply_lead_for_source", None,
        )
        if (isinstance(known_outcome, dict)
                and known_outcome.get("result") in {"accepted", "rejected", "uncertain"}):
            result = known_outcome["result"]
            topic = known_outcome.get("topic", "command-result-uncertain")
            message = known_outcome.get("message", "")
            if not isinstance(message, str):
                message = ""
            if not isinstance(topic, str) or not topic:
                topic = "command-result-uncertain"
            error = result == "rejected"
            if result == "uncertain":
                # A request_deploy must never be finalized as uncertain: it is
                # a lifecycle-only application that stays re-dispatchable until
                # its guarded write is committed or truthfully rejected. Defer
                # to the re-dispatch path instead of consuming it here.
                if (await self._source_command_kind(
                        repo, pr_number, comment_id) == "request_deploy"):
                    logger.info(
                        "watcher deferring uncertain request_deploy to re-dispatch repo=%s pr=%s comment_id=%s",
                        repo, pr_number, comment_id,
                    )
                    return None
                # Choose the wording from the TRUSTED source command, read
                # from GitHub here, so a request_deploy save is never reported
                # as a sent deployment and an approve_deploy keeps its real
                # deployment safety prompt. Fall back to neutral text when the
                # service helper is unavailable.
                message = ""
                if callable(uncertain_lead_builder):
                    try:
                        pr = await self.proxy.get_pr(repo, pr_number)
                        state = await self.proxy.read_hidden_state(repo, pr_number)
                        head = (
                            (pr.get("head") or {}).get("sha")
                            if isinstance(pr, dict) else ""
                        )
                        message = await uncertain_lead_builder(
                            repo, pr_number, comment_id,
                            state if isinstance(state, dict) else {}, head,
                        )
                    except Exception:
                        message = ""
                if not isinstance(message, str) or not message.strip():
                    message = (
                        "这条命令的处理结果暂时无法确认。系统不会重复执行这条命令；"
                        "请以 PR Summary 当前显示的状态为准。"
                    )
            elif result == "rejected":
                if not message.strip():
                    message = "这条审批命令被拒绝；请以 PR Summary 当前显示的状态为准。"
                visible_reader = getattr(self.controller, "_visible_command_lines", None)
                try:
                    visible_commands = visible_reader(message) if callable(visible_reader) else []
                except Exception:
                    visible_commands = []
                if not visible_commands:
                    message = (
                        message.rstrip()
                        + "\n\n如需查询当前状态，执行：\n`/deploy_status`"
                    )
        else:
            result = "uncertain"
            topic = "command-result-uncertain"
            error = False
            message = (
                "这条命令的处理结果暂时无法确认。系统不会重复执行这条命令；"
                "请以 PR Summary 当前显示的状态为准。"
            )
        try:
            delivered = await post_reply(
                repo, pr_number, comment_id, message,
                topic=topic, error=error, result=result,
            )
        except Exception as exc:
            logger.warning(
                "watcher final reply recovery failed repo=%s pr=%s comment_id=%s reason=%s",
                repo, pr_number, comment_id, _github_failure_reason(exc),
            )
            return None
        if delivered is not True:
            return None
        return await self._read_final_command_result(repo, pr_number, comment_id)

    @staticmethod
    def _is_error_notice_topic(topic) -> bool:
        return isinstance(topic, str) and topic.startswith((
            "command-error-", "command-not-ready", "command-rejected-",
        ))

    def _recent_command_error_replied(self, repo, pr_number, comment_id) -> bool:
        """Whether this source comment already received one error reply.

        Every error entry point (parser rejection, boundary, terminal PR,
        handler failure) writes an error topic. The first confirmed notice wins:
        a later retry that reaches a different entry point must not post a
        second visible reply for the same source comment.
        """
        record = self._recent_command_records.get((repo, pr_number, comment_id))
        if not isinstance(record, dict):
            return False
        return any(
            self._is_error_notice_topic(topic)
            for topic in (record.get("posted_notices") or ())
        )

    async def _post_command_error_notice(
        self, repo, pr_number, comment_id, cmd, topic, *, message: str = "",
    ) -> bool:
        """Post the single bound error reply for one source command comment.

        Returns ``True`` when this source comment has a confirmed error reply —
        either just delivered now or already recorded earlier in this process,
        in which case no second visible comment is posted. A missing API or an
        unconfirmed POST returns ``False`` without advancing any cursor, so the
        caller can retry safely.
        """
        if await self._read_final_command_result(repo, pr_number, comment_id):
            return True
        if (self._recent_command_error_replied(repo, pr_number, comment_id)
                or (repo, pr_number, comment_id) in self._posted_error_replies):
            return False
        post_reply = getattr(self.controller, "_post_command_reply", None)
        if not callable(post_reply):
            return False
        try:
            delivered = await post_reply(
                repo, pr_number, comment_id, message, topic=topic, error=True,
            )
        except Exception as exc:
            logger.warning(
                "watcher command error notice failed repo=%s pr=%s comment_id=%s reason=%s",
                repo, pr_number, comment_id, _github_failure_reason(exc),
            )
            return False
        result = await self._read_final_command_result(repo, pr_number, comment_id)
        if result is None:
            return False
        self._posted_error_replies[(repo, pr_number, comment_id)] = None
        while len(self._posted_error_replies) > RECENT_COMMAND_NOTICE_MAX:
            self._posted_error_replies.pop(next(iter(self._posted_error_replies)))
        self._mark_recent_command_notice_posted(
            repo, pr_number, comment_id, topic,
        )
        return True

    async def _post_boundary_rejection(
        self, repo: str, pr_number: int, comment_id: int, *,
        cmd, reason: str,
    ) -> bool:
        """Post one public rejection notice for a dispatch-boundary decision.

        The Service formatter binds and confirms the notice to the source
        comment. Its stable per-command topic makes retries idempotent; a failed
        notice never advances the cursor.
        """
        kind = _command_kind(cmd)
        # The boundary code stays in the topic so the Service reason table can
        # explain it; the command kind keeps the per-command marker unique.
        code = _stable_error_code(reason)
        topic = (f"command-error-{code}-{kind}" if code
                 else f"command-error-{kind}")
        return await self._post_command_error_notice(
            repo, pr_number, comment_id, cmd, topic,
        )

    @staticmethod
    def _terminal_pr_reason(pr: dict | None) -> str:
        if not isinstance(pr, dict):
            return ""
        if pr.get("merged") is True:
            return "pr_merged"
        if pr.get("state") == "closed":
            return "pr_closed"
        if pr.get("draft") is True:
            return "pr_draft"
        return ""

    @staticmethod
    def _terminal_command_failure(reason: str) -> bool:
        return (reason in {"pr_is_draft", "pr_not_open", "dispatch_pr_not_open"}
                or reason.startswith((
                    "pr_closed", "pr_merged", "pr_draft",
                    "dispatch_pr_head_changed", "terminal_notice_pr_",
                    "terminal_pr_",
                )))

    async def _post_terminal_status_rejection(
        self, repo: str, pr_number: int, comment_id: int, *, cmd,
        expected_status: str, source_comment: dict,
    ) -> bool:
        """Post an idempotent comment for a trusted command on a terminal PR.

        Recheck the terminal PR, original comment ID, author, body, and timestamp
        before routing the rejection through the Service formatter. Never
        dispatch the command.
        """
        # Keep the terminal state in the topic so the Service reason table can
        # tell "PR closed", "PR merged" and "PR draft" apart while the marker
        # stays unique per command and comment.
        topic = f"command-error-{expected_status}-{_command_kind(cmd)}"
        if self._recent_command_notice_posted(repo, pr_number, comment_id, topic):
            return True
        try:
            pr = await self.proxy.get_pr(repo, pr_number)
            origin = await self.proxy.get_comment(repo, comment_id)
        except Exception as exc:
            logger.warning(
                "watcher terminal rejection context failed %s#%s comment_id=%s exception=%s",
                repo, pr_number, comment_id, type(exc).__name__,
            )
            return False
        base = pr.get("base", {}) if isinstance(pr, dict) else {}
        base_repo = base.get("repo", {}) if isinstance(base, dict) else {}
        head = pr.get("head", {}) if isinstance(pr, dict) else {}
        head_sha = head.get("sha") if isinstance(head, dict) else None
        if (not isinstance(pr, dict) or type(pr.get("number")) is not int
                or pr.get("number") != pr_number
                or not isinstance(base_repo.get("full_name"), str)
                or base_repo["full_name"].casefold() != repo.casefold()
                or not isinstance(head_sha, str)
                or re.fullmatch(r"[0-9a-f]{40}", head_sha) is None
                or self._terminal_pr_reason(pr) != expected_status
                or not isinstance(origin, dict) or type(origin.get("id")) is not int
                or origin.get("id") != comment_id
                or origin.get("body") != source_comment.get("body")
                or origin.get("created_at") != source_comment.get("created_at")
                or origin.get("updated_at") != source_comment.get("updated_at")
                or origin.get("created_at") != origin.get("updated_at")
                or self._is_foreign_bot_comment(origin)):
            return False
        expected_user = source_comment.get("user")
        actual_user = origin.get("user")
        if (not isinstance(expected_user, dict) or not isinstance(actual_user, dict)
                or type(expected_user.get("id")) is not int or expected_user.get("id") <= 0
                or expected_user.get("id") != actual_user.get("id")
                or not isinstance(expected_user.get("login"), str)
                or expected_user.get("login") != actual_user.get("login")):
            return False
        try:
            author_id, author_login = await self.proxy.comment_identity(repo, comment_id)
        except Exception:
            return False
        if (author_id != str(expected_user["id"])
                or author_login != expected_user["login"]):
            return False
        return await self._post_command_error_notice(
            repo, pr_number, comment_id, cmd, topic,
        )

    async def _handle_terminal_pr_commands(
        self, repo: str, pr_number: int, current_pr: dict, expected_status: str,
    ) -> bool:
        """Reply to one recent, trusted slash command without executing it."""
        try:
            state = await self.proxy.read_hidden_state(repo, pr_number)
            comments = await self.proxy.get_issue_comments(repo, pr_number)
        except (GitHubRateLimitError, GitHubTransientError,
                GitHubStateProxyError, asyncio.TimeoutError) as exc:
            if isinstance(exc, GitHubRateLimitError):
                self._remember_priority_github_retry(
                    (repo, pr_number), exc.retry_after_seconds,
                )
            # A shared API failure is retryable: keep the item queued so the
            # rejection notice is not lost.
            logger.warning(
                "watcher terminal PR command scan failed %s#%s exception=%s",
                repo, pr_number, type(exc).__name__,
            )
            return False
        except Exception as exc:
            # The PR is already closed/merged, so no queued command can ever
            # execute there and there is no Lifecycle to write. If the proxy
            # surface cannot be read at all, report the scan as done so the
            # terminal PR cannot occupy a priority slot forever.
            logger.warning(
                "watcher terminal PR command scan unavailable %s#%s exception=%s",
                repo, pr_number, type(exc).__name__,
            )
            return True
        if not isinstance(comments, list):
            return False
        cutoff = self._repo_baseline_cutoff_utc.get(repo)
        if (not isinstance(cutoff, datetime) or cutoff.tzinfo is None
                or cutoff.utcoffset() is None):
            return True
        cursor = state.get("last_processed_comment_id", 0) if isinstance(state, dict) else 0
        if type(cursor) is not int or cursor < 0:
            cursor = 0
        candidates = sorted(
            (item for item in comments
             if isinstance(item, dict) and type(item.get("id")) is int
             and item["id"] > cursor),
            key=lambda item: item["id"],
        )
        for listed in candidates:
            if self._is_foreign_bot_comment(listed):
                # Foreign bots never author deploy commands; skip before any
                # parse so their PR comments cannot trigger a reply.
                continue
            created = self._parse_comment_time(listed.get("created_at"))
            if (created is None or created <= cutoff.astimezone(timezone.utc)
                    or listed.get("updated_at") != listed.get("created_at")):
                continue
            body = listed.get("body")
            if not isinstance(body, str) or not body.strip():
                continue
            comment_id = listed["id"]
            cmd = commands_mod.parse_command(body, comment_id=comment_id)
            if not cmd.is_command:
                likely_intent = commands_mod.detect_deployment_command_intent(body)
                if likely_intent:
                    cmd.intent = likely_intent
                    cmd.raw = body
            if not cmd.is_command:
                continue
            try:
                fresh_pr = await self.proxy.get_pr(repo, pr_number)
                fresh_comment = await self.proxy.get_comment(repo, comment_id)
            except Exception:
                return False
            if (not isinstance(fresh_comment, dict)
                    or type(fresh_comment.get("id")) is not int
                    or fresh_comment.get("id") != comment_id
                    or fresh_comment.get("body") != body
                    or fresh_comment.get("created_at") != listed.get("created_at")
                    or fresh_comment.get("updated_at") != listed.get("updated_at")
                    or self._recent_comment_pr_number(repo, fresh_comment) != pr_number
                    or self._terminal_pr_reason(fresh_pr) != expected_status):
                continue
            self._observe_recent_command(
                repo, pr_number, fresh_comment, created.astimezone(timezone.utc),
            )
            if not await self._post_terminal_status_rejection(
                    repo, pr_number, comment_id, cmd=cmd,
                    expected_status=expected_status, source_comment=fresh_comment):
                return False
            consumed = (
                await self._consume_comment_cursor(repo, pr_number, comment_id)
                if isinstance(state, dict) else True
            )
            self._finish_recent_command(
                repo, pr_number, comment_id,
                failure_reason=(expected_status if consumed else
                                f"{expected_status}_cursor_persist_not_confirmed"),
                retryable=not consumed,
            )
            return consumed
        return True

    def _fail_recent_commands_for_pr(self, repo, pr_number, reason, *, retryable=True):
        for (observed_repo, observed_pr, comment_id), record in list(
                self._recent_command_records.items()):
            if (observed_repo == repo and observed_pr == pr_number
                    and record.get("status") not in {"handled", "already_processed"}):
                self._finish_recent_command(
                    repo, pr_number, comment_id, failure_reason=reason,
                    retryable=retryable,
                )

    async def _flush_pending_baseline_notices(
        self, repo: str, pr_number: int, *, yield_for_priority: bool = False,
    ) -> bool | str:
        """Deliver one rejection notice per pre-baseline command.

        These commands are excluded by the fixed authorization cutoff and are
        never dispatched. Their PR baseline has completed by the time this runs,
        so each source comment gets exactly one visible rejection telling the
        developer the command did not execute and must be resent. A failed
        notice stays pending and is retried without advancing any cursor.
        """
        pending = sorted(
            comment_id for (notice_repo, notice_pr, comment_id)
            in self._pending_baseline_notices
            if notice_repo == repo and notice_pr == pr_number
        )
        if not pending:
            return True
        if (yield_for_priority
                and self._developer_command_waiting_for_other_pr(repo, pr_number)):
            return "yielded"

        # Discovery caches are process-local. After a Controller restart they
        # must not resurrect comments already covered by the durable PR cursor.
        try:
            persisted_state = await self.proxy.read_hidden_state(repo, pr_number)
        except Exception as exc:
            logger.warning(
                "watcher baseline notice cursor read failed %s#%s reason=%s",
                repo, pr_number, type(exc).__name__,
            )
            return False
        if (yield_for_priority
                and self._developer_command_waiting_for_other_pr(repo, pr_number)):
            return "yielded"
        if not isinstance(persisted_state, dict):
            return False
        persisted_cursor = persisted_state.get("last_processed_comment_id")
        if type(persisted_cursor) is not int or persisted_cursor < 0:
            return False

        ok = True
        reply_comments = None
        reply_comments_loaded = False
        reply_comments_failed = False
        for comment_id in pending:
            key = (repo, pr_number, comment_id)
            if comment_id <= persisted_cursor:
                self._pending_baseline_notices.pop(key, None)
                self._mark_recent_command_already_processed(
                    repo, pr_number, comment_id,
                )
                continue
            final_result = self._confirmed_command_results.get(key)
            if final_result not in {"accepted", "rejected", "uncertain"}:
                if not reply_comments_loaded:
                    reply_comments_loaded = True
                    try:
                        reply_comments = await self.proxy.get_issue_comments(
                            repo, pr_number,
                        )
                        if not isinstance(reply_comments, list):
                            reply_comments_failed = True
                            logger.warning(
                                "watcher baseline notice reply readback failed repo=%s pr=%s reason=invalid_response",
                                repo, pr_number,
                            )
                    except Exception as exc:
                        reply_comments_failed = True
                        logger.warning(
                            "watcher baseline notice reply readback failed repo=%s pr=%s reason=%s",
                            repo, pr_number, _github_failure_reason(exc),
                        )
                    if (yield_for_priority
                            and self._developer_command_waiting_for_other_pr(
                                repo, pr_number,
                            )):
                        return "yielded"
                if reply_comments_failed:
                    ok = False
                    continue
                final_result = await self._read_final_command_result(
                    repo, pr_number, comment_id, comments=reply_comments,
                )
            if final_result is not None:
                self._pending_baseline_notices.pop(key, None)
                self._mark_recent_command_already_processed(
                    repo, pr_number, comment_id,
                )
                continue
            record = self._recent_command_records.get(key)
            if not isinstance(record, dict):
                self._pending_baseline_notices.pop(key, None)
                continue
            if record.get("status") in {"handled", "already_processed"}:
                self._pending_baseline_notices.pop(key, None)
                continue
            if self._recent_command_error_replied(repo, pr_number, comment_id):
                self._pending_baseline_notices.pop(key, None)
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason="baseline_rejected_pre_authorization",
                    retryable=False,
                )
                continue
            if self._recent_command_notice_posted(
                    repo, pr_number, comment_id, "baseline-rejected"):
                self._pending_baseline_notices.pop(key, None)
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason="baseline_rejected_pre_authorization",
                    retryable=False,
                )
                continue
            post_reply = getattr(self.controller, "_post_command_reply", None)
            if not callable(post_reply):
                ok = False
                continue
            # A non-error topic keeps the Service formatter from replacing this
            # explanation with a parser-error reason; the notice is still bound
            # to the source comment and its stable topic makes it idempotent.
            topic = "baseline-rejected"
            message = (
                "这条命令在部署审批授权生效之前发送，没有执行。"
                "请重新发送命令。"
            )
            try:
                delivered = await post_reply(
                    repo, pr_number, comment_id, message,
                    topic=topic, error=False,
                )
            except Exception as exc:
                logger.warning(
                    "watcher pre-baseline rejection notice failed repo=%s pr=%s comment_id=%s reason=%s",
                    repo, pr_number, comment_id, _github_failure_reason(exc),
                )
                delivered = False
            if delivered is not True:
                # Leave pending; retry next cycle without moving the cursor.
                ok = False
                if (yield_for_priority
                        and self._developer_command_waiting_for_other_pr(repo, pr_number)):
                    logger.info(
                        "watcher yielded baseline notice work repo=%s pr=%s comment_id=%s reason=new_developer_command",
                        repo, pr_number, comment_id,
                    )
                    return "yielded"
                continue
            self._mark_recent_command_notice_posted(repo, pr_number, comment_id, topic)
            self._posted_error_replies[key] = None
            while len(self._posted_error_replies) > RECENT_COMMAND_NOTICE_MAX:
                self._posted_error_replies.pop(next(iter(self._posted_error_replies)))
            self._pending_baseline_notices.pop(key, None)
            self._recent_discovery_stats["baseline_rejection_notices"] += 1
            self._finish_recent_command(
                repo, pr_number, comment_id,
                failure_reason="baseline_rejected_pre_authorization",
                retryable=False,
            )
            logger.info(
                "watcher pre-baseline command rejection delivered repo=%s pr=%s comment_id=%s",
                repo, pr_number, comment_id,
            )
            if (yield_for_priority
                    and self._developer_command_waiting_for_other_pr(repo, pr_number)):
                logger.info(
                    "watcher yielded baseline notice work repo=%s pr=%s comment_id=%s reason=new_developer_command",
                    repo, pr_number, comment_id,
                )
                return "yielded"
        return ok

    async def _discover_recent_command_prs(self, repos: list[str]) -> bool:
        """Queue a small set of PRs referenced by the newest command comments."""
        if self._development_target() is not None:
            # Development mode never performs repository-level comment
            # discovery. The ordinary target-PR scan reads that PR's full
            # comment history through the single serial writer.
            return False
        list_recent = getattr(self._github, "list_recent_issue_comments", None)
        if not callable(list_recent):
            return False
        poll_interval = max(1.0, float(self.config.poll_interval_seconds))
        discovery_interval = max(5.0, min(10.0, poll_interval))
        discovery_timeout = min(8.0, max(5.0, poll_interval))
        candidates = {}
        newly_discovered_prs = set()
        new_developer_command_prs = set()
        recent_pages = []
        queued_priority = False
        baseline_retry_advanced = False
        priority_generation_advanced = False

        def queue_fresh_commands(repo, comments, previous_comment_id_watermark):
            nonlocal queued_priority, baseline_retry_advanced
            nonlocal priority_generation_advanced
            if (self.config.auth_valid is not True
                    or repo not in self.config.active_repos
                    or repo not in self.config.github_repos):
                return
            cutoff = self._repo_baseline_cutoff_utc.get(repo)
            cutoff_is_authoritative = (
                isinstance(cutoff, datetime)
                and cutoff.tzinfo is not None
                and cutoff.utcoffset() is not None
            )
            queue_changed = False
            retry_advanced = False
            for comment in comments[:100]:
                if not isinstance(comment, dict) or self._is_foreign_bot_comment(comment):
                    continue
                number = self._recent_comment_pr_number(repo, comment)
                created_at = self._parse_comment_time(comment.get("created_at"))
                comment_id = comment.get("id")
                body = comment.get("body", "")
                if (number is None or not self._development_pr_allowed(repo, number)
                        or not self._development_actor_allowed(comment)
                        or created_at is None
                        or type(comment_id) is not int or comment_id <= 0
                        or not (isinstance(body, str)
                                and (commands_mod.parse_command(body).is_command
                                     or bool(commands_mod.detect_deployment_command_intent(body))))
                        or self._is_trusted_review_completion(comment)):
                    continue
                if (type(previous_comment_id_watermark) is not int
                        or comment_id <= previous_comment_id_watermark
                        or not cutoff_is_authoritative
                        or created_at <= cutoff.astimezone(timezone.utc)):
                    continue
                item = (repo, number)
                key = (repo, number, comment_id)
                if key in self._recent_command_records:
                    continue
                observed_key = self._observe_recent_command(
                    repo, number, comment, created_at,
                )
                if observed_key is None:
                    continue
                self._recent_discovery_stats["eligible_commands"] += 1
                if item not in newly_discovered_prs:
                    self._recent_discovery_stats["newly_discovered_prs"] += 1
                    newly_discovered_prs.add(item)
                new_developer_command_prs.add(item)
                retry_advanced = self._prioritize_new_external_baseline_retry(
                    item, source="command",
                ) or retry_advanced
                was_queued = (
                    item in self._priority_pr_queue
                    or item in self._review_pr_pending_set
                )
                previous_source = self._priority_pr_sources.get(item)
                if self._queue_priority_pr(item, "command"):
                    self._mark_recent_command_queued(repo, number, comment_id)
                    if (not was_queued
                            or previous_source != self._priority_pr_sources.get(item)):
                        queued_priority = True
                        queue_changed = True
            baseline_retry_advanced = retry_advanced or baseline_retry_advanced
            if queue_changed or retry_advanced:
                if not priority_generation_advanced:
                    self._priority_generation += 1
                    priority_generation_advanced = True
                self._signal_wakeup()

        for repo in repos:
            if (not self.config.auth_valid or repo not in self.config.active_repos
                    or repo not in self.config.github_repos):
                continue
            target = self._development_target()
            if target is not None and repo.casefold() != target[0]:
                continue
            now = self._monotonic()
            if now - self._recent_discovery_monotonic.get(repo, float("-inf")) < discovery_interval:
                continue
            previous_comment_id_watermark = self._recent_comment_id_watermark.get(repo)
            self._recent_discovery_monotonic[repo] = now
            self._recent_discovery_at[repo] = datetime.now(timezone.utc).isoformat()
            try:
                comments = await asyncio.wait_for(
                    list_recent(repo, limit=100), timeout=discovery_timeout,
                )
            except (GitHubRateLimitError, GitHubTransientError) as exc:
                reason = _github_failure_reason(exc)
                self._recent_discovery_last_failure[repo] = reason
                self._recent_discovery_stats["discovery_deferred"] += 1
                logger.warning(
                    "watcher recent command discovery deferred repo=%s reason=%s",
                    repo, reason,
                )
                if isinstance(exc, GitHubRateLimitError):
                    retry_after = max(0.0, float(exc.retry_after_seconds))
                    # The normal interval gate is based on the previous
                    # monotonic timestamp; moving that timestamp forward by
                    # retry_after - interval gives an exact Retry-After gate
                    # without a second discovery queue or retry map.
                    self._recent_discovery_monotonic[repo] = (
                        self._monotonic()
                        + max(discovery_interval, retry_after)
                        - discovery_interval
                    )
                    break
                if self._github_backing_off():
                    break
                continue
            except GitHubError as exc:
                if exc.status_code == 401:
                    self._recent_discovery_last_failure[repo] = "http_401_authentication_rejected"
                    logger.error(
                        "watcher recent command discovery authentication rejected repo=%s; authorization gate remains closed",
                        repo,
                    )
                    return
                # This optional endpoint may be unavailable under a valid App
                # installation. Keep the ordinary open-PR scan as the fallback.
                self._recent_discovery_last_failure[repo] = (
                    f"http_{exc.status_code}" if exc.status_code in (403, 404)
                    else type(exc).__name__
                )
                logger.warning(
                    "watcher recent command discovery unavailable repo=%s status=%s; falling back to PR scan",
                    repo, getattr(exc, "status_code", None),
                )
                continue
            except Exception as exc:
                self._recent_discovery_last_failure[repo] = type(exc).__name__
                logger.warning(
                    "watcher recent command discovery failed repo=%s reason=%s; falling back to PR scan",
                    repo, type(exc).__name__,
                )
                continue
            if (self.config.auth_valid is not True
                    or repo not in self.config.active_repos
                    or repo not in self.config.github_repos):
                continue
            self._recent_discovery_at[repo] = datetime.now(timezone.utc).isoformat()
            self._recent_discovery_last_failure[repo] = None
            if not isinstance(comments, list):
                self._recent_discovery_last_failure[repo] = "invalid_response"
                continue
            comment_ids = [
                comment.get("id") for comment in comments[:100]
                if isinstance(comment, dict)
                and type(comment.get("id")) is int
                and comment.get("id") > 0
            ]
            current_comment_id_watermark = max(
                comment_ids, default=0,
            )
            if repo.endswith("phanthymotus-driver"):
                self._last_driver_poll = self._recent_discovery_at[repo]
            recent_pages.append((
                repo, comments, previous_comment_id_watermark,
                current_comment_id_watermark,
            ))
            queue_fresh_commands(
                repo, comments, previous_comment_id_watermark,
            )

        for (repo, comments, previous_comment_id_watermark,
             current_comment_id_watermark) in recent_pages:
            per_pr = {}
            cutoff = self._repo_baseline_cutoff_utc.get(repo)
            persisted_cursor_by_pr: dict[int, int | None] = {}
            final_reply_comments_by_pr: dict[int, list | None] = {}
            for comment in comments[:100]:
                self._recent_discovery_stats["recent_comments_received"] += 1
                if not isinstance(comment, dict):
                    continue
                if self._is_foreign_bot_comment(comment):
                    # Never let another bot's text enqueue a PR for command
                    # processing.
                    self._recent_discovery_stats["foreign_bot_filtered"] += 1
                    logger.info(
                        "watcher recent comment filtered repo=%s comment_id=%s reason=foreign_bot",
                        repo, comment.get("id"),
                    )
                    continue
                number = self._recent_comment_pr_number(repo, comment)
                if number is None:
                    self._recent_discovery_stats["invalid_issue_url"] += 1
                    logger.info(
                        "watcher recent comment filtered repo=%s comment_id=%s reason=invalid_issue_url",
                        repo, comment.get("id"),
                    )
                    continue
                created_at = self._parse_comment_time(comment.get("created_at"))
                if created_at is None:
                    self._recent_discovery_stats["invalid_timestamp"] += 1
                    logger.info(
                        "watcher recent comment filtered repo=%s pr=%s comment_id=%s reason=invalid_timestamp",
                        repo, number, comment.get("id"),
                    )
                    continue
                body = comment.get("body", "")
                is_command = (
                    isinstance(body, str)
                    and (commands_mod.parse_command(body).is_command
                         or bool(commands_mod.detect_deployment_command_intent(body)))
                )
                is_review_completion = self._is_trusted_review_completion(comment)
                if not is_command and not is_review_completion:
                    self._recent_discovery_stats["unknown_command"] += 1
                    logger.info(
                        "watcher recent comment filtered repo=%s pr=%s comment_id=%s reason=unknown_command",
                        repo, number, comment.get("id"),
                    )
                    continue
                is_filtered_by_cutoff = False
                cutoff_is_authoritative = (
                    isinstance(cutoff, datetime)
                    and cutoff.tzinfo is not None
                    and cutoff.utcoffset() is not None
                )
                if is_command and not is_review_completion:
                    if not cutoff_is_authoritative:
                        # No fixed authorization boundary is published yet, so
                        # no command may execute. Keep it observed only.
                        is_filtered_by_cutoff = True
                        self._recent_discovery_stats["baseline_cutoff_unavailable"] += 1
                    elif created_at <= cutoff.astimezone(timezone.utc):
                        is_filtered_by_cutoff = True
                        self._recent_discovery_stats["baseline_cutoff_filtered"] += 1
                comment_id = comment.get("id")
                if is_command and (type(comment_id) is not int or comment_id <= 0):
                    continue
                was_known = (
                    type(comment_id) is int and comment_id > 0
                    and (repo, number, comment_id) in self._recent_command_records
                )
                is_new_comment = (
                    type(previous_comment_id_watermark) is int
                    and type(comment_id) is int
                    and comment_id > previous_comment_id_watermark
                )
                if (is_command and not is_review_completion
                        and not is_new_comment and new_developer_command_prs):
                    # Fresh commands are already queued. Leave history for the
                    # next discovery pass so its remote checks cannot compete.
                    continue
                if is_command:
                    key = (repo, number, comment_id)
                    observed_record = self._recent_command_records.get(key)
                    if (isinstance(observed_record, dict)
                            and observed_record.get("status") in {
                                "handled", "already_processed", "processing",
                            }):
                        self._pending_baseline_notices.pop(key, None)
                        continue
                    # Fresh comments are revalidated by the serial command
                    # path; discovery reconciles durable state for history.
                    if not is_new_comment:
                        if number not in persisted_cursor_by_pr:
                            cached_cursor = None
                            cached_hint = self._pr_reconcile_cache.get((repo, number))
                            if (isinstance(cached_hint, dict)
                                    and cached_hint.get("authorization_generation") == cutoff
                                    and type(cached_hint.get("cursor")) is int
                                    and cached_hint.get("cursor") >= 0):
                                cached_cursor = cached_hint["cursor"]
                            try:
                                if cached_cursor is None or cached_cursor < comment_id:
                                    persisted_state = await self.proxy.read_hidden_state(
                                        repo, number,
                                    )
                                    persisted_cursor = (
                                        persisted_state.get("last_processed_comment_id")
                                        if isinstance(persisted_state, dict) else None
                                    )
                                    if (type(persisted_cursor) is int
                                            and persisted_cursor >= 0):
                                        cached_cursor = persisted_cursor
                            except Exception as exc:
                                logger.info(
                                    "watcher recent command cursor unavailable repo=%s pr=%s reason=%s",
                                    repo, number, type(exc).__name__,
                                )
                                cached_cursor = None
                            persisted_cursor_by_pr[number] = cached_cursor
                        persisted_cursor = persisted_cursor_by_pr[number]
                        if (type(persisted_cursor) is int
                                and comment_id <= persisted_cursor):
                            self._pending_baseline_notices.pop(key, None)
                            if was_known:
                                self._mark_recent_command_already_processed(
                                    repo, number, comment_id,
                                )
                            else:
                                self._remember_recent_command_already_processed(
                                    repo, number, comment_id,
                                )
                            continue
                        # The cursor is the durable primary record. A bound final
                        # reply may have been confirmed just before a restart but
                        # its cursor CAS may not have completed; do not revive or
                        # re-notify that source comment.
                        if number not in final_reply_comments_by_pr:
                            try:
                                reply_comments = await self.proxy.get_issue_comments(
                                    repo, number,
                                )
                            except Exception as exc:
                                logger.warning(
                                    "watcher final reply readback failed repo=%s pr=%s comment_id=%s reason=%s",
                                    repo, number, comment_id,
                                    _github_failure_reason(exc),
                                )
                                reply_comments = None
                            final_reply_comments_by_pr[number] = (
                                reply_comments if isinstance(reply_comments, list)
                                else None
                            )
                        reply_comments = final_reply_comments_by_pr[number]
                        if not isinstance(reply_comments, list):
                            # Defer this historical candidate until a trusted
                            # reply snapshot can be read on a later discovery.
                            continue
                        if await self._read_final_command_result(
                                repo, number, comment_id,
                                comments=reply_comments,
                        ) is not None:
                            self._pending_baseline_notices.pop(key, None)
                            if was_known:
                                self._mark_recent_command_already_processed(
                                    repo, number, comment_id,
                                )
                            else:
                                self._remember_recent_command_already_processed(
                                    repo, number, comment_id,
                                )
                            continue
                key = self._observe_recent_command(repo, number, comment, created_at)
                if key is None:
                    continue
                observed = self._recent_command_records[key]
                if is_filtered_by_cutoff:
                    if observed.get("status") in {"handled", "already_processed"}:
                        # Rejection already delivered (or command consumed).
                        self._pending_baseline_notices.pop(key, None)
                        continue
                    observed["failure_reason"] = "baseline_cutoff_filtered"
                    observed["last_failure_reason"] = "baseline_cutoff_filtered"
                    if not cutoff_is_authoritative:
                        # Authorization boundary is not established yet. Keep
                        # the command observed but neither execute nor notify;
                        # discovery retries once the fixed cutoff is published.
                        if not was_known:
                            logger.info(
                                "watcher recent command held without authorization cutoff repo=%s pr=%s comment_id=%s; will not execute",
                                repo, number, comment.get("id"),
                            )
                        continue
                    # Clearly inside the pre-authorization window: never
                    # execute. Queue its PR so the fixed baseline completes and
                    # the one-time rejection notice can be delivered after it.
                    if key not in self._pending_baseline_notices:
                        self._pending_baseline_notices[key] = None
                        while len(self._pending_baseline_notices) > RECENT_COMMAND_NOTICE_MAX:
                            self._pending_baseline_notices.pop(
                                next(iter(self._pending_baseline_notices)))
                        logger.info(
                            "watcher recent command filtered by baseline cutoff repo=%s pr=%s comment_id=%s created_at=%s cutoff=%s",
                            repo, number, comment.get("id"), comment.get("created_at"),
                            cutoff.astimezone(timezone.utc).isoformat(),
                        )
                        logger.info(
                            "watcher recent command registered for pre-baseline rejection repo=%s pr=%s comment_id=%s created_at=%s cutoff=%s",
                            repo, number, comment.get("id"), comment.get("created_at"),
                            cutoff.astimezone(timezone.utc).isoformat(),
                        )
                    if not was_known and (repo, number) not in newly_discovered_prs:
                        self._recent_discovery_stats["newly_discovered_prs"] += 1
                        newly_discovered_prs.add((repo, number))
                    source = "recent"
                    candidate = (
                        self._priority_source_rank(source), key[2], source, key,
                    )
                    previous = per_pr.get(number)
                    if previous is None or candidate[:2] < previous[:2]:
                        per_pr[number] = candidate
                    continue
                if not was_known and (is_command or is_review_completion):
                    self._recent_discovery_stats["eligible_commands"] += 1
                if (not was_known and is_new_comment and is_command
                        and not is_review_completion):
                    new_developer_command_prs.add((repo, number))
                if observed.get("status") in {"handled", "already_processed", "processing"}:
                    continue
                if not was_known:
                    if (repo, number) not in newly_discovered_prs:
                        self._recent_discovery_stats["newly_discovered_prs"] += 1
                    newly_discovered_prs.add((repo, number))
                source = (
                    "command" if is_command
                    else "review" if is_review_completion
                    else "recent"
                )
                candidate = (
                    self._priority_source_rank(source), key[2], source, key,
                )
                previous = per_pr.get(number)
                if previous is None or candidate[:2] < previous[:2]:
                    per_pr[number] = candidate
            # Advance only after the complete successful page has been
            # classified. An unexpected parsing failure must leave new
            # commands eligible for the next discovery pass.
            self._recent_comment_id_watermark[repo] = max(
                previous_comment_id_watermark
                if type(previous_comment_id_watermark) is int else 0,
                current_comment_id_watermark,
            )
            while len(self._recent_comment_id_watermark) > 256:
                self._recent_comment_id_watermark.pop(
                    next(iter(self._recent_comment_id_watermark)), None,
                )
            for number, candidate in per_pr.items():
                candidates[(repo, number)] = candidate

        # A source comment can promote one deduplicated PR hint, but cannot
        # create a second queue entry for that PR. Commands outrank repeated
        # review prompts; _process_pr still walks all comments by comment_id.
        for item in new_developer_command_prs:
            baseline_retry_advanced = (
                self._prioritize_new_external_baseline_retry(
                    item, source="command",
                ) or baseline_retry_advanced
            )
        ordered = sorted(
            candidates.items(), key=lambda item: (item[1][0], item[1][1]),
        )
        for (repo, number), (_rank, _comment_id, source, key) in ordered:
            item = (repo, number)
            was_queued = (
                item in self._priority_pr_queue
                or item in self._review_pr_pending_set
            )
            previous_source = self._priority_pr_sources.get(item)
            if not self._queue_priority_pr(item, source):
                continue
            self._mark_recent_command_queued(repo, number, key[2])
            if (not was_queued
                    or previous_source != self._priority_pr_sources.get(item)):
                queued_priority = True
        if queued_priority or baseline_retry_advanced:
            if not priority_generation_advanced:
                self._priority_generation += 1
            # Wake the serial writer and interrupt its ordinary scan after the
            # currently active PR operation yields. Discovery itself stays read-only.
            self._signal_wakeup()
        return queued_priority or baseline_retry_advanced

    def _record_pr_attempt(
        self, repo: str, pr_number: int, reason: str, duration_seconds: float | None = None,
    ) -> None:
        self._last_pr_attempt[(repo, pr_number)] = {
            "at": datetime.now(timezone.utc).isoformat(), "reason": reason,
        }
        if duration_seconds is not None:
            duration = max(0.0, duration_seconds)
            self._last_pr_attempt[(repo, pr_number)]["duration_seconds"] = round(duration, 1)
            self._pr_durations.append(duration)
        if len(self._last_pr_attempt) > 512:
            protected = ("4paradigm/phanthymotus-driver", 442)
            candidates = [key for key in self._last_pr_attempt if key != protected]
            oldest = min(candidates, key=lambda key: self._last_pr_attempt[key].get("at", ""))
            self._last_pr_attempt.pop(oldest, None)

    async def _refresh_active_repos_if_needed(self) -> None:
        """Periodically refresh runtime authorization before polling."""
        if self._github is None or self._github_auth is None:
            return
        if self._github_backing_off():
            return
        now = self._monotonic()
        if self._last_auth_refresh >= 0.0 and (
            (now - self._last_auth_refresh) < self._auth_refresh_interval
        ):
            return
        # Timestamp set BEFORE the attempt: a failed refresh still occupies
        # this interval slot, so the next cycle retries instead of hot-looping.
        self._last_auth_refresh = now
        self._auth_refresh_in_progress = True
        try:
            await self._refresh_active_repos()
        finally:
            self._auth_refresh_in_progress = False

    async def _refresh_active_repos(self) -> None:
        """Refresh ACTIVE_REPOS from GitHub App installation authorization.

        CORRECT AUTH SEQUENCE (fail-closed):
        1. Force fresh installation token under existing single-flight lock.
        2. GET /installation/repositories with the refreshed token.
        3. Validate complete paginated response.
        4. Intersect config.github_repos with authorized_names.
        5. Ensure required repo is present.
        6. Atomically publish new_active + auth_valid together.

        On any failure: auth_valid=False, do NOT publish new repos,
        and do NOT proceed with _poll_once() that cycle.
        """
        if self._github is None or self._github_auth is None:
            return
        old_active = list(self.config.active_repos)
        old_auth_valid = getattr(self.config, "auth_valid", True)
        try:
            # Step 1: FORCE fresh installation token FIRST
            try:
                await self._github_auth.refresh_installation_token()
            except Exception as tok_exc:
                logger.warning(
                    "auth refresh: forced token refresh failed \u2014 "
                    "keeping previous active repos: %s", old_active,
                )
                self.config.auth_valid = False
                return

            # Step 2: Query repos with refreshed token
            authorized_names = await self._github.list_installation_repositories()
            try:
                new_active = resolve_authorized_repos(self.config.github_repos, authorized_names)
                new_policy_active = resolve_authorized_repos(
                    list(DEFAULT_GITHUB_REPOS), authorized_names,
                )
                from .config import scoped_repos
                new_active = scoped_repos(self.config, new_active)
                new_policy_active = scoped_repos(self.config, new_policy_active)
            except RuntimeError:
                self.config.auth_valid = False
                self.config.active_repos = []
                logger.warning("auth refresh: configured primary repository is not authorized")
                return

            # Step 6: Atomically publish new_active + auth_valid
            self.config.active_repos = new_active
            self.config.policy_active_repos = new_policy_active
            self.config.auth_valid = True

            old_active_set = set(old_active)
            new_active_set = set(new_active)
            removed = old_active_set - new_active_set
            for repo in removed:
                self._pending_baseline_repos.discard(repo)
                self._baseline_progress.pop(repo, None)
                self._invalidate_open_pr_listing_repo(repo, remove=True)
                self._clear_repo_transient_scheduling_state(repo)
            newly_active = new_active_set if not old_auth_valid else new_active_set - old_active_set
            self.mark_repos_pending_baseline(sorted(newly_active), startup=False)
        except (GitHubRateLimitError, GitHubTransientError) as e:
            # API pressure or transport failure is not evidence that the
            # installation lost authorization; preserve the current snapshot
            # and avoid triggering a generation-wide baseline on recovery.
            self.config.auth_valid = old_auth_valid
            logger.warning(
                "auth refresh deferred reason=%s retry_after=%.1f",
                "rate_limited" if isinstance(e, GitHubRateLimitError) else "transient_api_error",
                e.retry_after_seconds,
            )
        except Exception as e:
            logger.warning(
                "auth refresh failed: %s \u2014 failing closed",
                type(e).__name__,
            )
            self.config.auth_valid = False

    @staticmethod
    def _pr_status_labels(pr: dict) -> set[str]:
        labels = pr.get("labels")
        if not isinstance(labels, list):
            return set()
        names = set()
        for label in labels:
            name = label if isinstance(label, str) else (
                label.get("name") if isinstance(label, dict) else None
            )
            if isinstance(name, str) and name.casefold() in CANONICAL_STATUS_LABELS:
                names.add(name.casefold())
        return names

    @staticmethod
    def _pr_raw_status_labels(pr: dict) -> list[str]:
        """Return every visible status-prefixed label, including unknown ones."""
        labels = pr.get("labels")
        if not isinstance(labels, list):
            return []
        status_labels = []
        for label in labels:
            name = label if isinstance(label, str) else (
                label.get("name") if isinstance(label, dict) else None
            )
            if isinstance(name, str) and name.strip().casefold().startswith("status:"):
                status_labels.append(name.strip().casefold())
        return status_labels

    @staticmethod
    def _pr_labels_are_valid(pr: dict) -> bool:
        labels = pr.get("labels")
        return isinstance(labels, list) and all(
            (isinstance(label, str) and bool(label.strip()))
            or (isinstance(label, dict)
                and isinstance(label.get("name"), str)
                and bool(label["name"].strip()))
            for label in labels
        )

    def _authorization_baseline_required(self, repo: str, pr_number: int) -> bool:
        """Keep per-PR authorization baselines active after repo discovery ends."""
        if (repo, pr_number) in self._ready_for_review_at:
            return True
        generation_active = (
            repo in self._pending_baseline_repos
            or repo in self._repo_baseline_cutoff_utc
        )
        return (generation_active
                and pr_number not in self._baseline_progress.get(repo, set()))

    @staticmethod
    def _next_rotating_pr(
        repo: str, candidates: list[int], cursor: dict[str, int], excluded: set[int],
    ) -> int | None:
        if not candidates:
            return None
        start = cursor.get(repo, 0) % len(candidates)
        for offset in range(len(candidates)):
            index = (start + offset) % len(candidates)
            number = candidates[index]
            if number in excluded:
                continue
            cursor[repo] = (index + 1) % len(candidates)
            return number
        return None

    @staticmethod
    def _pr_snapshot_key(pr: dict) -> tuple:
        head = pr.get("head")
        return (
            pr.get("created_at"), pr.get("updated_at"),
            head.get("sha") if isinstance(head, dict) else None,
        )

    def _new_pr_initialization_retry_ready(self, repo: str, pr: dict) -> bool:
        number = pr.get("number")
        if type(number) is not int or number <= 0:
            return False
        item = (repo, number)
        snapshot_key = self._pr_snapshot_key(pr)
        if self._new_pr_initialization_snapshot.get(item) != snapshot_key:
            self._new_pr_initialization_snapshot[item] = snapshot_key
            self._new_pr_initialization_attempts.pop(item, None)
            self._new_pr_initialization_retry_after.pop(item, None)
        return self._monotonic() >= self._new_pr_initialization_retry_after.get(item, 0.0)

    def _retry_new_pr_initialization(
        self, repo: str, pr_number: int, pr: dict, reason: str,
    ) -> None:
        item = (repo, pr_number)
        snapshot_key = self._pr_snapshot_key(pr)
        if self._new_pr_initialization_snapshot.get(item) != snapshot_key:
            self._new_pr_initialization_attempts[item] = 0
            self._new_pr_initialization_snapshot[item] = snapshot_key
        attempts = min(8, self._new_pr_initialization_attempts.get(item, 0) + 1)
        self._new_pr_initialization_attempts[item] = attempts
        base = max(30.0, float(self.config.poll_interval_seconds))
        delay = min(900.0, base * (2 ** min(attempts - 1, 5)))
        self._new_pr_initialization_retry_after[item] = self._monotonic() + delay
        while len(self._new_pr_initialization_retry_after) > 4096:
            oldest = next(iter(self._new_pr_initialization_retry_after))
            self._new_pr_initialization_retry_after.pop(oldest, None)
            self._new_pr_initialization_attempts.pop(oldest, None)
            self._new_pr_initialization_snapshot.pop(oldest, None)
        logger.warning(
            "watcher new PR initialization deferred repo=%s pr=%s trigger=new_unlabeled_pr reason=%s attempts=%s retry_seconds=%.1f",
            repo, pr_number, reason, attempts, delay,
        )

    def _clear_new_pr_initialization_retry(self, repo: str, pr_number: int) -> None:
        item = (repo, pr_number)
        self._new_pr_initialization_attempts.pop(item, None)
        self._new_pr_initialization_retry_after.pop(item, None)
        self._new_pr_initialization_snapshot.pop(item, None)

    def _ordinary_pr_scan_retry_ready(self, repo: str, pr: dict) -> bool:
        number = pr.get("number")
        if type(number) is not int or number <= 0:
            return False
        item = (repo, number)
        if self._priority_pr_pending(item):
            return False
        retry = self._ordinary_pr_scan_retries.get(item)
        if not isinstance(retry, dict):
            return True
        snapshot_key = self._pr_snapshot_key(pr)
        if retry.get("snapshot") != snapshot_key:
            self._ordinary_pr_scan_retries.pop(item, None)
            return True
        return self._monotonic() >= retry.get("retry_after", 0.0)

    def _defer_ordinary_pr_scan(
        self, repo: str, pr_number: int, pr: dict, reason: str,
        *, minimum_delay: float = 0.0,
    ) -> None:
        item = (repo, pr_number)
        previous = self._ordinary_pr_scan_retries.get(item, {})
        snapshot_key = self._pr_snapshot_key(pr)
        failures = 1
        if isinstance(previous, dict) and previous.get("snapshot") == snapshot_key:
            failures = min(8, int(previous.get("attempts", 0)) + 1)
        base = max(30.0, float(self.config.poll_interval_seconds))
        delay = min(900.0, base * (2 ** min(failures - 1, 5)))
        delay = max(delay, max(0.0, minimum_delay))
        self._ordinary_pr_scan_retries[item] = {
            "attempts": failures,
            "retry_after": self._monotonic() + delay,
            "snapshot": snapshot_key,
        }
        while len(self._ordinary_pr_scan_retries) > 4096:
            self._ordinary_pr_scan_retries.pop(
                next(iter(self._ordinary_pr_scan_retries)), None,
            )
        logger.info(
            "watcher ordinary PR scan deferred repo=%s pr=%s reason=%s attempts=%s retry_seconds=%.1f",
            repo, pr_number, reason, failures, delay,
        )

    def _clear_ordinary_pr_scan_retry(self, repo: str, pr_number: int) -> None:
        self._ordinary_pr_scan_retries.pop((repo, pr_number), None)

    def _request_deploy_recovery_ready(self, repo, pr_number, comment_id) -> bool:
        key = (repo, pr_number, comment_id)
        retry = self._request_deploy_recovery_retry.get(key)
        if not isinstance(retry, dict):
            return True
        return self._monotonic() >= retry.get("retry_after", 0.0)

    def _defer_request_deploy_recovery(self, repo, pr_number, comment_id) -> None:
        """Schedule the next bounded re-verification of an owed notice.

        Exponential backoff capped well above one poll interval so a persistent
        read failure or unresolved notice cannot cause a GitHub request storm.
        A different PR's scan is never delayed by this entry.
        """
        key = (repo, pr_number, comment_id)
        previous = self._request_deploy_recovery_retry.get(key)
        attempts = 1
        if isinstance(previous, dict):
            attempts = min(8, int(previous.get("attempts", 0)) + 1)
        base = max(30.0, float(self.config.poll_interval_seconds))
        delay = min(900.0, base * (2 ** min(attempts - 1, 5)))
        self._request_deploy_recovery_retry[key] = {
            "attempts": attempts,
            "retry_after": self._monotonic() + delay,
        }
        while len(self._request_deploy_recovery_retry) > 4096:
            self._request_deploy_recovery_retry.pop(
                next(iter(self._request_deploy_recovery_retry)), None,
            )
        logger.info(
            "watcher request_deploy recovery deferred repo=%s pr=%s comment_id=%s attempts=%s retry_seconds=%.1f",
            repo, pr_number, comment_id, attempts, delay,
        )

    def _clear_request_deploy_recovery(self, repo, pr_number, comment_id) -> None:
        self._request_deploy_recovery_retry.pop(
            (repo, pr_number, comment_id), None,
        )

    def _machine_projection_version(self, repo: str):
        policy = getattr(self.controller, "policy", None)
        version_fn = getattr(policy, "machine_projection_version", None)
        if not callable(version_fn):
            if repo not in self._machine_version_api_missing_repos:
                self._machine_version_api_missing_repos.add(repo)
                logger.warning(
                    "watcher machine configuration refresh unavailable repo=%s trigger=machine_projection_change result=version_api_missing",
                    repo,
                )
            return None
        self._machine_version_api_missing_repos.discard(repo)
        try:
            version = version_fn(repo)
        except Exception as exc:
            now = self._monotonic()
            previous = self._machine_version_failure_log_at.get(repo)
            if previous is None or now - previous >= 300.0:
                self._machine_version_failure_log_at[repo] = now
                logger.warning(
                    "watcher machine configuration version read failed repo=%s trigger=machine_projection_change reason=%s",
                    repo, type(exc).__name__,
                )
            return None
        self._machine_version_failure_log_at.pop(repo, None)
        if version is None or isinstance(version, (dict, list, set)):
            return None
        return version

    def _machine_projection_refresh_candidates(self, valid_prs: list[tuple[int, dict]]) -> list[int]:
        refresh_labels = frozenset({
            "status: deploy-ready", "status: deploy-requested",
            "status: testing", "status: acceptance-required",
            "status: succeeded", "status: failed",
        })
        candidates = []
        for number, pr in valid_prs:
            if pr.get("draft") is True or not self._pr_labels_are_valid(pr):
                continue
            if self._pr_status_labels(pr).intersection(refresh_labels):
                candidates.append(number)
        return candidates

    def _machine_projection_pr_signature(self, pr: dict) -> tuple:
        head = pr.get("head")
        head_sha = head.get("sha") if isinstance(head, dict) else None
        statuses = tuple(sorted(self._pr_status_labels(pr).intersection({
            "status: deploy-ready", "status: deploy-requested",
            "status: testing", "status: acceptance-required",
            "status: succeeded", "status: failed",
        })))
        return head_sha, statuses

    @staticmethod
    def _replace_machine_pending_numbers(pending: dict, numbers: list[int]) -> None:
        """Replace a pending list while keeping its next round-robin candidate."""
        old_numbers = list(dict.fromkeys(
            number for number in pending.get("numbers", [])
            if type(number) is int and number > 0
        ))
        new_numbers = list(dict.fromkeys(
            number for number in numbers if type(number) is int and number > 0
        ))
        if old_numbers == new_numbers:
            return
        old_cursor = pending.get("cursor", 0)
        if type(old_cursor) is not int:
            old_cursor = 0
        next_number = None
        if old_numbers and new_numbers:
            old_cursor %= len(old_numbers)
            new_set = set(new_numbers)
            for offset in range(len(old_numbers)):
                candidate = old_numbers[(old_cursor + offset) % len(old_numbers)]
                if candidate in new_set:
                    next_number = candidate
                    break
        pending["numbers"] = new_numbers
        pending["cursor"] = (
            new_numbers.index(next_number) if next_number in new_numbers else 0
        )

    def _register_machine_projection_task(
        self, item: tuple[str, int], version: object,
    ) -> bool:
        if not self._development_pr_allowed(item[0], item[1]):
            # Development mode never registers projection work for another PR.
            return False
        authorization_generation = self._repo_baseline_cutoff_utc.get(item[0])
        previous = self._machine_refresh_task_records.get(item)
        if (isinstance(previous, dict)
                and previous.get("projection_version") == version
                and previous.get("authorization_generation") == authorization_generation
                and self._machine_refresh_pr_versions.get(item) == version):
            return False
        self._machine_refresh_task_serial += 1
        record = {
            "task_generation": self._machine_refresh_task_serial,
            "authorization_generation": authorization_generation,
            "projection_version": version,
        }
        self._machine_refresh_task_records[item] = record
        self._machine_refresh_pr_versions[item] = version
        return True

    def _machine_projection_task_is_current(
        self, item: tuple[str, int], record: dict | None,
    ) -> bool:
        if not isinstance(record, dict):
            return False
        current = self._machine_refresh_task_records.get(item)
        if (not isinstance(current, dict)
                or current.get("task_generation") != record.get("task_generation")
                or current.get("projection_version") != record.get("projection_version")
                or current.get("authorization_generation")
                != record.get("authorization_generation")):
            return False
        return (
            self.config.auth_valid is True
            and item[0] in self.config.active_repos
            and item[0] in self.config.github_repos
            and self._repo_baseline_cutoff_utc.get(item[0])
            == record.get("authorization_generation")
            and self._machine_refresh_pr_versions.get(item)
            == record.get("projection_version")
            and self._machine_projection_version(item[0])
            == record.get("projection_version")
        )

    def _drop_machine_projection_task(
        self, item: tuple[str, int], *, expected_record: dict | None = None,
    ) -> bool:
        current = self._machine_refresh_task_records.get(item)
        if expected_record is not None and (
                not isinstance(current, dict)
                or current.get("task_generation")
                != expected_record.get("task_generation")):
            return False
        self._machine_refresh_task_records.pop(item, None)
        self._machine_refresh_pr_versions.pop(item, None)
        return True

    def _queue_machine_projection_refreshes(self, repo: str, *, max_items: int = 2) -> int:
        pending = self._machine_refresh_pending.get(repo)
        if not isinstance(pending, dict):
            return 0
        numbers = pending.get("numbers")
        cursor = pending.get("cursor")
        if not isinstance(numbers, list) or type(cursor) is not int:
            self._machine_refresh_pending.pop(repo, None)
            return 0
        if not numbers:
            self._machine_refresh_pending.pop(repo, None)
            return 0
        numbers = list(dict.fromkeys(
            number for number in numbers if type(number) is int and number > 0
        ))
        if not numbers:
            self._machine_refresh_pending.pop(repo, None)
            return 0
        pending["numbers"] = numbers
        cursor %= len(numbers)
        inspected = 0
        registered = 0
        inspection_budget = len(numbers)
        while inspected < inspection_budget and registered < max(0, max_items):
            index = cursor % len(numbers)
            number = numbers[index]
            cursor = (index + 1) % len(numbers)
            inspected += 1
            item = (repo, number)
            if self._monotonic() < self._machine_refresh_retry_after.get(item, 0.0):
                continue
            if item not in self._machine_refresh_pr_versions:
                repo_registrations = sum(
                    queued_repo == repo
                    for queued_repo, _queued_pr in self._machine_refresh_pr_versions
                )
                if repo_registrations >= 4096:
                    continue
                if self._register_machine_projection_task(
                        item, pending.get("version")):
                    registered += 1
            elif self._register_machine_projection_task(
                    item, pending.get("version")):
                registered += 1
        pending["cursor"] = cursor
        return registered

    def _has_ready_machine_projection_refresh(self) -> bool:
        now = self._monotonic()
        return any(
            self._machine_projection_task_is_current(
                (repo, number), self._machine_refresh_task_records.get((repo, number)),
            )
            and now >= self._machine_refresh_retry_after.get((repo, number), 0.0)
            for repo, pending in self._machine_refresh_pending.items()
            if isinstance(pending, dict)
            and repo in self.config.active_repos
            and repo in self.config.github_repos
            for number in pending.get("numbers", [])
        )

    def _select_machine_projection_refresh(
        self, repo_order: list[str], selected_repos: set[str],
    ) -> tuple[tuple[str, int] | None, int | None]:
        """Select one due machine hint, rotating both repo and PR cursors."""
        if not repo_order:
            return None, None
        start = self._priority_source_repo_cursor.get("machine", 0) % len(repo_order)
        now = self._monotonic()
        for prefer_unselected in (True, False):
            for offset in range(len(repo_order)):
                repo_index = (start + offset) % len(repo_order)
                repo = repo_order[repo_index]
                if prefer_unselected and repo in selected_repos:
                    continue
                pending = self._machine_refresh_pending.get(repo)
                if not isinstance(pending, dict):
                    continue
                numbers = pending.get("numbers")
                if not isinstance(numbers, list) or not numbers:
                    continue
                cursor = pending.get("cursor", 0)
                if type(cursor) is not int:
                    cursor = 0
                cursor %= len(numbers)
                for step in range(len(numbers)):
                    index = (cursor + step) % len(numbers)
                    number = numbers[index]
                    pending["cursor"] = (index + 1) % len(numbers)
                    item = (repo, number)
                    if not self._machine_projection_task_is_current(
                            item, self._machine_refresh_task_records.get(item)):
                        continue
                    if now < self._machine_refresh_retry_after.get(item, 0.0):
                        continue
                    return item, repo_index
        return None, None

    def _observe_machine_projection_change(
        self, repo: str, valid_prs: list[tuple[int, dict]],
    ) -> None:
        version = self._machine_projection_version(repo)
        if version is None:
            return
        had_version = repo in self._machine_projection_versions
        previous = self._machine_projection_versions.get(repo)
        version_changed = not had_version or version != previous
        candidates = self._machine_projection_refresh_candidates(valid_prs)
        candidate_set = set(candidates)
        self._prune_machine_projection_refreshes(repo, candidate_set)
        registered_before = {
            (repo, number)
            for number in candidates
            if self._machine_refresh_pr_versions.get((repo, number)) == version
            and self._machine_refresh_task_records.get((repo, number), {}).get(
                "authorization_generation",
            ) == self._repo_baseline_cutoff_utc.get(repo)
        }
        if not had_version:
            self._machine_projection_versions[repo] = version
            self._schedule_machine_projection_refreshes(repo, version, candidates)
            registered = self._queue_machine_projection_refreshes(repo)
            registered_count = sum(
                (repo, number) in self._machine_refresh_pr_versions
                for number in candidates
            )
            if registered:
                # This is only a scheduling hint. Do not advance the priority
                # generation: an observe call made inside _poll_once must not
                # interrupt the ordinary scan that discovered it.
                self._signal_wakeup()
            logger.info(
                "watcher machine configuration version recorded repo=%s trigger=machine_projection_change result=baseline_recorded candidate_prs=%s registered_prs=%s unregistered_prs=%s",
                repo, len(candidates), registered_count,
                max(0, len(candidates) - registered_count),
            )
            return
        if version_changed:
            self._machine_projection_versions[repo] = version
            self._schedule_machine_projection_refreshes(repo, version, candidates)
        else:
            now = self._monotonic()
            prs_by_number = dict(valid_prs)
            due = []
            for number in candidates:
                item = (repo, number)
                if now < self._machine_refresh_retry_after.get(item, 0.0):
                    continue
                completed = self._machine_refresh_last_results.get(item)
                signature = self._machine_projection_pr_signature(prs_by_number[number])
                if (not isinstance(completed, dict)
                        or completed.get("version") != version
                        or completed.get("signature") != signature
                        or now - completed.get("at", 0.0)
                        >= MACHINE_PROJECTION_REFRESH_SECONDS):
                    due.append(number)
            if due:
                self._schedule_machine_projection_refreshes(
                    repo, version, due, replace=False,
                )
        registered = self._queue_machine_projection_refreshes(repo)
        registered_count = sum(
            (repo, number) in self._machine_refresh_pr_versions
            for number in candidates
        )
        registered_after = {
            (repo, number)
            for number in candidates
            if self._machine_refresh_pr_versions.get((repo, number)) == version
            and self._machine_refresh_task_records.get((repo, number), {}).get(
                "authorization_generation",
            ) == self._repo_baseline_cutoff_utc.get(repo)
        }
        if version_changed or registered or registered_after - registered_before:
            # Configuration changes and genuinely new registrations wake the
            # writer, but never masquerade as a new developer command.
            self._signal_wakeup()
        if registered:
            logger.info(
                "watcher machine configuration inspection repo=%s trigger=machine_projection_change result=scheduled candidate_prs=%s registered_prs=%s unregistered_prs=%s",
                repo, len(candidates), registered_count,
                max(0, len(candidates) - registered_count),
            )

    def _schedule_machine_projection_refreshes(
        self, repo: str, version: object, candidates: list[int], *, replace: bool = True,
    ) -> None:
        pending = self._machine_refresh_pending.get(repo)
        if replace or not isinstance(pending, dict) or pending.get("version") != version:
            previous_numbers = (
                list(pending.get("numbers", []))
                if isinstance(pending, dict) else []
            )
            previous_cursor = (
                pending.get("cursor", 0)
                if isinstance(pending, dict) else 0
            )
            for item in [item for item in self._machine_refresh_pr_versions
                         if item[0] == repo]:
                self._machine_refresh_pr_versions.pop(item, None)
            for item in [item for item in self._machine_refresh_task_records
                         if item[0] == repo]:
                self._machine_refresh_task_records.pop(item, None)
            for item in [item for item in self._machine_refresh_last_results
                         if item[0] == repo]:
                self._machine_refresh_last_results.pop(item, None)
            for item in [item for item in self._machine_refresh_last_log
                         if item[0] == repo]:
                self._machine_refresh_last_log.pop(item, None)
            for item in [item for item in self._machine_refresh_retry_after
                         if item[0] == repo]:
                self._clear_machine_projection_retry(item)
            pending_candidates = list(dict.fromkeys(candidates))
            candidate_set = set(pending_candidates)
            for item in [item for item in self._priority_pr_queue
                         if item[0] == repo
                         and self._priority_pr_sources.get(item) == "machine"
                         and item[1] not in candidate_set]:
                self._priority_pr_queue.remove(item)
                self._priority_pr_set.discard(item)
                self._priority_pr_enqueued_at.pop(item, None)
                self._priority_pr_sources.pop(item, None)
                self._clear_priority_baseline_retry(item)
                self._clear_priority_item_retry(item)
            for item in [item for item in self._priority_pr_queue
                         if item[0] == repo
                         and self._priority_pr_sources.get(item) == "machine"]:
                self._clear_priority_baseline_retry(item)
                self._clear_priority_item_retry(item)
            self._machine_refresh_pending[repo] = {
                "version": version,
                "numbers": previous_numbers,
                "cursor": previous_cursor,
            }
            self._replace_machine_pending_numbers(
                self._machine_refresh_pending[repo], pending_candidates,
            )
            return
        existing = list(pending.get("numbers", []))
        self._replace_machine_pending_numbers(
            pending, existing + list(candidates),
        )

    def _prune_machine_projection_refreshes(
        self, repo: str, eligible_numbers: set[int],
    ) -> None:
        tracked_items = set(self._machine_refresh_pr_versions)
        tracked_items.update(self._machine_refresh_task_records)
        tracked_items.update(self._machine_refresh_last_results)
        tracked_items.update(self._machine_refresh_last_log)
        tracked_items.update(self._machine_refresh_failures)
        tracked_items.update(self._machine_refresh_retry_after)
        for item in [item for item in tracked_items
                     if item[0] == repo and item[1] not in eligible_numbers]:
            self._drop_machine_projection_task(item)
            self._machine_refresh_last_results.pop(item, None)
            self._machine_refresh_last_log.pop(item, None)
            self._clear_machine_projection_retry(item)
            if (item in self._priority_pr_queue
                    and self._priority_pr_sources.get(item) == "machine"):
                self._priority_pr_queue.remove(item)
                self._priority_pr_set.discard(item)
                self._priority_pr_enqueued_at.pop(item, None)
                self._priority_pr_sources.pop(item, None)
                self._clear_priority_baseline_retry(item)
                self._clear_priority_item_retry(item)
        for item in [item for item in self._machine_refresh_last_results
                     if item[0] == repo and item[1] not in eligible_numbers]:
            self._machine_refresh_last_results.pop(item, None)
        for item in [item for item in self._machine_refresh_last_log
                     if item[0] == repo and item[1] not in eligible_numbers]:
            self._machine_refresh_last_log.pop(item, None)
        pending = self._machine_refresh_pending.get(repo)
        if isinstance(pending, dict):
            self._replace_machine_pending_numbers(
                pending,
                [number for number in pending.get("numbers", [])
                 if number in eligible_numbers],
            )
            if not pending["numbers"]:
                self._machine_refresh_pending.pop(repo, None)

    def _log_machine_projection_refresh_result(
        self, repo: str, pr_number: int, result: str, *, complete: bool,
        expected_record: dict | None = None,
    ) -> None:
        item = (repo, pr_number)
        current_record = self._machine_refresh_task_records.get(item)
        if (item not in self._machine_refresh_pr_versions
                or (expected_record is not None
                    and (not isinstance(current_record, dict)
                         or current_record.get("task_generation")
                         != expected_record.get("task_generation")))):
            return
        now = self._monotonic()
        previous_log = self._machine_refresh_last_log.get(item)
        should_log = (
            result in {"refreshed", "stale"}
            or previous_log is None
            or (
                now - previous_log.get("at", 0.0) >= 60.0
                and (
                    previous_log.get("result") != result
                    or now - previous_log.get("at", 0.0) >= 300.0
                )
            )
        )
        if should_log:
            logger.info(
                "watcher machine configuration refresh repo=%s pr=%s trigger=machine_projection_change result=%s",
                repo, pr_number, result,
            )
            self._machine_refresh_last_log[item] = {"result": result, "at": now}
        if complete and result == "refreshed":
            completed_record = dict(current_record) if isinstance(current_record, dict) else None
            completed_version = self._machine_refresh_pr_versions.get(item)
            if not self._drop_machine_projection_task(
                    item, expected_record=expected_record or completed_record):
                return
            self._clear_machine_projection_retry(item)
            self._machine_refresh_last_log.pop(item, None)
            if (item in self._priority_pr_queue
                    and self._priority_pr_sources.get(item) == "machine"):
                self._priority_pr_queue.remove(item)
                self._priority_pr_set.discard(item)
                self._priority_pr_enqueued_at.pop(item, None)
                self._priority_pr_sources.pop(item, None)
                self._clear_priority_baseline_retry(item)
                self._clear_priority_item_retry(item)
            pending = self._machine_refresh_pending.get(repo)
            if (isinstance(pending, dict)
                    and pending.get("version") == completed_version):
                self._replace_machine_pending_numbers(
                    pending,
                    [number for number in pending.get("numbers", [])
                     if number != pr_number],
                )
                if not pending["numbers"]:
                    self._machine_refresh_pending.pop(repo, None)
                else:
                    self._queue_machine_projection_refreshes(repo, max_items=1)
                    if self._has_ready_machine_projection_refresh():
                        self._signal_wakeup()

    def _forget_machine_projection_refresh(
        self, repo: str, pr_number: int, *, expected_record: dict | None = None,
    ) -> bool:
        """Forget a stale candidate only after the PR is confirmed ineligible."""
        item = (repo, pr_number)
        if not self._drop_machine_projection_task(
                item, expected_record=expected_record):
            return False
        self._clear_machine_projection_retry(item)
        self._machine_refresh_last_results.pop(item, None)
        self._machine_refresh_last_log.pop(item, None)
        pending = self._machine_refresh_pending.get(repo)
        if isinstance(pending, dict):
            self._replace_machine_pending_numbers(
                pending,
                [number for number in pending.get("numbers", [])
                 if number != pr_number],
            )
            if not pending["numbers"]:
                self._machine_refresh_pending.pop(repo, None)
            else:
                self._queue_machine_projection_refreshes(repo, max_items=1)
                if self._has_ready_machine_projection_refresh():
                    self._signal_wakeup()
        return True

    def _remember_machine_projection_result(
        self, repo: str, pr_number: int, version: object,
        pr_data: dict, result: str,
    ) -> None:
        item = (repo, pr_number)
        self._machine_refresh_last_results[item] = {
            "version": version,
            "signature": self._machine_projection_pr_signature(pr_data),
            "at": self._monotonic(),
            "result": result,
        }
        while len(self._machine_refresh_last_results) > 4096:
            self._machine_refresh_last_results.pop(
                next(iter(self._machine_refresh_last_results)), None,
            )

    async def _refresh_machine_adaptation_for_pr(
        self, repo: str, pr_number: int, task_record: dict,
    ) -> str:
        """Run the controller's unified machine projection refresh in the writer."""
        item = (repo, pr_number)
        if not self._development_pr_allowed(repo, pr_number):
            # A registered task can outlive a scope change. Machine projection
            # reads runtime images and rewrites the Summary, so drop it here.
            return "stale"
        if not self._machine_projection_task_is_current(item, task_record):
            return "incomplete"
        queued_version = task_record.get("projection_version")
        version_before = self._machine_projection_version(repo)
        if version_before is None or version_before != queued_version:
            return "incomplete"

        def projection_is_current() -> bool:
            return self._machine_projection_task_is_current(item, task_record)

        try:
            pr_data = await self.proxy.get_pr(repo, pr_number)
        except GitHubError as exc:
            if exc.status_code == 404:
                return "stale" if projection_is_current() else "incomplete"
            raise
        if not projection_is_current():
            return "incomplete"
        if (not isinstance(pr_data, dict) or pr_data.get("state") != "open"
                or pr_data.get("merged") or pr_data.get("draft")):
            return "stale"
        base = pr_data.get("base")
        base_repo = base.get("repo") if isinstance(base, dict) else None
        base_name = base_repo.get("full_name") if isinstance(base_repo, dict) else None
        head = pr_data.get("head")
        head_sha = head.get("sha") if isinstance(head, dict) else None
        if (type(pr_data.get("number")) is not int
                or pr_data.get("number") != pr_number
                or not isinstance(base_name, str)
                or base_name.casefold() != repo.casefold()
                or not isinstance(head_sha, str)
                or not re.fullmatch(r"[0-9a-f]{40}", head_sha)):
            return "stale"
        raw_status_labels = self._pr_raw_status_labels(pr_data)
        if (not self._pr_labels_are_valid(pr_data)
                or len(raw_status_labels) != 1
                or raw_status_labels[0] not in CANONICAL_STATUS_LABELS):
            return "incomplete"
        status_labels = self._pr_status_labels(pr_data)
        if status_labels != {raw_status_labels[0]}:
            return "incomplete"
        state = await self.proxy.read_hidden_state(repo, pr_number)
        if not projection_is_current():
            return "incomplete"
        if not isinstance(state, dict):
            return "incomplete"
        lifecycle_status = state.get("status")
        expected_status_label = (
            f"status: {lifecycle_status}".casefold()
            if isinstance(lifecycle_status, str) else ""
        )
        acceptance = state.get("acceptance_request")
        if (lifecycle_status == "testing" and isinstance(acceptance, dict)
                and acceptance.get("status") == "pending"
                and acceptance.get("head_sha") == head_sha):
            try:
                from .evidence_models import round_id_for_state
                if acceptance.get("round_id") == round_id_for_state(state):
                    expected_status_label = "status: acceptance-required"
            except (TypeError, ValueError):
                pass
        if status_labels != {expected_status_label}:
            return "incomplete"
        if lifecycle_status not in {
            "deploy-ready", "deploy-requested", "deploying", "testing",
            "acceptance-required", "succeeded", "failed",
        }:
            return "stale"
        if state.get("status") == "deploying":
            return "stale"
        refresh = getattr(self.controller, "refresh_machine_projection", None)
        if not callable(refresh):
            logger.warning(
                "watcher machine projection refresh unavailable repo=%s pr=%s reason=controller_refresh_api_missing",
                repo, pr_number,
            )
            return "incomplete"
        result = await refresh(repo, pr_number)
        if not projection_is_current():
            return "incomplete"
        if result not in {"refreshed", "incomplete", "stale"}:
            return "incomplete"
        if result in {"refreshed", "stale"}:
            self._remember_machine_projection_result(
                repo, pr_number, version_before, pr_data, result,
            )
        return result

    async def _process_machine_projection_task(
        self, item: tuple[str, int], task_record: dict,
    ) -> bool:
        """Run one projection-only hint without touching command scheduling state."""
        repo, pr_number = item
        if not self._machine_projection_task_is_current(item, task_record):
            return True
        if self._github_backing_off():
            self._scan_failure_reasons.append("machine_projection:github_backoff")
            return False
        self._current_scan_stage = "machine_projection_refresh"
        self._current_scan_repo = repo
        self._current_scan_pr = pr_number
        unit_started = self._monotonic()
        try:
            result = await self._refresh_machine_adaptation_for_pr(
                repo, pr_number, task_record,
            )
        except GitHubRateLimitError as exc:
            self._remember_priority_github_retry(item, exc.retry_after_seconds)
            self._log_machine_projection_refresh_result(
                repo, pr_number, "retry_rate_limited", complete=False,
                expected_record=task_record,
            )
            self._retry_machine_projection_refresh(
                item, "github_rate_limited",
                retry_after=exc.retry_after_seconds,
                expected_record=task_record,
            )
            self._scan_failure_reasons.append(
                f"machine_projection:{repo}#{pr_number}:rate_limited",
            )
            logger.info(
                "watcher nonurgent work unit repo=%s pr=%s kind=machine_projection stage=refresh duration_seconds=%.3f result=retry_rate_limited",
                repo, pr_number, max(0.0, self._monotonic() - unit_started),
            )
            return False
        except asyncio.CancelledError:
            # Cancellation can happen during shutdown while Controller is
            # performing a CAS/readback write. Leave the hint intact; never
            # clear or blindly replay it from the cancellation path.
            raise
        except Exception as exc:
            self._log_machine_projection_refresh_result(
                repo, pr_number, "retry_error", complete=False,
                expected_record=task_record,
            )
            self._retry_machine_projection_refresh(
                item, type(exc).__name__, expected_record=task_record,
            )
            self._scan_failure_reasons.append(
                f"machine_projection:{repo}#{pr_number}:{type(exc).__name__}",
            )
            logger.info(
                "watcher nonurgent work unit repo=%s pr=%s kind=machine_projection stage=refresh duration_seconds=%.3f result=retry_error",
                repo, pr_number, max(0.0, self._monotonic() - unit_started),
            )
            return False

        if not self._machine_projection_task_is_current(item, task_record):
            logger.info(
                "watcher nonurgent work unit repo=%s pr=%s kind=machine_projection stage=refresh duration_seconds=%.3f result=superseded",
                repo, pr_number, max(0.0, self._monotonic() - unit_started),
            )
            return True
        if result == "refreshed":
            self._log_machine_projection_refresh_result(
                repo, pr_number, result, complete=True,
                expected_record=task_record,
            )
            logger.info(
                "watcher nonurgent work unit repo=%s pr=%s kind=machine_projection stage=refresh duration_seconds=%.3f result=refreshed",
                repo, pr_number, max(0.0, self._monotonic() - unit_started),
            )
            return True
        if result == "stale":
            self._log_machine_projection_refresh_result(
                repo, pr_number, result, complete=False,
                expected_record=task_record,
            )
            self._forget_machine_projection_refresh(
                repo, pr_number, expected_record=task_record,
            )
            logger.info(
                "watcher nonurgent work unit repo=%s pr=%s kind=machine_projection stage=refresh duration_seconds=%.3f result=stale",
                repo, pr_number, max(0.0, self._monotonic() - unit_started),
            )
            return True

        self._log_machine_projection_refresh_result(
            repo, pr_number, "refresh_incomplete", complete=False,
            expected_record=task_record,
        )
        self._retry_machine_projection_refresh(
            item, "machine_projection_refresh_incomplete",
            expected_record=task_record,
        )
        self._scan_failure_reasons.append(
            f"machine_projection:{repo}#{pr_number}:incomplete",
        )
        logger.info(
            "watcher nonurgent work unit repo=%s pr=%s kind=machine_projection stage=refresh duration_seconds=%.3f result=retry_incomplete",
            repo, pr_number, max(0.0, self._monotonic() - unit_started),
        )
        return False

    def _record_draft_label_attempt(self, repo: str, pr_number: int) -> None:
        key = (repo, pr_number)
        attempts = min(8, self._draft_label_attempts.get(key, 0) + 1)
        self._draft_label_attempts[key] = attempts
        base = max(PRIORITY_BASELINE_RETRY_BASE_SECONDS,
                   float(self.config.poll_interval_seconds))
        delay = min(PRIORITY_BASELINE_RETRY_MAX_SECONDS,
                    base * (2 ** min(attempts - 1, 8)))
        self._draft_label_retry_after[key] = self._monotonic() + delay
        while len(self._draft_label_retry_after) > 4096:
            oldest = next(iter(self._draft_label_retry_after))
            self._draft_label_retry_after.pop(oldest, None)
            self._draft_label_attempts.pop(oldest, None)
        logger.info(
            "watcher draft status label retry scheduled repo=%s pr=%s reason=label_missing_in_open_pr_snapshot attempts=%s retry_seconds=%.1f",
            repo, pr_number, attempts, delay,
        )

    def _draft_label_retry_ready(self, repo: str, pr_number: int) -> bool:
        key = (repo, pr_number)
        retry_after = self._draft_label_retry_after.get(key, 0.0)
        projection_cache = getattr(self.proxy, "_status_label_projection", None)
        cached_projection = (
            projection_cache.get(key) if isinstance(projection_cache, dict) else None
        )
        if isinstance(cached_projection, dict):
            proxy_retry_after = cached_projection.get("retry_at")
            if isinstance(proxy_retry_after, (int, float)):
                retry_after = max(retry_after, proxy_retry_after)
        return self._monotonic() >= retry_after

    def _log_draft_label_retry_state(self, repo: str, pr_number: int) -> None:
        projection_cache = getattr(self.proxy, "_status_label_projection", None)
        cached_projection = (
            projection_cache.get((repo, pr_number))
            if isinstance(projection_cache, dict) else None
        )
        if not isinstance(cached_projection, dict) or not cached_projection.get("failures"):
            return
        retry_after = cached_projection.get("retry_at", 0.0)
        retry_seconds = max(0.0, retry_after - self._monotonic()) \
            if isinstance(retry_after, (int, float)) else 0.0
        logger.warning(
            "watcher draft status label projection deferred repo=%s pr=%s reason=proxy_label_retry failures=%s retry_seconds=%.1f",
            repo, pr_number, cached_projection.get("failures"), retry_seconds,
        )

    def _ordinary_pr_cache_fresh(self, repo: str, pr_number: int, pr: dict, *, force: bool = False) -> bool:
        if force or self._authorization_baseline_required(repo, pr_number):
            return False
        updated_at = pr.get("updated_at")
        head = pr.get("head")
        head_sha = head.get("sha") if isinstance(head, dict) else None
        if not isinstance(updated_at, str) or not updated_at or not isinstance(head_sha, str):
            return False
        cached = self._pr_reconcile_cache.get((repo, pr_number))
        if not isinstance(cached, dict) or cached.get("requires_reconcile") is True:
            return False
        if (cached.get("authorization_generation")
                != self._repo_baseline_cutoff_utc.get(repo)):
            return False
        if cached.get("updated_at") != updated_at or cached.get("head_sha") != head_sha:
            return False
        expected_label = cached.get("projected_label")
        if self._pr_labels_are_valid(pr):
            observed_labels = self._pr_status_labels(pr)
            if (not isinstance(expected_label, str)
                    or expected_label not in observed_labels
                    or any(label != expected_label for label in observed_labels)):
                return False
        processed_at = cached.get("processed_at")
        return (isinstance(processed_at, (int, float))
                and self._monotonic() - processed_at < PR_RECONCILE_CACHE_SECONDS)

    def _terminal_runtime_scan_due(
        self, repo: str, pr_number: int, pr: dict, status_labels: set[str],
    ) -> bool:
        """Schedule terminal open PRs until hidden state confirms deployment presence."""
        terminal_labels = status_labels.intersection({
            "status: succeeded", "status: failed",
        })
        if not terminal_labels:
            return False

        expected_label = next(iter(terminal_labels)) if len(terminal_labels) == 1 else None
        expected_status = (
            expected_label.removeprefix("status: ").strip()
            if expected_label is not None else None
        )
        head = pr.get("head")
        head_sha = head.get("sha") if isinstance(head, dict) else None
        cached = self._pr_reconcile_cache.get((repo, pr_number))
        cache_matches_pr = (
            isinstance(cached, dict)
            and cached.get("updated_at") == pr.get("updated_at")
            and cached.get("head_sha") == head_sha
        )
        if not cache_matches_pr:
            return True

        cached_status = cached.get("status")
        if (expected_status is not None
                and cached_status in {"succeeded", "failed"}
                and cached_status != expected_status):
            return True
        has_deployed_components = cached.get("has_deployed_components")
        if has_deployed_components is True:
            return True
        if (has_deployed_components is False
                and expected_label is not None
                and cached_status == expected_status
                and cached.get("projected_label") == expected_label):
            return False

        # Unknown or unreadable hidden state is retried with the existing
        # bounded PR reconcile interval instead of occupying a slot each cycle.
        processed_at = cached.get("processed_at")
        if not isinstance(processed_at, (int, float)):
            return True
        return self._monotonic() - processed_at >= PR_RECONCILE_CACHE_SECONDS

    async def _remember_pr_schedule(self, repo: str, pr_number: int, pr: dict) -> None:
        updated_at = pr.get("updated_at")
        head = pr.get("head")
        head_sha = head.get("sha") if isinstance(head, dict) else None
        if not isinstance(updated_at, str) or not isinstance(head_sha, str):
            self._pr_reconcile_cache.pop((repo, pr_number), None)
            return
        state = None
        try:
            state = await self.proxy.read_hidden_state(repo, pr_number)
        except Exception:
            # Missing state means the hint cannot justify skipping a later
            # reconciliation; it never changes an authorization decision.
            pass
        command = state.get("command") if isinstance(state, dict) else None
        args = command.get("args") if isinstance(command, dict) else None
        pending_ids = args.get("pending_component_ids") if isinstance(args, dict) else None
        deployments = state.get("deployments", []) if isinstance(state, dict) else []
        same_head = isinstance(state, dict) and state.get("head_sha") == head_sha
        has_deployed_components = (
            isinstance(deployments, list)
            and any(isinstance(item, dict) and item.get("phase") == "deployed"
                    and isinstance(item.get("component_ids"), list)
                    and bool(item.get("component_ids")) for item in deployments)
        ) if same_head and isinstance(deployments, list) else None
        projected_label = None
        if same_head:
            status = state.get("status")
            if isinstance(status, str):
                candidate_label = f"status: {status}".casefold()
                if candidate_label in CANONICAL_STATUS_LABELS:
                    projected_label = candidate_label
            acceptance = state.get("acceptance_request")
            if (status == "testing" and isinstance(acceptance, dict)
                    and acceptance.get("status") == "pending"
                    and acceptance.get("head_sha") == head_sha):
                try:
                    from .evidence_models import round_id_for_state
                    if acceptance.get("round_id") == round_id_for_state(state):
                        projected_label = "status: acceptance-required"
                except (TypeError, ValueError):
                    pass
        requires_reconcile = (
            not isinstance(state, dict)
            or not same_head
            or projected_label is None
            or state.get("status") in {"deploy-requested", "deploying", "testing"}
            or isinstance(command, dict) and command.get("phase") in {"executing", "uncertain"}
            or isinstance(pending_ids, list) and bool(pending_ids)
        )
        cursor = state.get("last_processed_comment_id") if isinstance(state, dict) else None
        key = (repo, pr_number)
        self._pr_reconcile_cache.pop(key, None)
        self._pr_reconcile_cache[key] = {
            "updated_at": updated_at, "head_sha": head_sha,
            "cursor": cursor if isinstance(cursor, int) and not isinstance(cursor, bool) else None,
            "status": state.get("status") if isinstance(state, dict) else None,
            "has_deployed_components": has_deployed_components,
            "projected_label": projected_label,
            "requires_reconcile": requires_reconcile,
            "authorization_generation": self._repo_baseline_cutoff_utc.get(repo),
            "processed_at": self._monotonic(),
        }
        while len(self._pr_reconcile_cache) > 4096:
            self._pr_reconcile_cache.pop(next(iter(self._pr_reconcile_cache)))

    def _defer_evidence_projection_for_priority(
        self, repo: str, pr_number: int,
    ) -> bool:
        """Yield optional historical evidence work when a priority hint waits."""
        if self._evidence_projection_priority_deferred_this_cycle:
            return False
        now = self._monotonic()
        urgent_priority_waiting = any(
            self._priority_pr_sources.get(item) in {"command", "webhook"}
            and now >= self._priority_pr_retry_deadline(item)
            for item in self._priority_pr_queue
        ) or self._has_ready_review_pr()
        if not urgent_priority_waiting:
            return False
        self._evidence_projection_priority_deferred_this_cycle = True
        self._last_evidence_projection.pop((repo, pr_number), None)
        self._current_scan_stage = "priority_wait_before_evidence_projection"
        logger.info(
            "watcher deferred evidence projection for queued priority work repo=%s pr=%s queued=%s review_pending=%s",
            repo, pr_number, len(self._priority_pr_queue),
            len(self._review_pr_pending),
        )
        return True

    def _priority_work_waiting_for_other_pr(self, repo: str, pr_number: int) -> bool:
        """Yield normal comment-history reads to an already queued PR hint."""
        now = self._monotonic()
        queued_priority = any(
            queued_repo != repo or queued_pr != pr_number
            for queued_repo, queued_pr in self._priority_pr_queue
            if now >= self._priority_pr_retry_deadline((queued_repo, queued_pr))
            and self._priority_pr_sources.get((queued_repo, queued_pr)) != "machine"
        )
        machine_priority = any(
            (queued_repo, queued_pr) != (repo, pr_number)
            and self._machine_projection_task_is_current(
                (queued_repo, queued_pr),
                self._machine_refresh_task_records.get((queued_repo, queued_pr)),
            )
            and now >= self._machine_refresh_retry_after.get(
                (queued_repo, queued_pr), 0.0,
            )
            for queued_repo, pending in self._machine_refresh_pending.items()
            if isinstance(pending, dict)
            for queued_pr in pending.get("numbers", [])
        )
        if queued_priority or machine_priority:
            return True
        return any(
            (queued_repo, queued_pr) != (repo, pr_number)
            and now >= self._review_pr_retry_after.get((queued_repo, queued_pr), 0.0)
            and not self._priority_pr_pending((queued_repo, queued_pr))
            for queued_repo, queued_pr in self._review_pr_pending
        )

    async def _process_scheduled_pr(
        self, repo: str, pr_number: int, *, priority_path: bool = False,
        priority_command: bool = False,
        allow_reserved_progress: bool = False,
    ) -> bool | str:
        """Run command/baseline work, then schedule optional evidence duties."""
        if not self._development_pr_allowed(repo, pr_number):
            return False
        baseline_done = self._baseline_progress.setdefault(repo, set())
        baseline_required = self._authorization_baseline_required(repo, pr_number)
        baseline_ran = False
        baseline_succeeded = True
        process_yielded = False
        if baseline_required:
            baseline_ran = True
            self._current_scan_stage = "comment_baseline"
            baseline_started = self._monotonic()
            baseline_result = await self._baseline_pr(
                repo, pr_number,
                yield_to_other_commands=not (
                    priority_command or allow_reserved_progress
                ),
            )
            logger.info(
                "watcher nonurgent work unit repo=%s pr=%s kind=authorization_baseline duration_seconds=%.3f result=%s",
                repo, pr_number, max(0.0, self._monotonic() - baseline_started),
                baseline_result if isinstance(baseline_result, str)
                else "complete" if baseline_result else "retry",
            )
            if baseline_result == "yielded":
                process_yielded = True
            elif baseline_result:
                baseline_done.add(pr_number)
                # The fixed authorization cutoff now applies to a completed
                # baseline. Deliver the one-time rejection notices for commands
                # that were sent before that boundary; they never execute.
                notice_result = await self._flush_pending_baseline_notices(
                    repo, pr_number,
                    yield_for_priority=not (
                        priority_command or allow_reserved_progress
                    ),
                )
                if notice_result == "yielded":
                    process_yielded = True
                elif notice_result is not True:
                    baseline_succeeded = False
            else:
                baseline_succeeded = False
        else:
            self._current_scan_stage = "command_reconcile_and_dispatch"
            # Pending pre-baseline notices are strictly older than anything this
            # cycle may dispatch, so deliver them first. That keeps the visible
            # conversation ordered: a later command never appears to overtake an
            # earlier command that still owes a rejection.
            notice_result = await self._flush_pending_baseline_notices(
                repo, pr_number,
                yield_for_priority=not (
                    priority_command or allow_reserved_progress
                ),
            )
            if notice_result is not True:
                return "yielded" if notice_result == "yielded" else False
            process_result = await self._process_pr(
                repo, pr_number,
                yield_for_priority=not (
                    priority_path or priority_command or allow_reserved_progress
                ),
                priority_command=(priority_command or allow_reserved_progress),
            )
            if process_result == "yielded":
                if (self.config.auth_valid is not True
                        or repo not in self.config.active_repos
                        or repo not in self.config.github_repos
                        or self._authorization_baseline_required(repo, pr_number)):
                    return False
                process_yielded = True
            elif process_result is False:
                return False
            else:
                # A comment may have been registered during _process_pr itself;
                # flush again so it is not delayed until the next cycle.
                notice_result = await self._flush_pending_baseline_notices(
                    repo, pr_number,
                    yield_for_priority=not (
                        priority_command or allow_reserved_progress
                    ),
                )
                if notice_result == "yielded":
                    process_yielded = True
        if (self.config.auth_valid is not True or repo not in self.config.active_repos
                or repo not in self.config.github_repos):
            return False
        if process_yielded and baseline_ran:
            return "yielded"
        item = (repo, pr_number)
        if self._defer_evidence_projection_for_priority(repo, pr_number):
            return "yielded" if process_yielded else baseline_succeeded
        self._current_scan_stage = "post_command_pr_validation"
        current_pr = await self.proxy.get_pr(repo, pr_number)
        if self._defer_evidence_projection_for_priority(repo, pr_number):
            return "yielded" if process_yielded else baseline_succeeded
        if (not isinstance(current_pr, dict) or current_pr.get("state") != "open"
                or current_pr.get("merged") or current_pr.get("draft")):
            self._pr_reconcile_cache.pop((repo, pr_number), None)
            return baseline_succeeded

        head = current_pr.get("head")
        head_sha = head.get("sha") if isinstance(head, dict) else None
        previous = self._last_evidence_projection.get(item)
        now = self._monotonic()
        maintenance_due = (
            item in self._evidence_sync_set
            or not isinstance(head_sha, str) or not head_sha
            or previous is None or previous[0] != head_sha
            or now - previous[1] >= 6 * 24 * 60 * 60
        )
        if maintenance_due:
            cached_hint = self._pr_reconcile_cache.get(item)
            reconcile_hint = bool(
                isinstance(cached_hint, dict)
                and cached_hint.get("evidence_reconcile_pending") is True
            ) or previous is None or previous[0] != head_sha
            scheduled = self.schedule_evidence_sync(
                repo, pr_number, force_projection=False,
                reconcile_ready=reconcile_hint, clear_retry=False,
            )
            if scheduled and reconcile_hint:
                current_hint = self._pr_reconcile_cache.get(item)
                if isinstance(current_hint, dict):
                    current_hint.pop("evidence_reconcile_pending", None)
            if not scheduled:
                # The retry source remains the ordinary PR scheduler; preserve
                # an explicit ready-attachment bit when the queue is full.
                self._last_evidence_projection.pop(item, None)
                if reconcile_hint:
                    pending_cache = self._pr_reconcile_cache.setdefault(item, {})
                    pending_cache["requires_reconcile"] = True
                    pending_cache["evidence_reconcile_pending"] = True
                else:
                    self._pr_reconcile_cache.pop(item, None)
                logger.info(
                    "watcher evidence maintenance deferred repo=%s pr=%s reason=evidence_queue_full",
                    repo, pr_number,
                )
        elif not baseline_ran:
            if self._has_ready_developer_command():
                command_item = next((queued for queued in self._priority_pr_queue
                                     if self._priority_pr_sources.get(queued) == "command"
                                     and self._monotonic() >= self._priority_pr_retry_deadline(queued)), None)
                comment_id, command_wait = self._pending_command_wait(*command_item) \
                    if command_item is not None else (None, None)
                logger.info(
                    "watcher yielded nonurgent work repo=%s pr=%s kind=reconcile_cache_refresh reason=new_developer_command command_repo=%s command_pr=%s comment_id=%s command_wait_seconds=%s",
                    repo, pr_number,
                    command_item[0] if command_item else None,
                    command_item[1] if command_item else None,
                    comment_id, command_wait,
                )
                return "yielded" if process_yielded else baseline_succeeded
            # Cache refresh is a single read-only state snapshot, separate from
            # optional evidence projection/archive work.
            cache_started = self._monotonic()
            try:
                await self._remember_pr_schedule(repo, pr_number, current_pr)
            except Exception as exc:
                logger.warning(
                    "watcher reconcile cache refresh failed repo=%s pr=%s reason=%s",
                    repo, pr_number, type(exc).__name__,
                )
            logger.info(
                "watcher nonurgent work unit repo=%s pr=%s kind=reconcile_cache_refresh duration_seconds=%.3f result=complete",
                repo, pr_number, max(0.0, self._monotonic() - cache_started),
            )
        else:
            self._pr_reconcile_cache.pop(item, None)
        return "yielded" if process_yielded else baseline_succeeded

    async def _drain_priority_prs(
        self, priority_done, priority_attempted, recent_attempted,
        *, allowed_sources, max_items=2,
    ) -> bool:
        """Process a bounded priority tier through the existing serial PR path."""
        max_items = min(4, max(0, max_items))
        cycle_ok = True
        processed_items = 0
        extra_command_items = 0
        # Clear entries left by pre-isolation versions. Their projection intent
        # remains in _machine_refresh_pending and is selected independently.
        for legacy_machine in [
                queued for queued in self._priority_pr_queue
                if self._priority_pr_sources.get(queued) == "machine"]:
            self._priority_pr_queue.remove(legacy_machine)
            self._priority_pr_set.discard(legacy_machine)
            self._priority_pr_enqueued_at.pop(legacy_machine, None)
            self._priority_pr_sources.pop(legacy_machine, None)
            self._clear_priority_baseline_retry(legacy_machine)
            self._clear_priority_item_retry(legacy_machine)
        for stale in list(self._priority_pr_queue):
            stale_repo, _ = stale
            if (stale_repo not in self.config.active_repos
                    or stale_repo not in self.config.github_repos):
                self._priority_pr_queue.remove(stale)
                self._priority_pr_set.discard(stale)
                self._priority_pr_enqueued_at.pop(stale, None)
                self._priority_pr_sources.pop(stale, None)
                self._clear_priority_baseline_retry(stale)
                self._clear_priority_item_retry(stale)
        for stale in list(self._review_pr_pending):
            if (stale[0] not in self.config.active_repos
                    or stale[0] not in self.config.github_repos):
                self._forget_review_pr(stale)
        if self._github_backing_off():
            return False
        sources = (
            "command", "review", "machine", "webhook", "recent",
            "initialization",
        )
        selected_repos = set()
        allowlisted_repos = {
            repo.casefold() for repo in self.config.github_repos
            if isinstance(repo, str)
        }
        repo_order = list(dict.fromkeys(
            repo for repo in self.config.active_repos
            if isinstance(repo, str) and repo.casefold() in allowlisted_repos
        ))
        machine_items = 0
        review_items = 0
        attempted_prs_cycle: set[tuple[str, int]] = set()
        priority_generation_at_start = self._priority_generation
        generation_command_granted = False
        while (processed_items < max_items
               or (extra_command_items < max_items
                   and self._has_ready_developer_command())):
            if self._task is not None and not self._running:
                break
            if self._github_backing_off():
                return False
            now = self._monotonic()
            ready_command_waiting = any(
                self._priority_pr_sources.get(queued) == "command"
                and now >= self._priority_pr_retry_deadline(queued)
                for queued in self._priority_pr_queue
            )
            if (self._priority_pr_queue and not ready_command_waiting
                    and self.config.auth_valid is True):
                try:
                    await self._discover_recent_command_prs(
                        list(dict.fromkeys(self.config.active_repos)),
                    )
                except Exception as exc:
                    logger.warning(
                        "watcher priority command recheck failed reason=%s",
                        type(exc).__name__,
                    )
            chosen = None
            chosen_source = None
            chosen_index = None
            machine_ready = self._has_ready_machine_projection_refresh()
            review_ready = self._has_ready_review_pr() or any(
                self._priority_pr_sources.get(queued, "webhook") == "review"
                and self._monotonic() >= self._priority_pr_retry_deadline(queued)
                and queued not in attempted_prs_cycle
                for queued in self._priority_pr_queue
            )
            forced_source = None
            extra_command_only = processed_items >= max_items
            # Keep the existing bounded Review and machine-projection slots
            # even when commands are queued. Each slot is one safe PR unit;
            # command work takes the next slot immediately afterward.
            if (review_ready and "review" in allowed_sources
                    and review_items == 0 and processed_items >= 2):
                forced_source = "review"
            elif (machine_ready and "machine" in allowed_sources
                  and machine_items < 2 and max_items > 1
                  and processed_items >= max_items - 1):
                forced_source = "machine"
            elif (self._has_ready_developer_command()
                    and self._priority_generation != priority_generation_at_start
                    and not generation_command_granted
                    and not extra_command_only
                    and "command" in allowed_sources):
                forced_source = "command"
                generation_command_granted = True
            elif self._has_ready_developer_command() and "command" in allowed_sources:
                forced_source = "command"
            # A quota-selected task is only a preference. If its current
            # candidate became unavailable, continue through the ordinary
            # source order so the remaining worker slots are still useful.
            source_order = (
                (forced_source,) + tuple(
                    source for source in sources if source != forced_source
                ) if forced_source else sources
            )
            if forced_source in {"review", "machine"}:
                fairness_sources = tuple(
                    source for source in ("review", "machine")
                    if source != forced_source
                )
                source_order = (
                    forced_source, *fairness_sources, "command",
                    *(source for source in sources
                      if source not in {forced_source, *fairness_sources, "command"}),
                )
            if extra_command_only:
                source_order = ("command",)
            for source in source_order:
                if source not in allowed_sources or (source == "machine" and machine_items >= 2):
                    continue
                if source == "machine":
                    candidate, candidate_index = self._select_machine_projection_refresh(
                        repo_order, selected_repos,
                    )
                    if candidate is None:
                        continue
                    chosen = candidate
                    chosen_index = candidate_index
                    chosen_source = source
                    break
                if source == "review":
                    source_candidates = list(dict.fromkeys(
                        [queued for queued in self._review_pr_pending
                         if self._monotonic() >= self._review_pr_retry_after.get(
                             queued, 0.0,
                         ) and queued not in attempted_prs_cycle
                         and not self._priority_pr_pending(queued)]
                        + [queued for queued in self._priority_pr_queue
                           if self._priority_pr_sources.get(queued, "webhook") == source
                           and self._monotonic() >= self._priority_pr_retry_deadline(
                               queued,
                           ) and queued not in attempted_prs_cycle]
                    ))
                else:
                    source_candidates = [
                        queued for queued in self._priority_pr_queue
                        if self._priority_pr_sources.get(queued, "webhook") == source
                        and self._monotonic() >= self._priority_pr_retry_deadline(queued)
                        and queued not in attempted_prs_cycle
                    ]
                if not source_candidates:
                    continue
                start = self._priority_source_repo_cursor.get(source, 0)
                start = start % len(repo_order) if repo_order else 0
                for prefer_unselected in (True, False):
                    for offset in range(len(repo_order)):
                        index = (start + offset) % len(repo_order)
                        candidate_repo = repo_order[index]
                        if prefer_unselected and candidate_repo in selected_repos:
                            continue
                        candidate = next((queued for queued in source_candidates
                                          if queued[0] == candidate_repo), None)
                        if candidate is not None:
                            chosen = candidate
                            chosen_index = index
                            break
                    if chosen is not None:
                        break
                if chosen is None:
                    chosen = source_candidates[0]
                    chosen_index = (
                        repo_order.index(chosen[0]) if chosen[0] in repo_order else start
                    )
                chosen_source = source
                break
            if chosen is None:
                break
            item = chosen
            selected_repos.add(item[0])
            self._priority_source_repo_cursor[chosen_source] = (
                (chosen_index + 1) % len(repo_order) if repo_order else 0
            )
            if chosen_source == "machine":
                processed_items += 1
                machine_items += 1
                task_record = self._machine_refresh_task_records.get(item)
                cycle_ok = await self._process_machine_projection_task(
                    item, dict(task_record) if isinstance(task_record, dict) else None,
                ) and cycle_ok
                if self._github_backing_off():
                    return False
                continue
            attempted_prs_cycle.add(item)
            review_pending_item = (
                chosen_source == "review" and item in self._review_pr_pending_set
            )
            if chosen_source == "review":
                review_items += 1
            if review_pending_item:
                self._take_review_pr(item)
                if (item in self._priority_pr_queue
                        and self._priority_pr_sources.get(item) == "review"):
                    self._priority_pr_queue.remove(item)
                    self._priority_pr_set.discard(item)
                    self._priority_pr_enqueued_at.pop(item, None)
                    self._priority_pr_sources.pop(item, None)
                    self._clear_priority_baseline_retry(item)
                    self._clear_priority_item_retry(item)
            else:
                if item not in self._priority_pr_queue:
                    continue
                if self._monotonic() < self._priority_pr_retry_deadline(item):
                    continue
                self._priority_pr_queue.remove(item)
            over_budget_command = (
                processed_items >= max_items and chosen_source == "command"
            )
            processed_items += 1
            queued_repo, pr_number = item
            source = (
                "review" if chosen_source == "review"
                else self._priority_pr_sources.get(item, "webhook")
            )
            trigger = {
                "webhook": "pull_request_webhook",
                "command": "new_developer_command",
                "review": "trusted_review_completion",
                "recent": "review_or_historical_comment",
                "machine": "machine_projection_change",
                "initialization": "new_unlabeled_pr",
            }.get(source, source)
            pending_comment_id, command_wait = self._pending_command_wait(
                queued_repo, pr_number,
            )
            enqueued_mono = self._priority_pr_enqueued_at.get(item)
            command_schedule_wait = (
                max(0.0, self._monotonic() - enqueued_mono)
                if isinstance(enqueued_mono, (int, float)) else None
            )
            if over_budget_command:
                extra_command_items += 1
            logger.info(
                "watcher priority work started repo=%s pr=%s trigger=%s comment_id=%s command_wait_seconds=%s command_schedule_wait_seconds=%s",
                queued_repo, pr_number, trigger, pending_comment_id, command_wait,
                command_schedule_wait,
            )
            if self.config.auth_valid is not True:
                self._queue_priority_pr(item, source)
                cycle_ok = False
                break
            if (queued_repo not in self.config.active_repos
                    or queued_repo not in self.config.github_repos):
                if source == "review":
                    self._forget_review_pr(item)
                else:
                    self._priority_pr_set.discard(item)
                    self._priority_pr_enqueued_at.pop(item, None)
                    self._priority_pr_sources.pop(item, None)
                    self._clear_priority_baseline_retry(item)
                continue
            if not self._development_pr_allowed(queued_repo, pr_number):
                # A queued hint can outlive a scope change (or arrive from a
                # webhook); drop it before any GitHub read or write.
                self._forget_review_pr(item)
                self._priority_pr_set.discard(item)
                self._priority_pr_enqueued_at.pop(item, None)
                self._priority_pr_sources.pop(item, None)
                self._clear_priority_baseline_retry(item)
                continue
            source_attempted = (priority_attempted.setdefault(queued_repo, [])
                                if source == "webhook"
                                else recent_attempted.setdefault(queued_repo, []))
            if pr_number not in source_attempted:
                source_attempted.append(pr_number)
            if (source != "webhook"
                    and pr_number not in priority_attempted.setdefault(queued_repo, [])):
                priority_attempted.setdefault(queued_repo, []).append(pr_number)
            self._current_scan_stage = "priority_pr_validation"
            self._current_scan_repo = queued_repo
            self._current_scan_pr = pr_number
            try:
                current_pr = await self.proxy.get_pr(queued_repo, pr_number)
            except GitHubRateLimitError as exc:
                self._remember_priority_github_retry(item, exc.retry_after_seconds)
                if source == "review":
                    self._retry_review_pr(
                        item, "github_rate_limited",
                        retry_after=exc.retry_after_seconds,
                    )
                else:
                    self._retry_priority_item(item, source, "github_rate_limited")
                if source != "review":
                    self._fail_recent_commands_for_pr(
                        queued_repo, pr_number, "github_rate_limited",
                    )
                self._record_pr_attempt(queued_repo, pr_number, "github_rate_limited")
                self._scan_failure_reasons.append(
                    f"priority_read:{queued_repo}#{pr_number}:rate_limited",
                )
                if source != "review":
                    logger.warning(
                        "watcher rate limited before priority PR; retry_after=%.1f",
                        exc.retry_after_seconds,
                    )
                cycle_ok = False
                break
            except GitHubError as exc:
                if exc.status_code == 404:
                    if source == "review":
                        self._forget_review_pr(item)
                    else:
                        self._fail_recent_commands_for_pr(
                            queued_repo, pr_number, "pr_not_found", retryable=False,
                        )
                    if (source != "review"
                            or self._priority_pr_sources.get(item) == "review"):
                        while item in self._priority_pr_queue:
                            self._priority_pr_queue.remove(item)
                        self._priority_pr_set.discard(item)
                        self._priority_pr_enqueued_at.pop(item, None)
                        self._priority_pr_sources.pop(item, None)
                        self._clear_priority_baseline_retry(item)
                    logger.info(
                        "watcher priority candidate is not an open PR repo=%s number=%s source=%s",
                        queued_repo, pr_number, source,
                    )
                    continue
                if source == "review":
                    self._retry_review_pr(item, type(exc).__name__)
                else:
                    self._retry_priority_item(item, source, type(exc).__name__)
                    self._fail_recent_commands_for_pr(
                        queued_repo, pr_number, type(exc).__name__,
                    )
                self._record_pr_attempt(queued_repo, pr_number, type(exc).__name__)
                self._scan_failure_reasons.append(
                    f"priority_read:{queued_repo}#{pr_number}:http_{exc.status_code}",
                )
                if source != "review":
                    logger.warning(
                        "watcher priority PR read %s#%s failed: %s",
                        queued_repo, pr_number, type(exc).__name__,
                    )
                cycle_ok = False
                if self._github_backing_off():
                    break
                continue
            except Exception as exc:
                if source == "review":
                    self._retry_review_pr(item, type(exc).__name__)
                else:
                    self._retry_priority_item(item, source, type(exc).__name__)
                    self._fail_recent_commands_for_pr(
                        queued_repo, pr_number, type(exc).__name__,
                    )
                self._record_pr_attempt(queued_repo, pr_number, type(exc).__name__)
                self._scan_failure_reasons.append(
                    f"priority_read:{queued_repo}#{pr_number}:{type(exc).__name__}",
                )
                if source != "review":
                    logger.warning(
                        "watcher priority PR read %s#%s failed: %s",
                        queued_repo, pr_number, type(exc).__name__,
                    )
                cycle_ok = False
                if self._github_backing_off():
                    break
                continue
            draft_pr = (
                isinstance(current_pr, dict)
                and current_pr.get("state") == "open"
                and not current_pr.get("merged")
                and current_pr.get("draft") is True
            )
            draft_labels_valid = (
                self._pr_labels_are_valid(current_pr) if draft_pr else False
            )
            draft_has_status = bool(
                self._pr_status_labels(current_pr)
                if draft_pr and draft_labels_valid else set()
            )
            if source == "review" and draft_pr:
                self._forget_review_pr(item)
                continue
            if (draft_pr and draft_labels_valid and not draft_has_status
                    and self._draft_label_retry_ready(queued_repo, pr_number)):
                try:
                    self._record_draft_label_attempt(queued_repo, pr_number)
                    # The controller's draft-only path projects the trusted
                    # status label without creating or advancing lifecycle.
                    await self.controller.reconcile_pr(queued_repo, pr_number)
                    self._log_draft_label_retry_state(queued_repo, pr_number)
                except Exception as exc:
                    self._priority_pr_set.discard(item)
                    self._priority_pr_enqueued_at.pop(item, None)
                    self._priority_pr_sources.pop(item, None)
                    self._clear_priority_baseline_retry(item)
                    self._record_pr_attempt(queued_repo, pr_number, type(exc).__name__)
                    self._scan_failure_reasons.append(
                        f"draft_label:{queued_repo}#{pr_number}:{type(exc).__name__}",
                    )
                    cycle_ok = False
                    logger.warning(
                        "watcher draft status label projection %s#%s failed: %s",
                        queued_repo, pr_number, type(exc).__name__,
                    )
                    if self._github_backing_off():
                        break
                    continue
            elif draft_pr and draft_has_status:
                self._draft_label_retry_after.pop((queued_repo, pr_number), None)
                self._draft_label_attempts.pop((queued_repo, pr_number), None)
            if (not isinstance(current_pr, dict) or current_pr.get("state") != "open"
                    or current_pr.get("merged") or current_pr.get("draft")):
                terminal_status = self._terminal_pr_reason(current_pr)
                if (source != "review" and terminal_status
                        and not await self._handle_terminal_pr_commands(
                        queued_repo, pr_number, current_pr, terminal_status)):
                    self._retry_priority_item(item, source, "terminal_command_notice")
                    cycle_ok = False
                    self._scan_failure_reasons.append(
                        f"terminal_command_notice:{queued_repo}#{pr_number}:retry",
                    )
                    continue
                failure_reason = terminal_status or ("pr_is_draft" if draft_pr else "pr_not_open")
                if source == "review":
                    self._forget_review_pr(item)
                else:
                    for observed_repo, observed_pr, observed_comment_id in list(
                            self._recent_command_records):
                        if observed_repo == queued_repo and observed_pr == pr_number:
                            self._finish_recent_command(
                                queued_repo, pr_number, observed_comment_id,
                                failure_reason=failure_reason, retryable=False,
                            )
                    if pr_number in priority_attempted.get(queued_repo, []):
                        priority_attempted[queued_repo].remove(pr_number)
                    while item in self._priority_pr_queue:
                        self._priority_pr_queue.remove(item)
                    self._priority_pr_set.discard(item)
                    self._priority_pr_enqueued_at.pop(item, None)
                    self._priority_pr_sources.pop(item, None)
                    self._clear_priority_baseline_retry(item)
                    self._clear_priority_item_retry(item)
                if self._github_backing_off():
                    cycle_ok = False
                    break
                continue
            if item not in self._priority_pr_queue:
                self._priority_pr_set.discard(item)
                self._priority_pr_enqueued_at.pop(item, None)
                self._priority_pr_sources.pop(item, None)
            baseline_only = self._authorization_baseline_required(queued_repo, pr_number)
            attempt_started = self._monotonic()
            self._current_scan_stage = "priority_pr_processing"
            self._current_scan_repo = queued_repo
            self._current_scan_pr = pr_number
            try:
                succeeded = await self._process_scheduled_pr(
                    queued_repo, pr_number, priority_path=True,
                    priority_command=(
                        source == "command" or pending_comment_id is not None
                    ),
                    allow_reserved_progress=(source == "review"),
                )
                if succeeded == "yielded":
                    if source == "review":
                        self._queue_review_pr(item)
                    else:
                        self._queue_priority_pr(item, source)
                        if isinstance(enqueued_mono, (int, float)):
                            current_enqueued = self._priority_pr_enqueued_at.get(item)
                            self._priority_pr_enqueued_at[item] = min(
                                enqueued_mono,
                                current_enqueued if isinstance(current_enqueued, (int, float))
                                else enqueued_mono,
                            )
                    logger.info(
                        "watcher yielded priority work repo=%s pr=%s trigger=%s reason=new_developer_command command_wait_seconds=%s",
                        queued_repo, pr_number, trigger, command_wait,
                    )
                    continue
                if not succeeded:
                    if source == "review":
                        self._retry_review_pr(item, "baseline_incomplete")
                    else:
                        self._fail_recent_commands_for_pr(
                            queued_repo, pr_number, "baseline_incomplete",
                        )
                        self._retry_priority_baseline(item, source)
                    self._record_pr_attempt(
                        queued_repo, pr_number, "baseline_retry",
                        self._monotonic() - attempt_started,
                    )
                    self._scan_failure_reasons.append(
                        f"baseline:{queued_repo}#{pr_number}:incomplete",
                    )
                    logger.info(
                        "watcher priority work finished repo=%s pr=%s trigger=%s result=baseline_incomplete command_wait_seconds=%s",
                        queued_repo, pr_number, trigger, command_wait,
                    )
                    cycle_ok = False
                    continue
                if source == "review":
                    self._clear_review_retry(item)
                if pr_number not in priority_done[queued_repo]:
                    priority_done[queued_repo].append(pr_number)
                if source != "review":
                    self._clear_priority_baseline_retry(item)
                    self._clear_priority_item_retry(item)
                if (baseline_only
                        and pr_number in self._baseline_progress.get(queued_repo, set())):
                    if self._queue_priority_pr(item, "webhook"):
                        self._signal_wakeup()
                if queued_repo.endswith("phanthymotus-driver"):
                    self._last_driver_poll = datetime.now(timezone.utc).isoformat()
                self._record_pr_attempt(
                    queued_repo, pr_number, "review_completion_processed"
                    if source == "review" else "webhook_priority_processed",
                    self._monotonic() - attempt_started,
                )
                logger.info(
                    "watcher priority work finished repo=%s pr=%s trigger=%s result=%s command_wait_seconds=%s unit_duration_seconds=%.3f",
                    queued_repo, pr_number, trigger,
                    "processed",
                    command_wait,
                    max(0.0, self._monotonic() - attempt_started),
                )
            except GitHubRateLimitError as exc:
                self._remember_priority_github_retry(item, exc.retry_after_seconds)
                if source == "review":
                    self._retry_review_pr(
                        item, "github_rate_limited",
                        retry_after=exc.retry_after_seconds,
                    )
                else:
                    self._retry_priority_item(item, source, "github_rate_limited")
                if source != "review":
                    self._fail_recent_commands_for_pr(
                        queued_repo, pr_number, "github_rate_limited",
                    )
                self._record_pr_attempt(
                    queued_repo, pr_number, "github_rate_limited",
                    self._monotonic() - attempt_started,
                )
                self._scan_failure_reasons.append(
                    f"priority:{queued_repo}#{pr_number}:rate_limited",
                )
                if source != "review":
                    logger.warning(
                        "watcher rate limited during priority PR; retry_after=%.1f",
                        exc.retry_after_seconds,
                    )
                cycle_ok = False
                break
            except Exception as exc:
                if source == "review":
                    self._retry_review_pr(item, type(exc).__name__)
                else:
                    self._retry_priority_item(item, source, type(exc).__name__)
                    self._fail_recent_commands_for_pr(
                        queued_repo, pr_number, type(exc).__name__,
                    )
                self._record_pr_attempt(
                    queued_repo, pr_number, type(exc).__name__, self._monotonic() - attempt_started,
                )
                self._scan_failure_reasons.append(
                    f"priority:{queued_repo}#{pr_number}:{type(exc).__name__}",
                )
                if source != "review":
                    logger.warning(
                        "watcher priority PR %s#%s failed: %s",
                        queued_repo, pr_number, type(exc).__name__,
                    )
                cycle_ok = False
        return cycle_ok

    async def _poll_once(self) -> None:
        """Drain queued work, then run a bounded fair scan through the single writer."""
        def shutdown_requested() -> bool:
            return self._task is not None and not self._running

        self._prune_expired_priority_github_retries()
        if self.config.auth_valid is not True:
            self._invalidate_all_open_pr_listing_snapshots()
            return
        try:
            authorized_repos = self._authorized_watcher_repos()
        except (TypeError, ValueError, RuntimeError) as exc:
            self.config.auth_valid = False
            self._invalidate_all_open_pr_listing_snapshots()
            logger.warning(
                "watcher PR listing authorization snapshot invalid reason=%s",
                type(exc).__name__,
            )
            return
        self._sync_open_pr_listing_repos(authorized_repos)
        if shutdown_requested():
            return
        if not authorized_repos:
            return
        cycle_started = self._monotonic()
        self._current_scan_started = cycle_started
        self._current_scan_stage = "starting"
        self._current_scan_repo = None
        self._current_scan_pr = None
        self._scan_failure_reasons = []
        self._evidence_projection_priority_deferred_this_cycle = False
        repos = list(dict.fromkeys(authorized_repos))
        if repos:
            repo_start = self._repo_poll_cursor % len(repos)
            repos = repos[repo_start:] + repos[:repo_start]
        self._schedule_open_pr_listing_refreshes(authorized_repos)
        priority_done: dict[str, list[int]] = {repo: [] for repo in repos}
        priority_attempted: dict[str, list[int]] = {repo: [] for repo in repos}
        recent_attempted: dict[str, list[int]] = {repo: [] for repo in repos}
        cycle_ok = True
        ordinary_prs_skipped = 0
        normal_prs_processed: dict[str, int] = {repo: 0 for repo in repos}
        for repo in repos:
            self._queue_machine_projection_refreshes(repo, max_items=2)

        priority_generation_before_drain = self._priority_generation
        # Discovery is read-only and runs independently; this remains the
        # single serial worker for every Lifecycle or evidence write.
        self._current_scan_stage = "priority_queue"
        cycle_ok = await self._drain_priority_prs(
            priority_done, priority_attempted, recent_attempted,
            allowed_sources={
                "webhook", "command", "review", "recent", "machine",
                "initialization",
            },
            max_items=4,
        ) and cycle_ok
        if shutdown_requested():
            return
        # Ready-evidence hints are bounded and yield to priority work: they
        # only read persisted records and re-project when a link is missing.
        # At least one item is still attempted under a continuous priority
        # backlog so a ready attachment is never stranded indefinitely.
        # Evidence sync failures or rate limits must not taint cycle_ok or
        # block priority commands (/request_acceptance, approve, etc.).
        self._current_scan_stage = "evidence_sync"
        evidence_budget = 1 if self._priority_pr_queue else 2
        await self._drain_evidence_sync(max_items=evidence_budget)
        if shutdown_requested():
            return
        # An evidence unit may have yielded after a command arrived while it
        # was in flight. Give that command the writer before starting any
        # ordinary scan work in this cycle.
        if self._has_ready_developer_command():
            cycle_ok = await self._drain_priority_prs(
                priority_done, priority_attempted, recent_attempted,
                allowed_sources={"command", "webhook", "recent", "initialization"},
                max_items=1,
            ) and cycle_ok
        if shutdown_requested():
            return
        interrupted_for_new_priority = False
        ordinary_reserved_attempted = False

        def interrupt_ordinary_scan_for_new_priority() -> bool:
            nonlocal interrupted_for_new_priority
            if (self._priority_generation != priority_generation_before_drain
                    and (self._priority_pr_queue
                         or self._has_ready_review_pr()
                         or self._has_ready_machine_projection_refresh())):
                if not ordinary_reserved_attempted:
                    return False
                interrupted_for_new_priority = True
                self._signal_wakeup()
                command_item = next((item for item in self._priority_pr_queue
                                     if self._priority_pr_sources.get(item) == "command"
                                     and self._monotonic() >= self._priority_pr_retry_deadline(item)), None)
                if command_item is not None:
                    comment_id, wait_seconds = self._pending_command_wait(*command_item)
                    logger.info(
                        "watcher yielded ordinary scan reason=new_developer_command repo=%s pr=%s comment_id=%s command_wait_seconds=%s",
                        command_item[0], command_item[1], comment_id, wait_seconds,
                    )
                return True
            return False

        if self._priority_pr_queue:
            # Keep one ordinary slot even under a continuous priority backlog.
            normal_pr_budget = 1
        else:
            # Bound normal work for the whole cycle, then distribute it over
            # the rotated repository order. A large first repo must not consume
            # every slot and starve later repositories.
            normal_pr_budget = 8
        normal_budget_by_repo = {repo: 0 for repo in repos}
        if repos and normal_pr_budget:
            per_repo, remainder = divmod(normal_pr_budget, len(repos))
            for index, repo in enumerate(repos):
                normal_budget_by_repo[repo] = per_repo + (1 if index < remainder else 0)
        if self.config.auth_valid is not True:
            cycle_ok = False
            self._scan_failure_reasons.append("authorization_gate_closed")
        ordinary_partial_yielded = False

        # Full PR listings refresh independently in read-only tasks. The
        # writer only consumes a complete, recent snapshot and never waits for
        # an in-flight repository query.
        if self._github_backing_off():
            cycle_ok = False
            self._scan_failure_reasons.append("authenticated_github_backoff")
        else:
            for repo in repos:
                if shutdown_requested():
                    return
                if interrupt_ordinary_scan_for_new_priority():
                    break
                if not self._open_pr_listing_repo_is_authorized(repo):
                    continue
                snapshot = self._usable_open_pr_snapshot(repo)
                if snapshot is None:
                    cycle_ok = False
                    self._scan_failure_reasons.append(
                        f"list_prs:{repo}:snapshot_unavailable",
                    )
                    continue
                repo_normal_budget = normal_budget_by_repo.get(repo, 0)
                authorization_generation = self._repo_baseline_cutoff_utc.get(repo)
                self._current_scan_stage = "scanning_open_pr_snapshot"
                self._current_scan_repo = repo
                prs = snapshot.get("prs")
                if not isinstance(prs, list):
                    cycle_ok = False
                    self._scan_failure_reasons.append(
                        f"list_prs:{repo}:snapshot_malformed",
                    )
                    continue

                valid_prs = []
                for pr in prs:
                    if not isinstance(pr, dict):
                        continue
                    try:
                        number = int(pr.get("number") or 0)
                    except (TypeError, ValueError):
                        continue
                    if (number > 0 and pr.get("state", "open") == "open"
                            and not pr.get("merged")
                            and self._development_pr_allowed(repo, number)):
                        valid_prs.append((number, pr))
                valid_prs.sort(key=lambda item: item[0])
                open_numbers = [number for number, _ in valid_prs]
                pr_by_number = {number: pr for number, pr in valid_prs}
                self._observe_machine_projection_change(repo, valid_prs)
                if (repo_normal_budget <= 0 and normal_pr_budget == 1
                        and not any(normal_prs_processed.values())):
                    # The reserved ordinary slot belongs to the cycle, not to
                    # whichever repository happened to receive the first
                    # quota share. If that repo has no eligible PR, let the
                    # next rotated repo use the same single bounded slot.
                    repo_normal_budget = 1
                if repo_normal_budget <= 0:
                    continue
                # Restart recovery: seed a bounded set of recent open PRs so a
                # ready attachment persisted before the restart is reconciled
                # without waiting for a new commit or a manual status request.
                self._seed_evidence_sync_for_repo(repo, valid_prs)
                baseline_numbers = [
                    number for number, pr in valid_prs if pr.get("draft") is not True
                ]
                ordinary_scan_ready = {
                    number: self._ordinary_pr_scan_retry_ready(repo, pr)
                    for number, pr in valid_prs
                }
                active_pr_numbers = []
                unlabeled_pr_numbers = []
                new_initialization_prs = []
                draft_missing_label_numbers = []
                for number, pr in valid_prs:
                    labels_valid = self._pr_labels_are_valid(pr)
                    if not labels_valid:
                        continue
                    status_labels = self._pr_status_labels(pr)
                    if pr.get("draft") is True:
                        draft_key = (repo, number)
                        if status_labels:
                            self._draft_label_retry_after.pop(draft_key, None)
                            self._draft_label_attempts.pop(draft_key, None)
                        elif (ordinary_scan_ready.get(number, True)
                              and self._draft_label_retry_ready(repo, number)):
                            draft_missing_label_numbers.append(number)
                        continue
                    self._draft_label_retry_after.pop((repo, number), None)
                    self._draft_label_attempts.pop((repo, number), None)
                    if not status_labels:
                        unlabeled_pr_numbers.append(number)
                        if (ordinary_scan_ready.get(number, True)
                                and self._new_pr_initialization_retry_ready(repo, pr)):
                            new_initialization_prs.append(number)
                        continue
                    self._clear_new_pr_initialization_retry(repo, number)
                    terminal_runtime_due = self._terminal_runtime_scan_due(
                        repo, number, pr, status_labels,
                    )
                    if (ordinary_scan_ready.get(number, True)
                            and (status_labels.intersection(ACTIVE_PROJECTION_STATUS_LABELS)
                                 or terminal_runtime_due)):
                        active_pr_numbers.append(number)
                new_initialization_prs.sort(
                    key=lambda number: (
                        self._parse_comment_time(
                            pr_by_number[number].get("created_at"),
                        ).timestamp()
                        if self._parse_comment_time(
                            pr_by_number[number].get("created_at"),
                        ) is not None else float("-inf"),
                        number,
                    ),
                    reverse=True,
                )
                baseline_all = repo in self._pending_baseline_repos
                selected = list(priority_attempted.get(repo, []))
                priority_count = len(selected)
                remaining_normal = max(
                    0, repo_normal_budget - normal_prs_processed.get(repo, 0),
                )
                pr_work_budget = priority_count + remaining_normal
                fast_lane_size = 6
                selected_set = set(selected)
                selected_set.update(
                    queued_number for queued_repo, queued_number in self._priority_pr_queue
                    if queued_repo == repo
                )
                reserve_ordinary = 0 if remaining_normal == 1 else min(1, remaining_normal)
                active_selected = 0
                initialization_selected = 0
                draft_selected = 0
                skipped_numbers: set[int] = set()
                scan_start = self._pr_scan_cursor.get(repo, 0) % len(open_numbers) if open_numbers else 0
                ordinary = open_numbers[scan_start:] + open_numbers[:scan_start]
                cursor_after = {}
                lane_cursor_after: dict[int, tuple[dict[str, int], int]] = {}

                def select_rotating_lane(
                    candidates: list[int], cursor: dict[str, int],
                ) -> bool:
                    tentative_cursor = {repo: cursor.get(repo, 0)}
                    number = self._next_rotating_pr(
                        repo, candidates, tentative_cursor, selected_set,
                    )
                    if number is None:
                        return False
                    selected.append(number)
                    selected_set.add(number)
                    lane_cursor_after[number] = (
                        cursor, tentative_cursor.get(repo, cursor.get(repo, 0)),
                    )
                    return True

                lane_candidates = (
                    (0, active_pr_numbers, self._active_pr_cursor),
                    (1, new_initialization_prs, None),
                    (2, draft_missing_label_numbers, self._draft_pr_cursor),
                    (3, None, None),
                )
                lane_start = self._normal_pr_lane_cursor.get(repo, 0) % 4
                special_budget = (
                    1 if remaining_normal == 1
                    else max(0, remaining_normal - reserve_ordinary)
                )
                selected_special = 0
                for offset in range(4):
                    if selected_special >= special_budget:
                        break
                    lane, candidates, cursor = lane_candidates[(lane_start + offset) % 4]
                    if lane == 3:
                        number = None
                        for index, candidate in enumerate(ordinary):
                            if (candidate in selected_set or candidate in unlabeled_pr_numbers
                                    or candidate in active_pr_numbers
                                    or pr_by_number[candidate].get("draft") is True
                                    or not ordinary_scan_ready.get(candidate, True)):
                                continue
                            if self._ordinary_pr_cache_fresh(
                                    repo, candidate, pr_by_number[candidate], force=baseline_all):
                                skipped_numbers.add(candidate)
                                continue
                            number = candidate
                            cursor_after[number] = (scan_start + index + 1) % len(open_numbers)
                            break
                        if number is None:
                            continue
                        selected.append(number)
                        selected_set.add(number)
                    if lane == 3:
                        pass
                    elif lane == 1:
                        number = next((candidate for candidate in candidates
                                       if candidate not in selected_set), None)
                        if number is None:
                            continue
                        selected.append(number)
                        selected_set.add(number)
                        initialization_selected += 1
                    elif select_rotating_lane(candidates, cursor):
                        if lane == 0:
                            active_selected += 1
                        else:
                            draft_selected += 1
                    else:
                        if lane != 3:
                            continue
                    selected_special += 1
                    self._normal_pr_lane_cursor[repo] = ((lane + 1) % 4)
                # Rotate the fallback lane across ALL eligible open PRs, not a
                # recency-capped subset. A fixed top-N window re-selects the
                # same newest PRs every cycle and starves high-numbered PRs once
                # they fall outside it. Sweeping the whole pool keeps each cycle
                # bounded by ``recent_budget`` while guaranteeing every PR is
                # eventually visited. The cursor advances past the entries this
                # cycle actually examined, so nothing is skipped.
                recent_pool = sorted(
                    [(number, pr) for number, pr in valid_prs
                     if pr.get("draft") is not True
                     and number not in active_pr_numbers
                     and number not in unlabeled_pr_numbers],
                    # Newest first; equal timestamps fall back to ascending
                    # number so the rotation is deterministic.
                    key=lambda item: (str(item[1].get("updated_at") or ""), -item[0]),
                    reverse=True,
                )
                recent_budget = min(
                    fast_lane_size,
                    max(0, remaining_normal - reserve_ordinary
                        - active_selected - initialization_selected - draft_selected),
                )
                if recent_pool and recent_budget > 0:
                    recent_start = self._recent_pr_cursor.get(repo, 0) % len(recent_pool)
                    recent_order = recent_pool[recent_start:] + recent_pool[:recent_start]
                    recent_examined = 0
                    recent_cursor_after = {}
                    recent_selected = False
                    for number, pr in recent_order:
                        if len(selected) >= pr_work_budget or recent_budget <= 0:
                            break
                        if (number in selected_set
                                or not ordinary_scan_ready.get(number, True)):
                            continue
                        recent_examined += 1
                        if self._ordinary_pr_cache_fresh(repo, number, pr, force=baseline_all):
                            skipped_numbers.add(number)
                            continue
                        selected.append(number)
                        selected_set.add(number)
                        recent_budget -= 1
                        recent_cursor_after[number] = (
                            recent_start + recent_examined
                        ) % len(recent_pool)
                        recent_selected = True
                    if recent_examined and not recent_selected:
                        self._recent_pr_cursor[repo] = (
                            recent_start + recent_examined
                        ) % len(recent_pool)
                else:
                    recent_cursor_after = {}

                def advance_pr_cursors(pr_number: int) -> None:
                    if pr_number in cursor_after:
                        self._pr_scan_cursor[repo] = cursor_after[pr_number]
                    if pr_number in recent_cursor_after:
                        self._recent_pr_cursor[repo] = recent_cursor_after[pr_number]
                    lane_advance = lane_cursor_after.get(pr_number)
                    if lane_advance is not None:
                        cursor, next_index = lane_advance
                        cursor[repo] = next_index

                already_selected_normal = max(0, len(selected) - priority_count)
                ordinary_slots = max(0, remaining_normal - already_selected_normal)
                ordinary_cursor_after = scan_start
                scanned = 0
                if ordinary_slots:
                    for number in ordinary:
                        scanned += 1
                        ordinary_cursor_after = (scan_start + scanned) % len(open_numbers)
                        if number in selected_set or number in skipped_numbers:
                            continue
                        if (pr_by_number[number].get("draft") is True
                                or number in active_pr_numbers
                                or number in unlabeled_pr_numbers
                                or not ordinary_scan_ready.get(number, True)):
                            continue
                        if self._ordinary_pr_cache_fresh(
                                repo, number, pr_by_number[number], force=baseline_all):
                            skipped_numbers.add(number)
                            continue
                        selected.append(number)
                        selected_set.add(number)
                        cursor_after[number] = ordinary_cursor_after
                        if len(cursor_after) >= ordinary_slots:
                            break
                ordinary_prs_skipped += len(skipped_numbers)

                processed = []
                for number in selected[:pr_work_budget]:
                    if shutdown_requested():
                        break
                    snapshot_completed = snapshot.get("completed_monotonic")
                    snapshot_age = (
                        self._monotonic() - snapshot_completed
                        if isinstance(snapshot_completed, (int, float)) else float("inf")
                    )
                    current_snapshot = self._usable_open_pr_snapshot(repo)
                    if ((snapshot_age < 0.0
                         or snapshot_age > OPEN_PR_SNAPSHOT_MAX_AGE_SECONDS)
                            and current_snapshot is None):
                        cycle_ok = False
                        self._scan_failure_reasons.append(
                            f"list_prs:{repo}:snapshot_expired",
                        )
                        break
                    if (not self._open_pr_listing_repo_is_authorized(repo)
                            or self._repo_baseline_cutoff_utc.get(repo)
                            != authorization_generation):
                        cycle_ok = False
                        self._scan_failure_reasons.append(
                            f"authorization:{repo}:generation_changed",
                        )
                        break
                    if number in priority_attempted.get(repo, []):
                        if number in priority_done.get(repo, []):
                            processed.append(number)
                        continue
                    if interrupt_ordinary_scan_for_new_priority():
                        break
                    if not self._open_pr_listing_repo_is_authorized(repo):
                        cycle_ok = False
                        self._scan_failure_reasons.append(
                            f"authorization:{repo}:invalid_before_pr_read",
                        )
                        break
                    selected_pr = pr_by_number[number]
                    is_initialization = number in new_initialization_prs
                    processing_trigger = (
                        "new_unlabeled_pr_initialization"
                        if is_initialization else "ordinary_scan"
                    )
                    pending_comment_id, command_wait = self._pending_command_wait(
                        repo, number,
                    )
                    try:
                        current_pr = await self.proxy.get_pr(repo, number)
                    except GitHubError as exc:
                        if exc.status_code == 404:
                            processed.append(number)
                            self._clear_new_pr_initialization_retry(repo, number)
                            self._clear_ordinary_pr_scan_retry(repo, number)
                            self._fail_recent_commands_for_pr(
                                repo, number, "pr_not_found", retryable=False,
                            )
                            advance_pr_cursors(number)
                            logger.info(
                                "watcher ordinary PR skipped repo=%s pr=%s trigger=%s result=pr_invalid comment_id=%s command_wait_seconds=%s",
                                repo, number, processing_trigger,
                                pending_comment_id, command_wait,
                            )
                            continue
                        self._scan_failure_reasons.append(
                            f"pr_read:{repo}#{number}:http_{exc.status_code}",
                        )
                        if is_initialization:
                            self._retry_new_pr_initialization(
                                repo, number, selected_pr,
                                f"http_{exc.status_code}",
                            )
                        self._defer_ordinary_pr_scan(
                            repo, number, selected_pr, f"http_{exc.status_code}",
                            minimum_delay=(exc.retry_after_seconds
                                           if isinstance(exc, GitHubRateLimitError)
                                           else 0.0),
                        )
                        logger.warning(
                            "watcher ordinary PR revalidation failed repo=%s pr=%s trigger=%s result=retry reason=http_%s comment_id=%s command_wait_seconds=%s",
                            repo, number, processing_trigger, exc.status_code,
                            pending_comment_id, command_wait,
                        )
                        cycle_ok = False
                        if self._github_backing_off():
                            break
                        continue
                    except Exception as exc:
                        self._scan_failure_reasons.append(
                            f"pr_read:{repo}#{number}:{type(exc).__name__}",
                        )
                        if is_initialization:
                            self._retry_new_pr_initialization(
                                repo, number, selected_pr, type(exc).__name__,
                            )
                        self._defer_ordinary_pr_scan(
                            repo, number, selected_pr, type(exc).__name__,
                        )
                        logger.warning(
                            "watcher ordinary PR revalidation failed repo=%s pr=%s trigger=%s result=retry reason=%s comment_id=%s command_wait_seconds=%s",
                            repo, number, processing_trigger, type(exc).__name__,
                            pending_comment_id, command_wait,
                        )
                        cycle_ok = False
                        if self._github_backing_off():
                            break
                        continue
                    if interrupt_ordinary_scan_for_new_priority():
                        # No command/lifecycle work for this PR has started;
                        # leave its scan cursor untouched and resume after the
                        # queued developer command is serviced.
                        break
                    if (not self._open_pr_listing_repo_is_authorized(repo)
                            or self._repo_baseline_cutoff_utc.get(repo)
                            != authorization_generation):
                        cycle_ok = False
                        self._scan_failure_reasons.append(
                            f"authorization:{repo}:generation_changed_before_pr_processing",
                        )
                        break
                    if (not isinstance(current_pr, dict)
                            or type(current_pr.get("number")) is not int
                            or current_pr.get("number") != number
                            or current_pr.get("state") != "open"
                            or current_pr.get("merged")):
                        processed.append(number)
                        self._clear_new_pr_initialization_retry(repo, number)
                        self._clear_ordinary_pr_scan_retry(repo, number)
                        self._fail_recent_commands_for_pr(
                            repo, number, "pr_not_open", retryable=False,
                        )
                        advance_pr_cursors(number)
                        logger.info(
                            "watcher ordinary PR skipped repo=%s pr=%s trigger=%s result=pr_invalid comment_id=%s command_wait_seconds=%s",
                            repo, number, processing_trigger,
                            pending_comment_id, command_wait,
                        )
                        continue
                    selected_head = (
                        selected_pr.get("head", {}).get("sha")
                        if isinstance(selected_pr.get("head"), dict) else None
                    )
                    current_head = (
                        current_pr.get("head", {}).get("sha")
                        if isinstance(current_pr.get("head"), dict) else None
                    )
                    if (isinstance(selected_head, str) and selected_head
                            and isinstance(current_head, str) and current_head
                            and selected_head != current_head):
                        self._scan_failure_reasons.append(
                            f"pr_snapshot:{repo}#{number}:head_changed",
                        )
                        self._defer_ordinary_pr_scan(
                            repo, number, selected_pr, "head_changed",
                        )
                        logger.info(
                            "watcher ordinary PR deferred repo=%s pr=%s trigger=%s result=snapshot_expired comment_id=%s command_wait_seconds=%s",
                            repo, number, processing_trigger,
                            pending_comment_id, command_wait,
                        )
                        continue
                    normal_prs_processed[repo] = normal_prs_processed.get(repo, 0) + 1
                    attempt_started = self._monotonic()
                    self._current_scan_stage = "ordinary_pr_processing"
                    self._current_scan_repo = repo
                    self._current_scan_pr = number
                    initialization_retry_scheduled = False
                    initialization_snapshot_pr = current_pr
                    try:
                        if current_pr.get("draft") is True:
                            # Drafts share the single serial scan, but never
                            # enter baseline dispatch, reconciliation of review
                            # evidence, or command handling. Only the trusted
                            # status-label projection runs.
                            self._record_draft_label_attempt(repo, number)
                            await self.controller.reconcile_pr(repo, number)
                            self._log_draft_label_retry_state(repo, number)
                            ordinary_reserved_attempted = True
                            self._fail_recent_commands_for_pr(
                                repo, number, "pr_is_draft", retryable=False,
                            )
                            processed.append(number)
                            if is_initialization:
                                self._clear_new_pr_initialization_retry(repo, number)
                            self._record_pr_attempt(
                                repo, number, "draft_status_projected",
                                self._monotonic() - attempt_started,
                            )
                            self._clear_ordinary_pr_scan_retry(repo, number)
                            logger.info(
                                "watcher ordinary PR finished repo=%s pr=%s trigger=draft_status_projection result=processed comment_id=%s command_wait_seconds=%s",
                                repo, number, pending_comment_id, command_wait,
                            )
                            advance_pr_cursors(number)
                            if self._github_backing_off():
                                cycle_ok = False
                                break
                            if interrupt_ordinary_scan_for_new_priority():
                                break
                            continue
                        if (self.config.auth_valid is not True
                                or repo not in self.config.active_repos
                                or repo not in self.config.github_repos
                                or self._repo_baseline_cutoff_utc.get(repo)
                                != authorization_generation):
                            cycle_ok = False
                            self._scan_failure_reasons.append(
                                f"authorization:{repo}:changed_before_pr_processing",
                            )
                            break
                        allow_reserved_progress = (
                            not ordinary_reserved_attempted
                        )
                        ordinary_reserved_attempted = True
                        succeeded = await self._process_scheduled_pr(
                            repo, number,
                            allow_reserved_progress=allow_reserved_progress,
                        )
                        if succeeded == "yielded":
                            self._record_pr_attempt(
                                repo, number, "ordinary_comment_yield",
                                self._monotonic() - attempt_started,
                            )
                            self._scan_failure_reasons.append(
                                f"ordinary_pr:{repo}#{number}:comment_scan_yielded",
                            )
                            cycle_ok = False
                            ordinary_partial_yielded = True
                            logger.info(
                                "watcher ordinary PR partially processed repo=%s pr=%s trigger=%s result=yielded_after_comment comment_id=%s command_wait_seconds=%s",
                                repo, number, processing_trigger,
                                pending_comment_id, command_wait,
                            )
                            break
                        if succeeded and is_initialization:
                            projected_pr = await self.proxy.get_pr(repo, number)
                            if isinstance(projected_pr, dict):
                                initialization_snapshot_pr = projected_pr
                            if (not isinstance(projected_pr, dict)
                                    or projected_pr.get("state") != "open"
                                    or projected_pr.get("merged")
                                    or projected_pr.get("draft")
                                    or not self._pr_status_labels(projected_pr)):
                                succeeded = False
                                self._retry_new_pr_initialization(
                                    repo, number, initialization_snapshot_pr,
                                    "status_label_not_projected",
                                )
                                initialization_retry_scheduled = True
                        self._record_pr_attempt(
                            repo, number,
                            "fallback_processed" if succeeded else "baseline_retry",
                            self._monotonic() - attempt_started,
                        )
                        if not succeeded:
                            if is_initialization and not initialization_retry_scheduled:
                                self._retry_new_pr_initialization(
                                    repo, number, initialization_snapshot_pr,
                                    "baseline_incomplete",
                                )
                            cycle_ok = False
                            self._scan_failure_reasons.append(
                                f"baseline:{repo}#{number}:incomplete",
                            )
                            self._defer_ordinary_pr_scan(
                                repo, number, initialization_snapshot_pr,
                                "baseline_incomplete",
                            )
                            logger.info(
                                "watcher ordinary PR finished repo=%s pr=%s trigger=%s result=retry comment_id=%s command_wait_seconds=%s",
                                repo, number, processing_trigger,
                                pending_comment_id, command_wait,
                            )
                            if self._github_backing_off():
                                break
                            continue
                        processed.append(number)
                        self._clear_ordinary_pr_scan_retry(repo, number)
                        if is_initialization:
                            self._clear_new_pr_initialization_retry(repo, number)
                        advance_pr_cursors(number)
                        logger.info(
                            "watcher ordinary PR finished repo=%s pr=%s trigger=%s result=processed comment_id=%s command_wait_seconds=%s",
                            repo, number, processing_trigger,
                            pending_comment_id, command_wait,
                        )
                    except GitHubRateLimitError as exc:
                        self._remember_priority_github_retry(
                            (repo, number), exc.retry_after_seconds,
                        )
                        if is_initialization:
                            self._retry_new_pr_initialization(
                                repo, number, initialization_snapshot_pr,
                                "github_rate_limited",
                            )
                        self._defer_ordinary_pr_scan(
                            repo, number, initialization_snapshot_pr,
                            "github_rate_limited",
                            minimum_delay=exc.retry_after_seconds,
                        )
                        logger.warning("watcher rate limited processing %s#%s; retry_after=%.1f", repo, number, exc.retry_after_seconds)
                        cycle_ok = False
                        self._scan_failure_reasons.append(
                            f"process:{repo}#{number}:rate_limited",
                        )
                        if self._github_backing_off():
                            break
                        continue
                    except Exception as exc:
                        if is_initialization:
                            self._retry_new_pr_initialization(
                                repo, number, initialization_snapshot_pr,
                                type(exc).__name__,
                            )
                        self._defer_ordinary_pr_scan(
                            repo, number, initialization_snapshot_pr,
                            type(exc).__name__,
                        )
                        self._record_pr_attempt(
                            repo, number, type(exc).__name__, self._monotonic() - attempt_started,
                        )
                        logger.warning("watcher process %s#%s failed: %s", repo, number, type(exc).__name__)
                        cycle_ok = False
                        self._scan_failure_reasons.append(
                            f"process:{repo}#{number}:{type(exc).__name__}",
                        )
                        if self._github_backing_off():
                            break
                        continue
                    if self._github_backing_off():
                        cycle_ok = False
                        break
                    if interrupt_ordinary_scan_for_new_priority():
                        break

                snapshot_still_current = (
                    self._open_pr_listing_repo_is_authorized(repo)
                    and self._repo_baseline_cutoff_utc.get(repo)
                    == authorization_generation
                    and self._usable_open_pr_snapshot(repo) is not None
                )
                if baseline_all and snapshot_still_current:
                    progress = self._baseline_progress.setdefault(repo, set())
                    if all(number in progress for number in baseline_numbers):
                        self._pending_baseline_repos.discard(repo)
                elif baseline_all:
                    cycle_ok = False
                    self._scan_failure_reasons.append(
                        f"baseline:{repo}:snapshot_or_authorization_expired",
                    )
                remaining = (
                    sum(number not in self._baseline_progress.get(repo, set()) for number in baseline_numbers)
                    if repo in self._pending_baseline_repos else 0
                )
                self._repo_backlog[repo] = {
                    "open_prs": len(open_numbers), "remaining_baselines": remaining,
                    "ordinary_prs_skipped": len(skipped_numbers),
                    "queued_prs": sum(1 for queued_repo, _ in self._priority_pr_queue if queued_repo == repo),
                    "oldest_queued_age_seconds": round(max((
                        self._monotonic() - self._priority_pr_enqueued_at.get((queued_repo, number), self._monotonic())
                        for queued_repo, number in self._priority_pr_queue if queued_repo == repo
                    ), default=0.0), 1),
                }
                if repo.endswith("phanthymotus-driver"):
                    self._last_driver_poll = datetime.now(timezone.utc).isoformat()
                logger.info(
                    "watcher poll %s selected_prs=%s priority_prs=%s processed_prs=%s ordinary_prs_skipped=%s remaining_baselines=%s scan_cursor=%s",
                    repo, selected[:pr_work_budget], priority_attempted.get(repo, []), processed,
                    len(skipped_numbers),
                    remaining, self._pr_scan_cursor.get(repo, 0),
                )
                if interrupted_for_new_priority or ordinary_partial_yielded:
                    break
                if shutdown_requested():
                    return
        for repo in repos:
            if self._usable_open_pr_snapshot(repo) is None:
                cycle_ok = False
                reason = f"list_prs:{repo}:snapshot_unavailable"
                if reason not in self._scan_failure_reasons:
                    self._scan_failure_reasons.append(reason)
        if repos:
            self._repo_poll_cursor = (repo_start + 1) % len(repos)
        self._last_ordinary_pr_skips = ordinary_prs_skipped
        completed_at = datetime.now(timezone.utc).isoformat()
        cycle_duration = max(0.0, self._monotonic() - cycle_started)
        self._last_completed_scan_at = completed_at
        self._last_scan_duration = round(cycle_duration, 1)
        self._last_scan_failure_reasons = self._scan_failure_reasons[:10]
        self._last_scan_slow_reason = None
        if cycle_ok:
            self._last_successful_cycle = completed_at
        self._cycle_durations.append(cycle_duration)
        if cycle_duration > 60.0:
            reason = (self._scan_failure_reasons[-1] if self._scan_failure_reasons
                      else f"slow_stage:{self._current_scan_stage or 'unknown'}")
            self._last_scan_slow_reason = reason
            logger.warning(
                "watcher scan exceeded 60 seconds duration_seconds=%.1f stage=%s repo=%s pr=%s queued_age_seconds=%.1f reason=%s",
                cycle_duration, self._current_scan_stage, self._current_scan_repo,
                self._current_scan_pr,
                max((self._monotonic() - self._priority_pr_enqueued_at.get(item, self._monotonic())
                     for item in self._priority_pr_queue), default=0.0),
                reason,
            )
        self._current_scan_started = None
        self._current_scan_stage = None
        self._current_scan_repo = None
        self._current_scan_pr = None
        ready_shared_priority = any(
            self._open_pr_listing_repo_is_authorized(repo)
            and self._monotonic() >= self._priority_pr_retry_deadline(
                (repo, pr_number),
            )
            and (self._priority_pr_sources.get((repo, pr_number)) != "machine"
                 or self._monotonic() >= self._machine_refresh_retry_after.get(
                     (repo, pr_number), 0.0,
                 ))
            and pr_number not in priority_attempted.get(repo, [])
            for repo, pr_number in self._priority_pr_queue
        )
        ready_review = self._has_ready_review_pr() or any(
            self._priority_pr_sources.get(item) == "review"
            and self._open_pr_listing_repo_is_authorized(item[0])
            and item[1] not in priority_attempted.get(item[0], [])
            and self._monotonic() >= self._priority_pr_retry_deadline(item)
            for item in self._priority_pr_queue
        )
        ready_machine = self._has_ready_machine_projection_refresh()
        if (self.config.auth_valid is True and not self._github_backing_off()
                and (ready_shared_priority or ready_review or ready_machine)):
            self._signal_wakeup()
        metrics = self.diagnostics()
        logger.info(
            "watcher metrics last_successful_cycle=%s last_completed_scan_at=%s scan_seconds=%s scan_failures=%s recent_discovery_at=%s last_driver_poll=%s backlog=%s queued=%s oldest_queued_age_seconds=%s cycle_seconds=%s cycle_avg_seconds=%s cycle_p95_seconds=%s pr_avg_seconds=%s pr_p95_seconds=%s pr442_last_attempt=%s github_api=%s webhook_enabled=%s",
            metrics["last_successful_cycle"], metrics["last_completed_scan_at"],
            metrics["last_scan_duration_seconds"], metrics["last_scan_failure_reasons"],
            metrics["last_recent_command_discovery_at"], metrics["last_driver_poll"],
            metrics["per_repo_backlog"], metrics["priority_queue_length"],
            metrics["oldest_queued_age_seconds"], metrics["cycle_duration_seconds"],
            metrics["cycle_duration_average_seconds"], metrics["cycle_duration_p95_seconds"],
            metrics["pr_duration_average_seconds"], metrics["pr_duration_p95_seconds"],
            metrics["pr_442_last_attempt"],
            metrics["github_api"], metrics["webhook_enabled"],
        )

    async def _baseline_pr(
        self, repo: str, pr_number: int, *,
        yield_to_other_commands: bool = True,
    ) -> bool | str:
        """Baseline old commands without replaying historical business commands.

        Used on first observation AND when a repo is newly (re)activated by an
        authorization refresh or a Ready-for-Review event. Advance only
        through comments at or before the effective cutoff; later comments
        remain eligible for subsequent cycles after the cursor is persisted.

        For PRs that already have a baselined cursor (existing lifecycle state
        from a previous authorized period), preserve that cursor as a lower
        bound while advancing through eligible comments.
        """
        from .evidence_models import EvidenceError, round_id_for_state

        key = (repo, pr_number)
        def other_command_waiting() -> bool:
            return (yield_to_other_commands
                    and self._developer_command_waiting_for_other_pr(repo, pr_number))

        authorization_cutoff = self._repo_baseline_cutoff_utc.get(repo)
        ready_cutoff = self._ready_for_review_at.get(key)
        if (authorization_cutoff is not None
                and (not isinstance(authorization_cutoff, datetime)
                     or authorization_cutoff.tzinfo is None
                     or authorization_cutoff.utcoffset() is None)):
            logger.warning("watcher baseline authorization cutoff invalid %s#%s", repo, pr_number)
            return False
        if repo in self._pending_baseline_repos and authorization_cutoff is None:
            logger.warning("watcher baseline authorization cutoff missing %s#%s", repo, pr_number)
            return False
        if (ready_cutoff is not None
                and (not isinstance(ready_cutoff, datetime)
                     or ready_cutoff.tzinfo is None or ready_cutoff.utcoffset() is None)):
            logger.warning("watcher ready baseline cutoff invalid %s#%s", repo, pr_number)
            return False
        cutoffs = [cutoff.astimezone(timezone.utc)
                   for cutoff in (authorization_cutoff, ready_cutoff)
                   if isinstance(cutoff, datetime)]
        effective_cutoff = max(cutoffs) if cutoffs else None

        def baseline_boundary_current() -> bool:
            if (not self.config.auth_valid or repo not in self.config.active_repos
                    or repo not in self.config.github_repos
                    or self._repo_baseline_cutoff_utc.get(repo) != authorization_cutoff):
                return False
            current_ready_cutoff = self._ready_for_review_at.get(key)
            if current_ready_cutoff is None:
                return True
            if (not isinstance(current_ready_cutoff, datetime)
                    or current_ready_cutoff.tzinfo is None
                    or current_ready_cutoff.utcoffset() is None):
                return False
            return (effective_cutoff is not None
                    and current_ready_cutoff <= effective_cutoff)

        try:
            initial_state = await self.proxy.read_hidden_state(repo, pr_number)
        except Exception as exc:
            logger.warning(
                "watcher baseline state read failed %s#%s error=%s",
                repo, pr_number, type(exc).__name__,
            )
            return False
        if other_command_waiting():
            return "yielded"
        expected_state = initial_state

        baseline_id = 0
        post_cursor_reconcile = False
        if _needs_initial_comment_baseline(initial_state):
            # --- First-observation / baseline-incomplete path ---
            try:
                pr_info = await self.proxy.get_pr(repo, pr_number)
            except Exception as exc:
                logger.warning(
                    "watcher baseline PR read failed %s#%s error=%s",
                    repo, pr_number, type(exc).__name__,
                )
                return False
            if other_command_waiting():
                return "yielded"
            if (not pr_info or pr_info.get("state") != "open"
                    or pr_info.get("merged") or pr_info.get("draft")):
                if initial_state is None:
                    await self.controller.reconcile_pr(
                        repo, pr_number, defer_machine_projection=True,
                    )
                return False

            # BEFORE reconcile: snapshot current comments.
            try:
                comments_before = await self.proxy.get_issue_comments(repo, pr_number)
            except Exception as e:
                logger.warning(
                    "watcher baseline snapshot-before %s#%s: %s \u2014 fail closed",
                    repo, pr_number, e,
                )
                return False
            if other_command_waiting():
                return "yielded"
            if (not isinstance(comments_before, list)
                    or any(not isinstance(comment, dict) for comment in comments_before)):
                return False

            max_cid_before = 0
            for c in comments_before:
                cid = c.get("id")
                if isinstance(cid, int) and not isinstance(cid, bool) and cid > max_cid_before:
                    max_cid_before = cid

            # Reconcile (may create lifecycle hidden state).
            try:
                await self.controller.reconcile_pr(
                    repo, pr_number, defer_machine_projection=True,
                )
            except Exception as e:
                logger.warning(
                    "watcher reconcile %s#%s: %s \u2014 skip baseline this cycle",
                    repo, pr_number, e,
                )
                return False

            # After reconcile: fresh read state.
            state_after = await self.proxy.read_hidden_state(repo, pr_number)
            if state_after is None:
                return False
            expected_state = state_after

            # AFTER reconcile: second snapshot.
            try:
                comments_after = await self.proxy.get_issue_comments(repo, pr_number)
            except Exception as e:
                logger.warning(
                    "watcher baseline snapshot-after %s#%s: %s \u2014 fail closed",
                    repo, pr_number, e,
                )
                return False
            if (not isinstance(comments_after, list)
                    or any(not isinstance(comment, dict) for comment in comments_after)):
                return False

            old_cursor = 0
            if isinstance(initial_state, dict):
                old_cursor = initial_state.get("last_processed_comment_id", 0)
                if (not isinstance(old_cursor, int) or isinstance(old_cursor, bool)
                        or old_cursor < 0):
                    return False
            if effective_cutoff is None:
                logger.warning("watcher baseline cutoff missing %s#%s — fail closed", repo, pr_number)
                return False
            baseline_id = self._comment_cursor_through_cutoff(
                comments_before + comments_after, effective_cutoff,
                lower_bound=old_cursor,
            )
            if baseline_id is None:
                logger.warning(
                    "watcher baseline comment cutoff invalid %s#%s \u2014 fail closed",
                    repo, pr_number,
                )
                return False

            # Reconcile again only if a trusted Review Completion arrived after
            # the first snapshot (i.e. between reconcile and the second read).
            # Otherwise the lifecycle created above is already current and a
            # second reconcile would duplicate writes for no new evidence.
            post_cursor_reconcile = self._has_pending_review_completion(
                repo, pr_number, comments_after, max(old_cursor, max_cid_before),
            )
        else:
            # --- Existing baselined PR \u2014 reactivation cursor advance ---
            # The PR has a real cursor state. Advance cursor to max(old, observed)
            # without resetting business fields.
            try:
                pr_info = await self.proxy.get_pr(repo, pr_number)
            except Exception as exc:
                logger.warning(
                    "watcher baseline PR read failed %s#%s error=%s",
                    repo, pr_number, type(exc).__name__,
                )
                return False
            if other_command_waiting():
                return "yielded"
            if (not pr_info or pr_info.get("state") != "open"
                    or pr_info.get("merged") or pr_info.get("draft")):
                if initial_state is None:
                    await self.controller.reconcile_pr(
                        repo, pr_number, defer_machine_projection=True,
                    )
                return False

            pr_head = ((pr_info.get("head") or {}).get("sha")
                       if isinstance(pr_info, dict) else None)
            if (not isinstance(pr_head, str)
                    or re.fullmatch(r"[0-9a-f]{40}", pr_head) is None):
                logger.warning("watcher baseline invalid PR HEAD %s#%s", repo, pr_number)
                return False
            if (self.config.auth_valid is not True
                    or repo not in self.config.active_repos
                    or repo not in self.config.github_repos):
                logger.warning("watcher baseline authorization rejected %s#%s", repo, pr_number)
                return False
            old_head = initial_state.get("head_sha")
            if old_head != pr_head:
                try:
                    old_round = round_id_for_state(initial_state)
                except (ValueError, TypeError):
                    return False
                logger.info(
                    "watcher baseline HEAD drift detected %s#%s old_head=%s new_head=%s",
                    repo, pr_number, old_head if isinstance(old_head, str) else "invalid", pr_head,
                )
                try:
                    before_reconcile = await self.proxy.read_hidden_state(repo, pr_number)
                    if before_reconcile != initial_state:
                        logger.warning("watcher baseline state replaced %s#%s", repo, pr_number)
                        return False
                    if not baseline_boundary_current():
                        logger.warning("watcher baseline authorization rejected %s#%s", repo, pr_number)
                        return False
                    await self.controller.reconcile_pr(
                        repo, pr_number, defer_machine_projection=True,
                    )
                    state_after = await self.proxy.read_hidden_state(repo, pr_number)
                    pr_after = await self.proxy.get_pr(repo, pr_number)
                except Exception as e:
                    logger.warning(
                        "watcher baseline reconcile failed %s#%s error=%s",
                        repo, pr_number, type(e).__name__,
                    )
                    return False
                archive = state_after.get("round_archive") if isinstance(state_after, dict) else None
                archive_keys = set(archive) if isinstance(archive, dict) else set()
                legacy_archive = archive_keys == {"round_id", "sha256", "comment_id", "url"}
                archive_valid = (
                    archive_keys in ({"round_id", "sha256"},
                                     {"round_id", "sha256", "comment_id", "url"})
                    and archive.get("round_id") == old_round
                    and isinstance(archive.get("sha256"), str)
                    and re.fullmatch(r"[0-9a-f]{64}", archive["sha256"]) is not None
                    and (not legacy_archive or (type(archive.get("comment_id")) is int
                         and archive["comment_id"] > 0
                         and isinstance(archive.get("url"), str)
                         and archive["url"].startswith("https://github.com/")))
                )
                old_cursor = initial_state.get("last_processed_comment_id")
                new_cursor = state_after.get("last_processed_comment_id") if isinstance(state_after, dict) else None
                if (not isinstance(state_after, dict) or not isinstance(pr_after, dict)
                        or pr_after.get("state") != "open" or pr_after.get("merged")
                        or pr_after.get("draft")
                        or (pr_after.get("head") or {}).get("sha") != pr_head
                        or state_after.get("head_sha") != pr_head
                        or state_after.get("status") != "review-required"
                        or state_after.get("review_evidence") != {}
                        or state_after.get("components") != []
                        or state_after.get("deployments") != []
                        or not archive_valid
                        or type(old_cursor) is not int or old_cursor < 0
                        or type(new_cursor) is not int or new_cursor < old_cursor
                        or state_after.get("command") != {
                            "comment_id": new_cursor, "kind": "",
                            "phase": "completed", "args": {},
                        }):
                    logger.warning("watcher baseline reconcile incomplete %s#%s", repo, pr_number)
                    return False
                if not baseline_boundary_current():
                    logger.warning("watcher baseline authorization rejected %s#%s", repo, pr_number)
                    return False
                expected_state = state_after
                pr_info = pr_after
                logger.info("watcher baseline reconcile completed %s#%s", repo, pr_number)

            try:
                comments = await self.proxy.get_issue_comments(repo, pr_number)
            except Exception as e:
                logger.warning(
                    "watcher baseline snapshot-before %s#%s: %s \u2014 fail closed",
                    repo, pr_number, e,
                )
                return False
            if other_command_waiting():
                return "yielded"
            if (not isinstance(comments, list)
                    or any(not isinstance(comment, dict) for comment in comments)):
                return False

            old_cursor = initial_state.get("last_processed_comment_id", 0)
            if (not isinstance(old_cursor, int) or isinstance(old_cursor, bool)
                    or old_cursor < 0):
                return False
            if effective_cutoff is None:
                logger.warning("watcher baseline cutoff missing %s#%s — fail closed", repo, pr_number)
                return False
            try:
                ordered_comments = sorted(comments, key=lambda comment: comment["id"])
            except (KeyError, TypeError, ValueError):
                return False
            baseline_id = self._comment_cursor_through_cutoff(
                ordered_comments, effective_cutoff, lower_bound=old_cursor,
            )
            if baseline_id is None:
                logger.warning(
                    "watcher baseline comment cutoff invalid %s#%s \u2014 fail closed",
                    repo, pr_number,
                )
                return False

            # A restart/authorization baseline must not jump over unarchived
            # evidence from the active testing round. Recover only ordinary
            # comments newer than round_started_at; command comments remain
            # governed by the baseline and are never dispatched here.
            if expected_state.get("status") == "testing":
                head_sha = expected_state.get("head_sha")
                try:
                    round_id = round_id_for_state(expected_state)
                    round_started_at = expected_state.get("round_started_at")
                    round_started = datetime.fromisoformat(
                        str(round_started_at).replace("Z", "+00:00")
                    )
                    if (round_started.tzinfo is None
                            or not isinstance(head_sha, str)
                            or len(head_sha) != 40):
                        raise ValueError
                except (TypeError, ValueError):
                    logger.warning("watcher evidence baseline context invalid %s#%s", repo, pr_number)
                    return False
                pr_head = (pr_info.get("head") or {}).get("sha")
                if (pr_info.get("state") != "open" or pr_info.get("merged")
                        or pr_info.get("draft") or pr_head != head_sha):
                    return False
                evidence_service = getattr(self.controller, "evidence_service", None)
                for candidate in ordered_comments:
                    comment_id = candidate.get("id")
                    if comment_id <= old_cursor:
                        continue
                    if self._is_foreign_bot_comment(candidate):
                        continue
                    body = candidate.get("body", "")
                    if (not isinstance(body, str) or not body.strip()
                            or commands_mod.command_starts_line_any(body)
                            or commands_mod.detect_deployment_command_intent(body)
                            or _top_level_command(body, "authorize_evidence")
                            or _top_level_command(body, "submit_cos_evidence")):
                        continue
                    try:
                        created = datetime.fromisoformat(
                            str(candidate.get("created_at", "")).replace("Z", "+00:00")
                        )
                    except ValueError:
                        return False
                    if (created.tzinfo is None or created.utcoffset() is None):
                        return False
                    if created <= round_started:
                        continue
                    if evidence_service is None:
                        return False
                    try:
                        fresh_comment = await self.proxy.get_comment(repo, comment_id)
                    except Exception as e:
                        logger.warning(
                            "watcher evidence recovery comment %s#%s #%s: %s",
                            repo, pr_number, comment_id, type(e).__name__,
                        )
                        return False
                    if (not isinstance(fresh_comment, dict)
                            or fresh_comment.get("id") != comment_id):
                        return False
                    if self._is_foreign_bot_comment(fresh_comment):
                        continue
                    fresh_body = fresh_comment.get("body", "")
                    if (not isinstance(fresh_body, str) or not fresh_body.strip()
                            or commands_mod.command_starts_line_any(fresh_body)
                            or commands_mod.detect_deployment_command_intent(fresh_body)
                            or _top_level_command(fresh_body, "authorize_evidence")
                            or _top_level_command(fresh_body, "submit_cos_evidence")):
                        continue
                    try:
                        fresh_created = datetime.fromisoformat(
                            str(fresh_comment.get("created_at", "")).replace("Z", "+00:00")
                        )
                    except ValueError:
                        return False
                    if (fresh_created.tzinfo is None or fresh_created <= round_started
                            or fresh_comment.get("created_at") != candidate.get("created_at")):
                        return False
                    if (not self.config.auth_valid or repo not in self.config.active_repos
                            or repo not in self.config.github_repos):
                        return False
                    try:
                        current_pr = await self.proxy.get_pr(repo, pr_number)
                        current_state = await self.proxy.read_hidden_state(repo, pr_number)
                    except Exception as e:
                        logger.warning(
                            "watcher evidence recovery state %s#%s: %s",
                            repo, pr_number, type(e).__name__,
                        )
                        return False
                    if (not isinstance(current_pr, dict) or current_pr.get("state") != "open"
                            or current_pr.get("merged") or current_pr.get("draft")
                            or (current_pr.get("head") or {}).get("sha") != head_sha
                            or not isinstance(current_state, dict)
                            or current_state.get("status") != "testing"
                            or current_state.get("head_sha") != head_sha):
                        return False
                    try:
                        if round_id_for_state(current_state) != round_id:
                            return False
                    except ValueError:
                        return False
                    user = fresh_comment.get("user", {})
                    actor_id = user.get("id") if isinstance(user, dict) else None
                    actor_login = user.get("login") if isinstance(user, dict) else None
                    if (isinstance(actor_id, bool) or not str(actor_id or "").isdigit()
                            or not isinstance(actor_login, str) or not actor_login.strip()):
                        return False
                    try:
                        await evidence_service.handle_native_comment(
                            repo=repo, pr_number=pr_number, comment_id=comment_id,
                            actor_id=int(actor_id), actor_login=actor_login,
                            action="submit_evidence", arguments={}, automatic=True,
                        )
                    except EvidenceError as e:
                        if (e.status_code in {400, 403, 404, 410, 413}
                                and e.code not in {"app_access_revoked", "repository_not_authorized"}):
                            logger.info(
                                "watcher evidence recovery skipped %s#%s comment=%s reason=%s",
                                repo, pr_number, comment_id, e.code,
                            )
                            if other_command_waiting():
                                return "yielded"
                            continue
                        logger.warning(
                            "watcher evidence recovery retry %s#%s comment=%s reason=%s",
                            repo, pr_number, comment_id, e.code,
                        )
                        return False
                    except Exception as e:
                        logger.warning(
                            "watcher evidence recovery retry %s#%s comment=%s error=%s",
                            repo, pr_number, comment_id, type(e).__name__,
                        )
                        return False
                    if other_command_waiting():
                        return "yielded"
            # Reconcile a second time only when the baseline is about to consume
            # a trusted Review Completion the lifecycle has not reflected yet.
            # Cursor reference is the lifecycle cursor after the reconcile that
            # already ran (or the persisted cursor when no reconcile was needed),
            # so a same-HEAD baseline never re-reconciles or re-archives.
            if isinstance(expected_state, dict):
                reconcile_cursor = expected_state.get("last_processed_comment_id")
            else:
                reconcile_cursor = old_cursor
            post_cursor_reconcile = self._has_pending_review_completion(
                repo, pr_number, ordered_comments,
                reconcile_cursor if isinstance(reconcile_cursor, int) else old_cursor,
            )
        # Revalidate the PR, authorization generation, and lifecycle identity
        # after all reads/recovery work and immediately before cursor mutation.
        if (not self.config.auth_valid or repo not in self.config.active_repos
                or repo not in self.config.github_repos):
            return False
        try:
            latest_pr = await self.proxy.get_pr(repo, pr_number)
            latest_state = await self.proxy.read_hidden_state(repo, pr_number)
        except Exception as e:
            logger.warning("watcher baseline recheck %s#%s: %s — fail closed", repo, pr_number, type(e).__name__)
            return False
        if other_command_waiting():
            return "yielded"
        expected_head = expected_state.get("head_sha") if isinstance(expected_state, dict) else None
        expected_status = expected_state.get("status") if isinstance(expected_state, dict) else None
        if (not isinstance(latest_pr, dict) or latest_pr.get("state") != "open"
                or latest_pr.get("merged") or latest_pr.get("draft")
                or (latest_pr.get("head") or {}).get("sha") != expected_head
                or not isinstance(expected_state, dict)
                or not isinstance(latest_state, dict)
                or latest_state.get("head_sha") != expected_head
                or latest_state.get("status") != expected_status
                or any(
                    latest_state.get(field) != expected_state.get(field)
                    for field in ("round_archive", "round_id", "command",
                                  "review_evidence", "components", "deployments",
                                  "last_processed_comment_id")
                )):
            return False
        if not baseline_boundary_current():
            logger.warning(
                "watcher baseline boundary changed %s#%s \u2014 fail closed",
                repo, pr_number,
            )
            return False

        # Persist baseline cursor (shared by both paths).
        try:
            persisted = await self.proxy.persist_cursor(repo, pr_number, baseline_id)
        except Exception as e:
            logger.warning(
                "watcher persist baseline %s#%s: %s \u2014 fail closed",
                repo, pr_number, e,
            )
            return False

        if not isinstance(persisted, dict):
            logger.warning(
                "watcher persist baseline %s#%s returned %s \u2014 fail closed",
                repo, pr_number, type(persisted).__name__,
            )
            return False
        persisted_cid = persisted.get("last_processed_comment_id")
        if not isinstance(persisted_cid, int) or isinstance(persisted_cid, bool):
            logger.warning(
                "watcher persist baseline %s#%s invalid cursor \u2014 fail closed",
                repo, pr_number,
            )
            return False
        if persisted_cid < baseline_id:
            logger.warning(
                "watcher persist baseline %s#%s cursor %s < requested %s \u2014 fail closed",
                repo, pr_number, persisted_cid, baseline_id,
            )
            return False
        logger.info(
            "watcher baseline persisted %s#%s cursor=%s previous_cursor=%s",
            repo, pr_number, persisted_cid,
            old_cursor if isinstance(old_cursor, int) else 0,
        )
        if not baseline_boundary_current():
            logger.warning(
                "watcher baseline boundary changed after cursor write %s#%s \u2014 retry required",
                repo, pr_number,
            )
            return False
        # Reconcile after the cursor only when a trusted Review Completion the
        # lifecycle has not yet reflected would otherwise be consumed silently.
        # A same-HEAD reactivation has nothing new, so it must not reconcile or
        # archive a second time.
        if post_cursor_reconcile:
            try:
                await self.controller.reconcile_pr(
                    repo, pr_number, defer_machine_projection=True,
                )
            except Exception as exc:
                # The cursor is already durable. Keep it intact and retry reconcile
                # on the next scan; never roll the cursor back to replay commands.
                logger.warning(
                    "watcher post-cursor baseline reconcile failed %s#%s cursor=%s error=%s",
                    repo, pr_number, persisted_cid, type(exc).__name__,
                )
                return False
        latest_ready_cutoff = self._ready_for_review_at.get(key)
        if (latest_ready_cutoff is not None and effective_cutoff is not None
                and latest_ready_cutoff <= effective_cutoff):
            self._ready_for_review_at.pop(key, None)
        return True

    async def _process_pr(
        self, repo: str, pr_number: int, *, yield_for_priority: bool = False,
        priority_command: bool = False,
    ) -> bool | str | None:
        """Process commands for one PR.

        Reads hidden state, fetches comments, processes in ascending id order.
        Transient failures stop processing later commands in this PR for this cycle.

        After one recognized command is dispatched, stops processing that PR
        for the current poll cycle.

        First-observation safety: when no Deploy Approval hidden state exists
        yet, baseline the cursor to the maximum comment id observed so GitHub
        will not replay historical commands on a future restart.

        Baseline-incomplete recovery: when hidden state exists but still
        represents an un-consumed reconcile-initial state (cursor=0, empty
        command), the watcher re-runs the baseline cycle.  This prevents
        historical commands from being replayed after a transient
        persist_cursor failure.
        """
        from .evidence_models import EvidenceError

        if not self._development_pr_allowed(repo, pr_number):
            return False

        initial_state = await self.proxy.read_hidden_state(repo, pr_number)

        if (
            _needs_initial_comment_baseline(initial_state)
            and pr_number not in self._baseline_progress.get(repo, set())
        ):
            baseline_result = await self._baseline_pr(
                repo, pr_number,
                yield_to_other_commands=not priority_command,
            )
            if baseline_result == "yielded":
                return "yielded"
            if baseline_result:
                self._baseline_progress.setdefault(repo, set()).add(pr_number)
                notice_result = await self._flush_pending_baseline_notices(
                    repo, pr_number,
                    yield_for_priority=yield_for_priority and not priority_command,
                )
                if notice_result == "yielded":
                    return "yielded"
            return

        if (yield_for_priority
                and self._developer_command_waiting_for_other_pr(repo, pr_number)):
            logger.info(
                "watcher yielded ordinary PR before reconcile repo=%s pr=%s reason=new_developer_command",
                repo, pr_number,
            )
            return "yielded"

        # Reconcile every selected PR so review evidence, HEAD transitions,
        # and deployment recovery are always checked against current state.
        await self.controller.reconcile_pr(
            repo, pr_number, defer_machine_projection=True,
        )
        if (yield_for_priority
                and self._developer_command_waiting_for_other_pr(repo, pr_number)):
            logger.info(
                "watcher yielded ordinary PR after completed reconcile repo=%s pr=%s reason=new_developer_command",
                repo, pr_number,
            )
            return "yielded"
        state = await self.proxy.read_hidden_state(repo, pr_number)
        if state is None:
            return
        if (yield_for_priority
                and self._developer_command_waiting_for_other_pr(repo, pr_number)):
            logger.info(
                "watcher yielded ordinary PR after lifecycle read repo=%s pr=%s reason=new_developer_command",
                repo, pr_number,
            )
            return "yielded"
        cursor = state.get("last_processed_comment_id", 0)
        for (observed_repo, observed_pr, observed_comment_id), observed in list(
                self._recent_command_records.items()):
            if (observed_repo == repo and observed_pr == pr_number
                    and observed_comment_id <= cursor
                    and observed.get("status") not in {"handled", "already_processed"}):
                self._mark_recent_command_already_processed(
                    repo, pr_number, observed_comment_id,
                )

        try:
            comments = await self.proxy.get_issue_comments(repo, pr_number)
        except GitHubStateProxyError as e:
            logger.warning("watcher get comments %s#%s: %s", repo, pr_number, e)
            self._fail_recent_commands_for_pr(repo, pr_number, type(e).__name__)
            return False
        if (yield_for_priority
                and self._developer_command_waiting_for_other_pr(repo, pr_number)):
            logger.info(
                "watcher yielded ordinary PR after comment snapshot repo=%s pr=%s reason=new_developer_command",
                repo, pr_number,
            )
            return "yielded"

        # Filter new comments, sort ascending
        new_comments = [
            c for c in comments
            if isinstance(c.get("id"), int) and not isinstance(c.get("id"), bool) and c["id"] > cursor
        ]
        new_comments.sort(key=lambda c: c["id"])
        persisted_command = state.get("command")
        persisted_comment_id = (
            persisted_command.get("comment_id")
            if isinstance(persisted_command, dict) else None
        )
        # A completed command may sit AT the cursor, or BEHIND it when a bot
        # comment (for example this watcher's own reply) advanced the cursor
        # past it. Both shapes are recoverable; only an id above the cursor is
        # genuinely new work handled by the scan below.
        persisted_at_cursor = (
            type(persisted_comment_id) is int
            and persisted_comment_id > 0
            and persisted_comment_id == cursor
        )
        persisted_behind_cursor = (
            type(persisted_comment_id) is int
            and persisted_comment_id > 0
            and persisted_comment_id < cursor
        )
        # NOTE: this recovery deliberately runs regardless of the in-process
        # recent-command status. The cursor sweep above retires every record
        # at or below the cursor as "already_processed", including a
        # retryable request_deploy failure whose owner notice is still
        # outstanding. Gating on that status would therefore re-suppress the
        # exact PR808 shape we are recovering. The request_deploy branch below
        # is idempotent (a terminal accepted/rejected result stops it, a
        # superseded lifecycle status stops it, and the notice itself is
        # idempotent), and _read_final_command_result is cached, so re-running
        # it per poll is cheap and safe.
        if ((persisted_at_cursor or persisted_behind_cursor)
                and persisted_command.get("phase") == "completed"):
            source_comment = next(
                (item for item in comments if isinstance(item, dict)
                 and item.get("id") == persisted_comment_id),
                None,
            )
            source_body = (
                source_comment.get("body") if isinstance(source_comment, dict) else ""
            )
            source_command = commands_mod.parse_command(
                source_body if isinstance(source_body, str) else "",
                comment_id=persisted_comment_id,
            )
            if source_command.is_command:
                persisted_kind = _command_kind(source_command)
                if persisted_kind == "request_deploy":
                    # A persisted, completed request_deploy means the guarded
                    # lifecycle write landed. If its source-bound final result
                    # is already terminal, there is nothing left to recover;
                    # fall through so newer comments are not blocked by a
                    # command that already finished. Otherwise its only
                    # remaining work is the idempotent owner notice, which the
                    # service completes when re-dispatched. NEVER synthesize an
                    # uncertain final reply here: that would mark a saved
                    # application unconfirmed and consume it.
                    existing = await self._read_final_command_result(
                        repo, pr_number, persisted_comment_id,
                    )
                    record = self._recent_command_records.get(
                        (repo, pr_number, persisted_comment_id),
                    )
                    # A legacy "uncertain" marker is NOT terminal for a
                    # request_deploy: the application is committed (this branch
                    # requires a completed command), but its owner notice may
                    # never have been delivered. Re-dispatching completes that
                    # idempotent notice. Because a source may carry only ONE
                    # terminal result marker, that completion cannot add a new
                    # marker, so ``existing`` would stay "uncertain" forever and
                    # the notice would be re-probed every poll. Remember
                    # settlement explicitly on the in-process record. This flag
                    # is NOT the sweep-populated status: the cursor sweep retires
                    # every record at/below the cursor as "already_processed",
                    # which must not be read as "notice delivered".
                    notice_settled = (
                        isinstance(record, dict)
                        and record.get("request_deploy_notice_settled") is True
                    )
                    if (not notice_settled
                            and existing not in {"accepted", "rejected"}
                            and state.get("status") == "deploy-requested"
                            and not self._request_deploy_recovery_ready(
                                repo, pr_number, persisted_comment_id)):
                        # Bounded backoff before any read-only probe: a persistent
                        # read failure or unresolved notice must not hit GitHub on
                        # every poll. Only this PR yields; others keep scanning.
                        logger.info(
                            "watcher request_deploy recovery backing off repo=%s pr=%s comment_id=%s",
                            repo, pr_number, persisted_comment_id,
                        )
                        return
                    if (not notice_settled
                            and existing not in {"accepted", "rejected"}
                            and state.get("status") == "deploy-requested"):
                        # Cross-restart settlement: the in-process flag is lost
                        # on restart, so confirm the DURABLE owner notice on
                        # GitHub before re-dispatching. A committed application
                        # whose notice is already posted must not be reprocessed
                        # forever after every restart. This is read-only.
                        notice_probe = getattr(
                            self.controller,
                            "request_deploy_owner_notice_delivered", None,
                        )
                        if callable(notice_probe):
                            try:
                                delivered = await notice_probe(
                                    repo, pr_number, persisted_comment_id,
                                )
                            except Exception:
                                delivered = None
                            if delivered is True:
                                notice_settled = True
                            elif delivered is None:
                                # Cannot prove the notice state. Only keep
                                # verifying: never re-execute on a read failure.
                                # Back off so a persistent read failure does not
                                # become a per-poll GitHub request storm.
                                logger.info(
                                    "watcher request_deploy notice state unreadable repo=%s pr=%s comment_id=%s — defer",
                                    repo, pr_number, persisted_comment_id,
                                )
                                self._defer_request_deploy_recovery(
                                    repo, pr_number, persisted_comment_id,
                                )
                                return
                    owed = (
                        existing not in {"accepted", "rejected"}
                        and not notice_settled
                        and state.get("status") == "deploy-requested"
                    )
                    if notice_settled:
                        # Durable or in-process settlement: retire the record
                        # and fall through so newer comments are not starved.
                        # The owner notice is proven present, so nothing is
                        # duplicated. Do NOT consume the source here: notice
                        # presence is not proof the application completed —
                        # only a confirmed final reply does that (handled
                        # below when the result is actually terminal).
                        project_label = getattr(
                            self.controller, "_project_status_best_effort", None,
                        )
                        if callable(project_label):
                            try:
                                await project_label(
                                    repo, pr_number, "deploy-requested",
                                )
                            except Exception:
                                pass
                        self._clear_request_deploy_recovery(
                            repo, pr_number, persisted_comment_id,
                        )
                        self._remember_recent_command_already_processed(
                            repo, pr_number, persisted_comment_id,
                        )
                        if (existing is not None
                                and existing in {"accepted", "rejected"}):
                            await self._consume_final_command_reply(
                                repo, pr_number, persisted_comment_id,
                            )
                    if owed:
                        self._mark_recent_command_processing(
                            repo, pr_number, persisted_comment_id,
                        )
                        self._mark_recent_command_dispatch_started(
                            repo, pr_number, persisted_comment_id,
                        )
                        begin_reply_tracking = getattr(
                            self.controller, "begin_command_reply_tracking", None,
                        )
                        if (callable(begin_reply_tracking)
                                and not asyncio.iscoroutinefunction(begin_reply_tracking)):
                            begin_reply_tracking(
                                repo, pr_number, persisted_comment_id,
                            )
                        settled = False
                        try:
                            settled = await self.controller.on_command(
                                source_command, repo, pr_number, persisted_comment_id,
                            )
                        except Exception as exc:
                            logger.warning(
                                "watcher request_deploy notice recovery failed repo=%s pr=%s comment_id=%s reason=%s",
                                repo, pr_number, persisted_comment_id,
                                _github_failure_reason(exc),
                            )
                        final_result = await self._read_final_command_result(
                            repo, pr_number, persisted_comment_id,
                        )
                        if final_result in {"accepted", "rejected"}:
                            # A confirmed terminal result completes the
                            # application regardless of the handler's settled
                            # signal: retire the record and consume the source.
                            self._clear_request_deploy_recovery(
                                repo, pr_number, persisted_comment_id,
                            )
                            self._remember_recent_command_already_processed(
                                repo, pr_number, persisted_comment_id,
                            )
                            if settled is True:
                                # The handler also confirmed its notice; mark
                                # it settled so it is never re-probed.
                                settled_record = self._recent_command_records.get(
                                    (repo, pr_number, persisted_comment_id),
                                )
                                if isinstance(settled_record, dict):
                                    settled_record["request_deploy_notice_settled"] = True
                            await self._consume_final_command_reply(
                                repo, pr_number, persisted_comment_id,
                            )
                            return
                        # Neither a trusted terminal result nor confirmation of
                        # the notice: keep the recovery responsibility and back
                        # off so this source is not re-probed every poll. This
                        # applies both when the handler returned True but the
                        # outcome is still uncertain, and when both are absent.
                        self._defer_request_deploy_recovery(
                            repo, pr_number, persisted_comment_id,
                        )
                        self._finish_recent_command(
                            repo, pr_number, persisted_comment_id,
                            failure_reason="request_deploy_notice_not_confirmed",
                            retryable=True,
                        )
                        return
                elif persisted_at_cursor:
                    # Preserve the legacy recovery for a non-request_deploy
                    # command sitting exactly at the cursor. A command BEHIND
                    # the cursor was already consumed and must not have a new
                    # reply synthesized for it here.
                    final_result = await self._recover_final_command_reply_delivery(
                        repo, pr_number, persisted_comment_id,
                    )
                    if final_result is None:
                        return
                    consumed = await self._consume_final_command_reply(
                        repo, pr_number, persisted_comment_id,
                    )
                    if not consumed:
                        return
        native_comment_budget = 3
        native_comments_processed = 0

        for comment_index, c in enumerate(new_comments):
            comment_id = c["id"]
            recent_command = self._recent_command_records.get(
                (repo, pr_number, comment_id),
            )
            if (yield_for_priority and comment_index > 0
                    and self._priority_work_waiting_for_other_pr(repo, pr_number)):
                logger.info(
                    "watcher yielded normal comment scan to queued priority repo=%s pr=%s cursor=%s",
                    repo, pr_number, comment_id,
                )
                return "yielded"
            if (isinstance(recent_command, dict)
                    and str(recent_command.get("failure_reason", "")).startswith(
                        "dispatch_outcome_unknown")):
                # A prior dispatch left its outcome unconfirmed. An
                # ``approve_deploy`` may already have POSTed, so its reply is
                # the only thing that may be recovered — never re-dispatch it.
                # A ``request_deploy`` is a lifecycle-only application with no
                # Agent Core side effect: when its write demonstrably did not
                # land (cursor still behind the source, no completed command),
                # re-dispatch it under the service's own CAS/HEAD/authorization
                # guards instead of synthesizing an uncertain final reply that
                # would wrongly consume it. This is the structural fix that
                # keeps an unresolved /request_deploy recoverable after the
                # watcher's own bot reply previously advanced the cursor past
                # it.
                kind = await self._source_command_kind(
                    repo, pr_number, comment_id,
                )
                if kind == "request_deploy":
                    if not self._request_deploy_recovery_ready(
                            repo, pr_number, comment_id):
                        # Bounded backoff: do not re-hit GitHub for this source
                        # every poll. Other PRs keep scanning normally.
                        logger.info(
                            "watcher request_deploy recovery backing off repo=%s pr=%s comment_id=%s",
                            repo, pr_number, comment_id,
                        )
                        return
                    # request_deploy is a lifecycle-only application with no
                    # Agent Core side effect. Its persisted state decides the
                    # recovery action; only a confirmed-absent write may be
                    # re-executed.
                    status = await self._request_deploy_still_unapplied(
                        repo, pr_number, comment_id,
                    )
                    record = self._recent_command_records.get(
                        (repo, pr_number, comment_id),
                    )
                    if status == "committed":
                        # Already persisted for this command, or superseded by a
                        # newer round. The behind/at-cursor persisted branch owns
                        # the idempotent notice; never re-dispatch and never
                        # synthesize a competing terminal reply here. Retire the
                        # source (no reply) so it cannot pin this PR's cursor
                        # above newer commands; if this source owns the persisted
                        # round, the persisted branch still sees it at the cursor.
                        self._clear_request_deploy_recovery(
                            repo, pr_number, comment_id,
                        )
                        if not await self._consume_comment_cursor(
                                repo, pr_number, comment_id):
                            return
                        self._finish_recent_command(
                            repo, pr_number, comment_id,
                            failure_reason="request_deploy_already_committed",
                            retryable=False,
                        )
                        return
                    if status != "not_submitted":
                        # No other classification may re-execute. Every
                        # non-dispatchable status (read_failed, conflict,
                        # review-required, an unknown status) is verify-only and
                        # waits for the next bounded cycle without touching the
                        # persisted round. A rejected final result, if already
                        # bound to the source, is consumed once.
                        result = await self._read_final_command_result(
                            repo, pr_number, comment_id,
                        )
                        if result in {"accepted", "rejected"}:
                            self._clear_request_deploy_recovery(
                                repo, pr_number, comment_id,
                            )
                            await self._consume_final_command_reply(
                                repo, pr_number, comment_id,
                            )
                        else:
                            self._defer_request_deploy_recovery(
                                repo, pr_number, comment_id,
                            )
                        logger.info(
                            "watcher request_deploy verify-only repo=%s pr=%s comment_id=%s status=%s",
                            repo, pr_number, comment_id, status,
                        )
                        return
                    # status == "not_submitted": the only re-execution path. It is
                    # permitted only for a deploy-ready round on the same HEAD
                    # whose original command is still valid and which has no
                    # persisted record for this source (all proven above). It
                    # must stay bounded: the gate at the top of this branch
                    # enforces the backoff afterwards, and a successful dispatch
                    # advances the cursor past the source.
                    self._defer_request_deploy_recovery(
                        repo, pr_number, comment_id,
                    )
                    if isinstance(record, dict):
                        record["failure_reason"] = None
                        record["last_failure_reason"] = (
                            "reattempt_request_deploy_after_unknown"
                        )
                    logger.info(
                        "watcher reattempt request_deploy repo=%s pr=%s comment_id=%s status=%s",
                        repo, pr_number, comment_id, status,
                    )
                else:
                    # An approve_deploy may already have POSTed. Recover only
                    # its source-bound final reply; never dispatch it again.
                    result = await self._recover_final_command_reply_delivery(
                        repo, pr_number, comment_id,
                    )
                    if result is not None:
                        await self._consume_final_command_reply(
                            repo, pr_number, comment_id,
                        )
                    return
            if (isinstance(recent_command, dict)
                    and recent_command.get("failure_reason") == "cursor_persist_not_confirmed"
                    and recent_command.get("dispatch_completed_at")):
                if await self._read_final_command_result(
                        repo, pr_number, comment_id) is None:
                    return
                if await self._consume_comment_cursor(repo, pr_number, comment_id):
                    self._finish_recent_command(repo, pr_number, comment_id)
                    continue
                return
            if (isinstance(recent_command, dict)
                    and recent_command.get("failure_reason") in {
                        "comment_edited", "comment_edited_cursor_persist_not_confirmed",
                        "dispatch_comment_edited",
                        "dispatch_comment_edited_cursor_persist_not_confirmed",
                    }):
                consumed = await self._consume_comment_cursor(repo, pr_number, comment_id)
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason=("comment_edited" if consumed
                                    else "comment_edited_cursor_persist_not_confirmed"),
                    retryable=not consumed,
                )
                if not consumed:
                    return
                continue
            if (isinstance(recent_command, dict)
                    and self._terminal_command_failure(
                        str(recent_command.get("failure_reason") or ""),
                    )):
                if not await self._consume_comment_cursor(repo, pr_number, comment_id):
                    return
                continue

            # Skip bot's own lifecycle comments — fresh-read body to avoid stale-body TOCTOU
            try:
                fresh_comment_obj = await self.proxy.get_comment(repo, comment_id)
            except Exception as e:
                logger.warning(
                    "watcher fresh-read comment %s#%s #%s failed reason=%s — skip this cycle",
                    repo, pr_number, comment_id, _github_failure_reason(e),
                )
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason=_github_failure_reason(e),
                )
                return

            if fresh_comment_obj is None:
                # Comment was deleted between list and get — skip this cycle
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason="comment_unavailable", retryable=False,
                )
                return

            if self._is_foreign_bot_comment(fresh_comment_obj):
                # Another GitHub App or bot may post text that resembles a
                # command. Its comment is ordinary history: never parse it as
                # an instruction and never treat its attachments as test
                # evidence. Only the configured App's own comments and a
                # trusted human author can drive this watcher. A trusted
                # review-completion comment is exempted inside the helper.
                #
                # CRITICAL: this includes our OWN bot replies. Advancing the
                # cursor to a reply's own id must never skip an earlier source
                # command that is still unresolved (a dispatched request_deploy
                # whose write/reply is not confirmed). Otherwise the reply
                # would "process" past a source that still owes work, and the
                # application would be lost. Refuse to advance in that case so
                # the lower-id source is retried on this/next cycle.
                if await self._bot_reply_masks_unresolved_source(
                        repo, pr_number, fresh_comment_obj, state, comment_id,
                        comments=comments,
                ):
                    logger.info(
                        "watcher skipping cursor advance over unresolved source repo=%s pr=%s bot_comment=%s",
                        repo, pr_number, comment_id,
                    )
                    return
                if state.get("head_sha"):
                    state = await self.proxy.persist_cursor(
                        repo, pr_number, comment_id,
                    ) or state
                continue

            # Validate fresh comment ID matches candidate
            fresh_id = fresh_comment_obj.get("id")
            if not isinstance(fresh_id, int) or isinstance(fresh_id, bool) or fresh_id != comment_id:
                logger.warning(
                    "watcher fresh comment id %s (type=%s) != candidate %s — skip this cycle",
                    fresh_id, type(fresh_id).__name__, comment_id,
                )
                return

            fresh_body = fresh_comment_obj.get("body", "")
            if not isinstance(fresh_body, str) or not fresh_body.strip():
                if state.get("head_sha"):
                    state = await self.proxy.persist_cursor(
                        repo, pr_number, comment_id,
                    ) or state
                continue

            if self._is_trusted_review_completion(fresh_comment_obj):
                if not await self._consume_comment_cursor(repo, pr_number, comment_id):
                    return
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason=None,
                    retryable=False,
                )
                continue

            if not self._development_actor_allowed(fresh_comment_obj):
                # Dev takeover does not notify or dispatch commands from anyone
                # except the configured test account. Consume only within the
                # one explicitly scoped test PR so later authorized comments
                # remain ordered and recoverable.
                if state.get("head_sha"):
                    if not await self._consume_comment_cursor(
                        repo, pr_number, comment_id,
                    ):
                        return
                    state = await self.proxy.read_hidden_state(repo, pr_number) or state
                continue

            if _top_level_command(fresh_body, "authorize_evidence"):
                # This comment proves browser identity; it is not test evidence.
                if not await self._consume_comment_cursor(repo, pr_number, comment_id):
                    return
                continue

            if _top_level_command(fresh_body, "submit_cos_evidence"):
                # Retire the former COS receipt command without treating its
                # payload as evidence or sending it to a second writer.
                if not await self._consume_comment_cursor(repo, pr_number, comment_id):
                    return
                continue

            cmd = commands_mod.parse_command(fresh_body, comment_id=comment_id)
            if not cmd.is_command:
                likely_intent = commands_mod.detect_deployment_command_intent(fresh_body)
                if likely_intent:
                    cmd.intent = likely_intent
                    cmd.raw = fresh_body

            if not cmd.is_command:
                if state.get("status") == "testing":
                    if native_comments_processed >= native_comment_budget:
                        return
                    if (not self.config.auth_valid or repo not in self.config.active_repos
                            or repo not in self.config.github_repos):
                        return
                    try:
                        pr_info = await self.proxy.get_pr(repo, pr_number)
                    except Exception as e:
                        logger.warning(
                            "watcher native evidence PR read %s#%s: %s",
                            repo, pr_number, type(e).__name__,
                        )
                        return
                    if (isinstance(pr_info, dict) and pr_info.get("state") == "open"
                            and not pr_info.get("merged") and not pr_info.get("draft")):
                        pr_head = (pr_info.get("head") or {}).get("sha")
                        if pr_head != state.get("head_sha"):
                            return
                        evidence_service = getattr(self.controller, "evidence_service", None)
                        if evidence_service is None:
                            logger.warning(
                                "watcher native evidence unavailable %s#%s comment=%s",
                                repo, pr_number, comment_id,
                            )
                            return
                        user = fresh_comment_obj.get("user", {})
                        actor_id = user.get("id") if isinstance(user, dict) else None
                        actor_login = user.get("login") if isinstance(user, dict) else None
                        if (isinstance(actor_id, bool)
                                or not str(actor_id or "").isdigit()
                                or not isinstance(actor_login, str) or not actor_login.strip()):
                            logger.info(
                                "watcher native evidence skipped %s#%s comment=%s reason=identity_missing",
                                repo, pr_number, comment_id,
                            )
                            if state.get("head_sha"):
                                await self._consume_comment_cursor(repo, pr_number, comment_id)
                            return
                        try:
                            await evidence_service.handle_native_comment(
                                repo=repo, pr_number=pr_number, comment_id=comment_id,
                                actor_id=int(actor_id), actor_login=actor_login,
                                action="submit_evidence", arguments={}, automatic=True,
                            )
                        except EvidenceError as e:
                            terminal_skip = (
                                e.status_code in {400, 401, 403, 404, 409, 410, 413}
                                and e.code not in {
                                    "attachment_retry_conflict", "comment_unavailable",
                                    "object_not_verified",
                                }
                            )
                            if terminal_skip:
                                logger.info(
                                    "watcher native evidence skipped %s#%s comment=%s reason=%s",
                                    repo, pr_number, comment_id, e.code,
                                )
                                await self._consume_comment_cursor(repo, pr_number, comment_id)
                                return
                            logger.warning(
                                "watcher native evidence retry %s#%s comment=%s reason=%s",
                                repo, pr_number, comment_id, e.code,
                            )
                            return
                        except Exception as e:
                            logger.warning(
                                "watcher native evidence retry %s#%s comment=%s error=%s",
                                repo, pr_number, comment_id, type(e).__name__,
                            )
                            return
                        await self._consume_comment_cursor(repo, pr_number, comment_id)
                        try:
                            state = await self.proxy.read_hidden_state(repo, pr_number)
                        except Exception:
                            return
                        cursor_after = (state.get("last_processed_comment_id", 0)
                                        if isinstance(state, dict) else 0)
                        if (not isinstance(cursor_after, int) or isinstance(cursor_after, bool)
                                or cursor_after < comment_id):
                            return
                        native_comments_processed += 1
                        continue
                # Non-command comment — use cursor-only persistence
                if state.get("head_sha"):
                    state = await self.proxy.persist_cursor(
                        repo, pr_number, comment_id,
                    ) or state
                continue

            # Keep the existing one-business-action-per-PR-cycle behavior:
            # comments after this cycle's recovered evidence wait for the next
            # poll before command dispatch.
            if native_comments_processed:
                return

            cutoff = self._repo_baseline_cutoff_utc.get(repo)
            created_at = fresh_comment_obj.get("created_at")
            if (not isinstance(cutoff, datetime) or cutoff.tzinfo is None
                    or not isinstance(created_at, str) or not created_at.strip()):
                self._finish_recent_command(
                    repo, pr_number, comment_id, failure_reason="comment_timestamp_unavailable",
                )
                logger.warning(
                    "watcher command timestamp unavailable %s#%s #%s — fail closed",
                    repo, pr_number, comment_id,
                )
                return
            try:
                created_utc = datetime.fromisoformat(
                    created_at.strip().replace("Z", "+00:00")
                )
            except ValueError:
                self._finish_recent_command(
                    repo, pr_number, comment_id, failure_reason="comment_timestamp_invalid",
                )
                return
            if created_utc.tzinfo is None or created_utc.utcoffset() is None:
                self._finish_recent_command(
                    repo, pr_number, comment_id, failure_reason="comment_timestamp_timezone_missing",
                )
                return
            if created_utc.astimezone(timezone.utc) <= cutoff.astimezone(timezone.utc):
                # A pre-generation command is never dispatched as a fresh
                # approval. It is not silently dropped either: register one
                # rejection notice for after the PR baseline completes, then
                # consume it as history so later commands can proceed.
                if commands_mod.parse_command(
                        fresh_body if isinstance(fresh_body, str) else ""
                ).is_command or commands_mod.detect_deployment_command_intent(
                        fresh_body if isinstance(fresh_body, str) else ""
                ):
                    observed_key = self._observe_recent_command(
                        repo, pr_number, fresh_comment_obj,
                        created_utc.astimezone(timezone.utc),
                    )
                    if (observed_key is not None
                            and observed_key not in self._pending_baseline_notices):
                        self._pending_baseline_notices[observed_key] = None
                        while (len(self._pending_baseline_notices)
                               > RECENT_COMMAND_NOTICE_MAX):
                            self._pending_baseline_notices.pop(
                                next(iter(self._pending_baseline_notices)))
                await self._consume_comment_cursor(repo, pr_number, comment_id)
                return
            self._observe_recent_command(
                repo, pr_number, fresh_comment_obj, created_utc.astimezone(timezone.utc),
            )
            updated_at = fresh_comment_obj.get("updated_at")
            if not isinstance(updated_at, str) or not updated_at.strip():
                self._finish_recent_command(
                    repo, pr_number, comment_id, failure_reason="comment_update_time_unavailable",
                )
                return
            try:
                updated_utc = datetime.fromisoformat(
                    updated_at.strip().replace("Z", "+00:00")
                )
            except ValueError:
                self._finish_recent_command(
                    repo, pr_number, comment_id, failure_reason="comment_update_time_invalid",
                )
                return
            if updated_utc.tzinfo is None or updated_utc.utcoffset() is None:
                self._finish_recent_command(
                    repo, pr_number, comment_id, failure_reason="comment_update_timezone_missing",
                )
                return
            if updated_utc.astimezone(timezone.utc) != created_utc.astimezone(timezone.utc):
                # GitHub edits retain created_at; an edited command is not a
                # newly authored approval and is terminally skipped.
                consumed = await self._consume_comment_cursor(repo, pr_number, comment_id)
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason=("comment_edited" if consumed
                                    else "comment_edited_cursor_persist_not_confirmed"),
                    retryable=not consumed,
                )
                return

            queued_mono = self._priority_pr_enqueued_at.get((repo, pr_number))
            if isinstance(queued_mono, (int, float)):
                queued_elapsed = max(0.0, self._monotonic() - queued_mono)
                queued_at = datetime.fromtimestamp(
                    datetime.now(timezone.utc).timestamp() - queued_elapsed,
                    timezone.utc,
                ).isoformat()
                self._mark_recent_command_queued(
                    repo, pr_number, comment_id, queued_at=queued_at,
                )
            self._mark_recent_command_processing(repo, pr_number, comment_id)

            # Re-read both records at the dispatch boundary. The earlier list
            # and comment reads may be separated from execution by reconciliation
            # or evidence work, so they cannot serve as the final identity proof.
            try:
                dispatch_pr = await self.proxy.get_pr(repo, pr_number)
                dispatch_comment = await self.proxy.get_comment(repo, comment_id)
            except Exception as exc:
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason=f"dispatch_identity_read_{_github_failure_reason(exc)}",
                )
                return
            if (not isinstance(dispatch_comment, dict)
                    or type(dispatch_comment.get("id")) is not int
                    or dispatch_comment.get("id") != comment_id):
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason="dispatch_comment_id_mismatch",
                )
                return
            if self._recent_comment_pr_number(repo, dispatch_comment) != pr_number:
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason="dispatch_comment_pr_mismatch",
                )
                return
            initial_user = fresh_comment_obj.get("user")
            dispatch_user = dispatch_comment.get("user")
            if (not isinstance(initial_user, dict) or not isinstance(dispatch_user, dict)
                    or type(initial_user.get("id")) is not int
                    or initial_user.get("id") <= 0
                    or not isinstance(initial_user.get("login"), str)
                    or not initial_user.get("login", "").strip()
                    or type(dispatch_user.get("id")) is not int
                    or dispatch_user.get("id") <= 0
                    or not isinstance(dispatch_user.get("login"), str)
                    or not dispatch_user.get("login", "").strip()
                    or dispatch_user.get("id") != initial_user.get("id")
                    or dispatch_user.get("login") != initial_user.get("login")):
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason="dispatch_comment_author_mismatch",
                )
                return
            dispatch_created = self._parse_comment_time(
                dispatch_comment.get("created_at"),
            )
            dispatch_updated = self._parse_comment_time(
                dispatch_comment.get("updated_at"),
            )
            if dispatch_created is None or dispatch_updated is None:
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason="dispatch_comment_timestamp_invalid",
                )
                return
            if (dispatch_created != created_utc.astimezone(timezone.utc)
                    or dispatch_updated != dispatch_created
                    or dispatch_comment.get("updated_at") != fresh_comment_obj.get("updated_at")):
                consumed = await self._consume_comment_cursor(repo, pr_number, comment_id)
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason=("dispatch_comment_edited" if consumed
                                    else "dispatch_comment_edited_cursor_persist_not_confirmed"),
                    retryable=not consumed,
                )
                return
            if (dispatch_comment.get("body") != fresh_body
                    or dispatch_comment.get("created_at") != fresh_comment_obj.get("created_at")):
                consumed = await self._consume_comment_cursor(repo, pr_number, comment_id)
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason=("dispatch_comment_edited" if consumed
                                    else "dispatch_comment_edited_cursor_persist_not_confirmed"),
                    retryable=not consumed,
                )
                return
            dispatch_head = (
                dispatch_pr.get("head", {}).get("sha")
                if isinstance(dispatch_pr, dict)
                and isinstance(dispatch_pr.get("head"), dict) else None
            )
            base = dispatch_pr.get("base") if isinstance(dispatch_pr, dict) else None
            base_repo = base.get("repo") if isinstance(base, dict) else None
            base_name = base_repo.get("full_name") if isinstance(base_repo, dict) else None
            if (not isinstance(dispatch_pr, dict)
                    or type(dispatch_pr.get("number")) is not int
                    or dispatch_pr.get("number") != pr_number
                    or not isinstance(base_name, str)
                    or base_name.casefold() != repo.casefold()
                    or not isinstance(dispatch_head, str)
                    or not re.fullmatch(r"[0-9a-f]{40}", dispatch_head)):
                # PR identity is unreadable, so no reply can be bound to it.
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason="dispatch_pr_identity_or_head_mismatch",
                )
                return
            terminal_status = self._terminal_pr_reason(dispatch_pr)
            if terminal_status:
                # The dispatch-boundary identity check above proves the PR and
                # source comment. Report terminal PR state by comment_id, but
                # never send this command to the controller.
                posted = await self._post_terminal_status_rejection(
                    repo, pr_number, comment_id, cmd=cmd,
                    expected_status=terminal_status,
                    source_comment=dispatch_comment,
                )
                if not posted:
                    self._finish_recent_command(
                        repo, pr_number, comment_id,
                        failure_reason=f"terminal_notice_{terminal_status}_retry",
                    )
                    return
                consumed = await self._consume_comment_cursor(repo, pr_number, comment_id)
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason=(terminal_status if consumed else
                                    f"{terminal_status}_cursor_persist_not_confirmed"),
                    retryable=not consumed,
                )
                return
            if dispatch_head != state.get("head_sha"):
                state_head = state.get("head_sha")
                if not isinstance(state_head, str) or not re.fullmatch(
                        r"[0-9a-f]{40}", state_head):
                    # Lifecycle HEAD is unreadable — treat like identity loss.
                    self._finish_recent_command(
                        repo, pr_number, comment_id,
                        failure_reason="dispatch_pr_identity_or_head_mismatch",
                    )
                    return
                # Do not advance the cursor until the bound rejection comment
                # has been confirmed. A failed post remains safely retryable.
                posted = await self._post_boundary_rejection(
                    repo, pr_number, comment_id,
                    cmd=cmd, reason="head_changed",
                )
                if not posted:
                    self._finish_recent_command(
                        repo, pr_number, comment_id,
                        failure_reason="dispatch_pr_head_changed_notice_not_confirmed",
                        retryable=True,
                    )
                    return
                consumed = await self._consume_comment_cursor(repo, pr_number, comment_id)
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason=("dispatch_pr_head_changed" if consumed
                                    else "dispatch_pr_head_changed_cursor_persist_not_confirmed"),
                    retryable=not consumed,
                )
                return

            # TOCTOU recheck: the auth snapshot was validated at cycle start,
            # but awaits have run since. Fail closed if authorization was
            # revoked while we were reading GitHub state.
            if (not self.config.auth_valid or repo not in self.config.active_repos
                    or repo not in self.config.github_repos):
                self._finish_recent_command(
                    repo, pr_number, comment_id, failure_reason="authorization_changed",
                )
                logger.warning(
                    "watcher auth snapshot invalid before dispatch %s#%s \u2014 fail closed",
                    repo, pr_number,
                )
                return False

            if getattr(cmd, "error", "") or getattr(cmd, "intent", "") or cmd.kind == "unknown":
                # Keep parser validation strict and report its stable code from
                # the watcher, where live PR and repository-policy context is
                # available. Reconfirm the source author before posting.
                try:
                    author_id, author_login = await self.proxy.comment_identity(
                        repo, comment_id,
                    )
                except Exception as exc:
                    self._finish_recent_command(
                        repo, pr_number, comment_id,
                        failure_reason=f"rejection_author_read_{_github_failure_reason(exc)}",
                    )
                    return
                user = dispatch_comment.get("user", {})
                if (not isinstance(user, dict)
                        or author_id != str(user.get("id") or "")
                        or author_login != user.get("login")):
                    self._finish_recent_command(
                        repo, pr_number, comment_id,
                        failure_reason="rejection_author_identity_mismatch",
                    )
                    return
                posted = await self._post_command_error_notice(
                    repo, pr_number, comment_id, cmd,
                    f"command-error-{_command_kind(cmd)}",
                )
                if posted is not True:
                    self._finish_recent_command(
                        repo, pr_number, comment_id,
                        failure_reason="rejection_notice_not_confirmed",
                        retryable=True,
                    )
                    return
                consumed = await self._consume_comment_cursor(repo, pr_number, comment_id)
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason=(None if consumed else "cursor_persist_not_confirmed"),
                    retryable=not consumed,
                )
                return

            # Valid commands retain a fresh repository-policy check at the
            # dispatch boundary. Parser and unknown-command replies do not wait
            # on policy file reads and cannot execute business operations.
            command_authorization_generation = self._repo_baseline_cutoff_utc.get(repo)
            required_policy = {
                "request_deploy": "machines",
                "approve_deploy": "machines",
                "request_acceptance": "reviewers",
                "record_test": "reviewers",
            }.get(getattr(cmd, "kind", ""))
            policy_status = "valid"
            if required_policy:
                policy_status = await self._refresh_repo_policy_if_due(
                    repo, trigger="command", required_policy=required_policy,
                )
            if policy_status == "transient":
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason="repository_policy_refresh_incomplete",
                    retryable=True,
                )
                if yield_for_priority:
                    self._retry_priority_item(
                        (repo, pr_number), "command",
                        "repository_policy_refresh_incomplete",
                    )
                else:
                    self._queue_priority_pr((repo, pr_number), "command")
                return False
            if (not self.config.auth_valid or repo not in self.config.active_repos
                    or repo not in self.config.github_repos
                    or self._repo_baseline_cutoff_utc.get(repo)
                    != command_authorization_generation):
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason="authorization_changed", retryable=True,
                )
                logger.warning(
                    "watcher auth snapshot invalid before dispatch %s#%s — fail closed",
                    repo, pr_number,
                )
                return False
            if policy_status in {"missing", "unauthorized"}:
                if policy_status == "unauthorized":
                    message = (
                        "当前仓库的策略授权尚未确认，这条命令没有执行。"
                        "请检查当前仓库授权后重试。"
                    )
                elif required_policy == "machines":
                    message = (
                        "当前仓库没有可用的部署机器授权，这条部署命令没有执行。"
                        "请检查本仓库的机器授权配置。"
                    )
                else:
                    message = (
                        "当前仓库没有可用的验收账号授权，这条验收命令没有执行。"
                        "请检查本仓库的验收授权配置。"
                    )
                posted = await self._post_command_error_notice(
                    repo, pr_number, comment_id, cmd,
                    f"command-error-policy-{required_policy}-{policy_status}",
                    message=message,
                )
                if not posted:
                    self._finish_recent_command(
                        repo, pr_number, comment_id,
                        failure_reason="repository_policy_rejection_not_confirmed",
                        retryable=True,
                    )
                    if yield_for_priority:
                        self._retry_priority_item(
                            (repo, pr_number), "command",
                            "repository_policy_rejection_not_confirmed",
                        )
                    else:
                        self._queue_priority_pr((repo, pr_number), "command")
                    return False
                consumed = await self._consume_comment_cursor(
                    repo, pr_number, comment_id,
                )
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason=(
                        f"repository_policy_{policy_status}" if consumed
                        else "cursor_persist_not_confirmed"
                    ),
                    retryable=not consumed,
                )
                if not consumed:
                    if yield_for_priority:
                        self._retry_priority_item(
                            (repo, pr_number), "command",
                            "cursor_persist_not_confirmed",
                        )
                    else:
                        self._queue_priority_pr((repo, pr_number), "command")
                    return False
                return

            # Dispatch to controller — transient failure must NOT advance cursor
            try:
                begin_reply_tracking = getattr(
                    self.controller, "begin_command_reply_tracking", None,
                )
                if (callable(begin_reply_tracking)
                        and not asyncio.iscoroutinefunction(begin_reply_tracking)):
                    begin_reply_tracking(repo, pr_number, comment_id)
                self._mark_recent_command_dispatch_started(
                    repo, pr_number, comment_id,
                )
                await self.controller.on_command(
                    cmd, repo, pr_number, comment_id,
                )
                self._mark_recent_command_dispatch_completed(
                    repo, pr_number, comment_id,
                )
                take_reply_delivery = getattr(
                    self.controller, "take_command_reply_delivery", None,
                )
                if (callable(take_reply_delivery)
                        and not asyncio.iscoroutinefunction(take_reply_delivery)):
                    # This boolean is only delivery telemetry. It is not a
                    # source-bound final result and cannot advance the cursor.
                    take_reply_delivery(repo, pr_number, comment_id)
                take_reply_outcome = getattr(
                    self.controller, "take_command_reply_outcome", None,
                )
                known_outcome = (
                    take_reply_outcome(repo, pr_number, comment_id)
                    if callable(take_reply_outcome)
                    and not asyncio.iscoroutinefunction(take_reply_outcome)
                    else None
                )
                result = await self._read_final_command_result(
                    repo, pr_number, comment_id,
                )
                if (result is None or (
                        isinstance(known_outcome, dict)
                        and known_outcome.get("result") == "rejected"
                        and result != "rejected")):
                    result = await self._recover_final_command_reply_delivery(
                        repo, pr_number, comment_id,
                        known_outcome=known_outcome,
                    )
                if result is not None:
                    await self._consume_final_command_reply(
                        repo, pr_number, comment_id,
                    )
                else:
                    # The command may already have performed a deployment POST.
                    # Preserve its source comment and suppress handler replay.
                    self._finish_recent_command(
                        repo, pr_number, comment_id,
                        failure_reason="dispatch_outcome_unknown_final_reply_not_confirmed",
                        retryable=True,
                    )
                return
            except DeployCommandError as e:
                logger.warning(
                    "command %s comment %s in %s#%s rejected error=%s",
                    cmd.kind, comment_id, repo, pr_number, type(e).__name__,
                )
                take_reply_delivery = getattr(
                    self.controller, "take_command_reply_delivery", None,
                )
                if (callable(take_reply_delivery)
                        and not asyncio.iscoroutinefunction(take_reply_delivery)):
                    take_reply_delivery(repo, pr_number, comment_id)
                take_reply_outcome = getattr(
                    self.controller, "take_command_reply_outcome", None,
                )
                known_outcome = (
                    take_reply_outcome(repo, pr_number, comment_id)
                    if callable(take_reply_outcome)
                    and not asyncio.iscoroutinefunction(take_reply_outcome)
                    else None
                )
                result = await self._read_final_command_result(
                    repo, pr_number, comment_id,
                )
                if (result is None or (
                        isinstance(known_outcome, dict)
                        and known_outcome.get("result") == "rejected"
                        and result != "rejected")):
                    if (isinstance(known_outcome, dict)
                            and known_outcome.get("result") == "rejected"):
                        await self._recover_final_command_reply_delivery(
                            repo, pr_number, comment_id,
                            known_outcome=known_outcome,
                        )
                    else:
                        await self._post_command_error_notice(
                            repo, pr_number, comment_id, cmd,
                            f"command-error-{_command_kind(cmd)}",
                        )
                    result = await self._read_final_command_result(
                        repo, pr_number, comment_id,
                    )
                    if (isinstance(known_outcome, dict)
                            and known_outcome.get("result") == "rejected"
                            and result != "rejected"):
                        result = None
                if result is not None:
                    await self._consume_final_command_reply(
                        repo, pr_number, comment_id,
                    )
                else:
                    self._finish_recent_command(
                        repo, pr_number, comment_id,
                        failure_reason="dispatch_outcome_unknown_final_reply_not_confirmed",
                        retryable=True,
                    )
                return
            except Exception as e:
                exception_code = _exception_code(e)
                normalized_code = _stable_error_code(exception_code)
                if normalized_code in _REJECTION_CODES:
                    take_reply_delivery = getattr(
                        self.controller, "take_command_reply_delivery", None,
                    )
                    if (callable(take_reply_delivery)
                            and not asyncio.iscoroutinefunction(take_reply_delivery)):
                        take_reply_delivery(repo, pr_number, comment_id)
                    take_reply_outcome = getattr(
                        self.controller, "take_command_reply_outcome", None,
                    )
                    known_outcome = (
                        take_reply_outcome(repo, pr_number, comment_id)
                        if callable(take_reply_outcome)
                        and not asyncio.iscoroutinefunction(take_reply_outcome)
                        else None
                    )
                    result = await self._read_final_command_result(
                        repo, pr_number, comment_id,
                    )
                    if (result is None or (
                            isinstance(known_outcome, dict)
                            and known_outcome.get("result") == "rejected"
                            and result != "rejected")):
                        if (isinstance(known_outcome, dict)
                                and known_outcome.get("result") == "rejected"):
                            await self._recover_final_command_reply_delivery(
                                repo, pr_number, comment_id,
                                known_outcome=known_outcome,
                            )
                        else:
                            await self._post_command_error_notice(
                                repo, pr_number, comment_id, cmd,
                                f"command-error-{_command_kind(cmd)}",
                            )
                        result = await self._read_final_command_result(
                            repo, pr_number, comment_id,
                        )
                        if (isinstance(known_outcome, dict)
                                and known_outcome.get("result") == "rejected"
                                and result != "rejected"):
                            result = None
                    if result is not None:
                        await self._consume_final_command_reply(
                            repo, pr_number, comment_id,
                        )
                    else:
                        self._finish_recent_command(
                            repo, pr_number, comment_id,
                            failure_reason="dispatch_outcome_unknown_final_reply_not_confirmed",
                            retryable=True,
                        )
                    return
                take_reply_outcome = getattr(
                    self.controller, "take_command_reply_outcome", None,
                )
                known_outcome = (
                    take_reply_outcome(repo, pr_number, comment_id)
                    if callable(take_reply_outcome)
                    and not asyncio.iscoroutinefunction(take_reply_outcome)
                    else None
                )
                result = await self._recover_final_command_reply_delivery(
                    repo, pr_number, comment_id,
                    known_outcome=known_outcome,
                )
                if result is not None:
                    await self._consume_final_command_reply(
                        repo, pr_number, comment_id,
                    )
                    return
                self._finish_recent_command(
                    repo, pr_number, comment_id,
                    failure_reason=(
                        "dispatch_outcome_unknown_"
                        + _github_failure_reason(e)
                        + "_final_reply_not_confirmed"
                    ),
                    retryable=True,
                )
                logger.error(
                    "command handler outcome unknown command=%s comment_id=%s repo=%s pr=%s error=%s; automatic replay suppressed",
                    cmd.kind, comment_id, repo, pr_number, _github_failure_reason(e),
                )
                return

    async def _consume_comment_cursor(self, repo: str, pr_number: int, comment_id: int) -> bool:
        """Advance and confirm the cursor without changing business lifecycle state."""
        if type(comment_id) is not int or comment_id <= 0:
            return False

        try:
            state = await self.proxy.read_hidden_state(repo, pr_number)
        except Exception as e:
            logger.warning(
                "watcher consume cursor read %s#%s failure_reason=%s",
                repo, pr_number, _github_failure_reason(e),
            )
            return False
        if not isinstance(state, dict):
            return False
        cursor = state.get("last_processed_comment_id")
        if type(cursor) is not int or cursor < 0:
            return False
        if cursor >= comment_id:
            return True
        try:
            persisted = await self.proxy.persist_cursor(repo, pr_number, comment_id)
        except Exception as e:
            logger.warning(
                "watcher consume cursor write %s#%s failure_reason=%s",
                repo, pr_number, _github_failure_reason(e),
            )
            return False
        if not isinstance(persisted, dict):
            return False
        persisted_cursor = persisted.get("last_processed_comment_id")
        return type(persisted_cursor) is int and persisted_cursor >= comment_id
