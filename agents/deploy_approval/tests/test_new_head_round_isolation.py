"""Regressions: an open PR must open an independent round for a new HEAD.

Every external boundary (GitHub, evidence backend, caches) is an in-memory
fake here.  These tests drive the production ``DeployController.reconcile_pr``
and the real Review comment parser; no business logic is reimplemented.
"""
from __future__ import annotations

import copy
import hashlib
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from .. import comments as comments_mod
from ..evidence_models import round_id_for_state
from ..github_state_proxy import (
    _build_hidden_state_body,
    _build_history_block,
    _validate_hidden_state,
)
from ..policy import Policy
from ..service import DeployController
from .conftest import make_config


CORE_REPO = "4paradigm/phanthymotus"
REPO = "4paradigm/phanthymotus-driver"
PR = 834
OLD = "1" * 40
NEW = "2" * 40
OLD_PREFIX = OLD[:12]
NEW_PREFIX = NEW[:12]
REVIEW_AGENT_ID = "7950763"
REVIEW_AGENT_LOGIN = "review-agent-bot"
REVIEW_AGENT = {"id": int(REVIEW_AGENT_ID), "login": REVIEW_AGENT_LOGIN, "type": "Bot"}
OWNER = {"id": 1, "login": "Haohao-end", "type": "User"}
BOT = {"id": 329464071, "login": "4pd-pr-assistant[bot]", "type": "Bot"}

OLD_IMAGE = (
    "bj-warehouse.tencentcloudcr.com/phanthy-motus/"
    "drivers/realman/rm75-6f-v:release.261211.fa1d335"
)
NEW_IMAGE = (
    "bj-warehouse.tencentcloudcr.com/phanthy-motus/"
    "drivers/realman/rm75-6f-v:release.261214.6afb4bb"
)
DRIVER_PATH = "realman/rm75_6f_v"
API = "https://api.github.com"

BUILD_ID_OLD = 200
CODE_ID_OLD = 210
REQUEST_ID = 230
BUILD_ID_NEW = 240
CODE_ID_NEW = 260


def _comment(comment_id, body, created_at, updated_at=None, user=None):
    return {
        "id": comment_id,
        "body": body,
        "created_at": created_at,
        "updated_at": updated_at or created_at,
        "url": f"{API}/repos/{REPO}/issues/comments/{comment_id}",
        "issue_url": f"{API}/repos/{REPO}/issues/{PR}",
        "user": copy.deepcopy(user or REVIEW_AGENT),
    }


def _build_body(prefix, image):
    return (
        "<!-- pr-review-agent -->\n\n"
        "## PR Review Agent — Build Result\n\n"
        f"Commit: `{prefix}`\n\n"
        "All builds succeeded.\n\n"
        "| Target | Status | Version | Took |\n"
        "| ------ | ------ | ------- | ---- |\n"
        f"| {DRIVER_PATH} | :white_check_mark: Success | "
        f"`{image.rsplit(':', 1)[-1]}` | 10s |\n\n"
        "### Images\n\n"
        f"**{DRIVER_PATH}**\n\n"
        "```\n"
        f"{image}\n"
        "```\n"
    )


def _code_review_body(prefix):
    return (
        "<!-- pr-review-agent -->\n\n"
        "## PR Review Agent — Code Review\n\n"
        f"Commit: `{prefix}`\n\n"
        "No blocking findings.\n"
    )


def _review_request():
    return _comment(
        REQUEST_ID, "/request_bot_review force realman/rm75_6f_v",
        "2026-12-14T10:10:00Z", user=OWNER,
    )


def _old_run():
    return [
        _comment(BUILD_ID_OLD, _build_body(OLD_PREFIX, OLD_IMAGE),
                 "2026-12-13T09:00:00Z", "2026-12-13T09:01:00Z"),
        _comment(CODE_ID_OLD, _code_review_body(OLD_PREFIX),
                 "2026-12-13T09:03:00Z"),
    ]


def _new_run_without_review():
    return [
        _review_request(),
        _comment(BUILD_ID_NEW, _build_body(NEW_PREFIX, NEW_IMAGE),
                 "2026-12-14T10:20:00Z", "2026-12-14T10:20:01Z"),
    ]


def _new_run_complete():
    return [
        *_new_run_without_review(),
        _comment(CODE_ID_NEW, _code_review_body(NEW_PREFIX),
                 "2026-12-14T10:30:00Z"),
    ]


def _old_component(status="succeeded"):
    return {
        "component_id": "round-one-component",
        "target": "driver",
        "driver_path": DRIVER_PATH,
        "variant": "",
        "review_image_tag": OLD_IMAGE,
        "image_ref": OLD_IMAGE,
        "resolved_platform": "linux/arm64",
    }


def _old_state(*, status="succeeded", test_result="pass"):
    return {
        "version": 1,
        "head_sha": OLD,
        "round_id": f"{OLD}-{BUILD_ID_OLD}",
        "round_started_at": "2026-12-13T08:00:00Z",
        "status": status,
        "review_evidence": {
            "build_comment_id": BUILD_ID_OLD,
            "build_comment_updated_at": "2026-12-13T09:01:00Z",
            "commit_prefix": OLD_PREFIX,
            "resolved_head_sha": OLD,
            "test_comment_id": 0,
            "test_comment_updated_at": "",
            "code_review_comment_id": CODE_ID_OLD,
            "code_review_comment_updated_at": "2026-12-13T09:03:00Z",
            "review_author_id": REVIEW_AGENT_ID,
        },
        "components": [_old_component()],
        "deployments": [{
            "machine": "rm75-014",
            "ip": "10.0.0.7",
            "component_ids": ["round-one-component"],
            "phase": "deployed",
        }],
        "approve_attempts": [],
        "approve_attempts_total": 0,
        "approve_attempts_truncated": False,
        "case_results": {},
        "test_result": test_result,
        "cos": {"object_key": "", "sha256": "", "size": 0},
        "command": {
            "comment_id": 231,
            "kind": "record_test",
            "phase": "completed",
            "args": {"result": test_result},
        },
        "last_processed_comment_id": 231,
        "round_archive": None,
    }


def _review_required_state():
    return {
        "version": 1,
        "head_sha": NEW,
        "round_id": f"{NEW}-231",
        "round_started_at": "2026-12-14T10:00:00Z",
        "status": "review-required",
        "review_evidence": {},
        "components": [],
        "deployments": [],
        "approve_attempts": [],
        "approve_attempts_total": 0,
        "approve_attempts_truncated": False,
        "case_results": {},
        "test_result": "",
        "cos": {"object_key": "", "sha256": "", "size": 0},
        "command": {
            "comment_id": 231,
            "kind": "",
            "phase": "completed",
            "args": {},
        },
        "last_processed_comment_id": 231,
        "round_archive": None,
    }


def _seeded_visible(status):
    events = _build_history_block([
        {"event": "Lifecycle initialized",
         "lifecycle": "`none` → `review-required`",
         "timestamp": "2026-12-13 08:00:00"},
        {"event": "Round one deployment was verified",
         "lifecycle": "`deploy-ready` → `testing`",
         "timestamp": "2026-12-13 09:10:00"},
    ])
    return "\n".join([
        comments_mod.BOT_MARKER,
        comments_mod.lifecycle_marker(REPO, PR),
        "### Deploy Approval — Lifecycle",
        "",
        f"**Status:** `{status}`",
        f"**Bound HEAD:** `{OLD[:7]}`",
        f"**Repository:** `{REPO}`",
        "",
        "### History",
        "",
        events,
    ])


class FakeProxy:
    """In-memory GitHub + evidence backend; every call stays offline."""

    def __init__(self, state, *, status="succeeded", review_comments=(),
                 pr_head=None):
        self.state = copy.deepcopy(state)
        self.review_comments = [copy.deepcopy(c) for c in review_comments]
        self.lifecycle_id = 42
        self.lifecycle_body = None
        if self.state is not None:
            self.lifecycle_body = _build_hidden_state_body(
                _seeded_visible(status), self.state,
            )
        self.evidence_records: list[dict] = []
        self.writes: list[dict] = []
        self.labels: list[str] = []
        self.posts: list[dict] = []
        self.pr_head = pr_head or (
            self.state["head_sha"] if self.state else OLD)
        self.pr = {
            "number": PR,
            "state": "open",
            "merged": False,
            "draft": False,
            "head": {"sha": self.pr_head},
            "base": {"repo": {"full_name": REPO}},
            "user": copy.deepcopy(OWNER),
        }

    # ── GitHub reads ──
    async def read_hidden_state(self, repo, pr_number):
        return copy.deepcopy(self.state)

    async def get_pr(self, repo, pr_number):
        return copy.deepcopy(self.pr)

    async def find_trusted_lifecycle_comment(self, repo, pr_number):
        if self.lifecycle_body is None:
            return None
        return {"id": self.lifecycle_id, "body": self.lifecycle_body,
                "user": copy.deepcopy(BOT)}

    async def get_issue_comments(self, repo, pr_number):
        rows = list(copy.deepcopy(self.review_comments))
        if self.lifecycle_body is not None:
            rows.append({"id": self.lifecycle_id, "body": self.lifecycle_body,
                         "user": copy.deepcopy(BOT)})
        return rows

    async def get_comment(self, repo, comment_id):
        if comment_id == self.lifecycle_id:
            return await self.find_trusted_lifecycle_comment(repo, PR)
        return next((copy.deepcopy(c) for c in self.review_comments
                     if c["id"] == comment_id), None)

    async def collaborator_permission(self, repo, login):
        return "admin"

    @staticmethod
    def is_bot_comment(comment):
        return (isinstance(comment, dict)
                and isinstance(comment.get("user"), dict)
                and comment["user"].get("type") == "Bot")

    # ── GitHub writes ──
    async def write_hidden_state(self, repo, pr_number, visible, state,
                                 expected_comment=None):
        if expected_comment is not None:
            current = ((self.lifecycle_id, self.lifecycle_body)
                       if self.lifecycle_body is not None else (None, None))
            if tuple(expected_comment) != current:
                raise AssertionError("unexpected lifecycle comment CAS mismatch")
        _validate_hidden_state(state)
        self.state = copy.deepcopy(state)
        self.lifecycle_body = _build_hidden_state_body(visible, state)
        self.writes.append(copy.deepcopy(state))
        return {"id": self.lifecycle_id}

    async def project_status_label(self, repo, pr_number, status):
        self.labels.append(status)

    async def post_issue_comment(self, repo, pr_number, body):
        self.posts.append({"body": body})
        return {"id": 9000 + len(self.posts)}

    # ── Evidence backend ──
    async def read_evidence_records(self, repo, pr_number):
        return copy.deepcopy(self.evidence_records)

    async def write_evidence_record(self, repo, pr_number, kind, key, data):
        raw = json.dumps(data, sort_keys=True, ensure_ascii=False).encode()
        digest = hashlib.sha256(raw).hexdigest()
        for record in self.evidence_records:
            if (record["kind"], record["key"]) == (kind, key):
                return copy.deepcopy(record)
        record = {"kind": kind, "key": key, "sha256": digest,
                  "data": copy.deepcopy(data)}
        self.evidence_records.append(record)
        return copy.deepcopy(record)

    # ── Restart simulation ──
    def export(self):
        rebuilt = FakeProxy(self.state, review_comments=self.review_comments)
        rebuilt.lifecycle_body = self.lifecycle_body
        rebuilt.evidence_records = copy.deepcopy(self.evidence_records)
        rebuilt.pr_head = self.pr_head
        rebuilt.pr = copy.deepcopy(self.pr)
        return rebuilt


def _controller(proxy, *, state):
    config = make_config(
        github_repos=[CORE_REPO, REPO],
        active_repos=[CORE_REPO, REPO],
        review_comment_author_id=REVIEW_AGENT_ID,
        review_comment_author_login=REVIEW_AGENT_LOGIN,
    )
    policy = Policy(config)
    policy.machines = {}
    github = SimpleNamespace(
        resolve_commit_sha=AsyncMock(side_effect=lambda repo, prefix:
                                     NEW if prefix.startswith(NEW[:7]) else OLD),
        get_issue_comments=AsyncMock(return_value=[]),
    )
    controller = DeployController(config, proxy, policy, github)

    async def _comments(repo, pr_number):
        return await proxy.get_issue_comments(repo, pr_number)

    github.get_issue_comments.side_effect = _comments
    controller._get_machine_groups_for_components = MagicMock(return_value=[])
    return controller


def _round_archives(proxy):
    return [r["data"] for r in proxy.evidence_records if r["kind"] == "round"]


@pytest.mark.asyncio
async def test_succeeded_new_head_starts_independent_round():
    proxy = FakeProxy(_old_state(status="succeeded", test_result="pass"),
                      status="succeeded", pr_head=NEW)
    controller = _controller(proxy, state=proxy.state)

    await controller.reconcile_pr(REPO, PR, defer_machine_projection=True)

    state = proxy.state
    assert state["head_sha"] == NEW
    assert state["status"] == "review-required"
    assert state["review_evidence"] == {}
    assert state["components"] == []
    assert state["deployments"] == []
    assert state["test_result"] == ""
    assert state["command"]["kind"] == ""
    assert state["command"]["phase"] == "completed"
    assert state["round_id"] == f"{NEW}-231"
    assert state["round_archive"]["round_id"] == f"{OLD}-{BUILD_ID_OLD}"
    # The round-one archive is durably preserved with its original outcome.
    archives = [a for a in _round_archives(proxy)
                if a["round_id"] == f"{OLD}-{BUILD_ID_OLD}"]
    assert archives and all(a["snapshot"]["status"] == "succeeded"
                            for a in archives)
    assert proxy.labels[-1] == "review-required"
    assert "HEAD drift detected" in proxy.lifecycle_body
    assert "Round one deployment was verified" in proxy.lifecycle_body


@pytest.mark.asyncio
async def test_failed_new_head_starts_independent_round():
    proxy = FakeProxy(_old_state(status="failed", test_result="fail"),
                      status="failed", pr_head=NEW)
    controller = _controller(proxy, state=proxy.state)

    await controller.reconcile_pr(REPO, PR, defer_machine_projection=True)

    state = proxy.state
    assert state["head_sha"] == NEW
    assert state["status"] == "review-required"
    assert state["test_result"] == ""
    assert state["deployments"] == []
    assert state["round_archive"]["round_id"] == f"{OLD}-{BUILD_ID_OLD}"
    archives = [a for a in _round_archives(proxy)
                if a["round_id"] == f"{OLD}-{BUILD_ID_OLD}"]
    assert archives and all(a["snapshot"]["status"] == "failed"
                            for a in archives)
    # No approval / deployment / test from the failed round leaks into round two.
    assert state["approve_attempts"] == []
    assert state["case_results"] == {}
    assert state["cos"] == {"object_key": "", "sha256": "", "size": 0}


@pytest.mark.asyncio
async def test_succeeded_same_head_is_untouched():
    state = _old_state(status="succeeded", test_result="pass")
    proxy = FakeProxy(state, status="succeeded")
    controller = _controller(proxy, state=state)

    await controller.reconcile_pr(REPO, PR, defer_machine_projection=True)

    assert proxy.writes == []
    assert proxy.labels == ["succeeded"]
    assert proxy.state["head_sha"] == OLD
    assert proxy.state["status"] == "succeeded"
    assert proxy.state["deployments"] == state["deployments"]
    assert _round_archives(proxy) == []


@pytest.mark.asyncio
async def test_new_head_incomplete_review_stays_review_required():
    proxy = FakeProxy(_review_required_state(), status="review-required",
                      review_comments=_new_run_without_review())
    controller = _controller(proxy, state=proxy.state)

    await controller.reconcile_pr(REPO, PR, defer_machine_projection=True)

    state = proxy.state
    assert state["head_sha"] == NEW
    assert state["status"] != "deploy-ready"
    assert state["status"] in {"review-required", "reviewing"}
    assert state["review_evidence"] == {}
    assert state["components"] == []
    assert state["deployments"] == []
    assert proxy.labels[-1] == state["status"]


@pytest.mark.asyncio
async def test_new_head_complete_review_reaches_deploy_ready():
    proxy = FakeProxy(_review_required_state(), status="review-required",
                      review_comments=_new_run_complete())
    controller = _controller(proxy, state=proxy.state)

    await controller.reconcile_pr(REPO, PR, defer_machine_projection=True)

    state = proxy.state
    assert state["head_sha"] == NEW
    assert state["status"] == "deploy-ready"
    assert state["round_id"] == f"{NEW}-{BUILD_ID_NEW}"
    # Round-two components are the freshly built image, never round one's.
    assert [c["image_ref"] for c in state["components"]] == [NEW_IMAGE]
    assert OLD_IMAGE not in json.dumps(state)
    # No deployment, approval, test or COS metadata inherited from round one.
    assert state["deployments"] == []
    assert state["approve_attempts"] == []
    assert state["case_results"] == {}
    assert state["test_result"] == ""
    assert state["cos"] == {"object_key": "", "sha256": "", "size": 0}
    assert state["review_evidence"]["resolved_head_sha"] == NEW
    assert state["review_evidence"]["build_comment_id"] == BUILD_ID_NEW
    # The intermediate review-required round is archived, not overwritten.
    assert state["round_archive"]["round_id"] == f"{NEW}-231"
    intermediate = [a for a in _round_archives(proxy)
                    if a["round_id"] == f"{NEW}-231"]
    assert intermediate and intermediate[0]["snapshot"]["status"] == (
        "review-required")
    assert OLD_IMAGE not in json.dumps(
        [a for a in _round_archives(proxy)])
    assert "Round one deployment was verified" in proxy.lifecycle_body
    assert proxy.labels[-1] == "deploy-ready"


@pytest.mark.asyncio
async def test_controller_restart_recovers_new_round_without_replay():
    proxy = FakeProxy(_old_state(status="succeeded", test_result="pass"),
                      status="succeeded", pr_head=NEW)
    controller = _controller(proxy, state=proxy.state)

    # First controller observes the HEAD drift only.
    await controller.reconcile_pr(REPO, PR, defer_machine_projection=True)
    assert proxy.state["status"] == "review-required"
    assert proxy.state["head_sha"] == NEW

    # Restart: a new process reads the persisted lifecycle and new review run.
    restarted = proxy.export()
    restarted.review_comments = _new_run_complete()
    controller2 = _controller(restarted, state=restarted.state)

    await controller2.reconcile_pr(REPO, PR, defer_machine_projection=True)

    state = restarted.state
    assert state["head_sha"] == NEW
    assert state["status"] == "deploy-ready"
    assert state["round_id"] == f"{NEW}-{BUILD_ID_NEW}"
    assert [c["image_ref"] for c in state["components"]] == [NEW_IMAGE]
    assert state["deployments"] == []
    # The round-one archive survived the restart and remains discoverable.
    old_archives = [a for a in _round_archives(restarted)
                    if a["round_id"] == f"{OLD}-{BUILD_ID_OLD}"]
    assert old_archives and old_archives[0]["snapshot"]["status"] == "succeeded"
    # No round-one command/deployment was replayed on restart.
    all_posts = [p["body"] for p in restarted.posts]
    assert not any("/approve_deploy" in body for body in all_posts)


@pytest.mark.asyncio
async def test_repeated_scan_is_idempotent():
    proxy = FakeProxy(_review_required_state(), status="review-required",
                      review_comments=_new_run_complete())
    controller = _controller(proxy, state=proxy.state)

    await controller.reconcile_pr(REPO, PR, defer_machine_projection=True)
    assert proxy.state["status"] == "deploy-ready"
    snapshot = copy.deepcopy(proxy.state)
    writes_after_first = len(proxy.writes)
    labels_after_first = list(proxy.labels)

    for _ in range(2):
        await controller.reconcile_pr(REPO, PR, defer_machine_projection=True)

    # No lifecycle comment rewrite, no duplicate deployment, no extra command.
    assert len(proxy.writes) == writes_after_first
    assert proxy.posts == []
    assert proxy.state == snapshot
    assert proxy.state["deployments"] == []
    assert proxy.labels[writes_after_first:] == ["deploy-ready"] * (
        len(proxy.labels) - writes_after_first
    )
    assert labels_after_first[-1] == "deploy-ready"
