from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from ..service import DeployController, comments_mod, utc_now
from . import test_new_head_round_isolation as fixtures
from .test_new_head_round_isolation import REPO, PR, NEW, BOT, OWNER

pytestmark = pytest.mark.asyncio
IP = "10.10.10.1"
SOURCE = fixtures.BUILD_ID_NEW + 100


class Store(fixtures.FakeProxy):
    fault = None

    def row(self, cid, body, user=BOT):
        return dict(id=cid, body=body, user=user, created_at="2026-11-10T12:00:00Z",
                    updated_at="2026-11-10T12:00:00Z", issue_url=f"{self.base}/{PR}",
                    url=f"{self.base}/comments/{cid}")

    async def get_issue_labels(self, *args):
        return []

    async def post_issue_comment(self, repo, number, body):
        row = self.row(SOURCE + 10 + len(self.posts), body)
        self.posts.append(row)
        self.review_comments.append(row)
        if self.fault == "post":
            raise TimeoutError
        return row

    async def update_comment(self, repo, cid, body):
        self.patches.append(cid)
        if self.fault == "before":
            raise TimeoutError
        next(c for c in self.review_comments if c["id"] == cid)["body"] = body
        if self.fault == "after":
            raise TimeoutError


async def setup():
    p = Store(fixtures._review_required_state(), status="review-required",
              review_comments=fixtures._new_run_complete())
    config = fixtures.make_config(github_repos=[REPO], active_repos=[REPO],
                                  review_comment_author_id=fixtures.REVIEW_AGENT_ID,
                                  review_comment_author_login=fixtures.REVIEW_AGENT_LOGIN)
    p.base = config.github_api_url.rstrip("/") + f"/repos/{REPO}/issues"
    p.patches = []
    github = SimpleNamespace(resolve_commit_sha=AsyncMock(return_value=NEW),
                             get_issue_comments=p.get_issue_comments)
    ctl = DeployController(config, p, fixtures.Policy(config), github)
    await ctl.reconcile_pr(REPO, PR, defer_machine_projection=True)
    assert p.state["status"] == "deploy-ready"
    machine = SimpleNamespace(alias="box", owners=[OWNER["login"]], node_id="node", node_host=IP, feishu_number="001")
    ctl.policy = SimpleNamespace(
        get_machine=lambda *a, **kw: machine, get_machines=lambda **kw: [machine],
        get_machine_endpoints=lambda *a: [IP], machine_projection_version=lambda repo: "v1",
        repo_policy_status=lambda repo: dict(authorized=True, machines_configured=True),
        machine_identity=lambda *a: dict(confirmed=True, stale=False, number="001",
                                         brand="x", model="x", addresses=[dict(ip=IP)]))
    return ctl, p


async def prepared():
    ctl, p = await setup()
    s = p.state
    comp = s["components"][0]
    cid = comp["component_id"]
    comp["runtime_id"] = "driver"
    identity = ctl._deployment_identity_binding(ctl.policy.get_machine(), REPO)
    actor = OWNER["login"]
    attempt = dict(comment_id=SOURCE, machine="box", actor=actor, outcome="uncertain",
                   preflight=[dict(component_id=cid, runtime_id="driver", running_image="old")], health=[])
    args = dict(node_host=IP, machine="box", node_id="node", actor=actor,
                round_id=s["round_id"], pending_component_ids=[], **identity)
    s.update(status="testing", approve_attempts=[attempt], approve_attempts_total=1,
             command=dict(kind="approve_deploy", phase="completed", comment_id=SOURCE, args=args),
             last_processed_comment_id=SOURCE,
             deployments=[dict(machine="box", ip=IP, component_ids=[cid], phase="deployed", **identity)])
    check = ctl._runtime_check_record("box", IP, comp, "driver", comp["image_ref"], "match",
                                      utc_now(), deployment_identity_binding=identity["identity_binding"])
    s["runtime_checks"] = [check]
    reply = p.row(SOURCE + 1, f"{comments_mod.BOT_MARKER}\n<!-- deploy-approval-result:uncertain -->\n"
                  f"<!-- deploy-approval-reply-to-comment:{SOURCE} -->\n\n待确认")
    p.review_comments.extend([p.row(SOURCE, "/approve_deploy", OWNER), reply])
    return ctl, p, s, check, reply


@pytest.mark.parametrize("later", ["approve_deploy", "request_acceptance", "record_test", "success"])
async def test_restart(later):
    ctl, p, s, check, reply = await prepared()
    p.fault = "before"
    await ctl._retry_recovered_reply(REPO, PR, s)
    assert p.patches == [SOURCE + 1]
    if later != "approve_deploy":
        s["command"].update(kind=later, comment_id=SOURCE + 2, args=dict(round_id=s["round_id"]))
        s["last_processed_comment_id"] = SOURCE + 2
        s["acceptance_request"] = dict(status="pending", round_id=s["round_id"], head_sha=NEW)
    if later == "record_test":
        s.update(status="failed", test_result="fail")
        s["command"]["args"] = dict(result="fail")
    if later == "success":
        s.update(status="succeeded", test_result="pass")
        s["command"].update(kind="record_test", args=dict(result="pass"))
    p.fault = "after"
    restarted = DeployController(ctl.config, p, ctl.policy, ctl.github)
    for row, key in [(check, "observed_image"), (check, "deployment_identity_binding"),
                     (check, "ip"), (check, "runtime_id"), (s["deployments"][0], "phase")]:
        old = row[key]
        row[key] = "wrong"
        await restarted._retry_recovered_reply(REPO, PR, s)
        row[key] = old
    assert len(p.patches) == 1
    for _ in range(2):
        await restarted.reconcile_pr(REPO, PR, defer_machine_projection=True)
    assert p.patches == [SOURCE + 1] * 2 and not p.posts
    assert "result:accepted" in reply["body"]
    assert ("/request_acceptance" in reply["body"]) == (later == "approve_deploy")
    if later == "success":
        assert "验收已通过" in reply["body"] and p.state["test_result"] == "pass"
    if later == "request_acceptance":
        assert "等待验收" in reply["body"]
    if later == "record_test":
        assert "验收失败" in reply["body"] and p.state["status"] == "failed"


async def test_missing_ip():
    ctl, p, s, check, reply = await prepared()
    p.review_comments.remove(reply)
    p.review_comments[-1]["body"] = f"/approve_deploy machine={IP}"
    s["approve_attempts"].append(dict(s["approve_attempts"][0], comment_id=SOURCE - 1))
    p.fault = "post"
    for _ in range(2):
        await ctl.reconcile_pr(REPO, PR, defer_machine_projection=True)
    assert len(p.posts) == 1 and not p.patches
    assert "result:accepted" in p.posts[0]["body"] and "/request_acceptance" in p.posts[0]["body"]


async def test_closed():
    ctl, p, s, check, reply = await prepared()
    for key, value in [("checked_at", "2000-01-01T00:00:00Z"), ("identity_reason", "snapshot_unavailable"),
                       ("status", "identity_changed"), ("target_image", "wrong")]:
        with pytest.MonkeyPatch.context() as m:
            m.setitem(check, key, value)
            await ctl.reconcile_pr(REPO, PR, defer_machine_projection=True)
            assert not p.posts and not p.patches
    attempt = s["approve_attempts"][0]
    for extra in [attempt, dict(attempt, comment_id=SOURCE + 1, outcome="accepted")]:
        s["approve_attempts"].append(extra)
        await ctl._retry_recovered_reply(REPO, PR, s)
        s["approve_attempts"].pop()
    p.review_comments.append(dict(reply, id=SOURCE + 2, url=f"{p.base}/comments/{SOURCE + 2}"))
    await ctl._retry_recovered_reply(REPO, PR, s)
    p.review_comments.pop()
    reply["user"] = OWNER
    await ctl._retry_recovered_reply(REPO, PR, s)
    p.get_issue_comments = AsyncMock(side_effect=TimeoutError)
    await ctl._retry_recovered_reply(REPO, PR, s)
    assert not p.posts and not p.patches


async def test_oscillation():
    ctl, p = await setup()
    s = p.state
    ids = [s["components"][0]["component_id"]]

    async def send(ip):
        groups = [dict(alias="box", component_ids=ids, compatible_component_ids=ids,
                       required_component_ids=ids, identity_confirmed=True, repo_authorized=True,
                       owners=["owner"], verified_endpoints=[dict(ip=ip, component_ids=ids)])] if ip else []
        return await ctl._post_deploy_ready_notice(
            REPO, PR, head_sha=NEW, round_id=s["round_id"], review_evidence=s["review_evidence"],
            components=s["components"], verified_groups=groups, projection_version=ctl.policy.machine_projection_version(REPO))

    assert await send(None)
    p.fault = "after"
    for ip in (IP, None, IP, "10.10.10.2", "10.10.10.2"):
        assert await send(ip)
    assert len(p.posts) == 1 and len(p.patches) == 4
    assert "10.10.10.2" in p.posts[0]["body"] and "@owner" not in p.posts[0]["body"]
    ctl = DeployController(ctl.config, p, ctl.policy, ctl.github)
    for i, ip in enumerate((IP, IP, "10.10.10.2", IP)):
        ctl.policy.machine_projection_version = lambda repo, v=str(i): v
        assert await send(ip)
    assert len(p.posts) == 1 and len(p.patches) == 7
    s["round_id"] = f"{NEW}-{SOURCE}"
    assert await send(None)
    assert len(p.posts) == 2


async def test_old_head_notice():
    import hashlib

    ctl, p = await setup()
    s = p.state
    evidence = s["review_evidence"]
    fingerprint = hashlib.sha256(repr(sorted(ctl._review_evidence_identity(evidence).items())).encode()).hexdigest()
    text = "Previous deployment"
    identity = "\0".join((REPO, str(PR), fixtures.OLD, s["round_id"], "deploy-ready",
                          str(evidence["build_comment_id"]), fingerprint, hashlib.sha256(text.encode()).hexdigest()))
    marker = hashlib.sha256(identity.encode()).hexdigest()
    body = f"{comments_mod.BOT_MARKER}\n<!-- deploy-approval-notice:v1:{marker} -->\n\n{text}"
    old = p.row(SOURCE, body)
    p.review_comments.append(old)
    assert await ctl._post_deploy_ready_notice(
        REPO, PR, head_sha=NEW, round_id=s["round_id"], review_evidence=evidence,
        components=s["components"], verified_groups=[], projection_version="v1")
    assert len(p.posts) == 1 and not p.patches
    assert old["body"] == body


@pytest.mark.parametrize("case", ["unrelated", "ambiguous", "failed", "replaced"])
async def test_attempt_identity(case):
    ctl, p, s, _, reply = await prepared()
    newer = dict(s["approve_attempts"][0], comment_id=SOURCE + 2)
    if case == "unrelated":
        newer["machine"] = "other"
    elif case == "failed":
        newer["outcome"] = "failed"
    ctl._record_approve_attempt(s, newer)
    p.review_comments.append(p.row(SOURCE + 2, "/approve_deploy", OWNER))
    s["last_processed_comment_id"] = SOURCE + 3
    if case == "replaced":
        s["command"]["comment_id"] = SOURCE + 3
    else:
        s["command"] = dict(kind="request_acceptance", phase="completed", comment_id=SOURCE + 3,
                            args=dict(round_id=s["round_id"]))
        s["acceptance_request"] = dict(status="pending", round_id=s["round_id"], head_sha=NEW)
    await ctl.reconcile_pr(REPO, PR, defer_machine_projection=True)
    assert not p.posts
    assert p.patches == ([reply["id"]] if case == "unrelated" else [])


@pytest.mark.parametrize("fault", ["post", "after"])
async def test_timeout_readback(fault):
    ctl, p, s, _, reply = await prepared()
    ctl.config.evidence_public_base_url = "https://deploy-approval-evidence.pages.dev"
    if fault == "post":
        p.review_comments.remove(reply)
    p.fault = fault
    events = []
    for name in ("get_comment", "get_issue_comments", "post_issue_comment", "update_comment"):
        async def record(*args, method=getattr(p, name), key=name):
            events.append((key, args[1]))
            return await method(*args)
        setattr(p, name, record)
    await ctl._retry_recovered_reply(REPO, PR, s)
    if fault == "post":
        assert events[-1] == ("get_issue_comments", PR) and len(p.posts) == 1
        reply = p.posts[0]
    else:
        assert events[-1] == ("get_comment", reply["id"]) and p.patches == [reply["id"]]
    body = reply["body"]
    assert "result:accepted" in body and "/request_acceptance" in body
    assert "完全可选" in body and ctl.config.evidence_public_base_url in body
    assert "本轮部署机器负责人" in body and OWNER["login"] in body


async def test_refresh_failure():
    ctl, p, s, _, reply = await prepared()
    ctl._get_machine_groups_for_components = lambda *args: []
    ctl._machine_groups_verify_endpoints = AsyncMock(side_effect=TimeoutError)
    await ctl.reconcile_pr(REPO, PR, defer_machine_projection=False)
    ctl._machine_groups_verify_endpoints.assert_awaited_once()
    assert not p.posts and not p.patches and "result:uncertain" in reply["body"]


async def test_current_recovery_without_history():
    ctl, p, s, check, reply = await prepared()
    s.update(approve_attempts=[], approve_attempts_total=0)
    ids = set(s["deployments"][0]["component_ids"])
    await ctl._retry_recovered_reply(REPO, PR, s)
    with pytest.MonkeyPatch.context() as m:
        m.setitem(check, "observed_image", "wrong")
        await ctl._send_recovered_reply(REPO, PR, s, SOURCE, ids)
    assert not p.posts and not p.patches
    for _ in range(2):
        await ctl._send_recovered_reply(REPO, PR, s, SOURCE, ids)
    assert p.patches == [reply["id"]] and not p.posts
    assert "result:accepted" in reply["body"] and "/request_acceptance" in reply["body"]
