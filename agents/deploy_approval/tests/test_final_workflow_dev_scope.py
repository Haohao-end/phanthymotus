import sys
from types import ModuleType
from unittest.mock import AsyncMock, call, patch

import pytest

from agents.deploy_approval.comments import _failed_next_action, _workflow_lines
from agents.deploy_approval.config import Config, DEFAULT_GITHUB_REPOS
from agents.deploy_approval.github_command_watcher import GitHubCommandWatcher
from agents.deploy_approval.policy import Policy

with patch.dict(sys.modules, {'uvicorn': ModuleType('uvicorn')}):
    from agents.deploy_approval.server import _install_dev_pr_read_scope, _resolve_active_repos


REPOS = list(DEFAULT_GITHUB_REPOS)


def test_failed():
    text = _workflow_lines('failed', failed_stage='acceptance')
    assert 'Next' not in text and '[ ] 8. Deployment accepted' in text
    assert text.count('[x]') == 7
    action = '\n'.join(_failed_next_action(failed_stage='acceptance'))
    for word in ('没有通过', '修复', 'commit', '/request_bot_review'):
        assert word in action
    assert '/approve_deploy' not in action and '/record_test' not in action


def test_success_without_video():
    text = _workflow_lines('succeeded', evidence_complete=False)
    assert '[x] 8. Deployment accepted' in text and 'Next' not in text
    assert 'https://' not in text


@pytest.mark.parametrize('stage,step', [('deploy-ready', 4), ('testing', 7), ('acceptance-required', 7)])
def test_next(stage, step):
    lines = _workflow_lines(stage).splitlines()
    assert [s.split('[ ] ')[1][:2] for s in lines if 'Next' in s] == [f'{step}.']
    if stage == 'deploy-ready':
        assert '[x] 3.' in _workflow_lines(stage, direct_approved=True)
    else:
        assert 'Next' not in _workflow_lines(stage, runtime_blocked=True)


@pytest.mark.asyncio
@pytest.mark.parametrize('target', [*REPOS, None])
async def test_policy_and_pr_scope(target):
    cfg = Config()
    number = 1573
    if target:
        cfg.deploy_approval_mode = 'dev'
        cfg.dev_pr = f'{target}#{number}'
    gh = AsyncMock()
    gh.list_installation_repositories.return_value = REPOS
    gh.get_repository_file_at_ref.side_effect = OSError('offline')
    gh.get_pr.return_value = {'number': number, 'state': 'open'}
    get_pr, listing = gh.get_pr, gh.list_open_prs
    _install_dev_pr_read_scope(gh, cfg)
    cfg.active_repos = await _resolve_active_repos(gh, REPOS, cfg)
    cfg.auth_valid = True
    expected = [target] if target else REPOS
    policy = Policy(cfg)
    watcher = GitHubCommandWatcher(cfg, AsyncMock(), AsyncMock(), gh, AsyncMock())
    for cycle in range(2):
        if cycle:
            await watcher._refresh_active_repos()
            gh.list_installation_repositories.assert_awaited()
        assert cfg.auth_valid and cfg.active_repos == cfg.policy_active_repos == expected
        for repo in REPOS:
            await policy.refresh_if_due(repo, gh)
            if target:
                assert watcher._development_pr_allowed(repo, number) == (repo == target)
                assert not watcher._development_pr_allowed(repo, number + 1)
                await gh.list_open_prs(repo)
    reads = gh.get_repository_file_at_ref.await_args_list
    assert {c.args for c in reads} == {(r, f) for r in expected for f in ('machines.yaml', 'test_reviewers.yaml')}
    assert all(c.kwargs['ref'] == 'main' for c in reads)
    if target:
        listing.assert_not_awaited()
        assert get_pr.await_args_list == [call(target, number)] * 2
    else:
        states = policy._repository_policies._repositories
        assert states[REPOS[0]] is not states[REPOS[1]]


@pytest.mark.asyncio
@pytest.mark.parametrize('scope', ['', 'bad', 'other/project#1', REPOS[0] + '#0'])
async def test_invalid(scope):
    cfg = Config(deploy_approval_mode='dev', dev_pr=scope)
    gh = AsyncMock()
    gh.list_installation_repositories.return_value = REPOS
    with pytest.raises(ValueError):
        await _resolve_active_repos(gh, REPOS, cfg)
    assert not cfg.policy_active_repos


@pytest.mark.asyncio
async def test_uninstalled():
    cfg = Config(deploy_approval_mode='dev', dev_pr=REPOS[0] + '#72')
    gh = AsyncMock()
    gh.list_installation_repositories.return_value = REPOS[1:]
    assert await _resolve_active_repos(gh, REPOS, cfg) == []
    assert cfg.policy_active_repos == []
