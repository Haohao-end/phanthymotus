from unittest.mock import AsyncMock, Mock

import pytest

from agents.deploy_approval.evidence_record_backend import EvidenceRecordBackendError
from agents.deploy_approval.github_state_proxy import GitHubStateProxy, GitHubStateProxyError
from agents.deploy_approval.service import DeployController


@pytest.mark.asyncio
@pytest.mark.parametrize('body', ['Machine: available', 'Acceptance: passed'])
async def test_cos_outage_preserves_core_projection(body, caplog):
    proxy = object.__new__(GitHubStateProxy)
    backend = Mock()
    backend.configured.return_value = True
    backend.read = AsyncMock(side_effect=EvidenceRecordBackendError('offline'))
    proxy._record_backend = lambda: backend
    proxy.read_evidence_records = proxy._read_internal_evidence_records
    controller = object.__new__(DeployController)
    controller.proxy = proxy
    assert await controller._render_evidence_projection('org/repo', 1, {}, body) == body
    backend.read.assert_awaited_once_with('org/repo', 1)
    assert 'EvidenceRecordBackendError' in caplog.text
    backend.read.side_effect = GitHubStateProxyError('core failure')
    with pytest.raises(GitHubStateProxyError, match='core failure'):
        await controller._render_evidence_projection('org/repo', 1, {}, body)
