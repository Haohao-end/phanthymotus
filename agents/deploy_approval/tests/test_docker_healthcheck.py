import shlex
from pathlib import Path
from unittest.mock import patch

import pytest


@pytest.mark.parametrize('mode,override,expected', [
    ('production', None, 25001), ('dev', None, 25011),
    ('production', '32123', 32123), ('dev', '31234', 31234),
])
@pytest.mark.parametrize('status', [200, 503])
def test_docker_healthcheck(monkeypatch, mode, override, expected, status):
    monkeypatch.setenv('DEPLOY_APPROVAL_MODE', mode)
    monkeypatch.delenv('APP_PORT', raising=False)
    if override:
        monkeypatch.setenv('APP_PORT', override)
    dockerfile = (Path(__file__).parents[1] / 'Dockerfile').read_text()
    cmd = dockerfile.split('HEALTHCHECK ', 1)[1].split('CMD ', 1)[1].splitlines()[0]
    python, flag, probe = shlex.split(cmd)
    assert (python, flag) == ('python3', '-c')
    with patch('http.client.HTTPConnection') as connection:
        client = connection.return_value
        client.getresponse.return_value.status = status
        with pytest.raises(SystemExit) as result:
            exec(probe, {})
        connection.assert_called_once_with('127.0.0.1', expected, timeout=3)
        client.request.assert_called_once_with('GET', '/healthz')
        assert result.value.code == (0 if status == 200 else 1)
