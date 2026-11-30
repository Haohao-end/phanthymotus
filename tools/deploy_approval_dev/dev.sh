#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CONFIG_DIR=${DEPLOY_APPROVAL_CONFIG_DIR:-"$HOME/.config/phanthymotus-dev/server-snapshot"}
DEFAULT_PYTHON="$HOME/.config/phanthymotus/deploy-approval/venv/bin/python"
if [ -n "${DEPLOY_APPROVAL_DEV_PYTHON:-}" ]; then
    PYTHON=$DEPLOY_APPROVAL_DEV_PYTHON
elif [ -x "$DEFAULT_PYTHON" ]; then
    PYTHON=$DEFAULT_PYTHON
else
    PYTHON=$(command -v python3.12 || true)
fi

if [ -z "$PYTHON" ] || [ ! -x "$PYTHON" ]; then
    printf '%s\n' "Python 3.12 is unavailable; set DEPLOY_APPROVAL_DEV_PYTHON to a local Python 3.12 executable." >&2
    exit 2
fi
PYTHON_VERSION=$($PYTHON -c 'import platform; print(platform.python_version())')
if [ "$PYTHON_VERSION" != "3.12.14" ]; then
    printf '%s\n' "Deploy Approval requires local Python 3.12.14; found $PYTHON_VERSION." >&2
    exit 2
fi

export PYTHONDONTWRITEBYTECODE=1
export DEPLOY_APPROVAL_CONFIG_DIR="$CONFIG_DIR"
exec "$PYTHON" "$SCRIPT_DIR/devctl.py" "$@"
