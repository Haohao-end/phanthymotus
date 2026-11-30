# Local Deploy Approval Controller

Run the actual repository source locally using Python 3.12.14.

Keep the production Controller stopped during local development.

Private configuration directory:

    ~/.config/phanthymotus-dev/server-snapshot/

Reuse the existing env.json, YAML configuration, GitHub App key
and Feishu OAuth configuration. Keep all credentials outside Git.

Configure the authorized TEST ONLY PR, actor and machine
in the private dev.env file.

## Commands

    bash tools/deploy_approval_dev/dev.sh machines
    bash tools/deploy_approval_dev/dev.sh start
    bash tools/deploy_approval_dev/dev.sh reload
    bash tools/deploy_approval_dev/dev.sh status
    bash tools/deploy_approval_dev/dev.sh readyz
    bash tools/deploy_approval_dev/dev.sh verify
    bash tools/deploy_approval_dev/dev.sh stop

Local endpoint: http://127.0.0.1:25011

Health and business readiness are separate.
Agent Core failures block deployment approval, not process operation.

Development uses real APIs and retains PR, actor, machine and COS isolation.
Machine scope selection does not grant deployment approval.

After source changes, reload the local Controller.

Commit accepted changes to the existing fork task branch.
Build the candidate image only after source acceptance.
Stop the local Controller before restoring production.
