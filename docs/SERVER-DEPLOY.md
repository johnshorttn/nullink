# Server deployment hook

The deployment hook is a reusable, signed GitHub push receiver for approved repositories on this VPS.

## Security model

- Public traffic reaches only `POST /__deploy/github` through HTTPS/Caddy.
- The Python receiver binds to `127.0.0.1:8768` and verifies `X-Hub-Signature-256` before parsing a deployment.
- Only repositories listed in root-owned `/etc/server-deploy/repos.json` are accepted.
- Each repository has an exact branch, production path below `/opt`, service allowlist, test commands, and localhost health checks.
- A requested commit must be reachable from the configured `origin/<branch>`.
- Tracked production changes stop deployment instead of being overwritten.
- Tests run in a detached worktree before production changes.
- Git and the test commands run as the owner of the checkout's `.git`, never as root (a root-owned `.git` is refused). Only `systemctl restart`, backups and state files use root.
- The root service runs root-owned copies in `/usr/local/lib/nullink-deploy`, not the checkout. Pushes do not update them; after reviewing a change to `deploy/deploy_webhook.py` or `deploy/deploy_worker.py`, re-run the installer.
- A failed restart or health check resets the previous commit and restarts the configured services.
- Runtime secrets, uploads, databases, and other untracked files are preserved.

## Bootstrap

From the current `/opt/nullink` checkout:

```sh
sudo /opt/nullink/deploy/install-deploy-hook.sh
```

Add `deploy/Caddyfile.deploy.example` before the Nullink catch-all handler, validate Caddy, and reload it. Configure a GitHub `push` webhook for each approved repository:

- Payload URL: `https://nullink.216.158.238.236.sslip.io/__deploy/github`
- Content type: `application/json`
- Secret: the value stored in `/opt/nullink/secrets/DEPLOY_WEBHOOK_SECRET.txt`
- SSL verification: enabled
- Event: push only

Transfer the secret directly from the server into GitHub’s webhook form. Never print it in logs, Slack, chat, or commits.

## Upgrading from the version that ran git as root

Earlier deploys left root-owned files in the checkout, and the worker refuses to deploy until they are fixed. Give `.git` and the directories holding tracked files back to the deploy user (`morc` for Nullink), then run the installer:

```sh
cd /opt/nullink
sudo chown -hR morc: .git
sudo chown -h morc: .
sudo -u morc git ls-tree -rdz --name-only HEAD | grep -zv '^secrets' | sudo xargs -0 chown -h morc:
sudo deploy/install-deploy-hook.sh
```

`secrets/` is left out because the running service may depend on its ownership; the deploy user must at least be able to read the tracked files in it. That user also needs its own read access to `origin`; credentials only root can read no longer work.

## Add a repository

Edit `/etc/server-deploy/repos.json` as root. Copy the shape in `deploy/repos.json.example`, then add a GitHub push webhook using the same endpoint and server-side secret. A repository is never deployable merely because it exists on the server; it must be explicitly listed.

## Operations

```sh
systemctl status nullink-deploy-hook.service
journalctl -u nullink-deploy-hook.service
cat /var/lib/server-deploy/last_deploy__johnshorttn__nullink.json
```

Deploys of one repository run one at a time; different repositories deploy independently. A push that arrives during a deploy waits for it, up to `SERVER_DEPLOY_LOCK_TIMEOUT` seconds (default 3600), then is abandoned with an alert and an entry in `last_error.json`.

The hook response only confirms that a valid deployment was queued. The per-repository state record confirms completion.
