# ChatGPT automation backups

Owner-scoped MCP tools that let the ChatGPT (`chatgpt.com` OAuth) connector
store and restore-check encrypted copies of ChatGPT automation definitions.
There is no delete tool.

These tools run on the OAuth gateway (`/connect/mcp`, `nullink-oauth-gateway`).
The static messaging gateway and the master admin gateway do not advertise them.

## Who can call them

Same session rule as NullAxis:

- OAuth access token whose client redirect host is `chatgpt.com` → session `chatgpt` → these tools
- Any other OAuth client, the master admin token, static `nlk_` messaging tokens, and finance caller tokens → tools omitted; a direct call returns unknown tool

Owner browser-session access is not added.

## Tools

| Tool | Write | Arguments | Result |
|---|---|---|---|
| `automation_backup_put` | yes | `set_name`, `payload_json`, `sha256`, optional `note` | `{version_id, sha256, stored_at, item_count}` |
| `automation_backup_list` | no | `set_name` | `{set_name, versions: [{version_id, sha256, item_count, stored_at, note}]}` |
| `automation_backup_get` | no | `set_name`, `version_id` | `{payload_json, sha256}` |
| `automation_backup_verify` | no | `set_name`, `version_id` | `{ok, sha256, item_count, missing_fields}` |

Each `put` writes a new immutable version. Existing files are never overwritten.
`put` rejects a checksum mismatch, a schema failure, and credentials. Error text
does not echo secret values.

`payload_json` is at most 512 KiB. `set_name` is 1–64 characters matching
`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`. `note` is at most 256 characters. Writes are
limited to 20 per UTC day.

### Payload schema

`payload_json` is either a JSON array of automations or an object
`{"automations": [...], "exported_at": optional string}`.

Each automation requires non-empty string `id`, `title`, and `prompt`. These
fields may be absent or null: `schedule`, `timezone`, `enabled`, `trigger_type`,
`trigger_metadata`, `is_subscription`, `event_triggered`, `library_ref`,
`exported_at`. Extra fields are kept and scanned for credentials.

Credential rejection looks for secret-bearing keys (`token`, `secret`,
`password`, `api_key`, `bearer`, and similar) that hold values, known token
formats, JWTs, private keys, and webhook secrets in URLs. Prompt prose that
merely mentions words such as token or password is accepted.

## Storage and crypto

- Files: `/opt/nullink/data/automation_backups/<set_name>/<version_id>.json.enc`
- Directories `0700`, files `0600`
- AES-256-GCM; associated data binds `set_name` and `version_id`
- Key file: `/etc/nullink-backup/aes256.key`, mode `0600`, owned by `nullink-master`
- Append-only audit log: `/opt/nullink/data/automation_backups/audit.jsonl` (caller, action, version, sha256; never payload content)

Override paths with `AUTOMATION_BACKUP_DIR`, `AUTOMATION_BACKUP_KEY_FILE`, and
`AUTOMATION_BACKUP_AUDIT`. If the key is missing or unreadable, these tools fail
closed and the rest of the gateway keeps working.

## Deploy (do not run from this change until you choose to)

The GitHub deploy hook updates `/opt/nullink` and restarts `nullink.service`
only. It does not copy files into `/opt/nullink-master` and does not restart
the OAuth gateway.

Production `/opt/nullink-master` has drifted from this repo: the live unit
listens on `MASTER_OAUTH_PORT=8770`, and the live `mcp_http_server.py` /
`oauth_gateway.py` include MCP Events and A2A-log support that is not in this
public tree. Do **not** replace the live unit or copy the repo
`mcp_http_server.py` / `oauth_gateway.py` over the live files. Install the
live-compatible copies of those two files (Events and A2A preserved, backup
tools added) plus `automation_backup.py`, and add backup settings with a
systemd drop-in.

1. After `/opt/nullink` is on the reviewed commit, create the key directory and key as root. Do not print the key.

```sh
sudo install -d -o root -g nullink-master -m 0750 /etc/nullink-backup
sudo sh -c 'umask 077; openssl rand -hex 32 > /etc/nullink-backup/aes256.key'
sudo chown nullink-master:nullink-master /etc/nullink-backup/aes256.key
sudo chmod 0600 /etc/nullink-backup/aes256.key
sudo -u nullink-master test -r /etc/nullink-backup/aes256.key
```

2. Create the storage directory. `nullink-master` must be able to traverse `/opt/nullink` and `/opt/nullink/data`.

```sh
sudo install -d -o nullink-master -g nullink-master -m 0700 /opt/nullink/data/automation_backups
# If the service user cannot traverse the parents:
# sudo chmod o+x /opt/nullink /opt/nullink/data
# or: sudo setfacl -m u:nullink-master:x /opt/nullink /opt/nullink/data
sudo -u nullink-master test -w /opt/nullink/data/automation_backups
```

3. Add backup settings with a systemd drop-in. Do not replace the live unit
   (`MASTER_OAUTH_PORT=8770` must stay).

```sh
sudo install -d -o root -g root -m 0755 /etc/systemd/system/nullink-oauth-gateway.service.d
sudo install -o root -g root -m 0644 \
  /opt/nullink/deploy/nullink-oauth-gateway.automation-backup.conf \
  /etc/systemd/system/nullink-oauth-gateway.service.d/automation-backup.conf
sudo systemctl daemon-reload
```

The drop-in adds:

- `Environment=AUTOMATION_BACKUP_DIR=/opt/nullink/data/automation_backups`
- `Environment=AUTOMATION_BACKUP_KEY_FILE=/etc/nullink-backup/aes256.key`
- `ReadWritePaths=-/opt/nullink/data/automation_backups`
- `ReadOnlyPaths=-/etc/nullink-backup`

The `-` prefix lets the gateway start if those paths are not created yet; the
backup tools then fail closed.

4. Copy `automation_backup.py` and the live-compatible gateway files that keep
   Events and A2A, then restart only the OAuth gateway. Do not install the repo
   `mcp_http_server.py` or `oauth_gateway.py` over the live copies.

```sh
sudo install -o root -g root -m 0644 \
  /opt/nullink/automation_backup.py \
  /opt/nullink-master/automation_backup.py
# Then install the live-compatible mcp_http_server.py and oauth_gateway.py
# (Events + A2A preserved, backup tools added) into /opt/nullink-master/.
sudo systemctl restart nullink-oauth-gateway
```

Do not restart `nullink-mcp` or `nullink-master-gateway` for this feature. Do
not change Caddy. `nullink.service` does not serve these tools. Confirm
`systemctl show nullink-oauth-gateway -p Environment` still includes
`MASTER_OAUTH_PORT=8770`.

5. Confirm the static gateway still hides the tools, and that a ChatGPT OAuth
   `tools/list` includes the four `automation_backup_*` names.
