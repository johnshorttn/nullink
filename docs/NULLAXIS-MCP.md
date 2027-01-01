# NullAxis tools for Jinx

Jinx (Nullink session `chatgpt`) can manage NullAxis work packages from ChatGPT.
NullAxis is John's OpenProject 17.9 instance. The tools speak OpenProject API v3
as the OpenProject user `bot-jinx`, so the OpenProject audit trail shows Jinx.

ChatGPT reaches Nullink through the OAuth MCP endpoint `/connect/mcp`. That
process is `nullink-oauth-gateway.service`, and its code runs from
`/opt/nullink-master`. The deploy hook updates `/opt/nullink` and restarts
`nullink.service` only. It does not copy these files into `/opt/nullink-master`
and it does not restart the OAuth gateway.

There is no delete tool.

## Tools

Registered only when the config file exists, and only for the chatgpt session:

| Tool | What it does |
|---|---|
| `nullaxis_list_projects` | Projects visible to bot-jinx |
| `nullaxis_list_work_packages` | Filter by project, status id, assignee id, text; includes closed items unless `status` is given; 1-based `offset` and `page_size` (max 100) |
| `nullaxis_get_work_package` | One work package, including `lockVersion` and activities/comments |
| `nullaxis_create_work_package` | `project`, `type`, `subject` required; description, assignee, status, priority, start/due dates, parent optional |
| `nullaxis_update_work_package` | Sends `lockVersion` and only the fields given. If `lock_version` is omitted, the tool reads the current value first |
| `nullaxis_add_comment` | Comment only; no other fields change |
| `nullaxis_list_statuses_types_priorities` | Ids for status, type, and priority |
| `nullaxis_list_project_members` | Ids for assignees |

`status`, `type`, `priority`, `assignee`, and `parent` are numeric ids from the
lookup tools. `project` may be an identifier such as `nullaxis-sandbox` or a
numeric id.

## Who can see the tools

`/connect/mcp` maps an OAuth access token to a Nullink session by the redirect
host stored for that token's client:

- Redirect host `chatgpt.com` → session `chatgpt` → these tools, when configured
- Any other redirect host → the tools are not listed, and calling one returns an unknown-tool error
- The static bearer gateway `/mcp` and the master admin gateway `/master/mcp` do not override the session, so they do not see the tools

A token whose sessions are broader than exactly `chatgpt` does not see them either.
OAuth approval, scopes, and the passkey flow are unchanged. This check only
decides whether the tool list includes NullAxis.

If the config file is missing, the tools are not registered. A direct call from
the chatgpt session returns `NullAxis is not configured`. The gateway still starts.
A missing file is checked again on the next list or call. A present but invalid
file is reported once; fix it and restart the OAuth gateway.

## Config

Nothing is hard-coded. The gateway reads `NULLAXIS_CONFIG`, or
`/etc/nullink/nullaxis.json` when that variable is unset.

```json
{
  "base_url": "https://174.138.181.196:8443/api/v3",
  "host_header": "pm1.nullaxis.nullverse.cloud",
  "user": "apikey",
  "key_file": "/etc/nullink/nullaxis-bot-jinx.key",
  "ca_file": "/etc/nullink/nullaxis-caddy-root.crt",
  "timeout_seconds": 20,
  "max_response_bytes": 1048576
}
```

`user` defaults to `apikey` (OpenProject's API-key username). The API key is the
password, and it lives only in `key_file` (one line, no quotes). Do not put
`api_key`, `token`, or `password` in the JSON. The client refuses a config that
contains those fields.

`ca_file` is the PEM of Caddy's long-lived local root CA. The leaf NullAxis
serves is reissued about every 12 hours, so do not pin that leaf. See TLS below.
`pin_sha256` remains optional.

Both files must be mode `0600` and owned by the user that runs
`nullink-oauth-gateway.service`, which is `nullink-master`. The loader rejects
group/world permissions, a different owner, and symlinks. `nullink.service`
(user `nullink`) does not read these files.

`/etc/nullink` must be traversable by `nullink-master`. Do not make that
directory world-readable to get there; other secrets already live under it.
Check with:

```sh
sudo -u nullink-master test -r /etc/nullink/nullaxis.json \
  && sudo -u nullink-master test -r /etc/nullink/nullaxis-bot-jinx.key \
  && sudo -u nullink-master test -r /etc/nullink/nullaxis-caddy-root.crt
```

`/etc/nullink` is already on the server and holds other secrets. Do not change
its mode. Install the API key by editing the file as `nullink-master` (the key
must not appear in a command line or in shell history). Do not commit the key.

```sh
sudo install -o nullink-master -g nullink-master -m 0600 \
  /opt/nullink/deploy/nullaxis.json.example /etc/nullink/nullaxis.json
sudo tee /etc/nullink/nullaxis-bot-jinx.key >/dev/null </dev/null
sudo chown nullink-master:nullink-master /etc/nullink/nullaxis-bot-jinx.key
sudo chmod 0600 /etc/nullink/nullaxis-bot-jinx.key
sudo -u nullink-master vi /etc/nullink/nullaxis-bot-jinx.key
```

Edit `base_url` and `host_header` in the installed JSON if they differ from the
example. The example matches the current NullAxis upstream. `install` from
`/dev/null` creates an empty key file; put the single-line key in it with the
editor, save, and leave the mode at `0600`.

## TLS

The client opens its own SSL context and does not change the process default.
TCP connects to the host in `base_url` (the IP). SNI, the certificate hostname
check, and the HTTP `Host` header all use `host_header`.

NullAxis is fronted by Caddy's internal CA ("Caddy Local Authority - ECC
Intermediate"). That leaf is reissued about every 12 hours, so a leaf
`pin_sha256` goes stale. Trust the long-lived Caddy **root** instead:

```sh
# Typical path when Caddy's data directory is /var/lib/caddy.
sudo install -o nullink-master -g nullink-master -m 0600 \
  /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt \
  /etc/nullink/nullaxis-caddy-root.crt
```

Copy the root, not the leaf and not only the intermediate. `ca_file` is then
the only trust anchor for this upstream: `create_default_context(cafile=...)`
does not load the system roots. Hostname checking against `host_header` stays
on, so a certificate for a different name is still rejected.

`pin_sha256` is optional. If set without `ca_file`, this client skips CA
verification and checks that leaf digest after the handshake. If both are set,
the CA and the hostname are checked first and the pin is an extra leaf check.
Prefer `ca_file` alone. A leaf pin breaks on the next Caddy reissue.

Connection failures include the exception class and not the exception text, so
a TLS problem is visible in the tool error without copying the API key into the
log. Example: `NullAxis TLS verification failed for this upstream (SSLCertVerificationError)`.

Requests time out after `timeout_seconds` (default 20, max 60). Responses larger
than `max_response_bytes` (default 1 MiB, max 4 MiB) are rejected. Redirects are
not followed. The API key is not logged and is stripped from error text.

## What runs where

| File | `/opt/nullink` (deploy hook) | `/opt/nullink-master` (OAuth gateway) |
|---|---|---|
| `nullaxis_client.py` | Updated by the hook. `nullink.service` does not import it. | **Required.** The gateway imports it. |
| `mcp_http_server.py` | Updated by the hook. `nullink-mcp.service` runs this copy, but its session list is empty, so it does not advertise NullAxis. The hook does not restart that service. | **Required.** `/connect/mcp` uses this copy to filter tools. |
| `oauth_gateway.py` | Updated by the hook. Not the running gateway. | **Required.** Maps a `chatgpt.com` OAuth client to session `chatgpt`. |
| `oauth_store.py` | Updated by the hook. Not the running gateway. | **Required.** Reads the redirect host for an access token. Does not change approval. |
| `mcp_server.py`, `master_gateway.py`, `master_worker.py` | Unchanged | Leave the existing copies. Do not overwrite them. |

This TLS fix changes only `nullaxis_client.py`. After the hook updates
`/opt/nullink`, copy that one file into `/opt/nullink-master` and restart
`nullink-oauth-gateway`. The other three files below are required for the
original tools; copy them only if they are not already the copies from the
tools change.

After the hook has fast-forwarded `/opt/nullink`, install the gateway files and
restart only the OAuth gateway:

```sh
sudo install -o root -g root -m 0644 \
  /opt/nullink/nullaxis_client.py \
  /opt/nullink/mcp_http_server.py \
  /opt/nullink/oauth_gateway.py \
  /opt/nullink/oauth_store.py \
  /opt/nullink-master/
sudo systemctl restart nullink-oauth-gateway
```

Install the config and key before that restart. `nullink.service` does not need
a restart for these tools (the hook restarts it anyway). Do not restart
`nullink-master-gateway` or `nullink-mcp` for this change. Do not change Caddy,
DNS, sudoers, or systemd units.

The API key never goes in the journal. A bad config prints a fixed reason such
as `NullAxis config file must be mode 0600 and owned by the service user`.
