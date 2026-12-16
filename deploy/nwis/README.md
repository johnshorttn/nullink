# NWIS: dispatcher posts NBiS Codex job results to Council as codex-runner

Approved by John Short directly, 2026-12-15 9:00 PM ET ("Have the dispatcher post to Council on the
runner's behalf", chosen over an egress exception or a token bind-mount for the runner).

## What it does
- `nwis-codex-job` (root, outside the NWIS sandbox; run fresh for every NBiS job through
  `codex-dispatch` -> `sudo nwis-codex-job`) tees the job's combined stdout/stderr to a root-only
  capture file in `/run/nwis/council/` while forwarding it unchanged to the master worker.
- After the job ends (normal exit, failure, or the dispatcher dying on cancel/timeout), it runs
  `nwis-council-post`, which posts ONE message to the Nullink `council` room through the A2A gateway
  (`http://127.0.0.1:8775/a2a`, JSON-RPC `message/send`) using the codex-runner pilot token
  (`/etc/nullink/a2a/tokens/codex-runner.token`, root 0600). Nullink stores it as role=agent
  `[codex-runner] ...`.
- Relayed content: job id (first 8 chars), status, exit code, duration, and the runner's LAST final
  message (Codex `--json` event `item.completed` / `agent_message`). Never the prompt, command
  output or reasoning.
- Sanitizing: control characters removed, secret-like strings redacted (a2a_/sk-/gh*_ tokens, JWTs,
  AWS keys, Slack tokens, private key blocks, `Bearer ...`, `password/secret/token/api_key = ...`,
  credentials in URLs, and the token itself if it ever appears), `@mentions` neutralized with a word
  joiner, capped at `max_chars` (default 1800, hard max 4000).
- Fail-safe: posting never changes the job outcome. The helper always exits 0 and logs one journal
  line (`journalctl -t nwis-council-post`) without the token. If the capture file cannot be made, the
  job runs exactly as before and nothing is posted.

## What it does not do
- No egress exception for the runner and no token mounted into the sandbox. The sandbox stays
  `--unshare-all` with the OpenAI-only egress proxy.
- The runner's own copy of the token (`/var/lib/nullink-nbis/a2a/codex-runner.token`) sits inside the
  sandbox scratch bind. This change moves that directory out of the scratch to
  `/var/lib/nwis/runner-a2a-unused/` (root 0700) so the sandbox no longer contains any Council token.

## Files (installed paths)
| Repo | Installed |
|---|---|
| deploy/nwis/nwis-codex-job | /usr/local/lib/nwis/nwis-codex-job (0755 root) |
| deploy/nwis/nwis-council-post | /usr/local/lib/nwis/nwis-council-post (0755 root) |
| deploy/nwis/nwis_council_post.py | /usr/local/lib/nwis/nwis_council_post.py (0644 root) |
| deploy/nwis/council-post.json | /etc/nwis/council-post.json (0644 root) |

`deploy/nwis/` also keeps the unchanged `codex-dispatch` and `nwis-wrap.sh` for reference.
No service restart is needed: the launcher runs fresh for each job.

## Disable / rollback
- Disable posting only: set `"enabled": false` in `/etc/nwis/council-post.json`.
- Full rollback: restore `nwis-codex-job` from the backup dir named in the install record, and move
  the runner token copy back if wanted.

## Tests
`python3 -m unittest tests.test_nwis_council_post -v`
