# Nullchat hub (milestone 1)

Loopback service the future Android multi-AI chat will call **through Nullink**.
It is not on by itself: `/nullchat` on Nullink is 404 until `NULLCHAT_UPSTREAM`
is set. See [DEPLOY.md](DEPLOY.md). Nothing here is installed by merging the code.

Personal scope: one owner, John. Python, SQLite, stdlib HTTP.

## Roster

`deploy/roster.example.json` lists the bots.

| id | kind | provider | API |
|---|---|---|---|
| `claude` | api | Anthropic | `POST https://api.anthropic.com/v1/messages` |
| `chatgpt` | api | OpenAI | chat completions by default. Set `api_style` to `responses` and `base_url` to `https://api.openai.com/v1/responses` for the Responses API |
| `grok` | api | xAI | `POST https://api.x.ai/v1/chat/completions` (OpenAI-compatible) |
| `deepseek` | api | DeepSeek | `POST https://api.deepseek.com/chat/completions` (OpenAI-compatible) |
| `morc`, `opie`, `forge` | slack | — | Stub. No socket, no spend |

Keys are read once at process start from files. The path is `key_file` in the
roster, or the path named by `key_file_env` when that variable is set. The
variable does not hold the key. Keys are never logged (`str` of a loaded key
is `SecretValue(redacted)`).

### Slack agents (morc, opie, forge)

These bots have no model API. The hub posts `chat.postMessage` as that agent's
Slack bot into **one thread per room** (the first post opens the thread; later
posts use its `thread_ts`). The text is `nullchat:v1` plus an `@mention` of
that bot and **only the room lines since that agent last spoke**. The post
does not reserve budget.

The reply is a message in that same thread. John's Slack events router (not
in this repo) already verifies Slack's signature, dedups, and enforces its
2-hop guard. A small patch,
[`deploy/slack-events-nullchat.patch`](deploy/slack-events-nullchat.patch),
is the router change for a later approved deploy: it forwards the reply as a
signed local `POST /api/v1/slack/reply`. The hub matches the thread to the
room and the awaiting turn to the chain. A reply after the 30-minute chain
limit is stored and does not start another chain. Each Slack agent is still
capped at 3 turns per hour.

Bot tokens are files named in config (`slack.tokens.*.token_file`). They are
never logged. Draft app manifests for Opie and Forge are under
`deploy/slack-manifests/`. They are not installed.

## Rooms and messages

Mention-only is the only mode. A chain starts only when John sends a message
that `@mentions` a member (`@Claude`, `@everyone` / `@all` / `@room`). A line
with no mention is stored and costs nothing. A bot reply may `@mention`
another member and continue **that** chain. A bot cannot open a chain. A
reply that arrives after the chain's time limit is stored if the call was
already in flight, and its mentions are ignored.

`Stop` and `Pause` are columns on the room. They survive a process restart.
Resume does not restart a chain that was already closed.

Client sends may include `idempotency_key` (body or `Idempotency-Key`, 8–80
characters of `[A-Za-z0-9_.:-]`). The same key and text returns the original
message and does not start a second chain. The same key with different text
is `409 idempotency_conflict`.

## Guards (ceilings)

Config may lower these. It cannot raise them.

| Guard | Ceiling |
|---|---|
| Bot turns per human message | 6 |
| Consecutive bot-to-bot turns | 3 |
| Reply `max_tokens` | 600 |
| API bot turns | 10 / hour |
| Slack-agent turns | 3 / hour |
| Chain lifetime | 30 minutes |
| Repeat stop | last 3 bot replies near-identical (normalized, ratio ≥ 0.90) |
| Room daily spend | $0.50 default, per room, America/New_York |
| All providers, all rooms, calendar month | **$25.00** hard cap |

Hitting either spend cap pauses **that room** and writes **one** system
message. A second refusal while the room is already paused does not write
another. John can resume; the next call pauses it again if the cap is still
full. Open reservations count toward the cap, so a resume does not sneak
past a hold that was never settled.

The repeat stop and the time limit close the chain. They do not pause the room.

## Budget

Prices are USD per 1,000,000 tokens, keyed by **model**. An unknown model is
refused before any provider call and before any reservation.

The hold, computed with integer micro-USD (rounded up):

```
input tokens actually sent × input price
+ max_tokens cap × output price
```

"Actually sent" is the JSON body of that call. The token estimate is one
token per two characters of that body, which is higher than typical BPE, so
the hold is conservative. The row is committed in SQLite (`BEGIN IMMEDIATE`,
`synchronous=FULL`) **before** the provider is contacted. A second connection
that would cross the monthly cap or that room's daily cap is refused and
inserts nothing.

After the response, the hold is settled to the reported usage and the
difference is released. Settlement never charges more than the hold, so a
provider that reports more tokens than we capped cannot push the ledger over
the cap. If `usage` is missing, or either token count is missing, the full
hold is charged.

A reservation left `open` by a crash (reserve committed, process died before
settle) keeps its full amount until it is reconciled. Startup does **not**
drop open holds. Reconcile with the provider's counts when you have them, or
with an empty body to charge the full hold:

`POST /api/v1/reservations/{id}/reconcile`
`{"input_tokens": 12, "output_tokens": 40}` or `{}`.

Live figures are on `GET /api/v1/rooms/{id}/cost` and `GET /api/v1/cost`.
`month_charged_usd` is settled plus still-open holds. Days and months are
`America/New_York`.

## API

The hub listens on `127.0.0.1:8792`. Through Nullink the prefix is `/nullchat`
(the gate strips it). The gate sets `X-Nullchat-Gate`, `X-Nullchat-User`, and
`X-Nullchat-Kind` (`admin` or `owner`). Direct calls without the secret are
`401`. `GET /health` is the exception and returns only
`{"ok": true, "service": "nullchat-hub"}`.

Callers: John's owner session, a bearer with scope `nullchat:use`, or an
active NullVault device token (`nvd_`) from a phone he registered. The device
token is checked with the vault's own lookup (hash match, not revoked, not
flagged). It was issued only after the register-time attestation and
device-key signature checks. It is not a credential for the rest of Nullink.

| Method | Path | |
|---|---|---|
| GET | `/health` | Liveness, no secret, no data |
| GET | `/api/v1/roster` | Bots. No key paths |
| GET | `/api/v1/rooms` | Rooms, each with live `cost` |
| POST | `/api/v1/rooms` | `{"name", "goal", "members": ["claude"], "daily_cap_usd": "0.50", "mode": "mention"}` |
| GET | `/api/v1/rooms/{id}` | One room |
| PATCH | `/api/v1/rooms/{id}` | Name, goal, members, daily cap |
| POST | `/api/v1/rooms/{id}/pause` | Survives restart |
| POST | `/api/v1/rooms/{id}/stop` | Survives restart. Pending turns are dropped |
| POST | `/api/v1/rooms/{id}/resume` | Active again. Does not reopen a closed chain |
| GET | `/api/v1/rooms/{id}/messages?after={id}&limit=` | Messages with `id` greater than `after`, oldest first. `cursor` is the last id returned |
| POST | `/api/v1/rooms/{id}/messages` | `{"text", "idempotency_key"}`. 201, or 200 with `"replay": true` |
| GET | `/api/v1/rooms/{id}/stream?after={id}` | SSE. `id:` is the message id. Resume with `Last-Event-ID` or `after`. Keepalive comments, then `event: bye` after 30 minutes |
| GET | `/api/v1/rooms/{id}/cost` | Live room day + global month |
| GET | `/api/v1/cost` | Global month |
| POST | `/api/v1/reservations/{id}/reconcile` | Settle a hold after a crash |
| POST | `/api/v1/slack/reply` | Signed router hook (not the Nullink gate). Loopback only |

Message JSON: `id`, `room_id`, `speaker` (`john`, a bot id, or `system`),
`speaker_kind` (`human`, `bot`, `system`), `text`, `created` (UTC),
`idempotency_key`, `chain_id`.

USD amounts in JSON are 6-decimal strings (`"25.000000"`, `"0.500000"`).

## Context sent to a provider

System prompt: persona, room name, goal sentence, member list, and the rules
(speak only as yourself, chains start with John, `@Name` / `@everyone`, stay
on the goal, don't repeat, token cap). Then the recent history as
`Speaker: text` lines, newest kept, capped at 40 messages and 12,000 characters.

## Tests

```
python3 -m unittest tests.test_nullchat_ledger tests.test_nullchat_turns tests.test_nullchat_api tests.test_nullchat_adapters tests.test_nullchat_gate
```

Provider tests use a local fake HTTP server. They do not call Anthropic,
OpenAI, xAI, or DeepSeek.
