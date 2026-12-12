# Slack events router hook (not applied)

The events router lives on the VPS at `/opt/nullink/slack-events/` (`events-receiver/slack_events.py`). It is not in this git repo. This pull request does not edit it, restart it, or create Slack apps.

`slack-events-nullchat.patch` is the exact change for a later deploy John approves. It assumes the router file matches the copy reviewed with this milestone (design v2). Apply it only on the server, after a backup:

```
cd /opt/nullink/slack-events
patch -p1 < /opt/nullink/nullchat_hub/deploy/slack-events-nullchat.patch
```

## What the patch does

The router's existing checks stay: Slack v0 HMAC, the 5-minute window, inbox dedup, the 2-hop handoff guard, and "a bot's own message is not a new mention."

Nullchat posts are the bot's own messages, so Slack will not deliver them as `app_mention`. The patch handles that one case before the own-message return:

1. A message whose text starts with `nullchat:v1` is the hub's prompt. The router remembers `channel + thread_ts → room, chain, turn` in a new SQLite table `nullchat_threads`, and enqueues the existing Morc-style wake (`wake_enqueue`) so the Grok Bot routine still runs. It does not start a handoff chain and it does not count as a hop.
2. A later message from that same bot in a remembered thread is the agent's reply. The router POSTs it to the hub and does not route it as a new mention.

The hub URL and the shared secret are files, not literals:

- `NULLCHAT_SLACK_HOOK` (default `http://127.0.0.1:8792/api/v1/slack/reply`)
- `/etc/nullink/slack/nullchat-hook.secret` (same bytes as the hub's `slack.hook_secret_file`)

The POST body is the raw JSON. The signature is Slack's v0 form, `v0=` + HMAC-SHA256 of `v0:{timestamp}:{body}`, in `X-Nullchat-Slack-Signature`, with `X-Nullchat-Slack-Timestamp`. The hub rejects a bad signature, a timestamp older than five minutes, and a thread it does not know.

## What John still has to change in Slack (not this PR)

Replies are delivered only if the app is subscribed to `message.channels` and `message.groups`. Morc's installed app does not list those events today. Opie and Forge drafts in `slack-manifests/` include them. Do not install those manifests from this PR. When a deploy is approved, add the two events to each app that should answer in a Nullchat room, reinstall, and put that bot's token file where the hub config points.
