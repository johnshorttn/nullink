"""NullAudit: one append-only, hash-chained audit trail for every server, person and bot.

Pieces (each its own process and OS user when deployed):
  agent/      runs on every server: redact -> sequence -> hash -> sign -> SQLite spool -> ship
  collector/  main VPS only: verifies and writes to Postgres with an INSERT-only role
  api/        read-only JSON API + phone viewer (SSE live updates), reached through the Nullink gate
  legacy/     read-only importers for today's audit files ("not chained (legacy)")

Nothing here is wired into production. See docs/NULLAUDIT.md.
"""

VERSION = "0.1.0"
