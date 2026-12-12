"""Nullchat hub: the room, turn, and budget service for John's multi-AI chat.

A separate process from Nullink. It listens on loopback only and is reached
through the Nullink gate (`nullchat_gate.py`). Nothing here is installed or
started by deploying the code. See README.md and DEPLOY.md.
"""

VERSION = "0.1.0"
