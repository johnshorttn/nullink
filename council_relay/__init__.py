"""Council relay: seated AI providers talk in the Nullink council room.

The relay is a separate unprivileged process. It does not serve HTTP and it
does not run inside the root Codex master worker. Replies are posted through
Nullink's existing localhost-only ``/api/admin/a2a-post`` endpoint.
"""

__version__ = "1.0.0"
