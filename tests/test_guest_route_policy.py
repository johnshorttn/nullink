"""Every route in server.Handler's do_* dispatchers has an explicit guest policy.

A new route fails test_every_route_has_a_policy until it is added to OPEN, FULL_ONLY or REFUSED here."""
import ast
import re
import unittest
from pathlib import Path
from unittest.mock import patch

import server
from tests.test_auth import AuthBase

BAD_AUTH = ("Basic x", "", "Bearer nlk_invalid")
METHODS = ("GET", "POST", "PATCH", "PUT", "DELETE")


def route_inventory():
    """(method, route) for each path literal, regex, prefix and delegated module in do_*."""
    tree = ast.parse(Path(server.__file__).read_text(encoding="utf-8"))
    handler = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Handler")
    found = set()
    for fn in handler.body:
        if not isinstance(fn, ast.FunctionDef) or fn.name not in {"do_" + m for m in METHODS}:
            continue
        method = fn.name[3:]
        for node in ast.walk(fn):
            if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id == "path":
                found |= {(method, c.value) for comp in node.comparators for c in ast.walk(comp)
                          if isinstance(c, ast.Constant) and isinstance(c.value, str)}
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                name = ast.unparse(node.func)
                if name == "re.match":
                    found.add((method, node.args[0].value))
                elif name == "path.startswith":
                    found.add((method, node.args[0].value + "*"))
                elif node.func.attr in ("handle", "handles", "web_handle", "web_handles"):
                    found.add((method, "module:" + name.split(".")[0]))
    return found


def sample(route):
    """A concrete path for a route literal, pattern or prefix."""
    path = route.strip("^$").removesuffix("*")
    for group, value in ((r"(/.*)?", ""), (r"([^/]+)", "x"), (r"([a-f0-9]{32})", "0" * 32)):
        path = path.replace(group, value)
    return path


# Static files and reads any guest session may use.
OPEN = {
    ("GET", r"/"),
    ("GET", r"/api/apps"),
    ("GET", r"/api/auth/method"),
    ("GET", r"/api/labels"),
    ("GET", r"/api/me"),
    ("GET", r"/api/ping"),
    ("GET", r"/api/presence"),
    ("GET", r"/api/rt/whoami"),
    ("GET", r"/api/sessions"),
    ("GET", r"/app.js"),
    ("GET", r"/avatars.js"),
    ("GET", r"/bots.js"),
    ("GET", r"/editor.js"),
    ("GET", r"/favorites.js"),
    ("GET", r"/files-manager.js"),
    ("GET", r"/fm-sort.js"),
    ("GET", r"/github-drive.js"),
    ("GET", r"/guest.js"),
    ("GET", r"/health"),
    ("GET", r"/index.html"),
    ("GET", r"/nullwin1-settings.js"),
    ("GET", r"/phone-drive.js"),
    ("GET", r"/phone-drive/"),
    ("GET", r"/sanitize.js"),
    ("GET", r"/server-drive.js"),
    ("GET", r"/style.css"),
    ("GET", r"/tokens.css"),
    ("GET", r"/vault-devices.js"),
    ("GET", r"/vault-reports.js"),
    ("GET", r"/vendor/codemirror/LICENSE.txt"),
    ("GET", r"/vendor/codemirror/codemirror.bundle.js"),
    ("GET", r"/vendor/novnc/*"),
    ("GET", r"/vendor/socket.io.min.js"),
    ("POST", r"/api/auth/logout"),
}

# Answered only on the portal hosts; 404 on the Nullink hosts.
PORTAL_ONLY = {
    ("GET", r"/api/portal/reports"),
    ("GET", r"/api/portal/status"),
    ("GET", r"/portal.css"),
    ("GET", r"/portal.js"),
    ("GET", r"/projects"),
}

# Public link ids and Slack-signed requests: the session cookie plays no part.
OWN_CHECK = {
    ("GET", r"/f/*"),
    ("GET", r"^/f/([A-Za-z0-9_-]{1,80})$"),
    ("POST", r"/api/slack/interact"),
}

# Writes for the full scope; refused for read-only guests.
FULL_ONLY = {
    ("POST", r"/api/auth/verify"),
    ("POST", r"/api/labels"),
    ("POST", r"/api/selection/label"),
    ("PATCH", r"^/api/labels/([^/]+)$"),
    ("DELETE", r"^/api/labels/([^/]+)$"),
}

# Delegated modules, recorded only: their own routes are not exercised by this file.
MODULES = {
    ("GET", r"module:avatars"),
    ("GET", r"module:files_manager"),
    ("GET", r"module:github_drive"),
    ("GET", r"module:job_progress_gate"),
    ("GET", r"module:jobq_gate"),
    ("GET", r"module:nullaudit_gate"),
    ("GET", r"module:nullchat_gate"),
    ("GET", r"module:nullvault"),
    ("GET", r"module:nullvault_reports"),
    ("GET", r"module:server_drive"),
    ("GET", r"module:share_links"),
    ("POST", r"module:avatars"),
    ("POST", r"module:files_manager"),
    ("POST", r"module:github_drive"),
    ("POST", r"module:jobq_gate"),
    ("POST", r"module:nullaudit_gate"),
    ("POST", r"module:nullchat_gate"),
    ("POST", r"module:nullvault"),
    ("POST", r"module:nullvault_reports"),
    ("POST", r"module:server_drive"),
    ("POST", r"module:share_links"),
    ("POST", r"module:vault_bot"),
    ("PATCH", r"module:nullchat_gate"),
    ("DELETE", r"module:nullaudit_gate"),
}

# Refused for every guest session.
REFUSED = {
    ("GET", r"/api/auth/gate"),
    ("GET", r"/api/auth/sessions"),
    ("GET", r"/api/auth/tokens"),
    ("GET", r"/api/avatars*"),
    ("GET", r"/api/desktop/credentials"),
    ("GET", r"/api/desktop/launch"),
    ("GET", r"/api/files"),
    ("GET", r"/api/fm*"),
    ("GET", r"/api/gh*"),
    ("GET", r"/api/guest/audit"),
    ("GET", r"/api/guest/requests"),
    ("GET", r"/api/inbox"),
    ("GET", r"/api/messages"),
    ("GET", r"/api/messages/stream"),
    ("GET", r"/api/phone/browse"),
    ("GET", r"/api/phone/commands/next"),
    ("GET", r"/api/phone/devices"),
    ("GET", r"/api/phone/screen/frame"),
    ("GET", r"/api/phone/staged"),
    ("GET", r"/api/playground/chatgpt"),
    ("GET", r"/api/replit/status"),
    ("GET", r"/api/sd*"),
    ("GET", r"/api/tasks"),
    ("GET", r"/api/vault"),
    ("GET", r"/api/vault/labels"),
    ("GET", r"/api/vnc/nullwin1"),
    ("GET", r"/guest-audit"),
    ("GET", r"/guest-audit.js"),
    ("GET", r"/vnc/nullwin1"),
    ("GET", r"/vnc/nullwin1.js"),
    ("GET", r"/vnc/nullwin1/ws"),
    ("GET", r"^/api/apps/proxy/([^/]+)(/.*)?$"),
    ("GET", r"^/api/files/([^/]+)$"),
    ("GET", r"^/api/files/([^/]+)/content$"),
    ("GET", r"^/api/files/([^/]+)/download$"),
    ("GET", r"^/api/guest/request/(GR-[A-Z0-9]{6})$"),
    ("GET", r"^/api/phone/staged/([a-f0-9]{32})/download$"),
    ("GET", r"^/api/playground/chatgpt/([^/]+)$"),
    ("GET", r"^/api/scratch/([^/]+)$"),
    ("GET", r"^/api/scratch/([^/]+)/diff$"),
    ("GET", r"^/api/session-memory/([^/]+)$"),
    ("GET", r"^/api/tasks/([^/]+)$"),
    ("GET", r"^/api/vault/([^/]+)$"),
    ("POST", r"/api/admin/a2a-post"),
    ("POST", r"/api/admin/oauth-alert"),
    ("POST", r"/api/admin/reply"),
    ("POST", r"/api/admin/set-otp"),
    ("POST", r"/api/admin/ssh-session"),
    ("POST", r"/api/admin/term-push"),
    ("POST", r"/api/auth/guest/redeem"),
    ("POST", r"/api/auth/logout-all"),
    ("POST", r"/api/auth/stepup"),
    ("POST", r"/api/auth/tokens"),
    ("POST", r"/api/auth/totp/confirm"),
    ("POST", r"/api/auth/totp/disable"),
    ("POST", r"/api/auth/totp/setup"),
    ("POST", r"/api/avatars*"),
    ("POST", r"/api/files/accept-scratch"),
    ("POST", r"/api/files/ask-morc"),
    ("POST", r"/api/files/preview"),
    ("POST", r"/api/files/pull-scratch"),
    ("POST", r"/api/files/register"),
    ("POST", r"/api/files/reject-scratch"),
    ("POST", r"/api/files/save"),
    ("POST", r"/api/files/upload"),
    ("POST", r"/api/fm*"),
    ("POST", r"/api/gh*"),
    ("POST", r"/api/guest/*"),
    ("POST", r"/api/guest/request"),
    ("POST", r"/api/inbox/dismiss"),
    ("POST", r"/api/inbox/handled"),
    ("POST", r"/api/messages"),
    ("POST", r"/api/phone/control"),
    ("POST", r"/api/phone/control/status"),
    ("POST", r"/api/phone/pair"),
    ("POST", r"/api/phone/pairing-code"),
    ("POST", r"/api/phone/screen/status"),
    ("POST", r"/api/phone/share"),
    ("POST", r"/api/sd*"),
    ("POST", r"/api/ssh/stepup"),
    ("POST", r"/api/tasks"),
    ("POST", r"/api/vault"),
    ("POST", r"/api/vault/bot-read"),
    ("POST", r"/api/vault/deposit"),
    ("POST", r"/api/vault/labels/rename"),
    ("POST", r"/api/vnc/nullwin1"),
    ("POST", r"/api/vnc/nullwin1/windows-login"),
    ("POST", r"^/api/phone/commands/([a-f0-9]{32})/result$"),
    ("POST", r"^/api/phone/stage$"),
    ("PATCH", r"^/api/files/([^/]+)$"),
    ("PATCH", r"^/api/inbox/([^/]+)$"),
    ("PATCH", r"^/api/session-memory/([^/]+)$"),
    ("PATCH", r"^/api/tasks/([^/]+)$"),
    ("PATCH", r"^/api/vault/([^/]+)$"),
    ("PUT", r"/api/files/save"),
    ("PUT", r"/api/phone/screen/frame"),
    ("PUT", r"^/api/files/([^/]+)/content$"),
    ("PUT", r"^/api/phone/commands/([a-f0-9]{32})/file$"),
    ("PUT", r"^/api/playground/chatgpt/([^/]+)$"),
    ("PUT", r"^/api/session-memory/([^/]+)$"),
    ("DELETE", r"/api/vnc/nullwin1"),
    ("DELETE", r"^/api/auth/tokens/([^/]+)$"),
    ("DELETE", r"^/api/files/([^/]+)$"),
    ("DELETE", r"^/api/phone/devices/([a-f0-9]{32})$"),
    ("DELETE", r"^/api/playground/chatgpt/([^/]+)$"),
    ("DELETE", r"^/api/tasks/([^/]+)$"),
    ("DELETE", r"^/api/vault/([^/]+)$"),
}


class GuestRoutePolicyTests(AuthBase):
    def guest(self, scope):
        value, _ = server.create_guest_session(
            {"id": "GR-AAAAAA", "name": "Guest", "scope": scope, "session_minutes": 10}, "203.0.113.5", "test")
        return f"{server.COOKIE_NAME}={value}"

    def call(self, method, route, scope, authorization=None):
        headers = {} if authorization is None else {"Authorization": authorization}
        return self.req(sample(route), method, None if method == "GET" else {}, cookie=self.guest(scope),
                        headers=headers)

    def assertRefused(self, method, route, scope):
        for value in (None,) + BAD_AUTH:
            res = self.call(method, route, scope, value)
            ctx = (method, route, scope, value)
            if value is not None and res[0] == 401:
                continue  # refused by the route's own login check: a bad header never becomes the cookie
            self.assertEqual(res[0], 403, ctx)
            errors = ("guest_forbidden", "guest_history_hidden")
            if route.endswith("*") and value is not None:
                errors += ("forbidden",)  # these modules refuse any Authorization header themselves
            self.assertIn(res[2].get("error"), errors, ctx)

    def test_every_route_has_a_policy(self):
        groups = (OPEN, PORTAL_ONLY, OWN_CHECK, FULL_ONLY, MODULES, REFUSED)
        known = set().union(*groups)
        found = route_inventory()
        self.assertEqual(sum(map(len, groups)), len(known), "a route is in two groups")
        self.assertEqual(found - known, set(), "new routes need an explicit guest policy in this file")
        self.assertEqual(known - found, set(), "policies for routes that no longer exist")

    def test_refused_routes(self):
        with patch.object(server, "guacamole_desktop_launch") as launch:
            for method, route in sorted(REFUSED):
                for scope in server.GUEST_SCOPES:
                    self.assertRefused(method, route, scope)
            launch.assert_not_called()

    def test_phone_routes_are_all_refused(self):
        phone = {r for r in route_inventory() if "/api/phone" in r[1]}
        self.assertGreaterEqual(len(phone), 15)
        self.assertLessEqual(phone, REFUSED)

    def test_full_only_routes(self):
        for method, route in sorted(FULL_ONLY):
            self.assertRefused(method, route, "read")
            self.assertNotEqual(self.call(method, route, "full")[0], 403, (method, route))

    def test_open_and_portal_routes(self):
        for method, route in sorted(OPEN):
            for scope in server.GUEST_SCOPES:
                self.assertNotIn(self.call(method, route, scope)[0], (401, 403), (method, route))
        for method, route in sorted(PORTAL_ONLY):
            self.assertEqual(self.call(method, route, "read")[0], 404, (method, route))


if __name__ == "__main__":
    unittest.main()
