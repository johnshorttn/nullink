"""NullAxis MCP tools.

No reads under /etc. Connections to production ports 8766, 8770, 8775, and 8784
are refused. Loopback on any other port is allowed so a throwaway TLS server can
exercise the real SSL context.
"""

import base64
import datetime
import hashlib
import io
import json
import os
import socket
import ssl
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import mcp_http_server
import mcp_server
import nullaxis_client
import oauth_gateway
from oauth_store import SCOPE, Store, challenge

SECRET = "unit-test-nullaxis-key-do-not-leak"
LIVE_PORTS = {8766, 8770, 8775, 8784}
ROOT = Path(__file__).resolve().parents[1]

_orig_open = io.open
_orig_read_text = Path.read_text
_orig_read_bytes = Path.read_bytes
_orig_create = socket.create_connection
_orig_connect = socket.socket.connect
_orig_urlopen = urllib.request.urlopen
_hits = []


def _refuse(path):
    text = os.path.abspath(os.fspath(path))
    if text == "/etc" or text.startswith("/etc/"):
        _hits.append(text)
        raise AssertionError("test tried to read " + text)


def _guard_open(file, *args, **kwargs):
    if not isinstance(file, int):
        _refuse(file)
    return _orig_open(file, *args, **kwargs)


def _guard_read_text(self, *args, **kwargs):
    _refuse(self)
    return _orig_read_text(self, *args, **kwargs)


def _guard_read_bytes(self, *args, **kwargs):
    _refuse(self)
    return _orig_read_bytes(self, *args, **kwargs)


def _loopback_ok(address) -> bool:
    if not isinstance(address, tuple) or len(address) < 2:
        return False
    host = str(address[0]).lower().strip("[]")
    try:
        port = int(address[1])
    except (TypeError, ValueError):
        return False
    if port in LIVE_PORTS:
        return False
    return host in {"127.0.0.1", "localhost", "::1"}


def _guard_create(address, *args, **kwargs):
    if not _loopback_ok(address):
        raise AssertionError(f"network call blocked: {address}")
    return _orig_create(address, *args, **kwargs)


def _guard_connect(self, address):
    if not _loopback_ok(address):
        port = address[1] if isinstance(address, tuple) and len(address) > 1 else None
        if port in LIVE_PORTS:
            raise AssertionError(f"network call blocked to production port {port}")
        raise AssertionError(f"network call blocked: {address}")
    return _orig_connect(self, address)


def _guard_urlopen(*args, **kwargs):
    raise AssertionError("urlopen blocked")


def setUpModule():
    _hits.clear()
    io.open = _guard_open
    Path.read_text = _guard_read_text
    Path.read_bytes = _guard_read_bytes
    socket.create_connection = _guard_create
    socket.socket.connect = _guard_connect
    urllib.request.urlopen = _guard_urlopen


def tearDownModule():
    io.open = _orig_open
    Path.read_text = _orig_read_text
    Path.read_bytes = _orig_read_bytes
    socket.create_connection = _orig_create
    socket.socket.connect = _orig_connect
    urllib.request.urlopen = _orig_urlopen
    if _hits:
        raise AssertionError("NullAxis tests touched /etc: " + repr(_hits))


def write_private(path: Path, text: str, mode: int = 0o600) -> None:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, mode)


def sample_config(directory: Path, key: str = SECRET, **extra) -> Path:
    key_path = directory / "bot.key"
    write_private(key_path, key + "\n")
    body = {
        "base_url": "https://174.138.181.196:8443/api/v3",
        "host_header": "pm1.nullaxis.nullverse.cloud",
        "user": "apikey",
        "key_file": str(key_path),
        "timeout_seconds": 20,
        "max_response_bytes": 1048576,
    }
    body.update(extra)
    path = directory / "nullaxis.json"
    write_private(path, json.dumps(body))
    return path


def work_package(lock=4, subject="Old"):
    return {
        "id": 15,
        "lockVersion": lock,
        "subject": subject,
        "description": {"format": "markdown", "raw": "desc", "html": "<p>desc</p>"},
        "startDate": "2026-01-02",
        "dueDate": None,
        "_links": {
            "project": {"href": "/api/v3/projects/3", "title": "Sandbox"},
            "type": {"href": "/api/v3/types/1", "title": "Task"},
            "status": {"href": "/api/v3/statuses/1", "title": "New"},
            "priority": {"href": "/api/v3/priorities/8", "title": "Normal"},
            "assignee": {"href": "/api/v3/users/6", "title": "bot-jinx"},
            "parent": {"href": None},
            "echo": {"href": "/api/v3/nowhere", "title": SECRET},
        },
        "leaked": SECRET,
    }


class FakeOpenProject:
    def __init__(self):
        self.calls = []
        self.fail = None

    def __call__(self, method, path, query, body):
        self.calls.append((method, path, query, body))
        if self.fail and method in {"PATCH", "POST", "GET"} and path.startswith("/work_packages"):
            status, payload = self.fail
            if path != "/work_packages/15/activities":
                return status, payload
        if path == "/projects" and method == "GET":
            return 200, {"total": 1, "_embedded": {"elements": [
                {"id": 3, "identifier": "nullaxis-sandbox", "name": "Sandbox", "active": True, "leaked": SECRET}
            ]}}
        if path == "/projects/nullaxis-sandbox" and method == "GET":
            return 200, {"id": 3, "identifier": "nullaxis-sandbox", "name": "Sandbox"}
        if path == "/work_packages/15" and method == "GET":
            return 200, work_package()
        if path == "/work_packages/15/activities" and method == "GET":
            return 200, {"total": 1, "_embedded": {"elements": [{
                "id": 9,
                "comment": {"raw": "shipped"},
                "createdAt": "2026-12-16T00:00:00Z",
                "details": [{"raw": "Status changed"}],
                "_links": {"user": {"href": "/api/v3/users/6", "title": "bot-jinx"}},
                "leaked": SECRET,
            }]}}
        if path == "/work_packages/15/activities" and method == "POST":
            return 201, {
                "id": 10,
                "comment": body["comment"],
                "createdAt": "2026-12-16T01:00:00Z",
                "_links": {"user": {"href": "/api/v3/users/6", "title": "bot-jinx"}},
            }
        if path == "/work_packages" and method == "POST":
            created = work_package(0, body["subject"])
            created["description"] = body.get("description", {"raw": ""})
            return 201, created
        if path == "/work_packages/15" and method == "PATCH":
            updated = work_package(body["lockVersion"] + 1, body.get("subject", "Old"))
            return 200, updated
        if path in {"/statuses", "/types", "/priorities"}:
            label = {"/statuses": "New", "/types": "Task", "/priorities": "Normal"}[path]
            return 200, {"total": 1, "_embedded": {"elements": [
                {"id": 1, "name": label, "isDefault": True, "isClosed": False}
            ]}}
        if path == "/memberships":
            return 200, {"total": 1, "_embedded": {"elements": [{
                "id": 4,
                "_links": {
                    "principal": {"href": "/api/v3/users/6", "title": "bot-jinx"},
                    "roles": [{"href": "/api/v3/roles/5", "title": "NullAxis read_write"}],
                },
                "leaked": SECRET,
            }]}}
        if path.startswith("/projects/") and path.endswith("/work_packages"):
            return 200, {"total": 1, "_embedded": {"elements": [work_package()]}}
        if path == "/work_packages" and method == "GET":
            return 200, {"total": 0, "_embedded": {"elements": []}}
        return 500, {"message": "unexpected " + method + " " + path}


class NullAxisTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self._env = os.environ.get("NULLAXIS_CONFIG")
        os.environ["NULLAXIS_CONFIG"] = str(self.dir / "missing.json")
        nullaxis_client.reset_state()
        mcp_http_server.bind_sessions(())
        self.fake = FakeOpenProject()
        self.addCleanup(nullaxis_client.reset_state)
        self.addCleanup(lambda: mcp_http_server.bind_sessions(()))

    def tearDown(self):
        if self._env is None:
            os.environ.pop("NULLAXIS_CONFIG", None)
        else:
            os.environ["NULLAXIS_CONFIG"] = self._env

    def config_path(self, **extra):
        return sample_config(self.dir, **extra)

    def client(self, **extra):
        config = nullaxis_client.load_config(str(self.config_path(**extra)))
        return nullaxis_client.Client(config, transport=self.fake)

    def install(self, **extra):
        nullaxis_client.install_client(self.client(**extra))

    def names(self, sessions):
        mcp_http_server.bind_sessions(sessions)
        try:
            return [tool["name"] for tool in mcp_http_server.visible_tools()]
        finally:
            mcp_http_server.bind_sessions(())


class ConfigTests(NullAxisTest):
    def test_missing_file_is_not_configured_and_does_not_stick(self):
        self.assertIsNone(nullaxis_client.load_config(str(self.dir / "missing.json")))
        mcp_http_server.bind_sessions(["chatgpt"])
        self.assertFalse(any(name.startswith("nullaxis_") for name in self.names(["chatgpt"])))
        self.assertFalse(nullaxis_client._state["loaded"])
        with self.assertRaises(nullaxis_client.NullAxisError) as caught:
            nullaxis_client.call_tool("nullaxis_list_projects", {})
        self.assertEqual(str(caught.exception), "NullAxis is not configured")
        self.assertNotIn(SECRET, str(caught.exception))
        ready = self.client()
        with patch.object(nullaxis_client.Client, "from_path", return_value=ready):
            self.assertIn("nullaxis_list_projects", self.names(["chatgpt"]))

    def test_invalid_config_is_cached_without_the_key(self):
        path = self.dir / "nullaxis.json"
        write_private(path, "this is not json " + SECRET)
        stderr = io.StringIO()
        os.environ["NULLAXIS_CONFIG"] = str(path)
        with patch("sys.stderr", stderr):
            mcp_http_server.bind_sessions(["chatgpt"])
            self.assertFalse(any(name.startswith("nullaxis_") for name in
                                 [tool["name"] for tool in mcp_http_server.visible_tools()]))
        self.assertIn("NullAxis config is invalid", stderr.getvalue())
        self.assertNotIn(SECRET, stderr.getvalue())
        self.assertTrue(nullaxis_client._state["loaded"])
        write_private(path, json.dumps({"base_url": "https://174.138.181.196:8443/api/v3",
                                        "host_header": "pm1.nullaxis.nullverse.cloud",
                                        "key_file": str(self.dir / "bot.key")}))
        self.assertEqual(nullaxis_client.tools_if_configured(), [])

    def test_loose_mode_and_inline_key_are_refused(self):
        path = self.config_path()
        os.chmod(path, 0o644)
        with self.assertRaises(nullaxis_client.ConfigError) as caught:
            nullaxis_client.load_config(str(path))
        self.assertEqual(str(caught.exception), nullaxis_client.CONFIG_MODE)
        self.assertNotIn(SECRET, str(caught.exception))

        os.chmod(path, 0o600)
        key = self.dir / "bot.key"
        os.chmod(key, 0o644)
        with self.assertRaises(nullaxis_client.ConfigError) as caught:
            nullaxis_client.load_config(str(path))
        self.assertEqual(str(caught.exception), nullaxis_client.KEY_MODE)
        self.assertNotIn(SECRET, str(caught.exception))

        os.chmod(key, 0o600)
        planted = dict(json.loads(path.read_text(encoding="utf-8")))
        planted["api_key"] = SECRET
        write_private(path, json.dumps(planted))
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            with self.assertRaises(nullaxis_client.ConfigError) as caught:
                nullaxis_client.load_config(str(path))
        self.assertEqual(str(caught.exception), nullaxis_client.KEY_INLINE)
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertNotIn(SECRET, stderr.getvalue())

    def test_symlink_userinfo_and_relative_key_are_refused(self):
        path = self.config_path()
        link = self.dir / "linked.json"
        link.symlink_to(path)
        with self.assertRaises(nullaxis_client.ConfigError):
            nullaxis_client.load_config(str(link))
        body = json.loads(path.read_text(encoding="utf-8"))
        body["base_url"] = "https://apikey:" + SECRET + "@174.138.181.196:8443/api/v3"
        write_private(path, json.dumps(body))
        with self.assertRaises(nullaxis_client.ConfigError) as caught:
            nullaxis_client.load_config(str(path))
        self.assertNotIn(SECRET, str(caught.exception))
        body["base_url"] = "https://174.138.181.196:8443/api/v3"
        body["key_file"] = "bot.key"
        write_private(path, json.dumps(body))
        with self.assertRaises(nullaxis_client.ConfigError):
            nullaxis_client.load_config(str(path))

    def test_repr_and_headers_do_not_treat_the_key_as_a_url(self):
        config = nullaxis_client.load_config(str(self.config_path()))
        self.assertEqual(repr(config), "NullAxisConfig(redacted)")
        self.assertNotIn(SECRET, repr(config))
        client = nullaxis_client.Client(config, transport=self.fake)
        headers = client.request_headers(False)
        self.assertEqual(headers["Host"], "pm1.nullaxis.nullverse.cloud")
        self.assertNotIn("174.138.181.196", headers["Host"])
        decoded = base64.b64decode(headers["Authorization"].split(" ", 1)[1]).decode()
        self.assertEqual(decoded, "apikey:" + SECRET)
        self.assertNotIn(SECRET, client.scrub("failed " + SECRET + " " + headers["Authorization"]))


class ToolScopeTests(NullAxisTest):
    def test_other_sessions_do_not_see_nullaxis_tools(self):
        self.install()
        base = [tool["name"] for tool in mcp_server.TOOLS]
        for sessions in ([], ["morc"], ["ops"], ["forge"], ["chatgpt", "morc"], ["morc", "chatgpt"]):
            names = self.names(sessions)
            self.assertFalse(any(name.startswith("nullaxis_") for name in names), sessions)
            self.assertEqual([name for name in names if not name.startswith("nullaxis_")], base)
            mcp_http_server.bind_sessions(sessions)
            try:
                response = mcp_http_server.handle_message({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "nullaxis_list_projects", "arguments": {}},
                })
            finally:
                mcp_http_server.bind_sessions(())
            self.assertTrue(response["result"]["isError"])
            self.assertIn("Unknown tool", response["result"]["content"][0]["text"])
        self.assertEqual(self.fake.calls, [])
        self.assertTrue(all(not name.startswith("nullaxis_") for name in base))
        self.assertNotIn("nullaxis_delete_work_package", nullaxis_client.TOOL_NAMES)
        self.assertFalse(any("delete" in name for name in nullaxis_client.TOOL_NAMES))

    def test_chatgpt_session_sees_the_tools_and_can_call_them(self):
        self.install()
        names = self.names(["chatgpt"])
        expected = {
            "nullaxis_list_projects",
            "nullaxis_list_work_packages",
            "nullaxis_get_work_package",
            "nullaxis_create_work_package",
            "nullaxis_update_work_package",
            "nullaxis_add_comment",
            "nullaxis_list_statuses_types_priorities",
            "nullaxis_list_project_members",
        }
        self.assertTrue(expected <= set(names))
        self.assertEqual(len(expected), 8)
        mcp_http_server.bind_sessions(["chatgpt"])
        try:
            listed = mcp_http_server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            called = mcp_http_server.handle_message({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "nullaxis_list_projects", "arguments": {}},
            })
        finally:
            mcp_http_server.bind_sessions(())
        listed_names = {tool["name"] for tool in listed["result"]["tools"]}
        self.assertTrue(expected <= listed_names)
        self.assertFalse(called["result"]["isError"])
        body = called["result"]["content"][0]["text"]
        self.assertIn("nullaxis-sandbox", body)
        self.assertNotIn(SECRET, body)
        self.assertEqual(mcp_http_server.MCPHandler.tool_sessions(None), [])
        self.assertFalse(any(name.startswith("nullaxis_") for name in self.names([])))

    def test_oauth_chatgpt_client_is_the_only_session(self):
        store = Store({
            "issuer": "https://nullink.example/connect/oauth",
            "resource": "https://nullink.example/connect/mcp",
            "redirect_uris": [
                "https://chatgpt.com/connector_platform_oauth_redirect",
                "https://example.com/callback",
            ],
            "database": str(self.dir / "oauth.sqlite3"),
        })

        def mint(redirect):
            client_id = store.register({"redirect_uris": [redirect]})["client_id"]
            verifier = "a" * 43
            request, browser = store.authorize({
                "client_id": client_id, "redirect_uri": redirect, "state": "opaque-state",
                "code_challenge": challenge(verifier), "code_challenge_method": "S256",
                "response_type": "code", "resource": store.resource, "scope": SCOPE,
            })
            store.decide(request, True)
            code = parse_qs(urlsplit(store.poll(request, browser)).query)["code"][0]
            return store.token({
                "grant_type": "authorization_code", "code": code, "client_id": client_id,
                "redirect_uri": redirect, "code_verifier": verifier, "resource": store.resource,
            })

        chatgpt = mint("https://chatgpt.com/connector_platform_oauth_redirect")
        other = mint("https://example.com/callback")
        self.assertEqual(store.access_redirect_host(chatgpt["access_token"]), "chatgpt.com")
        self.assertEqual(store.access_redirect_host(other["access_token"]), "example.com")
        self.assertIsNone(store.access_redirect_host(chatgpt["refresh_token"]))
        self.assertIsNone(store.access_redirect_host("not-a-token"))
        store.revoke(chatgpt["access_token"])
        self.assertIsNone(store.access_redirect_host(chatgpt["access_token"]))

        def sessions_for(token):
            handler = oauth_gateway.Handler.__new__(oauth_gateway.Handler)
            handler.headers = {"Authorization": "Bearer " + token}
            handler.server = SimpleNamespace(oauth=store)
            return handler.tool_sessions()

        fresh = mint("https://chatgpt.com/connector_platform_oauth_redirect")
        self.assertEqual(sessions_for(fresh["access_token"]), ["chatgpt"])
        self.assertEqual(sessions_for(other["access_token"]), [])
        self.assertEqual(sessions_for("nope"), [])

    def test_security_schemes_are_copied_not_stored_on_the_specs(self):
        self.install()
        original = mcp_server.TOOLS[0].get("securitySchemes")
        mcp_server.TOOLS[0]["securitySchemes"] = [{"type": "oauth2", "scopes": ["nullink:admin"]}]
        try:
            mcp_http_server.bind_sessions(["chatgpt"])
            tools = mcp_http_server.visible_tools()
        finally:
            mcp_http_server.bind_sessions(())
            if original is None:
                mcp_server.TOOLS[0].pop("securitySchemes", None)
            else:
                mcp_server.TOOLS[0]["securitySchemes"] = original
        matched = next(tool for tool in tools if tool["name"] == "nullaxis_list_projects")
        self.assertEqual(matched["securitySchemes"], [{"type": "oauth2", "scopes": ["nullink:admin"]}])
        self.assertNotIn("securitySchemes", nullaxis_client.tool_specs()[0])


class ApiTests(NullAxisTest):
    def setUp(self):
        super().setUp()
        self.api = self.client()

    def test_list_filters_pagination_and_lookups(self):
        projects = self.api.list_projects({})
        self.assertEqual(projects["projects"][0]["identifier"], "nullaxis-sandbox")
        self.assertNotIn(SECRET, json.dumps(projects))
        listed = self.api.list_work_packages({
            "project": "nullaxis-sandbox", "status": 1, "assignee": 6, "text": "sandbox",
            "offset": 2, "page_size": 10,
        })
        method, path, query, body = self.fake.calls[-1]
        self.assertEqual(method, "GET")
        self.assertEqual(path, "/projects/nullaxis-sandbox/work_packages")
        self.assertIsNone(body)
        self.assertEqual(query["offset"], "2")
        self.assertEqual(query["pageSize"], "10")
        filters = json.loads(query["filters"])
        self.assertEqual(filters, [
            {"status": {"operator": "=", "values": ["1"]}},
            {"assignee": {"operator": "=", "values": ["6"]}},
            {"subjectOrId": {"operator": "**", "values": ["sandbox"]}},
        ])
        self.assertEqual(listed["work_packages"][0]["id"], 15)
        self.assertNotIn("description", listed["work_packages"][0])
        self.assertNotIn(SECRET, json.dumps(listed))

        # OpenProject lists only open items when filters is missing, so "no filter" must be sent as [].
        self.api.list_work_packages({})
        self.assertEqual(self.fake.calls[-1][2]["filters"], "[]")
        self.api.list_projects({})
        self.assertNotIn("filters", self.fake.calls[-1][2])

        catalog = self.api.list_statuses_types_priorities({})
        self.assertEqual(catalog["statuses"][0]["name"], "New")
        self.assertEqual(catalog["types"][0]["id"], 1)
        self.assertEqual(catalog["priorities"][0]["name"], "Normal")
        members = self.api.list_project_members({"project": "nullaxis-sandbox"})
        self.assertEqual(members["members"][0]["user_id"], 6)
        self.assertEqual(members["members"][0]["name"], "bot-jinx")
        self.assertEqual(members["members"][0]["roles"][0]["name"], "NullAxis read_write")
        self.assertNotIn(SECRET, json.dumps(members))

    def test_get_includes_activities_and_scrubs_the_key(self):
        package = self.api.get_work_package({"id": 15})
        self.assertEqual(package["lockVersion"], 4)
        self.assertEqual(package["activities"][0]["comment"], "shipped")
        self.assertEqual(package["activities"][0]["user"]["id"], 6)
        self.assertEqual(package["assignee"]["name"], "bot-jinx")
        self.assertNotIn(SECRET, json.dumps(package))
        self.assertNotIn("leaked", package)

    def test_create_sends_only_the_given_fields(self):
        created = self.api.create_work_package({
            "project": "nullaxis-sandbox",
            "type": 1,
            "subject": "Build the gate",
            "description": "notes",
            "assignee": 6,
            "start_date": "2026-12-16",
        })
        method, path, query, body = self.fake.calls[-1]
        self.assertEqual((method, path), ("POST", "/work_packages"))
        self.assertEqual(set(body), {"subject", "description", "startDate", "_links"})
        self.assertEqual(body["subject"], "Build the gate")
        self.assertEqual(body["description"], {"raw": "notes"})
        self.assertEqual(body["startDate"], "2026-12-16")
        self.assertEqual(set(body["_links"]), {"project", "type", "assignee"})
        self.assertEqual(body["_links"]["project"]["href"], "/api/v3/projects/nullaxis-sandbox")
        self.assertEqual(body["_links"]["type"]["href"], "/api/v3/types/1")
        self.assertEqual(body["_links"]["assignee"]["href"], "/api/v3/users/6")
        self.assertEqual(created["subject"], "Build the gate")
        self.assertNotIn(SECRET, json.dumps(created))
        self.fake.calls.clear()
        with self.assertRaises(nullaxis_client.NullAxisError):
            self.api.create_work_package({"project": "nullaxis-sandbox", "type": 1, "subject": "x", "delete": True})
        self.assertEqual(self.fake.calls, [])

    def test_update_uses_lock_version_and_patches_only_given_fields(self):
        updated = self.api.update_work_package({"id": 15, "lock_version": 4, "subject": "New"})
        self.assertEqual(len(self.fake.calls), 1)
        method, path, _query, body = self.fake.calls[0]
        self.assertEqual((method, path), ("PATCH", "/work_packages/15"))
        self.assertEqual(body, {"lockVersion": 4, "subject": "New"})
        self.assertEqual(updated["lockVersion"], 5)
        self.assertNotIn(SECRET, json.dumps(updated))

        self.fake.calls.clear()
        self.api.update_work_package({"id": 15, "assignee": 6, "priority": 8})
        self.assertEqual(self.fake.calls[0][0], "GET")
        patched = self.fake.calls[1][3]
        self.assertEqual(patched, {
            "lockVersion": 4,
            "_links": {
                "assignee": {"href": "/api/v3/users/6"},
                "priority": {"href": "/api/v3/priorities/8"},
            },
        })
        self.assertNotIn("subject", patched)

        self.fake.calls.clear()
        self.api.update_work_package({"id": 15, "lock_version": 4, "assignee": None, "due_date": None})
        self.assertEqual(self.fake.calls[0][3], {
            "lockVersion": 4,
            "dueDate": None,
            "_links": {"assignee": {"href": None}},
        })

    def test_comment_and_openproject_errors(self):
        result = self.api.add_comment({"id": 15, "comment": "hello"})
        method, path, _query, body = self.fake.calls[-1]
        self.assertEqual((method, path), ("POST", "/work_packages/15/activities"))
        self.assertEqual(body, {"comment": {"raw": "hello"}})
        self.assertEqual(result["activity"]["comment"], "hello")
        self.assertNotIn(SECRET, json.dumps(result))

        basic = self.api._authorization()
        self.fake.fail = (409, {"message": "stale " + SECRET + " " + basic})
        with self.assertRaises(nullaxis_client.NullAxisError) as caught:
            self.api.update_work_package({"id": 15, "lock_version": 1, "subject": "x"})
        text = str(caught.exception)
        self.assertIn("lockVersion is stale", text)
        self.assertNotIn(SECRET, text)
        self.assertNotIn(basic, text)

        self.fake.fail = (401, {"message": SECRET})
        with self.assertRaises(nullaxis_client.NullAxisError) as caught:
            self.api.get_work_package({"id": 15})
        self.assertIn("HTTP 401", str(caught.exception))
        self.assertNotIn(SECRET, str(caught.exception))

        self.fake.fail = (422, {"message": "Multiple errors", "_embedded": {"errors": [
            {"message": "Subject can't be blank."},
            {"message": "also " + SECRET},
        ]}})
        with self.assertRaises(nullaxis_client.NullAxisError) as caught:
            self.api.get_work_package({"id": 15})
        self.assertIn("Subject can't be blank.", str(caught.exception))
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertIn("HTTP 422", str(caught.exception))

        self.fake.fail = (403, {"message": SECRET})
        with self.assertRaises(nullaxis_client.NullAxisError) as caught:
            self.api.get_work_package({"id": 15})
        self.assertIn("HTTP 403", str(caught.exception))
        self.assertNotIn(SECRET, str(caught.exception))

    def test_rejects_path_tricks_and_oversized_pages_before_any_call(self):
        before = len(self.fake.calls)
        for args in (
            {"project": "../etc"},
            {"project": "nullaxis-sandbox", "page_size": 1000},
            {"id": 0},
            {"id": True},
        ):
            with self.assertRaises(nullaxis_client.NullAxisError):
                if "id" in args:
                    self.api.get_work_package(args)
                else:
                    self.api.list_work_packages(args)
        self.assertEqual(len(self.fake.calls), before)


class TlsTests(NullAxisTest):
    def test_pin_context_is_local_and_the_default_factory_stays(self):
        factory = ssl._create_default_https_context
        ctx = nullaxis_client.make_ssl_context("ab" * 32)
        self.assertIs(ssl._create_default_https_context, factory)
        self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)
        self.assertFalse(ctx.check_hostname)
        sentinel = object()
        with patch("nullaxis_client.ssl.create_default_context", return_value=sentinel) as created:
            client = self.client()
            self.assertIs(client.ssl_context(), sentinel)
        created.assert_called_once_with()
        pinned = self.client(pin_sha256="cd" * 32)
        pinned_ctx = pinned.ssl_context()
        self.assertEqual(pinned_ctx.verify_mode, ssl.CERT_NONE)
        self.assertIsNot(pinned_ctx, sentinel)

    def test_connects_to_the_ip_and_names_the_certificate_for_the_host_header(self):
        client = self.client(pin_sha256="ab" * 32)
        seen = {}

        def fake_create(address, timeout=None):
            seen["address"] = address
            seen["timeout"] = timeout
            return object()

        def fake_handshake(raw, context, server_hostname, pin):
            seen["sni"] = server_hostname
            seen["pin"] = pin

            class Sock:
                def close(self):
                    pass

            return Sock()

        conn = nullaxis_client._NullAxisHTTPSConnection(client.config, client.ssl_context())
        with patch("nullaxis_client.socket.create_connection", fake_create), \
                patch("nullaxis_client.handshake", fake_handshake):
            conn.connect()
        self.assertEqual(seen["address"], ("174.138.181.196", 8443))
        self.assertEqual(seen["timeout"], 20)
        self.assertEqual(seen["sni"], "pm1.nullaxis.nullverse.cloud")
        self.assertEqual(seen["pin"], "ab" * 32)

    def test_pin_mismatch_and_response_cap(self):
        leaf = b"leaf-certificate"
        pin = hashlib.sha256(leaf).hexdigest()
        self.assertTrue(nullaxis_client.pin_matches(leaf, pin.upper()))
        self.assertFalse(nullaxis_client.pin_matches(leaf, "ab" * 32))

        class Tls:
            def __init__(self):
                self.closed = False

            def getpeercert(self, binary_form=False):
                return leaf

            def close(self):
                self.closed = True

        class Context:
            def wrap_socket(self, raw, server_hostname=None):
                self.server_hostname = server_hostname
                self.tls = Tls()
                return self.tls

        context = Context()
        ok = nullaxis_client.handshake(object(), context, "pm1.nullaxis.nullverse.cloud", pin)
        self.assertFalse(ok.closed)
        self.assertEqual(context.server_hostname, "pm1.nullaxis.nullverse.cloud")
        context = Context()
        with self.assertRaises(nullaxis_client.NullAxisError) as caught:
            nullaxis_client.handshake(object(), context, "pm1.nullaxis.nullverse.cloud", "ab" * 32)
        self.assertTrue(context.tls.closed)
        self.assertIn("pin mismatch", str(caught.exception))
        self.assertNotIn(SECRET, str(caught.exception))

        def reader(size):
            return b"x" * size

        with self.assertRaises(nullaxis_client.NullAxisError) as caught:
            nullaxis_client._read_limited(reader, 100)
        self.assertIn("size limit", str(caught.exception))
        self.assertEqual(nullaxis_client._read_limited(lambda size: b"", 100), b"")

    def test_connection_error_names_the_exception_class_only(self):
        client = self.client()

        def boom(method, path, query, body):
            raise AttributeError("wrap_socket missing " + SECRET)

        client._transport = boom
        with self.assertRaises(nullaxis_client.NullAxisError) as caught:
            client.request("GET", "/projects")
        text = str(caught.exception)
        self.assertIn("AttributeError", text)
        self.assertIn("NullAxis connection failed", text)
        self.assertNotIn(SECRET, text)
        self.assertNotIn("wrap_socket", text)


def _key_usage(ca: bool) -> "x509.KeyUsage":
    from cryptography import x509
    if ca:
        return x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False)
    return x509.KeyUsage(
        digital_signature=True, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
        encipher_only=False, decipher_only=False)


def _pem_pair(directory: Path, hostname: str, label: str):
    """Throwaway CA and leaf that pass OpenSSL X509_STRICT (Python 3.14).

    Strict verification rejects a CA without critical basicConstraints and
    keyCertSign, and a leaf without a subject key identifier plus an authority
    key identifier that matches the CA. Stays in the temp dir; does not touch /etc.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_key_usage(True), critical=True)
        .add_extension(ca_ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    leaf_ski = x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .add_extension(leaf_ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = directory / (label.replace(" ", "-") + "-ca.pem")
    leaf_path = directory / (label.replace(" ", "-") + "-leaf.pem")
    key_path = directory / (label.replace(" ", "-") + "-leaf.key")
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    leaf_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(ca_path, 0o600)
    os.chmod(leaf_path, 0o600)
    os.chmod(key_path, 0o600)
    return ca_path, leaf_path, key_path


class _LocalTls:
    """One-shot-or-more HTTPS server on 127.0.0.1 with a real SSLContext."""

    def __init__(self, leaf_pem: Path, leaf_key: Path):
        self._raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._raw.bind(("127.0.0.1", 0))
        self._raw.listen(5)
        self.port = self._raw.getsockname()[1]
        if self.port in LIVE_PORTS:
            self._raw.close()
            raise AssertionError("ephemeral port collided with a production port")
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.load_cert_chain(str(leaf_pem), str(leaf_key))
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while True:
            try:
                conn, _addr = self._raw.accept()
            except OSError:
                return
            try:
                tls = self._ctx.wrap_socket(conn, server_side=True)
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 65536:
                    block = tls.recv(4096)
                    if not block:
                        break
                    buf += block
                body = b'{"name":"sandbox"}'
                head = (
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(body)).encode("ascii")
                    + b"\r\nConnection: close\r\n\r\n"
                )
                tls.sendall(head + body)
                tls.close()
            except ssl.SSLError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self):
        try:
            self._raw.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class RealTlsTests(NullAxisTest):
    def test_real_ssl_context_trusts_only_the_ca_file(self):
        host = "pm1.nullaxis.test"
        ca_path, leaf_path, key_path = _pem_pair(self.dir, host, "NullAxis Test CA")
        other_ca, _other_leaf, _other_key = _pem_pair(self.dir, host, "Other CA")
        server = _LocalTls(leaf_path, key_path)
        self.addCleanup(server.close)
        factory = ssl._create_default_https_context
        seen = []
        real_create = ssl.create_default_context

        def spy(*args, **kwargs):
            seen.append(kwargs.get("cafile"))
            ctx = real_create(*args, **kwargs)
            # Python 3.14's default context sets this. Older OpenSSL still
            # accepts the flag; 3.14 rejects certs that omit AKI/SKI.
            ctx.verify_flags |= ssl.VERIFY_X509_STRICT
            return ctx

        path = sample_config(
            self.dir,
            base_url=f"https://127.0.0.1:{server.port}/api/v3",
            host_header=host,
            ca_file=str(ca_path),
            timeout_seconds=5,
        )
        config = nullaxis_client.load_config(str(path))
        client = nullaxis_client.Client(config)
        with patch("nullaxis_client.ssl.create_default_context", spy):
            ctx = client.ssl_context()
            self.assertTrue(ctx.check_hostname)
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(ctx.verify_flags & ssl.VERIFY_X509_STRICT)
            status, payload = client._https("GET", "/projects", {}, None)
        self.assertTrue(seen)
        self.assertTrue(all(item == str(ca_path) for item in seen))
        self.assertIs(ssl._create_default_https_context, factory)
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"name": "sandbox"})
        self.assertNotIn(SECRET, json.dumps(payload))

        wrong = sample_config(
            self.dir,
            base_url=f"https://127.0.0.1:{server.port}/api/v3",
            host_header=host,
            ca_file=str(other_ca),
            timeout_seconds=5,
        )
        # sample_config rewrites the same json path; load it before the next write.
        wrong_client = nullaxis_client.Client(nullaxis_client.load_config(str(wrong)))
        with self.assertRaises(nullaxis_client.NullAxisError) as caught:
            wrong_client._https("GET", "/projects", {}, None)
        text = str(caught.exception)
        self.assertIn("SSLCertVerificationError", text)
        self.assertIn("NullAxis TLS verification failed", text)
        self.assertNotIn(SECRET, text)
        for port in LIVE_PORTS:
            self.assertFalse(_loopback_ok(("127.0.0.1", port)))
            with self.assertRaises(AssertionError):
                _guard_create(("127.0.0.1", port))


class DocTests(NullAxisTest):
    def test_example_and_docs_describe_the_private_config(self):
        example = json.loads((ROOT / "deploy" / "nullaxis.json.example").read_text(encoding="utf-8"))
        self.assertEqual(example["base_url"], "https://174.138.181.196:8443/api/v3")
        self.assertEqual(example["host_header"], "pm1.nullaxis.nullverse.cloud")
        self.assertEqual(example["key_file"], "/etc/nullink/nullaxis-bot-jinx.key")
        self.assertEqual(example["ca_file"], "/etc/nullink/nullaxis-caddy-root.crt")
        self.assertNotIn("api_key", example)
        text = (ROOT / "docs" / "NULLAXIS-MCP.md").read_text(encoding="utf-8")
        self.assertIn("ca_file", text)
        self.assertIn("Caddy", text)
        self.assertIn("0600", text)
        self.assertIn("nullink-master", text)
        self.assertIn("/opt/nullink-master", text)
        self.assertIn("/opt/nullink", text)
        for name in nullaxis_client.TOOL_NAMES:
            self.assertIn(name, text)
        self.assertIn("nullink-oauth-gateway", text)


if __name__ == "__main__":
    unittest.main()
