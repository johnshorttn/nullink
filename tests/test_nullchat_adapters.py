"""Provider adapters against a local fake server. No real network."""
from __future__ import annotations

import json
import logging
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from nullchat_hub.adapters.anthropic import AnthropicAdapter
from nullchat_hub.adapters.openai_compat import OpenAICompatAdapter
from nullchat_hub.adapters.slack import SlackAgentAdapter
from nullchat_hub.slack_api import SlackClient, render_prompt
from nullchat_hub.config import DEFAULT_URLS
from nullchat_hub.context import TurnContext
from nullchat_hub.http_json import ProviderError
from nullchat_hub.secrets import KeyStore, SecretValue, load_keys
from tests.nullchat_support import bot, make_settings


KEY = "sk-ant-test-not-real-0000"


class FakeProvider(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        self.server.seen.append({
            "path": self.path,
            "headers": {k: v for k, v in self.headers.items()},
            "body": json.loads(raw.decode()),
        })
        if self.server.mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1/stolen")
            self.end_headers()
            return
        if self.server.mode == "echo-key":
            payload = {"error": f"bad key {KEY}"}
            status = 400
        else:
            payload = self.server.payload
            status = 200
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), FakeProvider)
        self.httpd.seen = []
        self.httpd.mode = "ok"
        self.httpd.payload = {}
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def ctx(self):
        return TurnContext("claude", "claude-sonnet-4-5", "You are Claude. Goal: ship it.", "John: @Claude hi", 600)

    def test_official_urls(self):
        self.assertEqual(DEFAULT_URLS["anthropic"], "https://api.anthropic.com/v1/messages")
        self.assertEqual(DEFAULT_URLS["openai"], "https://api.openai.com/v1/chat/completions")
        self.assertEqual(DEFAULT_URLS["xai"], "https://api.x.ai/v1/chat/completions")
        self.assertEqual(DEFAULT_URLS["deepseek"], "https://api.deepseek.com/chat/completions")

    def test_anthropic_openai_xai_deepseek_and_responses(self):
        cases = [
            ("anthropic", AnthropicAdapter(model="claude-sonnet-4-5", base_url=self.base + "/v1/messages", api_key=KEY),
             {"content": [{"type": "text", "text": "from claude"}], "usage": {"input_tokens": 11, "output_tokens": 7}, "model": "claude-sonnet-4-5"},
             "/v1/messages", "x-api-key"),
            ("openai", OpenAICompatAdapter(model="gpt-4o-mini", base_url=self.base + "/v1/chat/completions", api_key=KEY, style="chat"),
             {"choices": [{"message": {"role": "assistant", "content": "from openai"}}], "usage": {"prompt_tokens": 4, "completion_tokens": 2}},
             "/v1/chat/completions", "Authorization"),
            ("xai", OpenAICompatAdapter(model="grok-3", base_url=self.base + "/v1/chat/completions", api_key=KEY, style="chat"),
             {"choices": [{"message": {"content": "from grok"}}], "usage": {"prompt_tokens": 3, "completion_tokens": 1}},
             "/v1/chat/completions", "Authorization"),
            ("deepseek", OpenAICompatAdapter(model="deepseek-chat", base_url=self.base + "/chat/completions", api_key=KEY, style="chat"),
             {"choices": [{"message": {"content": "from deepseek"}}], "usage": {"prompt_tokens": 8, "completion_tokens": 5}},
             "/chat/completions", "Authorization"),
            ("responses", OpenAICompatAdapter(model="gpt-4o-mini", base_url=self.base + "/v1/responses", api_key=KEY, style="responses"),
             {"output_text": "from responses", "usage": {"input_tokens": 6, "output_tokens": 2}},
             "/v1/responses", "Authorization"),
        ]
        for name, adapter, payload, path, header in cases:
            self.httpd.seen.clear()
            self.httpd.payload = payload
            reply = adapter.send(self.ctx())
            self.assertEqual(self.httpd.seen[-1]["path"], path, name)
            received = {k.lower(): v for k, v in self.httpd.seen[-1]["headers"].items()}
            self.assertIn(KEY, received[header.lower()])
            body = self.httpd.seen[-1]["body"]
            if name == "anthropic":
                self.assertEqual(body["max_tokens"], 600)
                self.assertIn("Goal: ship it.", body["system"])
                self.assertIn("John: @Claude hi", body["messages"][0]["content"])
            elif name == "responses":
                self.assertEqual(body["max_output_tokens"], 600)
                self.assertIn("Goal: ship it.", body["instructions"])
            else:
                self.assertEqual(body["max_tokens"], 600)
                self.assertEqual(body["messages"][0]["role"], "system")
                self.assertIn("John:", body["messages"][1]["content"])
            self.assertTrue(reply.text.startswith("from "), name)
            self.assertIsNotNone(reply.usage)
            self.assertGreater(reply.usage.input_tokens, 0)

    def test_missing_usage_redirect_and_key_is_scrubbed_from_errors_and_logs(self):
        adapter = OpenAICompatAdapter(
            model="gpt-4o-mini", base_url=self.base + "/v1/chat/completions", api_key=KEY, style="chat",
            redact_with=[KEY],
        )
        self.httpd.payload = {"choices": [{"message": {"content": "no usage here"}}]}
        reply = adapter.send(self.ctx())
        self.assertIsNone(reply.usage)
        self.httpd.payload = {"choices": [{"message": {"content": "partial"}}], "usage": {"prompt_tokens": 3}}
        self.assertIsNone(adapter.send(self.ctx()).usage)

        self.httpd.mode = "redirect"
        with self.assertRaises(ProviderError) as caught:
            adapter.send(self.ctx())
        self.assertIn("redirect_refused", str(caught.exception))
        self.assertEqual(len(self.httpd.seen), 3)

        self.httpd.mode = "echo-key"
        stream = __import__("io").StringIO()
        handler = logging.StreamHandler(stream)
        log = logging.getLogger("nullchat-test-keys")
        log.setLevel(logging.INFO)
        log.addHandler(handler)
        keys = KeyStore({"claude": SecretValue(KEY)})
        log.addFilter(keys.logging_filter())
        try:
            adapter.send(self.ctx())
        except ProviderError as exc:
            log.info("provider error: %s", exc)
            self.assertNotIn(KEY, str(exc))
        else:
            self.fail("expected provider error")
        self.assertNotIn(KEY, stream.getvalue())
        log.removeHandler(handler)

    def test_keys_load_from_a_path_in_the_environment_and_check_output_hides_them(self):
        from nullchat_hub.__main__ import report
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "anthropic.key"
            path.write_text(KEY + "\n", encoding="utf-8")
            cfg = make_settings(Path(tmp), [bot(
                "claude", "Claude", model="m", key_file="/no/such/file", key_file_env="NULLCHAT_KEY_FILE_ANTHROPIC",
            )], {"m": {"in": "1", "out": "1"}})
            keys = load_keys(cfg.bots, {"NULLCHAT_KEY_FILE_ANTHROPIC": str(path)})
            self.assertTrue(keys.present("claude"))
            self.assertEqual(keys.reveal("claude"), KEY)
            text = report(cfg, keys, False)
            self.assertIn("key=present", text)
            self.assertNotIn(KEY, text)
            self.assertNotIn("sk-ant", text)
            self.assertEqual(repr(keys), "KeyStore(present=['claude'])")

    def test_slack_post_mentions_the_agent_and_scrubs_the_token(self):
        doc = SlackAgentAdapter.__doc__ or ""
        self.assertIn("Slack thread", doc)
        self.assertIn("signed Slack event", doc)
        token = "xoxb-test-not-a-real-slack-token"
        self.httpd.payload = {"ok": True, "ts": "100.1"}
        client = SlackClient(self.base + "/api")
        text = render_prompt(
            room_id="room_abc", chain_id="chain_1", turn_id=3, user_id="UMORC",
            lines=[("John", "hello")],
        )
        ts = client.post_message(token, "C0TEST", text, thread_ts=None)
        self.assertEqual(ts, "100.1")
        body = self.httpd.seen[-1]["body"]
        self.assertIn("nullchat:v1", body["text"])
        self.assertIn("<@UMORC>", body["text"])
        self.assertIn("John: hello", body["text"])
        self.assertNotIn("thread_ts", body)
        self.httpd.mode = "ok"
        self.httpd.payload = {"ok": False, "error": token}
        try:
            client.post_message(token, "C0TEST", "x", thread_ts="100.1")
        except Exception as exc:
            self.assertNotIn(token, str(exc))
        else:
            self.fail("expected slack error")


if __name__ == "__main__":
    unittest.main()
