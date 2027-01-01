"""Medium review findings 137 and 138: phone-drive framing and inline handlers under the page CSP.
The app.js findings are covered by tests/js/app_scratch_chat_test.js."""
import re
import unittest
from html.parser import HTMLParser

import server
from tests.test_files_manager import FMBase


class InlineHandlers(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found = []

    def handle_starttag(self, tag, attrs):
        self.found += [(tag, k) for k, _ in attrs if k.startswith("on")]


class FramingTests(FMBase):
    def ancestors(self, path):
        st, hdrs, _, _ = self.req(path)
        self.assertEqual(st, 200)
        return re.search(r"frame-ancestors ([^;]+)", dict(hdrs)["Content-Security-Policy"]).group(1)

    def test_phone_drive_frameable_by_same_origin_only(self):
        self.assertEqual(self.ancestors("/phone-drive/"), "'self'")

    def test_main_page_still_not_frameable(self):
        self.assertEqual(self.ancestors("/index.html"), "'none'")


class GuestAuditButtonTests(unittest.TestCase):
    def test_no_inline_handlers_in_index(self):
        p = InlineHandlers()
        p.feed((server.STATIC / "index.html").read_text())
        self.assertEqual(p.found, [])

    def test_button_listener_is_attached(self):
        js = (server.STATIC / "guest.js").read_text()
        self.assertRegex(js, r'ab\.addEventListener\("click", \(\) => \{ location\.href = "/guest-audit"')


if __name__ == "__main__":
    unittest.main()
