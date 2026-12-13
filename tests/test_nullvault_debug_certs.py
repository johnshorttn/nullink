"""NULLVAULT_DEBUG_CERTS is off unless set. It does not relax a cert the attestation did not vouch for."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import nullvault

RELEASE = "aa" * 32
DEBUG = "bb" * 32
APK = "11" * 32
OTHER = "cc" * 32


class DebugCertTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._server = nullvault.server
        nullvault.server = SimpleNamespace(DATA=Path(self.tmp.name))
        os.environ.pop("NULLVAULT_DEBUG_CERTS", None)
        nullvault.pins_file().write_text(
            '{"package":"cloud.nullverse.nullvault","releases":{"1":'
            '{"signing_cert_sha256":["%s"],"apk_sha256":["%s"],"revoked":false}}}' % (RELEASE, APK),
            encoding="utf-8",
        )

    def tearDown(self):
        nullvault.server = self._server
        os.environ.pop("NULLVAULT_DEBUG_CERTS", None)
        self.tmp.cleanup()

    def apk(self, **kw):
        base = {
            "package": "cloud.nullverse.nullchat",
            "version_code": 2,
            "signing_cert_sha256": [DEBUG],
            "base_apk_sha256": "dd" * 32,
            "split_apk_sha256": [],
            "debuggable": True,
        }
        base.update(kw)
        return base

    def att(self, package="cloud.nullverse.nullchat", version=2, digest=DEBUG):
        return {"app_id": {"packages": [[package, version]], "signature_digests": [digest]}}

    def test_off_by_default_still_refuses_a_debug_nullchat_build(self):
        self.assertEqual(nullvault.debug_allowances(), [])
        reason, _pin = nullvault.check_apk(self.apk(), self.att())
        self.assertEqual(reason, "package_mismatch")
        # Same cert, vault package, but debuggable and not the pinned hash.
        vault_apk = self.apk(package="cloud.nullverse.nullvault", version_code=1,
                             signing_cert_sha256=[RELEASE], base_apk_sha256=APK, debuggable=True)
        reason, _pin = nullvault.check_apk(
            vault_apk, self.att(package="cloud.nullverse.nullvault", version=1, digest=RELEASE))
        self.assertEqual(reason, "debuggable")
        found, reason, _pin = nullvault.apk_block(
            vault_apk, {"tamper": {}}, self.att(package="cloud.nullverse.nullvault", version=1, digest=RELEASE))
        self.assertIn("debuggable", found)

    def test_allowlisted_debug_cert_needs_the_attestation_and_stays_off_for_everyone_else(self):
        os.environ["NULLVAULT_DEBUG_CERTS"] = f"cloud.nullverse.nullchat:{DEBUG}"
        reason, pin = nullvault.check_apk(self.apk(), self.att())
        self.assertIsNone(reason)
        self.assertEqual(pin["channel"], "debug")
        self.assertTrue(pin["debug"])
        found, reason, _pin = nullvault.apk_block(self.apk(), {"tamper": {"frida": False}}, self.att())
        self.assertEqual(found, [])
        self.assertIsNone(reason)
        # A debugger in the process is still a tamper finding.
        found, _reason, _pin = nullvault.apk_block(self.apk(), {"tamper": {"frida": True}}, self.att())
        self.assertIn("frida", found)
        # The phone may claim the debug cert. Without that digest in the attestation, it is refused.
        reason, _pin = nullvault.check_apk(self.apk(), self.att(digest=OTHER))
        self.assertEqual(reason, "package_mismatch")
        # A different package is not covered by this entry.
        reason, _pin = nullvault.check_apk(
            self.apk(package="cloud.nullverse.nullvault"),
            self.att(package="cloud.nullverse.nullvault", digest=DEBUG),
        )
        self.assertIsNotNone(reason)
        # An explicitly revoked versionCode still loses, even for the allowlisted cert.
        pins = nullvault.load_pins()
        pins["releases"]["2"] = {"signing_cert_sha256": [DEBUG], "apk_sha256": [APK], "revoked": True}
        nullvault.pins_file().write_text(__import__("json").dumps(pins), encoding="utf-8")
        reason, _pin = nullvault.check_apk(self.apk(), self.att())
        self.assertEqual(reason, "version_revoked")

    def test_garbage_entries_are_ignored(self):
        os.environ["NULLVAULT_DEBUG_CERTS"] = "not-a-cert, cloud.nullverse.nullchat:abcd, " + DEBUG
        # Bare cert applies only to the pinned vault package, and only with a matching attestation.
        allowances = nullvault.debug_allowances()
        self.assertEqual(allowances, [(None, DEBUG)])
        reason, _pin = nullvault.check_apk(
            self.apk(package="cloud.nullverse.nullvault", signing_cert_sha256=[DEBUG], debuggable=True),
            self.att(package="cloud.nullverse.nullvault", digest=DEBUG),
        )
        self.assertIsNone(reason)
