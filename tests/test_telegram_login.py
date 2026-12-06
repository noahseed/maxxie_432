"""Tests hors réseau des cookies de session et de connexion Telegram."""
import base64
import hashlib
import hmac
from http.cookies import CookieError
import json
import unittest
from unittest.mock import patch

import telegram_login as login


class CookieTests(unittest.TestCase):
    session_name = "__Host-maxxie-session"
    flow_name = "__Host-maxxie-flow"
    now = 1000

    def setUp(self):
        patches = (
            patch.object(login, "SESSION_KEY", b"test-key" * 4),
            patch.object(login, "ENABLED", True),
            patch.object(login.time, "time", return_value=self.now),
        )
        for replacement in patches:
            replacement.start()
            self.addCleanup(replacement.stop)

    def sealed(self, name, data, lifetime):
        _, cookie = login.seal(name, data, lifetime)
        return {"HTTP_COOKIE": cookie.split(";", 1)[0]}

    def signed_payload(self, data):
        payload = base64.urlsafe_b64encode(json.dumps(data).encode()).decode()
        signature = hmac.new(
            login.SESSION_KEY, f"{self.session_name}:{payload}".encode(), hashlib.sha256
        ).hexdigest()
        return {"HTTP_COOKIE": f"{self.session_name}={payload}.{signature}"}

    def test_valid_session_and_flow(self):
        session = self.sealed(self.session_name, "123", 60)
        flow = self.sealed(self.flow_name, "local-flow", 60)
        self.assertTrue(login.authenticated(session))
        self.assertEqual(login.read(flow, self.flow_name), "local-flow")
        self.assertFalse(login.authenticated(flow))

    def test_missing_and_expired_session(self):
        self.assertFalse(login.authenticated({}))
        self.assertFalse(login.authenticated(self.sealed(self.session_name, "123", -1)))

    def test_malformed_cookies_return_no_session(self):
        headers = (
            f"{self.session_name}=not-signed",
            f"{self.session_name}=payload.not-a-signature",
            f'{self.session_name}="payload.é"',
        )
        for header in headers:
            with self.subTest(header=header):
                self.assertFalse(login.authenticated({"HTTP_COOKIE": header}))

    def test_cookie_parser_errors_return_no_session(self):
        with patch.object(login, "SimpleCookie", side_effect=CookieError):
            self.assertFalse(login.authenticated({"HTTP_COOKIE": "local fixture"}))

    def test_signed_payload_requires_expected_types(self):
        for data in ({}, [None, "123"], [True, "123"], [self.now + 1, {}], [self.now + 1, ""]):
            with self.subTest(data=data):
                self.assertFalse(login.authenticated(self.signed_payload(data)))


if __name__ == "__main__":
    unittest.main()
