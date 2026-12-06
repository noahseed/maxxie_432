"""Vérifie les pieds de page sans Telegram ni PostgreSQL."""
import importlib
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

import telegram_login


ROOT = Path(__file__).resolve().parents[1]


class CopyrightTests(unittest.TestCase):
    def assert_copyright(self, html, script):
        self.assertIn('<span data-copyright-year>2026</span>', html)
        self.assertIn(f'<script defer src="{script}"></script>', html)
        self.assertNotIn('<style', html)
        self.assertNotIn(' style=', html)
        self.assertNotIn('<script>', html)
        self.assertNotIn('document.write', html)

    def test_static_index(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assert_copyright(html, "./copyright.js")
        self.assertIn('href="./landing.css"', html)
        self.assertTrue((ROOT / "landing.css").is_file())

    def test_login_page(self):
        environ = {"PATH_INFO": "/", "REQUEST_METHOD": "GET", "QUERY_STRING": ""}
        with patch.object(telegram_login, "ENABLED", True):
            html = b"".join(telegram_login.auth(environ, lambda *_: None)).decode()
        self.assert_copyright(html, "/copyright.js")
        self.assertIn('href="/style.css"', html)

    def test_catalogue_page(self):
        environ = {"PATH_INFO": "/", "REQUEST_METHOD": "GET", "QUERY_STRING": ""}
        with patch.dict(sys.modules, {"psycopg": types.ModuleType("psycopg")}):
            catalogue = importlib.import_module("catalogue")
        with patch.object(catalogue, "authenticated", return_value=True), patch.object(
            catalogue, "catalogue", return_value=([], 0, 1, 1)
        ):
            html = b"".join(catalogue.application(environ, lambda *_: None)).decode()
        self.assert_copyright(html, "/copyright.js")
