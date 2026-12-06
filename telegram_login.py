"""Telegram Login Widget and signed, short-lived browser cookies."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from html import escape
from http.cookies import CookieError, SimpleCookie
from urllib.parse import parse_qs


CALLBACK = "https://maxxie432.rondeau-cameira.fr/auth/callback"
BOT_ID = os.getenv("TELEGRAM_CLIENT_ID")
BOT_KEY = bytes.fromhex(os.getenv("TELEGRAM_WIDGET_KEY", ""))
SESSION_KEY = os.getenv("TELEGRAM_SESSION_KEY", "").encode()
ENABLED = bool(BOT_ID and len(BOT_KEY) == 32 and len(SESSION_KEY) >= 32)



def cookie(name, value, lifetime):
    return ("Set-Cookie", f"{name}={value}; Max-Age={lifetime}; Path=/; Secure; HttpOnly; SameSite=Lax")


def seal(name, data, lifetime):
    payload = base64.urlsafe_b64encode(json.dumps([int(time.time()) + lifetime, data]).encode()).decode()
    signature = hmac.new(SESSION_KEY, f"{name}:{payload}".encode(), "sha256").hexdigest()
    return cookie(name, f"{payload}.{signature}", lifetime)


def read(environ, name):
    try:
        cookies = SimpleCookie(environ.get("HTTP_COOKIE", ""))
        morsel = cookies.get(name)
        if morsel is None:
            return None
        payload, separator, signature = morsel.value.partition(".")
        if not separator or not payload or not payload.isascii() or not signature.isascii():
            return None
        expected = hmac.new(SESSION_KEY, f"{name}:{payload}".encode(), "sha256").hexdigest()
        if not hmac.compare_digest(signature, expected):
            return None

        decoded = json.loads(base64.b64decode(payload, altchars=b"-_", validate=True))
        if not isinstance(decoded, list) or len(decoded) != 2:
            return None
        expires, data = decoded
        if type(expires) is int and isinstance(data, str) and data and expires >= time.time():
            return data
    except (CookieError, ValueError):
        pass
    return None


def authenticated(environ):
    return ENABLED and bool(read(environ, "__Host-maxxie-session"))


def account_markup(environ):
    if not ENABLED:
        return ""
    if authenticated(environ):
        return ('<form method="post" action="/auth/logout"><button>Se déconnecter</button></form>')
    return '<p><a href="/?connexion=telegram">Se connecter avec Telegram</a></p>'


def auth(environ, start_response):
    def respond(status, headers=(), body=""):
        start_response(status, [("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer"),
                                ("Content-Type", "text/plain; charset=utf-8"), *headers])
        return [body.encode()]

    def redirect(url, *cookies):
        return respond("303 See Other", [("Location", url), *cookies])

    if not ENABLED:
        return respond("404 Not Found")

    path, method = environ["PATH_INFO"], environ["REQUEST_METHOD"]
    if path == "/auth/login" and method == "GET":
        return redirect("/?connexion=telegram")
    flow_cookie = "__Host-maxxie-flow"
    session_cookie = "__Host-maxxie-session"
    if path == "/auth/logout" and method == "POST":
        if environ.get("HTTP_ORIGIN") != CALLBACK.split("/auth/")[0]:
            return respond("403 Forbidden")
        return redirect("/", cookie(session_cookie, "", 0))
    if path == "/" and method == "GET":
        flow = secrets.token_urlsafe(32)
        url = CALLBACK + "?state=" + flow
        html = f"""<!doctype html>
<html lang="fr">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Connexion Telegram</title>
    <link rel="stylesheet" href="/style.css">
    <link rel="icon" href="/favicon.ico" type="image/x-icon">
  </head>
  <body>
    <main>
      <h1>Connexion Telegram</h1>
      <p id="status" role="status"></p>
      <script
        async
        src="https://telegram.org/js/telegram-widget.js?22"
        data-telegram-login="Maxxie_432Hz_Bot"
        data-size="large"
        data-auth-url="{escape(url)}"
      ></script>
      <footer class="copyright-footer">
        <p>© <a href="https://www.rondeau-cameira.fr" target="_blank" rel="noopener noreferrer"><span data-copyright-year>2026</span> Sébastien Rondeau Cameira</a></p>
      </footer>
    </main>
    <script defer src="/copyright.js"></script>
  </body>
</html>"""
        start_response("200 OK", [("Cache-Control", "no-store"),
                                  ("Content-Type", "text/html; charset=utf-8"),
                                  seal(flow_cookie, flow, 600)])
        return [html.encode()]
    if path != "/auth/callback" or method != "GET":
        return respond("404 Not Found")
    clear_flow = cookie(flow_cookie, "", 0)
    flow = read(environ, flow_cookie)
    params = parse_qs(environ["QUERY_STRING"][:8192], keep_blank_values=True)
    state = params.pop("state", [""])
    if not flow or len(state) != 1 or not hmac.compare_digest(state[0].encode(), flow.encode()):
        return respond("400 Bad Request", [clear_flow], "Connexion expirée. Revenez au catalogue pour réessayer.")
    try:
        if any(len(values) != 1 for values in params.values()):
            raise ValueError
        user = {key: values[0] for key, values in params.items()}
        fields = {"id", "first_name", "last_name", "username", "photo_url", "auth_date"}
        signature = user.pop("hash")
        if not user.keys() <= fields or not isinstance(signature, str):
            raise ValueError
        if any(not isinstance(value, (str, int)) or "\n" in str(value) for value in user.values()):
            raise ValueError
        check = "\n".join(f"{key}={user[key]}" for key in sorted(user))
        expected = hmac.new(BOT_KEY, check.encode(), "sha256").hexdigest()
        if not hmac.compare_digest(signature, expected) or not -30 <= time.time() - int(user["auth_date"]) <= 120:
            raise ValueError
        subject = str(int(user["id"]))
    except (ValueError, KeyError, TypeError, AttributeError):
        return respond("400 Bad Request", [clear_flow], "Connexion Telegram invalide ou expirée. Réessayez.")
    return redirect("/", clear_flow, seal(session_cookie, subject, 8 * 3600))
