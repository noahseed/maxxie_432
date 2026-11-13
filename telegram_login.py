"""Telegram Login Widget and signed, short-lived browser cookies."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from html import escape
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlencode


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
        payload, signature = cookies[name].value.split(".", 1)
        expected = hmac.new(SESSION_KEY, f"{name}:{payload}".encode(), "sha256").hexdigest()
        if hmac.compare_digest(signature, expected):
            expires, data = json.loads(base64.urlsafe_b64decode(payload))
            if expires >= time.time():
                return data
    except (KeyError, ValueError):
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
        previous_flow = read(environ, flow_cookie)
        state = parse_qs(environ["QUERY_STRING"][:2048]).get("telegram_return", [""])[0]
        returning = bool(previous_flow and hmac.compare_digest(state.encode(), previous_flow.encode()))
        flow = previous_flow if returning else secrets.token_urlsafe(32)
        site = CALLBACK.split("/auth/")[0]
        url = "https://oauth.telegram.org/auth?" + urlencode({
            "bot_id": int(BOT_ID), "origin": site, "lang": "fr",
            "return_to": site + "/?telegram_return=" + flow,
        })
        html = f"""<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connexion Telegram</title><link rel="stylesheet" href="/style.css">
<main><h1>Connexion Telegram</h1><p id="status" role="status"></p>
<a id="login" href="{escape(url)}">Continuer avec Telegram</a>
<form id="callback" action="/auth/callback" method="post"><input type="hidden" name="telegram_user"></form>
<p><a href="/">Retour au catalogue</a></p></main>
<script>
const fragment = new URLSearchParams(location.hash.slice(1));
if (fragment.has("tgAuthResult")) {{
    history.replaceState(null, "", "/");
    try {{
        if (!{str(returning).lower()}) throw new Error("expired flow");
        const encoded = fragment.get("tgAuthResult").replace(/-/g, "+").replace(/_/g, "/");
        const bytes = Uint8Array.from(atob(encoded), character => character.charCodeAt(0));
        const user = JSON.parse(new TextDecoder().decode(bytes));
        if (!user?.hash) throw new Error("missing signature");
        const form = document.getElementById("callback");
        form.elements.telegram_user.value = JSON.stringify(user);
        form.submit();
    }} catch {{
        document.getElementById("status").textContent = "Le retour Telegram est invalide ou expiré. Réessayez.";
    }}
}}
</script></html>"""
        start_response("200 OK", [("Cache-Control", "no-store"),
                                  ("Content-Type", "text/html; charset=utf-8"),
                                  seal(flow_cookie, flow, 600)])
        return [html.encode()]
    if path != "/auth/callback" or method != "POST":
        return respond("404 Not Found")
    clear_flow = cookie(flow_cookie, "", 0)
    flow = read(environ, flow_cookie)
    length = environ.get("CONTENT_LENGTH", "")
    if environ.get("HTTP_ORIGIN") != CALLBACK.split("/auth/")[0]:
        return respond("403 Forbidden")
    if not flow or not length.isascii() or not length.isdecimal() or len(length) > 5 or int(length) > 16384:
        return respond("400 Bad Request", [clear_flow], "Connexion expirée. Revenez au catalogue pour réessayer.")
    try:
        params = parse_qs(environ["wsgi.input"].read(int(length)).decode())
        user = json.loads(params["telegram_user"][0])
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
