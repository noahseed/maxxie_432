"""Telegram OpenID Connect and signed, short-lived browser cookies."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from http.cookies import SimpleCookie
from urllib.parse import parse_qs

import jwt

ISSUER = "https://oauth.telegram.org"
CALLBACK = "https://maxxie432.rondeau-cameira.fr/auth/callback"
CLIENT_ID = os.getenv("TELEGRAM_CLIENT_ID")
SESSION_KEY = os.getenv("TELEGRAM_SESSION_KEY", "").encode()
ENABLED = bool(CLIENT_ID and len(SESSION_KEY) >= 32)
KEYS = jwt.PyJWKClient(ISSUER + "/.well-known/jwks.json", timeout=5)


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
        nonce = secrets.token_urlsafe(32)
        html = f"""<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connexion Telegram</title><link rel="stylesheet" href="/style.css">
<main><h1>Connexion Telegram</h1><p id="status" role="status"></p>
<button id="login" type="button">Continuer avec Telegram</button>
<form id="callback" action="/auth/callback" method="post"><input type="hidden" name="id_token"></form>
<p><a href="/">Retour au catalogue</a></p></main>
<script>
const telegramOrigin = "{ISSUER}";
const authUrl = new URL("/auth", telegramOrigin);
authUrl.search = new URLSearchParams({{
    response_type: "post_message", client_id: "{int(CLIENT_ID)}",
    redirect_uri: location.origin + "/", origin: location.origin,
    scope: "openid", nonce: "{nonce}", lang: "fr"
}});
let popup;
document.getElementById("login").onclick = () => {{
    popup = window.open(authUrl, "telegram_oidc_login", "popup,width=550,height=650");
    document.getElementById("status").textContent = popup
        ? "" : "Autorisez les fenêtres contextuelles pour ouvrir Telegram.";
}};
window.addEventListener("message", event => {{
    if (!popup || event.origin !== telegramOrigin || event.source !== popup) return;
    let data;
    try {{
        data = typeof event.data === "string" ? JSON.parse(event.data) : event.data;
    }} catch {{
        return;
    }}
    if (data?.event !== "auth_result") return;
    if (typeof data.result !== "string" || !data.result || data.error) {{
        document.getElementById("status").textContent = "Connexion Telegram annulée ou indisponible.";
        return;
    }}
    const form = document.getElementById("callback");
    form.elements.id_token.value = data.result;
    form.submit();
}});
</script></html>"""
        start_response("200 OK", [("Cache-Control", "no-store"),
                                  ("Content-Type", "text/html; charset=utf-8"),
                                  seal(flow_cookie, nonce, 600)])
        return [html.encode()]
    if path != "/auth/callback" or method != "POST":
        return respond("404 Not Found")
    clear_flow = cookie(flow_cookie, "", 0)
    nonce = read(environ, flow_cookie)
    length = environ.get("CONTENT_LENGTH", "")
    if environ.get("HTTP_ORIGIN") != CALLBACK.split("/auth/")[0]:
        return respond("403 Forbidden")
    if not nonce or not length.isascii() or not length.isdecimal() or len(length) > 5 or int(length) > 16384:
        return respond("400 Bad Request", [clear_flow], "Connexion expirée. Revenez au catalogue pour réessayer.")
    try:
        params = parse_qs(environ["wsgi.input"].read(int(length)).decode())
        token = params["id_token"][0]
        key = KEYS.get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=CLIENT_ID, issuer=ISSUER,
                            options={"require": ["exp", "iat", "sub", "nonce"]})
    except (OSError, KeyError, ValueError, jwt.PyJWTError):
        return respond("502 Bad Gateway", [clear_flow], "Connexion Telegram indisponible. Revenez au catalogue pour réessayer.")
    if claims["nonce"] != nonce:
        return respond("400 Bad Request", [clear_flow], "Cette connexion ne correspond pas à la demande.")
    return redirect("/", clear_flow, seal(session_cookie, claims["sub"], 8 * 3600))
