"""Telegram OpenID Connect and signed, short-lived browser cookies."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlencode
from urllib.request import Request, urlopen

import jwt

ISSUER = "https://oauth.telegram.org"
CALLBACK = "https://maxxie432.rondeau-cameira.fr/auth/callback"
CLIENT_ID = os.getenv("TELEGRAM_CLIENT_ID")
CLIENT_SECRET = os.getenv("TELEGRAM_CLIENT_SECRET")
SESSION_KEY = os.getenv("TELEGRAM_SESSION_KEY", "").encode()
ENABLED = bool(CLIENT_ID and CLIENT_SECRET and len(SESSION_KEY) >= 32)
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


def account_markup(environ):
    if not ENABLED:
        return ""
    if read(environ, "__Host-maxxie-session"):
        return ('<form method="post" action="/auth/logout"><button>Se déconnecter</button></form>')
    return '<p><a href="/auth/login">Se connecter avec Telegram</a></p>'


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
    flow_cookie = "__Host-maxxie-flow"
    session_cookie = "__Host-maxxie-session"
    if path == "/auth/logout" and method == "POST":
        if environ.get("HTTP_ORIGIN") != CALLBACK.split("/auth/")[0]:
            return respond("403 Forbidden")
        return redirect("/", cookie(session_cookie, "", 0))
    if path == "/auth/login" and method == "GET":
        state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        params = urlencode(dict(client_id=CLIENT_ID, redirect_uri=CALLBACK, response_type="code",
                                scope="openid", state=state, code_challenge=challenge, code_challenge_method="S256"))
        return redirect(ISSUER + "/auth?" + params, seal(flow_cookie, [state, verifier], 600))
    if path != "/auth/callback" or method != "GET":
        return respond("404 Not Found")
    clear_flow = cookie(flow_cookie, "", 0)
    params = parse_qs(environ["QUERY_STRING"][:8192])
    flow = read(environ, flow_cookie)
    code = params.get("code", [""])[0]
    state = params.get("state", [""])[0]
    if not flow or not code or not hmac.compare_digest(state.encode(), flow[0].encode()):
        return respond("400 Bad Request", [clear_flow], "Connexion annulée ou expirée. Revenez au catalogue pour réessayer.")
    credentials = base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
    data = urlencode(dict(grant_type="authorization_code", code=code, client_id=CLIENT_ID,
                          redirect_uri=CALLBACK, code_verifier=flow[1])).encode()
    try:
        request = Request(ISSUER + "/token", data=data, headers={
            "Authorization": "Basic " + credentials, "Content-Type": "application/x-www-form-urlencoded"})
        with urlopen(request, timeout=5) as response:
            token = json.load(response)["id_token"]
        key = KEYS.get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=CLIENT_ID, issuer=ISSUER,
                            options={"require": ["exp", "iat", "sub"]})
    except (OSError, KeyError, ValueError, jwt.PyJWTError):
        return respond("502 Bad Gateway", [clear_flow], "Connexion Telegram indisponible. Revenez au catalogue pour réessayer.")
    return redirect("/", clear_flow, seal(session_cookie, claims["sub"], 8 * 3600))
