import os
import re
import unicodedata
from html import escape
from urllib.parse import parse_qs, urlencode

import psycopg
from telegram_login import account_markup, auth, authenticated

PAGE_SIZE = 30
CHANNEL = os.environ.get("TELEGRAM_CHANNEL", "maxxie_432hz")
DATABASE = "dbname=maxxie_bot connect_timeout=3 options='-c statement_timeout=3000'"


def normalize(value):
    text = unicodedata.normalize("NFKD", value.casefold().replace("_", " "))
    return re.findall(r"\w+", "".join(c for c in text if not unicodedata.combining(c)))


def catalogue(query, page):
    words = normalize(query)
    where = " AND ".join("strpos(searchable, %s) > 0" for _ in words) or "true"
    with psycopg.connect(DATABASE) as db:
        total = db.execute(f"SELECT count(*) FROM web_catalogue.tracks WHERE {where}", words).fetchone()[0]
        pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        page = min(page, pages)
        rows = db.execute(
            f"SELECT message_id, label, message_id IN (SELECT message_id FROM web_catalogue.artwork) FROM web_catalogue.tracks WHERE {where} "
            "ORDER BY lower(label) COLLATE \"fr-FR-x-icu\", message_id DESC LIMIT %s OFFSET %s",
            (*words, PAGE_SIZE, (page - 1) * PAGE_SIZE),
        ).fetchall()
    return rows, total, page, pages


def application(environ, start_response):
    if environ["PATH_INFO"] == "/" and environ["QUERY_STRING"] == "connexion=telegram":
        return auth(environ, start_response)
    if environ["PATH_INFO"].startswith("/auth/"):
        return auth(environ, start_response)
    cover = re.fullmatch(r"/pochette/([0-9]{1,18})", environ["PATH_INFO"])
    if cover and authenticated(environ):
        try:
            with psycopg.connect(DATABASE) as db:
                row = db.execute("SELECT jpeg FROM web_catalogue.artwork WHERE message_id = %s",
                                 (int(cover[1]),)).fetchone()
        except psycopg.Error:
            start_response("503 Service Unavailable", [("Cache-Control", "no-store")])
            return [b""]
        if row and row[0].startswith(b"\xff\xd8"):
            start_response("200 OK", [("Content-Type", "image/jpeg"),
                                     ("Cache-Control", "private, no-store"),
                                     ("X-Content-Type-Options", "nosniff")])
            return [row[0]]
    if environ["PATH_INFO"] != "/":
        start_response("404 Not Found", [("Content-Type", "text/plain; charset=utf-8")])
        return [b"Page introuvable"]
    if not authenticated(environ):
        return auth(environ, start_response)
    params = parse_qs(environ["QUERY_STRING"][:2048])
    query = params.get("q", [""])[0][:160].strip()
    requested_page = params.get("page", ["1"])[0]
    page = max(1, int(requested_page)) if re.fullmatch(r"[0-9]{1,8}", requested_page) else 1
    try:
        rows, total, page, pages = catalogue(query, page)
    except psycopg.Error:
        start_response("503 Service Unavailable", [("Content-Type", "text/plain; charset=utf-8")])
        return ["Catalogue temporairement indisponible.".encode()]
    cards = []
    for message_id, label, has_cover in rows:
        cover = (
            f'<img src="/pochette/{message_id}" alt="" loading="lazy" decoding="async">'
            if has_cover else '<span class="cover-placeholder" aria-hidden="true">♫</span>'
        )
        cards.append(f"""        <li>
          <a href="https://t.me/{CHANNEL}/{message_id}">
            {cover}
            <span class="track-label">{escape(label)}</span>
          </a>
        </li>""")
    links = []
    for target, label in ((page - 1, "Précédente"), (page + 1, "Suivante")):
        if 1 <= target <= pages:
            href = escape("/?" + urlencode({"q": query, "page": target}))
            links.append(f'        <a href="{href}">{label}</a>')

    sections = []
    if cards:
        sections.extend(['      <ul class="tracks">', *cards, "      </ul>"])
    else:
        sections.append("      <p>Aucun morceau trouvé.</p>")
    if pages > 1:
        sections.extend([
            '      <nav aria-label="Pagination">',
            f"        <span>Page {page} / {pages}</span>",
            *links,
            "      </nav>",
        ])
    results = "\n".join(sections)
    account = account_markup(environ)
    account_line = f"\n        {account}" if account else ""
    html = f"""<!doctype html>
<html lang="fr">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Catalogue MP3 · Maxxie 432 Hz</title>
    <link rel="stylesheet" href="/style.css">
    <link rel="icon" href="/favicon.ico" type="image/x-icon">
  </head>
  <body>
    <main>
      <header>
        <p>Maxxie 432 Hz</p>
        <h1>Catalogue MP3</h1>
        <p>Choisissez un morceau pour l’ouvrir dans Telegram.</p>{account_line}
      </header>
      <form role="search" method="get" action="/">
        <label for="q">Rechercher un morceau</label>
        <div>
          <input id="q" name="q" maxlength="160" value="{escape(query)}" placeholder="Artiste ou titre">
          <button>Rechercher</button>
        </div>
      </form>
      <p>{total} résultat{'s' if total != 1 else ''}</p>
{results}
      <footer class="copyright-footer">
        <p>© <a href="https://www.rondeau-cameira.fr" target="_blank" rel="noopener noreferrer"><span data-copyright-year>2026</span> Sébastien Rondeau Cameira</a></p>
      </footer>
    </main>
    <script defer src="/copyright.js"></script>
  </body>
</html>"""
    start_response("200 OK", [("Content-Type", "text/html; charset=utf-8"),
                              ("Cache-Control", "private, no-store")])
    return [html.encode()]
