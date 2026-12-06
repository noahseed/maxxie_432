# Maxxie 432 Hz

Catalogue web des MP3 indexés par le bot Telegram [@Maxxie_432Hz_Bot](https://t.me/Maxxie_432Hz_Bot). La connexion Telegram donne accès à une grille de pochettes, au tri alphabétique et à la recherche. Chaque fiche ouvre la publication d’origine dans Telegram, qui héberge le fichier audio.

[Ouvrir le catalogue](https://maxxie432.rondeau-cameira.fr/)

## Organisation du dépôt

- `catalogue.py` interroge PostgreSQL et sert les pages du catalogue et les pochettes.
- `telegram_login.py` vérifie les réponses du widget Telegram et gère la session du navigateur.
- `style.css` définit la présentation des pages du catalogue et de connexion.
- `index.html` est une page d’accueil statique de prévisualisation, avec `landing.css`. Le serveur de production sert le catalogue Python à la racine, pas cette page.
- `copyright.js` met à jour l’année dans le pied de page, qui affiche 2026 sans JavaScript. Les fichiers d’icône sont à la racine.
- `deploy/` contient l’unité systemd, le fragment Nginx et le SQL de la vue des pochettes.

## Déploiement sur le VPS

L’application Python tourne sous Gunicorn avec `psycopg`. Le service systemd `maxxie-web` utilise `/opt/maxxie-web` et écoute sur `127.0.0.1:8088`. Nginx publie le site en HTTPS et sert les fichiers statiques depuis `/var/www/maxxie_432`.

Le compte PostgreSQL `maxxie-web` lit les vues `web_catalogue.tracks` et `web_catalogue.artwork` de la base `maxxie_bot`. Elles donnent accès aux pistes et aux pochettes du canal configuré. `deploy/artwork.sql` attend l’identifiant du canal dans la variable psql `group_id`.

Le service charge sa configuration depuis `/etc/maxxie-web.env`. `TELEGRAM_CLIENT_ID` contient l’identifiant numérique du bot. `TELEGRAM_WIDGET_KEY` contient le SHA-256 hexadécimal du jeton du bot et `TELEGRAM_SESSION_KEY` signe les cookies de session. Garder les clés et le jeton hors du dépôt. Le domaine du site doit être associé au bot dans BotFather.

Installer `style.css` et `copyright.js` dans `/var/www/maxxie_432`. Si le fragment Nginx ne sert pas encore `/copyright.js`, ajouter son emplacement avant de redémarrer l’application. `index.html` et `landing.css` restent destinés à la prévisualisation statique.

Après une mise à jour Python, redémarrer `maxxie-web`. Pour une modification de la configuration Nginx, vérifier avec `nginx -t` avant de recharger Nginx.
