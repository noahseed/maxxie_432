BEGIN;
CREATE OR REPLACE VIEW web_catalogue.artwork AS
SELECT music.message_id, artwork.jpeg
FROM app.music AS music
JOIN app.music_artwork AS artwork USING (group_id, message_id)
WHERE music.group_id = :'group_id';
GRANT SELECT ON web_catalogue.artwork TO "maxxie-web";
COMMIT;
