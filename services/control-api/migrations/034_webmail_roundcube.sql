-- Webmail engine: one shared Roundcube container for every mail domain
-- (Plesk's default). Rows still on the untouched SnappyMail default move to
-- Roundcube; a custom pinned image is left alone. The helper picks the engine
-- from the image name. 443 is the public vhost port (dev keeps 8444 loopback).
ALTER TABLE mail_webmail_settings ALTER COLUMN image SET DEFAULT
  'roundcube/roundcubemail:1.7.6-apache-nonroot@sha256:9e5c13055511b390688006533619f5709f11396b4598f90badcdc2b1be4a2a02';
UPDATE mail_webmail_settings
   SET image = 'roundcube/roundcubemail:1.7.6-apache-nonroot@sha256:9e5c13055511b390688006533619f5709f11396b4598f90badcdc2b1be4a2a02',
       updated_at = now()
 WHERE image = 'djmaze/snappymail:v2.38.2.1@sha256:cc053169c76e27d54c3533b002ec9987786ca50bf9265ae318b44d8699f60ec0';
INSERT INTO schema_migrations(version) VALUES (34)
  ON CONFLICT (version) DO NOTHING;
