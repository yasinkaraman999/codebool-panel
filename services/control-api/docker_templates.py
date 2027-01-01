"""One-click applications (docs/docker-apps.md); every field stays editable.

``secret`` values are generated in the browser and shown once. An entry with
``compose`` is a project of several services; ``{{NAME}}`` in it is replaced
by a generated secret, ``web`` names the service a domain is bound to.
"""

CATEGORIES = [('web', 'Web sitesi'), ('database', 'Veritabanı'), ('tools', 'Araçlar'), ('storage', 'Depolama'),
              ('ai', 'Otomasyon ve yapay zekâ'), ('monitor', 'İzleme'), ('dev', 'Geliştirme')]


def _app(key, name, category, image, web_port, volumes, memory_mb, *env, command=(), port=None):
    return {'key': key, 'name': name, 'category': category, 'image': image, 'web_port': web_port,
            'volumes': volumes, 'memory_mb': memory_mb, 'env': list(env), 'command': list(command),
            # Not a web page: a port the PHP sites of the subscription connect to.
            'ports': [{'container': port, 'proto': 'tcp'}] if port else []}


def _var(key, value=''):
    return {'key': key, 'value': value}


def _secret(key):
    return {'key': key, 'secret': True}


WORDPRESS = '''services:
  wordpress:
    image: wordpress:latest
    depends_on: [wordpress-db]
    ports: ["80"]
    environment:
      WORDPRESS_DB_HOST: wordpress-db
      WORDPRESS_DB_NAME: wordpress
      WORDPRESS_DB_USER: wordpress
      WORDPRESS_DB_PASSWORD: "{{DB}}"
    volumes: ["site:/var/www/html"]
    mem_limit: 384m
  wordpress-db:
    image: mariadb:11
    environment:
      MARIADB_DATABASE: wordpress
      MARIADB_USER: wordpress
      MARIADB_PASSWORD: "{{DB}}"
      MARIADB_ROOT_PASSWORD: "{{ROOT}}"
    volumes: ["db:/var/lib/mysql"]
    mem_limit: 384m
'''

NEXTCLOUD = WORDPRESS.replace('WORDPRESS_DB_HOST', 'MYSQL_HOST').replace('WORDPRESS_DB_NAME', 'MYSQL_DATABASE') \
    .replace('WORDPRESS_DB_USER', 'MYSQL_USER').replace('WORDPRESS_DB_PASSWORD', 'MYSQL_PASSWORD') \
    .replace('wordpress:latest', 'nextcloud:apache').replace('wordpress', 'nextcloud') \
    .replace('mem_limit: 384m\n  nextcloud-db', 'mem_limit: 512m\n  nextcloud-db')

TEMPLATES = [
    {'key': 'wordpress', 'name': 'WordPress', 'category': 'web', 'web': 'wordpress', 'compose': WORDPRESS},
    _app('nginx', 'Nginx', 'web', 'nginx:alpine', 80, ['/usr/share/nginx/html'], 64),
    _app('apache', 'Apache', 'web', 'httpd:alpine', 80, ['/usr/local/apache2/htdocs'], 64),
    _app('ghost', 'Ghost', 'web', 'ghost:5-alpine', 2368, ['/var/lib/ghost/content'], 384,
         _var('NODE_ENV', 'development'), {'key': 'url', 'value': '', 'domain': True}),
    _app('postgres', 'PostgreSQL', 'database', 'postgres:16-alpine', None, ['/var/lib/postgresql/data'], 256,
         _var('POSTGRES_USER', 'app'), _var('POSTGRES_DB', 'app'), _secret('POSTGRES_PASSWORD'), port=5432),
    _app('mysql', 'MySQL', 'database', 'mysql:8.4', None, ['/var/lib/mysql'], 768,
         _var('MYSQL_DATABASE', 'app'), _var('MYSQL_USER', 'app'), _secret('MYSQL_PASSWORD'),
         _secret('MYSQL_ROOT_PASSWORD'), port=3306),
    _app('mariadb', 'MariaDB', 'database', 'mariadb:11', None, ['/var/lib/mysql'], 384,
         _var('MARIADB_DATABASE', 'app'), _var('MARIADB_USER', 'app'), _secret('MARIADB_PASSWORD'),
         _secret('MARIADB_ROOT_PASSWORD'), port=3306),
    _app('mongo', 'MongoDB', 'database', 'mongo:7', None, ['/data/db'], 512,
         _var('MONGO_INITDB_ROOT_USERNAME', 'root'), _secret('MONGO_INITDB_ROOT_PASSWORD'), port=27017),
    _app('redis', 'Redis', 'database', 'redis:7-alpine', None, ['/data'], 128, port=6379),
    _app('memcached', 'Memcached', 'database', 'memcached:alpine', None, [], 96, port=11211),
    _app('rabbitmq', 'RabbitMQ', 'database', 'rabbitmq:4-management-alpine', 15672, ['/var/lib/rabbitmq'], 384,
         _var('RABBITMQ_DEFAULT_USER', 'app'), _secret('RABBITMQ_DEFAULT_PASS'), port=5672),
    _app('meilisearch', 'Meilisearch', 'database', 'getmeili/meilisearch:v1.11', 7700, ['/meili_data'], 256,
         _var('MEILI_ENV', 'production'), _secret('MEILI_MASTER_KEY')),
    _app('phpmyadmin', 'phpMyAdmin', 'database', 'phpmyadmin:latest', 80, [], 128, _var('PMA_ARBITRARY', '1')),
    _app('adminer', 'Adminer', 'database', 'adminer:latest', 8080, [], 128),
    _app('nocodb', 'NocoDB', 'database', 'nocodb/nocodb:latest', 8080, ['/usr/app/data'], 512),
    _app('vaultwarden', 'Vaultwarden', 'tools', 'vaultwarden/server:latest', 80, ['/data'], 128),
    _app('freshrss', 'FreshRSS', 'tools', 'freshrss/freshrss:latest', 80, ['/var/www/FreshRSS/data'], 128),
    _app('it-tools', 'IT Tools', 'tools', 'corentinth/it-tools:latest', 80, [], 64),
    _app('actual', 'Actual Budget', 'tools', 'actualbudget/actual-server:latest', 5006, ['/data'], 256),
    _app('ntfy', 'ntfy', 'tools', 'binwiederhier/ntfy:latest', 80, ['/var/cache/ntfy'], 96, command=['serve']),
    {'key': 'nextcloud', 'name': 'Nextcloud', 'category': 'storage', 'web': 'nextcloud', 'compose': NEXTCLOUD},
    _app('n8n', 'n8n', 'ai', 'n8nio/n8n:latest', 5678, ['/home/node/.n8n'], 512,
         _var('N8N_SECURE_COOKIE', 'false'), {'key': 'WEBHOOK_URL', 'value': '', 'domain': True}),
    _app('node-red', 'Node-RED', 'ai', 'nodered/node-red:latest', 1880, ['/data'], 256),
    _app('uptime-kuma', 'Uptime Kuma', 'monitor', 'louislam/uptime-kuma:2-slim', 3001, ['/app/data'], 256),
    _app('grafana', 'Grafana', 'monitor', 'grafana/grafana:latest', 3000, ['/var/lib/grafana'], 512,
         _secret('GF_SECURITY_ADMIN_PASSWORD')),
    _app('changedetection', 'changedetection.io', 'monitor', 'dgtlmoon/changedetection.io:latest', 5000,
         ['/datastore'], 256),
    _app('gitea', 'Gitea', 'dev', 'gitea/gitea:latest', 3000, ['/data'], 256),
    _app('mailpit', 'Mailpit', 'dev', 'axllent/mailpit:latest', 8025, ['/data'], 96),
]
