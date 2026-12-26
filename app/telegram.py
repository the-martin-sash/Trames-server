"""Telegram WEB: прокси Telemt на своём домене, у каждого человека своя ссылка.

Настройки Telemt взяты из install_Cloudflare; вместо Docker – один файл и служба."""
import hashlib
import io
from pathlib import Path
import secrets
import shutil
import socket
import tarfile
import time

from . import addons, dnsq, site, system
from .system import BIN, VAR, run
from .ui import Fail, ask, info, ok, step, warn, yes

TAG = 'telegram'
TITLE = 'Telegram WEB'
VERSION = '3.5.7'
URL = f'https://github.com/telemt/telemt/releases/download/{VERSION}/telemt-{{}}-linux-musl.tar.gz'
# (имя в релизе, сумма архива, сумма программы)
FILES = {
    'amd64': ('x86_64', 'db26e363bb98f11a02a7fd6d0df455f4987af5cdb2a5897da7f6fb8d613fbf41',
              '56fff72816248c9deba4a6d5e6e95dcb0885ba0cf3abbb42f06d8ec51dae1349'),
    'arm64': ('aarch64', '8730080863f8f8ed52ee11f9c51c4daa30b3044fc842538bf6dd8c91ac0572c1',
              'b0d1d02fee10ca4a750a1acd915cff2e1ef8025b9686670037b010329a7e5541'),
}
PROGRAM = BIN / 'telemt'
CONFIG = VAR / 'telemt.toml'
SITE = VAR / 'site-tg'
USER = 'trames-tg'
UNIT = 'trames-telegram.service'


# ── программа и сайт-прикрытие ────────────────────────────────────────

def fetch_program():
    release, archive_sha, program_sha = FILES[system.arch()]
    if PROGRAM.exists() and hashlib.sha256(PROGRAM.read_bytes()).hexdigest() == program_sha:
        return
    data = system.fetch(URL.format(release), archive_sha)
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
        body = tar.extractfile('telemt').read()
    if hashlib.sha256(body).hexdigest() != program_sha:
        raise Fail('Программа Telemt не совпала с проверенной суммой и не установлена')
    BIN.mkdir(parents=True, exist_ok=True)
    system.write(PROGRAM, body, 0o755)


# ── люди ──────────────────────────────────────────────────────────────

def config(item, people):
    """people: [(номер, секрет, можно ли пользоваться)]. Telemt сам замечает изменения файла."""
    # Без людей прокси не запустится, поэтому на пустом месте стоит выключенный пользователь.
    rows = [(f'p{key}', secret, on) for key, secret, on in people] or [('nobody', item['spare'], False)]
    text = f'''{system.MARK}[general]
use_middle_proxy = false
log_level = "silent"
beobachten = false
data_path = "/var/lib/{USER}"

[general.modes]
classic = false
secure = true
tls = false

[general.links]
show = []

# Маскировка обычного MTProxy не нужна: иначе при запуске он обращается к чужому сайту.
[censorship]
tls_emulation = false
mask = false

[server]
port = {item["spare_port"]}

[server.api]
enabled = false

[[server.listeners]]
ip = "127.0.0.1"
port = {item["port"]}
transport = "web"
proxy_protocol = false
reuse_allow = false
web_client_ip_source = "x_forwarded_for"
web_trusted_proxy_cidrs = ["127.0.0.1/32"]

[web]
enabled = true
carrier = "https"

[[web.vhosts]]
host = "{item["domain"]}"
public_addr = "{item["address"]}:443"

[web.vhosts.decoy]
mode = "http_upstream"
upstream = "http://127.0.0.1:{item["site_port"]}"
'''
    for name, _, _ in rows:
        text += f'''
[[web.vhosts.profiles]]
user = "{name}"
secret_mode = "dd"
max_sessions = 8
max_streams = 512
max_streams_per_session = 64
'''
    text += '\n[access.users]\n' + ''.join(f'{name} = "{secret}"\n' for name, secret, _ in rows)
    text += '\n[access.user_enabled]\n' + ''.join(f'{name} = {str(bool(on)).lower()}\n' for name, _, on in rows)
    return text


def write_people(state, people):
    """Обновляет список людей. True, если он изменился. Перезапуск не нужен."""
    item = state['addons'].get(TAG)
    if not item:
        return False
    text = config(item, people)
    if CONFIG.exists() and CONFIG.read_text() == text:
        return False
    system.write(CONFIG, text, 0o640, ('root', USER))
    return True


def link(state, row):
    """Ссылка человека или None, если Telegram WEB выключен."""
    item, secret = state['addons'].get(TAG), state['people'].get(str(row['id']), {}).get('tg')
    if not item or not item['on'] or not secret:
        return None
    return f'tg://webproxy?server={item["domain"]}&secret=dd{secret}'


# ── nginx и сертификат ────────────────────────────────────────────────

def nginx_files(item, stage):
    """stage: acme – только для сертификата, on – прокси, off – один сайт, drop – убрать всё."""
    if stage != 'on':
        return site.vhosts('tg', item['domain'], item['tls_port'], 'on' if stage == 'off' else stage,
                           place=site.static(SITE))
    # Весь домен идёт в Telemt: он сам отличает своих от посторонних и отдаёт им сайт.
    place = '''    location / {
        proxy_pass http://trames_telemt;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $trames_upgrade;
        proxy_connect_timeout 5s;
        proxy_send_timeout 65s;
        proxy_read_timeout 65s;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_next_upstream off;
    }
'''
    extra = f'''map $http_upgrade $trames_upgrade {{
    default upgrade;
    '' '';
}}
# Сайт-прикрытие, который Telemt показывает посторонним
server {{
    listen 127.0.0.1:{item["site_port"]};
    server_name _;
    server_tokens off;
    access_log off;
    absolute_redirect off;
{site.static(SITE)}}}
upstream trames_telemt {{
    server 127.0.0.1:{item["port"]};
    keepalive 64;
}}
'''
    return site.vhosts('tg', item['domain'], item['tls_port'], 'on', extra, place)


# ── установка ─────────────────────────────────────────────────────────

SERVICE = f'''[Unit]
Description=Trames: Telegram WEB proxy
After=network-online.target
Wants=network-online.target

[Service]
User={USER}
Group={USER}
ExecStart={PROGRAM} run {CONFIG}
StateDirectory={USER}
StateDirectoryMode=0700
WorkingDirectory=/var/lib/{USER}
Restart=always
RestartSec=3
LimitNOFILE=65536
# Telemt пишет в журнал готовые ссылки с секретами, нам это не нужно
Environment=RUST_LOG=warn,telemt::links=off
LogFilterPatterns=~secret=
{addons.HARDEN}MemoryMax=512M

[Install]
WantedBy=multi-user.target
'''


def listening(port):
    for _ in range(30):
        try:
            with socket.create_connection(('127.0.0.1', port), 1):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def apply(state):
    """Приводит программу, сайт, сертификат, nginx и службу к состоянию."""
    item = state['addons'][TAG]
    fetch_program()
    system.system_user(USER)
    site.make_site(item['cover'], SITE)
    if not (site.LIVE / item['domain'] / 'fullchain.pem').is_file():
        system.nginx_apply(nginx_files(item, 'acme'))
        site.certificate(item['domain'], 'Проверьте запись DNS и серое облако')
    site.hook()
    # Порт меняется только при восстановлении из копии: его Telemt читает лишь при запуске.
    stale = not CONFIG.exists() or f'port = {item["port"]}\n' not in CONFIG.read_text()
    if stale:
        write_people(state, [])
    if item['on']:
        system.service(UNIT, SERVICE)
        if stale:
            run('systemctl', 'restart', UNIT)
        if not listening(item['port']):
            log = run('journalctl', '-u', UNIT, '-n', '3', '--no-pager', '-o', 'cat', check=False).stdout.strip()
            raise Fail(f'Telemt не запустился: {log[-300:]}')
    else:
        system.service_drop(UNIT)
    system.nginx_apply(nginx_files(item, 'on' if item['on'] else 'off'))


def install(state, api):
    system.need_disk(0.7)
    if not site.ready():
        raise Fail('nginx настроен не установщиком 3X-UI AUTO NGINX, Telegram WEB подключить некуда')
    address = system.public_ip()
    name = ask('Имя для Telegram', f'tg.{addons.base_domain(api.domain)}', addons.hostname)
    if name in site.busy(state):
        raise Fail('Это имя уже занято')
    info(f'Создайте в DNS запись, в Cloudflare облако серое:   A  {name}  →  {address}')
    while True:
        if not yes('Запись создана, проверить?'):
            raise Fail('Установка отменена, ничего не изменено')
        found = dnsq.addresses(name)
        if found == [address]:
            ok('Запись DNS верна')
            break
        warn('не удалось спросить DNS, проверьте сеть сервера' if found is None
             else f'{name} {dnsq.points(found)}, а нужно {address}')
    step(f'Ставлю {TITLE}')
    port = site.free_port(18080)
    spare = site.free_port(port + 1, (port,))
    decoy = site.free_port(spare + 1, (port, spare))
    state['addons'][TAG] = {
        'on': True, 'domain': name, 'address': address, 'port': port, 'spare_port': spare, 'site_port': decoy,
        'tls_port': site.free_port(17446, (port, spare, decoy)), 'spare': secrets.token_hex(16),
        'cover': site.pick_cover(state),
        'cert_ours': not (site.LIVE / name).exists()}
    try:
        CONFIG.unlink(missing_ok=True)
        apply(state)
        if not any(site.site_opens(name) or time.sleep(0.5) for _ in range(12)):
            raise Fail(f'Сайт https://{name} не открылся через nginx')
    except (Fail, OSError) as error:
        remove(state, api)
        state['addons'].pop(TAG, None)
        raise Fail(f'{error}. Всё возвращено назад') from None
    ok(f'Сайт-прикрытие: https://{name}/')


def switch(state, api, on):
    item = state['addons'][TAG]
    before, item['on'] = item['on'], on
    try:
        apply(state)
    except Fail:
        item['on'] = before
        raise


def remove(state, api):
    item = state['addons'][TAG]
    system.nginx_apply(nginx_files(item, 'drop'))
    system.service_drop(UNIT)
    site.forget(item, 'cdn' in state['addons'])
    for path in (CONFIG, PROGRAM):
        path.unlink(missing_ok=True)
    for path in (SITE, Path(f'/var/lib/{USER}')):
        shutil.rmtree(path, ignore_errors=True)


def repair(state):
    if TAG in state['addons']:
        apply(state)


addons.TITLES[TAG] = TITLE
addons.ACTIONS[TAG] = (install, switch, remove)
