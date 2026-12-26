"""Сайты дополнений на своих доменах: прикрытие, сертификат, вход через общий порт 443."""
import hashlib
import http.client
import io
import json
from pathlib import Path
import secrets
import shutil
import ssl
import tarfile
import tempfile
import time

from . import panel, system
from .system import VAR, run
from .ui import Fail, info

COVER_URL = 'https://codeload.github.com/xPROMSx/3x-ui-auto-nginx/tar.gz/refs/tags/v3.2.0'
COVER_SHA = 'fb7dac86bc3340ffc2466a1bf204eb5537cf844efd461132aab889ad777e3749'  # сумма всех файлов генератора
COVER_CODES = ('A1', 'A2', 'A3', 'B1', 'B2', 'B3')
NGINX = Path('/etc/nginx')
LIVE = Path('/etc/letsencrypt/live')
HOOK = Path('/etc/letsencrypt/renewal-hooks/deploy/trames')
ACME = Path('/var/www/acme')
CHALLENGE = f'''    location ^~ /.well-known/acme-challenge/ {{
        root {ACME};
        default_type text/plain;
        try_files $uri =404;
    }}
'''


def ready():
    return all((NGINX / name).is_dir() for name in ('stream-sni.d', 'stream-upstreams.d', 'sites-enabled'))


# ── сайт-прикрытие ────────────────────────────────────────────────────

def tree_sha(root):
    total = hashlib.sha256()
    for path in sorted(item for item in root.rglob('*') if item.is_file()):
        total.update(f'{path.relative_to(root).as_posix()}\0{hashlib.sha256(path.read_bytes()).hexdigest()}\n'.encode())
    return total.hexdigest()


def pick_cover(state):
    """Шаблон, которого ещё нет на сайтах этого сервера."""
    try:
        used = (panel.DB.parent / 'cover-sites.json').read_text()
    except OSError:
        used = ''
    used += json.dumps([item.get('cover') for item in state['addons'].values()])
    free = [code for code in COVER_CODES if f'"{code}"' not in used] or COVER_CODES
    return {'code': secrets.choice(free), 'seed': secrets.token_hex(8), 'date': time.strftime('%Y-%m-%d')}


def make_site(cover, target):
    """Многостраничный сайт генератором 3X-UI AUTO NGINX. По тем же данным выходит тот же сайт."""
    if (target / 'index.html').is_file():
        return
    data = system.fetch(COVER_URL)
    with tempfile.TemporaryDirectory(prefix='trames-', dir=VAR) as work:
        work, part = Path(work), '/assets/cover-sites/'
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
            for item in tar.getmembers():
                if part in item.name and item.isfile():
                    item.name = item.name.split(part, 1)[1]
                    tar.extract(item, work / 'cover', filter='data')
        if tree_sha(work / 'cover') != COVER_SHA:
            raise Fail('Генератор сайта не совпал с проверенной суммой')
        run('python3', '-I', work / 'cover/tools/generate.py', '--out', work / 'out', '--sites', cover['code'],
            '--seed', cover['seed'], '--now', cover['date'])
        shutil.rmtree(target, ignore_errors=True)
        shutil.move(work / 'out' / cover['code'], target)
    for path in (target, *target.rglob('*')):
        path.chmod(0o755 if path.is_dir() else 0o644)


def static(folder):
    """Кусок настройки nginx: обычный сайт из папки."""
    return f'''    root {folder};
    index index.html;
    error_page 404 /404.html;
    location / {{ try_files $uri $uri/ =404; }}
'''


# ── nginx ─────────────────────────────────────────────────────────────

SNI_FILES = {'tg': 'trames.conf'}  # так называются файлы Telegram с версии 0.2


def files(tag):
    """Три файла nginx одного дополнения: сайт, имя в SNI и его получатель."""
    stream = SNI_FILES.get(tag, f'trames-{tag}.conf')
    return (NGINX / f'sites-enabled/trames-{tag}.conf', NGINX / 'stream-sni.d' / stream,
            NGINX / 'stream-upstreams.d' / stream)


def vhosts(tag, name, tls_port, stage, extra='', place=''):
    """Содержимое этих файлов. stage: drop – убрать всё, acme – только для сертификата, on – сайт целиком."""
    vhost, sni, upstream = files(tag)
    if stage == 'drop':
        return {vhost: None, sni: None, upstream: None}
    text = f'''{system.MARK}server {{
    listen 80;
    server_name {name};
    server_tokens off;
    access_log off;
{CHALLENGE}    location / {{ return 301 https://$host$request_uri; }}
}}
'''
    if stage == 'acme':
        return {vhost: text, sni: None, upstream: None}
    # С nginx 1.25.1 http2 включается отдельной строкой.
    version = run('nginx', '-v', check=False).stderr.partition('nginx/')[2].split()[0]
    modern = tuple(int(x) for x in version.split('.')[:3]) >= (1, 25, 1)
    text += f'''{extra}server {{
    listen 127.0.0.1:{tls_port} ssl{"" if modern else " http2"} proxy_protocol;
{"    http2 on;" + chr(10) if modern else ""}    server_name {name};
    server_tokens off;
    access_log off;
    port_in_redirect off;
    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;
    ssl_certificate {LIVE}/{name}/fullchain.pem;
    ssl_certificate_key {LIVE}/{name}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 2m;
{place}}}
'''
    return {vhost: text, sni: f'{system.MARK}{name} trames_{tag};\n',
            upstream: f'{system.MARK}upstream trames_{tag} {{ server 127.0.0.1:{tls_port}; }}\n'}


def busy(state):
    """Имена, которые уже чем-то заняты."""
    names = {*panel.managed()['domains'].values(), state.get('ns'),
             *(item.get('domain') for item in state['addons'].values())}
    return names - {None, ''}


def free_port(first, taken=()):
    port = system.free_port(first)
    while port in taken:
        port = system.free_port(port + 1)
    return port


# ── сертификат ────────────────────────────────────────────────────────

def http_text(name, path):
    link = http.client.HTTPConnection('127.0.0.1', 80, timeout=3)
    try:
        link.request('GET', path, headers={'Host': name})
        return link.getresponse().read(1000)
    except (OSError, http.client.HTTPException):
        return b''
    finally:
        link.close()


def certificate(name, hint):
    """Получает сертификат, если его ещё нет. Имя должно уже отвечать на порту 80."""
    if (LIVE / name / 'fullchain.pem').is_file():
        return
    folder = ACME / '.well-known/acme-challenge'
    folder.mkdir(parents=True, exist_ok=True)
    probe = folder / f'trames-{secrets.token_hex(8)}'
    system.write(probe, 'trames')
    try:
        # nginx перечитывает настройки не мгновенно: ждём, пока он начнёт отдавать ответы центру сертификации.
        if not any(http_text(name, f'/.well-known/acme-challenge/{probe.name}') == b'trames' or time.sleep(0.5)
                   for _ in range(12)):
            raise Fail(f'nginx не отвечает на порту 80 для {name}')
        time.sleep(1)  # старые процессы nginx ещё могли ответить по-старому
    finally:
        probe.unlink(missing_ok=True)
    info('Получаю сертификат, это до минуты')
    done = run('certbot', 'certonly', '--webroot', '--webroot-path', ACME, '--cert-name', name, '-d', name,
               '--non-interactive', '--agree-tos', '--register-unsafely-without-email', check=False, timeout=300)
    if done.returncode or not (LIVE / name / 'fullchain.pem').is_file():
        raise Fail(f'Сертификат для {name} не выдан. {hint}. '
                   'Подробности: /var/log/letsencrypt/letsencrypt.log')


def site_opens(name):
    """Открывается ли сайт-прикрытие так, как его видят снаружи."""
    link = panel.LocalHTTPS(name, 443, timeout=8, context=ssl.create_default_context())
    try:
        link.request('GET', '/')
        answer = link.getresponse()
        return answer.status == 200 and b'<html' in answer.read(4 << 20).lower()
    except (OSError, http.client.HTTPException):
        return False
    finally:
        link.close()


def hook():
    """После продления nginx должен перечитать сертификат."""
    HOOK.parent.mkdir(parents=True, exist_ok=True)
    system.write(HOOK, '#!/bin/sh\n' + system.MARK + 'systemctl reload nginx\n', 0o755)


def forget(item, others):
    """Удаляет сертификат, который получили мы. others – остался ли ещё домен с нашим сертификатом."""
    if item.get('cert_ours') and (LIVE / item['domain']).exists():
        run('certbot', 'delete', '--cert-name', item['domain'], '--non-interactive', check=False)
    if not others:
        HOOK.unlink(missing_ok=True)
