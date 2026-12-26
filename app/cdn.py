"""Вход через Cloudflare: запасной путь, если адрес сервера заблокирован.

Телефон подключается к Cloudflare, а Cloudflare – к серверу. Подключение XHTTP
своё и отдельное от установщика; содержимое Cloudflare не видит: VLESS Encryption."""
import http.client
import secrets
import shutil
import ssl
import time

from . import addons, dnsq, site, system
from .system import VAR
from .ui import Fail, ask, info, ok, step, warn, yes

TAG = 'cdn'
TITLE = 'Вход через Cloudflare'
SITE = VAR / 'site-cdn'


def nginx_files(item, stage):
    """stage: acme – только для сертификата, on – сайт и вход, off – один сайт, drop – убрать всё."""
    if stage in ('acme', 'drop'):
        return site.vhosts(TAG, item['domain'], item['tls_port'], stage)
    place = site.CHALLENGE + site.static(SITE)
    if stage == 'on':
        place += f'''    location = {item["path"]}check {{ return 200 "trames"; }}
    location ^~ {item["path"]} {{
        proxy_pass http://127.0.0.1:{item["port"]};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Connection "";
        proxy_set_header X-Forwarded-For "";
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        add_header Cache-Control "no-store, no-transform" always;
    }}
'''
    return site.vhosts(TAG, item['domain'], item['tls_port'], 'on', place=place)


def trouble(item, link=None):
    """Проходит ли запрос через Cloudflare до нашего сервера. Пустая строка – всё хорошо."""
    name = item['domain']
    link = link or http.client.HTTPSConnection(name, timeout=10, context=ssl.create_default_context())
    try:
        link.request('GET', item['path'] + 'check', headers={'User-Agent': 'Mozilla/5.0'})
        answer = link.getresponse()
        code, body = answer.status, answer.read(1000)
        outside = answer.getheader('cf-ray')
        puzzle = answer.getheader('cf-mitigated')
    except (OSError, http.client.HTTPException) as error:
        return f'{name} не отвечает: {error}. Если запись новая, подождите несколько минут'
    finally:
        link.close()
    if not outside:
        return f'{name} открывается мимо Cloudflare. Сделайте облако у записи оранжевым'
    if code == 200 and body == b'trames':
        return ''
    if puzzle or code in (403, 429, 503):
        return 'Cloudflare показывает проверку на робота. Выключите Bot Fight Mode и Under Attack для домена'
    if code in (301, 302, 307, 308, 525, 526):
        return 'в Cloudflare поставьте SSL/TLS → режим Full (strict)'
    if 520 <= code <= 524:
        return f'Cloudflare не достучался до сервера (код {code}). Проверьте адрес в записи DNS'
    return f'Cloudflare ответил кодом {code}'


def inbound(item, api):
    """Подключение в панели и адрес, который попадёт в ссылку. Повторный запуск ничего не меняет."""
    # Ищем по метке: после восстановления из копии номера в панели могут быть другими.
    row = api.tagged('trames-cdn')
    if row:
        item.update(inbound=row['id'], port=row['port'], path=row['streamSettings']['xhttpSettings']['path'])
        return
    port = system.free_port()
    # packet-up – единственный режим, который Cloudflare пропускает без особых настроек.
    iid = api.add_inbound(
        listen='127.0.0.1', port=port, protocol='vless', remark='Trames Cloudflare', tag='trames-cdn',
        settings={'clients': [], **api.vless_keys()},
        streamSettings={'network': 'xhttp', 'security': 'none',
                        'xhttpSettings': {'path': item['path'], 'host': '', 'mode': 'packet-up'}},
        sniffing={'enabled': True, 'destOverride': ['http', 'tls', 'quic'], 'routeOnly': False})
    try:
        api.call('panel/api/hosts/add', {
            'inboundIds': [iid], 'remark': 'Trames Cloudflare', 'hosts': [item['domain']], 'port': 443,
            'security': 'tls', 'sni': item['domain'], 'fingerprint': 'chrome', 'alpn': []})
    except Fail:
        api.delete_inbound(iid)
        raise
    item.update(inbound=iid, port=port)


def apply(state, api):
    item = state['addons'][TAG]
    site.make_site(item['cover'], SITE)
    if not (site.LIVE / item['domain'] / 'fullchain.pem').is_file():
        system.nginx_apply(nginx_files(item, 'acme'))
        site.certificate(item['domain'], 'Сделайте облако у записи серым, повторите установку, потом верните оранжевое')
    site.hook()
    inbound(item, api)
    api.enable_inbound(item['inbound'], item['on'])
    system.nginx_apply(nginx_files(item, 'on' if item['on'] else 'off'))


def install(state, api):
    if not site.ready():
        raise Fail('nginx настроен не установщиком 3X-UI AUTO NGINX, подключить некуда')
    warn('Условия Cloudflare запрещают делать через их сеть VPN и прокси. Могут отключить домен или аккаунт')
    info('Поэтому это запасной путь. Лучше взять для него отдельный домен, а не тот, где панель.')
    if not yes('Продолжить?', False):
        raise Fail('Установка отменена, ничего не изменено')
    name = ask('Имя для Cloudflare', f'cdn.{addons.base_domain(api.domain)}', addons.hostname)
    if name in site.busy(state):
        raise Fail('Это имя уже занято')
    address = system.public_ip()
    info('В Cloudflare сделайте две вещи:')
    info(f'    запись   A  {name}  →  {address}, облако ОРАНЖЕВОЕ')
    info('    SSL/TLS → Overview → режим Full (strict)')
    while True:
        if not yes('Готово, проверить?'):
            raise Fail('Установка отменена, ничего не изменено')
        found = dnsq.addresses(name)
        if found and address not in found:
            ok('Запись DNS есть, облако оранжевое')
            break
        if found:
            warn('Облако серое: сертификат выдадут, но Cloudflare пока не участвует')
            if yes('Продолжить и включить облако потом?'):
                break
        else:
            warn('не удалось спросить DNS, проверьте сеть сервера' if found is None
                 else f'{name} {dnsq.points(found)}')
    step(f'Ставлю: {TITLE}')
    state['addons'][TAG] = item = {
        'on': True, 'domain': name, 'path': f'/{secrets.token_urlsafe(12).replace("-", "a").replace("_", "b")}/',
        'tls_port': site.free_port(17546), 'cover': site.pick_cover(state), 'cert_ours': not (site.LIVE / name).exists()}
    try:
        apply(state, api)
        if not any(site.site_opens(name) or time.sleep(0.5) for _ in range(12)):
            raise Fail(f'Сайт https://{name} не открылся через nginx')
    except (Fail, OSError) as error:
        remove(state, api)
        state['addons'].pop(TAG, None)
        raise Fail(f'{error}. Всё возвращено назад') from None
    problem = trouble(item)
    if problem:
        warn(f'На сервере всё готово, но {problem}')
        info('Когда исправите, проверьте ещё раз: меню → «Проверка».')
    else:
        ok(f'Cloudflare достаёт до сервера: https://{name}/')


def switch(state, api, on):
    item = state['addons'][TAG]
    before, item['on'] = item['on'], on
    try:
        apply(state, api)
    except Fail:
        item['on'] = before
        raise


def remove(state, api):
    item = state['addons'][TAG]
    system.nginx_apply(nginx_files(item, 'drop'))
    row = api.tagged('trames-cdn')
    if row:
        api.delete_inbound(row['id'])
    site.forget(item, 'telegram' in state['addons'])
    shutil.rmtree(SITE, ignore_errors=True)


def repair(state, api):
    if TAG in state['addons']:
        apply(state, api)


addons.TITLES[TAG] = TITLE
addons.ACTIONS[TAG] = (install, switch, remove)
