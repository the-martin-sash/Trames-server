"""XDRIVE: связь через файлы в облачном хранилище, телефон и сервер напрямую не соединяются.

Хранилище – Яндекс Диск (WebDAV) или любое S3. Ключ хранилища попадает в ссылку,
поэтому подключение включается отдельно каждому человеку."""
import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlencode, urlsplit

from . import addons, system
from .ui import Fail, ask, info, menu, ok, step, warn, yes

TAG = 'xdrive'
TITLE = 'XDRIVE (через облачный диск)'
DAV = 'https://webdav.yandex.ru'
STORES = {
    '1': ('Яндекс Диск', None, None),
    '2': ('Yandex Cloud', 'https://storage.yandexcloud.net', 'ru-central1'),
    '3': ('VK Cloud', 'https://hb.ru-msk.vkcloud-storage.ru', 'ru-msk'),
    '4': ('другое S3', '', ''),
}
# Как часто сервер заглядывает в пустое хранилище, мс. У S3 каждый запрос платный.
POLL = {'disk': 2000, 's3': 5000}


# ── хранилище ─────────────────────────────────────────────────────────

def template():
    """Описание Яндекс Диска для Xray, то же самое, что в приложении Trames."""
    place = DAV + '/{folder}/'
    return {
        'flatten': True, 'auth': {'type': 'basic', 'username': '{secret0}', 'password': '{secret1}'},
        'put': {'method': 'PUT', 'url': place + '{name}'}, 'get': {'method': 'GET', 'url': place + '{name}'},
        'delete': {'method': 'DELETE', 'url': place + '{name}'},
        'list': {'method': 'PROPFIND', 'url': place, 'headers': {'Depth': '1'},
                 'namesRegex': '<d:href>[^<]*/([^/<]+)</d:href>'},
        'retry': {'status': [429, 500, 502, 503]}}


def extra(item):
    """Часть настроек XDRIVE, одинаковая для сервера и ссылки."""
    if item['kind'] == 'disk':
        return {'template': template()}
    return {'s3': {'endpoint': item['endpoint'], 'region': item['region'], 'bucket': item['bucket'], 'pathStyle': True}}


def settings(item):
    return {'service': 'template' if item['kind'] == 'disk' else 's3', 'remoteFolder': item['folder'],
            'secrets': item['secrets'], 'maxPollIntervalMs': POLL[item['kind']], **extra(item)}


def sign(item, method, path, body, now=None):
    """Подпись запроса к S3 (AWS Signature V4)."""
    stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(now))
    day, digest = stamp[:8], hashlib.sha256(body).hexdigest()
    headers = {'host': urlsplit(item['endpoint']).netloc, 'x-amz-content-sha256': digest, 'x-amz-date': stamp}
    names = ';'.join(headers)
    request = '\n'.join([method, path, '', *(f'{k}:{v}' for k, v in headers.items()), '', names, digest])
    scope = f'{day}/{item["region"]}/s3/aws4_request'
    text = '\n'.join(['AWS4-HMAC-SHA256', stamp, scope, hashlib.sha256(request.encode()).hexdigest()])
    key = ('AWS4' + item['secrets'][1]).encode()
    for part in (day, item['region'], 's3', 'aws4_request'):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    mark = hmac.new(key, text.encode(), hashlib.sha256).hexdigest()
    headers['Authorization'] = (f'AWS4-HMAC-SHA256 Credential={item["secrets"][0]}/{scope}, '
                                f'SignedHeaders={names}, Signature={mark}')
    return headers


def request(item, method, name='', body=b''):
    """(код, ответ) от хранилища. name – файл внутри нашей папки."""
    path = f'/{item["folder"]}/{name}'
    if item['kind'] == 'disk':
        url = DAV + quote(path)
        headers = {'Authorization': 'Basic ' + base64.b64encode(':'.join(item['secrets']).encode()).decode()}
    else:
        path = quote(f'/{item["bucket"]}{path}')
        url, headers = item['endpoint'] + path, sign(item, method, path, body)
    data = body if method == 'PUT' else None
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data, headers, method=method), timeout=30) as answer:
            return answer.status, answer.read(1 << 20)
    except urllib.error.HTTPError as error:
        return error.code, error.read(2000)
    except OSError as error:
        raise Fail(f'Хранилище не отвечает: {error}') from None


def refusal(item, code, body):
    if item['kind'] == 'disk':
        return {401: 'Яндекс не принял логин или пароль приложения',
                402: 'Яндекс пускает по WebDAV только с платным тарифом Яндекс 360',
                403: 'Яндекс не дал доступ: нужен тариф Яндекс 360 и пароль приложения с типом «Файлы WebDAV»',
                507: 'На Яндекс Диске нет места'}.get(code, f'Яндекс Диск ответил кодом {code}')
    reason = re.search(rb'<Code>(\w+)</Code>', body)
    reason = reason[1].decode() if reason else ''
    return {'InvalidAccessKeyId': 'Хранилище не знает такой ключ доступа',
            'SignatureDoesNotMatch': 'Неверный секретный ключ',
            'NoSuchBucket': f'Нет бакета {item["bucket"]}',
            'AccessDenied': 'У ключа нет прав на этот бакет'}.get(reason, f'Хранилище ответило кодом {code} {reason}'.strip())


def trouble(item):
    """Пробует записать, прочитать и удалить файл. Пустая строка – хранилище годится."""
    if item['kind'] == 'disk':
        code, body = request(item, 'MKCOL')
        if code not in (201, 405):  # 405 – папка уже есть
            return refusal(item, code, body)
    name, text = f'check-{secrets.token_hex(6)}', secrets.token_bytes(64)
    code, body = request(item, 'PUT', name, text)
    if code not in (200, 201, 204):
        return refusal(item, code, body)
    code, body = request(item, 'GET', name)
    if code != 200 or body != text:
        return refusal(item, code, body) if code != 200 else 'Хранилище вернуло не то, что в него записали'
    code, body = request(item, 'DELETE', name)
    return '' if code in (200, 202, 204) else refusal(item, code, body)


# ── ссылка ────────────────────────────────────────────────────────────

def link(item, uuid, name):
    """vless:// с type=xdrive: официального вида у такой ссылки пока нет, этот понимает Trames."""
    query = {'encryption': item['encryption'], 'type': 'xdrive',
             'service': 'template' if item['kind'] == 'disk' else 's3', 'path': item['folder'],
             'secrets': ','.join(item['secrets']),
             'extra': json.dumps(extra(item), ensure_ascii=False, separators=(',', ':'))}
    if item['kind'] == 's3':
        query['xpoll'] = 'eco'
    # Новый Xray подключается к S3 по адресу из ссылки, поэтому здесь адрес самого хранилища.
    host = urlsplit(item.get('endpoint') or DAV)
    place = f'{host.hostname}:{host.port or 443}'
    return f'vless://{uuid}@{place}?{urlencode(query, quote_via=quote, safe="")}#{quote(name, safe="")}'


def given(state, row):
    """Включён ли XDRIVE этому человеку."""
    item = state['addons'].get(TAG)
    return bool(item and item['inbound'] in (row.get('inboundIds') or []))


def give(state, api, row):
    """Включает или выключает XDRIVE одному человеку."""
    iid = state['addons'][TAG]['inbound']
    if given(state, row):
        api.detach(row['email'], iid)
        warn('Подключение удалится из Trames при обновлении подписки, но ключ хранилища человек уже видел')
        info('Чтобы закрыть его совсем, выпустите новый ключ и поставьте XDRIVE заново.')
        return
    warn('В ссылку человека попадёт ключ хранилища: с ним можно читать и удалять там файлы')
    if yes(f'Включить XDRIVE для {row["email"]}?'):
        api.attach(row['email'], iid)


# ── установка ─────────────────────────────────────────────────────────

def inbound(item, api):
    """Подключение в панели. Порт Xray не открывает: он сам ходит в хранилище."""
    # Ищем по метке: после восстановления из копии номера в панели могут быть другими.
    row = api.tagged('trames-xdrive')
    if row and row['streamSettings']['xdriveSettings'] == settings(item):
        item.update(inbound=row['id'], encryption=row['settings']['encryption'])
        return
    if row:
        api.delete_inbound(row['id'])
    keys = api.vless_keys()
    item['inbound'] = api.add_inbound(
        listen='127.0.0.1', port=system.free_port(), protocol='vless', remark='Trames XDRIVE', tag='trames-xdrive',
        settings={'clients': [], **keys},
        streamSettings={'network': 'xdrive', 'security': 'none', 'xdriveSettings': settings(item)},
        sniffing={'enabled': True, 'destOverride': ['http', 'tls', 'quic'], 'routeOnly': False})
    item['encryption'] = keys['encryption']


def secret(value):
    if not re.fullmatch(r'[!-+\--~]{4,200}', value):  # запятая разделяет ключи в ссылке
        raise ValueError('Только латиница, цифры и знаки, без пробелов и запятых')
    return value


def endpoint(value):
    value = value.rstrip('/')
    if not re.fullmatch(r'https://[a-z0-9.-]+(:\d+)?', value):
        raise ValueError('Адрес вида https://s3.example.com')
    return value


def bucket(value):
    if not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', value):
        raise ValueError('Имя бакета: от 3 до 63 строчных латинских букв, цифр, точек и дефисов')
    return value


def questions():
    """Спрашивает хранилище. None – передумали."""
    info('Телефон и сервер обмениваются файлами через хранилище. Это медленнее обычного VPN: запас на крайний случай.')
    choice = menu('Где хранить', [
        ('1', 'Яндекс Диск', 'нужен платный тариф Яндекс 360'),
        ('2', 'Yandex Cloud Object Storage', 'S3, оплата за запросы и объём'),
        ('3', 'VK Cloud', 'S3, оплата за запросы и объём'),
        ('4', 'Другое S3', '')])
    if choice is None:
        return None
    title, address, region = STORES[choice]
    folder = 'trames-' + secrets.token_hex(4)
    if choice == '1':
        warn('В Trames нужен Xray 26.12.22 или новее. С S3 работает и прежняя версия')
        warn('Лучше отдельный аккаунт Яндекса: по этому паролю видны все файлы на Диске')
        info('Пароль приложения: id.yandex.ru → Безопасность → Пароли приложений → «Файлы WebDAV».')
        user = ask('Логин Яндекса', check=secret)
        return {'kind': 'disk', 'store': title, 'folder': folder,
                'secrets': [user, ask('Пароль приложения', check=secret, secret=True)]}
    warn('Сервер проверяет хранилище каждые 5 секунд, это около 600 тысяч платных запросов в месяц')
    info('Создайте отдельный бакет и отдельный ключ, у которого есть доступ только к нему.')
    if choice == '4':
        address = ask('Адрес хранилища', check=endpoint)
        region = ask('Регион', 'us-east-1', secret)
    return {'kind': 's3', 'store': title, 'folder': folder, 'endpoint': address, 'region': region,
            'bucket': ask('Имя бакета', check=bucket),
            'secrets': [ask('Идентификатор ключа', check=secret), ask('Секретный ключ', check=secret, secret=True)]}


def install(state, api):
    item = questions()
    if item is None:
        raise Fail('Установка отменена, ничего не изменено')
    step('Проверяю хранилище')
    problem = trouble(item)
    if problem:
        raise Fail(f'{problem}. Ничего не изменено')
    ok('Запись, чтение и удаление работают')
    step('Ставлю XDRIVE')
    inbound(item, api)
    state['addons'][TAG] = {'on': True, **item}


def switch(state, api, on):
    item = state['addons'][TAG]
    inbound(item, api)
    api.enable_inbound(item['inbound'], on)


def remove(state, api):
    item = state['addons'][TAG]
    row = api.tagged('trames-xdrive')
    if row:
        api.delete_inbound(row['id'])
    if item['kind'] == 'disk':
        try:
            request(item, 'DELETE')
        except Fail as error:
            warn(str(error))
    else:
        info(f'В бакете {item["bucket"]} могла остаться папка {item["folder"]}, её можно удалить')
    warn('Ключ хранилища больше не нужен: отзовите его в личном кабинете')


def repair(state, api):
    item = state['addons'].get(TAG)
    if item:
        inbound(item, api)
        api.enable_inbound(item['inbound'], item['on'])


addons.TITLES[TAG] = TITLE
addons.ACTIONS[TAG] = (install, switch, remove)
