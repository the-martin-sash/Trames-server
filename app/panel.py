"""Панель 3x-ui: чтение настроек и работа через её официальный API."""
import contextlib
import json
import os
from pathlib import Path
import sqlite3
import ssl
import urllib.error
import urllib.parse
import urllib.request
import http.client
import socket

from .system import ETC, run, write
from .ui import Fail

DB = Path(os.environ.get('XUI_DB_FOLDER', '/etc/x-ui')) / 'x-ui.db'
MANAGED = DB.parent / 'auto-nginx-managed.json'
XUI = os.environ.get('TRAMES_XUI', '/usr/local/x-ui/x-ui')
TOKEN = ETC / 'panel.token'
FLOW = 'xtls-rprx-vision'
CASCADE = 'cascade'  # служебный клиент каскада из 3X-UI AUTO NGINX, это не человек


class Rejected(Fail):
    """Панель ответила отказом."""


def installed():
    return MANAGED.is_file() and DB.is_file()


def managed():
    try:
        return json.loads(MANAGED.read_text())
    except (OSError, ValueError):
        raise Fail('Основа не установлена или её описание повреждено') from None


def settings():
    """Настройки панели; при повторах панель берёт первую строку, делаем так же."""
    try:
        with contextlib.closing(sqlite3.connect(DB.as_uri() + '?mode=ro', uri=True, timeout=5)) as db:
            result = {}
            for key, value in db.execute('SELECT key, value FROM settings ORDER BY id'):
                result.setdefault(key, value)
            return result
    except sqlite3.Error as error:
        raise Fail(f'Не удалось прочитать базу панели: {error}') from None


def login():
    """(имя входа, включена ли двухфакторная защита)."""
    try:
        with contextlib.closing(sqlite3.connect(DB.as_uri() + '?mode=ro', uri=True, timeout=5)) as db:
            row = db.execute('SELECT username FROM users ORDER BY id LIMIT 1').fetchone()
    except sqlite3.Error as error:
        raise Fail(f'Не удалось прочитать базу панели: {error}') from None
    return (row[0] if row else ''), settings().get('twoFactorEnable') == 'true'


def set_password(user, password):
    """Меняет пароль входа программой панели; сам пароль она хранит только зашифрованным."""
    run(XUI, 'setting', '-username', user, '-password', password)


class LocalHTTPS(http.client.HTTPSConnection):
    """Подключается к 127.0.0.1, но сертификат проверяет по домену."""

    def connect(self):
        raw = socket.create_connection(('127.0.0.1', self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def local_get(domain, port, path, headers=None, timeout=15):
    link = LocalHTTPS(domain, port, timeout=timeout, context=ssl.create_default_context())
    try:
        link.request('GET', path, headers=headers or {})
        answer = link.getresponse()
        return answer.status, {k.lower(): v for k, v in answer.getheaders()}, answer.read(4 << 20)
    finally:
        link.close()


class Panel:
    def __init__(self):
        conf = settings()
        self.domain = managed()['domains']['panel']
        self.port = int(conf.get('webPort') or 2053)
        self.base = '/' + (conf.get('webBasePath') or '').strip('/')
        self.base += '' if self.base.endswith('/') else '/'
        self.token = TOKEN.read_text().strip() if TOKEN.is_file() else ''

    def renew_token(self):
        """Отдельный ключ с именем trames: его видно в панели, остальные ключи не трогаем."""
        text = run(XUI, 'setting', '-tokenName', 'trames', '-tokenScope', 'admin', '-getApiToken=true').stdout
        token = next((line.split(':', 1)[1].strip() for line in text.splitlines() if line.startswith('apiToken:')), '')
        if not token:
            raise Fail('Панель не выдала ключ доступа')
        write(TOKEN, token + '\n', 0o600)
        self.token = token

    def _send(self, method, path, body, kind):
        headers = {'Authorization': 'Bearer ' + self.token, 'Accept': 'application/json'}
        if body is not None:
            headers['Content-Type'] = kind
        link = LocalHTTPS(self.domain, self.port, timeout=60, context=ssl.create_default_context())
        try:
            link.request(method, self.base + path, body, headers)
            answer = link.getresponse()
            return answer.status, answer.read()
        except (OSError, http.client.HTTPException) as error:
            raise Fail(f'Панель не отвечает: {error}') from None
        finally:
            link.close()

    def call(self, path, data=None, *, form=False, method=None):
        body, kind = None, 'application/json'
        if data is not None:
            body = urllib.parse.urlencode(data) if form else json.dumps(data)
            kind = 'application/x-www-form-urlencoded' if form else kind
        method = method or ('POST' if data is not None else 'GET')
        if not self.token:
            self.renew_token()
        status, raw = self._send(method, path, body, kind)
        if status in (401, 403, 404):  # ключ удалили в панели или восстановили старую базу
            self.renew_token()
            status, raw = self._send(method, path, body, kind)
        try:
            value = json.loads(raw)
        except ValueError:
            raise Fail(f'Панель ответила непонятно (код {status}) на {path}') from None
        if not value.get('success'):
            raise Rejected('Панель отказала: ' + ' '.join(str(value.get('msg') or status).split())[:300])
        return value.get('obj')

    # ── подключения ──
    def inbounds(self):
        rows = self.call('panel/api/inbounds/list') or []
        for row in rows:
            for key in ('settings', 'streamSettings'):
                if isinstance(row.get(key), str):
                    row[key] = json.loads(row[key] or '{}')
        return rows

    def inbound(self, iid):
        return next((row for row in self.inbounds() if row['id'] == iid), None)

    def tagged(self, tag):
        return next((row for row in self.inbounds() if row.get('tag') == tag), None)

    def vless_keys(self):
        rows = self.call('panel/api/server/getNewVlessEnc')['auths']
        keys = next((row for row in rows if row.get('id') == 'x25519'), None)
        if not keys:
            raise Fail('Панель не выдала ключ шифрования VLESS')
        return {key: keys[key] for key in ('decryption', 'encryption')}

    def add_inbound(self, **fields):
        body = {'enable': True, 'streamSettings': {}, 'sniffing': {}, **fields}
        return self.call('panel/api/inbounds/add', body)['id']

    def update_inbound(self, row, **changes):
        keep = ('up', 'down', 'total', 'remark', 'enable', 'expiryTime', 'listen', 'port', 'protocol', 'settings',
                'streamSettings', 'tag', 'sniffing', 'shareAddrStrategy', 'shareAddr', 'trafficReset')
        self.call(f'panel/api/inbounds/update/{row["id"]}', {k: row[k] for k in keep if k in row} | changes)

    def enable_inbound(self, iid, on):
        self.call(f'panel/api/inbounds/setEnable/{iid}', {'enable': on})

    def delete_inbound(self, iid):
        self.call(f'panel/api/inbounds/del/{iid}', {})

    # ── люди ──
    def people(self):
        return [row for row in self.call('panel/api/clients/list') or [] if row['email'] != CASCADE]

    def person(self, email, action, data):
        return self.call(f'panel/api/clients/{action}/{urllib.parse.quote(email, safe="")}', data)

    def attach(self, email, iid):
        self.call(f'panel/api/clients/{urllib.parse.quote(email, safe="")}/attach', {'inboundIds': [iid]})

    def detach(self, email, iid):
        self.call(f'panel/api/clients/{urllib.parse.quote(email, safe="")}/detach', {'inboundIds': [iid]})

    # ── Xray ──
    def template(self):
        return json.loads(self.call('panel/api/xray/', method='POST'))

    def save_template(self, original, template):
        self.call('panel/api/xray/update',
                  {'xraySetting': json.dumps(template), 'outboundTestUrl': original['outboundTestUrl']}, form=True)
