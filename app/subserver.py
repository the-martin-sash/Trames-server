"""Подписка Trames: берёт ссылки у панели и добавляет DNS-туннели.

Работает от отдельного пользователя без прав: ключа панели у него нет, он читает
только подготовленный sync.py файл и обычную подписку панели."""
import http.server
import json
import os
from pathlib import Path
import re
import socketserver
import sys

from . import links, panel, system

DATA = Path(os.environ.get('TRAMES_PUB', '/var/lib/trames/pub.json'))
SOCKET = os.environ.get('TRAMES_SOCKET', '/run/trames/sub.sock')
PASS = ('subscription-userinfo', 'profile-update-interval')


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version, sys_version = 'nginx', ''
    timeout = 30

    def log_message(self, *args):
        pass  # адрес запроса – это личная ссылка, в журнал её не пишем

    def reply(self, code, body=b'', headers=()):
        self.send_response(code)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def do_GET(self):
        try:
            self.answer()
        except Exception as error:  # ссылку и ключи в журнал не выводим
            print('subscription error:', type(error).__name__, file=sys.stderr, flush=True)
            # Ошибка, а не неполный список: иначе приложение удалит подключения.
            self.reply(502)

    do_HEAD = do_GET

    def answer(self):
        data = json.loads(DATA.read_text())
        match = re.fullmatch(re.escape(data['path']) + r'([A-Za-z0-9_-]{4,64})/?', self.path.split('?')[0])
        person = data['people'].get(match[1]) if match else None
        if not person:
            return self.reply(404)
        if not person['on']:
            return self.reply(403)
        source = data['source']
        code, headers, body = panel.local_get(source['domain'], source['port'], source['path'] + match[1],
                                              {'User-Agent': 'trames-server'})
        if code != 200 or not body.strip():
            return self.reply(502)
        text = links.rebuild(body, data['title'], data['sids'], match[1], person['dns'])
        extra = [(key.title(), headers[key]) for key in PASS if key in headers]
        extra.append(('Profile-Title', 'base64:' + links.b64(data['title'])))
        return self.reply(200, text.encode(), extra)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def get_request(self):
        request, _ = super().get_request()
        return request, ('unix', 0)


def serve():
    Path(SOCKET).unlink(missing_ok=True)
    with Server(SOCKET, Handler) as server:
        os.chmod(SOCKET, 0o666)  # каталог доступен, но слушает только этот сервер, снаружи сокет не виден
        server.serve_forever()


UNIT = f'''[Unit]
Description=Trames subscription
After=network.target x-ui.service

[Service]
User=trames
Group=trames
ExecStart=/usr/bin/python3 -E -s {system.APP}/main.py serve-sub
RuntimeDirectory=trames
RuntimeDirectoryMode=0755
Restart=always
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
MemoryMax=128M

[Install]
WantedBy=multi-user.target
'''
