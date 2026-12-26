"""Строки подписки: приводит ссылки панели к виду, который Trames понимает и не пересоздаёт."""
import base64
import json
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

SLIPNET_FIELDS = 60  # формат slipnet:// версии 22
TYPES = {'dnstt': 'dnstt', 'noizdns': 'sayedns', 'vaydns': 'vaydns', 'slipstream': 'ss'}
TITLES = {'dnstt': 'DNSTT', 'noizdns': 'NoizDNS', 'vaydns': 'VayDNS', 'slipstream': 'Slipstream'}


def b64(text):
    return base64.b64encode(text.encode()).decode()


def unb64(text):
    text = text.strip().replace('-', '+').replace('_', '/')
    return base64.b64decode(text + '=' * (-len(text) % 4)).decode()


def kind(link):
    """Понятное имя подключения по содержимому ссылки, а не по подписи из панели."""
    parts = urlsplit(link)
    query = dict(parse_qsl(parts.query))
    if parts.scheme in ('hysteria2', 'hy2'):
        return 'Hysteria 2'
    if query.get('security') == 'reality':
        return 'REALITY'
    network = {'xhttp': 'XHTTP', 'ws': 'WebSocket', 'grpc': 'gRPC', 'tcp': 'Vision', 'raw': 'Vision'}
    name = network.get(query.get('type', ''), parts.scheme.upper())
    return name + (' CDN' if name == 'XHTTP' and query.get('mode') == 'packet-up' else '')


def share_link(link, name, sids, person):
    """Та же ссылка с постоянным sid и постоянным именем.

    Панель каждый раз выбирает sid REALITY случайно, а в имя пишет остаток трафика:
    из-за этого приложение считает подключение новым."""
    parts = urlsplit(link)
    query = parse_qsl(parts.query, keep_blank_values=True)
    values = dict(query)
    allowed = sids.get(values.get('pbk', ''))
    if values.get('security') == 'reality' and allowed:
        sid = allowed[sum(person.encode()) % len(allowed)]
        query = [(k, sid if k == 'sid' else v) for k, v in query]
    return parts._replace(query=urlencode(query, quote_via=quote, safe=''), fragment=quote(name, safe='')).geturl()


def awg_key(conf, name):
    """Ключ AmneziaVPN вокруг обычного .conf.

    Панель кладёт в vpn:// голый текст .conf, а Trames до исправления ждёт JSON,
    как у приложения AmneziaVPN. JSON понимают и старые, и новые версии."""
    text = f'# Name = {name}\n' + conf.strip() + '\n'
    body = {'containers': [{'container': 'amnezia-awg', 'awg': {
        'last_config': json.dumps({'config': text}, ensure_ascii=False)}}], 'description': name}
    raw = json.dumps(body, ensure_ascii=False).encode()
    return 'vpn://' + base64.urlsafe_b64encode(raw).decode().rstrip('=')


def dns_link(mode, name, domain, public_key, user, password, resolvers):
    """slipnet:// версии 22: DNS-туннель с личным логином SOCKS5."""
    f = [''] * SLIPNET_FIELDS
    f[0], f[1], f[2], f[3] = '22', TYPES[mode], name, domain
    f[4] = ','.join(f'{ip}:53:0' for ip in resolvers)
    f[5], f[6], f[7], f[8], f[9], f[10] = '0', '5000', 'bbr', '1080', '127.0.0.1', '0'
    f[11], f[12], f[13] = public_key, user, password
    f[14], f[17], f[18], f[19], f[20] = '0', '22', '0', '127.0.0.1', '0'
    f[22], f[23], f[27], f[28] = 'udp', 'password', '0', '443'
    f[31], f[33], f[34], f[36], f[38], f[39], f[40] = '0', '0', '0', '0', '0', '0', '1080'
    f[41], f[42], f[43] = '0', 'txt', '101'
    for i in range(44, 50):
        f[i] = '0'
    f[50], f[53], f[55], f[56], f[57] = '0', '8080', '0', '/', '1'
    if any('|' in value or '\n' in value for value in f):
        raise ValueError('недопустимый знак в данных туннеля')
    return 'slipnet://' + b64('|'.join(f))


def rebuild(body, title, sids, person, extra=()):
    """Подписка панели → подписка Trames. extra – готовые строки DNS-туннелей и XDRIVE."""
    text = body.decode('utf-8', 'replace').strip()
    if '://' not in text:
        text = unb64(text)
    result, used = [], {}

    def unique(name):
        used[name] = used.get(name, 0) + 1
        return name if used[name] == 1 else f'{name} {used[name]}'

    for line in text.splitlines():
        line = line.strip()
        if '://' not in line:
            continue
        if line.startswith('vpn://'):
            conf = unb64(line[6:])
            if '[Interface]' in conf:
                line = awg_key(conf, unique(f'{title} · AmneziaWG'))
        else:
            line = share_link(line, unique(f'{title} · {kind(line)}'), sids, person)
        result.append(line)
    return '\n'.join([*result, *extra]) + '\n'
