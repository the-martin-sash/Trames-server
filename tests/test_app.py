"""Быстрые проверки без панели и сети: python3 -m unittest discover tests"""
import base64
import json
from pathlib import Path
import struct
import sys
import tomllib
import unittest
from urllib.parse import parse_qs, unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import addons, cdn, dnsq, links, site, ssh, sync, telegram, ui, xdrive  # noqa: E402

PBK = 'PUBKEY'
REALITY = ('vless://11111111-1111-1111-1111-111111111111@p.example.com:443?encryption=none&flow=xtls-rprx-vision'
           '&pbk=PUBKEY&security=reality&sid={}&sni=w.example.com&spx=%2Fab&type=tcp#FI%20reality-anna%7C5GB')
CONF = '[Interface]\nPrivateKey = a=\nAddress = 10.8.1.2/32\nI1 = <b 0x01><r 16>\n\n[Peer]\nEndpoint = p.example.com:8443'


class Links(unittest.TestCase):
    def body(self, sid):
        key = 'vpn://' + base64.urlsafe_b64encode(CONF.encode()).decode().rstrip('=')
        return base64.b64encode('\n'.join([REALITY.format(sid), key]).encode())

    def test_random_sid_does_not_change_subscription(self):
        sids = {PBK: ['aa', 'bb', 'cc']}
        first = links.rebuild(self.body('aa'), 'T', sids, 'person1', ['slipnet://x'])
        self.assertEqual(first, links.rebuild(self.body('cc'), 'T', sids, 'person1', ['slipnet://x']))
        self.assertIn('spx=%2Fab', first)
        self.assertTrue(first.splitlines()[0].endswith('#T%20%C2%B7%20REALITY'))
        self.assertEqual(first.splitlines()[-1], 'slipnet://x')

    def test_awg_key_is_amnezia_json(self):
        line = links.rebuild(self.body('aa'), 'T', {}, 'p').splitlines()[1]
        data = json.loads(links.unb64(line[6:]))
        text = json.loads(data['containers'][0]['awg']['last_config'])['config']
        self.assertEqual(text, '# Name = T · AmneziaWG\n' + CONF + '\n')

    def test_names_are_unique(self):
        body = '\n'.join([REALITY.format('aa'), REALITY.format('aa')]).encode()
        self.assertTrue(links.rebuild(body, 'T', {}, 'p').splitlines()[1].endswith('REALITY%202'))

    def test_dns_link(self):
        line = links.dns_link('noizdns', 'N', 't.example.com', 'ab' * 32, 'anna', 'pw', ['8.8.8.8', '1.1.1.1'])
        fields = base64.b64decode(line[10:]).decode().split('|')
        self.assertEqual(len(fields), 60)
        self.assertEqual((fields[0], fields[1], fields[4], fields[12], fields[13]),
                         ('22', 'sayedns', '8.8.8.8:53:0,1.1.1.1:53:0', 'anna', 'pw'))
        with self.assertRaises(ValueError):
            links.dns_link('dnstt', 'N', 't.example.com', 'ab', 'an|na', 'pw', ['8.8.8.8'])


class People(unittest.TestCase):
    def test_works(self):
        row = {'enable': True, 'expiryTime': 0, 'totalGB': 0, 'traffic': {'up': 5, 'down': 5, 'enable': True}}
        self.assertTrue(sync.works(row, 1000))
        self.assertFalse(sync.works(row | {'enable': False}, 1000))
        self.assertFalse(sync.works(row | {'expiryTime': 999}, 1000))
        self.assertFalse(sync.works(row | {'totalGB': 10}, 1000))
        self.assertFalse(sync.works(row | {'traffic': {'enable': False}}, 1000))


class Rules(unittest.TestCase):
    def test_ipv6_rule_is_last_and_reversible(self):
        template = {'routing': {'rules': [{'outboundTag': 'blocked'}]}, 'outbounds': []}
        added = addons.v6_with(addons.v6_with(template))
        self.assertEqual([r['outboundTag'] for r in added['routing']['rules']], ['blocked', 'warp-masque'])
        self.assertEqual(addons.v6_without(added), template)

    def test_hostname(self):
        self.assertEqual(addons.hostname(' T.Example.com. '), 't.example.com')
        for wrong in ('example', 'a_b.example.com', 'http://a.b', 'a b.com', 'a.b;c'):
            with self.assertRaises(ValueError):
                addons.hostname(wrong)

    def test_ssh_answers(self):
        for wrong in ('22', '443', 'abc', '70000'):
            with self.assertRaises(ValueError):
                ssh.check_port(wrong)
        for wrong in ('root', 'Ivan', 'a', 'x;y'):
            with self.assertRaises(ValueError):
                ssh.check_user(wrong)
        with self.assertRaises(ValueError):
            ssh.check_password('short')


class Telegram(unittest.TestCase):
    item = {'on': True, 'domain': 'tg.example.com', 'address': '192.0.2.1', 'port': 1, 'spare_port': 2,
            'site_port': 3, 'tls_port': 4, 'spare': '0' * 32}

    def test_config(self):
        data = tomllib.loads(telegram.config(self.item, [(5, 'a' * 32, True), (7, 'b' * 32, False)]))
        self.assertEqual(data['access']['users'], {'p5': 'a' * 32, 'p7': 'b' * 32})
        self.assertEqual(data['access']['user_enabled'], {'p5': True, 'p7': False})
        self.assertEqual([p['user'] for p in data['web']['vhosts'][0]['profiles']], ['p5', 'p7'])
        self.assertFalse(data['server']['api']['enabled'])
        self.assertTrue(all(row['ip'] == '127.0.0.1' for row in data['server']['listeners']))

    def test_nobody_when_empty(self):
        data = tomllib.loads(telegram.config(self.item, []))
        self.assertEqual(data['access']['user_enabled'], {'nobody': False})

    def test_link_only_when_on(self):
        state = {'addons': {'telegram': self.item}, 'people': {'5': {'tg': 'a' * 32}}}
        self.assertEqual(telegram.link(state, {'id': 5}), 'tg://webproxy?server=tg.example.com&secret=dd' + 'a' * 32)
        state['addons']['telegram'] = self.item | {'on': False}
        self.assertIsNone(telegram.link(state, {'id': 5}))


class Cloudflare(unittest.TestCase):
    item = {'on': True, 'domain': 'cdn.example.com', 'path': '/abc/', 'port': 7, 'tls_port': 8}

    class Link:
        """Ответ Cloudflare понарошку."""
        def __init__(self, status, headers, body=b''):
            self.status, self.headers, self.body = status, headers, body

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return self

        def read(self, size):
            return self.body

        def getheader(self, name):
            return self.headers.get(name)

        def close(self):
            pass

    def test_trouble(self):
        ray = {'cf-ray': '1'}
        self.assertEqual(cdn.trouble(self.item, self.Link(200, ray, b'trames')), '')
        for status, headers, word in ((200, {}, 'мимо'), (301, ray, 'Full (strict)'), (526, ray, 'Full (strict)'),
                                      (522, ray, 'не достучался'), (403, ray, 'робота'), (404, ray, '404')):
            self.assertIn(word, cdn.trouble(self.item, self.Link(status, headers)))

    def test_nginx_stages(self):
        self.assertEqual(set(cdn.nginx_files(self.item, 'drop').values()), {None})
        first, *stream = cdn.nginx_files(self.item, 'acme').values()
        self.assertNotIn('ssl_certificate', first)
        self.assertEqual(stream, [None, None])
        self.assertEqual({path.name for path in site.files('tg')}, {'trames-tg.conf', 'trames.conf'})


class XDrive(unittest.TestCase):
    disk = {'kind': 'disk', 'folder': 'trames-1', 'secrets': ['user', 'a+b/c'], 'encryption': 'KEY'}
    s3 = {'kind': 's3', 'folder': 'f', 'secrets': ['AKIDEXAMPLE', 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY'],
          'endpoint': 'https://s3.example.com', 'region': 'ru-msk', 'bucket': 'my-bucket', 'encryption': 'KEY'}

    def test_link(self):
        parts = urlsplit(xdrive.link(self.disk, 'uuid', 'T · XDRIVE'))
        query = {key: value[0] for key, value in parse_qs(parts.query, strict_parsing=True).items()}
        self.assertEqual((parts.hostname, parts.port, unquote(parts.fragment)), ('webdav.yandex.ru', 443, 'T · XDRIVE'))
        self.assertEqual((query['type'], query['service'], query['secrets']), ('xdrive', 'template', 'user,a+b/c'))
        self.assertEqual(json.loads(query['extra'])['template'], xdrive.settings(self.disk)['template'])
        # Новый Xray подключается к S3 по адресу из ссылки.
        self.assertEqual(urlsplit(xdrive.link(self.s3, 'uuid', 'x')).netloc, 'uuid@s3.example.com:443')

    def test_signature(self):
        # Подпись сверена с botocore (S3SigV4Auth).
        headers = xdrive.sign(self.s3, 'PUT', '/my-bucket/f/check-1', b'hello', now=1766800000)
        self.assertTrue(headers['Authorization'].endswith('Signature=a3f743dfc4bc24a5af60252c18e37bdb7c7cd7a393005a0ff0ad6d6139b45766'))

    def test_answers(self):
        for wrong in ('a,b', 'a b', 'пароль', 'abc'):
            with self.assertRaises(ValueError):
                xdrive.secret(wrong)
        self.assertEqual(xdrive.secret('YCAJ+x/_-~!'), 'YCAJ+x/_-~!')
        for wrong in ('http://s3.example.com', 'https://a/b', 's3.example.com'):
            with self.assertRaises(ValueError):
                xdrive.endpoint(wrong)

    def test_only_given(self):
        state = {'title': 'T', 'addons': {'xdrive': {**self.disk, 'on': True, 'inbound': 6}}}
        self.assertEqual(len(sync.drive_lines(state, {'uuid': 'u', 'inboundIds': [1, 6]})), 1)
        self.assertEqual(sync.drive_lines(state, {'uuid': 'u', 'inboundIds': [1]}), [])


class Dns(unittest.TestCase):
    def test_compressed_names(self):
        data = b'\0' * 12 + b'\x01t\x07example\x03com\0' + b'\x02ns\xc0\x0e' + b'\xc0\x23'
        self.assertEqual(dnsq._name(data, 12)[0], 't.example.com')
        self.assertEqual(dnsq._name(data, 27)[0], 'ns.example.com')
        loop = struct.pack('!H', 0xC000)
        with self.assertRaises(ValueError):
            dnsq._name(loop, 0)


class Screen(unittest.TestCase):
    def test_logo_fits(self):
        self.assertLessEqual(max(18 + ui.width(line) for line in ui.WORD), 59)


if __name__ == '__main__':
    unittest.main()
