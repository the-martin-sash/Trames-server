"""Проверка на чистой виртуальной машине с Ubuntu: установка, подключения, перезагрузка, копия, удаление.

sudo python3 tests/vm/run.py ОБРАЗ.img   (папка с программами: bin/, см. .github/workflows/vm.yml)

Машина считает, что она VPS: у неё свой адрес, домен и сертификаты. Домен и «интернет-службы»
понарошку держит этот скрипт, сертификаты выдаёт Pebble – тестовый центр Let's Encrypt."""
import base64
import http.server
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, unquote, urlsplit

import pexpect

HERE, ROOT = Path(__file__).resolve().parent, Path(__file__).resolve().parents[2]
BIN, WORK = Path('bin').resolve(), Path('vm-work').resolve()
HOST, VM, ZONE = '45.12.34.1', '45.12.34.10', 'primer.test'
PASSWORD = 'Proverka-' + os.urandom(6).hex()
PORT, USER = 22022, 'admin1'
FAKE = ('api.ipify.org', 'ifconfig.me', 'checkip.amazonaws.com')
NAMES = {f'{n}.{ZONE}': VM for n in ('cloud', 'www', 'ns', 'tg', 'cdn')} | {f'dns.{ZONE}': HOST, f'acme.{ZONE}': HOST}
FAILED = []


def sh(*args, check=True, **kw):
    return subprocess.run([str(a) for a in args], check=check, text=True, capture_output=True, **kw)


def title(text):
    print(f'\n\033[1;36m═══ {text} ═══\033[0m', flush=True)


def result(good, text):
    print(('\033[32m[ПРОШЛО]' if good else '\033[31m[ОШИБКА]') + f'\033[0m {text}', flush=True)
    if not good:
        FAILED.append(text)
        print(f'::error::{text}', flush=True)


# ── «интернет» вокруг машины ──────────────────────────────────────────

def dns_answer(data):
    """Домен primer.test отвечаем сами, остальное спрашиваем у настоящего DNS."""
    at, labels = 12, []
    while data[at]:
        labels.append(data[at + 1:at + 1 + data[at]].decode().lower())
        at += data[at] + 1
    name, question = '.'.join(labels), data[12:at + 5]
    kind = struct.unpack('!H', data[at + 1:at + 3])[0]
    if name != ZONE and not name.endswith('.' + ZONE):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as link:
            link.settimeout(5)
            link.sendto(data, ('8.8.8.8', 53))
            return link.recv(4096)

    def wire(text):
        return b''.join(bytes([len(p)]) + p.encode() for p in text.split('.')) + b'\0'
    value = None
    if kind == 1 and name in NAMES:
        value = socket.inet_aton(NAMES[name])
    elif kind == 2 and name == ZONE:
        value = wire(f'dns.{ZONE}')
    elif kind == 2 and name in [f'{n}.{ZONE}' for n in 'tvs']:
        value = wire(f'ns.{ZONE}')
    known = name in NAMES or name == ZONE or name in [f'{n}.{ZONE}' for n in 'tvs']
    head = data[:2] + struct.pack('!5H', 0x8580 | (0 if known else 3), 1, 1 if value else 0, 0, 0)
    return head + question + (b'\xc0\x0c' + struct.pack('!2HIH', kind, 1, 60, len(value)) + value if value else b'')


def dns_server():
    link = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    link.bind((HOST, 53))

    def one(data, peer):
        try:
            link.sendto(dns_answer(data), peer)
        except (OSError, IndexError, UnicodeDecodeError):
            pass
    while True:
        data, peer = link.recvfrom(4096)
        threading.Thread(target=one, args=(data, peer), daemon=True).start()


class DnsTcp(socketserver.StreamRequestHandler):
    """То же по TCP: так спрашивает Pebble."""
    def handle(self):
        while size := self.rfile.read(2):
            answer = dns_answer(self.rfile.read(struct.unpack('!H', size)[0]))
            self.wfile.write(struct.pack('!H', len(answer)) + answer)


class WhoAmI(http.server.BaseHTTPRequestHandler):
    """Отвечает адресом того, кто спросил: вместо api.ipify.org и как страница для проверки туннелей."""
    def do_GET(self):
        body = self.client_address[0].encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def surroundings():
    title('Готовлю окружение')
    WORK.mkdir(exist_ok=True)
    for command in (f'ip link add trbr type bridge|ip addr add {HOST}/24 dev trbr|ip link set trbr up|'
                    'ip tuntap add trtap mode tap|ip link set trtap master trbr|ip link set trtap up|'
                    'sysctl -qw net.ipv4.ip_forward=1|'
                    'iptables -I FORWARD -i trbr -j ACCEPT|iptables -I FORWARD -o trbr -j ACCEPT|'
                    'iptables -t nat -A POSTROUTING -s 45.12.34.0/24 ! -o trbr -j MASQUERADE|'
                    f'iptables -t nat -A PREROUTING -i trbr -p udp -d 1.1.1.1 --dport 53 -j DNAT --to {HOST}:53|'
                    f'iptables -t nat -A PREROUTING -i trbr -p udp -d 8.8.8.8 --dport 53 -j DNAT --to {HOST}:53').split('|'):
        sh(*command.split())
    with open('/etc/hosts', 'a') as hosts:
        hosts.writelines(f'{ip} {name}\n' for name, ip in NAMES.items())
    os.chdir(WORK)
    sh('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30', '-subj', '/CN=Trames test CA',
       '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', 'ca.key', '-out', 'ca.pem')
    sh('openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=fake', '-keyout', 'fake.key', '-out', 'fake.csr')
    Path('san').write_text('subjectAltName=' + ','.join(f'DNS:{n}' for n in (*FAKE, f'acme.{ZONE}', 'localhost'))
                          + '\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n')
    sh('openssl', 'x509', '-req', '-in', 'fake.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '30',
       '-extfile', 'san', '-out', 'fake.pem')
    threading.Thread(target=dns_server, daemon=True).start()
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    threading.Thread(target=socketserver.ThreadingTCPServer((HOST, 53), DnsTcp).serve_forever, daemon=True).start()
    for port, tls in ((8088, False), (443, True)):
        server = http.server.ThreadingHTTPServer((HOST, port), WhoAmI)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain('fake.pem', 'fake.key')
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    Path('pebble.json').write_text(json.dumps({'pebble': {
        'listenAddress': f'{HOST}:14000', 'managementListenAddress': '127.0.0.1:15000', 'certificate': 'fake.pem',
        'privateKey': 'fake.key', 'httpPort': 80, 'tlsPort': 443, 'ocspResponderURL': '',
        'externalAccountBindingRequired': False,
        'profiles': {'default': {'description': 'default', 'validityPeriod': 7776000}}}}))
    subprocess.Popen([BIN / 'pebble', '-config', 'pebble.json', '-dnsserver', f'{HOST}:53'], stdout=open('pebble.log', 'w'),
                     stderr=subprocess.STDOUT, env={**os.environ, 'PEBBLE_VA_NOSLEEP': '1', 'PEBBLE_WFE_NONCEREJECT': '0'})
    for _ in range(40):
        root = sh('curl', '-s', '--cacert', 'ca.pem', 'https://localhost:15000/roots/0', check=False).stdout
        if 'BEGIN' in root:
            break
        time.sleep(0.5)
    else:
        sys.exit('Pebble не запустился: ' + Path('pebble.log').read_text()[-500:])
    Path('acme.pem').write_text(root)


# ── машина ────────────────────────────────────────────────────────────

def boot(image):
    title('Запускаю чистую Ubuntu')
    sh('qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', Path(image), 'disk.qcow2', '12G')
    sh('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', 'key')
    hosts = ''.join(f'{ip} {name}\n' for name, ip in {**NAMES, **{n: HOST for n in FAKE}}.items())

    def block(text):
        return '\n'.join('      ' + line for line in text.strip().split('\n'))
    Path('user-data').write_text(f'''#cloud-config
users:
  - name: ubuntu
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys: ["{Path('key.pub').read_text().strip()}"]
ca_certs:
  trusted:
    - |
{block(Path('ca.pem').read_text())}
    - |
{block(Path('acme.pem').read_text())}
write_files:
  - path: /etc/hosts
    append: true
    content: |
{block(hosts)}
  - path: /root/.config/letsencrypt/cli.ini
    content: |
      server = https://acme.{ZONE}:14000/dir
''')
    Path('meta-data').write_text('instance-id: trames\nlocal-hostname: vps\n')
    Path('network').write_text(f'''version: 2
ethernets:
  main:
    match: {{name: "e*"}}
    addresses: [{VM}/24]
    routes: [{{to: default, via: {HOST}}}]
    nameservers: {{addresses: [1.1.1.1]}}
''')
    sh('cloud-localds', '-N', 'network', 'seed.img', 'user-data', 'meta-data')
    subprocess.Popen(['qemu-system-x86_64', '-enable-kvm', '-cpu', 'host', '-smp', '2', '-m', '3800', '-display', 'none',
                      '-drive', 'file=disk.qcow2,if=virtio', '-drive', 'file=seed.img,if=virtio,format=raw',
                      '-netdev', 'tap,id=n,ifname=trtap,script=no,downscript=no', '-device', 'virtio-net-pci,netdev=n',
                      '-serial', 'file:serial.log'])
    wait_ssh('ubuntu', 22)
    vm('cloud-init status --wait', check=False)
    print(vm('. /etc/os-release; echo "$PRETTY_NAME, ядро $(uname -r)"').strip())


OPTIONS = ['-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null', '-o', 'LogLevel=ERROR',
           '-o', 'ConnectTimeout=5', '-o', 'ServerAliveInterval=15']
LOGIN = ['ubuntu', 22]


def wait_ssh(user, port, limit=240):
    until = time.time() + limit
    while time.time() < until:
        if sh('ssh', *OPTIONS, '-i', 'key', '-o', 'BatchMode=yes', '-p', port, f'{user}@{VM}', 'true', check=False).returncode == 0:
            return
        time.sleep(3)
    sys.exit(f'Машина не отвечает по SSH: {user}, порт {port}\n' + Path('serial.log').read_text(errors='replace')[-3000:])


def vm(command, check=True, timeout=900):
    """Команда внутри машины от root."""
    done = sh('ssh', *OPTIONS, '-i', 'key', '-o', 'BatchMode=yes', '-p', LOGIN[1], f'{LOGIN[0]}@{VM}', 'sudo', '-n', 'bash', '-s',
              input=command, timeout=timeout, check=False)
    if check and done.returncode:
        raise RuntimeError(f'{command[:80]}: код {done.returncode}\n{done.stdout[-1500:]}\n{done.stderr[-1500:]}')
    return done.stdout


class Terminal:
    """Окно терминала: ждёт вопрос и отвечает, как человек."""
    def __init__(self, command, user=None, port=None, password=None):
        user, port = user or LOGIN[0], port or LOGIN[1]
        extra = ['-o', 'PreferredAuthentications=password', '-o', 'PubkeyAuthentication=no'] if password else ['-i', 'key']
        self.child = pexpect.spawn('ssh', ['-tt', *OPTIONS, *extra, '-p', str(port), f'{user}@{VM}', command],
                                   encoding='utf-8', codec_errors='replace', timeout=120, dimensions=(50, 110),
                                   env={**os.environ, 'TERM': 'xterm-256color'})
        self.child.logfile_read = sys.stdout
        if password:
            self.answer('assword:', password)

    def answer(self, question, reply, timeout=120):
        self.child.expect(re.sub(r' ', r'\\s+', question), timeout=timeout)
        time.sleep(0.4)
        self.child.sendline(reply)

    def wait(self, text, timeout=120):
        self.child.expect(re.sub(r' ', r'\\s+', text), timeout=timeout)

    def end(self, timeout=120):
        self.child.expect(pexpect.EOF, timeout=timeout)
        self.child.close()
        return self.child.exitstatus


def trames(*pairs, last='0', timeout=300):
    """Открывает меню, проходит вопросы (вопрос, ответ) и выходит."""
    window = Terminal('sudo trames')
    for question, reply in pairs:
        window.answer(question, reply, timeout)
    while last is not None:
        if window.child.expect(['Выбор: ', 'Enter – назад', pexpect.EOF], timeout=timeout) == 2:
            break
        time.sleep(0.2)
        window.child.sendline(last)
    if last is None:
        window.end(timeout)
    text = window.child.before or ''
    window.child.close()
    return text


# ── установка ─────────────────────────────────────────────────────────

def install():
    title('Ставлю Trames-server: вход по SSH')
    sh('tar', 'czf', 'src.tgz', '-C', ROOT, 'app', 'main.py', 'install.sh')
    sh('scp', *OPTIONS, '-i', 'key', 'src.tgz', f'ubuntu@{VM}:/tmp/')
    vm('mkdir /root/src && tar xzf /tmp/src.tgz -C /root/src')
    window = Terminal('sudo TRAMES_SOURCE=/root/src bash /root/src/install.sh')
    window.answer(r'Настроить защищённый вход', 'да', 600)
    window.answer(r'Новый порт SSH', str(PORT))
    window.answer(r'Имя нового пользователя', USER)
    window.answer(r'Пароль \(не короче', PASSWORD)
    window.answer(r'Пароль ещё раз', PASSWORD)
    window.wait(r'sudo trames')
    window.end()
    # Новый вход проверим паролем, а служебные команды дальше пойдут ключом.
    vm(f'''install -d -m 700 -o {USER} -g {USER} /home/{USER}/.ssh
install -m 600 -o {USER} -g {USER} /home/ubuntu/.ssh/authorized_keys /home/{USER}/.ssh/''')

    title('Второе окно: новый вход и установщик 3X-UI AUTO NGINX')
    window = Terminal('sudo trames', USER, PORT, PASSWORD)
    window.answer(r'assword[^:]*:', PASSWORD)
    vm(f'echo "{USER} ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/90-test; chmod 440 /etc/sudoers.d/90-test')
    LOGIN[:] = [USER, PORT]
    window.answer(r'Закрыть старый вход', 'да')
    window.answer(r'Имя для панели', f'cloud.{ZONE}')
    window.answer(r'Имя для REALITY', f'www.{ZONE}')
    window.answer(r'Открыть установщик', 'да')
    for question, reply in (
            (r'Select / Выбор:', '2'), (r'7\. Обновление', '1'), (r'домен панели 3X-UI:', f'cloud.{ZONE}'),
            (r'домен VLESS REALITY:', f'www.{ZONE}'), (r'безопасность VPS\?', 'y'),
            (r'Настроить дополнительные подключения\?', 'y'), (r'Настроить устаревшие', 'n'),
            (r'Настроить дополнительное подключение VLESS', 'n'), (r'дополнительное подключение AmneziaWG\?', 'y'),
            (r'совместимое с CDN\?', 'n'),
            # На проверочной машине устройство в Cloudflare не регистрируем.
            (r'Скрыть IP вашего VPS', 'n'), (r'настроить AdGuard Home\?', 'n'), (r'Создать клиента в 3X-UI', 'n')):
        window.answer(question, reply, 180)
    window.wait(r'Готово\. Теперь добавьте людей', 2400)
    window.answer(r'Выбор: ', '0')
    window.end()
    result(True, 'Установщик и Trames-server поставлены')

    closed = sh('ssh', *OPTIONS, '-i', 'key', '-o', 'BatchMode=yes', f'ubuntu@{VM}', 'true', check=False).returncode
    result(closed != 0, 'Старый порт 22 закрыт')


def reboot():
    title('Перезагрузка')
    before = vm('cat /proc/sys/kernel/random/boot_id')
    vm('systemctl reboot', check=False)
    until = time.time() + 300
    while time.time() < until:
        time.sleep(4)
        try:
            if vm('cat /proc/sys/kernel/random/boot_id', timeout=20) != before:
                break
        except (RuntimeError, subprocess.TimeoutExpired):
            continue
    else:
        sys.exit('Машина не поднялась после перезагрузки')
    vm('systemctl is-system-running --wait', check=False, timeout=300)
    time.sleep(10)
    failed = vm('systemctl --failed --no-legend --plain', check=False).strip()
    result(not failed, 'После перезагрузки все службы поднялись' + (f': {failed}' if failed else ''))


def check(text):
    title(f'trames check: {text}')
    out = vm('trames check; echo "RC=$?"', check=False)
    print(out)
    result('RC=0' in out, f'Проверка из меню: {text}')
    return out


# ── подключения снаружи ───────────────────────────────────────────────

def state():
    return json.loads(vm('cat /etc/trames/state.json'))


def people():
    """{имя: (номер в панели, номер подписки)}"""
    return {email: (number, sub) for email, number, sub in (line.split('|') for line in vm('''python3 -E -s - <<'END'
import sys
sys.path.insert(0, '/opt/trames-server')
from app import panel
for row in panel.Panel().people():
    print(row['email'], row['id'], row['subId'], sep='|')
END''').split())}


def subscription(name):
    done = sh('curl', '-s', '--cacert', 'acme.pem', '-w', '\n%{http_code}',
              f'https://cloud.{ZONE}{state()["path"]}{people()[name][1]}', check=False).stdout.rsplit('\n', 1)
    return int(done[1]), [line for line in done[0].split('\n') if line]


def fetch(proxy, limit=30):
    return sh('curl', '-s', '-m', limit, '-x', proxy, f'http://{HOST}:8088/', check=False).stdout


def client(command, proxy, name):
    """Запускает программу-клиент и открывает через неё страницу. Она должна увидеть адрес сервера."""
    log = open(f'{name}.log', 'w')
    process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
    seen = ''
    try:
        for _ in range(5):
            time.sleep(2)
            seen = fetch(proxy)
            if seen:
                break
    finally:
        process.terminate()
        process.wait()
    result(seen == VM, f'{name}: страница открыта через сервер' + ('' if seen == VM else f' – нет, ответ «{seen}»\n'
           + Path(f'{name}.log').read_text()[-1200:]))


def xray(link, name):
    parts = urlsplit(link)
    query = {key: value[0] for key, value in parse_qs(parts.query, keep_blank_values=True).items()}
    settings = {'address': parts.hostname, 'port': parts.port, 'id': parts.username, 'encryption': query['encryption']}
    if query.get('flow'):
        settings['flow'] = query['flow']
    stream = {'network': query['type'], 'security': query['security']}
    if query['security'] == 'reality':
        stream['realitySettings'] = {'serverName': query['sni'], 'fingerprint': query['fp'], 'publicKey': query['pbk'],
                                     'shortId': query['sid'], 'spiderX': query.get('spx', '')}
    else:
        stream['tlsSettings'] = {'serverName': query.get('sni') or parts.hostname, 'fingerprint': query['fp'],
                                 'certificates': [{'usage': 'verify', 'certificateFile': str(WORK / 'acme.pem')}]}
    if query['type'] == 'xhttp':
        stream['xhttpSettings'] = {'path': query['path'], 'host': parts.hostname, 'mode': query['mode']}
    Path('xray.json').write_text(json.dumps({
        'log': {'loglevel': 'info'}, 'inbounds': [{'listen': '127.0.0.1', 'port': 20800, 'protocol': 'socks', 'settings': {}}],
        'outbounds': [{'protocol': 'vless', 'settings': settings, 'streamSettings': stream}]}))
    client([BIN / 'xray', 'run', '-c', 'xray.json'], 'socks5h://127.0.0.1:20800', name)


def amnezia(line, person):
    """Подключается ключом vpn:// из подписки: тот же AmneziaWG, что в телефоне."""
    data = line[6:] + '=' * (-len(line[6:]) % 4)
    body = json.loads(base64.urlsafe_b64decode(data))
    conf = json.loads(body['containers'][0]['awg']['last_config'])['config']
    settings, address, mtu = [], '', '1280'
    for row in conf.splitlines():
        key, _, value = (part.strip() for part in row.partition('='))
        if row.startswith('#') or not value:
            continue
        key = re.sub(r'(?<=[a-z])(?=[A-Z])', '_', key).lower()
        if key == 'address':
            address = next(ip.split('/')[0] for ip in value.split(', ') if '.' in ip)
        elif key == 'mtu':
            mtu = value
        elif key == 'allowed_ips':
            settings += [f'allowed_ip={ip.strip()}' for ip in value.split(',')]
        elif key != 'dns':
            if key.endswith('_key'):
                value = base64.b64decode(value).hex()
            elif key == 'endpoint':
                value = f'{VM}:{value.rpartition(":")[2]}'
            value = {'on': 'true', 'off': 'false'}.get(value, value)
            key = {'persistent_keepalive': 'persistent_keepalive_interval'}.get(key, key)
            settings.append(f'{key}={value}')
    # Раздел собеседника начинается с его ключа.
    done = sh(BIN / 'awg_probe', address, mtu, f'http://{HOST}:8088/', input='\n'.join(settings) + '\n', check=False)
    result(done.stdout == VM, f'AmneziaWG ({person}): страница открыта через сервер'
           + ('' if done.stdout == VM else f' – нет\n{conf}\n{done.stdout}{done.stderr[-1500:]}'))


def connections(name, tunnels=True):
    title(f'Подключаюсь снаружи как {name}')
    code, lines = subscription(name)
    names = [unquote(line.split('#')[-1]) if '#' in line else line[:10] for line in lines]
    result(code == 200 and lines, f'Подписка: {len(lines)} подключений: {", ".join(names)}')
    for line in lines:
        label = unquote(line.split('#')[-1])
        if line.startswith('vless://'):
            xray(line, label)
        elif line.startswith('vpn://'):
            amnezia(line, name)
        elif line.startswith('hysteria2://'):
            Path('hy.yaml').write_text(json.dumps({
                'server': line.split('#')[0], 'tls': {'ca': str(WORK / 'acme.pem')}, 'socks5': {'listen': '127.0.0.1:20801'}}))
            client([BIN / 'hysteria', 'client', '-c', 'hy.yaml', '--disable-update-check'], 'socks5h://127.0.0.1:20801', label)
    if tunnels:
        data = state()
        person = data['people'][people()[name][0]]
        for tag, letter in (('dnstt', 't'), ('vaydns', 'v')):
            for password, good in ((person['dns'], True), ('nope', False)):
                done = sh(sys.executable, ROOT / 'tests/tunnel_probe.py', tag, VM, f'{letter}.{ZONE}',
                          data['addons'][tag]['public_key'], name, password, HOST, '8088', '/', check=False, timeout=120)
                opened = '200' in done.stdout
                result(opened == good, f'{tag}: ' + ('страница открыта' if good else 'с неверным паролем не пускает')
                       + ('' if opened == good else f' – нет\n{done.stdout[-500:]}{done.stderr[-500:]}'))


# ── ход проверки ──────────────────────────────────────────────────────

def addon(number, *answers):
    trames((r'Выбор: ', '3'), (r'Выбор: ', number), (r'Установить ', 'да'), *answers, timeout=400)


def scenario():
    install()
    title('Люди')
    for name in ('anna', 'boris'):
        trames((r'Выбор: ', '1'), (r'Выбор: ', '+'), (r'Имя латиницей', name), (r'Срок в днях', '0'), (r'Лимит трафика', '0'))
    check('после установки')
    connections('anna', tunnels=False)
    reboot()

    title('Дополнения')
    ready = (r'Записи созданы, проверить', 'да')
    for number in ('3', '4', '5'):
        addon(number, (r'Имя для ', ''), (r'Имя сервера DNS', ''), ready)
    addon('6', (r'Имя для Telegram', ''), (r'Запись создана, проверить', 'да'))
    check('с дополнениями')
    addon('7', (r'Продолжить\?', 'да'), (r'Имя для Cloudflare', ''), (r'Готово, проверить', 'да'), (r'облако потом\?', 'да'))
    result(set(state()['addons']) == {'awg', 'dnstt', 'vaydns', 'slipstream', 'telegram', 'cdn'}, 'Поставлены все дополнения')
    connections('anna')
    print(vm('ufw status; ss -tulnp | grep -v 127.0.0 | cut -c1-150; free -m; df -h / | tail -1'))

    # Без Cloudflare перед ним вход по-честному считается неисправным, поэтому убираем его до проверки.
    trames((r'Выбор: ', '3'), (r'Выбор: ', '7'), (r'Выбор: ', '2'), (r'Удалить Вход', 'да'))
    result('cdn' not in state()['addons'], 'Вход через Cloudflare удалён')
    reboot()
    check('после перезагрузки')

    title('Копия и восстановление')
    copy = vm('trames backup >/dev/null; ls -t /var/backups/trames/* | head -1').strip()
    before = subscription('anna')
    vm('trames repair')
    result(subscription('anna') == before, 'Починка не меняет подписку')
    vm(f'trames restore {copy}')
    result(subscription('anna') == before, 'Восстановление возвращает ту же подписку')
    connections('boris')

    title('Обновление поверх установленной')
    before = subscription('anna')
    vm('TRAMES_SOURCE=/root/src bash /root/src/install.sh --no-start && trames repair')
    result(subscription('anna') == before, 'После обновления подписка та же')

    title('Продление сертификатов')
    out = vm('certbot renew --force-renewal 2>&1; echo "RC=$?"', check=False)
    result('RC=0' in out, 'Сертификаты продлеваются' + ('' if 'RC=0' in out else '\n' + out[-1500:]))
    check('после продления')

    title('Удаление')
    trames((r'Выбор: ', '5'), (r'Выбор: ', '6'), (r'Удалить Trames-server\?', 'да'), (r'Введите УДАЛИТЬ', 'УДАЛИТЬ'), last=None)
    left = vm('ls -d /etc/trames /var/lib/trames /opt/trames* /usr/local/bin/trames /etc/systemd/system/trames* '
              '/etc/nginx/*/*trames* /etc/nginx/snippets/*/*trames* 2>/dev/null', check=False).split()
    result(not left, f'После удаления ничего не осталось{": " + ", ".join(left) if left else ""}')
    alive = vm('nginx -t 2>&1; systemctl is-active nginx x-ui', check=False)
    result(alive.count('\nactive') == 2, 'Панель и сайты работают дальше')
    print(vm('ufw status', check=False))


def main():
    image = Path(sys.argv[1]).resolve()
    surroundings()
    boot(image)
    try:
        scenario()
    except Exception as error:  # показываем состояние машины при любой неудаче
        print(f'\n{type(error).__name__}: {str(error)[:300]}', flush=True)
        FAILED.append(f'Остановилось: {type(error).__name__}')
        LOGS = ('systemctl --failed --no-pager; journalctl -p warning -b --no-pager | tail -60; '
                'grep -v "^$" /var/log/letsencrypt/letsencrypt.log | tail -60 | cut -c1-600')
        try:
            print(vm(LOGS, check=False))
        except Exception as second:
            print(second)
        print(Path('pebble.log').read_text()[-1500:])
    title('Итог')
    print('\n'.join(f'✗ {text.splitlines()[0]}' for text in FAILED) or 'Всё прошло')
    sys.stdout.flush()
    os.system('pkill qemu-system; pkill pebble')
    os._exit(1 if FAILED else 0)


if __name__ == '__main__':
    main()
