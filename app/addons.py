"""Дополнения: ставятся, выключаются и удаляются по одному, основу не трогают."""
import copy
import json
import os
from pathlib import Path
import re
import shutil
import time

from . import dnsq, system
from .system import BIN, ETC, run
from .ui import Fail, ask, info, ok, step, warn, yes

SLIPGATE = 'https://github.com/anonvector/slipgate/releases/download/v1.6.8/'
FILES = {
    ('slipgate', 'amd64'): 'fa92109a566b62d31e1af17984281abc6b30e16af42d06fef472e9badf936fc5',
    ('slipgate', 'arm64'): 'c856bdd2f0aeb700de237f2d4b6e06a5d3e8ecb49f988ec758d951128c39e42c',
    ('dnstt-server', 'amd64'): 'c5e627b03e1e79329450833adcd52cf907d8102fd9d2498a2ffbdee1d69ff02f',
    ('dnstt-server', 'arm64'): '29bbfca9f306754c98203307c69ef304f74035f68fa70fd12fc51d4ed7339474',
    ('vaydns-server', 'amd64'): '9a6efbd0764ea1f9da199b1b16eb6f536c2a53700d4d5255bd8ea20203737b7e',
    ('vaydns-server', 'arm64'): 'ed96fc18d71bb14933d4847770d4e4bf1fe6c9d7eefcfff72aa8875040bbb7db',
    ('slipstream-server', 'amd64'): 'd0254a986e7841cc1555fec459db6df562dd24c1186af6656c20a4a90d9e11ef',
    ('slipstream-server', 'arm64'): '2f9effd90f8bd73e07ac100ad0362573d91476731fe8223909da454272e15bb3',
}
DNS = {
    'dnstt': dict(title='DNSTT + NoizDNS', binary='dnstt-server', letter='t', transport='dnstt'),
    'vaydns': dict(title='VayDNS', binary='vaydns-server', letter='v', transport='vaydns'),
    'slipstream': dict(title='Slipstream', binary='slipstream-server', letter='s', transport='slipstream'),
}
TITLES = {'awg': 'AmneziaWG', 'ipv6': 'Выход в IPv6 через WARP', **{k: v['title'] for k, v in DNS.items()}}
KEYS = ETC / 'keys'
ROUTER_DIR = Path('/etc/slipgate')
ROUTER = 'trames-dns.service'
MTU = 1232
WARP_TAG, V6_COMMENT = 'warp-masque', 'TRAMES - IPv6'
HARDEN = '''NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
'''


def fetch(name):
    arch = system.arch()
    system.download(f'{SLIPGATE}{name}-linux-{arch}', BIN / name, FILES[name, arch])


# ── AmneziaWG ─────────────────────────────────────────────────────────

def awg_find(api):
    rows = [row for row in api.inbounds() if row['protocol'] == 'amneziawg']
    return rows[0] if rows else None


def awg_install(state, api):
    row = awg_find(api)
    created = None
    if row is None:
        if system.port_taken(8443, 'udp'):
            raise Fail('Порт 8443 UDP занят другой программой')
        # Пустые settings: ключи и параметры версии 3.1 создаёт сама панель.
        created = api.add_inbound(listen='0.0.0.0', port=8443, protocol='amneziawg', remark='AmneziaWG',
                                  tag='inbound-8443-udp', shareAddrStrategy='custom', shareAddr=api.domain,
                                  settings={})
        row = api.inbound(created)
    try:
        system.ufw_open(state, f'{row["port"]}/udp')
        api.enable_inbound(row['id'], True)
    except Fail:
        if created:
            api.delete_inbound(created)
        raise
    state['addons']['awg'] = {'on': True, 'inbound': row['id'], 'port': row['port'],
                              'ours': bool(created) or state['addons'].get('awg', {}).get('ours', False)}


def awg_switch(state, api, on):
    item = state['addons']['awg']
    api.enable_inbound(item['inbound'], on)
    if on:
        system.ufw_open(state, f'{item["port"]}/udp')
    else:
        system.ufw_close(state, f'{item["port"]}/udp')


def awg_remove(state, api):
    item = state['addons']['awg']
    if item.get('ours'):
        api.delete_inbound(item['inbound'])
    else:
        # Подключение создал установщик: удалить его нельзя, иначе сломается обновление.
        api.enable_inbound(item['inbound'], False)
        info('Подключение создано установщиком, поэтому оно выключено, а не удалено')
    system.ufw_close(state, f'{item["port"]}/udp')


# ── IPv6 через WARP ───────────────────────────────────────────────────

def v6_without(template):
    result = copy.deepcopy(template)
    rules = result['routing']['rules']
    result['routing']['rules'] = [rule for rule in rules if rule.get('comment') != V6_COMMENT]
    return result


def v6_with(template):
    """IPv6-адреса идут в WARP. Правило последнее: запреты и правила РФ остаются главнее."""
    result = v6_without(template)
    result['routing']['rules'].append({'type': 'field', 'ip': ['::/0'], 'outboundTag': WARP_TAG,
                                       'comment': V6_COMMENT, 'enabled': True})
    return result


def warp_outbound(api):
    """Регистрирует бесплатное устройство WARP через панель и проверяет, что оно работает."""
    info('Регистрирую WARP, это до минуты')
    reg = json.loads(api.call('panel/api/xray/warp/regMasque', method='POST'))
    if not all(reg.get(key) for key in ('privateKey', 'publicKey', 'endpoint', 'address')):
        raise Fail('Cloudflare не выдал настройки WARP, попробуйте позже')
    outbound = {
        'tag': WARP_TAG, 'protocol': 'masque', 'settings': {'address': reg['endpoint'], 'port': 443},
        'streamSettings': {
            'network': 'masque', 'security': 'tls',
            'tlsSettings': {'serverName': 'consumer-masque.cloudflareclient.com', 'alpn': ['h3']},
            'masqueSettings': {'warp': {key: reg[key] for key in ('privateKey', 'publicKey', 'address')}}}}
    probe = api.call('panel/api/xray/testOutbound', {'outbound': json.dumps(outbound), 'mode': 'real'}, form=True)
    if not (isinstance(probe, dict) and probe.get('success')):
        raise Fail('WARP зарегистрирован, но соединение через него не прошло. Настройки не изменены')
    return outbound


def v6_install(state, api):
    original = api.template()
    template, added = original['xraySetting'], False
    if not any(out.get('tag') == WARP_TAG for out in template['outbounds']):
        template = copy.deepcopy(template)
        template['outbounds'].append(warp_outbound(api))
        added = True
    api.save_template(original, v6_with(template))
    try:
        result = api.call('panel/api/xray/routeTest', {'network': 'tcp', 'port': 443, 'ip': '2606:4700:4700::1111'},
                          form=True)
        plain = api.call('panel/api/xray/routeTest', {'network': 'tcp', 'port': 443, 'ip': '1.1.1.1'}, form=True)
        if (result or {}).get('outboundTag') != WARP_TAG or (plain or {}).get('outboundTag') == WARP_TAG:
            raise Fail('Xray не применил правило IPv6')
    except Fail:
        api.save_template(original, original['xraySetting'])
        raise
    state['addons']['ipv6'] = {'on': True, 'ours': added or state['addons'].get('ipv6', {}).get('ours', False)}


def v6_switch(state, api, on):
    original = api.template()
    if on and not any(out.get('tag') == WARP_TAG for out in original['xraySetting']['outbounds']):
        raise Fail('WARP удалён в панели. Удалите дополнение и установите снова')
    api.save_template(original, (v6_with if on else v6_without)(original['xraySetting']))


def v6_remove(state, api):
    original = api.template()
    template = v6_without(original['xraySetting'])
    routed = any(rule.get('outboundTag') == WARP_TAG for rule in template['routing']['rules'])
    if state['addons']['ipv6'].get('ours') and not routed:
        template['outbounds'] = [out for out in template['outbounds'] if out.get('tag') != WARP_TAG]
    api.save_template(original, template)


# ── DNS-туннели ───────────────────────────────────────────────────────

def backend(state, api):
    """Общий вход туннелей: SOCKS5 внутри Xray.

    Логин у каждого свой, трафик считается человеку, действуют правила панели:
    запрет внутренних адресов, WARP, IPv6, а позже и каскад."""
    item = state.get('dns_backend')
    if item and api.inbound(item['inbound']):
        return item
    port = system.free_port()
    iid = api.add_inbound(listen='127.0.0.1', port=port, protocol='mixed', remark='Trames DNS', tag='trames-dns',
                          settings={'auth': 'password', 'udp': False, 'ip': '127.0.0.1',
                                    'accounts': [{'user': 'nobody', 'pass': os.urandom(16).hex()}]})
    state['dns_backend'] = {'inbound': iid, 'port': port}
    return state['dns_backend']


def dns_units(state):
    """Приводит службы туннелей и распределитель порта 53 к состоянию."""
    on = {tag: item for tag, item in state['addons'].items() if tag in DNS and item.get('on')}
    for tag, spec in DNS.items():
        name = f'trames-{tag}.service'
        if tag not in on:
            system.service_drop(name)
            continue
        item, upstream = on[tag], f'127.0.0.1:{state["dns_backend"]["port"]}'
        listen = f'127.0.0.1:{item["port"]}'
        if tag == 'dnstt':
            command = f'-privkey-file {KEYS}/dnstt.key -mtu {MTU} {item["domain"]} {listen} {upstream}'
        elif tag == 'slipstream':
            command = (f'--dns-listen-host 127.0.0.1 --dns-listen-port {item["port"]} --cert {KEYS}/slipstream.pub '
                       f'--key {KEYS}/slipstream.key --domain {item["domain"]} --target-address {upstream}')
        else:
            command = (f'-udp {listen} -privkey-file {KEYS}/vaydns.key -mtu {MTU} -domain {item["domain"]} '
                       f'-upstream {upstream} -log-level warning')
        system.service(name, f'''[Unit]
Description=Trames: {spec['title']}
After=network-online.target
Wants=network-online.target

[Service]
User=trames-dns
Group=trames-dns
ExecStart={BIN}/{spec['binary']} {command}
Restart=always
RestartSec=3
{HARDEN}MemoryMax=512M

[Install]
WantedBy=multi-user.target
''')
    if not on:
        system.service_drop(ROUTER)
        for rule in ('53/udp', '53/tcp'):
            system.ufw_close(state, rule)
        return
    address = system.local_ip()
    config = {'listen': {'address': f'{address}:53'}, 'backends': [], 'route': {'mode': 'multi'}, 'tunnels': [
        {'tag': tag, 'transport': DNS[tag]['transport'], 'backend': 'socks', 'domain': item['domain'],
         'port': item['port'], 'enabled': True,
         DNS[tag]['transport']: {'cert': f'{KEYS}/{tag}.pub', 'key': f'{KEYS}/{tag}.key'} if tag == 'slipstream'
         else {'mtu': MTU, 'public_key': item['public_key']}} for tag, item in on.items()]}
    ROUTER_DIR.mkdir(mode=0o755, exist_ok=True)
    target, text = ROUTER_DIR / 'config.json', json.dumps(config, indent=1) + '\n'
    fresh = not target.exists() or target.read_text() != text
    if fresh:
        system.write(target, text)
    system.service(ROUTER, f'''[Unit]
Description=Trames: DNS port router
After=network-online.target
Wants=network-online.target

[Service]
User=trames-dns
Group=trames-dns
ExecStart={BIN}/slipgate dnsrouter serve
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
Restart=always
RestartSec=3
{HARDEN}MemoryMax=256M

[Install]
WantedBy=multi-user.target
''')
    if fresh:
        run('systemctl', 'restart', ROUTER)
    for rule in ('53/udp', '53/tcp'):
        system.ufw_open(state, rule)


def hostname(value):
    value = value.strip().strip('.').lower()
    label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    if not re.fullmatch(rf'(?:{label}\.)+{label}', value) or len(value) > 100:
        raise ValueError('Имя должно быть вида t.example.com')
    return value


def base_domain(name):
    parts = name.split('.')
    return '.'.join(parts[1:]) if len(parts) > 2 else name


def show_records(zone, ns, address):
    parent = base_domain(zone)
    info('Создайте в DNS две записи (в Cloudflare облако должно быть серым):')
    info(f'    A    {ns}  →  {address}')
    info(f'    NS   {zone}  →  {ns}')
    info(f'Обе записи создаются в домене {parent}. Обновление обычно занимает несколько минут.')


def records_ready(zone, ns, address):
    """Список того, что в DNS ещё не так."""
    problems = []
    found = dnsq.addresses(ns)
    if found is None:
        problems.append('не удалось спросить DNS, проверьте сеть сервера')
    elif address not in found:
        problems.append(f'{ns} {dnsq.points(found)}, а нужно {address}')
    owners = dnsq.delegation(zone)
    if owners is None:
        problems.append(f'не удалось узнать запись NS для {zone}')
    elif ns not in owners:
        problems.append(f'запись NS {zone} {dnsq.points(owners)}, а нужно {ns}')
    return problems


def dns_install(tag):
    def install(state, api):
        spec = DNS[tag]
        system.need_disk(0.7)
        if ROUTER_DIR.exists() and not state.get('dns_backend') and (ROUTER_DIR / 'config.json').exists():
            raise Fail(f'На сервере уже есть SlipGate ({ROUTER_DIR}). Вместе с ним DNS-туннели не поставить')
        if not system.active(ROUTER) and (system.port_taken(53, 'udp', system.local_ip()) or
                                          system.port_taken(53, 'tcp', system.local_ip())):
            raise Fail('Порт 53 занят другой программой')
        parent = base_domain(api.domain)
        old = state['addons'].get(tag, {})
        zone = ask(f'Имя для {spec["title"]}', old.get('domain') or f'{spec["letter"]}.{parent}', hostname)
        if zone in (api.domain, *(i.get('domain') for t, i in state['addons'].items() if t != tag)):
            raise Fail('Это имя уже занято')
        state['ns'] = ask('Имя сервера DNS', state.get('ns') or f'ns.{base_domain(zone)}', hostname)
        address = system.public_ip()
        show_records(zone, state['ns'], address)
        while True:
            if not yes('Записи созданы, проверить?'):
                raise Fail('Установка отменена, ничего не изменено')
            problems = records_ready(zone, state['ns'], address)
            if not problems:
                ok('Записи DNS верны')
                break
            for text in problems:
                warn(text)
            if yes('Всё равно установить? Туннель заработает, когда записи обновятся', False):
                break

        step(f'Ставлю {spec["title"]}')
        fetch('slipgate')
        fetch(spec['binary'])
        system.system_user('trames-dns')
        KEYS.mkdir(mode=0o755, exist_ok=True)
        key, pub = KEYS / f'{tag}.key', KEYS / f'{tag}.pub'
        if not key.exists():
            if tag == 'slipstream':  # здесь вместо пары ключей свой сертификат
                run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                    '-days', '3650', '-subj', f'/CN={zone}', '-keyout', key, '-out', pub)
            else:
                run(BIN / spec['binary'], '-gen-key', '-privkey-file', key, '-pubkey-file', pub)
        shutil.chown(key, 'trames-dns', 'trames-dns')
        key.chmod(0o400)
        had_backend = 'dns_backend' in state
        backend(state, api)
        port = old.get('port') or system.free_port(5310)
        state['addons'][tag] = {'on': True, 'domain': zone, 'port': port,
                                'public_key': '' if tag == 'slipstream' else pub.read_text().strip()}
        try:
            dns_units(state)
            alive(tag)
        except Fail:
            if old:
                state['addons'][tag] = old
            else:
                del state['addons'][tag]
            dns_units(state)
            if not had_backend:
                backend_drop(state, api)
            raise
    return install


def alive(tag):
    """Службы не упали через пару секунд после запуска."""
    time.sleep(2)
    for name in (f'trames-{tag}.service', ROUTER):
        if not system.active(name):
            log = run('journalctl', '-u', name, '-n', '3', '--no-pager', '-o', 'cat', check=False).stdout.strip()
            raise Fail(f'Служба {name} не запустилась: {log[-300:]}')


def backend_drop(state, api):
    item = state.pop('dns_backend', None)
    if item and api.inbound(item['inbound']):
        api.delete_inbound(item['inbound'])


def dns_switch(tag):
    def switch(state, api, on):
        if on:
            backend(state, api)
        state['addons'][tag]['on'] = on
        dns_units(state)
        if on:
            alive(tag)
    return switch


def dns_remove(tag):
    def remove(state, api):
        state['addons'][tag]['on'] = False
        dns_units(state)
        if not any(t in DNS and t != tag for t in state['addons']):
            backend_drop(state, api)
            shutil.rmtree(ROUTER_DIR, ignore_errors=True)
            (BIN / 'slipgate').unlink(missing_ok=True)
        for path in (KEYS / f'{tag}.key', KEYS / f'{tag}.pub', BIN / DNS[tag]['binary']):
            path.unlink(missing_ok=True)
    return remove


ACTIONS = {
    'awg': (awg_install, awg_switch, awg_remove),
    'ipv6': (v6_install, v6_switch, v6_remove),
    **{tag: (dns_install(tag), dns_switch(tag), dns_remove(tag)) for tag in DNS},
}


def install(tag, state, api):
    ACTIONS[tag][0](state, api)


def switch(tag, state, api, on):
    ACTIONS[tag][1](state, api, on)
    state['addons'][tag]['on'] = on


def remove(tag, state, api):
    ACTIONS[tag][2](state, api)
    state['addons'].pop(tag, None)


def repair(state, api):
    """После обновления, восстановления или смены домена возвращает всё, что включено."""
    if any(tag in DNS for tag in state['addons']):
        fetch('slipgate')
        system.system_user('trames-dns')
        for tag in DNS:
            if tag in state['addons']:
                fetch(DNS[tag]['binary'])
                shutil.chown(KEYS / f'{tag}.key', 'trames-dns', 'trames-dns')
        backend(state, api)
        dns_units(state)
    awg = state['addons'].get('awg')
    if awg:
        row = api.inbound(awg['inbound'])
        if row is None:
            row = awg_find(api)
            if row is None and awg['on']:
                awg_install(state, api)
            elif row is not None:
                awg.update(inbound=row['id'], port=row['port'])
        if awg['on']:
            system.ufw_open(state, f'{awg["port"]}/udp')
    v6 = state['addons'].get('ipv6')
    if v6 and v6['on']:
        rules = api.template()['xraySetting']['routing']['rules']
        if not any(rule.get('comment') == V6_COMMENT for rule in rules):
            v6_install(state, api)
