"""Проверка: что работает, что нет и как исправить."""
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import socket
import ssl

from . import addons, cdn, dnsq, panel, site, system, telegram, xdrive
from .system import run
from .ui import Fail, bad, bold, info, ok, say, step, warn


def certificate(domain):
    """Сколько дней ещё действует сертификат, который видят клиенты."""
    with socket.create_connection(('127.0.0.1', 443), 5) as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname=domain) as link:
            until = link.getpeercert()['notAfter']
    end = datetime.strptime(until, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
    return (end - datetime.now(timezone.utc)).days


def listeners():
    """{(tcp|udp, порт)} – что слушает не только сам сервер."""
    found = set()
    for line in run('ss', '-H', '-tuln', check=False).stdout.splitlines():
        parts = line.split()
        address, _, port = parts[4].rpartition(':')
        address = address.strip('[]').split('%')[0]
        if port.isdigit() and not address.startswith('127.') and address != '::1':
            found.add((parts[0], int(port)))
    return found


def full(state, address):
    problems = 0

    def result(good, text, fix=''):
        nonlocal problems
        if good:
            ok(text)
        else:
            problems += 1
            bad(text + (f'. {fix}' if fix else ''))

    step('Службы')
    names = {'nginx': 'Сайты и вход на 443', 'x-ui': 'Панель и Xray', 'trames-sub': 'Подписка Trames',
             'trames-sync.timer': 'Сверка людей раз в минуту'}
    on = [tag for tag, item in state['addons'].items() if item.get('on')]
    names |= {f'trames-{tag}': addons.TITLES[tag] for tag in on if tag in addons.DNS}
    if any(tag in addons.DNS for tag in on):
        names['trames-dns'] = 'Распределитель порта 53'
    if telegram.TAG in on:
        names[telegram.UNIT] = telegram.TITLE
    for unit, title in names.items():
        result(system.active(unit), title, f'Служба {unit} не работает: пункт «Починить»')

    step('Панель и подписка')
    api = None
    try:
        api = panel.Panel()
        people = api.people()
        ok(f'Панель отвечает, людей: {len(people)}')
        data = json.loads((system.VAR / 'pub.json').read_text())
        sample = next((key for key, item in data['people'].items() if item['on']), None)
        if sample:
            code, _, body = panel.local_get(api.domain, 443, state['path'] + sample)
            count = len(body.decode('utf-8', 'replace').split())
            result(code == 200 and count, f'Подписка открывается, подключений в ней: {count}',
                   f'Подписка ответила кодом {code}: пункт «Починить»')
        else:
            info('Людей пока нет, подписку проверить не на ком')
    except (Fail, OSError, ValueError, KeyError) as error:
        result(False, str(error))

    step('Сертификаты и домены')
    for name in panel.managed()['domains'].values():
        if not name:
            continue
        found = dnsq.addresses(name)
        if found is None:
            warn(f'{name}: DNS не ответил')
        else:
            result(address in found, f'{name} → {", ".join(found) or "нет записи"}', f'нужен адрес {address}')
    try:
        days = certificate(panel.managed()['domains']['panel'])
        result(days > 14, f'Сертификат действует ещё {days} дн.', 'Продление не сработало: sudo certbot renew')
    except (OSError, ValueError) as error:
        result(False, f'Сертификат не проверен: {error}')
    for tag in on:
        if tag in addons.DNS:
            item = state['addons'][tag]
            wrong = addons.records_ready(item['domain'], state['ns'], address)
            result(not wrong, f'{addons.TITLES[tag]}: записи {item["domain"]} верны' if not wrong
                   else f'{addons.TITLES[tag]}: ' + '; '.join(wrong))

    if telegram.TAG in state['addons']:
        name = state['addons'][telegram.TAG]['domain']
        found = dnsq.addresses(name)
        result(found is None or address in found, f'{name}: ' + ('DNS не ответил' if found is None
               else f'{dnsq.points(found)}'), f'нужен адрес {address}')
        result(site.site_opens(name), f'Сайт {name} открывается', 'Пункт «Починить»')
        try:
            days = certificate(name)
            result(days > 14, f'Сертификат {name} действует ещё {days} дн.', 'sudo certbot renew')
        except (OSError, ValueError) as error:
            result(False, f'Сертификат {name} не проверен: {error}')

    if cdn.TAG in on:
        problem = cdn.trouble(state['addons'][cdn.TAG])
        result(not problem, f'{cdn.TITLE}: работает' if not problem else f'{cdn.TITLE}: {problem}')
    if xdrive.TAG in on:
        item = state['addons'][xdrive.TAG]
        try:
            problem = xdrive.trouble(item)
        except Fail as error:
            problem = str(error)
        result(not problem, f'XDRIVE: {item["store"]} ' + ('пишет и читает' if not problem else f'– {problem}'))

    step('Порты')
    ssh_port = (state.get('ssh') or {}).get('port')
    known = {('tcp', 80): 'сертификаты', ('tcp', 443): 'VPN и сайты', ('udp', 443): 'Hysteria 2',
             ('tcp', 853): 'DNS-over-TLS из AdGuard Home'}
    if ssh_port:
        known['tcp', ssh_port] = 'SSH'
    else:
        known['tcp', 22] = 'SSH'
    if 'awg' in on:
        known['udp', state['addons']['awg']['port']] = 'AmneziaWG'
    if any(tag in addons.DNS for tag in on):
        known |= {('udp', 53): 'DNS-туннели', ('tcp', 53): 'DNS-туннели'}
    if run('ufw', 'status', check=False).stdout.startswith('Status: active'):
        ok('Файрвол включён')
        for rule in sorted(open_ports()):
            text = f'{rule[1]}/{rule[0].upper()}'
            if rule in known:
                info(f'  открыт {text} – {known[rule]}')
            else:
                warn(f'открыт {text} – не наш. Если не знаете, что это, закройте: ufw delete allow {rule[1]}/{rule[0]}')
    else:
        result(False, 'Файрвол выключен', 'Включить: sudo ufw enable (порт SSH должен быть разрешён)')
        for rule in sorted(listeners() - set(known)):
            warn(f'снаружи виден порт {rule[1]}/{rule[0].upper()}')

    step('Сервер')
    free = system.disk_free_gb()
    result(free >= 1.5, f'Свободно на диске: {free:.1f} ГБ', 'Мало: удалите старые копии в /var/backups')
    if Path('/var/run/reboot-required').exists():
        warn('Обновления ждут перезагрузки: sudo reboot')
    if (state.get('ssh') or {}).get('stage') == 'wait':
        warn('Старый вход по SSH ещё открыт: зайдите через новый порт и запустите trames')
    say()
    if problems:
        say('  ' + bold(f'Найдено проблем: {problems}'))
    else:
        ok(bold('Всё в порядке'))
    info('Доступность снаружи сервер сам не видит: проверьте подключения с телефона.')
    return problems


def open_ports():
    """Порты, разрешённые в ufw для всех."""
    found = set()
    for line in run('ufw', 'status', check=False).stdout.splitlines():
        match = re.match(r'^(\d+)(?:/(tcp|udp))?\s+ALLOW\s+Anywhere\s*$', line)
        if match:
            found |= {(kind, int(match[1])) for kind in ([match[2]] if match[2] else ['tcp', 'udp'])}
    return found
