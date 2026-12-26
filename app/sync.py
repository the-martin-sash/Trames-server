"""Раз в минуту сверяет людей в панели с DNS-туннелями, AmneziaWG и подпиской."""
import json
import secrets
import time

from . import addons, cdn, links, panel, system, telegram, xdrive

EVERY = '''[Unit]
Description=Trames: sync people

[Timer]
OnBootSec=45
OnUnitInactiveSec=60
AccuracySec=5

[Install]
WantedBy=timers.target
'''
JOB = f'''[Unit]
Description=Trames: sync people
After=x-ui.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -E -s {system.APP}/main.py sync
TimeoutStartSec=120
'''
RESOLVERS = ['8.8.8.8', '1.1.1.1', '9.9.9.9']


def works(row, now=None):
    """Можно ли человеку пользоваться сервером: включён, срок и трафик не вышли."""
    now = now or time.time() * 1000
    traffic = row.get('traffic') or {}
    used = (traffic.get('up') or 0) + (traffic.get('down') or 0)
    if not row['enable'] or traffic.get('enable') is False:
        return False
    if row.get('expiryTime', 0) > 0 and row['expiryTime'] <= now:
        return False
    return not (row.get('totalGB', 0) > 0 and used >= row['totalGB'])


def tunnels(state):
    return {tag: item for tag, item in state['addons'].items() if tag in addons.DNS and item.get('on')}


def dns_lines(state, email, password):
    result = []
    for tag, item in tunnels(state).items():
        for mode in ('dnstt', 'noizdns') if tag == 'dnstt' else (tag,):
            result.append(links.dns_link(mode, f'{state["title"]} · {links.TITLES[mode]}', item['domain'],
                                         item['public_key'], email, password,
                                         state.get('resolvers') or RESOLVERS))
    return result


def drive_lines(state, row):
    item = state['addons'].get(xdrive.TAG)
    if not (item and item['on'] and xdrive.given(state, row)):
        return []
    return [xdrive.link(item, row['uuid'], f'{state["title"]} · XDRIVE')]


def sync(state, api, save=True):
    """Приводит сервер в соответствие с панелью. Возвращает True, если что-то поменялось."""
    before = json.dumps(state, sort_keys=True)
    changed = False
    inbounds = {row['id']: row for row in api.inbounds()}
    people = api.people()

    for tag in ('awg', cdn.TAG):  # эти подключения есть у всех
        item = state['addons'].get(tag)
        if item and item.get('on') and item['inbound'] in inbounds:
            for row in people:
                if item['inbound'] not in (row.get('inboundIds') or []):
                    api.attach(row['email'], item['inbound'])
                    changed = True

    # Личные пароли DNS-туннелей и Telegram: по номеру записи, чтобы новый человек не получил старый пароль.
    known = {str(row['id']) for row in people}
    state['people'] = {key: value for key, value in state['people'].items() if key in known}
    for key in known:
        person = state['people'].setdefault(key, {})
        person.setdefault('dns', secrets.token_hex(8))
        person.setdefault('tg', secrets.token_hex(16))

    backend = state.get('dns_backend')
    wanted = [{'user': row['email'], 'pass': state['people'][str(row['id'])]['dns']} for row in people if works(row)]
    if backend and backend['inbound'] in inbounds:
        row = inbounds[backend['inbound']]
        # Без единого логина Xray мог бы пускать всех, поэтому список никогда не пустой.
        accounts = wanted or [{'user': 'nobody', 'pass': secrets.token_hex(16)}]
        current = row['settings'].get('accounts') or []
        if [a for a in current if a['user'] != 'nobody'] != wanted or not current:
            api.update_inbound(row, settings=row['settings'] | {'auth': 'password', 'accounts': accounts})
            changed = True

    if telegram.write_people(state, [(row['id'], state['people'][str(row['id'])]['tg'], works(row))
                                     for row in sorted(people, key=lambda row: row['id'])]):
        changed = True

    conf = panel.settings()
    sids = {}
    for row in inbounds.values():
        reality = (row.get('streamSettings') or {}).get('realitySettings') or {}
        if reality.get('shortIds'):
            sids[(reality.get('settings') or {}).get('publicKey', '')] = sorted(filter(None, reality['shortIds']))
    public = {
        'title': state['title'], 'path': state['path'], 'sids': sids,
        'source': {'domain': api.domain, 'port': int(conf['subPort']), 'path': conf['subPath']},
        'people': {row['subId']: {'on': works(row), 'dns': [
            *dns_lines(state, row['email'], state['people'][str(row['id'])]['dns']), *drive_lines(state, row)]}
                   for row in people if row.get('subId')},
    }
    target, text = system.VAR / 'pub.json', json.dumps(public, ensure_ascii=False)
    if not target.exists() or target.read_text() != text:
        system.write(target, text, 0o640, ('root', 'trames'))
        changed = True
    if save and json.dumps(state, sort_keys=True) != before:
        system.save_state(state)
    return changed


def job():
    """Запуск по таймеру: молча уступает установщику и меню."""
    if system.installer_busy() or not panel.installed():
        return
    with system.lock(wait=False) as mine:
        state = system.load_state()
        if not state.get('path'):
            return
        api = panel.Panel()
        if mine:
            sync(state, api)
        elif all('tg' in state['people'].get(str(row['id']), {}) for row in api.people()):
            # Открыто меню: сроки и лимиты всё равно соблюдаем, но его состояние не переписываем.
            sync(state, api, save=False)
