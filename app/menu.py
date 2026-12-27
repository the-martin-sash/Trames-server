"""Меню команды trames."""
from datetime import datetime
from pathlib import Path
import re
import time

from . import VERSION, addons, backup, base, cdn, check, panel, ssh, sync, system, telegram, xdrive
from .system import run
from .ui import (Cancel, Fail, ask, bad, banner, bold, dim, green, info, menu, ok, pad, pause, say, step, warn,
                 yellow, yes)

GB = 2**30


def size(value):
    return f'{value / GB:.1f} ГБ' if value >= GB else f'{value / 2**20:.0f} МБ'


def link(state, api, row):
    return f'https://{api.domain}{state["path"]}{row["subId"]}'


def apply(state, api):
    sync.sync(state, api)
    system.save_state(state)


# ── люди ──────────────────────────────────────────────────────────────

def person_note(row):
    traffic = row.get('traffic') or {}
    used = (traffic.get('up') or 0) + (traffic.get('down') or 0)
    text = size(used) + (f' из {size(row["totalGB"])}' if row.get('totalGB') else '')
    if row.get('expiryTime', 0) > 0:
        text += ', до ' + datetime.fromtimestamp(row['expiryTime'] / 1000).strftime('%d.%m.%Y')
    return (green('●') if sync.works(row) else yellow('○ выключен')) + ' ' + text


def check_name(rows):
    def inner(value):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{1,31}', value) or value.lower() in ('nobody', panel.CASCADE):
            raise ValueError('Имя: от 2 до 32 латинских букв, цифр, точек или дефисов')
        if value.lower() in (row['email'].lower() for row in rows):
            raise ValueError('Такое имя уже есть')
        return value
    return inner


def number(limit):
    def inner(value):
        if not value.isdigit() or int(value) > limit:
            raise ValueError(f'Введите число от 0 до {limit}')
        return int(value)
    return inner


def limits():
    days = ask('Срок в днях, 0 – без срока', '0', number(3650))
    traffic = ask('Лимит трафика в ГБ, 0 – без лимита', '0', number(100000))
    return {'expiryTime': int((time.time() + days * 86400) * 1000) if days else 0, 'totalGB': traffic * GB}


def add_person(state, api):
    rows = api.people()
    name = ask('Имя латиницей', check=check_name(rows))
    fields = limits()
    hidden = {state.get('dns_backend', {}).get('inbound'), state['addons'].get(xdrive.TAG, {}).get('inbound')}
    ids = [row['id'] for row in api.inbounds()
           if row['protocol'] in ('vless', 'trojan', 'hysteria', 'amneziawg') and row['id'] not in hidden
           and not row.get('nodeId')]
    sub = ''.join(base.secrets.choice(base.string.ascii_letters + base.string.digits) for _ in range(20))
    # Vision-flow панель сама оставит только там, где он нужен.
    api.call('panel/api/clients/add', {'client': {
        'email': name, 'subId': sub, 'enable': True, 'flow': panel.FLOW, 'limitIp': 0, 'comment': '', **fields},
        'inboundIds': ids})
    apply(state, api)
    ok(f'{name} добавлен')
    show_link(state, api, next(row for row in api.people() if row['email'] == name))


def show_qr(address):
    code = run('qrencode', '-t', 'UTF8', '-m', '1', address, check=False)
    if code.returncode == 0:
        say(code.stdout)


def show_telegram(state, row):
    address = telegram.link(state, row)
    if not address:
        warn('Telegram WEB не включён: меню → «Дополнения»')
        return
    say(f'\n  Прокси Telegram для {bold(row["email"])}:\n\n  {address}\n')
    show_qr(address)
    info('Откройте ссылку на устройстве, где стоит Telegram, и нажмите «Подключить».')
    info('Нужна свежая версия Telegram с типом прокси WEB. Трафик прокси в лимит человека не входит.')


def show_link(state, api, row):
    address = link(state, api, row)
    say(f'\n  Ссылка для {bold(row["email"])}:\n\n  {address}\n')
    show_qr(address)
    info('В Trames: добавить профиль → вставить ссылку или снять QR-код.')
    info('Ссылка личная: кто её знает, тот может подключиться.')


def person_menu(state, api, email):
    while True:
        row = next((item for item in api.people() if item['email'] == email), None)
        if row is None:
            return
        choice = menu(f'{email}   {person_note(row)}', [
            ('1', 'Показать ссылку и QR-код', ''),
            ('2', 'Telegram', dim('личная ссылка прокси')),
            ('3', 'Выключить' if row['enable'] else 'Включить', ''),
            ('4', 'Срок и лимит', ''),
            ('5', 'Обнулить трафик', ''),
            ('6', 'Выдать новую ссылку', dim('старая перестанет открываться')),
            ('7', 'Удалить', ''),
            *([('8', 'XDRIVE', dim('включён' if xdrive.given(state, row) else 'выключен'))]
              if xdrive.TAG in state['addons'] else [])])
        if choice is None:
            return
        if choice in ('1', '2'):
            show_link(state, api, row) if choice == '1' else show_telegram(state, row)
            pause()
            continue
        if choice == '3':
            api.person(email, 'update', {'enable': not row['enable']})
        elif choice == '4':
            api.person(email, 'update', limits())
        elif choice == '5':
            api.person(email, 'resetTraffic', {})
        elif choice == '6':
            sub = ''.join(base.secrets.choice(base.string.ascii_letters + base.string.digits) for _ in range(20))
            api.person(email, 'update', {'subId': sub})
            state['people'].get(str(row['id']), {}).pop('tg', None)  # sync выдаст новый секрет Telegram
            warn('Подключения, которые уже есть в Trames, продолжат работать. Чтобы закрыть доступ, удалите человека')
            if telegram.TAG in state['addons']:
                warn('Ссылка Telegram тоже новая, старая больше не действует')
        elif choice == '7':
            if not yes(f'Удалить {email}? Отменить это нельзя', False):
                continue
            api.person(email, 'del', {})
        elif choice == '8':
            xdrive.give(state, api, row)
        apply(state, api)
        ok('Готово')


def people(state, api):
    while True:
        rows = sorted(api.people(), key=lambda row: row['email'].lower())
        listed = [(str(i), row['email'], person_note(row)) for i, row in enumerate(rows, 1)]
        choice = menu('Люди и ссылки', [*listed, ('+', 'Добавить человека', '')])
        if choice is None:
            return
        if choice == '+':
            add_person(state, api)
            pause()
        else:
            person_menu(state, api, rows[int(choice) - 1]['email'])


# ── подключения и дополнения ──────────────────────────────────────────

def addon_menu(state, api):
    order = ('awg', 'ipv6', 'dnstt', 'vaydns', 'slipstream', telegram.TAG, cdn.TAG, xdrive.TAG)
    while True:
        rows = []
        for i, tag in enumerate(order, 1):
            item = state['addons'].get(tag)
            note = dim('○ не установлен') if not item else green('● работает') if item['on'] else yellow('◌ выключен')
            if item and item.get('domain'):
                note += '  ' + dim(item['domain'])
            rows.append((str(i), addons.TITLES[tag], note))
        choice = menu('Дополнения', rows)
        if choice is None:
            return
        tag = order[int(choice) - 1]
        item, title = state['addons'].get(tag), addons.TITLES[tag]
        if item is None:
            if yes(f'Установить {title}?'):
                addons.install(tag, state, api)
                apply(state, api)
                ok({'ipv6': 'IPv6-адреса теперь открываются через Cloudflare',
                    telegram.TAG: f'{title} работает. Личные ссылки: «Люди и ссылки» → человек → «Telegram»',
                    xdrive.TAG: 'XDRIVE готов. Теперь включите его нужным людям: «Люди и ссылки» → человек → «XDRIVE»'
                    }.get(
                        tag, f'{title} работает. У людей появится после обновления подписки'))
            continue
        action = menu(title, [('1', 'Выключить' if item['on'] else 'Включить', dim('настройки и ключи останутся')),
                              ('2', 'Удалить', dim('ключи сотрутся'))])
        if action == '1':
            addons.switch(tag, state, api, not item['on'])
        elif action == '2' and yes(f'Удалить {title}?', False):
            addons.remove(tag, state, api)
        else:
            continue
        apply(state, api)
        ok('Готово')


def connections(state, api):
    step('Подключения из панели')
    for row in api.inbounds():
        if row['id'] == state.get('dns_backend', {}).get('inbound'):
            continue
        count = len(row['settings'].get('clients') or [])
        name = re.sub(r'^[^A-Za-z]*', '', row['remark']) or row['protocol']
        say(f'  {green("●") if row["enable"] else yellow("○")} {pad(name, 22)} {dim("людей: " + str(count))}')
    info('')
    info('Включать и настраивать их можно в панели. Удалять подключения установщика нельзя: сломается обновление.')
    pause()


# ── панель ────────────────────────────────────────────────────────────

def panel_menu(api):
    while True:
        user, second = panel.login()
        step('Панель 3x-ui')
        info(f'Адрес   {bold(f"https://{api.domain}{api.base}")}')
        info(f'Логин   {bold(user)}')
        info('Пароль  ' + dim('хранится зашифрованным, показать нельзя'))
        if second:
            info('Вход с кодом из приложения (2FA) включён')
        info('Адрес секретный: не показывайте его посторонним.')
        if menu('Панель', [('1', 'Задать новый пароль', dim('если забыли'))]) is None:
            return
        value = ask('Новый пароль, от 14 символов (Enter – придумать самому серверу)', secret=True,
                    check=lambda text: ssh.check_password(text) if text else '')
        if value:
            if ask('Пароль ещё раз', secret=True) != value:
                warn('Пароли не совпали, ничего не изменено')
                continue
            panel.set_password(user, value)
            ok('Пароль изменён')
        else:
            value = ''.join(base.secrets.choice(base.string.ascii_letters + base.string.digits) for _ in range(20))
            panel.set_password(user, value)
            ok(f'Новый пароль: {bold(value)}')
            warn('Сохраните его сейчас: второй раз он не покажется')
        pause()


# ── обслуживание ──────────────────────────────────────────────────────

def repair(state):
    step('Восстанавливаю подключение к панели')
    api = base.connect(state)
    ok('Готово')
    return api


def update(state):
    latest = run('curl', '-fsSL', '--connect-timeout', '15', '--max-time', '30', base.VERSION_URL).stdout
    match = re.search(r"^VERSION = '([0-9.]+)'$", latest, re.M)
    if not match:
        raise Fail('Не удалось узнать новую версию')
    if tuple(map(int, match[1].split('.'))) <= tuple(map(int, VERSION.split('.'))):
        ok(f'Стоит последняя версия {VERSION}')
        return False
    if not yes(f'Обновить {VERSION} → {match[1]}?'):
        return False
    base.self_update()
    ok('Обновлено, запустите trames снова')
    return True


def make_backup():
    step('Делаю копию')
    ours, theirs = backup.create()
    ok(f'Настройки Trames-server: {ours}')
    if theirs:
        ok(f'Основа (панель, люди, сайты): {theirs}')
    warn('Копия лежит на этом же сервере. Скачайте её: если сервер пропадёт, пропадёт и она.')
    port, user = ssh.connection()
    files = [path for path in (ours, theirs) if path]
    if user and user != 'root':
        files = [backup.hand_over(path, user) for path in files]
    info('На своём компьютере выполните:')
    names = ' '.join(f'{user or "root"}@{system.public_ip()}:{path}' for path in files)
    say(f'\n    scp -P {port or 22} {names} .\n')
    if user and user != 'root':
        info('Файлы для скачивания лежат в вашей папке на сервере. Потом удалите их: rm ~/trames-*.gz ~/x-ui-backup-*.gz')
    info('Внутри ключи всех подключений: храните файлы как пароли.')


def service_menu(state, api):
    while True:
        choice = menu('Обслуживание', [
            ('1', 'Сделать копию', ''),
            ('2', 'Восстановить настройки Trames-server', ''),
            ('3', 'Починить', dim('после обновления, восстановления или смены домена')),
            ('4', 'Обновить Trames-server', ''),
            ('5', 'Меню 3X-UI AUTO NGINX', dim('обновление панели, домены, каскад')),
            ('6', 'Удалить Trames-server', dim('панель останется'))])
        if choice is None:
            return True
        if choice == '1':
            make_backup()
            pause()
        elif choice == '2':
            files = backup.listed()
            if not files:
                warn(f'Копий в {backup.DIR} нет')
                continue
            pick = menu('Какую копию вернуть', [(str(i), path.name, '') for i, path in enumerate(files, 1)])
            if pick and yes('Текущие настройки Trames-server заменятся. Продолжить?', False):
                fresh = backup.restore(files[int(pick) - 1])
                state.clear()
                state.update(fresh)
                repair(state)
        elif choice == '3':
            repair(state)
        elif choice == '4':
            if update(state):
                return False
        elif choice == '5':
            info(f'Открываю меню установщика ({base.CREDIT}).')
            warn('Пункт «Установка» там стирает всё. Для обновления есть «Обновление».')
            base.installer(latest=True)
            repair(state)
        elif choice == '6':
            warn('Удалятся подписка Trames, DNS-туннели и их ключи. Люди и подключения в панели останутся')
            if yes('Удалить Trames-server?', False) and ask('Введите УДАЛИТЬ для подтверждения') == 'УДАЛИТЬ':
                base.uninstall(state)
                ok('Trames-server удалён')
                return False


def main_menu(state):
    try:
        api = base.connect(state)
    except Fail as error:
        bad(str(error))
        api = None
    while True:
        count = len(api.people()) if api else 0
        on = sum(bool(item.get('on')) for item in state['addons'].values())
        choice = menu('Меню', [
            ('1', 'Люди и ссылки', dim(f'{count}')),
            ('2', 'Подключения', ''),
            ('3', 'Дополнения', dim(f'включено {on}')),
            ('4', 'Проверка', ''),
            ('5', 'Обслуживание', dim('копии, обновления, домены')),
            ('6', 'Панель', dim('адрес и пароль'))], 'Выход')
        if choice is None:
            return
        try:
            if api is None and choice in ('1', '2', '3', '6'):
                api = repair(state)
            if choice == '1':
                people(state, api)
            elif choice == '2':
                connections(state, api)
            elif choice == '3':
                addon_menu(state, api)
            elif choice == '4':
                check.full(state, system.public_ip())
                pause()
            elif choice == '5' and not service_menu(state, api):
                return
            elif choice == '6':
                panel_menu(api)
        except Fail as error:
            bad(str(error))
            system.save_state(state) if system.ETC.exists() else None
        except Cancel:
            continue


def start():
    state = system.load_state()
    if panel.installed() and (state.get('ssh') or {}).get('stage') != 'wait':
        banner(base.CREDIT)
        return main_menu(state)
    banner('установка')
    address = system.public_ip()
    if not ssh.stage(state, address):
        return None
    if not panel.installed():
        if not base.wizard(state, address):
            return None
        state = system.load_state()
    step('Подключаю подписку Trames')
    base.connect(state)
    ok('Готово. Теперь добавьте людей и дополнения')
    if Path('/var/run/reboot-required').exists():
        warn('Сначала перезагрузите сервер, чтобы заработало новое ядро: выход из меню, затем sudo reboot')
        info('Через минуту войдите снова и запустите sudo trames.')
    return main_menu(state)
