"""Основа: 3X-UI AUTO NGINX без изменений и подключение к ней нашей подписки."""
import os
from pathlib import Path
import re
import secrets
import shutil
import string
import subprocess

from . import addons, dnsq, panel, subserver, sync, system
from .system import run
from .ui import Fail, ask, bold, info, ok, say, step, warn, yes

INSTALLER_VERSION = '3.2.0'
INSTALLER_URL = ('https://github.com/xPROMSx/3x-ui-auto-nginx/releases/download/'
                 f'v{INSTALLER_VERSION}/x-ui-latest.sh')
INSTALLER_SHA = '854aaa5ce766299a708d5d5c03f472b156ae40e5e84173a2f0e1fd4cf365bac7'
LATEST_URL = 'https://github.com/xPROMSx/3x-ui-auto-nginx/releases/latest/download/x-ui-latest.sh'
REPO = 'the-martin-sash/Trames-server'
VERSION_URL = f'https://raw.githubusercontent.com/{REPO}/main/app/__init__.py'
NGINX = Path('/etc/nginx')
SNIPPET = NGINX / 'snippets/x-ui-auto-optional/trames.conf'
JOURNAL = Path('/etc/systemd/journald.conf.d/trames.conf')
CREDIT = '© xPROMSx · github.com/xPROMSx/3x-ui-auto-nginx'


def self_update():
    """Скачивает свежий Trames-server и ставит его тем же install.sh, без запуска меню."""
    target = system.VAR / 'install.sh'
    run('curl', '-fsSL', '--connect-timeout', '15', '--max-time', '60',
        f'https://raw.githubusercontent.com/{REPO}/main/install.sh', '-o', target)
    run('bash', target, '--no-start', timeout=600)
    run('systemctl', 'restart', 'trames-sub.service')


def check_server():
    """Подходит ли сервер. Бросает Fail, если ставить нельзя."""
    release = dict(line.rstrip().split('=', 1) for line in Path('/etc/os-release').read_text().splitlines()
                   if '=' in line)
    name, version = release.get('ID', '').strip('"'), release.get('VERSION_ID', '').strip('"')
    if (name, version) not in (('ubuntu', '26.04'), ('ubuntu', '24.04'), ('debian', '13')):
        raise Fail(f'Система {name} {version} не подходит. Нужна чистая Ubuntu 26.04 (или 24.04)')
    ok(f'Система: {name.capitalize()} {version}')
    if name == 'debian':
        warn('На Debian файрвол и часть функций установщик сам не включает, лучше Ubuntu 26.04')
    system.arch()
    memory = int(re.search(r'MemTotal:\s+(\d+)', Path('/proc/meminfo').read_text())[1]) / 2**20
    (ok if memory >= 0.9 else warn)(f'Память: {memory:.1f} ГБ, процессоров: {os.cpu_count()}')
    free = system.disk_free_gb()
    if free < 4:
        raise Fail(f'Мало места: свободно {free:.1f} ГБ, для установки нужно хотя бы 4 ГБ')
    ok(f'Свободно на диске: {free:.1f} ГБ')


def limit_journal():
    if not JOURNAL.exists():
        JOURNAL.parent.mkdir(parents=True, exist_ok=True)
        system.write(JOURNAL, system.MARK + '[Journal]\nSystemMaxUse=200M\n')
        run('systemctl', 'restart', 'systemd-journald', check=False)


def installer(latest=False):
    """Открывает меню 3X-UI AUTO NGINX в этом же окне."""
    target = system.VAR / 'x-ui-latest.sh'
    system.VAR.mkdir(parents=True, exist_ok=True)
    if latest:
        run('curl', '-fsSL', '--connect-timeout', '15', '--max-time', '120', LATEST_URL, '-o', target)
        run('bash', '-n', target)
    else:
        target.unlink(missing_ok=True)
        system.download(INSTALLER_URL, target, INSTALLER_SHA, 0o700)
    return subprocess.run(['bash', str(target)]).returncode


def domains(state, address):
    """Спрашивает домены панели и REALITY и сверяет их с DNS."""
    saved = state.get('domains', {})
    info('Нужны два имени вашего домена. Оба должны указывать на этот сервер, облако Cloudflare серое.')
    result = {}
    for key, title, sample in (('panel', 'Имя для панели и подписок', 'cloud.example.com'),
                               ('reality', 'Имя для REALITY', 'www.example.com')):
        def check(value):
            value = addons.hostname(value)
            if value in result.values():
                raise ValueError('Имена должны быть разными')
            return value
        while True:
            name = ask(title + ('' if saved.get(key) else f' (например, {sample})'), saved.get(key, ''), check)
            found = dnsq.addresses(name)
            if found == [address]:
                ok(f'{name} → {address}')
                break
            warn(f'{name} указывает на {", ".join(found or []) or "ничего"}, а нужно {address}')
            info(f'Создайте запись: A  {name}  →  {address}, облако серое. Лишние адреса удалите.')
            if not yes('Проверить ещё раз?'):
                raise Fail('Без верных записей DNS сертификаты не выдадут. Запустите trames снова, когда записи будут готовы')
            saved = {**saved, key: name}
        result[key] = name
    state['domains'] = result
    system.save_state(state)


def cheat_sheet(state):
    names = state['domains']
    say()
    info(bold('Сейчас откроется установщик 3X-UI AUTO NGINX ') + f'({CREDIT}).')
    info('Отвечайте так:')
    say(f'''
      Язык                               2  (Русский)
      Меню                               1  (Установка)
      Домен панели                       {names["panel"]}
      Домен REALITY                      {names["reality"]}
      Усилить безопасность VPS           Y
      Дополнительные подключения         Y
        WebSocket и gRPC                 N
        VLESS Vision                     N
        AmneziaWG                        Y
        XHTTP для CDN                    Y
      Скрыть IP через WARP               Y
      AdGuard Home                       N
      Создать клиента                    N  (людей добавим в своём меню)
''')
    info(bold('В конце он покажет адрес, логин и пароль панели. Сохраните их: второй раз пароль не показывается.'))
    info('Установка обычно занимает 10–20 минут. Если сервер попросит перезагрузку, выполните sudo reboot,')
    info('войдите снова и запустите sudo trames.')


def nginx_apply(text):
    before = SNIPPET.read_text() if SNIPPET.exists() else None
    if before == text:
        return
    if not SNIPPET.parent.is_dir():
        raise Fail('nginx настроен не установщиком 3X-UI AUTO NGINX, подписку подключить некуда')
    if text is None:
        SNIPPET.unlink(missing_ok=True)
    else:
        system.write(SNIPPET, text, 0o600)
    if run('nginx', '-t', check=False).returncode:
        if before is None:
            SNIPPET.unlink(missing_ok=True)
        else:
            system.write(SNIPPET, before, 0o600)
        raise Fail('nginx не принял настройку подписки, всё возвращено назад')
    run('systemctl', 'reload', 'nginx')


def connect(state):
    """Подключает подписку Trames к установленной основе. Можно запускать сколько угодно раз."""
    if system.installer_busy():
        raise Fail('Сейчас работает установщик 3X-UI AUTO NGINX, дождитесь его окончания')
    system.save_state(state)
    api = panel.Panel()
    api.inbounds()  # проверяет связь и при необходимости выпускает ключ
    if not state.get('path'):
        state['path'] = '/' + ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(16)) + '/'
    system.system_user('trames')
    system.VAR.mkdir(mode=0o755, parents=True, exist_ok=True)
    awg = addons.awg_find(api)
    if awg and 'awg' not in state['addons']:
        state['addons']['awg'] = {'on': awg['enable'], 'inbound': awg['id'], 'port': awg['port'], 'ours': False}
    system.save_state(state)
    addons.repair(state, api)
    sync.sync(state, api)
    system.save_state(state)
    system.service('trames-sub.service', subserver.UNIT)
    system.write(system.UNITS / 'trames-sync.service', system.MARK + sync.JOB)
    system.service('trames-sync.timer', sync.EVERY)
    nginx_apply(system.MARK + f'''location ^~ {state["path"]} {{
    access_log off;
    error_log /dev/null crit;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Connection "";
    proxy_pass http://unix:/run/trames/sub.sock;
}}
''')
    return api


def uninstall(state):
    """Убирает всё, что поставил Trames-server. Панель и подключения установщика остаются."""
    try:
        api = panel.Panel()
        for tag in list(state['addons']):
            if tag == 'awg' and not state['addons'][tag].get('ours'):
                continue
            addons.remove(tag, state, api)
            system.save_state(state)
    except Fail as error:
        warn(f'Панель недоступна, её настройки не изменены: {error}')
    for name in ('trames-sync.timer', 'trames-sync.service', 'trames-sub.service', addons.ROUTER,
                 *(f'trames-{tag}.service' for tag in addons.DNS)):
        system.service_drop(name)
    try:
        nginx_apply(None)
    except Fail as error:
        warn(str(error))
    # Правило для порта SSH остаётся: через него вы сейчас и работаете.
    for rule in [r for r in state.get('ufw', []) if r != f'{(state.get("ssh") or {}).get("port")}/tcp']:
        system.ufw_close(state, rule)
    for path in (system.VAR, system.BIN, system.ETC, system.APP):
        shutil.rmtree(path, ignore_errors=True)
    JOURNAL.unlink(missing_ok=True)
    Path('/usr/local/bin/trames').unlink(missing_ok=True)


def wizard(state, address):
    step('Проверка сервера')
    check_server()
    limit_journal()
    step('Домены')
    domains(state, address)
    cheat_sheet(state)
    if not yes('Открыть установщик?'):
        return False
    installer()
    if not panel.installed():
        raise Fail('Установщик не закончил работу. Разберитесь с его сообщением и запустите trames снова')
    return True
