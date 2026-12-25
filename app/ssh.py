"""Вход на сервер: новый порт и пользователь с паролем, root закрыт.

За основу взята настройка SSH из install_Cloudflare. Старый вход закрывается,
только когда человек сам вошёл новым способом."""
import os
from pathlib import Path
import re
import shutil
import socket
import time

from .system import ETC, active, port_taken, run, save_state, ufw_open, write
from .ui import Fail, ask, bold, info, ok, say, step, warn, yes

SSHD = Path('/etc/ssh')
CONF = SSHD / 'sshd_config.d' / '00-trames.conf'
SAVED = ETC / 'ssh-before'
BUSY = {22: 'это обычный порт SSH, его и перебирают', 53: 'занят DNS-туннелями', 80: 'занят сайтом',
        443: 'занят VPN', 7443: 'занят', 8443: 'занят', 9443: 'занят'}


def runtime():
    """Без /run/sshd проверка sshd -t не работает, а systemd убирает его вместе со службой."""
    Path('/run/sshd').mkdir(mode=0o755, exist_ok=True)


def effective():
    runtime()
    result = {}
    for line in run('/usr/sbin/sshd', '-T').stdout.splitlines():
        key, _, value = line.partition(' ')
        result.setdefault(key.lower(), []).append(value)
    return result


def connection():
    """(порт сервера, пользователь) текущего входа. sudo прячет SSH_CONNECTION, ищем у родителей."""
    pid = os.getpid()
    while pid > 1:
        try:
            env = dict(item.split('=', 1) for item in Path(f'/proc/{pid}/environ').read_bytes()
                       .decode('utf-8', 'replace').split('\0') if '=' in item)
            status = Path(f'/proc/{pid}/status').read_text()
        except OSError:
            break
        parts = env.get('SSH_CONNECTION', '').split()
        if len(parts) == 4 and parts[3].isdigit():
            return int(parts[3]), env.get('LOGNAME') or env.get('USER') or ''
        pid = int(re.search(r'^PPid:\s+(\d+)', status, re.M)[1])
    return None, ''


def comment_ports():
    """Port в sshd складываются из всех файлов, поэтому остальные строки Port отключаем."""
    for path in (SSHD / 'sshd_config', *sorted((SSHD / 'sshd_config.d').glob('*.conf'))):
        if path != CONF and path.is_file():
            text = path.read_text()
            fresh = re.sub(r'(?mi)^([ \t]*Port[ \t]+\d+)', r'#trames# \1', text)
            if fresh != text:
                write(path, fresh, path.stat().st_mode & 0o777)


def reload(ports):
    """Перезапускает SSH и убеждается, что он отвечает на всех портах. Открытые сеансы остаются."""
    runtime()
    run('/usr/sbin/sshd', '-t')
    run('systemctl', 'daemon-reload')
    if active('ssh.socket'):
        # В Ubuntu порт держит ssh.socket: одного перезапуска ssh.service мало.
        run('systemctl', 'stop', 'ssh.service', check=False)
        run('systemctl', 'restart', 'ssh.socket')
    else:
        run('systemctl', 'restart', 'ssh.service')
    for port in ports:
        for _ in range(20):
            try:
                with socket.create_connection(('127.0.0.1', port), 2) as link:
                    if link.recv(4) == b'SSH-':
                        break
            except OSError:
                pass
            time.sleep(0.3)
        else:
            raise Fail(f'SSH не отвечает на порту {port}')


def rollback():
    CONF.unlink(missing_ok=True)
    for path in SAVED.rglob('*'):
        if path.is_file():
            shutil.copy2(path, SSHD / path.relative_to(SAVED))
    run('systemctl', 'daemon-reload')
    if active('ssh.socket'):
        run('systemctl', 'stop', 'ssh.service', check=False)
        run('systemctl', 'restart', 'ssh.socket', check=False)
    else:
        run('systemctl', 'restart', 'ssh.service', check=False)


def check_port(value):
    if not value.isdigit() or not 1024 <= int(value) <= 65535:
        raise ValueError('Порт – число от 1024 до 65535')
    port = int(value)
    if port in BUSY or port_taken(port, 'tcp'):
        raise ValueError('Этот порт занят, выберите другой')
    return port


def check_user(value):
    if not re.fullmatch(r'[a-z][a-z0-9_-]{1,30}', value) or value == 'root':
        raise ValueError('Имя: маленькие латинские буквы и цифры, не root')
    if run('id', '-u', value, check=False).returncode == 0 and int(run('id', '-u', value).stdout) < 1000:
        raise ValueError('Это имя занято системой')
    return value


def check_password(value):
    if len(value) < 14:
        raise ValueError('Пароль должен быть не короче 14 символов')
    if ':' in value or '\n' in value:
        raise ValueError('Двоеточие в пароле нельзя')
    return value


def begin(state):
    """Открывает новый вход рядом со старым."""
    now = effective()
    if any(not re.fullmatch(r'(0\.0\.0\.0|\[::\]):\d+', item) for item in now.get('listenaddress', [])):
        raise Fail('В настройках SSH указан ListenAddress. Такую схему меняйте вручную')
    info('Новый вход откроется рядом со старым. Старый закроется после вашего входа через новый.')
    port = ask('Новый порт SSH', '22022', check_port)
    user = ask('Имя нового пользователя', 'admin1', check_user)
    while True:
        password = ask('Пароль (не короче 14 символов, на экране не виден)', check=check_password, secret=True)
        if ask('Пароль ещё раз', secret=True) == password:
            break
        warn('Пароли не совпали')

    old_ports = sorted({int(p) for p in now['port']})
    shutil.rmtree(SAVED, ignore_errors=True)
    SAVED.mkdir(parents=True)
    (SAVED / 'sshd_config.d').mkdir()
    shutil.copy2(SSHD / 'sshd_config', SAVED)
    for path in (SSHD / 'sshd_config.d').glob('*.conf'):
        shutil.copy2(path, SAVED / 'sshd_config.d')
    if run('id', user, check=False).returncode:
        run('useradd', '--create-home', '--shell', '/bin/bash', user)
    run('chpasswd', stdin=f'{user}:{password}\n')
    run('usermod', '-aG', 'sudo', user)
    lines = [f'Port {p}' for p in (*old_ports, port)] + ['PasswordAuthentication yes', 'PubkeyAuthentication yes']
    if now.get('allowusers'):
        lines.append(f'AllowUsers {user}')
    try:
        comment_ports()
        write(CONF, '\n'.join(lines) + '\n')
        reload([*old_ports, port])
        ufw_open(state, f'{port}/tcp')
    except (Fail, OSError) as error:
        rollback()
        raise Fail(f'Настройки SSH возвращены. Причина: {error}') from None
    state['ssh'] = {'stage': 'wait', 'port': port, 'user': user, 'old': old_ports}
    save_state(state)


def finish(state):
    """Оставляет только новый вход."""
    item = state['ssh']
    before = CONF.read_text()
    write(CONF, f'''Port {item["port"]}
PermitRootLogin no
PasswordAuthentication yes
PubkeyAuthentication yes
AllowUsers {item["user"]}
MaxAuthTries 4
''')
    try:
        reload([item['port']])
    except Fail as error:
        write(CONF, before)
        reload([*item['old'], item['port']])
        raise Fail(f'Старый вход оставлен. Причина: {error}') from None
    item['stage'] = 'done'
    save_state(state)


def instructions(state, address):
    item = state['ssh']
    say()
    info('Теперь проверьте новый вход. ' + bold('Это окно не закрывайте.'))
    info('Откройте второе окно терминала и выполните:')
    say(f'\n      ssh -p {item["port"]} {item["user"]}@{address}\n      sudo trames\n')
    info('Программа увидит новый вход и продолжит установку там.')
    info('Если у провайдера VPS есть свой файрвол, сначала откройте в нём порт ' + str(item['port']) + ' TCP.')


def stage(state, address):
    """Шаг SSH мастера установки. True – можно идти дальше."""
    item = state.get('ssh') or {}
    if item.get('stage') in ('done', 'skipped'):
        return True
    step('Вход на сервер (SSH)')
    if item.get('stage') == 'wait':
        port, user = connection()
        if port == item['port'] and user == item['user']:
            ok(f'Вы вошли как {user} через порт {port}, новый вход работает')
            if yes('Закрыть старый вход и вход для root?'):
                finish(state)
                ok('Старый вход и root закрыты')
                return True
            return False
        instructions(state, address)
        return False
    if not yes('Настроить защищённый вход: новый порт, свой пользователь, root закрыт?'):
        state['ssh'] = {'stage': 'skipped'}
        save_state(state)
        return True
    begin(state)
    ok('Новый вход открыт')
    instructions(state, address)
    return False
