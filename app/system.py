"""Система: команды, файлы, состояние, службы, файрвол, загрузка."""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import tempfile
import urllib.request

from .ui import Fail

ETC = Path('/etc/trames')
VAR = Path('/var/lib/trames')
APP = Path('/opt/trames-server')
BIN = Path('/opt/trames-bin')
STATE = ETC / 'state.json'
UNITS = Path('/etc/systemd/system')
INSTALLER_LOCK = Path('/run/3x-ui-auto-nginx/operation.lock')
MARK = '# Управляется Trames-server, правки будут перезаписаны\n'


def run(*argv, check=True, stdin=None, timeout=120, env=None):
    try:
        result = subprocess.run([str(a) for a in argv], input=stdin, capture_output=True, text=True,
                                timeout=timeout, env=env)
    except FileNotFoundError:
        if check:
            raise Fail(f'Нет программы {argv[0]}') from None
        return subprocess.CompletedProcess(argv, 127, '', 'not found')
    except subprocess.TimeoutExpired:
        raise Fail(f'Команда {argv[0]} не ответила за {timeout} с') from None
    if check and result.returncode:
        detail = (result.stderr or result.stdout).strip().splitlines()
        raise Fail(f'Команда {argv[0]} завершилась с ошибкой' + (': ' + detail[-1][:300] if detail else ''))
    return result


def write(path, text, mode=0o644, owner=None):
    """Атомарная запись: файл никогда не остаётся наполовину записанным."""
    path = Path(path)
    data = text if isinstance(text, bytes) else text.encode()
    handle, name = tempfile.mkstemp(prefix='.trames-', dir=path.parent)
    try:
        with os.fdopen(handle, 'wb') as out:
            out.write(data)
            out.flush()
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
        if owner:
            shutil.chown(name, *owner)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def load_state():
    try:
        return json.loads(STATE.read_text())
    except FileNotFoundError:
        return {'format': 1, 'title': 'Trames', 'people': {}, 'addons': {}}
    except ValueError:
        raise Fail(f'Файл {STATE} повреждён. Восстановите его из копии: trames restore') from None


def save_state(state):
    # 0711: туннели читают свой ключ в keys/, список и остальные файлы им закрыты.
    ETC.mkdir(mode=0o711, exist_ok=True)
    write(STATE, json.dumps(state, ensure_ascii=False, indent=1) + '\n', 0o600)


@contextlib.contextmanager
def lock(wait=True):
    """Одна операция Trames-server за раз. Отдаёт False, если занято и ждать не нужно."""
    path = Path('/run/trames.lock')
    with open(path, 'w') as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            yield False
            return
        yield True


def installer_busy():
    """Идёт ли сейчас установка, обновление или восстановление 3X-UI AUTO NGINX."""
    try:
        with open(INSTALLER_LOCK) as handle:
            fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except FileNotFoundError:
        return False
    except BlockingIOError:
        return True
    return False


# ── сеть ──────────────────────────────────────────────────────────────

def local_ip():
    """Адрес сетевой карты, через которую сервер выходит в интернет."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(('1.1.1.1', 53))
            return probe.getsockname()[0]
        except OSError:
            raise Fail('Нет выхода в интернет по IPv4') from None


def public_ip():
    for url in ('https://api.ipify.org', 'https://ifconfig.me/ip', 'https://checkip.amazonaws.com'):
        try:
            request = urllib.request.Request(url, headers={'User-Agent': 'curl/8'})
            with urllib.request.urlopen(request, timeout=6) as answer:
                value = answer.read(64).decode().strip()
            socket.inet_pton(socket.AF_INET, value)
            return value
        except (OSError, ValueError):
            continue
    return local_ip()


def free_port(first=21080):
    for port in range(first, first + 200):
        with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            try:
                tcp.bind(('127.0.0.1', port))
                udp.bind(('127.0.0.1', port))
                return port
            except OSError:
                continue
    raise Fail('Нет свободного внутреннего порта')


def port_taken(port, kind, address='0.0.0.0'):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if kind == 'udp' else socket.SOCK_STREAM) as probe:
        if kind == 'tcp':
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((address, port))
        except OSError:
            return True
    return False


# ── файрвол ───────────────────────────────────────────────────────────

def ufw_rules():
    text = run('ufw', 'show', 'added', check=False).stdout
    return {line.split(' comment ')[0].strip() for line in text.splitlines() if line.startswith('ufw ')}


def ufw_open(state, rule):
    """Открывает порт и запоминает его, только если правила ещё не было: чужие не присваиваем."""
    if f'ufw allow {rule}' in ufw_rules():
        return
    run('ufw', 'allow', rule)
    opened = state.setdefault('ufw', [])
    if rule not in opened:
        opened.append(rule)


def ufw_close(state, rule):
    if rule in state.get('ufw', []):
        run('ufw', 'delete', 'allow', rule, check=False)
        state['ufw'].remove(rule)


# ── службы ────────────────────────────────────────────────────────────

def service(name, text):
    """Ставит службу; перезапускает, только если её описание изменилось или она не работает."""
    path, body = UNITS / name, MARK + text
    changed = not path.exists() or path.read_text() != body
    if changed:
        write(path, body)
        run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', '--quiet', name)
    if changed or run('systemctl', 'is-active', '--quiet', name, check=False).returncode:
        run('systemctl', 'restart', name)


def service_drop(name):
    if (UNITS / name).exists():
        run('systemctl', 'disable', '--now', '--quiet', name, check=False)
        (UNITS / name).unlink()
        run('systemctl', 'daemon-reload')


def active(name):
    return run('systemctl', 'is-active', name, check=False).stdout.strip() == 'active'


def system_user(name):
    if run('id', name, check=False).returncode:
        run('useradd', '--system', '--no-create-home', '--home-dir', '/nonexistent',
            '--shell', '/usr/sbin/nologin', name)


# ── прочее ────────────────────────────────────────────────────────────

def arch():
    name = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if not name:
        raise Fail(f'Процессор {platform.machine()} не поддерживается, нужен amd64 или arm64')
    return name


def fetch(url, sha256=None):
    """Скачивает файл в память; если сумма указана, сверяет её."""
    try:
        with urllib.request.urlopen(url, timeout=60) as answer:
            data = answer.read()
    except OSError as error:
        raise Fail(f'Не удалось скачать {url}: {error}') from None
    if sha256 and hashlib.sha256(data).hexdigest() != sha256:
        raise Fail(f'Файл {url.rsplit("/", 1)[1]} не совпал с проверенной суммой и не установлен')
    return data


def download(url, target, sha256, mode=0o755):
    """Ставит файл закреплённой версии, сверив сумму до того, как положить на место."""
    target = Path(target)
    if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() == sha256:
        return
    data = fetch(url, sha256)
    target.parent.mkdir(parents=True, exist_ok=True)
    write(target, data, mode)


def nginx_apply(files):
    """files: {путь: текст или None}. Если nginx не принял новое, возвращает всё как было."""
    before = {path: path.read_text() if path.exists() else None for path in files}
    if before == files:
        return

    def put(values):
        for path, text in values.items():
            if text is None:
                path.unlink(missing_ok=True)
            else:
                write(path, text, 0o600)
    put(files)
    test = run('nginx', '-t', check=False)
    if test.returncode:
        put(before)
        reason = next((line for line in test.stderr.splitlines() if '[emerg]' in line), '')
        raise Fail('nginx не принял новую настройку, всё возвращено назад. ' + reason.partition('[emerg]')[2].strip()[:300])
    run('systemctl', 'reload', 'nginx')


def disk_free_gb():
    return shutil.disk_usage('/').free / 2**30


def need_disk(gb=1.0):
    if disk_free_gb() < gb:
        raise Fail(f'Мало места на диске: свободно {disk_free_gb():.1f} ГБ, нужно хотя бы {gb:.1f} ГБ')
