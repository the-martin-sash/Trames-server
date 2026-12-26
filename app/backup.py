"""Копии: настройки Trames-server своим архивом, основа – утилитой установщика."""
import os
from pathlib import Path
import pwd
import shutil
import tarfile
import tempfile
import time

from . import system
from .system import run
from .ui import Fail

DIR = Path('/var/backups/trames')
BASE_TOOL = Path('/usr/local/bin/x-ui-backup')
KEEP = 2


def create():
    """Возвращает (архив Trames, архив основы или None)."""
    system.need_disk(0.5)
    DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = DIR / time.strftime('trames-%Y%m%d-%H%M%S.tar.gz')
    handle = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, 'wb') as out, tarfile.open(fileobj=out, mode='w:gz') as tar:
        tar.add(system.ETC, 'trames', filter=lambda item: None if item.name == 'trames/ssh-before' else item)
    for old in sorted(DIR.glob('trames-*.tar.gz'))[:-KEEP]:
        old.unlink()
    base = None
    if BASE_TOOL.is_file():
        before = set(Path('/var/backups/x-ui').glob('*.tar.gz'))
        run(BASE_TOOL, 'backup', timeout=900)
        fresh = sorted(set(Path('/var/backups/x-ui').glob('*.tar.gz')) - before)
        base = fresh[-1] if fresh else None
    return target, base


def hand_over(path, user):
    """Кладёт архив в домашнюю папку пользователя: корневые каталоги ему закрыты."""
    account = pwd.getpwnam(user)
    target = Path(account.pw_dir) / path.name
    # Новый файл с проверкой: в чужой папке может лежать подставная ссылка.
    handle = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(handle, 'wb') as out, open(path, 'rb') as source:
        shutil.copyfileobj(source, out)
        os.fchown(out.fileno(), account.pw_uid, account.pw_gid)
    return target


def listed():
    return sorted(DIR.glob('trames-*.tar.gz'), reverse=True)


def restore(path):
    """Возвращает настройки Trames-server из архива. Прежние сохраняет рядом."""
    path = Path(path)
    if not path.is_file():
        raise Fail(f'Нет файла {path}')
    with tempfile.TemporaryDirectory(prefix='trames-', dir='/run') as work:
        try:
            with tarfile.open(path, 'r:gz') as tar:
                tar.extractall(work, filter='data')
        except (tarfile.TarError, OSError) as error:
            raise Fail(f'Архив не читается: {error}') from None
        source = Path(work) / 'trames'
        if not (source / 'state.json').is_file():
            raise Fail('Это не копия Trames-server')
        ssh = system.load_state().get('ssh')  # вход на сервер относится к этому серверу, а не к копии
        if system.ETC.exists():
            old = system.ETC.with_name('trames.before-restore')
            shutil.rmtree(old, ignore_errors=True)
            system.ETC.rename(old)
        shutil.copytree(source, system.ETC)
        for item in (system.ETC, *system.ETC.rglob('*')):
            os.chown(item, 0, 0)
        system.ETC.chmod(0o711)
    (system.ETC / 'panel.token').unlink(missing_ok=True)
    state = system.load_state()
    state.pop('ssh', None)
    if ssh:
        state['ssh'] = ssh
    # Своими считаем только те открытые порты, которые есть на этом сервере.
    state['ufw'] = [rule for rule in state.get('ufw', []) if f'ufw allow {rule}' in system.ufw_rules()]
    if 'telegram' in state['addons']:  # копию могли вернуть на другом сервере
        state['addons']['telegram']['address'] = system.public_ip()
    system.save_state(state)
    return state
