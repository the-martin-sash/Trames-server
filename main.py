#!/usr/bin/python3
"""Точка входа команды trames."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
sys.dont_write_bytecode = True

from app import VERSION, backup, base, check, menu, subserver, sync, system, ui  # noqa: E402

HELP = f'''Trames-server {VERSION}

  trames            меню или установка
  trames check      проверка
  trames repair     починить после обновления или восстановления
  trames backup     сделать копию
  trames restore ФАЙЛ   вернуть настройки Trames-server из копии
  trames sync       сверить людей сейчас
  trames version    версия'''


def main(argv):
    command = argv[0] if argv else ''
    if command in ('-h', '--help', 'help'):
        print(HELP)
        return 0
    if command in ('version', '--version'):
        print(VERSION)
        return 0
    if command == 'serve-sub':
        return subserver.serve()
    if os.geteuid():
        raise ui.Fail('Нужны права root: sudo trames')
    if command == 'sync':
        return sync.job()
    if command and command not in ('check', 'repair', 'backup', 'restore'):
        raise ui.Fail(f'Нет команды {command}. Список: trames help')
    with system.lock(wait=False) as mine:
        if not mine:
            # Сверка длится пару секунд, второе открытое меню – сколько угодно.
            time.sleep(4)
    with system.lock(wait=False) as mine:
        if not mine:
            raise ui.Fail('Trames-server уже открыт в другом окне')
        if not command:
            return menu.start()
        state = system.load_state()
        if command == 'check':
            return 1 if check.full(state, system.public_ip()) else 0
        if command == 'backup':
            return menu.make_backup()
        if command == 'restore':
            if len(argv) != 2:
                raise ui.Fail('Укажите файл: trames restore ФАЙЛ')
            state = backup.restore(argv[1])
        base.connect(state)
        ui.ok('Готово')
        return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except ui.Fail as error:
        ui.bad(str(error))
        sys.exit(1)
    except (ui.Cancel, KeyboardInterrupt):
        print()
        sys.exit(130)
