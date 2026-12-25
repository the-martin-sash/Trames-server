"""Вывод в терминал: цвета, заставка, вопросы, таблицы."""
import getpass
import os
import shutil
import sys
import unicodedata

from . import VERSION

TEAL, BLUE = (0x14, 0xB8, 0xA6), (0x25, 0x63, 0xEB)


class Cancel(Exception):
    """Человек отказался или ввод закончился."""


class Fail(Exception):
    """Понятная ошибка: текст показывается как есть, без трассировки."""


def color_on():
    return sys.stdout.isatty() and os.environ.get('TERM', 'dumb') != 'dumb' and 'NO_COLOR' not in os.environ


def paint(text, code):
    return f'\033[{code}m{text}\033[0m' if color_on() else text


def bold(text): return paint(text, '1')
def dim(text): return paint(text, '2')
def green(text): return paint(text, '32')
def yellow(text): return paint(text, '33')
def red(text): return paint(text, '31')
def teal(text): return paint(text, '38;2;20;184;166')


def say(text=''):
    print(text, flush=True)


def step(text): say('\n' + bold(teal('▸ ' + text)))
def ok(text): say('  ' + green('✓') + ' ' + text)
def warn(text): say('  ' + yellow('!') + ' ' + text)
def bad(text): say('  ' + red('✗') + ' ' + text)
def info(text): say('  ' + text)


def width(text):
    """Ширина строки на экране (кириллица – 1, эмодзи и иероглифы – 2)."""
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in 'WF' else 1 for c in text)


def pad(text, size):
    return text + ' ' * max(0, size - width(text))


def gradient(line, total):
    if not color_on():
        return line
    out = []
    for i, char in enumerate(line):
        k = min(1.0, i / max(1, total - 1))
        r, g, b = (round(a + (z - a) * k) for a, z in zip(TEAL, BLUE))
        out.append(char if char == ' ' else f'\033[38;2;{r};{g};{b}m{char}')
    return ''.join(out) + '\033[0m'


# Буква «t», переходящая в следы: логотип Trames.
LOGO = (
    '    ▄██         ',
    '  ▀▀███▀▀       ',
    '    ███         ',
    '    ███    ▄▄   ',
    '    ▀███▀ ▀▀  ▄▄',
    '             ▀▀ ',
)
WORD = (
    '',
    '╺┳╸┏━┓┏━┓┏┳┓┏━╸┏━┓   ┏━┓┏━╸┏━┓╻ ╻┏━╸┏━┓',
    ' ┃ ┣┳┛┣━┫┃┃┃┣╸ ┗━┓╺━╸┗━┓┣╸ ┣┳┛┃┏┛┣╸ ┣┳┛',
    ' ╹ ╹┗╸╹ ╹╹ ╹┗━╸┗━┛   ┗━┛┗━╸╹┗╸┗┛ ┗━╸╹┗╸',
    '',
    '',
)


def banner(subtitle=''):
    columns = shutil.get_terminal_size((80, 24)).columns
    note = 'версия ' + VERSION + (' · ' + subtitle if subtitle else '')
    say()
    if columns >= 60:
        for left, right in zip(LOGO, WORD):
            say(' ' + gradient(pad(left, 18) + right, 58))
        say(' ' * 19 + dim(note))
    elif columns >= 42:
        for line in WORD[1:4]:
            say(' ' + gradient(line, 40))
        say(' ' + dim(note))
    else:
        say(' ' + bold(teal('Trames-server')) + ' ' + dim(note))
    say()


def ask(question, default='', check=None, secret=False):
    """Вопрос до правильного ответа. check возвращает значение или бросает ValueError."""
    prompt = f'  {question}' + (f' [{default}]' if default else '') + ': '
    while True:
        try:
            value = (getpass.getpass(prompt) if secret else input(prompt)).strip() or default
        except EOFError:
            raise Cancel from None
        if check is None:
            return value
        try:
            return check(value)
        except ValueError as error:
            warn(str(error))


def yes(question, default=True):
    def check(value):
        answer = value.lower()
        if answer in ('y', 'yes', 'д', 'да'):
            return True
        if answer in ('n', 'no', 'н', 'нет'):
            return False
        raise ValueError('Введите «да» или «нет»')
    return ask(question + ' (да/нет)', 'да' if default else 'нет', check)


def pause():
    try:
        input('\n  ' + dim('Enter – назад '))
    except EOFError:
        raise Cancel from None


def menu(title, rows, back='Назад'):
    """rows: (ключ, текст, пометка). Возвращает ключ или None."""
    say('\n ' + bold(title) + '\n')
    size = max((width(text) for _, text, _ in rows), default=0) + 3
    for key, text, note in rows:
        say(f'  {teal(key.rjust(2))}  {pad(text, size)}{note}')
    say(f'  {dim(" 0")}  {dim(back)}\n')
    keys = {key for key, _, _ in rows}

    def check(value):
        if value in ('0', ''):
            return None
        if value not in keys:
            raise ValueError('Такого пункта нет')
        return value
    return ask('Выбор', '', check)
