"""Маленький DNS-клиент: проверка записей A и NS без лишних программ."""
import secrets
import socket
import struct

A, NS = 1, 2
RESOLVERS = ('1.1.1.1', '8.8.8.8')


def _name(data, at):
    labels, end, jumps = [], None, 0
    while True:
        size = data[at]
        if size & 0xC0 == 0xC0:
            end = end or at + 2
            at = struct.unpack('!H', data[at:at + 2])[0] & 0x3FFF
            jumps += 1
            if jumps > 40:
                raise ValueError('loop')
            continue
        at += 1
        if not size:
            return '.'.join(labels).lower(), end or at
        labels.append(data[at:at + size].decode('ascii', 'replace'))
        at += size


def query(name, kind, server, recursive=True, timeout=4):
    """Возвращает (код ответа, [(имя, тип, значение)…]) из всех разделов ответа."""
    ident = secrets.randbits(16)
    question = b''.join(bytes([len(p)]) + p.encode('ascii') for p in name.strip('.').split('.')) + b'\0'
    packet = struct.pack('!6H', ident, 0x0100 if recursive else 0, 1, 0, 0, 0) + question + struct.pack('!2H', kind, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as link:
        link.settimeout(timeout)
        link.connect((server, 53))
        link.send(packet)
        data = link.recv(4096)
    head = struct.unpack('!6H', data[:12])
    if head[0] != ident:
        raise ValueError('чужой ответ')
    at, records = 12, []
    for _ in range(head[2]):
        at = _name(data, at)[1] + 4
    for _ in range(sum(head[3:6])):
        owner, at = _name(data, at)
        rtype, _, _, size = struct.unpack('!2HIH', data[at:at + 10])
        at += 10
        if rtype == A and size == 4:
            records.append((owner, A, socket.inet_ntoa(data[at:at + 4])))
        elif rtype == NS:
            records.append((owner, NS, _name(data, at)[0]))
        at += size
    return head[1] & 15, records


def _any(name, kind, servers=RESOLVERS, recursive=True):
    for server in servers:
        try:
            code, records = query(name, kind, server, recursive)
            if code in (0, 3):  # ответ есть: записи или «такого имени нет»
                return records
        except (OSError, ValueError, IndexError, struct.error):
            continue
    return None


def points(found):
    """«указывает на …» словами."""
    return f'указывает на {", ".join(found)}' if found else 'никуда не указывает'


def addresses(name):
    """Адреса имени. None – узнать не удалось."""
    found = _any(name, A)
    return None if found is None else sorted({value for _, kind, value in found if kind == A})


def delegation(name):
    """Кому отдана зона name. Спрашиваем серверы родительской зоны, сам сервер ещё может молчать."""
    parent = name.strip('.').lower()
    while '.' in parent:
        parent = parent.split('.', 1)[1]
        servers = [value for owner, kind, value in _any(parent, NS) or [] if kind == NS and owner == parent]
        hosts = [ip for server in servers[:3] for ip in (addresses(server) or [])[:1]]
        if hosts:
            found = _any(name, NS, hosts, recursive=False)
            if found is None:
                return None
            return sorted({value for owner, kind, value in found if kind == NS and owner == name.lower()})
    return None
