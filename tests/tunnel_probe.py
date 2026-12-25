"""Маленький клиент DNSTT / VayDNS для проверки: открывает страницу через туннель.

python3 tunnel_probe.py dnstt|vaydns СЕРВЕР[:ПОРТ] ЗОНА КЛЮЧ ЛОГИН ПАРОЛЬ АДРЕС ПОРТ ПУТЬ
Нужны пакеты: pip install kcp noiseprotocol. Для обычной работы сервера он не требуется."""
import base64
import os
import random
import socket
import struct
import sys
import time

from kcp import KCP
from noise.connection import Keypair, NoiseConnection

PROLOGUE = b'dnstt 2020-04-13'


class Tunnel:
    def __init__(self, mode, server, zone, key):
        host, _, port = server.partition(':')
        self.mode, self.address, self.zone = mode, (host, int(port or 53)), zone
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.settimeout(0.05)
        self.ident = os.urandom(8 if mode == 'dnstt' else 2)
        self.kcp = KCP(random.getrandbits(31), max_transmission=110, no_delay=True, update_interval=20,
                       no_congestion_control=True)
        self.kcp.include_outbound_handler(lambda _, data: self.query(bytes(data)))
        self.raw = self.plain = b''
        self.noise = NoiseConnection.from_name(b'Noise_NK_25519_ChaChaPoly_BLAKE2s')
        self.noise.set_as_initiator()
        self.noise.set_prologue(PROLOGUE)
        self.noise.set_keypair_from_public_bytes(Keypair.REMOTE_STATIC, bytes.fromhex(key))
        self.noise.start_handshake()
        self.message(self.noise.write_message())
        self.noise.read_message(self.read_message())

    def query(self, data=b''):
        body = self.ident
        if self.mode == 'dnstt':
            body += bytes([227]) + os.urandom(3) if data else bytes([232]) + os.urandom(8)
        elif not data:
            body += os.urandom(4)
        if data:
            body += bytes([len(data)]) + data
        text = base64.b32encode(body).decode().rstrip('=').lower()
        labels = [text[i:i + 63] for i in range(0, len(text), 63)] + self.zone.split('.')
        name = b''.join(bytes([len(p)]) + p.encode() for p in labels) + b'\0'
        packet = struct.pack('!6H', random.getrandbits(16), 0x0100, 1, 0, 0, 1) + name + struct.pack('!2H', 16, 1)
        self.udp.sendto(packet + b'\0' + struct.pack('!2HIH', 41, 4096, 0, 0), self.address)

    def pump(self):
        self.kcp.update()
        self.kcp.flush()
        self.query()
        try:
            data = self.udp.recv(4096)
        except TimeoutError:
            return
        if data[3] & 15 or not struct.unpack('!H', data[6:8])[0]:
            return
        at = 12
        while data[at]:
            at += data[at] + 1
        at += 5
        at = at + 2 if data[at] & 0xC0 else data.index(b'\0', at) + 1
        size = struct.unpack('!H', data[at + 8:at + 10])[0]
        text, end, payload = at + 10, at + 10 + size, b''
        while text < end:
            payload += data[text + 1:text + 1 + data[text]]
            text += 1 + data[text]
        while len(payload) >= 2:
            size = struct.unpack('!H', payload[:2])[0]
            if size:
                self.kcp.receive(payload[2:2 + size])
            payload = payload[2 + size:]
        for part in self.kcp.get_all_received():
            self.raw += bytes(part)

    def message(self, data):
        self.kcp.enqueue(struct.pack('!H', len(data)) + data)

    def read_message(self, limit=15):
        until = time.time() + limit
        while len(self.raw) < 2 or len(self.raw) < 2 + struct.unpack('!H', self.raw[:2])[0]:
            if time.time() > until:
                raise TimeoutError('туннель молчит')
            self.pump()
        size = struct.unpack('!H', self.raw[:2])[0]
        data, self.raw = self.raw[2:2 + size], self.raw[2 + size:]
        return bytes(data)

    # smux версии 2, один поток
    def frame(self, command, data=b''):
        self.message(self.noise.encrypt(struct.pack('<BBHI', 2, command, len(data), 3) + data))

    def read(self, want, got=b''):
        while len(got) < want:
            while len(self.plain) < 8 or len(self.plain) < 8 + struct.unpack('<H', self.plain[2:4])[0]:
                self.plain += self.noise.decrypt(self.read_message())
            size = struct.unpack('<H', self.plain[2:4])[0]
            command, data, self.plain = self.plain[1], self.plain[8:8 + size], self.plain[8 + size:]
            if command == 2:
                got += data
            elif command == 1:
                raise ConnectionError('сервер закрыл поток')
        return got


def fetch(mode, server, zone, key, user, password, host, port, path):
    link = Tunnel(mode, server, zone, key)
    link.frame(0)
    link.frame(2, b'\x05\x01\x02')
    if link.read(2) != b'\x05\x02':
        raise ConnectionError('сервер не просит логин')
    link.frame(2, bytes([1, len(user)]) + user.encode() + bytes([len(password)]) + password.encode())
    if link.read(2)[1] != 0:
        raise PermissionError('логин не принят')
    link.frame(2, b'\x05\x01\x00\x01' + socket.inet_aton(host) + struct.pack('!H', int(port)))
    if link.read(10)[1] != 0:
        raise ConnectionError('адрес недоступен')
    link.frame(2, f'GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n'.encode())
    return link.read(15)


if __name__ == '__main__':
    print(fetch(*sys.argv[1:]))
