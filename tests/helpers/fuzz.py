"""Feeds valid, cut, extended, altered and random messages to every parser.

A parser may return or raise its own error. Anything else is a bug, and so is
accepting a message that was cut short. SECONDS and SEED can be overridden.
"""

import builtins
import copy
import io
import json
import os
import random
import struct
import sys
import time

sys.path.insert(0, '/usr/lib/validity-fprintd')

import validity_link as link
from validitysensor import replies

SECONDS = float(os.environ.get('SECONDS_EACH', 8))
SEED = int(os.environ.get('SEED', time.time_ns() % 2**32))
rng = random.Random(SEED)  # noqa: S311 - repeatable, not secret


def mutate(data):
    data = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        kind = rng.randrange(5)
        at = rng.randrange(len(data) + 1)
        if kind == 0:
            del data[at:]
        elif kind == 1:
            data[at:at] = rng.randbytes(rng.randint(1, 9))
        elif kind == 2:
            del data[at : at + rng.randint(1, 5)]
        elif at < len(data):
            data[at] = rng.choice((0, 1, 0x7F, 0xFF, data[at] ^ (1 << rng.randrange(8))))
    return bytes(data) if rng.random() < 0.95 else rng.randbytes(rng.randrange(80))


def fuzz(cases, allowed):
    """cases: name -> (parser, valid message, may be cut without being noticed)"""
    for name, (parse, valid, cut_ok) in cases.items():
        parse(valid)
        for size in range(len(valid)):
            try:
                parse(valid[:size])
            except allowed:
                continue
            assert cut_ok, f'{name} accepted {size} of {len(valid)} bytes'
    total = refused = 0
    end = time.monotonic() + SECONDS
    while time.monotonic() < end:
        for name, (parse, valid, _) in cases.items():
            for _ in range(200):
                message = mutate(valid)
                total += 1
                try:
                    parse(message)
                except allowed:
                    refused += 1
                except Exception as e:
                    raise SystemExit(f'{name}: {type(e).__name__}: {e} on {message.hex()}') from e
    print(f'{total} messages, {refused} refused, seed {SEED}')


def test_replies():
    sid = struct.pack('<BB6s5L', 1, 5, b'\0\0\0\0\0\5', 21, 1, 2, 3, 1000)
    identity = struct.pack('<LL', 3, len(sid)) + sid
    identity += b'\0' * (0x4C - len(identity))
    fields = b''.join(
        struct.pack('<HH', tag, len(value)) + value
        for tag, value in ((1, b'\x0a\0\0\0'), (3, b'\2\0'), (4, b'h' * 32))
    )
    parts = b''.join(
        struct.pack('<HH', tag, size) + b'm' * 0x34 + b'd' * size
        for tag, size in ((0, 40), (1, 8), (3, 32))
    )
    ok = b'\0\0'
    fuzz(
        {
            'status': (replies.status, ok, False),
            'storage': (
                replies.storage,
                ok + struct.pack('<HHHHHHHH', 3, 2, 11, 0, 10, 76, 11, 76) + b'StgWindsor\0',
                False,
            ),
            'user': (
                replies.user,
                ok + struct.pack('<HHHH4H', 10, 1, 0, len(identity), 20, 2, 3, 99) + identity,
                False,
            ),
            'sid': (replies.sid, struct.pack('<L', len(sid)) + sid, False),
            'record': (replies.record, ok + struct.pack('<HHHHxx', 9, 8, 3, 4) + b'data', False),
            'children': (
                replies.children,
                ok + struct.pack('<HHHHHxxHH', 9, 6, 3, 0, 1, 12, 8),
                False,
            ),
            'new record': (replies.new_record, ok + b'\1\0', False),
            'interrupt': (replies.interrupt, bytes.fromhex('03004300db'), True),
            'scan': (replies.scan, ok + struct.pack('<LHHHHL', 12, 1, 2, 3, 4, 0), False),
            'key': (replies.enrollment_key, ok + b'\1\2\3\4', False),
            'match': (replies.match, ok + struct.pack('<H', len(fields)) + fields, False),
            'enrollment': (replies.enrollment, ok + struct.pack('<H', len(parts)) + parts, False),
            'hello': (
                replies.server_hello,
                b'\3\3' + b'r' * 32 + b'\4sess' + b'\xc0\5\0',
                False,
            ),
            # Cutting between two records leaves whole records, so that is fine.
            'records': (replies.tls_records, b'\x14\3\3\0\1\1' + b'\x17\3\3\0\3abc', True),
        },
        replies.MalformedReply,
    )
    match = replies.match(ok + struct.pack('<H', len(fields)) + fields)
    assert match[:2] == (10, 2)
    twice = fields + fields[:8]
    try:
        replies.match(ok + struct.pack('<H', len(twice)) + twice)
    except replies.MalformedReply:
        pass
    else:
        raise SystemExit('a match naming two users was accepted')


def test_socket():
    def packet(**message):
        return json.dumps(message).encode()

    fuzz(
        {
            'request': (
                link.parse_request,
                packet(id=1, call='verify', uid=1000, finger='any'),
                False,
            ),
            'event': (
                link.parse_answer,
                packet(event='verify', op=1, status='verify-match', done=True),
                False,
            ),
            'reply': (link.parse_answer, packet(id=1, result=['left-thumb']), False),
            'error': (link.parse_answer, packet(id=1, error=['Internal', 'text']), False),
        },
        link.ProtocolError,
    )
    for parse, message in (
        (link.parse_request, packet(id=1, call='enroll', uid=1000, finger='any')),
        (link.parse_request, packet(id=True, call='cancel')),
        (link.parse_request, packet(id=1, call='verify', uid=1000, finger='any', extra=1)),
        (link.parse_answer, packet(id=1, result=['Unknown'])),
        (link.parse_answer, packet(event='verify', op=1, status='verify-match', done=False)),
    ):
        try:
            parse(message)
        except link.ProtocolError:
            continue
        raise SystemExit('accepted: ' + message.decode())


def test_tls():
    """A stand-in sensor completes the handshake, or misbehaves in one way."""
    import hmac
    from hashlib import sha256

    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    import validitysensor.usb  # noqa: F401 - before open() is replaced

    # Importing it reads the machine's name and serial number.
    real_open = builtins.open
    os.environ['CREDENTIALS_DIRECTORY'] = '/nonexistent'
    builtins.open = lambda *_args, **_kwargs: io.StringIO('SIMULATED')
    try:
        from validitysensor import tls as library
    finally:
        builtins.open = real_open

    def record(kind, data):
        return struct.pack('>BBBH', kind, 3, 3, len(data)) + data

    def handshake(kind, data):
        return bytes([kind]) + library.with_3bytes_size(data)

    class FakeSensor:
        def __init__(self, fault=None):
            self.fault = fault
            self.step = 0
            self.tls = copy.copy(library.tls)
            self.tls.usb = self
            self.tls.tls_cert = b'c' * 100
            self.tls.priv_key = ec.generate_private_key(ec.SECP256R1())
            self.tls.ecdh_q = ec.generate_private_key(ec.SECP256R1()).public_key()

        def sealed(self, kind, data):
            t = self.tls
            signed = data + hmac.new(t.validation_key, record(kind, data), sha256).digest()
            pad = 15 - len(signed) % 16
            signed += bytes([pad]) * (pad + 1)
            iv = os.urandom(16)
            enc = Cipher(algorithms.AES(t.decryption_key), modes.CBC(iv)).encryptor()
            return record(kind, iv + enc.update(signed) + enc.finalize())

        def cmd(self, _out):
            self.step += 1
            if self.step == 1:
                hello = b'\3\3' + b'r' * 32 + b'\0' + b'\xc0\5\0'
                return record(
                    0x16,
                    handshake(2, hello) + handshake(0xD, b'\x01\x40\0\0') + handshake(0xE, b''),
                )
            if self.step == 2:
                digest = self.tls.handshake_hash.copy().digest()
                proof = library.prf(self.tls.master_secret, b'server finished' + digest, 12)
                if self.fault == 'wrong proof':
                    proof = bytes(12)
                if self.fault == 'no finish':
                    return record(0x14, b'\1')
                if self.fault == 'finish in the clear':
                    return record(0x16, handshake(0x14, proof))
                if self.fault == 'data before finish':
                    return record(0x14, b'\1') + self.sealed(0x17, b'\0\0')
                return record(0x14, b'\1') + self.sealed(0x16, handshake(0x14, proof))
            return self.reply

    good = FakeSensor()
    good.tls.open()
    good.reply = good.sealed(0x17, b'\0\0hello')
    assert good.tls.app(b'x') == b'\0\0hello'

    def refused(name, action):
        try:
            action()
        except replies.MalformedReply:
            print('refused:', name)
            return
        raise SystemExit('accepted: ' + name)

    for fault in ('no finish', 'finish in the clear', 'data before finish', 'wrong proof'):
        refused(fault, FakeSensor(fault).tls.open)

    def ask(reply):
        good.reply = reply
        return good.tls.app(b'x')

    refused('unencrypted reply', lambda: ask(record(0x17, b'\0\0hello')))
    refused('second handshake', lambda: ask(good.sealed(0x16, handshake(0xE, b''))))
    sealed = good.sealed(0x17, b'\0\0hello')
    for i in range(5, len(sealed)):
        altered = bytearray(sealed)
        altered[i] ^= 1
        # The padding itself is not signed, only its length matters.
        try:
            assert ask(bytes(altered)) == b'\0\0hello', f'altered byte {i} was believed'
        except replies.MalformedReply:
            pass
    fuzz({'application data': (ask, sealed, True)}, replies.MalformedReply)


globals()['test_' + sys.argv[1]]()
