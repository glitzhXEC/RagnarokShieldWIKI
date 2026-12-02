#!/usr/bin/env python3
"""Minimal Eternal-Origin OOB helper for OpenKore.

Started by plugins/eoPlayGuard/eoPlayGuard.pl after login.  It reproduces the
two out-of-band channels seen in the live capture:

  1. Assist HTTP: POST http://<game-host>:3000/userconfig/load
     multipart/form-data: AID=<account id>, WorldName=<server name>
  2. Monitor WebSocket: GET /ws?user=<account> to 168.222.60.37:8080
     (no token; keep the socket open, answer pings, answer `screencap`)

`screencap` is answered with a synthetic all-black PNG encrypted exactly like
PlayGuard's `moniter.enc`: AES-256-GCM, no AAD, blob =
nonce(12) || tag(16) || ciphertext, uploaded as multipart/form-data to
POST /screenshot.  The Hwban/map_cache channel remains optional and only does
the WS handshake because its initial auth frame was not captured.

Run standalone for testing:
    python oob.py --user test --aid 1 --world "Eternal Origin Era" \
        --monitor-host 127.0.0.1 --monitor-port 18080 \
        --assist-host 127.0.0.1 --assist-port 13000 --minutes 1
"""
from __future__ import annotations

import argparse
import base64
import os
import re
import select
import socket
import struct
import sys
import time
import urllib.parse
import zlib

LOG = None
QUIET = False

# PlayGuard monitor (`moniter.enc`) and Hwban (`screenshot.enc`) keys.
MONITOR_KEY = bytes.fromhex(
    '2def63a892f3e85eb670fbc3c0c024ac2f0bb79ea74e8cdba09a2a52f8db62bf')
MONITOR_BOUNDARY = '----PlayGuardMoniterBoundary7MA4YWxkTrZu0gW'
HWBAN_KEY = bytes.fromhex(
    'a3fcc6a157a2d1b052887e8b6203be1fcca4b4af66a8a8531a3ee3d04ed19be1')
HWBAN_BOUNDARY = '----SkynetBoundary7MA4YWxkTrZu0gW'

# --------------------------------------------------------------- AES-256-GCM
_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
_RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]
_R128 = 0xE1000000000000000000000000000000


def _xtime(a: int) -> int:
    a &= 0xFF
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF


def _sub_word(w: int) -> int:
    return ((_SBOX[(w >> 24) & 0xFF] << 24) | (_SBOX[(w >> 16) & 0xFF] << 16)
            | (_SBOX[(w >> 8) & 0xFF] << 8) | _SBOX[w & 0xFF])


def _expand_key(key: bytes) -> list:
    if len(key) != 32:
        raise ValueError('AES-256 key must be 32 bytes')
    w = list(struct.unpack('>8I', key))
    for i in range(8, 60):
        t = w[i - 1]
        if i % 8 == 0:
            t = ((t << 8) & 0xFFFFFFFF) | (t >> 24)
            t = _sub_word(t) ^ (_RCON[i // 8 - 1] << 24)
        elif i % 8 == 4:
            t = _sub_word(t)
        w.append((w[i - 8] ^ t) & 0xFFFFFFFF)
    return w


def _mix_column(a: int) -> int:
    b0, b1, b2, b3 = (a >> 24) & 0xFF, (a >> 16) & 0xFF, (a >> 8) & 0xFF, a & 0xFF
    t = b0 ^ b1 ^ b2 ^ b3
    u = b0
    b0 ^= t ^ _xtime(b0 ^ b1)
    b1 ^= t ^ _xtime(b1 ^ b2)
    b2 ^= t ^ _xtime(b2 ^ b3)
    b3 ^= t ^ _xtime(b3 ^ u)
    return ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) & 0xFFFFFFFF


def _encrypt_block(w: list, block: bytes) -> bytes:
    s = list(struct.unpack('>4I', block))
    for i in range(4):
        s[i] ^= w[i]
    for rnd in range(1, 14):
        t = [0, 0, 0, 0]
        t[0] = ((_SBOX[(s[0] >> 24) & 0xFF] << 24) | (_SBOX[(s[1] >> 16) & 0xFF] << 16)
                | (_SBOX[(s[2] >> 8) & 0xFF] << 8) | _SBOX[s[3] & 0xFF])
        t[1] = ((_SBOX[(s[1] >> 24) & 0xFF] << 24) | (_SBOX[(s[2] >> 16) & 0xFF] << 16)
                | (_SBOX[(s[3] >> 8) & 0xFF] << 8) | _SBOX[s[0] & 0xFF])
        t[2] = ((_SBOX[(s[2] >> 24) & 0xFF] << 24) | (_SBOX[(s[3] >> 16) & 0xFF] << 16)
                | (_SBOX[(s[0] >> 8) & 0xFF] << 8) | _SBOX[s[1] & 0xFF])
        t[3] = ((_SBOX[(s[3] >> 24) & 0xFF] << 24) | (_SBOX[(s[0] >> 16) & 0xFF] << 16)
                | (_SBOX[(s[1] >> 8) & 0xFF] << 8) | _SBOX[s[2] & 0xFF])
        s = [_mix_column(v) for v in t]
        for i in range(4):
            s[i] ^= w[rnd * 4 + i]
    t = [0, 0, 0, 0]
    t[0] = ((_SBOX[(s[0] >> 24) & 0xFF] << 24) | (_SBOX[(s[1] >> 16) & 0xFF] << 16)
            | (_SBOX[(s[2] >> 8) & 0xFF] << 8) | _SBOX[s[3] & 0xFF])
    t[1] = ((_SBOX[(s[1] >> 24) & 0xFF] << 24) | (_SBOX[(s[2] >> 16) & 0xFF] << 16)
            | (_SBOX[(s[3] >> 8) & 0xFF] << 8) | _SBOX[s[0] & 0xFF])
    t[2] = ((_SBOX[(s[2] >> 24) & 0xFF] << 24) | (_SBOX[(s[3] >> 16) & 0xFF] << 16)
            | (_SBOX[(s[0] >> 8) & 0xFF] << 8) | _SBOX[s[1] & 0xFF])
    t[3] = ((_SBOX[(s[3] >> 24) & 0xFF] << 24) | (_SBOX[(s[0] >> 16) & 0xFF] << 16)
            | (_SBOX[(s[1] >> 8) & 0xFF] << 8) | _SBOX[s[2] & 0xFF])
    for i in range(4):
        t[i] ^= w[56 + i]
    return struct.pack('>4I', *t)


def _gf_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ _R128 if v & 1 else v >> 1
    return z


def _ghash(h: int, data: bytes) -> int:
    y = 0
    for off in range(0, len(data), 16):
        block = data[off:off + 16].ljust(16, b'\0')
        y ^= int.from_bytes(block, 'big')
        y = _gf_mul(y, h)
    y ^= len(data) * 8
    return _gf_mul(y, h)


def gcm_encrypt(key: bytes, nonce: bytes, plain: bytes):
    """AES-256-GCM, no AAD.  Returns (ciphertext, 16-byte tag)."""
    w = _expand_key(key)
    h = int.from_bytes(_encrypt_block(w, b'\0' * 16), 'big')
    mask = int.from_bytes(_encrypt_block(w, nonce + b'\0\0\0\1'), 'big')
    ct = bytearray()
    counter = 2
    for off in range(0, len(plain), 16):
        block = plain[off:off + 16]
        ks = _encrypt_block(w, nonce + struct.pack('>I', counter))
        ct.extend(a ^ b for a, b in zip(block, ks))
        counter += 1
    tag = _ghash(h, bytes(ct)) ^ mask
    return bytes(ct), tag.to_bytes(16, 'big')


def encrypt_screenshot(key: bytes, plain: bytes, nonce: bytes = None) -> bytes:
    """PlayGuard blob: nonce(12) || tag(16) || ciphertext."""
    nonce = nonce or os.urandom(12)
    ct, tag = gcm_encrypt(key, nonce, plain)
    return nonce + tag + ct


_BLACK_PNG = None


def black_png(width: int = 1280, height: int = 720) -> bytes:
    """Small all-black RGB PNG; cached after the first call."""
    global _BLACK_PNG
    if _BLACK_PNG is None:
        raw = (b'\x00' * (width * 3 + 1)) * height

        def chunk(tag: bytes, data: bytes) -> bytes:
            return (struct.pack('>I', len(data)) + tag + data
                    + struct.pack('>I', zlib.crc32(tag + data) & 0xFFFFFFFF))

        _BLACK_PNG = (b'\x89PNG\r\n\x1a\n'
                      + chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0))
                      + chunk(b'IDAT', zlib.compress(raw, 9))
                      + chunk(b'IEND', b''))
    return _BLACK_PNG


def log(msg: str) -> None:
    line = time.strftime('%Y-%m-%d %H:%M:%S ') + msg
    if LOG:
        try:
            with open(LOG, 'a', encoding='utf-8') as fh:
                fh.write(line + '\n')
        except OSError:
            pass
    if not QUIET:
        try:
            print(line, flush=True)
        except Exception:
            pass


# ----------------------------------------------------------------- assist HTTP
def assist_post(host: str, port: int, aid: int, world: str, timeout: float = 5.0) -> bool:
    boundary = '------------------------' + os.urandom(12).hex()
    body = (
        f'--{boundary}\r\n'
        f'Content-Disposition: form-data; name="AID"\r\n\r\n'
        f'{aid}\r\n'
        f'--{boundary}\r\n'
        f'Content-Disposition: form-data; name="WorldName"\r\n\r\n'
        f'{world}\r\n'
        f'--{boundary}--\r\n'
    ).encode('utf-8')
    head = (
        f'POST /userconfig/load HTTP/1.1\r\n'
        f'Host: {host}:{port}\r\n'
        f'Accept: */*\r\n'
        f'Connection: close\r\n'
        f'Content-Length: {len(body)}\r\n'
        f'Content-Type: multipart/form-data; boundary={boundary}\r\n'
        f'\r\n'
    ).encode('ascii')
    try:
        s = socket.create_connection((host, port), timeout)
        s.settimeout(timeout)
        s.sendall(head + body)
        try:
            resp = s.recv(512)
        except socket.timeout:
            resp = b''
        s.close()
        status = resp.split(b'\r\n', 1)[0].decode('latin-1', 'replace') if resp else '(no response)'
        log(f'assist: POST /userconfig/load -> {status}')
        return True
    except OSError as exc:
        log(f'assist: failed: {exc}')
        return False


# ---------------------------------------------------------- screenshot upload
def screenshot_post(host: str, port: int, user: str, flag: int, blob: bytes,
                    filename: str, boundary: str, timeout: float = 10.0):
    """POST an encrypted screenshot as multipart/form-data to /screenshot."""
    preamble = (
        f'--{boundary}\r\n'
        f'Content-Disposition: form-data; name="username"\r\n\r\n'
        f'{user}\r\n'
        f'--{boundary}\r\n'
        f'Content-Disposition: form-data; name="flag"\r\n\r\n'
        f'{int(flag)}\r\n'
        f'--{boundary}\r\n'
        f'Content-Disposition: form-data; name="image"; filename="{filename}"\r\n'
        f'Content-Type: application/octet-stream\r\n\r\n'
    ).encode('utf-8')
    body = preamble + blob + f'\r\n--{boundary}--\r\n'.encode('ascii')
    head = (
        f'POST /screenshot HTTP/1.1\r\n'
        f'Host: {host}:{port}\r\n'
        f'Accept: */*\r\n'
        f'Connection: close\r\n'
        f'Content-Length: {len(body)}\r\n'
        f'Content-Type: multipart/form-data; boundary={boundary}\r\n'
        f'\r\n'
    ).encode('ascii')
    try:
        s = socket.create_connection((host, port), timeout)
        s.settimeout(timeout)
        s.sendall(head + body)
        try:
            resp = s.recv(512)
        except socket.timeout:
            resp = b''
        s.close()
        status = resp.split(b'\r\n', 1)[0].decode('latin-1', 'replace') if resp else '(no response)'
        return True, status
    except OSError as exc:
        return False, f'failed: {exc}'


# ------------------------------------------------------------- websocket client
def _ws_frame(opcode: int, payload: bytes) -> bytes:
    mask = os.urandom(4)
    n = len(payload)
    if n < 126:
        head = bytes([0x80 | opcode, 0x80 | n])
    elif n < 65536:
        head = bytes([0x80 | opcode, 0x80 | 126]) + struct.pack('>H', n)
    else:
        head = bytes([0x80 | opcode, 0x80 | 127]) + struct.pack('>Q', n)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return head + mask + masked


def ws_connect(host: str, port: int, path: str, timeout: float = 10.0):
    s = socket.create_connection((host, port), timeout)
    key = base64.b64encode(os.urandom(16)).decode('ascii')
    req = (
        f'GET {path} HTTP/1.1\r\n'
        f'Host: {host}:{port}\r\n'
        f'Upgrade: websocket\r\n'
        f'Connection: Upgrade\r\n'
        f'Sec-WebSocket-Key: {key}\r\n'
        f'Sec-WebSocket-Version: 13\r\n'
        f'\r\n'
    ).encode('ascii')
    s.sendall(req)
    buf = b''
    while b'\r\n\r\n' not in buf:
        data = s.recv(4096)
        if not data:
            raise OSError('closed during handshake')
        buf += data
    head, _, rest = buf.partition(b'\r\n\r\n')
    first = head.split(b'\r\n', 1)[0]
    if b' 101 ' not in first:
        raise OSError(f'handshake failed: {first.decode("latin-1", "replace")}')
    s.setblocking(False)
    return s, rest


def _send_all(sock: socket.socket, data: bytes, timeout: float = 5.0) -> None:
    """Send all bytes on a non-blocking socket using select()."""
    view = memoryview(data)
    sent = 0
    deadline = time.time() + timeout
    while sent < len(data):
        rem = deadline - time.time()
        if rem <= 0:
            raise TimeoutError('socket send timeout')
        _, w, _ = select.select([], [sock], [], rem)
        if not w:
            raise TimeoutError('socket send timeout')
        try:
            n = sock.send(view[sent:])
        except BlockingIOError:
            continue
        if n == 0:
            raise OSError('socket closed during send')
        sent += n


def ws_loop(sock: socket.socket, initial: bytes, minutes: float = 120.0,
            user: str = '', upload_host: str = '', upload_port: int = 0,
            aes_key: bytes = None, boundary: str = '',
            filename: str = 'moniter.enc') -> None:
    buf = bytearray(initial)
    deadline = time.time() + minutes * 60
    last_ping = 0.0
    while time.time() < deadline:
        r, _, _ = select.select([sock], [], [], 1.0)
        if not r:
            if time.time() - last_ping > 30:
                try:
                    _send_all(sock, _ws_frame(0x9, b'eo'))
                except OSError:
                    break
                last_ping = time.time()
            continue
        try:
            data = sock.recv(65536)
        except BlockingIOError:
            continue
        except OSError:
            break
        if not data:
            log('monitor: closed by server')
            break
        buf.extend(data)
        while len(buf) >= 2:
            b1, b2 = buf[0], buf[1]
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            n = b2 & 0x7F
            off = 2
            if n == 126:
                if len(buf) < 4:
                    break
                n = struct.unpack('>H', bytes(buf[2:4]))[0]
                off = 4
            elif n == 127:
                if len(buf) < 10:
                    break
                n = struct.unpack('>Q', bytes(buf[2:10]))[0]
                off = 10
            if n > 16 * 1024 * 1024:
                log(f'monitor: oversized frame ({n} B), closing')
                return
            if masked:
                if len(buf) < off + 4:
                    break
                mask = bytes(buf[off:off + 4])
                off += 4
            if len(buf) < off + n:
                break
            payload = bytes(buf[off:off + n])
            if masked:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            del buf[:off + n]

            if opcode == 0x9:  # ping
                try:
                    _send_all(sock, _ws_frame(0xA, payload))
                except OSError:
                    return
            elif opcode == 0x8:  # close
                log('monitor: close frame')
                return
            elif opcode in (0x1, 0x2):
                try:
                    txt = payload.decode('utf-8', 'replace')
                except Exception:
                    txt = ''
                if 'screencap' in txt.lower():
                    match = re.search(r'"flag"\s*:\s*"?(\d+)', txt)
                    flag = int(match.group(1)) if match else 0
                    log(f'monitor: screencap command (flag={flag})')
                    if aes_key and upload_host and upload_port and boundary:
                        try:
                            blob = encrypt_screenshot(aes_key, black_png())
                            ok, status = screenshot_post(
                                upload_host, upload_port, user, flag, blob,
                                filename, boundary)
                            log(f'monitor: POST /screenshot -> {status} '
                                f'(flag={flag} enc={len(blob)})')
                        except Exception as exc:
                            log(f'monitor: screenshot failed: {exc}')
                    else:
                        log('monitor: screencap ignored (no upload target)')
                    continue
                if len(txt) > 200:
                    txt = txt[:200] + '...'
                log(f'monitor: frame op={opcode} len={len(payload)} text={txt!r}')
            else:
                log(f'monitor: frame op={opcode} len={len(payload)}')


def ws_monitor(host: str, port: int, user: str, minutes: float,
               aes_key: bytes = MONITOR_KEY, boundary: str = MONITOR_BOUNDARY,
               filename: str = 'moniter.enc') -> None:
    path = '/ws?user=' + urllib.parse.quote(user, safe='')
    try:
        sock, rest = ws_connect(host, port, path)
    except OSError as exc:
        log(f'monitor: connect failed: {exc}')
        return
    log(f'monitor: connected to {host}:{port} (idle keepalive)')
    try:
        ws_loop(sock, rest, minutes, user, host, port,
                aes_key, boundary, filename)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def main() -> int:
    global LOG, QUIET
    ap = argparse.ArgumentParser()
    ap.add_argument('--user', required=True)
    ap.add_argument('--aid', type=int, default=0)
    ap.add_argument('--world', default='Eternal Origin Era')
    ap.add_argument('--monitor-host', default='168.222.60.37')
    ap.add_argument('--monitor-port', type=int, default=8080)
    ap.add_argument('--assist-host', default='168.222.60.40')
    ap.add_argument('--assist-port', type=int, default=3000)
    ap.add_argument('--hwban-host', default='168.222.20.58')
    ap.add_argument('--hwban-port', type=int, default=8080)
    ap.add_argument('--assist-only', action='store_true')
    ap.add_argument('--monitor-only', action='store_true')
    ap.add_argument('--hwban', action='store_true',
                    help='also open the Hwban WS handshake (no data yet)')
    ap.add_argument('--minutes', type=float, default=120)
    ap.add_argument('--log', default='plugins/eoPlayGuard/oob.log')
    ap.add_argument('--quiet', action='store_true')
    args = ap.parse_args()

    LOG = args.log
    QUIET = args.quiet
    log(f'oob: start user_len={len(args.user)} aid={args.aid} world={args.world!r}')

    do_assist = not args.monitor_only
    do_monitor = not args.assist_only

    if do_assist and args.aid:
        assist_post(args.assist_host, args.assist_port, args.aid, args.world)
    elif do_assist:
        log('assist: skipped (no AID)')

    if do_monitor:
        if args.hwban:
            # Handshake only; the 4x32-char HWID message format is not captured.
            try:
                s, rest = ws_connect(args.hwban_host, args.hwban_port,
                                     '/ws?user=' + urllib.parse.quote(args.user, safe=''))
                log(f'hwban: connected to {args.hwban_host}:{args.hwban_port} (handshake only)')
                s.close()
            except OSError as exc:
                log(f'hwban: connect failed: {exc}')
        ws_monitor(args.monitor_host, args.monitor_port, args.user, args.minutes)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())



