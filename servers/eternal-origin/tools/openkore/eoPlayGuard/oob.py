#!/usr/bin/env python3
"""Minimal Eternal-Origin OOB helper for OpenKore.

Started by plugins/eoPlayGuard/eoPlayGuard.pl after login.  It reproduces the
two out-of-band channels seen in the live capture:

  1. Assist HTTP: POST http://<game-host>:3000/userconfig/load
     multipart/form-data: AID=<account id>, WorldName=<server name>
  2. Monitor WebSocket: GET /ws?user=<account> to 168.222.60.37:8080
     (no token; keep the socket open, answer pings, log text commands)

It does NOT fake screenshots yet.  The Hwban/map_cache channel is optional and
disabled by default because its message format was not captured.

Run standalone for testing:
    python oob.py --user test --aid 1 --world "Eternal Origin Era" \
        --monitor-host 127.0.0.1 --monitor-port 18080 \
        --assist-host 127.0.0.1 --assist-port 13000 --minutes 1
"""
from __future__ import annotations

import argparse
import base64
import os
import select
import socket
import struct
import sys
import time
import urllib.parse

LOG = None
QUIET = False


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


def ws_loop(sock: socket.socket, initial: bytes, minutes: float = 120.0) -> None:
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
                if len(txt) > 200:
                    txt = txt[:200] + '...'
                log(f'monitor: frame op={opcode} len={len(payload)} text={txt!r}')
            else:
                log(f'monitor: frame op={opcode} len={len(payload)}')


def ws_monitor(host: str, port: int, user: str, minutes: float) -> None:
    path = '/ws?user=' + urllib.parse.quote(user, safe='')
    try:
        sock, rest = ws_connect(host, port, path)
    except OSError as exc:
        log(f'monitor: connect failed: {exc}')
        return
    log(f'monitor: connected to {host}:{port} (idle keepalive)')
    try:
        ws_loop(sock, rest, minutes)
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



