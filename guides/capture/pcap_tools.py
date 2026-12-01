#!/usr/bin/env python3
"""pcap_tools.py - read a pcapng from `pktmon etl2pcap` and inspect RO traffic.

Sub-commands
------------
    flows   list TCP flows (optionally only one port/host), payload-sorted
    frames  walk one server port and print the RO frame header of each packet
    hex     hexdump the first N bytes of packets on one port

Only the standard library is used. pktmon logs the same packet at several NDIS
layers, so every packet is de-duplicated by (src, sport, seq, len).

Examples
--------
    python pcap_tools.py flows  capture.pcapng
    python pcap_tools.py flows  capture.pcapng --port 6900
    python pcap_tools.py frames capture.pcapng --port 6900
    python pcap_tools.py hex    capture.pcapng --port 6900 --limit 40
"""
from __future__ import annotations

import argparse
import struct
import sys

# ---------------------------------------------------------------- pcapng ----

def read_pcapng(path):
    with open(path, 'rb') as fh:
        data = fh.read()
    pos = 0
    endian = '<'
    linktype = None
    packets = []
    while pos + 12 <= len(data):
        btype = struct.unpack_from('<I', data, pos)[0]
        if btype == 0x0A0D0D0A:                       # section header
            bom = struct.unpack_from('<I', data, pos + 8)[0]
            endian = '<' if bom == 0x1A2B3C4D else '>'
        blen = struct.unpack_from(endian + 'I', data, pos + 4)[0]
        if blen < 12 or pos + blen > len(data):
            break
        body = data[pos + 8:pos + blen - 4]
        if btype == 0x00000001:                       # interface description
            linktype = struct.unpack_from(endian + 'H', body, 0)[0]
        elif btype == 0x00000006:                     # enhanced packet
            _if, tsh, tsl, caplen, _orig = struct.unpack_from(endian + 'IIIII', body, 0)
            ts = ((tsh << 32) | tsl) / 1e6
            packets.append((ts, body[20:20 + caplen]))
        pos += blen
    return linktype, packets


# ------------------------------------------------------------- decoding ----

def parse_eth(pkt):
    if len(pkt) < 14:
        return None
    etype = struct.unpack_from('>H', pkt, 12)[0]
    off = 14
    while etype in (0x8100, 0x88A8) and len(pkt) >= off + 4:
        etype = struct.unpack_from('>H', pkt, off + 2)[0]
        off += 4
    return etype, off


def parse_ipv4(pkt, off):
    if len(pkt) < off + 20:
        return None
    ihl = (pkt[off] & 0x0F) * 4
    total = struct.unpack_from('>H', pkt, off + 2)[0]
    return {
        'off': off, 'ihl': ihl, 'total': total, 'proto': pkt[off + 9],
        'src': '.'.join(str(b) for b in pkt[off + 12:off + 16]),
        'dst': '.'.join(str(b) for b in pkt[off + 16:off + 20]),
        'payload_off': off + ihl,
    }


def parse_tcp(pkt, ip):
    o = ip['payload_off']
    if len(pkt) < o + 20:
        return None
    sport, dport = struct.unpack_from('>HH', pkt, o)
    seq = struct.unpack_from('>I', pkt, o + 4)[0]
    off_flags = struct.unpack_from('>H', pkt, o + 12)[0]
    doff = (off_flags >> 12) * 4
    start = o + doff
    end = ip['off'] + ip['total'] if ip['total'] else len(pkt)
    return {'sport': sport, 'dport': dport, 'seq': seq,
            'flags': off_flags & 0x1FF, 'payload': pkt[start:end]}


def load(path):
    linktype, packets = read_pcapng(path)
    out = []
    for ts, pkt in packets:
        eth = parse_eth(pkt)
        if not eth or eth[0] != 0x0800:
            continue
        ip = parse_ipv4(pkt, eth[1])
        if not ip or ip['proto'] != 6:
            continue
        tcp = parse_tcp(pkt, ip)
        if not tcp:
            continue
        out.append((ts, ip, tcp))
    return linktype, out


def flows(packets):
    """Normalise direction using the SYN sender; reassemble by sequence."""
    conns = {}
    for ts, ip, tcp in packets:
        a = (ip['src'], tcp['sport'])
        b = (ip['dst'], tcp['dport'])
        key = tuple(sorted((a, b)))
        c = conns.setdefault(key, {'client': None, 'syn_seen': False, 'dirs': {'c2s': {}, 's2c': {}}, 'ts': ts})
        is_syn = (tcp['flags'] & 0x12) == 0x02        # SYN without ACK
        if is_syn and not c['syn_seen']:
            c['client'] = a
            c['syn_seen'] = True
        elif c['client'] is None:
            c['client'] = a
        d = 'c2s' if a == c['client'] else 's2c'
        if tcp['payload']:
            c['dirs'][d][tcp['seq']] = tcp['payload']
    out = {}
    for key, c in conns.items():
        out[key] = {
            'client': c['client'],
            'c2s': b''.join(v for _, v in sorted(c['dirs']['c2s'].items())),
            's2c': b''.join(v for _, v in sorted(c['dirs']['s2c'].items())),
            'ts': c['ts'],
        }
    return out


# --------------------------------------------------------------- output ----

def cmd_flows(args):
    linktype, packets = load(args.file)
    conns = flows(packets)
    print(f'{args.file}: {len(packets)} TCP packets, linktype={linktype}')
    rows = []
    for key, c in conns.items():
        client, server = c['client'], [p for p in key if p != c['client']][0]
        if args.port and args.port not in (server[1],):
            continue
        if args.ip and args.ip not in (server[0],):
            continue
        rows.append((len(c['c2s']) + len(c['s2c']), client, server, c))
    rows.sort(reverse=True)
    for total, client, server, c in rows:
        print(f'  {client[0]}:{client[1]} -> {server[0]}:{server[1]}'
              f'   c2s={len(c["c2s"]):,} B  s2c={len(c["s2c"]):,} B')
    return 0


FIXED = {
    0x0064: 55, 0x0065: 17, 0x0066: 3, 0x007D: 2, 0x0360: 6, 0x09A1: 2,
    0x0AF5: 8, 0x0825: 8, 0x0436: 23, 0x00B0: None, 0x007F: 6,
}


def split_frames(blob):
    """Split a reassembled stream. Uses the u16 length at +2 when it is
    plausible, else a small table of fixed-length RO packets, else the rest."""
    frames = []
    pos = 0
    while pos + 4 <= len(blob):
        op, ln = struct.unpack_from('<HH', blob, pos)
        if op in FIXED and FIXED[op]:
            ln = FIXED[op]
        if ln < 4 or pos + ln > len(blob):
            frames.append((op, len(blob) - pos, blob[pos:]))
            break
        frames.append((op, ln, blob[pos:pos + ln]))
        pos += ln
    return frames


def cmd_frames(args):
    _, packets = load(args.file)
    conns = flows(packets)
    seen = set()
    rows = []
    for key, c in conns.items():
        server = [p for p in key if p != c['client']][0]
        if args.port and server[1] != args.port:
            continue
        if args.ip and server[0] != args.ip:
            continue
        for d in ('c2s', 's2c'):
            blob = c[d]
            if not blob or (key, d) in seen:
                continue
            seen.add((key, d))
            for op, ln, raw in split_frames(blob):
                rows.append((server[0], server[1], d, op, ln, raw))
    rows.sort(key=lambda r: (r[0], r[1]))
    for server, port, d, op, ln, raw in rows[:args.limit]:
        print(f'{server}:{port} {d} op=0x{op:04X} len={ln:4d}  {raw[:32].hex(" ")}')
    if len(rows) > args.limit:
        print(f'... {len(rows) - args.limit} more frames')
    return 0


def cmd_hex(args):
    _, packets = load(args.file)
    seen = set()
    n = 0
    for ts, ip, tcp in packets:
        if args.port not in (tcp['sport'], tcp['dport']) or not tcp['payload']:
            continue
        sig = (ip['src'], tcp['sport'], tcp['seq'], len(tcp['payload']))
        if sig in seen:
            continue
        seen.add(sig)
        d = 'C2S' if tcp['sport'] > 1024 and tcp['dport'] == args.port else \
            ('S2C' if tcp['sport'] == args.port else '?')
        print(f'{ts:10.3f} {d} {len(tcp["payload"]):5d} B  {tcp["payload"][:args.len].hex(" ")}')
        n += 1
        if n >= args.limit:
            break
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)

    f = sub.add_parser('flows')
    f.add_argument('file')
    f.add_argument('--port', type=int)
    f.add_argument('--ip')
    f.set_defaults(func=cmd_flows)

    fr = sub.add_parser('frames')
    fr.add_argument('file')
    fr.add_argument('--port', type=int, required=True)
    fr.add_argument('--ip')
    fr.add_argument('--limit', type=int, default=60)
    fr.set_defaults(func=cmd_frames)

    h = sub.add_parser('hex')
    h.add_argument('file')
    h.add_argument('--port', type=int, required=True)
    h.add_argument('--limit', type=int, default=40)
    h.add_argument('--len', type=int, default=48)
    h.set_defaults(func=cmd_hex)

    args = ap.parse_args()
    return args.func(args)


if __name__ == '__main__':
    sys.exit(main())
