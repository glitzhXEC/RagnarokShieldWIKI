#!/usr/bin/env python3
"""Compare OpenKore's packet trace with the official Eternal-Origin sequence.

Input: plugins/eoPlayGuard/packets.log (written by the eoPlayGuard plugin).
Each line: <epoch> <S|R> <OPCODE> <LEN>

The official client sequence observed in the live capture:

  login : 0064, 5567, 5560
  char  : 0065, 09A1, 09A1, 09A1, 0066
  map   : 0436, 5561, 5568, 007D, 0360, 0360, 035F, 0368

The tool checks that each template appears in order (as a subsequence) and
reports the missing/extra packets around it.  No payload is read or printed.
"""
from __future__ import annotations

import argparse
import sys

TEMPLATES = {
    'login': ['0064', '5567', '5560'],
    'char': ['0065', '09A1', '09A1', '09A1', '0066'],
    'map': ['0436', '5561', '5568', '007D', '0360', '0360', '035F', '0368'],
}


def read_log(path: str):
    sent, recv = [], []
    with open(path, encoding='utf-8', errors='replace') as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 4:
                continue
            _, direction, op, length = parts[:4]
            try:
                entry = (op.upper().zfill(4), int(length))
            except ValueError:
                continue
            (sent if direction == 'S' else recv).append(entry)
    return sent, recv


def subseq(seq, tpl):
    """Return (ok, positions) for tpl as an ordered subsequence of seq."""
    pos, j = [], 0
    for i, (op, _) in enumerate(seq):
        if j < len(tpl) and op == tpl[j]:
            pos.append(i)
            j += 1
    return j == len(tpl), pos


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('log', help='packets.log from plugins/eoPlayGuard')
    args = ap.parse_args()

    sent, recv = read_log(args.log)
    print(f'sent={len(sent)} recv={len(recv)}')

    ok_all = True
    for name, tpl in TEMPLATES.items():
        ok, pos = subseq(sent, tpl)
        print(f'{name:5s} template {"OK" if ok else "MISSING"}')
        if not ok:
            ok_all = False
            # show which template items were found
            found = [sent[p][0] for p in pos]
            print(f'      found: {" ".join(found)}')
        if pos:
            a, b = pos[0], pos[-1]
            extras = [op for op, _ in sent[a:b + 1] if op not in tpl]
            if extras:
                print(f'      extra between: {" ".join(extras)}')

    # Show the first 40 sent packets for manual comparison.
    print('sent sequence (first 40):')
    print('  ' + ' '.join(op for op, _ in sent[:40]))
    print('recv sequence (first 40):')
    print('  ' + ' '.join(op for op, _ in recv[:40]))
    return 0 if ok_all else 1


if __name__ == '__main__':
    sys.exit(main())
