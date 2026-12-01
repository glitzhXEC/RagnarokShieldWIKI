#!/usr/bin/env python3
"""Offline check: handshake + attestation against a local fake server.

Run after every shield patch. It proves that rore_proto builds the frame the
server expects for the *installed* build, without touching the real server:

    python test_build.py

What it proves:
  * the server hello tag verifies (KDF + record layer direction)
  * the attestation frame decrypts with c2s counter 0
  * the plaintext is `hwid|1|proof|1|p=..|s=..|q=..|sv=1|lp=1|id=1|up=1|conn=1|mc=1...`
  * the 32-byte proof equals HMAC(AttestKey, salt+pub+pub+u32(1)+exe+dll+grf)
  * patch 70 q recomputed from RoRe_Client.exe matches the sent q (fake HWID)

Exit code 0 = PASS.
"""
from __future__ import annotations

import argparse
import secrets
import socket
import struct
import threading

import patch70_q as Q
import patch86_q as Q86
import rore_proto as R

CLIENT_PRIV = bytes(range(0x40, 0x60))
# 0x01*32 gives server_pub[0x17]%12 == 1: q uses B from RoRe_Client.exe.
SERVER_PRIV = bytes([0x01]) * 32
FAKE_HWID = "deadbeefcafebabe"
FAKE_PARTS = ("0123456789,abcdef0123,456789abcd,ef01234567,89abcdef01,"
              "0123456789abcdef,0")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--game-dir", default=None,
                    help="folder with rog_shield.dll / RoRe_Client.exe / rog_shield.grf "
                         "(default: auto-detect, or RORE_GAME_DIR)")
    ap.add_argument("--host-exe", default=None,
                    help="override the main-module file used for q B")
    ap.add_argument("--expect", choices=("patch86", "patch70", "patch57", "any"),
                    default="any", help="assert the build family (default: any)")
    args = ap.parse_args()
    build = R.build_info(args.game_dir)
    host_exe = args.host_exe or str(build.exe)
    is_p86 = build.attest_key == R.P86_ATTEST_KEY
    hello48 = build.attest_key in R.HELLO48_BUILDS
    if args.expect == "patch86":
        expect_ok = is_p86
    elif args.expect == "patch70":
        expect_ok = build.attest_key == R.P70_ATTEST_KEY
    elif args.expect == "patch57":
        expect_ok = not hello48
    else:
        expect_ok = True
    client_pub = R.pub(CLIENT_PRIV)
    server_pub = R.pub(SERVER_PRIV)
    # The fake server stands in for the shield server: the client key's private
    # half is not known, so a fixed client ephemeral is used and both sides
    # derive the same keys up front.
    keys = R.derive_keys(CLIENT_PRIV, build.client_key, server_pub)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    out: dict[str, object] = {}

    def serve() -> None:
        try:
            conn, _ = srv.accept()
            with conn:
                hello = R.recv_exact(conn, 48 if hello48 else 32)
                out["client_pub_ok"] = hello[:32] == client_pub
                out["hello_token_ok"] = (
                    hello[32:48] == R.hello_token(
                        CLIENT_PRIV, client_pub, build.client_key,
                        R.P86_HELLO_KEY if is_p86 else R.HELLO_HMAC_KEY)
                    if hello48 else True
                )
                conn.sendall(server_pub + R.server_hello_tag(keys.s2c))
                hdr = R.recv_exact(conn, 4)
                total = struct.unpack(">I", hdr)[0]
                body = R.recv_exact(conn, total)
                plain = R.open_frame(keys.c2s, 0, R.DIR_C2S, hdr + body)
                text = plain.decode("latin1")
                out["plain"] = text
                out["lp_flag"] = "|lp=1|id=1|up=1|conn=1|mc=1" in text
                fields = text.split("|")
                vals = dict(f.split("=", 1) for f in fields if "=" in f)
                out["hwid"] = fields[0]
                out["proof_sent"] = fields[2]
                out["proof_expected"] = R.attest_proof(
                    build.attest_key, client_pub, server_pub,
                    build.exe_hash, build.dll_hash, build.grf_hash,
                ).hex()
                out["q_sent"] = vals.get("q")
                quote = Q86.q_quote if is_p86 else Q.q_quote
                out["q_expected"] = quote(server_pub, client_pub, host_exe)
                out["sv_flag"] = vals.get("sv") == "1"
                # Dummy login (0x0064) and dummy 0x083E response.
                hdr2 = R.recv_exact(conn, 4)
                total2 = struct.unpack(">I", hdr2)[0]
                body2 = R.recv_exact(conn, total2)
                login = R.open_frame(keys.c2s, 1, R.DIR_C2S, hdr2 + body2)
                out["login_len"] = len(login)
                out["login_opcode"] = struct.unpack_from("<H", login, 0)[0]
                resp = struct.pack("<H", 0x083E) + b"\x00" * 24
                conn.sendall(R.seal_frame(keys.s2c, 1, R.DIR_S2C, resp))
        except Exception as e:  # noqa: BLE001
            out["error"] = repr(e)
        finally:
            srv.close()

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    try:
        cli = R.RoreClient.connect(
            "127.0.0.1", port, build=build, client_priv=CLIENT_PRIV,
            hwid=FAKE_HWID, parts=FAKE_PARTS, s_byte="80",
            host_exe=host_exe, timeout=5,
        )
        fake_user = secrets.token_hex(8)
        fake_pass = secrets.token_hex(8)
        login = (struct.pack("<H", 0x0064)
                 + fake_user.encode().ljust(24, b"\0")[:24]
                 + fake_pass.encode().ljust(24, b"\0")[:24] + b"\0" * 5)
        out["fake_user"] = fake_user
        cli.send_plain(login)
        resp = cli.recv_frame()
        out["response_opcode"] = struct.unpack_from("<H", resp, 0)[0]
        out["response_len"] = len(resp)
        cli.close()
    except Exception as e:  # noqa: BLE001
        out["client_error"] = repr(e)
    th.join(timeout=5)

    ok = (
        expect_ok
        and out.get("client_pub_ok") is True
        and out.get("hello_token_ok") is True
        and out.get("lp_flag") is True
        and out.get("sv_flag") is True
        and out.get("q_sent") == out.get("q_expected")
        and out.get("proof_sent") == out.get("proof_expected")
        and out.get("login_opcode") == 0x0064
        and out.get("login_len") == 55
        and out.get("response_opcode") == 0x083E
        and "error" not in out
        and "client_error" not in out
    )
    print(f"game_dir   {build.game_dir}")
    print(f"build      {build.summary()}")
    print(f"mode       {build.mode}")
    print(f"expect     {args.expect} ok={expect_ok}")
    print(f"attest_key {build.attest_key.hex()}")
    print(f"dll_hash   {build.dll_hash.hex()}")
    print(f"hwid       {out.get('hwid')}")
    print(f"hello48    {hello48} token_ok={out.get('hello_token_ok')}")
    print(f"lp_flag    {out.get('lp_flag')}")
    print(f"sv_flag    {out.get('sv_flag')}")
    print(f"q_sent     {out.get('q_sent')}")
    print(f"q_expected {out.get('q_expected')}")
    print(f"proof_sent {out.get('proof_sent')}")
    print(f"proof_exp  {out.get('proof_expected')}")
    print(f"fake_user  {out.get('fake_user')}")
    print(f"login_op   {out.get('login_opcode')} len={out.get('login_len')}")
    print(f"resp_op    {out.get('response_opcode')} len={out.get('response_len')}")
    if "error" in out:
        print(f"server_error {out['error']}")
    if "client_error" in out:
        print(f"client_error {out['client_error']}")
    print(f"PASS={ok}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
