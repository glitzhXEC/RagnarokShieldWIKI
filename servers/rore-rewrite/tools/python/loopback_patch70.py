#!/usr/bin/env python3
"""Offline Patch 70 / Patch 86 handshake + attestation + fake login.

Everything runs on 127.0.0.1.  No real server, no game client, no network
outside the loopback socket.  The HWID, parts and login credentials are fake.

What it proves:
  * X25519 hello / server tag / record layer work with the installed build
    (Patch 70 or Patch 86; the family is read from AttestKey)
  * the attestation frame decrypts and carries |sv=1 and |q=
  * q recomputed from the official RoRe_Client.exe matches the client q
  * a dummy 0x0064 login frame is sealed/opened with counter 1
  * a tampered q is detected by the fake server

Run:  python python\\loopback_patch70.py [--game-dir <RoRe_v6>]
Out:  %TEMP%\\rore-tools\\patch70-fake-handshake.txt (or patch86-...)
"""
from __future__ import annotations

import os
import secrets
import socket
import struct
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import _paths
import patch70_attest as A  # noqa: E402  (plaintext parser)
import patch70_q as Q70  # noqa: E402
import patch86_q as Q86  # noqa: E402
import rore_proto as R  # noqa: E402

BUILD = None
IS_P86 = False
HOST_EXE: Path | None = None
OUT = _paths.out_path("fake-handshake.txt")

CLIENT_PRIV = bytes(range(0x40, 0x60))
# 0x01*32 keeps a deterministic server key; the variant/nibble selectors are
# read from server_pub by the build-specific model.
SERVER_PRIV = bytes([0x01]) * 32
CLIENT_PUB = R.pub(CLIENT_PRIV)
SERVER_PUB = R.pub(SERVER_PRIV)

FAKE_HWID = "deadbeefcafebabe"
FAKE_PARTS = ("0123456789,abcdef0123,456789abcd,ef01234567,89abcdef01,"
              "0123456789abcdef,0")
FAKE_S = "80"
FAKE_USER = secrets.token_hex(8)
FAKE_PASS = secrets.token_hex(8)


def _b_variants(module) -> set[int]:
    return {n for n, (_, order, *_rest) in module.VARIANTS.items()
            if any(p.startswith("B") for p in order)}


def pick_server_priv(is_p86: bool) -> tuple[bytes, bytes]:
    """Pick a deterministic server key whose selected variant uses B.

    This exercises the host-executable slice, not just the table-only path.
    """
    module = Q86 if is_p86 else Q70
    wanted = _b_variants(module)
    for k in range(1, 256):
        priv = bytes([k]) * 32
        pub = R.pub(priv)
        variant = (pub[0x0D] % 11) if is_p86 else (pub[0x17] % 12)
        if variant in wanted:
            return priv, pub
    return SERVER_PRIV, SERVER_PUB


def recv_exact(sock: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError(f"closed after {len(out)}/{n}")
        out += chunk
    return out


def fake_login_packet() -> bytes:
    # 0x0064 is 55 bytes; the fake server does not parse the credentials.
    user = FAKE_USER.encode().ljust(24, b"\0")[:24]
    pw = FAKE_PASS.encode().ljust(24, b"\0")[:24]
    pkt = struct.pack("<H", 0x0064) + user + pw + b"\0" * 5
    assert len(pkt) == 55
    return pkt


def serve(srv: socket.socket, result: dict, expect_q_ok: bool) -> None:
    try:
        keys = R.derive_keys(CLIENT_PRIV, BUILD.client_key, SERVER_PUB)
        server_tag = R.server_hello_tag(keys.s2c)
        conn, _ = srv.accept()
        with conn:
            hello = recv_exact(conn, 48)
            result["client_hello_ok"] = hello[:32] == CLIENT_PUB
            result["hello_token_ok"] = (
                hello[32:48] == R.hello_token(
                    CLIENT_PRIV, CLIENT_PUB, BUILD.client_key,
                    R.P86_HELLO_KEY if IS_P86 else R.HELLO_HMAC_KEY)
            )
            conn.sendall(SERVER_PUB + server_tag)

            hdr = recv_exact(conn, 4)
            total = struct.unpack(">I", hdr)[0]
            body = recv_exact(conn, total)
            plain = R.open_frame(keys.c2s, 0, R.DIR_C2S, hdr + body)
            info = A.parse_p70_plaintext(plain)
            result["attest_plain"] = info["text"]
            result["attest_len"] = len(plain)

            expected_proof = R.attest_proof(
                BUILD.attest_key, CLIENT_PUB, SERVER_PUB,
                BUILD.exe_hash, BUILD.dll_hash, BUILD.grf_hash,
            )
            q_expected = (Q86 if IS_P86 else Q70).q_quote(
                SERVER_PUB, CLIENT_PUB, HOST_EXE
            )
            result["proof_ok"] = info.get("proof") == expected_proof.hex()
            result["q_ok"] = info.get("q") == q_expected
            result["sv_ok"] = info.get("sv") == "1"
            result["hwid_ok"] = info.get("hwid") == FAKE_HWID
            result["q_variant"] = (SERVER_PUB[0x0D] % 11) if IS_P86 else (SERVER_PUB[0x17] % 12)
            result["q_nibble"] = (SERVER_PUB[0x16] & 0x0F) if IS_P86 else (SERVER_PUB[0x03] & 0x0F)
            result["q_uses_B"] = any(
                p.startswith("B")
                for p in (Q86 if IS_P86 else Q70).VARIANTS[result["q_variant"]][1])
            result["q_expected"] = q_expected
            result["q_sent"] = info.get("q")

            if expect_q_ok and not result["q_ok"]:
                raise ValueError("valid case: q mismatch")
            if not expect_q_ok and result["q_ok"]:
                raise ValueError("tampered case: q unexpectedly matched")

            # Dummy login frame (counter 1).  Only for the valid case.
            if expect_q_ok:
                hdr2 = recv_exact(conn, 4)
                total2 = struct.unpack(">I", hdr2)[0]
                body2 = recv_exact(conn, total2)
                login = R.open_frame(keys.c2s, 1, R.DIR_C2S, hdr2 + body2)
                result["login_len"] = len(login)
                result["login_opcode"] = struct.unpack_from("<H", login, 0)[0]
                result["login_user"] = FAKE_USER
                # Dummy 0x083E "invalid id" style response, sealed on s2c ctr 1.
                resp = struct.pack("<H", 0x083E) + b"\x00" * 24
                conn.sendall(R.seal_frame(keys.s2c, 1, R.DIR_S2C, resp))
            else:
                result["tampered_detected"] = True
    except Exception as e:  # noqa: BLE001
        result["server_error"] = repr(e)
    finally:
        srv.close()


def run_case(expect_q_ok: bool, q_override: str | None = None) -> dict:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    result: dict = {}
    th = threading.Thread(target=serve, args=(srv, result, expect_q_ok), daemon=True)
    th.start()

    client = None
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        client = R.RoreClient(
            sock, build=BUILD, host_exe=HOST_EXE, hwid=FAKE_HWID, parts=FAKE_PARTS,
            s_byte=FAKE_S, client_priv=CLIENT_PRIV, q_override=q_override,
        )
        client.handshake()
        client.send_attestation()
        result["client_hello"] = client.client_pub.hex()
        result["q_variant_client"] = client.q_variant
        result["q_nibble_client"] = client.q_nibble
        if expect_q_ok:
            login = fake_login_packet()
            client.send_plain(login)
            resp = client.recv_frame()
            result["response_len"] = len(resp)
            result["response_opcode"] = struct.unpack_from("<H", resp, 0)[0]
    except Exception as e:  # noqa: BLE001
        result["client_error"] = repr(e)
    finally:
        if client is not None:
            client.close()
        th.join(timeout=5)
    return result


def main(argv: list[str] | None = None) -> int:
    global HOST_EXE, BUILD, IS_P86, OUT, SERVER_PRIV, SERVER_PUB
    import argparse

    ap = argparse.ArgumentParser(
        description="Offline fake-server handshake/attestation test (Patch 70 or 86)")
    ap.add_argument("--game-dir", default=None,
                    help="client folder with rog_shield.dll / RoRe_Client.exe / rog_shield.grf "
                         "(default: auto-detect, or RORE_GAME_DIR)")
    ap.add_argument("--dll", default=None, help="override rog_shield.dll")
    ap.add_argument("--host-exe", default=None,
                    help="host file used for |q= B (default: <game-dir>/RoRe_Client.exe)")
    args = ap.parse_args(argv)

    BUILD = R.build_info(game_dir=args.game_dir, dll=args.dll)
    IS_P86 = BUILD.attest_key == R.P86_ATTEST_KEY
    SERVER_PRIV, SERVER_PUB = pick_server_priv(IS_P86)
    HOST_EXE = Path(args.host_exe) if args.host_exe else BUILD.exe
    if not HOST_EXE.exists():
        print(f"missing {HOST_EXE}")
        return 2
    family = "patch86" if IS_P86 else "patch70"
    OUT = _paths.out_path(f"{family}-fake-handshake.txt")

    valid = run_case(True)
    tampered = run_case(False, q_override="00" * 16)

    valid_ok = (
        valid.get("client_hello_ok") is True
        and valid.get("hello_token_ok") is True
        and valid.get("proof_ok") is True
        and valid.get("q_ok") is True
        and valid.get("sv_ok") is True
        and valid.get("hwid_ok") is True
        and valid.get("login_opcode") == 0x0064
        and valid.get("response_opcode") == 0x083E
        and "server_error" not in valid
        and "client_error" not in valid
    )
    tamper_ok = (
        tampered.get("q_ok") is False
        and tampered.get("tampered_detected") is True
        and "server_error" not in tampered
    )
    pas = valid_ok and tamper_ok

    lines = [
        f"# {family.upper()} offline handshake + attestation + fake login",
        "",
        "Loopback 127.0.0.1 only.  No real server, no game client.",
        f"build            : {BUILD.summary()}",
        f"official host exe: {HOST_EXE}",
        f"fake hwid        : {FAKE_HWID}",
        f"fake parts       : {FAKE_PARTS}",
        f"fake user/pass   : {FAKE_USER!r} / {FAKE_PASS!r}  (random, not a real account)",
        "",
        "## Valid q case",
        f"client_hello_ok  : {valid.get('client_hello_ok')}",
        f"hello_token_ok   : {valid.get('hello_token_ok')}",
        f"attest_len       : {valid.get('attest_len')}",
        f"proof_ok         : {valid.get('proof_ok')}",
        f"q_ok             : {valid.get('q_ok')}",
        f"q_variant/nibble : {valid.get('q_variant')} / {valid.get('q_nibble')}",
        f"q_uses_B         : {valid.get('q_uses_B')}",
        f"q_sent           : {valid.get('q_sent')}",
        f"q_expected       : {valid.get('q_expected')}",
        f"sv/lp flags      : sv_ok={valid.get('sv_ok')}",
        f"hwid_ok          : {valid.get('hwid_ok')}",
        f"login_opcode     : {valid.get('login_opcode')}",
        f"login_len        : {valid.get('login_len')}",
        f"response_opcode  : {valid.get('response_opcode')}",
        f"response_len     : {valid.get('response_len')}",
        f"server_error     : {valid.get('server_error')}",
        f"client_error     : {valid.get('client_error')}",
        "",
        "## Tampered q case (negative test)",
        f"q_ok             : {tampered.get('q_ok')}",
        f"tampered_detected: {tampered.get('tampered_detected')}",
        f"server_error     : {tampered.get('server_error')}",
        f"client_error     : {tampered.get('client_error')}",
        "",
        f"PASS={pas}",
        "",
        "--- attestation plaintext (valid case) ---",
        valid.get("attest_plain", ""),
        "",
    ]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    return 0 if pas else 1


if __name__ == "__main__":
    raise SystemExit(main())
