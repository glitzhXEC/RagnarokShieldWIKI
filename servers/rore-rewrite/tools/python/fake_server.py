#!/usr/bin/env python3
"""Local fake server: validate the attestation proof built by the real shield.

Starts handshake_fake.exe, completes a synthetic X25519 handshake, decrypts the
attestation frame, and compares the proof against the pure-Python reference.
No real server, no login, no game client.
"""
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

import protocol_ref as P

ROOT = Path(__file__).resolve().parent.parent
_args = [a for a in sys.argv[1:] if not a.startswith("--")]
EXE = Path(_args[0]) if _args else ROOT / "tools" / "handshake_fake.exe"
OUT = Path(_args[1]) if len(_args) > 1 else ROOT / "evidence" / "proof-validation.txt"
REQUIRE_HWID = "--require-hwid" in sys.argv
DLL = ROOT / "tmp" / "rog_shield_test.dll"

CLIENT_PRIV = bytes(range(0x40, 0x60))
CLIENT_KEY = bytes.fromhex(
    "8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008"
)
SERVER_PRIV = bytes(range(0x80, 0xA0))
EXE_HASH = bytes.fromhex("c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730")
DLL_HASH = bytes.fromhex("498387f5689835f6572d3b65f95812cab4bb34085cc280dae51270e92d6e435c")
GRF_HASH = bytes.fromhex("741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2")


def recv_exact(s: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = s.recv(n - len(out))
        if not chunk:
            raise EOFError(f"wanted {n}, got {len(out)}")
        out += chunk
    return out


def main():
    client_pub = P.pub(CLIENT_PRIV)
    assert client_pub.hex() == "79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a"
    server_pub = P.pub(SERVER_PRIV)
    keys = P.derive_keys(CLIENT_PRIV, CLIENT_KEY, server_pub)
    tag = P.server_hello_tag(keys.s2c)
    attest_key = P.attest_key_from_dll(str(DLL))

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(1)

    result = {}

    def server():
        try:
            conn, _ = srv.accept()
            with conn:
                hello = recv_exact(conn, 32)
                result["client_hello"] = hello.hex()
                assert hello == client_pub
                conn.sendall(server_pub + tag)
                hdr = recv_exact(conn, 4)
                total = struct.unpack(">I", hdr)[0]
                body = recv_exact(conn, total)
                frame = hdr + body
                result["frame_len"] = len(frame)
                plain = P.open_frame(keys.c2s, 0, P.DIR_C2S, frame)
                result["plain"] = plain.decode("latin1")
                fields = result["plain"].split("|")
                result["proof_sent"] = fields[2]
                expected = P.attest_proof(
                    attest_key, client_pub, server_pub, EXE_HASH, DLL_HASH, GRF_HASH
                )
                result["proof_expected"] = expected.hex()
        except Exception as e:  # noqa: BLE001 - report any failure
            result["error"] = repr(e)
        finally:
            srv.close()

    th = threading.Thread(target=server, daemon=True)
    th.start()
    proc = subprocess.run(
        [str(EXE), str(DLL), str(port)], capture_output=True, text=True, timeout=60
    )
    th.join(timeout=10)
    result["harness_exit"] = proc.returncode
    result["harness_stdout"] = proc.stdout
    result["harness_stderr"] = proc.stderr
    plain = result.get("plain") or ""
    result["hwid_ok"] = plain.startswith("653e51661e3d0f0f|")
    result["parts_ok"] = (
        "p=478993a1d0,dee11fc777,cbd9c3c8ed,36c6cd3b08,99042b410a,"
        "027d1f98730d8a1d,0" in plain
    )
    proof_ok = (
        result.get("proof_sent") == result.get("proof_expected")
        and result.get("proof_sent") is not None
    )
    result["pass"] = proof_ok and (
        (result["hwid_ok"] and result["parts_ok"]) if REQUIRE_HWID else True
    )

    lines = [
        "# Attestation proof validation (local fake server)",
        f"harness_exit={result['harness_exit']}",
        f"client_hello={result.get('client_hello')}",
        f"frame_len={result.get('frame_len')}",
        f"proof_sent={result.get('proof_sent')}",
        f"proof_expected={result.get('proof_expected')}",
        f"hwid_ok={result.get('hwid_ok')}",
        f"parts_ok={result.get('parts_ok')}",
        f"PASS={result['pass']}",
        "",
        "--- harness stdout ---",
        (result.get("harness_stdout") or "").rstrip(),
        "",
        "--- plaintext ---",
        plain.rstrip(),
        "",
    ]
    if "error" in result:
        lines += ["--- server error ---", result["error"], ""]
    text = "\n".join(lines) + "\n"
    OUT.write_text(text, encoding="utf-8")
    print(text)
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
