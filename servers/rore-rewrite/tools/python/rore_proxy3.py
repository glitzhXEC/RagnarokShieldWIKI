#!/usr/bin/env python3
"""No-DLL RoRe proxy with three listeners + address rewrite.

Port of the useful parts of rore_shim3.c:

  :6910 login  <- OpenKore, upstream fixed (login host)
  :6911 char   <- OpenKore, upstream learned from 0x0AC4
  :6912 map    <- OpenKore, upstream learned from 0x0AC5

It still uses our pure-Python protocol (rore_proto.py), not rog_shield.dll.
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import socket
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import rore_proto as R
import _paths
import rore_client_side as CS

LOG_DIR = _paths.evidence_dir() / "logs"
FRAME_LOG = LOG_DIR / "frames.log"
FRAME_LOG_C2S = LOG_DIR / "frames_c2s.log"
# Full hex of every 0x0C5B (LiveProof) frame.  frames.log truncates to 240 B,
# which is shorter than a LiveProof blob (up to 0x1C + 0x200 bytes).
LIVEPROOF_LOG = LOG_DIR / "liveproof.log"
LIVEPROOF_ANSWER_LOG = LOG_DIR / "liveproof-answer.log"
# Never write credential-bearing frames to the plaintext evidence logs.
# 0x0064/0x0ACF carry username+password; 0x0436 carries AID/GID/authcode.
# 0x0AC4/0x0AC5/0x006B carry session IDs, account/char IDs and character names.
REDACT_C2S = {0x0064, 0x0065, 0x0ACF, 0x0436}
REDACT_S2C = {0x0AC4, 0x0AC5, 0x006B}


def _log_hex(data: bytes, redact: set[int]) -> str:
    """Return the hex to write to a frame log, or just the opcode if sensitive."""
    if len(data) >= 2:
        op = struct.unpack_from("<H", data, 0)[0]
        if op in redact:
            return data[:2].hex()
    return data[:240].hex()
LOG_DIR.mkdir(parents=True, exist_ok=True)
ROLE_LOGIN = 0
ROLE_CHAR = 1
ROLE_MAP = 2
ROLE_NAMES = ("login", "char", "map")
# Answer the 0x0C5A MemCheck question (RSMC). On by default: the layout below
# was verified against the live server on 2026-11-16 (seq at [4:8], flags 0x0E)
# and the answers are accepted with no notice. Set RORE_ANSWER_MEMCHECK=0 to
# disable.
ANSWER_MEMCHECK = os.environ.get("RORE_ANSWER_MEMCHECK", "1") != "0"
# Renderer facts reported in the MemCheck answer.
#   bit 0 0x01 = d3d9.dll loaded   (client Graphics API = DirectX 9)
#   bit 1 0x02 = ddraw.dll loaded  (client Graphics API = DirectX 7)
#   bit 2 0x04 = a visible window of the game process exists
#   bit 3 0x08 = that window is minimized (IsIconic)
# Baseline is 0x0E (ddraw + window): the value verified live 5/5 with no notice.
# Use 0x0D for a DirectX 9 client (d3d9 instead of ddraw); only the 0x0C window
# bits matter to the server's headless check, but keep the claim consistent.
# Constant on purpose: the server only sees this word inside the HMAC'd body and
# cannot inspect this machine, so no real window is needed here.
MEMCHECK_FLAGS = int(os.environ.get("RORE_MEMCHECK_FLAGS", "0x07"), 16)
KNOWN_PORTS = {22592: ROLE_CHAR, 28313: ROLE_CHAR, 23684: ROLE_MAP}
LOCAL_PORTS = {ROLE_LOGIN: 6910, ROLE_CHAR: 6911, ROLE_MAP: 6912}
SHIELD_CONTROL = set(range(0x0C50, 0x0C66)) | {0x0C67}  # 0x0C67 = currency list (Zeny/CP/CC)


def log(msg: str) -> None:
    print(f"[rore3] {msg}", flush=True)


@dataclass
class Target:
    ip: bytes
    port: int
    known: bool = True


class Proxy3:
    def __init__(
        self,
        *,
        login_target: Target,
        char_target: Target | None,
        map_target: Target | None,
        local_ports: dict[int, int],
        attest_key: bytes,
        client_priv: bytes | None,
        hwid: str,
        parts: str,
        s_byte: str,
        build: object | None = None,
        recvpackets: dict[int, int] | None = None,
        target_timeout: float = 15.0,
        game_dir: str | None = None,
        dll: str | None = None,
        http_host: str | None = None,
        http_port: int = 28313,
        answer_liveproof: bool = True,
        http_config: bool = True,
    ) -> None:
        self.targets = {
            ROLE_LOGIN: login_target,
            ROLE_CHAR: char_target or Target(b"", 0, False),
            ROLE_MAP: map_target or Target(b"", 0, False),
        }
        self.local_ports = local_ports
        self.attest_key = attest_key
        self.build = build
        self.client_priv = client_priv
        self.hwid = hwid
        self.parts = parts
        self.s_byte = s_byte
        self.recvpackets = recvpackets
        self.target_timeout = target_timeout
        self._lock = threading.Lock()
        self._listeners: list[socket.socket] = []
        self.liveproof = (CS.LiveProofResponder(game_dir=game_dir, dll=dll)
                          if answer_liveproof else None)
        http = (CS.RoReHttpConfig(host=http_host, port=http_port)
                if http_config and http_host else None)
        self.meta = CS.SessionMeta(http)

    # --- address rewrite (port of rore_shim3.c rewrite_addresses) -------------
    def _learn(self, role: int, ip: bytes, port: int) -> None:
        with self._lock:
            cur = self.targets[role]
            if not cur.known or cur.ip != ip or cur.port != port:
                self.targets[role] = Target(ip, port, True)
                log(f"{ROLE_NAMES[role]} upstream learned: {'.'.join(map(str, ip))}:{port}")

    def rewrite(self, role: int, buf: bytes) -> bytes:
        if not self.targets[role].known:
            return buf
        pat = self.targets[role].ip
        out = bytearray(buf)
        for o in range(0, max(0, len(out) - 6) + 1):
            if bytes(out[o:o + 4]) != pat:
                continue
            le = struct.unpack_from("<H", out, o + 4)[0]
            be = struct.unpack_from(">H", out, o + 4)[0]
            dst = KNOWN_PORTS.get(le)
            order = 0
            if dst is None:
                dst = KNOWN_PORTS.get(be)
                order = 1
            if dst is None or dst == role:
                continue
            ipcopy = bytes(out[o:o + 4])
            origport = be if order else le
            out[o:o + 4] = b"\x7f\x00\x00\x01"
            lp = self.local_ports[dst]
            out[o + 4:o + 6] = struct.pack(">H" if order else "<H", lp)
            self._learn(dst, ipcopy, origport)
            log(f"rewrote {ROLE_NAMES[dst]} -> 127.0.0.1:{lp} at +{o}")
        return bytes(out)

    def translate_map(self, role: int, buf: bytes) -> bytes:
        if role != ROLE_MAP or len(buf) < 2:
            return buf
        pid = struct.unpack_from("<H", buf, 0)[0]
        if pid == 0x0B18 and len(buf) >= 88:
            # RuneRO accepted-enter (custom 0x0B18, 88 B):
            #   [0] 18 0B  [2] tick.L  [68] map.16B  [84] x.W  [86] y.W
            # OpenKore's kRO_RagexeRE_2021_11_03 tree expects ZC_ACCEPT_ENTER2.
            tick = struct.unpack_from("<I", buf, 2)[0]
            x = struct.unpack_from("<H", buf, 84)[0]
            y = struct.unpack_from("<H", buf, 86)[0]
            mk = bytearray(13)
            struct.pack_into("<H", mk, 0, 0x02EB)
            struct.pack_into("<I", mk, 2, tick)
            packed = ((x & 0x3FF) << 14) | ((y & 0x3FF) << 4)
            mk[6] = (packed >> 16) & 0xFF
            mk[7] = (packed >> 8) & 0xFF
            mk[8] = packed & 0xFF
            mk[9] = 200
            mk[10] = 200
            mk[11] = 0  # font lo
            mk[12] = 0  # font hi
            log(f"translated 0x0B18 -> 0x02EB ({x},{y})")
            return bytes(mk)
        if pid != 0x0091 or len(buf) < 22:
            return buf
        x = struct.unpack_from("<H", buf, 18)[0]
        y = struct.unpack_from("<H", buf, 20)[0]
        tick = int(time.time() * 1000) & 0xFFFFFFFF
        mk = bytearray(14)
        struct.pack_into("<H", mk, 0, 0x0A18)
        struct.pack_into("<I", mk, 2, tick)
        packed = ((x & 0x3FF) << 14) | ((y & 0x3FF) << 4)
        mk[6] = (packed >> 16) & 0xFF
        mk[7] = (packed >> 8) & 0xFF
        mk[8] = packed & 0xFF
        mk[9] = 0
        mk[10] = 0
        mk[13] = 1
        log(f"translated 0x0091 -> 0x0A18 ({x},{y})")
        return bytes(mk)

    def filter_packet(self, buf: bytes) -> bytes | None:
        if self.recvpackets is None:
            return buf
        if len(buf) < 4:
            return None
        pid = struct.unpack_from("<H", buf, 0)[0]
        expect = self.recvpackets.get(pid, 0)
        if expect:
            return buf if (expect < 0 or len(buf) >= expect) else None
        if struct.unpack_from("<H", buf, 2)[0] == len(buf):
            return buf
        return None

    # --- connection handling --------------------------------------------------
    def _wait_target(self, role: int) -> Target | None:
        deadline = time.time() + self.target_timeout
        while time.time() < deadline:
            with self._lock:
                t = self.targets[role]
                if t.known:
                    return t
            time.sleep(0.05)
        return None

    def _handle(self, role: int, client: socket.socket) -> None:
        session = None
        try:
            target = self.targets[ROLE_LOGIN] if role == ROLE_LOGIN else self._wait_target(role)
            if target is None or not target.known:
                log(f"{ROLE_NAMES[role]}: target not learned, closing")
                return
            host = str(ipaddress.ip_address(target.ip))
            log(f"{ROLE_NAMES[role]}: client -> {host}:{target.port}")
            session = R.RoreClient.connect(
                host,
                target.port,
                attest_key=self.attest_key,
                build=self.build,
                hwid=self.hwid,
                parts=self.parts,
                s_byte=self.s_byte,
                client_priv=self.client_priv,
            )
            log(f"{ROLE_NAMES[role]}: handshake + attestation sent")
            stop = threading.Event()
            t1 = threading.Thread(target=self._c2s, args=(role, client, session, stop), daemon=True)
            t2 = threading.Thread(target=self._s2c, args=(role, client, session, stop), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except Exception as e:  # noqa: BLE001
            log(f"{ROLE_NAMES[role]} session failed: {e!r}")
        finally:
            if session is not None:
                session.close()
            try:
                client.close()
            except OSError:
                pass

    def _c2s(self, role: int, client: socket.socket, session: R.RoreClient, stop: threading.Event) -> None:
        try:
            while not stop.is_set():
                try:
                    data = client.recv(8192)
                except socket.timeout:
                    continue
                if not data:
                    break
                if role == ROLE_MAP and len(data) >= 10:
                    try:
                        if struct.unpack_from("<H", data, 0)[0] == 0x0436:
                            session.aid = struct.unpack_from("<I", data, 2)[0]
                            session.gid = struct.unpack_from("<I", data, 6)[0]
                            log("map identity learned (AID/GID redacted)")
                    except Exception:  # noqa: BLE001
                        pass
                session.send_plain(data)
                try:
                    self.meta.observe_client(role, data)
                except Exception:
                    pass
                try:
                    with FRAME_LOG_C2S.open("a", encoding="utf-8") as fh:
                        fh.write(f"{time.time():.3f} {len(data)} {_log_hex(data, REDACT_C2S)}\n")
                except OSError:
                    pass
                log(f"c->s plain={len(data)} tx={session.tx_counter - 1}")
        except Exception as e:  # noqa: BLE001
            log(f"c->s stopped: {e!r}")
        finally:
            stop.set()
            try:
                client.close()
            except OSError:
                pass
            session.close()

    def _s2c(self, role: int, client: socket.socket, session: R.RoreClient, stop: threading.Event) -> None:
        # RoRe sends one 0x0091 right after map login to place the character;
        # translate_map turns that one into an accept-enter for OpenKore. A
        # later 0x0091 is a real warp (portal, teleport): pass it through so
        # the bot and the browser viewer both see the map change. Translating
        # warps too hid the new map from both (viewer stuck on the old map).
        connected_at = time.time()
        login_0091_done = False
        try:
            while not stop.is_set():
                try:
                    plain = session.recv_frame()
                except socket.timeout:
                    # quiet period on the game socket: keep the relay open
                    continue
                if not plain:
                    continue
                try:
                    self.meta.observe_server(role, plain)
                except Exception:
                    pass
                notice = R.notice_text(plain)
                if notice:
                    log(f"{ROLE_NAMES[role]} server notice {notice}")
                # Transport heartbeat. The server sends a 16-byte challenge in
                # 0x0C54 and drops the session ("no heartbeat answer in time",
                # 0x0C57) when no 52-byte "RSHB" answer arrives. Answer before
                # any rewriting/filtering: this is a pure transport keepalive.
                if len(plain) == 20 and struct.unpack_from("<H", plain, 0)[0] == 0x0C54:
                    challenge = plain[4:20]
                    try:
                        answer = session.answer_heartbeat(challenge)
                        log(
                            f"{ROLE_NAMES[role]} heartbeat 0x0C54 answered "
                            f"(challenge={challenge.hex()} answer={answer.hex()})"
                        )
                    except Exception as e:  # noqa: BLE001
                        log(f"{ROLE_NAMES[role]} heartbeat answer failed: {e!r}")
                # UnitPos question 0x0C58 (28 B). The server asks where a unit is
                # and kicks the connection when 5 questions in a row are never
                # answered (0x0C57 code 17). Answer before rewriting/filtering.
                question = R.parse_question(plain)
                if question is not None:
                    qid, unit, nonce = question
                    try:
                        ans = session.answer_unitpos(qid, unit, nonce)
                        log(
                            f"{ROLE_NAMES[role]} unitpos 0x0C58 answered "
                            f"q={qid} unit={unit} nonce={nonce.hex()} "
                            f"answer={ans[:8].hex()}.."
                        )
                    except Exception as e:  # noqa: BLE001
                        log(f"{ROLE_NAMES[role]} unitpos answer failed: {e!r}")
                # MemCheck question 0x0C5A (36 B): the server asks for the
                # client's memory at an RVA and expects a raw "RSMC" answer.
                # The exe has no DYNAMICBASE, so file bytes == memory bytes and
                # the hash is truthful. Verified live: seq must sit at [4:8] and
                # flags=0x0E, otherwise the server reports
                #   0x0C57 code 11 "memcheck answer to no challenge" or
                #   0x0C57 code 13 "memcheck: no renderer present".
                if ANSWER_MEMCHECK:
                    mem = R.parse_memcheck(plain)
                    if mem is not None:
                        seq, kind, rva, size, nonce = mem
                        t0 = time.time()
                        try:
                            ans = session.answer_memcheck(seq, rva, size, nonce, kind=kind,
                                                          elapsed_ms=int((time.time() - t0) * 1000),
                                                          flags=MEMCHECK_FLAGS)
                            log(
                                f"{ROLE_NAMES[role]} memcheck 0x0C5A answered "
                                f"seq={seq} kind={kind} status={ans[9]} "
                                f"rva=0x{rva:X} size=0x{size:X} "
                                f"base=0x{int.from_bytes(ans[20:24], 'little'):X} "
                                f"nonce={nonce.hex()} answer={ans[:8].hex()}.."
                            )
                        except Exception as e:  # noqa: BLE001
                            log(f"{ROLE_NAMES[role]} memcheck answer failed: {e!r}")
                # Shield control frames 0x0C50..0x0C65 live below the RO packet
                # layer.  The known questions above were answered already; do
                # not forward the rest to OpenKore (0x0C52 etc. show up there as
                # "Unknown switch").  Capture 0x0C5B in full before dropping it:
                # frames.log truncates at 240 B, but a LiveProof blob can reach
                # 0x1C + 0x200 = 540 B.
                pid = struct.unpack_from("<H", plain, 0)[0] if len(plain) >= 2 else -1
                if pid == 0x0C5B:
                    try:
                        LIVEPROOF_LOG.parent.mkdir(parents=True, exist_ok=True)
                        with LIVEPROOF_LOG.open("a", encoding="utf-8") as fh:
                            fh.write(f"{time.time():.3f} {len(plain)} {plain.hex()}\n")
                    except OSError as e:  # noqa: BLE001
                        log(f"{ROLE_NAMES[role]} liveproof capture failed: {e!r}")
                    answered = False
                    if self.liveproof is not None:
                        try:
                            _keys = getattr(session, "keys", None)
                            out = self.liveproof.answer(
                                plain,
                                session.attest_key,
                                session.client_pub,
                                session.server_pub,
                                c2s=(_keys.c2s if _keys else None),
                                s2c=(_keys.s2c if _keys else None),
                                aid=getattr(session, "aid", None),
                                gid=getattr(session, "gid", None),
                                map_name=getattr(session, "map_name", None),
                            )
                            if out is not None:
                                session.send_plain(out.answer)
                                answered = True
                                log(
                                    f"{ROLE_NAMES[role]} liveproof 0x0C5B answered "
                                    f"status={out.status} fault={out.fault} "
                                    f"steps={out.steps} frame_delta={out.frame_delta} "
                                    f"elapsed={out.elapsed_ms}ms len={len(out.answer)}"
                                )
                                try:
                                    with LIVEPROOF_ANSWER_LOG.open("a", encoding="utf-8") as fh:
                                        fh.write(f"{time.time():.3f} {len(out.answer)} {out.answer.hex()}\n")
                                except OSError:
                                    pass
                        except Exception as e:  # noqa: BLE001
                            log(f"{ROLE_NAMES[role]} liveproof answer failed: {e!r}")
                    if not answered:
                        log(f"{ROLE_NAMES[role]} liveproof 0x0C5B not answered")
                    continue
                # 0x0C5C (8 B): the server sets the renderer flags used by the
                # LiveProof VM.  DLL handler (Patch 86, RVA 0xFCAE0):
                #   if len == 8: [0x10E55B60] = dword[+4] & 7
                #   if dword[+4] & 0x10000: [0x10E55B64] = 1
                # Dropping it left the relay answering with its old flags.
                if pid == 0x0C5C:
                    if len(plain) >= 8:
                        raw = struct.unpack_from("<I", plain, 4)[0]
                        flags = raw & 0x7
                        if self.liveproof is not None:
                            self.liveproof.set_render_flags(flags)
                        log(f"{ROLE_NAMES[role]} 0x0C5C render_flags={flags} "
                            f"raw=0x{raw:08X}")
                    else:
                        log(f"{ROLE_NAMES[role]} 0x0C5C short frame len={len(plain)}")
                    continue
                if pid in SHIELD_CONTROL:
                    log(f"{ROLE_NAMES[role]} shield control 0x{pid:04X} dropped")
                    continue
                plain = self.rewrite(role, plain)
                is_0091 = (role == ROLE_MAP and len(plain) >= 2
                           and struct.unpack_from("<H", plain, 0)[0] == 0x0091)
                if is_0091 and len(plain) >= 18:
                    try:
                        session.map_name = plain[2:18].split(b"\0", 1)[0].decode("ascii", "replace")
                    except Exception:  # noqa: BLE001
                        pass
                if is_0091 and (login_0091_done or time.time() - connected_at > 10):
                    login_0091_done = True
                    log("passed 0x0091 through (map change)")
                else:
                    if is_0091:
                        login_0091_done = True
                    plain = self.translate_map(role, plain)
                plain = self.filter_packet(plain)
                if plain is None:
                    log("skip non-RO/control frame")
                    continue
                client.sendall(plain)
                try:
                    with FRAME_LOG.open("a", encoding="utf-8") as fh:
                        fh.write(f"{time.time():.3f} {len(plain)} {_log_hex(plain, REDACT_S2C)}\n")
                except OSError:
                    pass
                log(f"s->c plain={len(plain)} rx={session.rx_counter - 1}")
        except Exception as e:  # noqa: BLE001
            log(f"s->c stopped: {e!r}")
        finally:
            stop.set()
            try:
                client.close()
            except OSError:
                pass
            session.close()

    def _listen(self, role: int, host: str, port: int) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(8)
        self._listeners.append(srv)
        log(f"listening {host}:{port} ({ROLE_NAMES[role]})")
        while True:
            try:
                client, addr = srv.accept()
            except OSError:
                break
            log(f"{ROLE_NAMES[role]}: accepted {addr}")
            threading.Thread(target=self._handle, args=(role, client), daemon=True).start()

    def serve(self, host: str = "127.0.0.1") -> None:
        for role in (ROLE_LOGIN, ROLE_CHAR, ROLE_MAP):
            threading.Thread(
                target=self._listen,
                args=(role, host, self.local_ports[role]),
                daemon=True,
            ).start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            log("stopping")
        finally:
            for s in self._listeners:
                s.close()


def parse_hostport(value: str) -> tuple[str, int]:
    host, port = value.rsplit(":", 1)
    return host, int(port)


def main() -> int:
    ap = argparse.ArgumentParser(description="No-DLL RoRe proxy with 3 listeners")
    ap.add_argument("--listen-host", default="127.0.0.1")
    ap.add_argument("--listen-login", type=int, default=6910)
    ap.add_argument("--listen-char", type=int, default=6911)
    ap.add_argument("--listen-map", type=int, default=6912)
    ap.add_argument("--login-upstream", required=True, help="host:22093")
    ap.add_argument("--char-upstream", help="fallback host:port (learned from 0x0AC4)")
    ap.add_argument("--map-upstream", help="fallback host:port (learned from 0x0AC5)")
    ap.add_argument("--dll", help="rog_shield.dll of the installed client "
                                  "(default: <root>/RoRe_v6/rog_shield.dll)")
    ap.add_argument("--game-dir", help="game folder with rog_shield.dll, "
                                       "RoRe_Client.exe and rog_shield.grf")
    ap.add_argument("--client-priv", help="hex ephemeral private (test only)")
    ap.add_argument("--hwid", default=R.DEFAULT_HWID)
    ap.add_argument("--parts", default=R.DEFAULT_PARTS)
    ap.add_argument("--s-byte", default=R.DEFAULT_S)
    ap.add_argument("--recvpackets", help="OpenKore recvpackets file for control-frame filtering")
    ap.add_argument("--http-port", type=int, default=28313,
                    help="RoRe HTTP config port (default: 28313)")
    ap.add_argument("--no-http-config", action="store_true",
                    help="do not send /userconfig/load or /charconfig/load")
    ap.add_argument("--no-liveproof", action="store_true",
                    help="do not answer 0x0C5B LiveProof")
    args = ap.parse_args()

    def target_from(value: str | None) -> Target | None:
        if not value:
            return None
        host, port = parse_hostport(value)
        ip = socket.gethostbyname(host)
        return Target(socket.inet_aton(ip), port, True)

    login_host, login_port = parse_hostport(args.login_upstream)
    login_ip = socket.gethostbyname(login_host)
    login = Target(socket.inet_aton(login_ip), login_port, True)
    char = target_from(args.char_upstream)
    map_ = target_from(args.map_upstream)

    # Every per-build value comes from the installed client, so a shield patch
    # only needs the game files replaced (no code change here).
    build = R.build_info(game_dir=args.game_dir, dll=args.dll)
    log(f"build: {build.summary()}")
    if build.attest_key not in R.HELLO48_BUILDS:
        log("WARNING: unknown shield build (not Patch 70 / Patch 86). "
            "The RSHS2 hello key and |q= variant tables are build-specific; "
            "the server may answer 0x0C57 (proof mismatch).")
    elif build.attest_key == R.P86_ATTEST_KEY:
        log("build family: Patch 86 (11-variant |q=, rotated RSHS2 key A)")
    attest_key = build.attest_key
    if ANSWER_MEMCHECK:
        log(f"memcheck: answering, flags=0x{MEMCHECK_FLAGS:02X}")

    client_priv = bytes.fromhex(args.client_priv) if args.client_priv else None
    recvpackets = None
    if args.recvpackets:
        recvpackets = {}
        for line in Path(args.recvpackets).read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                try:
                    recvpackets[int(parts[0], 16)] = int(parts[1])
                except ValueError:
                    pass
        log(f"recvpackets: {len(recvpackets)} ids")
    proxy = Proxy3(
        login_target=login,
        char_target=char,
        map_target=map_,
        local_ports={
            ROLE_LOGIN: args.listen_login,
            ROLE_CHAR: args.listen_char,
            ROLE_MAP: args.listen_map,
        },
        attest_key=attest_key,
        build=build,
        client_priv=client_priv,
        hwid=args.hwid,
        parts=args.parts,
        s_byte=args.s_byte,
        recvpackets=recvpackets,
        game_dir=args.game_dir,
        dll=args.dll,
        http_host=login_host,
        http_port=args.http_port,
        answer_liveproof=not args.no_liveproof,
        http_config=not args.no_http_config,
    )
    proxy.serve(args.listen_host)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

