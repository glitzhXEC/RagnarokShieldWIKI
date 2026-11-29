# Packet capture playbook - generic for any Ragnarok private server

> **Status:** `PROVEN (Live)` — Methodology verified across tracked wiki targets ([RoRe](../../servers/rore-rewrite/README.md), [Rune Classic](../../servers/rune-classic/README.md), [Eternal-Origin](../../servers/eternal-origin/README.md)) and additional live Gepard/Hwban field tests.
> **Scope:** passive, read-only capture of an official client session to learn
> endpoints, the login/shield handshake and the char/map flow. Nothing here
> injects, patches or replays packets into the live server.
> **Tools:** [`capture.ps1`](capture.ps1) (elevated `pktmon` wrapper) and [`pcap_tools.py`](pcap_tools.py) (stdlib `pcapng` analyzer).

---

## 1. When to capture

Capture only when the answers cannot be read statically:

| Question | Static first | Capture needed |
|---|---|---|
| login/char/map IP and ports | `data/clientinfo.xml`, `data/bind_ip.xml` in the GRFs | when the GRF entry is encrypted or absent |
| is there a shield gate on login | shield DLL strings/disassembly | yes - frame order and sizes only exist on the wire |
| does a bypass work | shield docs (e.g. [Gepard RoPlay](../../shields/gepard/01-gepard-roplay-bypass.md)) | yes - acceptance is server-side |
| char/map packet layout | `recvpackets` of the matching PACKETVER | yes - custom/reused IDs |
| patch content | patch feed ([`.thor`](../patcher/01-standard-patch-check.md), [`.craft`](../patcher/02-craftmaker-craft-format.md)) | no |

Rule of thumb: **capture the smallest session that answers the open question.**
A fake-credential login answers the gate question without touching the account;
a full login answers char/map only.

---

## 2. Safety and hygiene

- Passive only: no injection, no packet replay into the live server, no patching
  the client.
- The capture contains the account's real login packet. Keep the `.etl`/`.pcapng`
  in `%TEMP%` (never in a repository), reference it by hash in notes, and delete
  it once the evidence is extracted.
- Fake-credential probes: one connection, one attempt, stop. Repeated failed
  logins can trip password-error counters or rate limits.
- Never capture traffic from a machine you are not authorised to observe.

---

## 3. Tooling

| Layer | Tool | Notes |
|---|---|---|
| Kernel capture | **pktmon** (Windows 10 1809+/11) | built in, no install, writes ETL; requires an elevated shell |
| Conversion | `pktmon etl2pcap` | produces pcapng for the Python tools |
| Analysis | `pcap_tools.py` (this folder) | stdlib only: flows, frames, hex |
| Deep dive | Wireshark | open the pcapng; useful for TLS/HTTPS launcher traffic |
| HTTPS launcher | mitmproxy / Fiddler | only if the login token is issued by a web API; needs the user's consent |

pktmon behaviour worth knowing:

- it logs the **same packet at several NDIS layers** - always de-duplicate by
  `(src, sport, seq, payload length)`;
- `--pkt-size` truncates each packet (default 128 B). Use **512** for RO
  handshakes, `0` only when you need full payloads (large map packets);
- `--log-mode multi-file` avoids the default 512 MB circular buffer wrapping and
  losing the login;
- the drop counter in `etl2pcap` output tells you whether the capture is
  trustworthy; a few hundred drops are normal, thousands mean shorten the run or
  widen `--pkt-size`.

---

## 4. Choosing filters

pktmon filters are **inclusive** (a packet must match at least one), there is no
"exclude", and `-p` takes at most two ports per filter (it matches packets that
contain both, i.e. src+dst), so you cannot express a port range.

| Situation | Strategy |
|---|---|
| host known | `-FilterIp <ip>` (or CIDR, e.g. `168.222.60.0/24`) + DNS |
| host unknown | `-NoFilter` for a short window (see §4.1) |
| only the launcher is unknown | capture `udp/53`; DNS answers reveal the hostnames/IPs the launcher resolves |
| HTTPS launcher token | pktmon shows TLS only; use a proxy instead |

### 4.1 Unfiltered runs without drowning in noise

An unfiltered 512 B capture picks up OneDrive/Windows Update/steam and can write
hundreds of MB per minute. Practical recipe:

1. `-NoFilter -PktSize 256 -FileSizeMB 128` for a **short** window (start the
   client, let it connect, stop within 60-90 s);
2. sort flows by payload and ignore ports 443/80 unless they belong to the game
   host - the game server is the flow that speaks RO opcodes (`0x0064`,
   `0x0436`, `0x0AC4`);
3. once the host is known, re-run with `-FilterIp` for the real session.

---

## 5. Procedure

```powershell
# elevated (from repo root)
.\guides\capture\capture.ps1 start -Out myserver -FilterIp 1.2.3.4 -FilterPort 6900,6121,5121
# ... launch the launcher, log in, enter the map, close the game ...
.\guides\capture\capture.ps1 stop  -Out myserver
```

Then:

```powershell
python guides/capture/pcap_tools.py flows  "$env:TEMP\ro_capture\myserver-1.pcapng"
python guides/capture/pcap_tools.py frames "$env:TEMP\ro_capture\myserver-1.pcapng" --port 6900
python guides/capture/pcap_tools.py hex    "$env:TEMP\ro_capture\myserver-1.pcapng" --port 6900 --limit 40
```

If the client is launched by a patcher, start the capture **before** the
patcher: the patcher usually fetches config/patches over HTTPS and then spawns
the client; the game connection is at the end of that chain.

---

## 6. Analysis pipeline

### 6.1 Find the game host and ports

`pcap_tools.py flows` prints one line per TCP flow with reassembled byte counts.
Sort by payload and discard CDN/TLS flows. On an RO server the game ports are
usually a contiguous block (e.g. 6900/6121/5121, or 13211/13212/13213, or
54361/54362/54363) and the login port is the lowest.

Confirm the login port without credentials:

```python
s.sendall(struct.pack('<HI', 0x0064, 0) + b'user'.ljust(24, b'\0') + b'pass'.ljust(24, b'\0') + b'\0')
# 0x4753 (Gepard) / 0x0AC4 (no gate) / 0x083E (plain error) identifies it
```

### 6.2 Reassembly rules

- group by unordered `(ip, port)` pair, direction from the **SYN** sender;
- order client bytes and server bytes separately by TCP sequence number;
- drop duplicates (pktmon multi-layer logging) and ignore retransmitted ranges.

### 6.3 Frame splitting

RO packets are `u16 opcode` at 0, and most carry `u16 length` at +2. Split with
the length field, then apply exceptions:

| Packet | Rule |
|---|---|
| `0x0064` | fixed 55 B (no length field on many clients) |
| `0x0065` / `0x0066` | fixed 17 B / 3 B |
| `0x0436` | 19 B or **23 B** depending on the server |
| `0x007D` / `0x0360` / `0x09A1` / `0x0AF5` / `0x0825` | 2 / 6 / 2 / 8 / 8 B |
| `0x083E` | 26 B (error code at +4) |
| custom/reused IDs | take the length from the observed burst (e.g. `0x0B18` = 49 or 88 B) |

`pcap_tools.py frames` already applies the common fixed table; anything it
labels with an implausible length is a signal that the packet is fixed-size or
that the stream was reassembled across a boundary - fall back to `hex`.

### 6.4 Reading the result

| Observation | Meaning |
|---|---|
| `0x4753` (36 B) after the first `0x0064` | [Gepard Shield](../../shields/gepard/01-gepard-roplay-bypass.md) login gate; 36 B = `id+len+session keys+dataHash+startTick+serverType+licenseId+codeVersion+packetVer` |
| client answers `0x0825` (8 B) | modern [RoPlay bypass](../../shields/gepard/01-gepard-roplay-bypass.md), `hash = 0` when the server does not validate |
| client answers `0xC392` (48 B) | newer Gepard builds; **the server usually still accepts the 8-byte `0x0825`** - always probe |
| `0x0AC4` (variable) | `AC_ACCEPT_LOGIN3`: session/account/login ids + char server entry |
| `0x0AC5` (156 B) | map handoff: GID, map name, IP, port |
| `0x0AF5` + `0x5395` | [RoPlay map patch](../../servers/rune-classic/gepard/01-protocol-and-gates.md): identify + ack; send `0x0AF5` before `0x0436` and again after accept-enter |
| `0x0B18` custom length | custom accept-enter (map name + coordinates at fixed offsets) |
| `0x556x` | [PlayGuard](../../servers/eternal-origin/playguard/01-playguard-and-hwban.md) (Eternal-Origin family) |
| `0x01DB` / `0x01DC` / `0x0826` | Skynet Hwban v6 (external field-test family) |
| `0x0C50`..`0x0C65` | [RoRe `rog_shield` control plane](../../servers/rore-rewrite/rog-shield/03-control-plane-0c5x.md) |
| `0x083E` code 0 / 1 / 2 | bad credentials / unknown account / already connected or blocked |

### 6.5 From capture to OpenKore

- **Endpoints:** copy IP/ports into `tables/servers.txt`.
- **serverType:** pick the kRO module whose PACKETVER matches the observed
  packets (e.g. `kRO_RagexeRE_2021_11_03` when `0x0AC4` + `0x0436` + `0x09A0`
  appear).
- **recvpackets overrides:** set every custom length you saw (`0B18`, `5395`,
  `0A39`, `08B9`, ...) as `ID -1` or a fixed value, otherwise the tokenizer
  desyncs after the first burst.
- **Custom send order:** replay the exact prelude (e.g. `0x0825` after the
  challenge, `0x0AF5` twice for RoPlay) in the Send module.

---

## 7. Pitfalls

| Trap | Symptom | Fix |
|---|---|---|
| circular buffer wrap | login packets missing, only map traffic | `--log-mode multi-file` |
| `--pkt-size` too small | frames end mid-body, digest checks fail | 512 B minimum for handshakes |
| duplicates | every packet appears 5-6 times | de-duplicate by `(src, sport, seq, len)` |
| direction heuristic | "C2S" frames that are clearly server data | use the SYN sender, not `port > 1024` |
| unfiltered noise | hundreds of MB of TLS | short window, then re-run filtered |
| TLS/HTTP3 | launcher login invisible | proxy or DNS-only capture |
| IPv6 | game flow missing | also filter/capture v6 or disable v6 on the NIC for the test |
| NIC offload | bad checksums, odd segmentation | harmless for RO framing; ignore |
| retransmits | duplicated payload at the same seq | keep the first copy |
| sequence wrap | reassembly out of order on long sessions | sort with wrap tolerance or cap the session |

---

## 8. Checklists

### Quick (single question, ~10 minutes)

1. Start a filtered capture (`-FilterIp <host>` + DNS, 512 B).
2. Reproduce once (launcher → login → map), close the client.
3. Stop + convert.
4. `pcap_tools.py flows --ip <host>` → confirm ports.
5. `pcap_tools.py frames --port <login>` → identify the gate.
6. Fake-credential probe if the gate needs a bypass decision.
7. Record: host, ports, frame table, bypass result, drop count.

### Full session

1. Record client/patcher hashes and versions (they identify the build).
2. Capture with filters, 512 B, multi-file.
3. Keep `console`/client logs beside the capture (timestamps align the phases).
4. Reconstruct: login → char → map bursts, with lengths and custom IDs.
5. Extract any `0x0AC4`/`0x0AC5` handoff values for `servers.txt`.
6. Write the server page: endpoints, gate, frame table, OpenKore deltas, limits.
7. Delete the raw capture after the evidence page is written.

---

## 9. Observed Gate Patterns (Reference Matrix)

Summary of wire patterns verified by this pipeline across tracked wiki servers and external live tests:

| Gate / Shield Pattern | Wire Signature | Bypass / Handling Observed | Map Prelude | Wiki Reference |
|---|---|---|---|---|
| **Gepard + RoPlay** | `0x4753` (36 B) | Server accepted `0x0825` (8 B, `hash = 0`) | `0x0AF5` + `0x0436` | [`Rune Classic`](../../servers/rune-classic/README.md) · [`Gepard Guide`](../../shields/gepard/01-gepard-roplay-bypass.md) |
| **Gepard (`0xC392` client)** | `0x4753` + client `0xC392` (48 B) | Server still accepted `0x0825` (8 B, `hash = 0`) | `0x0AF5` + `0x5395` RoPlay | *External live test (not tracked in `servers/`)* |
| **PlayGuard** | `0x556x` side-channel | Dedicated `eoPlayGuard` plugin (`0x5560/61/67/68`) | Standard `0x0436` (23 B) | [`Eternal-Origin`](../../servers/eternal-origin/README.md) |
| **Rog Shield** | 48 B X25519 + `0x0C50`..`0x0C65` | Pure-Python encrypted relay | Standard inside tunnel | [`RoRe`](../../servers/rore-rewrite/README.md) |
| **Skynet Hwban v6** | `0x01DB` / `0x01DC` / `0x0826` | Computed A/B challenge reply | Standard | *External live test (not tracked in `servers/`)* |

Key takeaway: **a client sending `0xC392` (48 B) does not mean `0x0825` is rejected** — always probe whether the server-side RoPlay exemption still accepts the 8-byte `0x0825` (`hash = 0`).
