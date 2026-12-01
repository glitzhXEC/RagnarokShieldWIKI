# Rune Classic — Protocol, Gates & Gepard Bypass Specification

> **Status:** `PROVEN (Live)` on 2026-11-14 (Login → Char → PIN → Map → In-Game, 150 s+ soak with 0 timeouts/desyncs).
> **Shared Mechanism:** Rune Classic uses the **Modern 8-byte Gepard-RoPlay Bypass** (`0x0825` + `0x0AF5`) — see [`../../../shields/gepard/01-gepard-roplay-bypass.md`](../../../shields/gepard/01-gepard-roplay-bypass.md) for why `gepard.dll` is not needed.

---

## 1. Server Identity & Endpoints

| Field | Value |
|---|---|
| Login Server | `168.222.20.31:25601` |
| Char Server | `168.222.20.31:25602` |
| Map Server | `168.222.20.31:25603` |
| Client Build / `PACKETVER` | kRO RagexeRE `2021-11-03` (`20211103`) |
| Login `version` / `charBlockSize` | `55` / `175` |
| Bypass Mode | **Modern 8-byte `0x0825` (`hash = 0`, unvalidated)** + **`0x0AF5` (`0x524F504C`)** |
| Legacy 66-byte `0x0825` | **Rejected** (`0x083E`) |

All integers are little-endian. Packet ID is `u16` at offset 0; variable-length packets carry `u16 length` at offset 2.

---

## 2. Gate 1 — Login (`168.222.20.31:25601`)

```text
C->S  0x0064  CZ_LOGIN (55 B): 64 00 | 37 00 00 00 | user[24] | pass[24] | clienttype[1]
S->C  0x4753  SC_GEPARD_INIT (36 B): 53 47 24 00 | challenge[32]
C->S  0x0825  Gepard bypass (8 B): 25 08 08 00 00 00 00 00   (u32 hash = 0)
C->S  0x0064  CZ_LOGIN (55 B, MUST replay same login packet!)
S->C  0x0AC4  AC_ACCEPT_LOGIN3 (variable, observed 224 B)
```

- **Hash validation:** Not validated on Rune Classic (`hash = 0`, computed hash, and random `u32` all return `0x0AC4`).
- **`0x0AC4` key offsets:** `sessionID` (`@4`, u32), `accountID` (`@8`, u32), `sessionID2` (`@12`, u32), `sex` (`@46`, u8), char IP (`@64`, 4 B), char port (`@68`, u16).
- **Cooldown note:** After a hard disconnect, login may return `0x0081 code 8` ("server still recognizes your last connection"); wait 60–100 s or retry.

---

## 3. Gate 2 — Char & PIN (`168.222.20.31:25602`)

> **Critical Rule:** **NEVER send `0x0825` to the char server** — it closes the socket immediately. Everything (`0x0065` → PIN → `0x0066`) must stay on **one TCP connection**.

```text
C->S  0x0065  CH_ENTER (17 B): 65 00 | AID(4) | sessionID(4) | sessionID2(4) | userLevel(2) | sex(1)
S->C  0x082D  char-list header (var, 29 B)
S->C  0x006B  char page (202 B, charBlockSize=175)
S->C  0x09A0  page count (6 B)           --> C->S 0x09A1 (2 B)
S->C  0x020D  ban list (4 B)
S->C  0x08B9  PIN request, state=1 (12 B, FIXED, NO length field): B9 08 | seed(4) | AID(4) | state(2)
C->S  0x08B8  PIN answer (10 B, NO NUL!): B8 08 | AID(4) | encoded_4_ascii_digits[4]
S->C  0x0B72  char info refresh (var, 179 B)
S->C  0x08B9  PIN result, state=0 (12 B)
C->S  0x0066  CZ_SELECT_CHAR (3 B): 66 00 | slot(1)
S->C  0x0AC5  HC_NOTIFY_ZONESVR2 (156 B, FIXED): C5 0A | GID(4) | map[16] | ip[4] | port(2) | ...
```

### PIN Scramble Algorithm (`PROVEN`)
```python
def pin_encode(seed: int, pin: str) -> str:
    keypad = list("0123456789")
    k = 2
    for pos in range(1, 10):
        seed = (0x881234 + seed * 0x3498) & 0xFFFFFFFF
        rp = seed % k
        if pos != rp:
            keypad[pos], keypad[rp] = keypad[rp], keypad[pos]
        k += 1
    pos_of = {ch: i for i, ch in enumerate(keypad)}
    return "".join(str(pos_of[d]) for d in pin)
```
- **Pitfall:** `0x08B8` must be **exactly 10 bytes** (`a4 a4`). Sending 11 bytes (`a4 Z*` with trailing NUL) desyncs the stream and causes `0x0066` to fail with `0x006C`.

---

## 4. Gate 3 — Map (`168.222.20.31:25603`)

```text
C->S  0x0AF5  ROPLAY_IDENTIFY (8 B): F5 0A 08 00 4C 50 4F 52   (magic = 0x524F504C)
C->S  0x0825  Gepard bypass   (8 B): 25 08 08 00 00 00 00 00
C->S  0x0436  CZ_ENTER       (23 B): 36 04 | AID(4) | GID(4) | AuthCode(4) | clientTime(4) | unk(4) | sex(1)
S->C  0x0283  ZC_AID          (6 B): 83 02 | AID(4)
S->C  0x0B18  accept-enter   (88 B, CUSTOM): 18 0B | filler[66] | map[16] | x(u16) | y(u16)
S->C  0x5395  RoPlay ack     (12 B, CUSTOM): 95 53 0C 00 01 00 00 00 01 00 00 00
C->S  0x0AF5  ROPLAY_IDENTIFY (8 B, MUST send a SECOND time on accept-enter!)
C->S  0x007D  CZ_NOTIFY_ACTORINIT (2 B, map loaded)
C->S  0x0360  sync (6 B)
```

### Critical Map-Gate Details
1. **`0x0436` MUST be 23 bytes (`a4 a4 a4 V V C`):**
   - `AuthCode = sessionID` (from `0x0AC4`), `clientTime = 0x524F504C`, `unk = 0`, `sex = 1`.
   - Standard 19-byte `0x0436` is silently dropped and the socket closes in 20–60 ms.
2. **`0x0B18` is 88 bytes (reused kRO ID):**
   - Offsets: `map[16]` at `@68..83`, `x (u16)` at `@84`, `y (u16)` at `@86`.
   - It is **not** kRO's 4-byte `EXTEND_BODYITEM_SIZE`.
3. **Second `0x0AF5` is mandatory:** Omitting it causes the map server to accept and then go silent.
4. **Keepalive:** Server sends `0x0B1D` (2 B `PING_LIVE`, first at ~5 s, then every few tens of seconds) → reply `0x0B1C`. Otherwise the server is **quiet while idle** (disable idle-traffic watchdogs).

---

## 5. `recvpackets` Overrides (Base: `kRO Ragexe_2021_11_03`)

Start from `tables/kRO/Ragexe_2021_11_03/recvpackets.txt` and apply these exact overrides:

| Packet ID | Length | Reason |
|---|---:|---|
| `0825` | `8` | RoPlay Gepard bypass (`C→S`, 8 B) |
| `0AF5` | `8` | `ROPLAY_IDENTIFY` (`C→S`, 8 B; stock is `3`) |
| `0B18` | `88` | Custom accept-enter (reused kRO ID) |
| `5395` | `12` | Custom RoPlay ack (consume to avoid desync) |
| `08B9` | `12` | Fixed PIN packet (no length field) |
| `09A0` | `6` | Char page count |
| `0AC5` | `156` | Fixed map server handoff |
| `4753` | `36` | `SC_GEPARD_INIT` |
| `082D` | `-1` | Variable char-list header |
| `0AC4` | `-1` | Variable login accept |
| `0B72` | `-1` | Variable char refresh |
| `009A` | `-1` | Chat (NOT `0`) |
| `01D7` | `15` | Weapon/shield display (NOT `11`) |

---

## 6. Known Pitfalls & Open Items

| Trap / Open Item | Detail |
|---|---|
| `0x0825` on char server | Instant disconnect — only send on login & map |
| 66 B classic `0x0825` | Refused with `0x083E` — use 8 B `0x0825` |
| 11 B `0x08B8` (trailing NUL) | Breaks `0x0066` → `0x006C`; must be 10 B |
| 19 B `0x0436` | Closes in 20–60 ms; must be 23 B |
| `0x0AF4` | Client hash/verification packet; drop/do not forward in proxies |
| `0x007F` / idle map | Idle server is silent; set OpenKore `play` timeout to `86400` (never `0`, which `Utils::timeOut()` treats as expired) |
| Still unknown | Exact fields inside `0x5395` (12 B RoPlay ack; unused by automation). *(Note: `0x4753` 36-byte layout is now fully decoded in [`../../../shields/gepard/01-gepard-roplay-bypass.md`](../../../shields/gepard/01-gepard-roplay-bypass.md).)* |
