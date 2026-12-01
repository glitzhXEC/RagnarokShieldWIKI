# Gepard Shield — Why `gepard.dll` Can Be Bypassed (Cross-Server Methodology)

> **Status:** `PROVEN (Binary + Live)` — Verified against `RoPlay.js` reference and live Rune Classic login/char/map sessions.
> **Scope:** Reusable cross-server guide for **Gepard Shield** private servers.
> For server-specific endpoints, packet lengths, and overrides, see each server's own folder (e.g. [`../../servers/rune-classic/gepard/01-protocol-and-gates.md`](../../servers/rune-classic/gepard/01-protocol-and-gates.md)).

---

## 1. Why You Don't Need to Pass Through `gepard.dll`

`gepard.dll` (typically ~28 MB, protected with VMProtect `.vmp0`/`.vmp2`) only runs on **Windows PC clients**. It cannot execute inside a browser or mobile client.

When a Gepard-protected server also supports **RoPlay** (or another official web/mobile client shipped by the publisher), the server **must** include a server-side Gepard bypass/exemption patch so those clients can connect to the same TCP game ports without `gepard.dll`:

- Instead of devirtualizing 20+ MB of VMProtect code in `gepard.dll` (which is open-ended and detects debuggers/HyperDbg), the permitted non-Gepard handshake is **already defined in plaintext/deobfuscatable form** inside the publisher's JS/launcher client (`Core/roplay_server` in `RoPlay.js`).
- **Stop Rule:** If a Gepard server does **not** ship any alternate web/mobile/RoPlay client and rejects `0x0825`, then no permitted non-Gepard path exists — attacking `gepard.dll` becomes a VMProtect devirtualization project (separate scope).

---

## 2. The Two Server-Side Gepard-RoPlay Bypass Variants

Extracted verbatim from `Core/roplay_server` — see clean ~120-line extract [`ref/roplay-gepard-bypass-extract.js`](ref/roplay-gepard-bypass-extract.js) (or full original snapshot [`ref/RoPlay.js`](ref/RoPlay.js) for future patch diffing).

### `0x4753` (`SC_GEPARD_INIT`, 36 bytes — Server → Client)
Sent by the Login server in reply to the initial `0x0064`:
```text
[0:2]   u16 id = 0x4753        [2:4]   u16 packetSize = 0x0024 (36)
[4:6]   u16 sendSessionKey     [6:8]   u16 recvSessionKey     [8:10] u16 syncSessionKey
[10:14] u32 dataHash           [14:22] u64 startTick (low u32 feeds challengeHash)
[22:24] u16 serverType         [24:28] u32 licenseId
[28:32] u32 codeVersion        [32:36] u32 packetVer
```

### Variant A — Classic Gepard Patch (66 bytes)
Used when `serverHasGepard() && !usesRoPlayMapPatch()`:
```text
Packet ID : 0x0825
Length    : 0x0042 (66 bytes)
Layout    : u16(0x0825) || u16(0x0042) || 0x00 * 56 || b"roplay"   (ASCII "roplay" at offset 0x3C)
```
Sent on both Login (after `0x4753`) and Map sockets.

### Variant B — Modern RoPlay Map Patch (8 bytes + `0x0AF5`)
Used when `serverHasGepard() && usesRoPlayMapPatch()` *(proven live on Rune Classic)*:

1. **`0x0825` (`PACKET_CA_LOGIN_PACKET_7`, 8 bytes):**
   ```text
   u16(0x0825) || u16(0x0008) || u32le(challengeHash)
   ```
   - If the server sets `gepardRoplayTokenKey`, `challengeHash` is computed from the `startTick` (`u32`) inside `0x4753` (`SC_GEPARD_INIT`):
     ```python
     DATA_HASH_CONST_1 = 0x94FDD838
     DATA_HASH_CONST_2 = 0x869BEF40

     def gepard_roplay_hash(start_tick: int, token_key: str) -> int:
         h = DATA_HASH_CONST_1
         for shift in (0, 8, 16, 24):
             h = (h * DATA_HASH_CONST_2 + ((start_tick >> shift) & 0xFF)) & 0xFFFFFFFF
         for ch in token_key:
             h = (h * DATA_HASH_CONST_2 + ord(ch)) & 0xFFFFFFFF
         return h
     ```
   - If `gepardRoplayTokenKey` is empty (or the server does not validate it), **`challengeHash = 0`** (`25 08 08 00 00 00 00 00`).

2. **`0x0AF5` (`PACKET_CA_ROPLAY_IDENTIFY`, 8 bytes — Map server only):**
   ```text
   u16(0x0AF5) || u16(0x0008) || u32le(0x524F504C)   # "ROPL" = MAP_FLAG_MAGIC
   ```
   - Sent on the Map socket **before** `0x0825` + `0x0436` (`CZ_ENTER`), AND **again** immediately after receiving the map accept-enter packet.

---

## 3. Standard Login / Char / Map Gate Flow (Modern Variant)

```text
LOGIN : C->S 0x0064 (CZ_LOGIN)
        S->C 0x4753 (SC_GEPARD_INIT, 36 B: id + len + 32 B challenge)
        C->S 0x0825 (8 B bypass)
        C->S 0x0064 (MUST REPLAY login packet after 0x0825!)
        S->C 0x0AC4 (AC_ACCEPT_LOGIN3)

CHAR  : C->S 0x0065 (CH_ENTER — NEVER send 0x0825 on the char server!)
        ...  char list + PIN (0x08B9 / 0x08B8) + 0x0066 (all on ONE TCP connection)
        S->C 0x0AC5 (HC_NOTIFY_ZONESVR2)

MAP   : C->S 0x0AF5 (ROPLAY_IDENTIFY, 8 B)
        C->S 0x0825 (Gepard bypass, 8 B)
        C->S 0x0436 (CZ_ENTER — check 19 B vs 23 B per server!)
        S->C 0x0283 (ZC_AID) + accept-enter packet
        C->S 0x0AF5 (ROPLAY_IDENTIFY AGAIN) + 0x007D (map loaded) + 0x0360 (sync)
```

---

## 4. Six-Step Checklist for Any New Gepard Server

When investigating a **new** Gepard-protected server, run probes in this exact order (one variable per fresh TCP connection, record raw hex):

1. **Reachability & Bare `0x0064`:**
   - Send standard 55-byte `0x0064` to the login port.
   - `0x4753` (36 B) → Gepard login gate confirmed.
   - `0x0AC4` directly → No login gate (char/map may still differ).
2. **Artifact Sweep Before Guessing:**
   - Check client files (`gepard.dll`, `gepard.grf`, `gepard.license`, `gepard.register`, `cps.dll`).
   - Check if the server ships a web/RoPlay/launcher JS bundle; grep for `0x825`, `0x4753`, `0xaf5`, `ROPLAY_IDENTIFY`, `LOGIN_PACKET_7`, `gepardRoplayTokenKey`, `sendGepardBypass`.
3. **Differential `0x0825` Matrix (on Login after `0x4753`):**
   - Test: `none` (re-send `0x0064` only), `hash0` (8 B, `hash=0`), `hash` (8 B, computed), `rand` (8 B, random u32), `classic` (66 B + `"roplay"` at `0x3C`).
   - Remember to **replay `0x0064`** right after `0x0825`!
4. **Per-Server Acceptance:**
   - Verify whether `0x0825` is accepted on Login, **rejected on Char** (normal!), and accepted on Map.
5. **Map `0x0436` (`CZ_ENTER`) Matrix:**
   - Test payload length (**19 B** vs **23 B**), `AuthCode` (`sessionID` vs `sessionID2`), and `clientTime` (`0x524F504C` vs current tick). Fast close (20–60 ms) = wrong `0x0436` body.
6. **Accept Burst Framing:**
   - Start from the official kRO `recvpackets.txt` for that server's `PACKETVER`, capture the raw map accept burst in hex, and override any custom/reused packet IDs (such as custom `0x0B18` or `0x5395`).

---

## 5. What Is Shared vs What Varies Per Server

| Reusable Across Gepard+RoPlay Servers | Varies Per Server (Document in `servers/<name>/`) |
|---|---|
| `0x4753` (36 B) init → `0x0825` bypass → replay `0x0064` | Login / Char / Map IP:port |
| 66 B classic vs 8 B modern `0x0825` + `gepardRoplayHashChallenge` | Whether `gepardRoplayTokenKey` is validated or `hash=0` passes |
| Char server rejects `0x0825` and binds `0x0065`→PIN→`0x0066` to one TCP socket | `PACKETVER`, `version`, `charBlockSize`, `0x0436` length (19 B vs 23 B) |
| Map `0x0AF5` (`0x524F504C`) sent before enter and again on accept | Custom/reused packet IDs (e.g. `0x0B18` 88 B, `0x5395` 12 B) & `recvpackets` overrides |
