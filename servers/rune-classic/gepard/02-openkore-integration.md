# Rune Classic — OpenKore XKore 0 Integration & Troubleshooting

> **Status:** `PROVEN (Live)` on stock OpenKore (`XKore 0`, `serverType kRO_RuneRO`, `PACKETVER 20211103`).
> **Prerequisites:** Read [`01-protocol-and-gates.md`](01-protocol-and-gates.md) and [`../../../shields/gepard/01-gepard-roplay-bypass.md`](../../../shields/gepard/01-gepard-roplay-bypass.md).
> **Ready-to-Copy Modules:** [`../tools/openkore/`](../tools/openkore/) (`Send/kRO/RuneRO.pm`, `Receive/kRO/RuneRO.pm`, `recvpackets_rune.txt`).

---

## 1. Minimal Diff Checklist (Clean OpenKore Checkout)

1. Copy `Send/kRO/RuneRO.pm` → `src/Network/Send/kRO/RuneRO.pm`
2. Copy `Receive/kRO/RuneRO.pm` → `src/Network/Receive/kRO/RuneRO.pm`
3. Copy (or regenerate) `recvpackets_rune.txt` → `tables/kRO/recvpackets_rune.txt`
4. Patch 3 small hooks in core OpenKore:
   - `src/Network/Receive.pm` → `gepard_request` (`0x4753`)
   - `src/Network/Receive.pm` → `login_pin_code_request` (`0x08B9` flags `0` & `7`)
   - `src/Network/DirectConnection.pm` → char-select branch
5. Add `[Rune Classic - Rune RO (Thailand)]` to `tables/servers.txt` (`pinCode 1`, `charBlockSize 175`).
6. Create `profiles/rune-classic/config.txt`, `profiles/rune-classic/sys.txt` (**without** `profiles` or `charfix` in `loadPlugins_list`), and `profiles/rune-classic/timeouts.txt` (see §5). Add `loginPinCode <real-pin>` only for full-login runs.

---

## 2. Core OpenKore Hooks (3 Small Edits)

### 2.1 `src/Network/Receive.pm` — `gepard_request` (`0x4753`)
> **Important:** `0x4753` requires **both** the `$self->{packet_list}{'4753'} = ['gepard_request', 'a*', [qw(data)]]` registration (already included in [`Receive/kRO/RuneRO.pm`](../tools/openkore/Receive/kRO/RuneRO.pm)) **and** the handler below — without `packet_list` registration, OpenKore logs `Unknown switch: 4753` and login stalls before `0x0AC4`.

Send the 8-byte `0x0825` bypass and immediately replay `0x0064`:
```perl
sub gepard_request {
	my ($self, $args) = @_;
	debug "Gepard 0x4753 challenge: " . unpack('H*', $args->{RAW_MSG} // '') . "\n", "connection";

	my $bypass = pack('v v V', 0x0825, 8, 0);
	$messageSender->sendToServer($bypass);
	debug "Sent RoPlay Gepard bypass (0x0825, 8 bytes)\n", "connection";

	$messageSender->sendMasterLogin($config{username}, $config{password},
		$masterServer->{master_version}, $masterServer->{version});
	debug "Re-sent master login after 0x0825 bypass\n", "connection";
}
```

### 2.2 `src/Network/Receive.pm` — `login_pin_code_request` (`0x08B9`)
In both the `flag == 0` (PIN OK) and `flag == 7` (PIN disabled) branches, send `0x0066` on the **same** char connection:
```perl
if ($masterServer->{serverType} eq 'kRO_RuneRO' && $net->{runeCharSelect}) {
	$net->{runeCharSelect} = 0;
	$messageSender->sendCharLogin($config{char})
		if (defined $config{char} && $config{char} ne '');
}
```

### 2.3 `src/Network/DirectConnection.pm` — Char-Select Branch
In `CONNECTED_TO_LOGIN_SERVER`, send `0x0065` first instead of `0x0066` so PIN runs on the same TCP connection:
```perl
if ($masterServer->{serverType} eq 'kRO_RuneRO') {
	$net->{runeCharSelect} = 1;
	$messageSender->sendGameLogin($accountID, $sessionID, $sessionID2, $accountSex);
} else {
	$messageSender->sendCharLogin($config{'char'});
}
```

> Keep `src/Network/Send.pm` clean: `sendCharLogin` must **NOT** prepend `0x0825` (char server closes on `0x0825`). All RuneRO-specific send/receive logic lives in `kRO/RuneRO.pm`.

---

## 3. Server Modules (`kRO/RuneRO.pm`)

- **`src/Network/Send/kRO/RuneRO.pm`** (inherits `RagexeRE_2021_11_03`):
  - Overrides `08B8` to `a4 a4` (**10 bytes, no NUL** — `Z*` sends 11 bytes and breaks `0x0066`).
  - Overrides `0436` to 23 bytes (`a4 a4 a4 V2 C`).
  - Implements `sendRoPlayIdentify()` (`0x0AF5`, 8 B, `0x524F504C`) and `sendMapLogin()` (`0x0AF5` + `0x0825` + 23 B `0x0436`).
- **`src/Network/Receive/kRO/RuneRO.pm`** (inherits `RagexeRE_2021_11_03`):
  - Maps `0B18` (`x66 a16 v v`, 88 B custom accept-enter) → sends second `0x0AF5`, sets `$net->setState(Network::IN_GAME)` explicitly (required for `XKore 0`), calls `main::initMapChangeVars()`, widens `$timeout{maplogin}{timeout}` and `$timeout{play}{timeout}` to **`86400`** (never `0` — `Utils::timeOut()` treats `0` as expired!), and sends `0x007D` + `0x0360`.
  - Maps `5395` to no-op `rune_roplay_ack` so the parser does not warn.
  - Widens `$timeout{play}{timeout} = 86400` again inside `map_changed`.

Full source files: [`../tools/openkore/Send/kRO/RuneRO.pm`](../tools/openkore/Send/kRO/RuneRO.pm) and [`../tools/openkore/Receive/kRO/RuneRO.pm`](../tools/openkore/Receive/kRO/RuneRO.pm).

---

## 4. `tables/kRO/recvpackets_rune.txt`

**Recommended:** Copy the canonical prebuilt [`../tools/openkore/recvpackets_rune.txt`](../tools/openkore/recvpackets_rune.txt) directly (exact SHA-256 match). If regenerating from `tables/kRO/Ragexe_2021_11_03/recvpackets.txt`, include all **13** measured overrides (including `0825` and `0AF5`; note the 1-line comment header differs from the canonical 7-line header, though packet entries are identical):

```python
from pathlib import Path

BASE = Path("tables/kRO")
std  = BASE / "Ragexe_2021_11_03" / "recvpackets.txt"
out  = BASE / "recvpackets_rune.txt"

table = {}
for line in std.read_text(encoding="utf-8", errors="replace").splitlines():
    p = line.strip().split()
    if len(p) >= 2 and not line.strip().startswith("#"):
        try:
            table[int(p[0], 16)] = int(p[1])
        except ValueError:
            pass

table.update({
    0x0825: 8,    # RoPlay Gepard bypass (C->S, 8 B)
    0x0AF5: 8,    # ROPLAY_IDENTIFY (C->S, 8 B; stock is 3)
    0x0B18: 88,   # custom accept-enter
    0x5395: 12,   # custom RoPlay ack
    0x082D: -1,   # variable char-list header
    0x08B9: 12,   # fixed PIN (no length field)
    0x09A0: 6,    # char page count
    0x0AC4: -1,   # variable login accept
    0x0AC5: 156,  # fixed map handoff
    0x0B72: -1,   # variable char refresh
    0x4753: 36,   # SC_GEPARD_INIT
    0x009A: -1,   # chat (NOT 0)
    0x01D7: 15,   # weapon/shield display (NOT 11)
})

lines = ["# Rune Classic length table: kRO 2021-11-03 + measured overrides"]
lines += [f"{pid:04X} {table[pid]}" for pid in sorted(table)]
out.write_text("\n".join(lines) + "\n", encoding="ascii")
```

---

## 5. Configuration (`servers.txt` & `config.txt`)

### `tables/servers.txt`
```ini
[Rune Classic - Rune RO (Thailand)]
ip 168.222.20.31
port 25601
private 1
master_version 0
version 55
serverType kRO_RuneRO
serverEncoding Thai
addTableFolders kRO
recvpackets recvpackets_rune.txt
charBlockSize 175
secureLogin 0
secureLogin_type 0
secureLogin_requestCode
secureLogin_account 0
gameGuard 0
pinCode 1
charDeleteDateType 1
blockingPlayerCancel 1
rankingSystemType 1
itemListType 1
ignoreAntiCheatWarning 0
```

### `profiles/rune-classic/sys.txt` (Required — Keep Stock Utilities like `reconnect`, Exclude `profiles` & `charfix`)
```ini
loadPlugins 2
loadPlugins_list macro,breakTime,raiseStat,raiseSkill,map,reconnect,eventMacro,item_weight_recorder,xconf,OTP,LatamChecksum,AdventureAgency,LATAMTranslate
```
*(Keeping `reconnect` ensures dropped char/map sockets auto-reconnect. If `profiles` remains in `loadPlugins_list`, launching with `--control` without `--profile` hangs silently at the interactive profile menu. See [`guides/openkore/01-multi-server-profiles.md`](../../../guides/openkore/01-multi-server-profiles.md).)*

### `profiles/rune-classic/timeouts.txt` (For Mode B Hold)
```ini
charlogin 86400
```

### `profiles/rune-classic/config.txt` - Mode A: Full Login (Default, Enters Map)

> **Default:** Mode A. Use Mode B only when the operator explicitly requests a hold at the character list; otherwise the normal flow continues to the map.

```ini
master Rune Classic - Rune RO (Thailand)
server 0
char 0
XKore 0
# Avoid the stock "Compile portals?" console prompt on first run.
portalCompile 1
# loginPinCode <real-pin>   # NEVER use 0000 as a placeholder - OpenKore sends it literally!
pauseCharLogin 0
debugPacket_received 0
debugPacket_sent 0
```

### `profiles/rune-classic/config.txt` - Mode B: Hold at Character Selection (Opt-in Only, No Map Entry)
```ini
master Rune Classic - Rune RO (Thailand)
server 0
char
XKore 0
# Avoid the stock "Compile portals?" console prompt on first run.
portalCompile 1
# loginPinCode <real-pin>   # Required at runtime if server sends 0x08B9 flag=1; leave unset if no PIN
debugPacket_received 0
debugPacket_sent 0
```
- **Why `pauseCharLogin` is omitted in Mode B:** Because Rune Classic sets `pinCode 1`, `Receive.pm` enters `if ($masterServer->{pinCode})` **before** `elsif ($config{pauseCharLogin})`, so `pauseCharLogin` has **no effect**. Holding relies strictly on `char` being unset + the hook 2.2 guard (`if (defined $config{char} && $config{char} ne '')`) + `charlogin 86400`.
- **Launcher:** `.\start.exe --control="profiles\rune-classic;control" --sys=profiles\rune-classic\sys.txt --logs=profiles\rune-classic\logs` (or add `--no-connect` for an offline smoke test).

---

## 6. Verification & Pass Criteria

### Mode A (Full Login → Map) Expected Console
```text
Connecting to Account Server...
... 0AC4 Account Info ...
Connecting to Character Server...
Waiting for PIN code request
Server requested PIN password in order to select your character.
PIN code is correct.
Connecting to Map Server...
You are now in the game
Your Coordinates: <x>, <y>
```

### Mode B Expected Console (Only When the Hold Is Explicitly Selected)
```text
Connecting to Account Server...
... 0AC4 Account Info ...
Connecting to Character Server...
Received characters from Character Server
Waiting for PIN code request
PIN code is correct.   # (or no PIN requested if flag == 7)
# Stops here — no 0x0066 sent, no "Connecting to Map Server..."
```
Pass criteria:
- **Mode A (Full Login → Map, 5-minute soak):** zero `Timeout on Map Server`, zero `Disconnected from Map Server`, zero `Packet Tokenizer: Unknown switch`.
- **Mode B (Hold at Character Selection):** zero `Timeout on Character Server`, no `0x0066` sent, no `Connecting to Map Server...`, zero `Packet Tokenizer: Unknown switch`.

---

## 7. Quick Diagnostic Flow (Troubleshooting)

| Symptom | Root Cause & Fix |
|---|---|
| `0x4753` arrives, then silence (no `0x0AC4`) | `gepard_request` did not send 8 B `0x0825` or did not replay `0x0064` |
| `0x083E` refused login | Sent 66 B classic bypass; switch to 8 B `0x0825` (`hash = 0`) |
| `0x0081 code 8` ("still recognizes last connection") | Stale session on login server; retry or wait 60–100 s |
| Char socket closes right after `0x0065` | `0x0825` was sent to `:25602`; never send bypass on char server |
| `0x006C` ("invalid character specified") | Check in order: (1) `0x08B8` is 11 B instead of 10 B (`a4 a4`); (2) `pinCode 0` opened a second connection; (3) `0x0066` sent before `0x08B9 state 0` |
| Map closes in 20–60 ms after `0x0436` | Sent 19 B `CZ_ENTER`; must be 23 B (`a4 a4 a4 V V C`, `clientTime = 0x524F504C`, `unk = 0`) |
| Map accepts (`0x0B18`) then goes silent | Second `0x0AF5` was not sent from the `0B18` handler |
| `Timeout on Map Server` at ~12 s | `maplogin 12` fired — call `$net->setState(Network::IN_GAME)` explicitly in `rune_map_login` |
| `Timeout on Map Server` at ~40 s | Idle server sends no `0x007F` — set `$timeout{play}{timeout} = 86400` after `initMapChangeVars()` (never `0`) |
| `Packet Tokenizer: Unknown switch: 0000` | Wrong packet length shifted stream — check `01D7 15`, `009A -1`, `0B18 88`, `5395 12` |
