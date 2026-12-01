# Multi-Server OpenKore Profile Standard (`profiles/<server-slug>/`)

> **Status:** `PROVEN (Binary + Live)` — Standard cross-server layout for sharing a single OpenKore checkout across multiple private servers (`rore-rewrite`, `rune-classic`, `eternal-origin`, and future targets) without plugin bleed, config overwrite, or interactive launcher stalls.
> **Scope:** OpenKore `XKore 0` profile directory layout, CLI launcher flags, plugin/module isolation, safe placeholder rules, and character-select hold settings.

---

## 1. Recommended Directory Layout (1 Checkout, N Servers)

Keep one clean `openkore/` checkout and isolate every server under `profiles/<server-slug>/`:

```text
openkore/
├── control/
│   ├── config.txt                  # Stock defaults only (no server credentials)
│   ├── sys.txt                     # Stock utility plugins only (NO server plugins like charfix/eoPlayGuard; NO profiles if using --control)
│   ├── timeouts.txt                # Stock defaults
│   └── items_control.txt, ...      # Shared stock control files
├── profiles/
│   ├── rore-rewrite/
│   │   ├── config.txt              # master RoRe Classic Rewrite, XKore 0, charfix_*
│   │   ├── sys.txt                 # loadPlugins 2, full stock utilities + charfix
│   │   ├── timeouts.txt            # Optional overrides
│   │   └── logs/                   # Per-server logs (--logs=profiles/rore-rewrite/logs)
│   ├── rune-classic/
│   │   ├── config.txt              # master Rune Classic - Rune RO (Thailand), XKore 0
│   │   ├── sys.txt                 # loadPlugins 2, full stock utilities (no charfix)
│   │   ├── timeouts.txt            # Optional overrides
│   │   └── logs/
│   └── eternal-origin/
│       ├── config.txt              # master Eternal Origin (20250716), XKore 0, debugPacket_exclude 0BF6
│       ├── sys.txt                 # loadPlugins 2, full stock utilities + eoPlayGuard
│       ├── timeouts.txt            # Optional overrides
│       └── logs/
├── plugins/
│   ├── charfix/                    # Loaded ONLY by profiles/rore-rewrite/sys.txt
│   └── eoPlayGuard/                # Loaded ONLY by profiles/eternal-origin/sys.txt
└── tables/
    ├── servers.txt                 # Append/merge each server block (never overwrite)
    └── kRO/
        ├── recvpackets_rore.txt
        ├── recvpackets_rune.txt
        └── recvpackets_eo.txt
```

> **Never commit `profiles/*/config.txt`, `hwid.txt`, or `logs/`** to version control — they hold local session settings and credentials.

---

## 2. Standard CLI Launcher (Source-Verified Against `Settings.pm` & `profiles.pl`)

Verified directly against OpenKore `src/Settings.pm` (`GetOptions`, lines 183–215) and `plugins/profiles/profiles.pl` (lines 59–105). Note that **`--timeouts` is NOT a valid OpenKore CLI option** — per-profile `timeouts.txt` is loaded via `--control` (path list) or the `profiles` plugin.

### Option A — Recommended (Deterministic, Zero Interactive Menu)

Keep `profiles` **out** of `loadPlugins_list` in `profiles/<slug>/sys.txt`, and pass `--control="profiles\<slug>;control"` (on Windows, `Settings.pm:212` splits `--control` on `;`, searching `profiles\<slug>\` first for `config.txt` and `timeouts.txt`, then falling back to `control\` for stock files like `items_control.txt`):

```powershell
# Eternal-Origin
.\start.exe `
  --control="profiles\eternal-origin;control" `
  --sys=profiles\eternal-origin\sys.txt `
  --logs=profiles\eternal-origin\logs

# Rune Classic
.\start.exe `
  --control="profiles\rune-classic;control" `
  --sys=profiles\rune-classic\sys.txt `
  --logs=profiles\rune-classic\logs

# RoRe : Rewrite (after rore_proxy3.py is listening on 127.0.0.1:6910)
.\start.exe `
  --control="profiles\rore-rewrite;control" `
  --sys=profiles\rore-rewrite\sys.txt `
  --logs=profiles\rore-rewrite\logs `
  --ai=manual

# Offline smoke test (no network connection)
.\start.exe --control="profiles\<slug>;control" --sys=profiles\<slug>\sys.txt --no-connect
```

> Always launch with `.\start.exe` on Windows (bundles Perl + `XSTools.dll` + `Carp::Assert`), not raw host `perl openkore.pl`.

### Option B — Using OpenKore's `profiles` Plugin

If `profiles` **is** enabled in `sys.txt`, you **must** pass `--profile=<slug>` matching a folder under `profiles/<slug>/` (`profiles.pl:102` unshifts `profiles/<slug>` onto `@Settings::controlFolders`):

```powershell
.\start.exe --profile=rune-classic --sys=profiles\rune-classic\sys.txt --logs=profiles\rune-classic\logs
```

### Ready-to-Copy Templates: `profiles/<slug>/sys.txt` (Required for `--control` Mode)

> **CRITICAL (Verified in `KoreLab` with `--no-connect`):** Stock `control/sys.txt` includes `profiles` in `loadPlugins_list`. If you copy stock `sys.txt` into `profiles/<slug>/sys.txt` and launch with `--control` (without `--profile`), `profiles.pl:88` opens `Please choose a Profiles folder.` and **hangs silently with zero logs**.
> Conversely, leaving `loadPlugins_list` completely empty disables stock utility plugins such as `reconnect` (so a dropped char/map socket will not auto-reconnect). Keep the stock utility plugins you need (at minimum `reconnect`) and **remove `profiles`**:

**RoRe (`profiles/rore-rewrite/sys.txt`):**
```ini
loadPlugins 2
loadPlugins_list macro,breakTime,raiseStat,raiseSkill,map,reconnect,eventMacro,item_weight_recorder,xconf,OTP,LatamChecksum,AdventureAgency,LATAMTranslate,charfix
```

**Rune Classic (`profiles/rune-classic/sys.txt`):**
```ini
loadPlugins 2
loadPlugins_list macro,breakTime,raiseStat,raiseSkill,map,reconnect,eventMacro,item_weight_recorder,xconf,OTP,LatamChecksum,AdventureAgency,LATAMTranslate
```

**Eternal-Origin (`profiles/eternal-origin/sys.txt`):**
```ini
loadPlugins 2
loadPlugins_list macro,breakTime,raiseStat,raiseSkill,map,reconnect,eventMacro,item_weight_recorder,xconf,OTP,LatamChecksum,AdventureAgency,LATAMTranslate,eoPlayGuard
```

> **Headless first-run:** stock OpenKore can open the interactive `Compile portals?` prompt (first run, or after map updates). In a `--control` launch this blocks with no log until answered. Put `portalCompile 1` in `profiles/<slug>/config.txt` to auto-compile, or `portalCompile -1` to skip. Do not leave it at `0` (ask) for unattended runs.

### Flag Comparison (`Settings.pm` + `profiles.pl`)

| Option | Actual Behavior | Recommendation |
|---|---|---|
| `--control="profiles\<slug>;control" --sys=profiles\<slug>\sys.txt --logs=profiles\<slug>\logs` | Loads `config.txt` & `timeouts.txt` from `profiles\<slug>\`, falls back to `control\` for stock files, isolates `sys.txt` & logs; never opens interactive menu **as long as `profiles` is excluded from `sys.txt`** | **Recommended default** |
| `--profile=<slug> --sys=... --logs=...` | Works when `profiles` plugin is enabled and `<slug>` matches `profiles/<slug>` | Valid alternative |
| `profiles` plugin enabled **without** `--profile=<slug>` | `profiles.pl:88` calls `$interface->showMenu("Please choose a Profiles folder.")` and blocks forever in headless runs | **AVOID** (root cause of headless profile stalls) |
| `--config=...` **without** `--sys=...` | Falls back to global `control\sys.txt` | **AVOID** — causes cross-server plugin bleed (e.g. Rune Classic loading RoRe's `charfix.pl`) |
| `--timeouts=...` | **Does NOT exist** in `Settings.pm` `GetOptions` (silently ignored via `pass_through`) | **DO NOT USE** |

---

## 3. Multi-Server Isolation Rules (Prevent Cross-Server Breakage)

1. **Keep global `control/sys.txt` free of server-specific plugins:**
   Keep `loadPlugins 2` and stock utility plugins (at minimum `reconnect`) in `control/sys.txt`, but **remove server-specific plugins** (`charfix`, `eoPlayGuard`) — and remove `profiles` when launching with `--control`. Enable server-specific plugins **only** inside that server's `profiles/<slug>/sys.txt`.
2. **Do not mutate shared base `src/Network/*/kRO/RagexeRE_2021_11_03.pm` without guards:**
   - Multiple servers inherit from `RagexeRE_2021_11_03.pm` (e.g., `RuneRO.pm` uses `use base qw(Network::Receive::kRO::RagexeRE_2021_11_03)`).
   - Patching `RagexeRE_2021_11_03.pm` directly for RoRe (`09FF`/`09FD`, `login_error`) silently leaks into Rune Classic and Eternal-Origin unless guarded by `$masterServer->{serverType}` or isolated into a dedicated server subclass (`kRO/RoRe.pm`).
   - Similarly, all edits to `src/Network/Receive.pm` and `src/Network/DirectConnection.pm` must be guarded with `if ($masterServer->{serverType} eq 'kRO_RuneRO')`.
3. **Append/merge `tables/servers.txt`:**
   Never overwrite `tables/servers.txt` when adding a second server; verify each `[Server Name]` block appears exactly once.

---

## 4. Safe Placeholder & Format Rules (Avoid Silent Login Failures)

| Field | Common Pitfall | Correct Rule |
|---|---|---|
| `loginPinCode` (e.g. Rune Classic) | Writing `loginPinCode 0000` as a "placeholder" — OpenKore **actually sends `0000`** on the wire, risking PIN error (`0x006C`) or lockout | Leave `loginPinCode` **unset/commented** until a real PIN is supplied at runtime |
| `hwid.txt` (Eternal-Origin) | Hand-writing a lowercase 64-hex placeholder — server rejects lowercase silently (`Timeout on Account Server` after `S 5560`, no `0x0AC4`) | Always generate via `make_spoof_hwid.py` or `eo_hwid.py` (**64 uppercase hex `^[0-9A-F]{64}$`**) |
| `hwid` / `parts` (RoRe) | Using random mismatched strings — server rejects with `0x0C57 code 16` | Always generate via `gen_synthetic_hwid.py` so `RSID2\|p_smbios\|p_disk` recomputes |

---

## 5. Optional: Holding at Character Selection (Opt-in, Without Entering Map)

> **Opt-in only:** Apply these recipes only when the operator explicitly asks to stop at the character list. There is no automatic hold: choose Mode B (or set the hold config) before launch. Without a hold request, use the normal `char 0` flow and OpenKore continues to the map.

By default, server guides show the full Login → Char → Map flow (`char 0`). In OpenKore `src/Network/Receive.pm` (~line 910), **`if ($masterServer->{pinCode})` is checked BEFORE `elsif ($config{pauseCharLogin})`**, so the hold recipe depends on `pinCode`:

### A. Servers with `pinCode 0` (**Eternal-Origin**, **RoRe**)
1. In `profiles/<slug>/config.txt`:
   ```ini
   char
   pauseCharLogin 86400
   ```
2. In `profiles/<slug>/timeouts.txt` (loaded via `--control="profiles\<slug>;control"`):
   ```ini
   charlogin 86400
   ```
   *(Caveat: `pauseCharLogin 86400` expires after 24 hours and then calls `CharacterLogin()`; raise the value if you need to hold longer than 24 h. In contrast, `pinCode 1` servers below hold indefinitely because `pauseCharLogin` is never used.)*

### B. Servers with `pinCode 1` (**Rune Classic**)
- `pauseCharLogin` is **never reached** because `Receive.pm` enters the `if ($masterServer->{pinCode})` branch first.
- Holding after character list requires:
  1. Leave `char` unset in `profiles/rune-classic/config.txt`.
  2. Guard hook 2.2 in `src/Network/Receive.pm` (`login_pin_code_request`):
     `$messageSender->sendCharLogin($config{char}) if (defined $config{char} && $config{char} ne '');`
  3. Set `charlogin 86400` in `profiles/rune-classic/timeouts.txt`.
  4. **PIN prompt caveat:** If the server sends `0x08B9` requesting a PIN (`flag == 1`) while `loginPinCode` is blank, `Receive.pm` calls `queryAndSaveLoginPinCode()` and waits for console input — unattended hold works only when the account has no PIN (`flag == 0`/`7`) or a real PIN is supplied at runtime.

---

## 6. Per-Server Integration Guides

| Server | Integration Page | Required Plugin(s) in `profiles/<slug>/sys.txt` |
|---|---|---|
| **RoRe : Rewrite** | [`servers/rore-rewrite/rog-shield/07-openkore-integration.md`](../../servers/rore-rewrite/rog-shield/07-openkore-integration.md) | `charfix` (relay `rore_proxy3.py` runs externally) |
| **Rune Classic** | [`servers/rune-classic/gepard/02-openkore-integration.md`](../../servers/rune-classic/gepard/02-openkore-integration.md) | *(none — handled by `kRO/RuneRO.pm` + 3 core hooks)* |
| **Eternal-Origin** | [`servers/eternal-origin/playguard/02-openkore-integration.md`](../../servers/eternal-origin/playguard/02-openkore-integration.md) | `eoPlayGuard` |
