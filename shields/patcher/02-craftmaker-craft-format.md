# CraftMaker `.craft` Patch Format — Structure, Key Recovery & Extraction

> **Status:** `PROVEN (Binary / Offline)` — Verified against live Rune Classic (`Rune Patcher.exe`, Patch 33 `patch_25691127_174152.craft`, 2026-11-28) and an additional Sitecraft Studio patcher + 10 `.craft` archives (2026-11-30).
>
> **Scope:** Any private server whose `.NET` patcher downloads `patch_*.craft` containers (e.g., **Rune Classic** and other Sitecraft Studio patcher deployments). Covers the **patch container** only — not the game shield (`gepard.dll`, etc.) and not GRF encryption keys.
>
> **Related:** [`01-standard-patch-check.md`](01-standard-patch-check.md) (2-stage patch-check workflow & ThorPatcher reference) and [`craft_extract.py`](craft_extract.py).

---

## 1. What CraftMaker Is

`CraftMaker.exe` is a `.NET` **patch builder / publisher** by *Sitecraft Studio* (`support@sitecraft.in.th`, PDB `CraftMaker.pdb`, UI title `"Craft Maker patch builder"`). It is **not part of the game client or shield**.

Its workflow:
1. Scans a source folder (`[Paths] SourceFolder`) for updated client files.
2. Packs them into `patch_<yyyymmdd>_<hhmmss>.craft`: a ZIP containing `manifest.json` + `payload/<client path>`, wrapped in an AES-256-CBC `"CRAF"` container (§3).
3. Optionally uploads the archive to object storage (`[Paths] AutoUpload=1`, `[R2] PublicBaseUrl=...`) and appends an entry to `patch_list.txt`.

The player-side patcher (`<Server> Patcher.exe`) tracks progress in a **4-byte `u32le` `<Server>.dat`** counter, fetches `patch_list.txt`, downloads each `.craft`, decrypts it, and applies the payload:
- `manifest.json:targetGrf` non-empty → repacks entries into that GRF;
- `manifest.json:targetGrf` empty (`""`) → writes loose files directly to the client root (e.g., `System/itemInfo*.lub`).

---

## 2. Recognising a CraftMaker Server (30-Second Triage)

| Signal | Where |
|---|---|
| `<Server>.dat` is **4 bytes** (`u32le` patch counter, e.g., `Rune.dat`) | client root |
| `patch_list.txt` with lines `<id> patch_<date>_<time>.craft` (commented lines prefixed `#`) | patch CDN root |
| `.craft` files start with 4-byte ASCII magic **`CRAF`** (`43 52 41 46`) | hex header |
| `.NET` strings in `*Patcher.exe`: `CraftCrypto`, `patch_list.txt`, `CRAFTV2`, `Not a CRAFTV2 container.`, `FILES IN CRAFT = {0}`, `Invalid pathLen in CRAFT.`, `GRF key hex string `, `grfkey:` | `*Patcher.exe` |
| `CraftMaker.exe` / `CraftMaker.config` present in client folder *(operator build leak — see §7)* | client root |

> **Note on `CRAF` vs `CRAFTV2`:** Observed `.craft` archives on disk start with magic **`CRAF`** (`manifest.json: "format": 1`). The `CRAFTV2` strings inside `*Patcher.exe` and `CraftMaker.exe` belong to the patcher's alternate container parser and are useful as binary triage anchors even when live patches use `CRAF` format 1.

---

## 3. Container Format (`CRAF`, Format 1)

```text
offset 0x00   4 B   "CRAF"        ASCII magic
offset 0x04  16 B   salt          random per file
offset 0x14  16 B   IV            random per file
offset 0x24  ...    ciphertext    AES-256-CBC (PKCS7 padding) of a standard ZIP archive
```

Key derivation (recovered from `CraftCrypto` in `.NET` patchers):

```python
key = PBKDF2-HMAC-SHA1(MASTER_PASSWORD, salt, iterations=10000, dklen=32)
zip_bytes = AES-256-CBC-decrypt(key, IV, ciphertext)  # PKCS7 unpad
```

Observed default compile-time constant (confirmed identical across Rune Classic and a second Sitecraft Studio build):

```text
MASTER_PASSWORD = "-KCk(IL.HzJ^)%[6U9xvHti$5G9:C#dX"
MAGIC = "CRAF" | SALT = 16 B | IV = 16 B | KEY = 32 B | PBKDF2_ITER = 10000
```

> A server may recompile the patcher with a custom `MASTER_PASSWORD`. Always verify against **that server's** `*Patcher.exe` (§4) if the default fails to yield a valid ZIP (`PK\x03\x04`).

---

## 4. Recovering the Key When a Server Changes It

Because CraftMaker patchers are `.NET` assemblies, recovery is straightforward static decompilation:

```powershell
dotnet tool install -g ilspycmd          # once
ilspycmd -p -o out "C:\path\<Server> Patcher.exe"
```

Search the decompiled output for:
- `CraftCrypto.cs` → `MASTER_PASSWORD`, `PBKDF2_ITER`, `SALT_SIZE`, `IV_SIZE`, `KEY_SIZE` (basic control-flow obfuscation does not hide these constants).
- Strings `CRAF`, `CRAFTV2`, `Invalid pathLen in CRAFT` if the reader was renamed.
- If the password is not hardcoded, trace its source (`AppConfig`/`ConfigLoader`, a key file, or a `grfkey:` argument).
- For non-.NET / native forks, break on `Rfc2898DeriveBytes` / `CryptDeriveKey` while opening a `.craft` file.

---

## 5. Extracting & Auditing `.craft` Patches

Use [`craft_extract.py`](craft_extract.py) from the repository root (`--dir` is required):

```powershell
# List contents and flag any binary / shield / GRF entries
python shields/patcher/craft_extract.py --dir "C:\path\to\craft_folder" --list

# Unpack all .craft archives into an output folder
python shields/patcher/craft_extract.py --dir "C:\path\to\craft_folder" --extract C:\out\craft

# Override password for a custom build
python shields/patcher/craft_extract.py --dir "C:\path\to\craft_folder" --list --password "custom-key"
```

The script decrypts every `*.craft` in `--dir`, opens the inner ZIP, and flags entries matching `*.dll`, `*.exe`, `*.sys`, `*.grf`, `*.bat`, `*.cmd`, `*.ps1`, `*.vbs`, `gepard`, or `cps`.

### `manifest.json` Structure
```json
{
  "format": 1,
  "targetGrf": "patch.grf",
  "encryptionKey": "",
  "createdUtc": "2026-11-27T10:41:55.2551806Z",
  "files": [
    {
      "path": "System/itemInfo_TH.lua",
      "zipPath": "payload/System/itemInfo_TH.lua",
      "size": 6785607,
      "sha256": "f60463fd...",
      "mode": "replace"
    }
  ]
}
```

- `targetGrf != ""` → payload is merged into that GRF.
- `targetGrf == ""` → payload is written loose to the client directory.
- `mode` is `"replace"` across all observed patches.

---

## 6. Answering "Did the Patch Touch the Shield?"

1. Run [`check_patcher.py`](check_patcher.py) (Stage 1 local hashes + Stage 2 `patch_list.txt` check).
2. Decrypt any new `.craft` archives with [`craft_extract.py`](craft_extract.py) (`--list`) and check whether any suspicious binary/shield/GRF entries are flagged.
3. Cross-check local SHA-256 hashes of core files (`gepard.dll`, `gepard.grf`, `cps.dll`, client `.exe`).
   - **Note:** Gepard rewrites `gepard.license` and `gepard.register` itself at runtime — timestamp changes on those two files are **not** a patch.
4. If a `.craft` ships a binary or hash-checked GRF, treat it as a shield/client update and perform a full diff per [`SCHEMA.md`](../../SCHEMA.md) §3.1–§3.2.

---

## 7. Pitfalls

| Trap | Detail |
|---|---|
| `patch_list.txt` returns `403` / `404` / empty `200` | Some CDNs block default Python `User-Agent` (use a standard browser UA as `check_patcher.py` does) or the operator may temporarily pull the feed. Fall back to locally cached `.craft` files if present. |
| `#`-prefixed lines in `patch_list.txt` | Commented-out patch IDs skipped by the patcher; the `.craft` file may still sit on the CDN. |
| Sub-path mismatch | Archives may live at `/<name>.craft` or `/data/<name>.craft` (e.g., Rune Classic uses `/data/`). |
| `encryptionKey` in `manifest.json` is `""` | That field is a **GRF** encryption key hint, not the `.craft` password. GRF keys are normally embedded in `cps.dll` (see [`servers/rune-classic/grf/grf-decryption.md`](../../servers/rune-classic/grf/grf-decryption.md)). |
| Leaked `CraftMaker.exe` / `CraftMaker.config` in a client folder | Operators occasionally pack their patcher build directory into a release, shipping `CraftMaker.exe` and `CraftMaker.config` (containing `[R2]` object-storage keys and developer paths). **Never copy, commit, or use those credentials**, and do not mistake `CraftMaker.exe` for a new anti-cheat binary. |

---

## 8. Discovery Trail & Verified Evidence

| Target / Sample | Search Anchor Used | Observed | Conclusion & Verification |
|---|---|---|---|
| **Rune Classic** (`Rune Patcher.exe` + Patch 33) | UTF-16LE URL scan + `CraftCrypto` | `https://patch.rune-classic.com/patch_list.txt` → `/data/patch_25691127_174152.craft` (`734,292 B`); decrypted 1 file (`System/itemInfo_TH.lua`, `targetGrf: ""`) | `PROVEN (Binary / Offline)` — see [`servers/rune-classic/README.md`](../../servers/rune-classic/README.md#4-follow-up-patcher-audit-patch-33-2026-11-28--content-only) |
| **Sitecraft Studio `.NET` patcher & 10 `.craft` audit** (2026-11-30) | `CraftCrypto` / `MASTER_PASSWORD` / `CRAF` header + `craft_extract.py --list` | Same default `MASTER_PASSWORD` decrypted 10/10 `.craft` files cleanly: **6** loose `System/itemInfo.lub` (`targetGrf: ""`) + **4** GRF-targeted asset patches (`8`, `23`, `333`, `336` payload files); 0 shield/client binaries | `PROVEN (Binary / Offline)` — confirms cross-server reuse of `CRAF` format 1 and default PBKDF2 parameters |
