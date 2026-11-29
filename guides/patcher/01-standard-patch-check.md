# Standard 2-Stage Patch-Check Protocol & ThorPatcher Reference

> **Applies to:** Every server in **RagnarokShieldWIKI** (`rore-rewrite`, `eternal-origin`, `rune-classic`, and future targets).
> **Status:** `PROVEN (Binary / Offline)` — Verified against live client folders and patcher feeds across RoRe (`RoRe_v6`), Eternal-Origin (`Eternal-Origin`), and Rune Classic (`Rune-Ro`).
> **Tools:** [`check_patcher.py`](check_patcher.py) (Thor + Custom feed checker, strictly **read-only** — never executes any game or patcher `.exe`) and [`craft_extract.py`](craft_extract.py) (`.craft` decryptor; see [`02-craftmaker-craft-format.md`](02-craftmaker-craft-format.md)).

---

## 1. Why a 2-Stage Check Is Mandatory

Checking only the local client folder can miss newer patches if the user has not run the patcher yet. Conversely, checking only the remote feed without checking local files can miss manual/hotfix replacements. Every patch check **must** execute both stages in order:

```mermaid
flowchart LR
    A["Stage 1: Local Folder (Offline)"] --> B["Decode *.dat + Hash Core Files"]
    B --> C["Stage 2: Patcher Feed (Read-Only HTTP)"]
    C --> D{"Newer patch_id > local / wiki?"}
    D -- "No" --> E["Up to date (no wiki edit needed)"]
    D -- "Yes" --> F["Inspect .thor / .craft Payloads"]
    F --> G{"Content-only or Binary/Shield?"}
    G -- "Content-only" --> H["Append follow-up note + update README/INDEX/LOG"]
    G -- "Binary / Shield / Hash-checked GRF" --> I["Full binary audit + new patch report (SCHEMA.md §3.2)"]
```

---

## 2. Quick Command

Run [`check_patcher.py`](check_patcher.py) from the repository root against any client folder:

```powershell
# Stage 1 + Stage 2 (read-only HTTP check)
python guides/patcher/check_patcher.py "C:\path\to\ClientFolder"

# Stage 1 + Stage 2 + in-memory .thor payload inspection
python guides/patcher/check_patcher.py "C:\path\to\ClientFolder" --inspect

# Stage 1 only (strictly offline)
python guides/patcher/check_patcher.py "C:\path\to\ClientFolder" --offline
```

For `.craft` archives (Sitecraft Studio / CraftMaker patchers), inspect payloads using [`craft_extract.py`](craft_extract.py) per [`02-craftmaker-craft-format.md`](02-craftmaker-craft-format.md).

---

## 3. Patcher Archetypes & Verified Server Matrix

| Server | Stage 1: Local Status File | Patcher Archetype | Stage 2: Config Source (No Execution) | Remote Patch List URL | Archive Format |
|---|---|---|---|---|---|
| **RoRe** (`rore-rewrite`) | `rore.dat` (`49 B`, `zlib[10:]` → `patch_id` `u32be`) | **Thor Patcher** (external `.conf`) | `RoRe_Patcher.conf` (`ELY\x00` + zlib @ `0x12`) | `http://patcher.roretro.com/rore/main.ini` → `plist.txt` (`file_url=http://dl.ro-re.com/rore-patch/`) | `.thor` (`ASSF`, `mode=0x30`, `use_grf=0/1`) |
| **Eternal-Origin** (`eternal-origin`) | `rag.dat` (`49 B`, `zlib[10:]` → `patch_id` `u32be`) | **Thor Patcher** (embedded `.exe` overlay) | `Eternal Patcher.exe` (`ELY\x00` @ `0x310BBC`, zlib @ `0x310BCE`) | `http://file1.serveftp.net/eternal/main.ini` → `plist.txt` (`file_url=http://file1.serveftp.net/eternal/data/`) | `.thor` (`ASSF`, `mode=0x30`) |
| **Rune Classic** (`rune-classic`) | `Rune.dat` (`4 B`, raw `u32le`) | **Custom .NET Craft Patcher** | `Rune Patcher.exe` (UTF-16LE URLs, requires standard `User-Agent`) | `https://patch.rune-classic.com/patch_list.txt` | `.craft` ([`02-craftmaker-craft-format.md`](02-craftmaker-craft-format.md)) |

---

## 4. ThorPatcher Binary Format Reference (`PROVEN (Binary / Offline)`)

Modern Thor Patchers (both **RoRe** and **Eternal-Origin**) share the exact same three on-disk formats:

### 4.1 Local Status File (`*.dat`, typically 49 bytes)
- Bytes `[0x00:0x0A]`: 10-byte prefix (gzip-style header), followed at `+0x0A` by a raw **zlib** stream (`78 9c` / `78 01` / `78 da`).
- Inflate `raw[10:]` with `zlib.decompress(raw[10:], 15)`: find ASCII `"patch_id"` and read the next 4 bytes as **`u32be`** (`patch_id`).

### 4.2 Config Container (`ELY\x00`, external `*.conf` or embedded `*Patcher*.exe` overlay)
- Magic `"ELY\x00"` followed by 14 header bytes; at **`+0x12` (`+18`)** sits a plain **zlib** stream containing UTF-8 INI text (`[Config:Main]`, `RootURL`, `RemoteConfigFile`, `StatusFile`, `DefaultGRF`, `ClientEXE`).
- Whether the server ships an external `*.conf` (RoRe) or appends the block as a PE overlay inside `*Patcher*.exe` (Eternal-Origin), scanning for `ELY\x00` + zlib at `+0x12` recovers the feed URLs 100% offline.
- Fetch `RootURL + RemoteConfigFile` (`main.ini`) → read `PatchList` (`plist.txt`) and `file_url` → parse active `<id> <filename>` lines (ignoring `//`, `#`, `;` comments).

> **Note on `ThorPatcherPrototype`:** The 2007 open-source Delphi prototype (`OceanRO`) predates Aeomin's `ELY\x00` config container (it hardcoded `BASEURL`/`FILEURL` in `Global.pas`).

### 4.3 `.thor` Archive Layout (`ASSF`, multi-file `mode = 0x30`)
```text
0x00  24 B   "ASSF (C) 2007 Aeomin DEV"   magic
0x18   1 B   use_grf                      0 = write loose to client root, 1 = merge into GRF
0x19   4 B   file_count                   u32le
0x1D   2 B   mode                         u16le (0x30 = multi-file archive)
0x1F   1 B   grf_name_len                 u8
0x20   N B   grf_name                     latin1 target GRF name (N = grf_name_len)
+0     4 B   index_size                   u32le (compressed index size)
+4     4 B   index_offset                 u32le (file offset of zlib-compressed index)
```
- Inflate `data[index_offset : index_offset + index_size]` with zlib.
- Each index record: `u8 name_len | name[name_len] (latin1) | u8 flags`.
  - If `flags & 1`: file deletion marker (`DELETED`).
  - Otherwise: `u32le offset | u32le comp_size | u32le uncomp_size`; payload is `zlib.decompress(data[offset : offset + comp_size])`.
- Standalone CLI extractor: [`servers/rore-rewrite/tools/python/thor_list.py`](../../servers/rore-rewrite/tools/python/thor_list.py) (same parser is built into `check_patcher.py --inspect`).

---

## 5. Decision Rules After Inspecting New Patches

1. **Content-Only Update** (only Lua/tables/textures/maps/`itemInfo` in a non-hashed GRF or loose `System/` files; shield DLL, client `.exe`, and hash-checked GRFs unchanged):
   - Record the new `patch_id`s, `.thor`/`.craft` hashes, and payload list in a concise follow-up section on the current patch/server page with a Discovery Trail.
   - Update `README.md`, `servers/<slug>/README.md`, `INDEX.md`, and `LOG.md`.
2. **Shield / Binary / Hash-Checked GRF Update** (e.g., new `rog_shield.dll`, `PlayGuard.dll`, `gepard.dll`, `RoRe_Client.exe`, `Rag.exe`, `cps.dll`, or Eternal-Origin's `ro-map.grf` / `System\itemInfo_true.lub` that alter `0x5564` GRF Hash `A`):
   - Perform full static binary/hash verification per [`SCHEMA.md`](../../SCHEMA.md) §3.1–§3.2 and the server's inspection playbook. If wire-level verification is needed, follow [`guides/capture/01-packet-capture-playbook.md`](../capture/01-packet-capture-playbook.md).
   - Update affected core docs (`01`..`04`), tools/hashes, `README.md`, `INDEX.md`, and `LOG.md`.
3. **Always run `verify_wiki.py`** before finishing (`BROKEN_LINKS=0`, `ORPHANS=0`, `SANITIZATION_WARNINGS=0`).
