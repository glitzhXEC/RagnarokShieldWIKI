# Standard 2-Stage Patch-Check Protocol (All Servers)

> **Applies to:** Every server in **RagnarokShieldWIKI** (`rore-rewrite`, `eternal-origin`, `rune-classic`, and future targets).
> **Tool:** [`check_patcher.py`](check_patcher.py) (strictly **read-only** — never executes any game or patcher `.exe`).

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
python shields/patcher/check_patcher.py "C:\path\to\ClientFolder"

# Stage 1 + Stage 2 + in-memory .thor payload inspection
python shields/patcher/check_patcher.py "C:\path\to\ClientFolder" --inspect

# Stage 1 only (strictly offline)
python shields/patcher/check_patcher.py "C:\path\to\ClientFolder" --offline
```

---

## 3. Patcher Archetypes & Verified Server Matrix

Verified directly against live folders and live patcher feeds on **2026-11-28**:

| Server | Stage 1: Local Status File | Patcher Archetype | Stage 2: Config Source (No Execution) | Remote Patch List URL | Archive Format |
|---|---|---|---|---|---|
| **RoRe** (`rore-rewrite`) | `rore.dat` (`49 B`, `zlib[10:]` → `patch_id` `u32be`) | **Thor Patcher** (external `.conf`) | `RoRe_Patcher.conf` (`ELY\x00` + zlib @ `0x12`) | `http://patcher.roretro.com/rore/main.ini` → `plist.txt` (`file_url=http://dl.ro-re.com/rore-patch/`) | `.thor` (`ASSF`, `mode=0x30`, `use_grf=0/1`) |
| **Eternal-Origin** (`eternal-origin`) | `rag.dat` (`49 B`, `zlib[10:]` → `patch_id` `u32be`) | **Thor Patcher** (embedded `.exe` overlay) | `Eternal Patcher.exe` (`ELY\x00` @ `0x310BBC`, zlib @ `0x310BCE`) | `http://file1.serveftp.net/eternal/main.ini` → `plist.txt` (`file_url=http://file1.serveftp.net/eternal/data/`) | `.thor` (`ASSF`, `mode=0x30`) |
| **Rune Classic** (`rune-classic`) | `Rune.dat` (`4 B`, raw `u32le`) | **Custom .NET Craft Patcher** | `Rune Patcher.exe` (UTF-16LE URLs, requires standard `User-Agent`) | `https://patch.rune-classic.com/patch_list.txt` | `.craft` (AES-256-CBC via PBKDF2-HMAC-SHA1) |

> **Note on `ThorPatcherPrototype`:** The 2007 open-source Delphi prototype (`OceanRO`) predates Aeomin's `ELY\x00` config container (it hardcoded `BASEURL`/`FILEURL` in `Global.pas`). Modern Thor Patchers (both **RoRe** and **Eternal-Origin**) share the exact `ELY\x00` + 14 B header + `zlib` block at `+0x12`, differing only in whether that block lives in an external `*.conf` file or appended inside `*Patcher*.exe`.

---

## 4. Decision Rules After Inspecting New Patches

1. **Content-Only Update** (only Lua/tables/textures/maps/`itemInfo` in a non-hashed GRF or loose `System/` files; shield DLL, client `.exe`, and hash-checked GRFs unchanged):
   - Record the new `patch_id`s, `.thor`/`.craft` hashes, and payload list in a concise follow-up section on the current patch/server page with a Discovery Trail.
   - Update `README.md`, `servers/<slug>/README.md`, `INDEX.md`, and `LOG.md`.
2. **Shield / Binary / Hash-Checked GRF Update** (e.g., new `rog_shield.dll`, `PlayGuard.dll`, `gepard.dll`, `RoRe_Client.exe`, `Rag.exe`, `cps.dll`, or Eternal-Origin's `ro-map.grf` / `System\itemInfo_true.lub` that alter `0x5564` GRF Hash `A`):
   - Perform full static binary/hash verification per [`SCHEMA.md`](../../SCHEMA.md) §3.1–§3.2 and the server's inspection playbook.
   - Update affected core docs (`01`..`04`), tools/hashes, `README.md`, `INDEX.md`, and `LOG.md`.
3. **Always run `verify_wiki.py`** before finishing (`BROKEN_LINKS=0`, `ORPHANS=0`, `SANITIZATION_WARNINGS=0`).
