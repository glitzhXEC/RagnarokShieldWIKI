#!/usr/bin/env python3
"""Deterministic hash/size manifest for the project-local external trees.

Writes evidence/hash-manifest.txt. Read-only.
"""
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "evidence" / "hash-manifest.txt"

FILES = [
    ("game", "game/research/rog_shield.dll"),
    ("game", "game/research/RoRe_Client.exe"),
    ("game", "game/research/rog_shield.grf"),
    ("game", "game/research/retro_patch.grf"),
    ("game", "game/research/retro_data.grf"),
    ("game", "game/research/data.grf"),
    ("game", "game/research/rore.dat"),
    ("game", "game/research/dinput.dll"),
    ("game", "game/research/RoRe_Patcher.exe"),
    ("openkore", "external/openkore/start.exe"),
    ("openkore", "external/openkore/NetRedirect.dll"),
    ("openkore", "external/openkore/control/config.txt"),
    ("openkore", "external/openkore/control/sys.txt"),
]

KNOWN = {
    "game/research/rog_shield.dll": "9e480bbd5a0772c68cf6cfc149d049b08cb2168c5314839395eca5f899265bf6",
    "game/research/RoRe_Client.exe": "c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730",
    "game/research/rog_shield.grf": "741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2",
    "game/research/retro_patch.grf": "70777534783c384e879463617bc2b0eec8703bb21b021b2b385b7410a9bc19e2",
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# ReCase hash manifest (SHA-256)",
        f"# root: {ROOT}",
        "",
    ]
    for group, rel in FILES:
        p = ROOT / rel
        if not p.exists():
            lines.append(f"MISSING  {group:8} {rel}")
            continue
        digest = sha256(p)
        mark = ""
        if rel in KNOWN:
            mark = "MATCH" if digest == KNOWN[rel] else f"MISMATCH expected {KNOWN[rel]}"
        lines.append(f"{group:8} {p.stat().st_size:>12}  {digest}  {rel}  {mark}")
    text = "\n".join(lines) + "\n"
    OUT.write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
