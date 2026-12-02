#!/usr/bin/env python3
"""
sync_skill.py — keep the tracked repo skill/ mirror and live .agents skill in sync.

Usage:
    python pack/sync_skill.py              # copy live skill -> repo/skill (tokenized)
    python pack/sync_skill.py --check      # verify repo/skill matches tokenized live skill & zero leaks
    python pack/sync_skill.py --install-to "<dest>" --root "D:/reverse-tools"
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPO_SKILL = ROOT / "skill"
DEFAULT_LIVE_SKILL = Path.home() / ".agents" / "skills" / "reverse-tools"
TEXT_SUFFIXES = {".md", ".yaml", ".yml", ".json", ".txt"}
SKIP_NAMES = {"__pycache__", ".git", ".pytest_cache"}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _token_pairs(root_dir: Path) -> list[tuple[str, str]]:
    r = os.path.abspath(str(root_dir))
    u = os.path.abspath(os.path.expanduser("~"))
    pairs = [
        (r.replace("\\", "/"), "{{RT}}"),
        (r.replace("/", "\\"), "{{RT}}"),
        (u.replace("\\", "/"), "{{USERPROFILE}}"),
        (u.replace("/", "\\"), "{{USERPROFILE}}"),
    ]
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    for a, b in pairs:
        if a and (a, b) not in seen:
            seen.add((a, b))
            out.append((a, b))
    return out


def _tokenize_text(text: str, pairs: list[tuple[str, str]]) -> str:
    for a, b in pairs:
        text = text.replace(a, b)
    return text


def _scan_leaks(skill_dir: Path, pairs: list[tuple[str, str]]) -> list[str]:
    leaks: list[str] = []
    markers = [a for a, _ in pairs]
    leak_patterns = [
        ("hermes profile path", re.compile(r"hermes[\\/]profiles[\\/](?!<)[A-Za-z0-9._-]+", re.IGNORECASE)),
        ("hardcoded user dir", re.compile(r"[A-Za-z]:[/\\]Users[/\\](?!<)[A-Za-z0-9._-]+", re.IGNORECASE)),
    ]
    for p in sorted(skill_dir.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in TEXT_SUFFIXES:
            continue
        content = p.read_text(encoding="utf-8", errors="replace")
        for marker in markers:
            if marker.lower() in content.lower():
                leaks.append(f"{p.relative_to(skill_dir)}: contains {marker!r}")
        for label, pat in leak_patterns:
            m = pat.search(content)
            if m:
                leaks.append(f"{p.relative_to(skill_dir)}: contains {label} ({m.group(0)!r})")
    return leaks


def _verify_js_sync(live_skill: Path) -> None:
    toolkit_js = ROOT / "scripts" / "deob_js_stringarray.py"
    live_js = live_skill / "scripts" / "deob_js_stringarray.py"
    if not toolkit_js.is_file() or not live_js.is_file():
        raise FileNotFoundError("Missing deob_js_stringarray.py in scripts/ or live skill/scripts/")
    if _sha256(toolkit_js) != _sha256(live_js):
        raise ValueError("deob_js_stringarray.py mismatch between toolkit scripts/ and live skill/scripts/")


def sync_to_repo(live_skill: Path) -> int:
    if not (live_skill / "SKILL.md").is_file():
        raise FileNotFoundError(f"Live skill missing SKILL.md: {live_skill}")
    _verify_js_sync(live_skill)
    pairs = _token_pairs(ROOT)

    if REPO_SKILL.exists():
        shutil.rmtree(REPO_SKILL)
    shutil.copytree(
        live_skill,
        REPO_SKILL,
        ignore=shutil.ignore_patterns(*SKIP_NAMES),
    )
    for p in sorted(REPO_SKILL.rglob("*")):
        if p.is_file() and p.suffix.lower() in TEXT_SUFFIXES:
            txt = p.read_text(encoding="utf-8")
            p.write_text(_tokenize_text(txt, pairs), encoding="utf-8", newline="\n")

    leaks = _scan_leaks(REPO_SKILL, pairs)
    if leaks:
        raise ValueError("Personal path leaks remain:\n  " + "\n  ".join(leaks))
    count = sum(1 for p in REPO_SKILL.rglob("*") if p.is_file())
    print(f"Synced {count} files -> {REPO_SKILL} (tokenized, 0 leaks)")
    return 0


def check_sync(live_skill: Path) -> int:
    if not (REPO_SKILL / "SKILL.md").is_file():
        print(f"ERROR: repo skill missing: {REPO_SKILL / 'SKILL.md'}", file=sys.stderr)
        return 1

    pairs = _token_pairs(ROOT)
    leaks = _scan_leaks(REPO_SKILL, pairs)
    if leaks:
        print("ERROR: personal path leaks in repo skill/:", file=sys.stderr)
        for item in leaks:
            print(f"  - {item}", file=sys.stderr)
        return 1

    toolkit_js = ROOT / "scripts" / "deob_js_stringarray.py"
    repo_js = REPO_SKILL / "scripts" / "deob_js_stringarray.py"
    if not toolkit_js.is_file() or not repo_js.is_file() or _sha256(toolkit_js) != _sha256(repo_js):
        print("ERROR: deob_js_stringarray.py out of sync between scripts/ and skill/scripts/", file=sys.stderr)
        return 1

    # If live skill exists on this machine, verify repo/skill matches tokenized live skill
    if (live_skill / "SKILL.md").is_file():
        _verify_js_sync(live_skill)
        live_files = sorted(
            p.relative_to(live_skill)
            for p in live_skill.rglob("*")
            if p.is_file() and not any(part in SKIP_NAMES for part in p.parts)
        )
        repo_files = sorted(
            p.relative_to(REPO_SKILL)
            for p in REPO_SKILL.rglob("*")
            if p.is_file() and not any(part in SKIP_NAMES for part in p.parts)
        )
        if live_files != repo_files:
            print("ERROR: file tree mismatch between live skill and repo skill/", file=sys.stderr)
            return 1
        for rel in live_files:
            lp = live_skill / rel
            rp = REPO_SKILL / rel
            if lp.suffix.lower() in TEXT_SUFFIXES:
                expected = _tokenize_text(lp.read_text(encoding="utf-8"), pairs).replace("\r\n", "\n")
                actual = rp.read_text(encoding="utf-8").replace("\r\n", "\n")
                if expected != actual:
                    print(f"ERROR: content drift in skill/{rel.as_posix()}", file=sys.stderr)
                    return 1
            elif _sha256(lp) != _sha256(rp):
                print(f"ERROR: binary drift in skill/{rel.as_posix()}", file=sys.stderr)
                return 1

    print(f"OK: {REPO_SKILL} is synced and leak-free")
    return 0


def install_to(dest: Path, root_dir: Path) -> int:
    if not (REPO_SKILL / "SKILL.md").is_file():
        raise FileNotFoundError(f"Repo skill missing: {REPO_SKILL}")
    rt_str = os.path.abspath(str(root_dir)).replace("\\", "/")
    up_str = os.path.abspath(os.path.expanduser("~")).replace("\\", "/")
    dest.mkdir(parents=True, exist_ok=True)
    count = 0
    for src in sorted(REPO_SKILL.rglob("*")):
        if not src.is_file() or any(part in SKIP_NAMES for part in src.parts):
            continue
        rel = src.relative_to(REPO_SKILL)
        dst = dest / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.suffix.lower() in TEXT_SUFFIXES:
            txt = src.read_text(encoding="utf-8").replace("{{RT}}", rt_str).replace("{{USERPROFILE}}", up_str)
            dst.write_text(txt, encoding="utf-8")
        else:
            shutil.copy2(src, dst)
        count += 1
    print(f"Installed {count} skill files -> {dest} (RT={rt_str})")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--live-dir", default=os.environ.get("RT_SKILL_DIR", str(DEFAULT_LIVE_SKILL)))
    ap.add_argument("--check", action="store_true", help="Verify sync and zero personal leaks")
    ap.add_argument("--install-to", help="Install repo skill/ into target directory with expanded paths")
    ap.add_argument("--root", default=str(ROOT), help="Toolkit root used for {{RT}} expansion with --install-to")
    args = ap.parse_args(argv)

    live_dir = Path(args.live_dir)
    if args.check:
        return check_sync(live_dir)
    if args.install_to:
        return install_to(Path(args.install_to), Path(args.root))
    return sync_to_repo(live_dir)


if __name__ == "__main__":
    sys.exit(main())
