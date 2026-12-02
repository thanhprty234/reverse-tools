#!/usr/bin/env python3
"""
make_bundle.py — build a portable bundle or binary release archive for reverse-tools.

What it does
  1. copies portable tool directories (never venv-re or Sandboxie-Plus)
  2. rewrites absolute local paths in skill text files to {{RT}} / {{USERPROFILE}} tokens
  3. writes clean requirements.txt, manifest.json (sha256 per file), install.ps1, README
  4. optionally zips the bundle (or builds --binaries-only zip for GitHub Releases)

Usage
    python make_bundle.py                       # build dist/reverse-tools-drive + zip
    python make_bundle.py --no-zip              # folder only
    python make_bundle.py --binaries-only       # binary toolpack zip for GitHub Release
    python make_bundle.py --trim-docs           # drop Ghidra docs/ (saves ~109 MB)
    python make_bundle.py --skill-dir "<path>"  # override skill source
"""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")
OUT_NAME = "reverse-tools-drive"
BIN_OUT_NAME = "reverse-tools-binaries"

# Directories copied for full Drive bundles.
# venv-re and Sandboxie-Plus are deliberately absent.
TOOL_DIRS = [
    "ghidra", "rizin", "x64dbg", "die", "jadx", "de4dot", "asar",
    "VMP-Research", "signatures", "scripts", "unpackers",
]

# Heavy binary-only directories distributed via GitHub Release assets (Cách 1).
BINARY_DIRS = [
    "ghidra", "rizin", "x64dbg", "die", "jadx", "de4dot", "asar", "unpackers",
]

SKIP_DIR_NAMES = {"__pycache__", ".git", ".pytest_cache", "venv-re", "pyghidra_cache"}
SKIP_FILE_NAMES = {"die.ini", "x64dbg.ini", "x32dbg.ini"}
SKIP_FILE_SUFFIXES = (".dd32", ".dd64")

DEFAULT_SKILL = os.path.join(
    os.path.expanduser("~"), ".agents", "skills", "reverse-tools"
)


def build_tokens(root_dir: str | None = None) -> list[tuple[str, str]]:
    """Build dynamic path replacement pairs without hardcoding personal user folders."""
    r = os.path.abspath(root_dir or ROOT)
    u = os.path.abspath(os.path.expanduser("~"))
    pairs = [
        (r.replace("\\", "/"), "{{RT}}"),
        (r.replace("/", "\\"), "{{RT}}"),
        (u.replace("\\", "/"), "{{USERPROFILE}}"),
        (u.replace("/", "\\"), "{{USERPROFILE}}"),
    ]
    # Deduplicate preserving order
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    for a, b in pairs:
        if a and (a, b) not in seen:
            seen.add((a, b))
            out.append((a, b))
    return out


def log(msg):
    print(f"[bundle] {msg}", flush=True)


def free_gb(path):
    try:
        return shutil.disk_usage(path).free / (1 << 30)
    except OSError:
        return -1.0


def copy_tools(dest, trim_docs, dirs=None):
    total = 0
    selected = list(dirs) if dirs is not None else TOOL_DIRS
    for name in selected:
        src = os.path.join(ROOT, name)
        if not os.path.isdir(src):
            log(f"SKIP missing dir: {name}")
            continue
        target = os.path.join(dest, name)

        def ignore(d, names, _name=name):
            out = {n for n in names if n in SKIP_DIR_NAMES}
            for n in names:
                low = n.lower()
                if low in SKIP_FILE_NAMES or low.endswith(SKIP_FILE_SUFFIXES):
                    out.add(n)
            if trim_docs and _name == "ghidra":
                if os.path.basename(d) == "ghidra" and "docs" in names:
                    out.add("docs")
            return out

        shutil.copytree(src, target, ignore=ignore, dirs_exist_ok=True)
        size = sum(
            os.path.getsize(os.path.join(dp, f))
            for dp, _, fs in os.walk(target)
            for f in fs
        )
        total += size
        log(f"copied {name:16s} {size / (1 << 20):8.1f} MB")
    return total


def verify_js_helper_sync(skill_dir: str) -> None:
    """Fail closed if toolkit and skill copies of deob_js_stringarray.py drifted."""
    toolkit_js = Path(ROOT) / "scripts" / "deob_js_stringarray.py"
    skill_js = Path(skill_dir) / "scripts" / "deob_js_stringarray.py"
    if not toolkit_js.is_file() or not skill_js.is_file():
        raise FileNotFoundError("deob_js_stringarray.py must exist in both toolkit/scripts and skill/scripts")
    if hashlib.sha256(toolkit_js.read_bytes()).hexdigest() != hashlib.sha256(skill_js.read_bytes()).hexdigest():
        raise ValueError(f"JS helper drift detected between {toolkit_js} and {skill_js}; sync them before bundling")


def write_skill(dest, skill_dir):
    if not os.path.isdir(skill_dir):
        raise FileNotFoundError(f"Skill directory not found: {skill_dir}; pass --skill-dir")
    out = os.path.join(dest, "skill")
    os.makedirs(out, exist_ok=True)
    if not (Path(skill_dir) / "SKILL.md").is_file():
        raise FileNotFoundError("Skill source is missing SKILL.md")
    verify_js_helper_sync(skill_dir)
    shutil.copytree(skill_dir, out, ignore=shutil.ignore_patterns("__pycache__", ".git"), dirs_exist_ok=True)
    tokens = build_tokens(ROOT)
    for path in Path(out).rglob("*"):
        if path.is_file() and path.suffix.lower() in {".md", ".yaml", ".yml", ".json", ".txt"}:
            text = path.read_text(encoding="utf-8")
            for a, b in tokens:
                text = text.replace(a, b)
            path.write_text(text, encoding="utf-8")
    log("skill and resources copied; text paths tokenised")
    return out


def _clean_requirement_lines(lines: list[str]) -> list[str]:
    skip_prefixes = ("pyghidra", "jpype1", "packaging", "pip", "setuptools", "wheel")
    cleaned = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "@ file:///" in line or "file:///" in line:
            continue
        pkg_name = line.split("==", 1)[0].split("@", 1)[0].strip().lower()
        if pkg_name in skip_prefixes:
            continue
        cleaned.append(line)
    return cleaned


def write_requirements(dest):
    root_req = os.path.join(ROOT, "requirements.txt")
    pack_req = os.path.join(ROOT, "pack", "requirements.txt")
    src = root_req if os.path.isfile(root_req) else pack_req
    if not os.path.isfile(src):
        log("WARN: requirements.txt missing; generating from venv-re")
        py = os.path.join(ROOT, "venv-re", "Scripts", "python.exe")
        out = subprocess.run(["uv", "pip", "freeze", "--python", py], capture_output=True, text=True)
        lines = _clean_requirement_lines(out.stdout.splitlines())
        Path(pack_req).write_text("\n".join(lines) + "\n", encoding="utf-8")
        src = pack_req
    else:
        raw_lines = Path(src).read_text(encoding="utf-8").splitlines()
        if any("file:///" in l for l in raw_lines):
            raise ValueError(f"Machine-bound file:/// URI found in {src}; clean it before bundling")
        lines = raw_lines
    dst_req = os.path.join(dest, "requirements.txt")
    shutil.copy2(src, dst_req)
    log(f"requirements.txt: {len(lines)} pinned packages")


def write_manifest(dest, toolkit_name="reverse-tools"):
    entries = []
    for dp, dns, fns in os.walk(dest):
        dns[:] = [d for d in dns if d not in SKIP_DIR_NAMES]
        for fn in fns:
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, dest).replace("\\", "/")
            if rel == "manifest.json":
                continue
            h = hashlib.sha256()
            with open(p, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            entries.append({"path": rel, "size": os.path.getsize(p), "sha256": h.hexdigest()})
    entries.sort(key=lambda e: e["path"])
    manifest = {
        "toolkit": toolkit_name,
        "built": datetime.datetime.now().isoformat(timespec="seconds"),
        "file_count": len(entries),
        "total_bytes": sum(e["size"] for e in entries),
        "files": entries,
    }
    with open(os.path.join(dest, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    log(f"manifest.json: {len(entries)} files, {manifest['total_bytes'] / (1 << 20):.1f} MB")
    return manifest


def make_zip(dest, manifest, *, out_name=OUT_NAME, write_sha256=False):
    stamp = datetime.date.today().isoformat()
    zpath = os.path.join(DIST, f"{out_name}-{stamp}.zip")
    log(f"zipping -> {zpath} (this takes a while)")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as z:
        for dp, dns, fns in os.walk(dest):
            dns[:] = [d for d in dns if d not in SKIP_DIR_NAMES]
            for fn in fns:
                p = os.path.join(dp, fn)
                z.write(p, os.path.join(out_name, os.path.relpath(p, dest)))
    if write_sha256:
        h = hashlib.sha256()
        with open(zpath, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        Path(zpath + ".sha256").write_text(f"{h.hexdigest()}  {os.path.basename(zpath)}\n", encoding="utf-8")
    size = os.path.getsize(zpath) / (1 << 30)
    log(f"zip done: {size:.2f} GB  (source {manifest['total_bytes'] / (1 << 30):.2f} GB)")
    return zpath


def _clean_dest(dest: str) -> None:
    if os.path.isdir(dest):
        resolved_dest = os.path.realpath(dest)
        resolved_dist = os.path.realpath(DIST)
        if os.path.commonpath([resolved_dest, resolved_dist]) != resolved_dist or resolved_dest == resolved_dist:
            raise ValueError("Refusing to clean outside the bundle output directory")
        log(f"cleaning previous bundle: {dest}")
        shutil.rmtree(dest)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-zip", action="store_true")
    ap.add_argument("--trim-docs", action="store_true")
    ap.add_argument("--binaries-only", action="store_true",
                    help="Package only binary tool dirs into dist/reverse-tools-binaries-<date>.zip for GitHub Releases")
    ap.add_argument("--skill-dir", default=os.environ.get("RT_SKILL_DIR", DEFAULT_SKILL))
    ap.add_argument("--clean", action="store_true", help="delete previous dist staging dir first")
    args = ap.parse_args()

    out_name = BIN_OUT_NAME if args.binaries_only else OUT_NAME
    dest = os.path.join(DIST, out_name)

    if not args.binaries_only and not os.path.isfile(os.path.join(args.skill_dir, "SKILL.md")):
        raise FileNotFoundError("Skill source missing; pass --skill-dir")

    need_gb = 3.5 if not args.no_zip else 2.0
    have = free_gb(ROOT)
    if have >= 0 and have < need_gb:
        log(f"ERROR: need ~{need_gb} GB free on {os.path.splitdrive(ROOT)[0]}, have {have:.1f} GB")
        return 1

    if args.clean:
        _clean_dest(dest)
    os.makedirs(dest, exist_ok=True)
    os.makedirs(DIST, exist_ok=True)

    if args.binaries_only:
        copy_tools(dest, args.trim_docs, dirs=BINARY_DIRS)
        for doc_name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
            doc_src = os.path.join(ROOT, doc_name)
            if os.path.isfile(doc_src):
                shutil.copy2(doc_src, os.path.join(dest, doc_name))
        manifest = write_manifest(dest, toolkit_name="reverse-tools-binaries")
        if not args.no_zip:
            make_zip(dest, manifest, out_name=BIN_OUT_NAME, write_sha256=True)
        log("done")
        return 0

    copy_tools(dest, args.trim_docs)
    write_skill(dest, args.skill_dir)
    write_requirements(dest)

    for f in ("install.ps1", "README-DRIVE.md"):
        src = os.path.join(ROOT, "pack", f)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(dest, f))
        else:
            log(f"WARN: pack/{f} missing")
    for doc_name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
        doc_src = os.path.join(ROOT, doc_name)
        if os.path.isfile(doc_src):
            shutil.copy2(doc_src, os.path.join(dest, doc_name))

    manifest = write_manifest(dest)
    if not args.no_zip:
        make_zip(dest, manifest, out_name=OUT_NAME, write_sha256=True)
    log("done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
