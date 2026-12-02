#!/usr/bin/env python3
"""
rt_selftest.py — verify a reverse-tools install on this machine.

Runs after install.ps1 (or any time) and reports PASS / WARN / FAIL per component so a
fresh machine can be validated without opening a single target.

Usage:
    python rt_selftest.py [-Root <toolkit root>] [--quick]
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_ROOT = os.path.dirname(HERE)

results = []


def add(state, name, detail=""):
    results.append((state, name, detail))


def exists(name, *parts, required=True):
    p = os.path.join(ROOT, *parts)
    if os.path.exists(p):
        add("PASS", name, os.path.relpath(p, ROOT))
        return True
    add("FAIL" if required else "WARN", name, f"missing: {os.path.join(*parts)}")
    return False


def run(name, argv, expect=None, cwd=None, timeout=180, env=None):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                           cwd=cwd, env=env, errors="replace")
    except FileNotFoundError:
        add("FAIL", name, f"not runnable: {argv[0]}")
        return False
    except subprocess.TimeoutExpired:
        add("FAIL", name, f"timeout after {timeout}s")
        return False
    blob = (p.stdout or "") + (p.stderr or "")
    if expect and expect.lower() not in blob.lower():
        add("FAIL", name, f"ran but output lacked {expect!r}")
        return False
    if p.returncode != 0:
        add("FAIL", name, f"exit {p.returncode}: {blob.strip()[:120]}")
        return False
    add("PASS", name, blob.strip().splitlines()[0][:90] if blob.strip() else "")
    return True


def rea_version_ok(blob: str) -> bool:
    """Accept rea-agents >= 6.0.0 using semver parsing instead of substring matching."""
    m = re.search(r"\b(\d+)\.(\d+)\.(\d+)\b", blob or "")
    if not m:
        return False
    return int(m.group(1)) >= 6


def node_ok(path):
    """True if this node binary satisfies rea-agents' engines field."""
    try:
        v = subprocess.run([path, "-v"], capture_output=True, text=True, timeout=30).stdout.strip()
        v = v.lstrip("v").split(".")
        major, minor, patch = int(v[0]), int(v[1]), int(v[2])
    except Exception:
        return False
    if major > 26:
        return True
    if major == 26:
        return (minor, patch) >= (12, 1)
    if major == 24:
        return (minor, patch) >= (22, 1)
    if major == 22:
        return (minor, patch) >= (23, 4)
    return False


def find_node():
    """Prefer RT_NODE, then system PATH node, then standalone user-space Node, then Hermes fallback."""
    cands = []
    if os.environ.get("RT_NODE"):
        cands.append(os.environ["RT_NODE"])
    sys_node = shutil.which("node")
    if sys_node:
        cands.append(sys_node)
    local_app = os.environ.get("LOCALAPPDATA", "")
    standalone = os.path.join(local_app, "Programs", "nodejs", "node.exe")
    if os.path.isfile(standalone):
        cands.append(standalone)
    tools = os.path.join(local_app, "hermes", "tools")
    if os.path.isdir(tools):
        for name in sorted(os.listdir(tools), reverse=True):
            exe = os.path.join(tools, name, "node.exe")
            if name.startswith("node-") and os.path.isfile(exe):
                cands.append(exe)
    for c in cands:
        if os.path.isfile(c) and node_ok(c):
            return c
    return sys_node or "node"


def probe_python_deps(py: str, deps: list[str]) -> dict[str, bool]:
    """Probe all Python modules in a single interpreter spawn for speed."""
    code = (
        "import importlib, json, sys; "
        "deps = sys.argv[1:]; "
        "out = {}; "
        "\nfor d in deps:\n"
        "  try:\n"
        "    importlib.import_module(d)\n"
        "    out[d] = True\n"
        "  except Exception:\n"
        "    out[d] = False\n"
        "print(json.dumps(out))\n"
    )
    p = subprocess.run([py, "-c", code] + deps, capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        return {d: False for d in deps}
    try:
        return json.loads(p.stdout.strip())
    except Exception:
        return {d: False for d in deps}


def main() -> int:
    global ROOT
    ap = argparse.ArgumentParser()
    ap.add_argument("-Root", "--root", default=DEFAULT_ROOT)
    ap.add_argument("--quick", action="store_true", help="skip the slow JVM / WSL checks")
    args = ap.parse_args()
    ROOT = os.path.abspath(args.root)

    print(f"toolkit root: {ROOT}\n")
    py = sys.executable

    # --- static engines -------------------------------------------------------
    exists("Detect It Easy (diec.exe)", "die", "diec.exe")
    if not exists("x64dbg", "x64dbg", "x64", "x64dbg.exe"):
        exists("x64dbg (x32)", "x64dbg", "x32", "x64dbg.exe")
    exists("de4dot", "de4dot", "de4dot.exe")
    exists("JADX", "jadx", "bin", "jadx.bat")
    exists("Ghidra headless", "ghidra", "support", "analyzeHeadless.bat")
    exists("asar runtime", "asar", "node_modules", "@electron", "asar", "bin", "asar.mjs")
    exists("JS helper", "scripts", "deob_js_stringarray.py")
    exists("VMP-Research inventory", "VMP-Research", "inventory.json", required=False)
    exists("Sandboxie-Plus", "Sandboxie-Plus", "Start.exe", required=False)

    # Unpackers presence + optional CLI readiness (never run GUI Magicmida)
    unpacker_bins = [
        ("unpacker:unthemidator", ("unpackers", "unthemidator", "unthemidator.exe"), True),
        ("unpacker:unlicense", ("unpackers", "unlicense", "unlicense.exe"), True),
        ("unpacker:themida-unmutate", ("unpackers", "themida-unmutate", "themida-unmutate.exe"), True),
        ("unpacker:magicmida64", ("unpackers", "magicmida64", "Magicmida.exe"), False),
        ("unpacker:magicmida32", ("unpackers", "magicmida", "Magicmida.exe"), False),
    ]
    for label, rel, cli_probe in unpacker_bins:
        p = os.path.join(ROOT, *rel)
        if not os.path.isfile(p):
            add("WARN", label, f"missing: {os.path.join(*rel)}")
        elif cli_probe and not args.quick:
            run(f"{label} --help", [p, "--help"], cwd=os.path.dirname(p), timeout=60)
        else:
            add("PASS", label, os.path.relpath(p, ROOT))

    rzb = os.path.join(ROOT, "rizin", "bin", "rz-bin.exe")
    if os.path.isfile(rzb):
        if not args.quick:
            run("rizin rz-bin", [rzb, "-v"], expect="rz-bin")
        else:
            add("PASS", "rizin rz-bin", "present (quick)")
    else:
        add("FAIL", "rizin rz-bin", "missing rizin/bin/rz-bin.exe")

    # --- scripts --------------------------------------------------------------
    scripts = (
        "binwalk_win.py", "decompile.py", "mcp_probe.py",
        "trace_diff.py", "cpg_builder.py", "lib_filter.py",
        "binary_prompt_guard.py", "triage.py", "patch_verify.py", "vm_assist.py",
    )
    for script in scripts:
        p = os.path.join(ROOT, "scripts", script)
        if not os.path.isfile(p):
            add("FAIL", f"script {script}", "missing")
        elif not args.quick:
            run(f"script {script} --help", [py, p, "--help"], timeout=60)
        else:
            add("PASS", f"script {script}", os.path.relpath(p, ROOT))

    # --- python stack (single process) ----------------------------------------
    deps = ["lief", "capstone", "z3", "pypcode", "unicorn", "keystone", "pefile",
            "networkx", "angr", "frida", "qiling", "pyghidra"]
    status_map = probe_python_deps(py, deps)
    for dep in deps:
        if status_map.get(dep):
            add("PASS", f"python:{dep}", "")
        elif dep == "pyghidra":
            add("FAIL", "python:pyghidra", "run step 3 of install.ps1")
        else:
            add("WARN", f"python:{dep}", "optional / not installed")

    # --- external runtime -----------------------------------------------------
    for exe in ("java", "node", "npm", "uv"):
        path = shutil.which(exe)
        add("PASS" if path else "WARN", f"external:{exe}", path or "not in PATH")

    if not args.quick:
        asar = os.path.join(ROOT, "asar", "node_modules", "@electron", "asar", "bin", "asar.mjs")
        if os.path.isfile(asar):
            run("asar CLI", [shutil.which("node") or "node", asar, "--version"], timeout=30)
        bw = os.path.join(ROOT, "scripts", "binwalk_win.py")
        if os.path.isfile(bw):
            run("binwalk (WSL bridge)", [py, bw, "--selftest"], timeout=240)

        gd = os.path.join(ROOT, "ghidra")
        env = dict(os.environ, GHIDRA_INSTALL_DIR=gd)
        run("pyghidra + Ghidra install",
            [py, "-c",
             "import os,pyghidra;pyghidra.start();"
             "print('pyghidra ok', os.environ['GHIDRA_INSTALL_DIR'])"],
            expect="pyghidra ok", timeout=300, env=env)

        rea = os.path.join(os.environ.get("APPDATA", ""), "npm", "node_modules",
                           "rea-agents", "scripts", "rea.mjs")
        if os.path.isfile(rea):
            node = find_node()
            p = subprocess.run([node, rea, "--version"], capture_output=True,
                               text=True, timeout=180, errors="replace")
            blob = (p.stdout or "") + (p.stderr or "")
            if "requires Node.js" in blob:
                add("FAIL", "rea-agents CLI",
                    f"node too old ({node}); set RT_NODE or upgrade Node")
            elif p.returncode == 0 and rea_version_ok(blob):
                add("PASS", "rea-agents CLI", blob.strip().splitlines()[0][:90])
            else:
                add("FAIL", "rea-agents CLI", blob.strip()[:120] or f"exit {p.returncode}")
        else:
            add("WARN", "rea-agents CLI", "not installed (npm i -g rea-agents)")

    # --- summary --------------------------------------------------------------
    width = max(len(n) for _, n, _ in results) + 2
    print()
    for state, name, detail in sorted(results, key=lambda r: {"FAIL": 0, "WARN": 1, "PASS": 2}[r[0]]):
        color = {"PASS": "\033[32m", "WARN": "\033[33m", "FAIL": "\033[31m"}[state]
        print(f"{color}{state:4}\033[0m  {name:<{width}} {detail}")

    fails = sum(1 for s, _, _ in results if s == "FAIL")
    warns = sum(1 for s, _, _ in results if s == "WARN")
    print(f"\n{len(results)} checks: {len(results) - fails - warns} pass, {warns} warn, {fails} fail")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
