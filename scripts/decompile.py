#!/usr/bin/env python3
"""
decompile.py — headless Ghidra decompilation through PyGhidra.

Gives reverse-tools a native decompile path that does not depend on the REA MCP
server being alive. Rizin in this workspace ships without rz-ghidra (no `pdg`),
so this script is the way to turn bytes into C.

Usage:
    python decompile.py <file> --list [--limit N]
    python decompile.py <file> -f <function-name> [-f ...]
    python decompile.py <file> --offset 0x140001000 [--offset ...]
    python decompile.py <file> --all --limit 10
    python decompile.py <file> -f main --json --out out.json

Notes:
  * First run analyzes the binary (slow: seconds to minutes). The Ghidra project is
    cached per file content hash under $TMPDIR/pyghidra_cache, so repeat runs skip
    analysis — pass --reanalyze to force a fresh analysis.
  * Set GHIDRA_INSTALL_DIR to override the bundled Ghidra location.
"""

import argparse
import hashlib
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_GHIDRA = os.path.join(os.path.dirname(HERE), "ghidra")

CACHE_ROOT = os.path.join(tempfile.gettempdir(), "pyghidra_cache")


def die(msg: str, code: int = 2):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(code)


def ensure_ghidra_env() -> str:
    ghidra = os.environ.get("GHIDRA_INSTALL_DIR") or DEFAULT_GHIDRA
    if not os.path.isdir(os.path.join(ghidra, "Ghidra")):
        die(f"Ghidra install not found at {ghidra!r}; set GHIDRA_INSTALL_DIR")
    os.environ["GHIDRA_INSTALL_DIR"] = ghidra
    return ghidra


def file_key(path: str) -> str:
    """Content-only SHA-256 prefix so moving or copying a binary keeps its Ghidra cache."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()[:16]


def main() -> int:
    ap = argparse.ArgumentParser(description="Headless Ghidra decompiler (PyGhidra)")
    ap.add_argument("file", help="binary / firmware / object to analyze")
    ap.add_argument("-f", "--function", action="append", default=[],
                    help="function name to decompile (repeatable)")
    ap.add_argument("--offset", action="append", default=[],
                    help="address of a function to decompile, e.g. 0x140001000 (repeatable)")
    ap.add_argument("--list", action="store_true", help="list functions only")
    ap.add_argument("--all", action="store_true", help="decompile every function")
    ap.add_argument("--limit", type=int, default=25, help="max functions (default 25)")
    ap.add_argument("--min-size", type=int, default=0, help="skip functions smaller than N bytes")
    ap.add_argument("--filter", dest="name_filter", default=None, help="regex filter on function names (--list / --all)")
    ap.add_argument("--sort", choices=("addr", "size", "name"), default="addr", help="sort order (default: addr)")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of text")
    ap.add_argument("--out", help="write output to this file instead of stdout")
    ap.add_argument("--timeout", type=int, default=120, help="per-function decompile timeout (s)")
    ap.add_argument("--reanalyze", action="store_true", help="ignore cached project, analyze again")
    args = ap.parse_args()

    target = os.path.abspath(args.file)
    if not os.path.isfile(target):
        die(f"not a file: {target}")
    if not (args.list or args.function or args.offset or args.all):
        die("nothing to do: pass --list, -f NAME, --offset 0xADDR or --all")

    import re
    name_rx = re.compile(args.name_filter, re.I) if args.name_filter else None

    ensure_ghidra_env()

    key = file_key(target)
    project_dir = os.path.join(CACHE_ROOT, key)
    reuse = os.path.isdir(project_dir) and not args.reanalyze
    os.makedirs(project_dir, exist_ok=True)

    import pyghidra  # imported late so --help works without a JVM

    import warnings
    # pyghidra 3.1 flags open_program() as deprecated in favour of open_project() +
    # program_context(); the replacement needs the ProgramLoader builder plumbing for
    # no behavioural gain here, so keep the working call and silence the notice.
    warnings.filterwarnings("ignore", category=DeprecationWarning)

    pyghidra.start()

    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import ConsoleTaskMonitor

    records = []
    with pyghidra.open_program(
        target,
        project_location=project_dir,
        project_name=key,
        analyze=not reuse,
    ) as flat_api:
        program = flat_api.getCurrentProgram()
        fm = program.getFunctionManager()
        monitor = ConsoleTaskMonitor()

        def collect(predicate, limit, apply_filter=False):
            out = []
            for func in fm.getFunctions(True):
                if func.isThunk():
                    continue
                if func.getBody().getNumAddresses() < args.min_size:
                    continue
                if apply_filter and name_rx and not name_rx.search(func.getName()):
                    continue
                if predicate(func):
                    out.append(func)
                    if args.sort == "addr" and len(out) >= limit:
                        break
            if args.sort == "size":
                out.sort(key=lambda f: f.getBody().getNumAddresses(), reverse=True)
            elif args.sort == "name":
                out.sort(key=lambda f: f.getName().lower())
            return out[:limit]

        if args.list:
            for func in collect(lambda f: True, args.limit, apply_filter=True):
                records.append({
                    "name": func.getName(),
                    "address": str(func.getEntryPoint()),
                    "size": func.getBody().getNumAddresses(),
                })
        else:
            wanted = []
            for name in args.function:
                hits = collect(lambda f, n=name: f.getName() == n, 1)
                if not hits:
                    hits = collect(lambda f, n=name: n.lower() in f.getName().lower(), args.limit)
                if not hits:
                    print(f"WARN: function not found: {name}", file=sys.stderr)
                wanted += hits
            for off in args.offset:
                addr = int(off, 0)
                hits = collect(lambda f, a=addr: f.getEntryPoint().getOffset() == a, 1)
                if not hits:
                    print(f"WARN: no function at {off}", file=sys.stderr)
                wanted += hits
            if args.all:
                wanted += [f for f in collect(lambda f: True, args.limit, apply_filter=True) if f not in wanted]

            seen = set()
            wanted = [f for f in wanted if not (f.getEntryPoint() in seen or seen.add(f.getEntryPoint()))]

            decomp = DecompInterface()
            decomp.toggleCCode(True)
            decomp.toggleSyntaxTree(True)
            decomp.openProgram(program)
            try:
                for func in wanted[: args.limit]:
                    res = decomp.decompileFunction(func, args.timeout, monitor)
                    code = None
                    if res and res.decompileCompleted():
                        # Ghidra emits CRLF; normalise so Windows text mode does not
                        # double the carriage returns.
                        code = res.getDecompiledFunction().getC().replace("\r\n", "\n").replace("\r", "")
                    else:
                        err = res.getErrorMessage() if res else "decompiler unavailable"
                        print(f"WARN: {func.getName()} failed: {err}", file=sys.stderr)
                    records.append({
                        "name": func.getName(),
                        "address": str(func.getEntryPoint()),
                        "size": func.getBody().getNumAddresses(),
                        "c": code,
                    })
            finally:
                decomp.dispose()

        program_info = {
            "file": target,
            "language": str(program.getLanguageID()),
            "image_base": str(program.getImageBase()),
            "function_count": fm.getFunctionCount(),
            "cached_project": reuse,
        }

    payload = {"program": program_info, "results": records}
    if args.json:
        text = json.dumps(payload, indent=2, ensure_ascii=False)
    else:
        lines = [f";; {program_info['file']}",
                 f";; {program_info['language']}  base={program_info['image_base']}  "
                 f"functions={program_info['function_count']}"
                 f"{'  (cached)' if reuse else ''}", ""]
        for rec in records:
            lines.append(f";; ---- {rec['name']} @ {rec['address']}  size={rec['size']} ----")
            if "c" in rec:
                lines.append(rec["c"] if rec["c"] else ";; <decompilation failed>")
            lines.append("")
        text = "\n".join(lines)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"wrote {len(records)} record(s) -> {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
