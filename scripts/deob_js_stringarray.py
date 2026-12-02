#!/usr/bin/env python3
"""Decode a javascript-obfuscator string-array bundle chunk (stdlib only).

Handles the common shape:

    function a(){const ai=['B3bLBL...','BgvUz3rO',...];a=function(){return ai;};return a();}
    function b(c,d){c=c-0x162;const e=a();...base64 decode with a PERMUTED alphabet...}

Usage:
    python deob_js_stringarray.py <in.js> <out.js>        # decode + substitute calls
    python deob_js_stringarray.py <in.js> --table         # print index -> string table
    python deob_js_stringarray.py <dir> <out_dir>         # batch: obfuscated files decoded,
                                                          # plain ones copied verbatim

Exit code 0 also when a file simply is not obfuscated (it is copied through), so a batch run
over a whole bundle needs no per-file branching.
"""
import base64
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

# The obfuscator permutes the alphabet: lowercase block first, then uppercase.
PERMUTED = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="
STANDARD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="

ARRAY_RE = re.compile(r"function (\w+)\(\)\{const (\w+)=\[(.*?)\];", re.S)


def code_mask(text):
    """Conservative lexical mask for the supported bundle shape.

    Strings and comments are excluded. Templates and non-comment slashes are
    left unsupported rather than guessing regex/division/template semantics.
    """
    mask = bytearray(b"\x01" * len(text))
    i = 0
    while i < len(text):
        start = i
        if text.startswith("//", i):
            end = text.find("\n", i + 2)
            i = len(text) if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                return None
            i = end + 2
        elif text[i] in "\"'":
            quote = text[i]; i += 1
            while i < len(text) and text[i] != quote:
                i += 2 if text[i] == "\\" else 1
            if i >= len(text):
                return None
            i += 1
        elif text[i] in "`/":
            return None
        else:
            i += 1
            continue
        mask[start:i] = b"\x00" * (i - start)
    return mask


def decode_b64(s, alphabet: str = "permuted"):
    src_alpha = PERMUTED if alphabet == "permuted" else STANDARD
    mapped = "".join(STANDARD[src_alpha.index(ch)] if ch in src_alpha else "=" for ch in s)
    try:
        raw = base64.b64decode(mapped + "=" * (-len(mapped) % 4), validate=False)
    except Exception:
        return s
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def analyse(text, alphabet: str = "permuted"):
    """Return (decoder_name, offset, table) or (None, None, {}).

    The array lives inside function `a()`, but call sites use `a()` — match on the
    FUNCTION name, not the const name inside it. Mixing the two is the usual reason a
    decoder reports 'array found but no decoder'.
    """
    mask = code_mask(text)
    if mask is None:
        return None, None, {}
    arrays = [candidate for candidate in ARRAY_RE.finditer(text) if mask[candidate.start()]]
    if len(arrays) != 1:
        return None, None, {}
    m = arrays[0]
    array_fn, body = m.group(1), m.group(3)
    code = "".join(ch if mask[i] else " " for i, ch in enumerate(text))
    # Locate the complete array-function body, excluding its cached self-reference.
    start = code.find("{", m.start())
    depth = 1; end = start + 1
    while end < len(code) and depth:
        depth += (code[end] == "{") - (code[end] == "}")
        end += 1
    outside = code[:m.start()] + " " * (end - m.start()) + code[end:]
    # Any other array-function use may rotate/mutate/alias the lookup table.
    if len(re.findall(r"(?<![\w$])" + re.escape(array_fn) + r"(?![\w$])", outside)) != 1:
        return None, None, {}
    items = re.findall(r"'([^']*)'", body)
    if not items:
        return None, None, {}
    fn = re.escape(array_fn)
    for pattern in (
        r"function (\w+)\((\w+),(\w+)\)\{\2=\2-(0x[0-9a-fA-F]+);[^}]*?" + fn + r"\(\)",
        r"function (\w+)\((\w+)\)\{\2=\2-(0x[0-9a-fA-F]+);[^}]*?" + fn + r"\(\)",
    ):
        dm = next((candidate for candidate in re.finditer(pattern, text, re.S) if mask[candidate.start()]), None)
        if dm:
            decoder = re.escape(dm.group(1))
            bindings = re.findall(r"\b(?:function|class|let|const|var)\s+" + decoder + r"\b", code)
            parameters = re.findall(r"\bfunction\s*[\w$]*\s*\(([^)]*)\)|\(([^)]*)\)\s*=>|\bcatch\s*\(([^)]*)\)", code)
            if len(bindings) != 1 or any(re.search(r"(?<![\w$])" + decoder + r"(?![\w$])", group) for params in parameters for group in params):
                return None, None, {}
            if re.search(r"(?<![\w$])" + decoder + r"\s*=>", code):
                return None, None, {}
            off = int(dm.groups()[-1], 16)
            return dm.group(1), off, {off + i: decode_b64(it, alphabet=alphabet) for i, it in enumerate(items)}
    return None, None, {}


def process(src, dst, print_table=False, alphabet: str = "permuted"):
    if Path(src).resolve() == Path(dst).resolve():
        raise ValueError("Input and output must be separate files")
    text = Path(src).read_text(encoding="utf-8")
    name, off, table = analyse(text, alphabet=alphabet)
    if not name:
        shutil.copy2(src, dst)
        if code_mask(text) is None:
            print(f"unsupported lexical form, copied unchanged: {src}", file=sys.stderr)
        return False, 0, 0
    if print_table:
        for k in sorted(table):
            print(f"0x{k:X} = {table[k]!r}")

    mask = code_mask(text)
    sites = 0

    def sub(m):
        nonlocal sites
        if not all(mask[m.start():m.end()]):
            return m.group(0)
        before = text[:m.start()].rstrip()
        if before and (before[-1].isalnum() or before[-1] in "_.$"):
            return m.group(0)
        idx = int(m.group(1), 16)
        if idx not in table:
            return m.group(0)
        sites += 1
        return json.dumps(table[idx], ensure_ascii=True)

    out = re.sub(re.escape(name) + r"\((0x[0-9a-fA-F]+)\)", sub, text)
    if sites:
        node = shutil.which("node")
        if not node:
            raise ValueError("Node is required to syntax-check transformed JavaScript")
        check = subprocess.run([node, "--check", "--input-type=module"], input=out,
                               text=True, encoding="utf-8", capture_output=True, timeout=30)
        if check.returncode:
            raise ValueError(f"Transformed JavaScript failed syntax validation: {check.stderr[:300]}")
    Path(dst).write_text(out, encoding="utf-8")
    return True, len(table), sites


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("src")
    parser.add_argument("dst", nargs="?")
    parser.add_argument("--table", action="store_true")
    parser.add_argument("--alphabet", choices=("permuted", "standard"), default="permuted")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = parser.parse_args(argv)
    src = Path(args.src).resolve()
    if args.table and args.dst is None:
        if not src.is_file():
            parser.error("Table-only mode requires one JavaScript file")
        _, _, table = analyse(src.read_text(encoding="utf-8"), alphabet=args.alphabet)
        if args.json:
            print(json.dumps({f"0x{k:X}": v for k, v in sorted(table.items())}, indent=2, ensure_ascii=False))
        else:
            for index, value in sorted(table.items()):
                print(f"0x{index:X} = {value!r}")
        return 0
    if args.dst is None:
        parser.error("An output path is required unless --table is used")
    dst = Path(args.dst).resolve()
    if src == dst or (src.is_dir() and dst.is_relative_to(src)):
        parser.error("Output must be separate from, and outside, the input tree")
    try:
        if src.is_dir():
            done = skipped = 0
            for source in sorted(src.rglob("*")):
                if source.is_symlink():
                    raise ValueError("Symlinks are not supported in bundle input")
                if not source.is_file():
                    continue
                output = dst / source.relative_to(src)
                output.parent.mkdir(parents=True, exist_ok=True)
                if source.suffix in {".js", ".mjs", ".cjs"}:
                    obf, _, _ = process(source, output, args.table, alphabet=args.alphabet)
                    done += bool(obf); skipped += not obf
                else:
                    shutil.copy2(source, output)
            if args.json:
                print(json.dumps({"mode": "dir", "decoded": done, "copied": skipped, "out": str(dst)}))
            else:
                print(f"decoded {done} files; copied {skipped} plain or unsupported JS files -> {dst}")
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            obf, entries, sites = process(src, dst, args.table, alphabet=args.alphabet)
            if args.json:
                print(json.dumps({"mode": "file", "recognized": obf, "entries": entries, "substituted": sites, "out": str(dst)}))
            else:
                print(f"recognized={obf}, table entries={entries}, substituted calls={sites} -> {dst}")
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
