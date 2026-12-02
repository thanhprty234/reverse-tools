#!/usr/bin/env python3
"""
patch_verify.py — Deterministic binary diff, fail-closed patch applier with rollback,
and Capstone direct call/jmp scanner.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve_lief_offset(binary: Any, file_offset: int) -> dict[str, Any]:
    if binary is None:
        return {"section": None, "rva": None, "va": None}
    try:
        import lief
        if isinstance(binary, lief.PE.Binary):
            img_base = int(binary.optional_header.imagebase)
            for sec in list(binary.sections):
                raw_off = int(sec.offset)
                raw_sz = int(sec.sizeof_raw_data)
                if raw_sz > 0 and raw_off <= file_offset < raw_off + raw_sz:
                    rva = int(sec.virtual_address) + (file_offset - raw_off)
                    return {"section": sec.name, "rva": hex(rva), "va": hex(img_base + rva)}
        elif isinstance(binary, lief.ELF.Binary):
            for sec in list(binary.sections):
                raw_off = int(sec.file_offset)
                raw_sz = int(sec.size)
                if raw_sz > 0 and raw_off <= file_offset < raw_off + raw_sz:
                    va = int(sec.virtual_address) + (file_offset - raw_off)
                    return {"section": sec.name, "rva": hex(va), "va": hex(va)}
    except Exception:
        pass
    return {"section": None, "rva": None, "va": None}


def detect_arch_from_lief(binary: Any, fallback: str = "x64") -> str:
    if binary is None:
        return fallback
    try:
        import lief
        if isinstance(binary, lief.PE.Binary):
            return "x64" if "64" in str(binary.header.machine) else "x86"
        if isinstance(binary, lief.ELF.Binary):
            return "x64" if "64" in str(binary.header.identity_class) else "x86"
    except Exception:
        pass
    return fallback


def parse_lief_silent(path: Path) -> Any:
    try:
        import lief
        lief.logging.disable()
        return lief.parse(str(path))
    except Exception:
        return None


def disasm_bytes(code: bytes, va: int, arch: str) -> list[str]:
    import capstone
    mode = capstone.CS_MODE_64 if arch == "x64" else capstone.CS_MODE_32
    cs = capstone.Cs(capstone.CS_ARCH_X86, mode)
    return [f"{hex(i.address)}: {i.mnemonic} {i.op_str}".strip() for i in cs.disasm(code, va)]


def cmd_diff(args: argparse.Namespace) -> int:
    orig_path = Path(args.orig)
    patched_path = Path(args.patched)
    a = orig_path.read_bytes()
    b = patched_path.read_bytes()

    min_len = min(len(a), len(b))
    diff_indices = [i for i in range(min_len) if a[i] != b[i]]

    regions: list[tuple[int, int]] = []
    if diff_indices:
        start = prev = diff_indices[0]
        for idx in diff_indices[1:]:
            if idx - prev <= args.gap:
                prev = idx
            else:
                regions.append((start, prev + 1))
                start = prev = idx
        regions.append((start, prev + 1))

    binary = parse_lief_silent(orig_path)
    arch = args.arch if args.arch != "auto" else detect_arch_from_lief(binary)

    region_records = []
    for start, end in regions:
        loc = resolve_lief_offset(binary, start)
        orig_chunk = a[start:end]
        new_chunk = b[start:end]
        rec: dict[str, Any] = {
            "file_offset": hex(start),
            "end_offset": hex(end),
            "length": end - start,
            "section": loc["section"],
            "rva": loc["rva"],
            "va": loc["va"],
            "orig_hex": orig_chunk.hex(),
            "patched_hex": new_chunk.hex(),
        }
        if args.disasm:
            base_va = int(loc["va"], 16) if loc["va"] else start
            rec["orig_disasm"] = disasm_bytes(orig_chunk, base_va, arch)
            rec["patched_disasm"] = disasm_bytes(new_chunk, base_va, arch)
        region_records.append(rec)

    report = {
        "orig": {"path": str(orig_path), "size": len(a), "sha256": sha256_bytes(a)},
        "patched": {"path": str(patched_path), "size": len(b), "sha256": sha256_bytes(b)},
        "size_delta": len(b) - len(a),
        "total_diff_bytes": len(diff_indices) + abs(len(b) - len(a)),
        "region_count": len(region_records),
        "regions": region_records,
    }
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
        print(f"Wrote diff report -> {args.out}")
    elif args.json:
        print(rendered)
    else:
        print(f"ORIG   {report['orig']['sha256']} ({len(a)} B)")
        print(f"PATCH  {report['patched']['sha256']} ({len(b)} B)")
        print(f"Diffs: {report['total_diff_bytes']} bytes across {len(region_records)} region(s)")
        for r in region_records:
            print(f"  off={r['file_offset']} len={r['length']} sec={r['section']} va={r['va']} | {r['orig_hex']} -> {r['patched_hex']}")
    return 0


def _parse_cli_patch(spec: str) -> dict[str, Any]:
    parts = spec.split(":")
    if len(parts) != 3:
        raise ValueError(f"Invalid --patch {spec!r}; expected OFFSET:ORIG_HEX:NEW_HEX")
    off_s, orig_hex, new_hex = parts
    return {
        "offset": int(off_s, 0),
        "orig_hex": orig_hex.replace(" ", ""),
        "new_hex": new_hex.replace(" ", ""),
    }


def cmd_apply(args: argparse.Namespace) -> int:
    orig_path = Path(args.orig).resolve()
    out_path = Path(args.out).resolve()
    if orig_path == out_path:
        print("ERROR: Refusing in-place overwrite; --out must differ from orig", file=sys.stderr)
        return 1

    raw = bytearray(orig_path.read_bytes())
    orig_sha = sha256_bytes(bytes(raw))

    patches: list[dict[str, Any]] = []
    expected_sha = args.expected_sha256
    if args.spec:
        spec_data = json.loads(Path(args.spec).read_text(encoding="utf-8"))
        if not expected_sha and spec_data.get("target_sha256"):
            expected_sha = spec_data["target_sha256"]
        patches.extend(spec_data.get("patches", []))
    for p in args.patch:
        patches.append(_parse_cli_patch(p))

    if not patches:
        print("ERROR: No patches specified (--spec or --patch)", file=sys.stderr)
        return 1

    if expected_sha and orig_sha.lower() != expected_sha.lower():
        print(f"ERROR: SHA-256 mismatch: expected {expected_sha}, got {orig_sha}", file=sys.stderr)
        return 1

    # Fail-closed verification pass BEFORE mutating buffer or writing any output
    parsed_patches: list[tuple[int, bytes, bytes, str]] = []
    for idx, entry in enumerate(patches):
        off = int(entry["offset"], 0) if isinstance(entry["offset"], str) else int(entry["offset"])
        orig_b = bytes.fromhex(entry["orig_hex"].replace(" ", ""))
        new_b = bytes.fromhex(entry["new_hex"].replace(" ", ""))
        if len(orig_b) != len(new_b) or not orig_b:
            print(f"ERROR: Patch #{idx} orig/new byte length mismatch or empty", file=sys.stderr)
            return 1
        if off < 0 or off + len(orig_b) > len(raw):
            print(f"ERROR: Patch #{idx} out of bounds at {hex(off)}", file=sys.stderr)
            return 1
        actual = bytes(raw[off:off + len(orig_b)])
        if actual != orig_b:
            print(
                f"ERROR: Precondition failed at {hex(off)}: expected {orig_b.hex()}, found {actual.hex()}",
                file=sys.stderr,
            )
            return 1
        parsed_patches.append((off, orig_b, new_b, entry.get("note", "")))

    for off, _orig_b, new_b, _note in parsed_patches:
        raw[off:off + len(new_b)] = new_b

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_bytes = bytes(raw)
    out_path.write_bytes(out_bytes)
    patched_sha = sha256_bytes(out_bytes)

    if args.write_sha256:
        Path(str(out_path) + ".sha256").write_text(f"{patched_sha}  {out_path.name}\n", encoding="utf-8")

    if args.rollback_out:
        rollback = {
            "target_sha256": patched_sha,
            "restores_sha256": orig_sha,
            "patches": [
                {
                    "offset": hex(off),
                    "orig_hex": new_b.hex(),
                    "new_hex": orig_b.hex(),
                    "note": f"rollback: {note}".strip(),
                }
                for off, orig_b, new_b, note in parsed_patches
            ],
        }
        Path(args.rollback_out).write_text(json.dumps(rollback, indent=2), encoding="utf-8")

    summary = {
        "orig": str(orig_path),
        "orig_sha256": orig_sha,
        "patched": str(out_path),
        "patched_sha256": patched_sha,
        "patches_applied": len(parsed_patches),
    }
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"Applied {len(parsed_patches)} patch(es) -> {out_path}")
        print(f"ORIG    {orig_sha}")
        print(f"PATCHED {patched_sha}")
    return 0


def cmd_scan_calls(args: argparse.Namespace) -> int:
    import capstone
    import lief

    target_path = Path(args.binary)
    binary = parse_lief_silent(target_path)
    if binary is None:
        print("ERROR: Could not parse binary with LIEF", file=sys.stderr)
        return 1

    target_va = int(args.target_va, 0)
    arch = args.arch if args.arch != "auto" else detect_arch_from_lief(binary)
    mode = capstone.CS_MODE_64 if arch == "x64" else capstone.CS_MODE_32
    cs = capstone.Cs(capstone.CS_ARCH_X86, mode)
    cs.detail = True

    hits = []
    if isinstance(binary, lief.PE.Binary):
        img_base = int(binary.optional_header.imagebase)
        secs = [
            (s.name, bytes(s.content), int(s.offset), int(s.virtual_address), img_base + int(s.virtual_address))
            for s in list(binary.sections) if int(s.characteristics) & 0x20000000
        ]
    elif isinstance(binary, lief.ELF.Binary):
        secs = [
            (s.name, bytes(s.content), int(s.file_offset), int(s.virtual_address), int(s.virtual_address))
            for s in list(binary.sections) if int(s.flags) & 0x4
        ]
    else:
        secs = []

    for sec_name, code, raw_off, rva_base, va_base in secs:
        for insn in cs.disasm(code, va_base):
            if insn.mnemonic not in ("call", "jmp"):
                continue
            for op in insn.operands:
                if op.type == capstone.x86.X86_OP_IMM and op.imm == target_va:
                    delta = insn.address - va_base
                    hits.append({
                        "section": sec_name,
                        "va": hex(insn.address),
                        "rva": hex(rva_base + delta),
                        "file_offset": hex(raw_off + delta),
                        "mnemonic": insn.mnemonic,
                        "op_str": insn.op_str,
                    })
                    break

    report = {"binary": str(target_path), "target_va": hex(target_va), "hit_count": len(hits), "hits": hits}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Found {len(hits)} direct call/jmp site(s) targeting {hex(target_va)}:")
        for h in hits:
            print(f"  {h['va']} (off={h['file_offset']}, sec={h['section']}): {h['mnemonic']} {h['op_str']}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Binary diff, fail-closed patch applier with rollback, and call-site scanner")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_diff = sub.add_parser("diff", help="Compare original vs patched binary with grouped offsets")
    p_diff.add_argument("orig")
    p_diff.add_argument("patched")
    p_diff.add_argument("--gap", type=int, default=16, help="Max byte gap to merge adjacent diffs (default: 16)")
    p_diff.add_argument("--disasm", action="store_true", help="Disassemble diff regions with Capstone")
    p_diff.add_argument("--arch", choices=("auto", "x64", "x86"), default="auto")
    p_diff.add_argument("--json", action="store_true")
    p_diff.add_argument("--out")

    p_apply = sub.add_parser("apply", help="Fail-closed patch application to a separate output file")
    p_apply.add_argument("orig")
    p_apply.add_argument("--out", required=True, help="Output file path (must differ from orig)")
    p_apply.add_argument("--spec", help="Patch specification JSON file")
    p_apply.add_argument("--patch", action="append", default=[], help="Inline patch OFFSET:ORIG_HEX:NEW_HEX")
    p_apply.add_argument("--expected-sha256", help="Verify orig SHA-256 before patching")
    p_apply.add_argument("--rollback-out", help="Write reverse patch spec JSON")
    p_apply.add_argument("--write-sha256", action="store_true", help="Write <out>.sha256 sidecar")
    p_apply.add_argument("--json", action="store_true")

    p_scan = sub.add_parser("scan-calls", help="Find all direct call/jmp sites to target VA")
    p_scan.add_argument("binary")
    p_scan.add_argument("--target-va", required=True)
    p_scan.add_argument("--arch", choices=("auto", "x64", "x86"), default="auto")
    p_scan.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "diff":
        return cmd_diff(args)
    if args.cmd == "apply":
        return cmd_apply(args)
    if args.cmd == "scan-calls":
        return cmd_scan_calls(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
