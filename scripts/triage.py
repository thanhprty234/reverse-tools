#!/usr/bin/env python3
"""
triage.py — Fast single-command static triage for PE / ELF / Mach-O / raw binaries.

Combines LIEF structural parsing, entropy & anomaly checks, TLS/PDB/mitigation
inspection, grouped import classification, raw crypto-constant scanning, optional
DIE signature triage, and optional Capstone direct call-site scanning.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SIG_PATH = os.path.join(ROOT, "signatures", "common_crt_hashes.json")
DIE_PATH = os.path.join(ROOT, "die", "diec.exe")

# PE DllCharacteristics bitmask (Windows SDK winnt.h)
_PE_DLL_CHARS = [
    (0x0020, "HIGH_ENTROPY_VA"),
    (0x0040, "DYNAMIC_BASE_ASLR"),
    (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT_DEP"),
    (0x0200, "NO_ISOLATION"),
    (0x0400, "NO_SEH"),
    (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"),
    (0x4000, "GUARD_CF"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
]

# PE Section characteristics (winnt.h)
_SEC_READ = 0x40000000
_SEC_WRITE = 0x80000000
_SEC_EXEC = 0x20000000

_PACKER_SECTION_HINTS = {
    "upx0": "UPX",
    "upx1": "UPX",
    "upx2": "UPX",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".vmp2": "VMProtect",
    ".themida": "Themida/WinLicense",
    ".winlice": "WinLicense",
    ".enigma1": "Enigma",
    ".enigma2": "Enigma",
    ".aspack": "ASPack",
    ".adata": "ASPack",
    ".mpress1": "MPRESS",
    ".mpress2": "MPRESS",
}

_IMPORT_BUCKETS: dict[str, tuple[str, ...]] = {
    "anti_debug": (
        "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
        "ntsetinformationthread", "outputdebugstring", "findwindow",
        "gettickcount", "queryperformancecounter", "zwqueryinformationprocess",
    ),
    "memory_protection": (
        "virtualprotect", "virtualprotectex", "ntprotectvirtualmemory",
        "virtualalloc", "virtualallocx", "virtualallocex", "ntallocatevirtualmemory",
        "writeprocessmemory", "readprocessmemory", "ntwritevirtualmemory",
    ),
    "process_injection": (
        "createremotethread", "ntcreatethreadex", "queueuserapc",
        "setwindowshookex", "setthreadcontext", "resumethread",
        "createtoolhelp32snapshot", "openprocess",
    ),
    "hwid_license": (
        "getvolumeinformation", "getadaptersinfo", "getadaptersaddresses",
        "getsystemfirmwaretable", "enumsystemfirmwaretables",
        "regqueryvalueex", "regopenkeyex", "getcomputername", "getusername",
    ),
    "crypto": (
        "cryptacquirecontext", "cryptcreatehash", "crypthashdata",
        "cryptdecrypt", "cryptencrypt", "cryptprotectdata", "cryptunprotectdata",
        "cryptverifysignature", "bcrypt", "ncrypt",
    ),
    "network": (
        "winhttp", "internetopen", "internetconnect", "httpopenrequest",
        "urldownloadtofile", "wsastartup", "connect", "send", "recv",
        "getaddrinfo",
    ),
    "dynamic_loading": (
        "loadlibrary", "getprocaddress", "ldrloaddll", "ldrgetprocedureaddress",
    ),
}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 3)


def load_crypto_patterns() -> list[tuple[str, bytes]]:
    patterns: list[tuple[str, bytes]] = []
    if os.path.isfile(SIG_PATH):
        try:
            with open(SIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            for item in data.get("crypto_constants", []):
                name = item.get("name", "unknown")
                for hx in item.get("byte_patterns", []):
                    cleaned = hx.replace(" ", "").strip()
                    if cleaned and len(cleaned) % 2 == 0:
                        patterns.append((name, bytes.fromhex(cleaned)))
        except Exception:
            pass
    if not patterns:
        patterns = [
            ("AES", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")),
            ("ChaCha20 / Salsa20", b"expand 32-byte k"),
            ("SHA256", bytes.fromhex("67e6096a85ae67bb")),
        ]
    return patterns


def offset_to_section_info(binary: Any, file_offset: int) -> dict[str, Any]:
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


def scan_crypto_bytes(raw: bytes, binary: Any, limit_per_pattern: int = 8) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for algo, needle in load_crypto_patterns():
        pos = 0
        found = 0
        while found < limit_per_pattern:
            idx = raw.find(needle, pos)
            if idx < 0:
                break
            loc = offset_to_section_info(binary, idx)
            hits.append({
                "algorithm": algo,
                "file_offset": hex(idx),
                "section": loc["section"],
                "rva": loc["rva"],
                "va": loc["va"],
                "match_len": len(needle),
            })
            pos = idx + len(needle)
            found += 1
    return hits


def scan_direct_calls(binary: Any, raw: bytes, target_va: int) -> list[dict[str, Any]]:
    import capstone
    import lief

    hits: list[dict[str, Any]] = []
    if isinstance(binary, lief.PE.Binary):
        machine = str(binary.header.machine)
        is_64 = "AMD64" in machine or "64" in machine
        mode = capstone.CS_MODE_64 if is_64 else capstone.CS_MODE_32
        img_base = int(binary.optional_header.imagebase)
        exec_sections = [
            (sec.name, bytes(sec.content), int(sec.offset), int(sec.virtual_address), img_base + int(sec.virtual_address))
            for sec in list(binary.sections)
            if int(sec.characteristics) & _SEC_EXEC
        ]
    elif isinstance(binary, lief.ELF.Binary):
        hdr = binary.header
        is_64 = "64" in str(hdr.identity_class)
        mode = capstone.CS_MODE_64 if is_64 else capstone.CS_MODE_32
        exec_sections = [
            (sec.name, bytes(sec.content), int(sec.file_offset), int(sec.virtual_address), int(sec.virtual_address))
            for sec in list(binary.sections)
            if int(sec.flags) & 0x4  # SHF_EXECINSTR
        ]
    else:
        return hits

    cs = capstone.Cs(capstone.CS_ARCH_X86, mode)
    cs.detail = True
    for sec_name, code, raw_off, rva_base, va_base in exec_sections:
        if not code:
            continue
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
    return hits


def run_die(path: str) -> dict[str, Any]:
    if not os.path.isfile(DIE_PATH):
        return {"available": False, "error": f"diec.exe not found at {DIE_PATH}"}
    try:
        p = subprocess.run([DIE_PATH, "-j", path], capture_output=True, text=True, timeout=60, errors="replace")
        if p.returncode != 0:
            return {"available": True, "returncode": p.returncode, "stderr": p.stderr.strip()[:400]}
        try:
            return {"available": True, "parsed": json.loads(p.stdout)}
        except json.JSONDecodeError:
            return {"available": True, "raw": p.stdout.strip()[:1200]}
    except Exception as exc:
        return {"available": True, "error": str(exc)}


def analyze_binary(
    path: str,
    *,
    with_crypto: bool = True,
    with_die: bool = False,
    call_target_va: int | None = None,
    strings_sample: int = 0,
) -> dict[str, Any]:
    target = os.path.abspath(path)
    if not os.path.isfile(target):
        raise FileNotFoundError(f"Not a file: {target}")

    with open(target, "rb") as f:
        raw = f.read()

    sha256 = hashlib.sha256(raw).hexdigest()
    md5 = hashlib.md5(raw).hexdigest()

    import lief

    lief.logging.disable()
    binary = lief.parse(target)

    fmt = "RAW"
    header: dict[str, Any] = {}
    mitigations: dict[str, Any] = {}
    tls_callbacks: list[str] = []
    debug_pdb: list[str] = []
    sections: list[dict[str, Any]] = []
    packer_clues: list[str] = []
    imports_grouped: dict[str, Any] = {
        "total_dlls": 0,
        "total_imports": 0,
        "buckets": {k: [] for k in _IMPORT_BUCKETS},
    }

    if isinstance(binary, lief.PE.Binary):
        fmt = "PE"
        opt = binary.optional_header
        hdr = binary.header
        img_base = int(opt.imagebase)
        ep_va = int(binary.entrypoint)
        ep_rva = ep_va - img_base if ep_va >= img_base else ep_va
        dll_chars = int(opt.dll_characteristics)

        header = {
            "machine": str(hdr.machine),
            "bits": 64 if "64" in str(hdr.machine) else 32,
            "subsystem": str(opt.subsystem),
            "image_base": hex(img_base),
            "entrypoint_va": hex(ep_va),
            "entrypoint_rva": hex(ep_rva),
            "timestamp": int(hdr.time_date_stamps),
            "has_rich_header": bool(binary.has_rich_header),
            "has_signatures": bool(binary.has_signatures),
            "overlay_size": len(binary.overlay),
            "overlay_entropy": shannon_entropy(bytes(binary.overlay)) if len(binary.overlay) > 0 else 0.0,
        }
        mitigations = {name: bool(dll_chars & bit) for bit, name in _PE_DLL_CHARS if bit in (0x20, 0x40, 0x80, 0x100, 0x400, 0x4000)}
        mitigations["dll_characteristics_hex"] = hex(dll_chars)

        if binary.has_tls:
            tls_callbacks = [hex(int(cb)) for cb in list(binary.tls.callbacks)]

        for dbg in list(binary.debug):
            for candidate in (getattr(dbg, "filename", None), getattr(getattr(dbg, "code_view", None), "filename", None)):
                if isinstance(candidate, str) and candidate.strip():
                    debug_pdb.append(candidate.strip())

        for sec in list(binary.sections):
            ch = int(sec.characteristics)
            r = bool(ch & _SEC_READ)
            w = bool(ch & _SEC_WRITE)
            x = bool(ch & _SEC_EXEC)
            perms = ("R" if r else "-") + ("W" if w else "-") + ("X" if x else "-")
            ent = round(float(sec.entropy), 3)
            raw_sz = int(sec.sizeof_raw_data)
            v_sz = int(sec.virtual_size)
            anomalies: list[str] = []
            if w and x:
                anomalies.append("RWX")
            if ent >= 7.2:
                anomalies.append("high_entropy>=7.2")
            if raw_sz == 0 and v_sz > 0:
                anomalies.append("raw_zero_virtual_nonzero")
            sec_lower = sec.name.strip("\x00").lower()
            if sec_lower in _PACKER_SECTION_HINTS:
                hint = _PACKER_SECTION_HINTS[sec_lower]
                anomalies.append(f"section_name_clue:{hint}")
                packer_clues.append(f"Section {sec.name!r} resembles {hint} (clue only, verify with DIE)")

            sections.append({
                "name": sec.name,
                "va": hex(img_base + int(sec.virtual_address)),
                "rva": hex(int(sec.virtual_address)),
                "raw_offset": hex(int(sec.offset)),
                "raw_size": raw_sz,
                "virtual_size": v_sz,
                "perms": perms,
                "entropy": ent,
                "anomalies": anomalies,
            })

        imp_list = list(binary.imports)
        imports_grouped["total_dlls"] = len(imp_list)
        total_imps = 0
        for dll in imp_list:
            dll_name = dll.name
            for entry in list(dll.entries):
                total_imps += 1
                ename = getattr(entry, "name", "") or ""
                if not ename:
                    continue
                low = ename.lower()
                for bucket, prefixes in _IMPORT_BUCKETS.items():
                    if any(low.startswith(p) or p in low for p in prefixes):
                        imports_grouped["buckets"][bucket].append(f"{dll_name}!{ename}")
        imports_grouped["total_imports"] = total_imps

    elif isinstance(binary, lief.ELF.Binary):
        fmt = "ELF"
        hdr = binary.header
        header = {
            "machine": str(hdr.machine_type),
            "bits": 64 if "64" in str(hdr.identity_class) else 32,
            "file_type": str(hdr.file_type),
            "entrypoint_va": hex(int(binary.entrypoint)),
            "is_pie": bool(binary.is_pie),
            "has_nx": bool(binary.has_nx),
        }
        mitigations = {"NX": bool(binary.has_nx), "PIE": bool(binary.is_pie)}
        for sec in list(binary.sections):
            flags = int(sec.flags)
            w = bool(flags & 0x1)
            x = bool(flags & 0x4)
            ent = shannon_entropy(bytes(sec.content))
            anomalies = []
            if w and x:
                anomalies.append("WX")
            if ent >= 7.2:
                anomalies.append("high_entropy>=7.2")
            sections.append({
                "name": sec.name,
                "va": hex(int(sec.virtual_address)),
                "raw_offset": hex(int(sec.file_offset)),
                "size": int(sec.size),
                "entropy": ent,
                "anomalies": anomalies,
            })

    elif isinstance(binary, lief.MachO.Binary):
        fmt = "Mach-O"
        header = {
            "cpu": str(binary.header.cpu_type),
            "entrypoint_va": hex(int(binary.entrypoint)) if binary.has_entrypoint else None,
        }

    result: dict[str, Any] = {
        "file": {
            "path": target,
            "size": len(raw),
            "sha256": sha256,
            "md5": md5,
            "format": fmt,
        },
        "header": header,
        "mitigations": mitigations,
        "tls_callbacks": tls_callbacks,
        "debug_pdb": debug_pdb,
        "sections": sections,
        "packer_clues": packer_clues,
        "imports_grouped": imports_grouped,
    }

    if with_crypto:
        result["crypto_hits"] = scan_crypto_bytes(raw, binary)
    if with_die:
        result["die"] = run_die(target)
    if call_target_va is not None:
        result["call_scan"] = {
            "target_va": hex(call_target_va),
            "hits": scan_direct_calls(binary, raw, call_target_va),
        }
    if strings_sample > 0:
        pats = re.findall(rb"[\x20-\x7e]{5,}", raw)
        result["strings_sample"] = [s.decode("ascii", errors="replace") for s in pats[:strings_sample]]

    return result


def format_text(report: dict[str, Any]) -> str:
    f = report["file"]
    lines = [
        f"File:   {f['path']} ({f['size']} bytes, {f['format']})",
        f"SHA256: {f['sha256']}",
        f"Header: {json.dumps(report['header'], ensure_ascii=False)}",
    ]
    if report["mitigations"]:
        lines.append(f"Mitig:  {json.dumps(report['mitigations'], ensure_ascii=False)}")
    if report["tls_callbacks"]:
        lines.append(f"TLS CB: {', '.join(report['tls_callbacks'])}")
    if report["debug_pdb"]:
        lines.append(f"PDB:    {', '.join(report['debug_pdb'])}")
    if report["packer_clues"]:
        lines.append(f"Clues:  {'; '.join(report['packer_clues'])}")
    if report["sections"]:
        lines.append("Sections:")
        for s in report["sections"]:
            anom = f"  [{', '.join(s['anomalies'])}]" if s.get("anomalies") else ""
            lines.append(f"  {s['name']:<12} va={s['va']} raw={s['raw_offset']} ent={s['entropy']}{anom}")
    buckets = {k: v for k, v in report["imports_grouped"].get("buckets", {}).items() if v}
    if buckets:
        lines.append(f"Imports ({report['imports_grouped']['total_dlls']} DLLs, {report['imports_grouped']['total_imports']} funcs):")
        for k, v in buckets.items():
            lines.append(f"  {k}: {', '.join(v[:12])}{' ...' if len(v) > 12 else ''}")
    if report.get("crypto_hits"):
        lines.append(f"Crypto Hits ({len(report['crypto_hits'])}):")
        for h in report["crypto_hits"][:16]:
            lines.append(f"  {h['algorithm']} @ file={h['file_offset']} sec={h['section']} va={h['va']}")
    if report.get("call_scan"):
        cs = report["call_scan"]
        lines.append(f"Direct Calls/Jumps to {cs['target_va']} ({len(cs['hits'])}):")
        for h in cs["hits"]:
            lines.append(f"  {h['va']} (off={h['file_offset']}): {h['mnemonic']} {h['op_str']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = argparse.ArgumentParser(description="Fast static binary triage (LIEF + entropy + imports + crypto scan)")
    parser.add_argument("binary", help="Target binary (PE / ELF / Mach-O / raw)")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument("--out", help="Write report to file")
    parser.add_argument("--crypto", action="store_true", help="Enable raw crypto constant scan (default: on)")
    parser.add_argument("--no-crypto", action="store_true", help="Skip raw crypto constant scan")
    parser.add_argument("--die", action="store_true", help="Also invoke diec.exe -j")
    parser.add_argument("--call-scan", help="Hex VA to scan direct call/jmp sites with Capstone")
    parser.add_argument("--strings-sample", type=int, default=0, help="Include first N ASCII strings")
    args = parser.parse_args(argv)

    call_va = int(args.call_scan, 0) if args.call_scan else None
    report = analyze_binary(
        args.binary,
        with_crypto=not args.no_crypto,
        with_die=args.die,
        call_target_va=call_va,
        strings_sample=args.strings_sample,
    )
    rendered = json.dumps(report, indent=2, ensure_ascii=False) if args.json else format_text(report)
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
        print(f"Wrote triage report -> {args.out}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
