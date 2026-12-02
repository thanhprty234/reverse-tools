#!/usr/bin/env python3
"""
vm_assist.py — Trace-driven VM analysis, SLEIGH P-code lifting/anchoring,
and Z3-proven MBA & P-code equivalence engine.

Uses trace_diff.py formats (JSONL/TSV/text), pypcode, keystone, capstone, and z3-solver
(no eval, no pickle).
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import trace_diff  # noqa: E402

_REG_MEM_BASE_RE = re.compile(r"\[\s*(r[a-z0-9]+|e[a-z]{2})\b", re.I)
_INDIRECT_JMP_RE = re.compile(
    r"^(?:jmp|call)\s+(?:qword\s+ptr\s+|dword\s+ptr\s+)?(?:\[.*\]|(?:r[a-z0-9]+|e[a-z]{2}))$",
    re.I,
)
_FETCH_MNEMS = {"mov", "movzx", "movsx", "movsxd", "lodsb", "lodsw", "lodsd", "lodsq"}
_TRACKED_REGS = (
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
)

_ARCH_LANG_MAP = {
    "x64": "x86:LE:64:default",
    "x86_64": "x86:LE:64:default",
    "x86": "x86:LE:32:default",
    "arm64": "AARCH64:LE:64:v8A",
    "aarch64": "AARCH64:LE:64:v8A",
}

_CF_STOP_OPS = {"BRANCH", "CBRANCH", "BRANCHIND", "CALL", "CALLIND", "RETURN"}


# ---------------------------------------------------------------------------
# Safe AST -> Z3 BitVec builder (never calls eval)
# ---------------------------------------------------------------------------

def _collect_names(node: ast.AST, out: set[str]) -> None:
    if isinstance(node, ast.Name):
        out.add(node.id)
        return
    for child in ast.iter_child_nodes(node):
        _collect_names(child, out)


def _ast_to_z3(node: ast.AST, env: dict[str, z3.BitVecRef], bits: int) -> z3.BitVecRef:
    if isinstance(node, ast.Expression):
        return _ast_to_z3(node.body, env, bits)
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return z3.BitVecVal(node.value, bits)
    if isinstance(node, ast.Name):
        return env[node.id]
    if isinstance(node, ast.UnaryOp):
        operand = _ast_to_z3(node.operand, env, bits)
        if isinstance(node.op, ast.Invert):
            return ~operand
        if isinstance(node.op, ast.USub):
            return -operand
        if isinstance(node.op, ast.UAdd):
            return operand
        raise ValueError(f"Unsupported unary operator: {type(node.op).__name__}")
    if isinstance(node, ast.BinOp):
        left = _ast_to_z3(node.left, env, bits)
        right = _ast_to_z3(node.right, env, bits)
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.BitAnd):
            return left & right
        if isinstance(node.op, ast.BitOr):
            return left | right
        if isinstance(node.op, ast.BitXor):
            return left ^ right
        if isinstance(node.op, ast.LShift):
            return left << right
        if isinstance(node.op, ast.RShift):
            return z3.LShR(left, right)
        raise ValueError(f"Unsupported binary operator: {type(node.op).__name__}")
    raise ValueError(f"Disallowed AST node in MBA expression: {type(node.op).__name__ if hasattr(node, 'op') else type(node).__name__}")


def parse_mba(
    expr: str,
    bits: int = 64,
    env: dict[str, z3.BitVecRef] | None = None,
) -> tuple[z3.BitVecRef, dict[str, z3.BitVecRef]]:
    tree = ast.parse(expr.strip(), mode="eval")
    names: set[str] = set()
    _collect_names(tree, names)
    if env is None:
        env = {}
    for n in sorted(names):
        if n not in env:
            env[n] = z3.BitVec(n, bits)
    return _ast_to_z3(tree, env, bits), env


def mba_check(expr_a: str, expr_b: str, bits: int = 64) -> dict[str, Any]:
    env: dict[str, z3.BitVecRef] = {}
    za, env = parse_mba(expr_a, bits=bits, env=env)
    zb, env = parse_mba(expr_b, bits=bits, env=env)
    solver = z3.Solver()
    solver.set("timeout", 5000)
    solver.add(za != zb)
    verdict = solver.check()
    if verdict == z3.unsat:
        return {"status": "PROVEN", "bits": bits, "expr_a": expr_a, "expr_b": expr_b}
    if verdict == z3.sat:
        model = solver.model()
        ce = {name: hex(model[var].as_long()) for name, var in sorted(env.items()) if model[var] is not None}
        return {"status": "REFUTED", "bits": bits, "expr_a": expr_a, "expr_b": expr_b, "counterexample": ce}
    return {"status": "UNKNOWN", "bits": bits, "expr_a": expr_a, "expr_b": expr_b}


def _candidate_bank(var_names: list[str]) -> list[str]:
    cands: list[str] = ["0", "1", "-1"]
    for x in var_names:
        cands.extend([x, f"~{x}", f"-{x}", f"{x} * 2", f"{x} + 1", f"{x} - 1"])
    for i, x in enumerate(var_names):
        for y in var_names[i + 1:]:
            cands.extend([
                f"{x} + {y}", f"{x} - {y}", f"{y} - {x}",
                f"{x} ^ {y}", f"{x} & {y}", f"{x} | {y}",
                f"~({x} & {y})", f"~({x} | {y})", f"~({x} ^ {y})",
                f"{x} * {y}",
            ])
    if len(var_names) >= 3:
        x, y, z = var_names[:3]
        cands.extend([
            f"{x} + {y} + {z}",
            f"{x} ^ {y} ^ {z}",
            f"{x} & {y} & {z}",
            f"{x} | {y} | {z}",
        ])
    return cands


def mba_simplify(expr: str, bits: int = 64) -> dict[str, Any]:
    za, env = parse_mba(expr, bits=bits)
    var_names = sorted(env.keys())
    z3_simp = str(z3.simplify(za))

    best = None
    for cand in _candidate_bank(var_names):
        if cand.replace(" ", "") == expr.replace(" ", ""):
            continue
        zc, _ = parse_mba(cand, bits=bits, env=env)
        s = z3.Solver()
        s.set("timeout", 2000)
        s.add(za != zc)
        if s.check() == z3.unsat:
            best = cand
            break

    if best is not None:
        return {"status": "PROVEN", "bits": bits, "original": expr, "simplified": best, "z3_simplify": z3_simp}
    if len(z3_simp) < len(expr):
        return {"status": "PROVEN", "bits": bits, "original": expr, "simplified": z3_simp, "z3_simplify": z3_simp}
    return {"status": "UNCHANGED", "bits": bits, "original": expr, "simplified": expr, "z3_simplify": z3_simp}


# ---------------------------------------------------------------------------
# Trace-driven VM dispatcher & vIP recovery
# ---------------------------------------------------------------------------

def _reg_val(regs: dict[str, Any], reg: str) -> int | None:
    for k, v in regs.items():
        if k.lower() == reg:
            if isinstance(v, int) and not isinstance(v, bool):
                return v
            if isinstance(v, str):
                try:
                    return int(v, 0)
                except ValueError:
                    return None
    return None


def analyze_vm_trace(records: list[dict[str, Any]], *, top: int = 10, addr_base: int = 16) -> dict[str, Any]:
    if not records:
        return {"status": "INSUFFICIENT_TRACE", "steps": 0}

    keys = [trace_diff.address_key(r, addr_base=addr_base) for r in records]
    counts = Counter(keys)

    dispatcher_scores: list[dict[str, Any]] = []
    seen_disp: set[tuple[str, int]] = set()
    for idx, rec in enumerate(records):
        k = keys[idx]
        if k in seen_disp or counts[k] < 2:
            continue
        asm = rec["asm"].strip().lower()
        mnem = asm.split()[0] if asm else ""
        prev_asm = records[idx - 1]["asm"].strip().lower() if idx > 0 else ""
        is_indirect = bool(_INDIRECT_JMP_RE.match(asm))
        is_push_ret = mnem == "ret" and prev_asm.startswith("push")
        if is_indirect or is_push_ret:
            seen_disp.add(k)
            score = counts[k] * (2.0 if is_indirect else 1.5)
            dispatcher_scores.append({
                "module": k[0],
                "rva": hex(k[1]),
                "asm": rec["asm"],
                "hits": counts[k],
                "kind": "indirect_transfer" if is_indirect else "push_ret",
                "score": round(score, 2),
            })

    if not dispatcher_scores:
        for k, cnt in counts.most_common(min(5, len(counts))):
            if cnt >= 2:
                first_asm = next(records[i]["asm"] for i, kk in enumerate(keys) if kk == k)
                dispatcher_scores.append({
                    "module": k[0],
                    "rva": hex(k[1]),
                    "asm": first_asm,
                    "hits": cnt,
                    "kind": "hot_site",
                    "score": float(cnt),
                })

    dispatcher_scores.sort(key=lambda d: d["score"], reverse=True)
    top_disp = dispatcher_scores[0] if dispatcher_scores else None

    vip_candidates: list[dict[str, Any]] = []
    handlers: list[dict[str, Any]] = []

    if top_disp is not None:
        disp_key = (top_disp["module"], int(top_disp["rva"], 16))
        disp_indices = [i for i, k in enumerate(keys) if k == disp_key]

        fetch_bases: Counter[str] = Counter()
        for di in disp_indices:
            for w in range(max(0, di - 4), min(len(records), di + 2)):
                asm = records[w]["asm"].strip().lower()
                mnem = asm.split()[0] if asm else ""
                if mnem in _FETCH_MNEMS:
                    for m in _REG_MEM_BASE_RE.finditer(asm):
                        base_reg = m.group(1).lower()
                        if base_reg not in ("rsp", "esp"):
                            fetch_bases[base_reg] += 1

        for reg in _TRACKED_REGS:
            vals = []
            for di in disp_indices:
                regs = records[di].get("read_regs") or records[di].get("write_regs") or {}
                v = _reg_val(regs, reg)
                if v is not None:
                    vals.append(v)
            if len(vals) < 2:
                continue
            deltas = [vals[j + 1] - vals[j] for j in range(len(vals) - 1)]
            pos = sum(1 for d in deltas if 0 < d <= 16)
            neg = sum(1 for d in deltas if -16 <= d < 0)
            mono = max(pos, neg) / len(deltas)
            nonzero = sum(1 for d in deltas if d != 0) / len(deltas)
            fetch_bonus = 0.30 if fetch_bases.get(reg, 0) > 0 else 0.0
            total_score = round(0.5 * mono + 0.2 * nonzero + fetch_bonus, 3)
            if total_score > 0.1:
                vip_candidates.append({
                    "register": reg,
                    "score": total_score,
                    "monotonic_ratio": round(mono, 3),
                    "fetch_base_hits": fetch_bases.get(reg, 0),
                    "sample_deltas": deltas[:6],
                })
        vip_candidates.sort(key=lambda c: (-c["score"], -c["fetch_base_hits"], c["register"]))

        handler_runs: dict[str, dict[str, Any]] = {}
        for idx_pos in range(len(disp_indices) - 1):
            start_i = disp_indices[idx_pos] + 1
            end_i = disp_indices[idx_pos + 1]
            if start_i >= end_i:
                continue
            slice_recs = records[start_i:end_i]
            entry_key = keys[start_i]
            entry_id = f"{entry_key[0]}!{hex(entry_key[1])}" if entry_key[0] else hex(entry_key[1])
            bucket = handler_runs.setdefault(entry_id, {
                "entry_rva": hex(entry_key[1]),
                "module": entry_key[0],
                "hits": 0,
                "insn_counts": [],
                "mnemonics": Counter(),
            })
            bucket["hits"] += 1
            bucket["insn_counts"].append(len(slice_recs))
            for r in slice_recs:
                m = r["asm"].strip().split()[0].lower() if r["asm"].strip() else ""
                if m:
                    bucket["mnemonics"][m] += 1

        for entry_id, b in handler_runs.items():
            avg_len = round(sum(b["insn_counts"]) / len(b["insn_counts"]), 2)
            handlers.append({
                "entry": entry_id,
                "entry_rva": b["entry_rva"],
                "hits": b["hits"],
                "avg_insns": avg_len,
                "top_mnemonics": [m for m, _ in b["mnemonics"].most_common(6)],
            })
        handlers.sort(key=lambda h: (-h["hits"], h["entry"]))

    return {
        "status": "OK",
        "steps": len(records),
        "unique_addresses": len(counts),
        "dispatcher_candidates": dispatcher_scores[:top],
        "vip_candidates": vip_candidates[:top],
        "handler_segments": handlers[:top],
    }


# ---------------------------------------------------------------------------
# Shared SLEIGH P-code helpers (pypcode + keystone + capstone)
# ---------------------------------------------------------------------------

def _normalize_arch(arch: str) -> str:
    key = arch.strip().lower()
    if key not in _ARCH_LANG_MAP:
        raise ValueError(f"Unsupported arch {arch!r}; choose x64, x86, or arm64")
    if key in ("x86_64", "x64"):
        return "x64"
    if key in ("aarch64", "arm64"):
        return "arm64"
    return "x86"


def assemble_or_decode_bytes(
    hex_bytes: str | None,
    asm_text: str | None,
    arch: str,
    base_addr: int,
) -> bytes:
    if hex_bytes is not None:
        cleaned = re.sub(r"\s+|0x", "", hex_bytes, flags=re.I)
        if not cleaned:
            raise ValueError("Empty --bytes payload")
        return bytes.fromhex(cleaned)
    if asm_text is not None:
        import keystone
        norm = _normalize_arch(arch)
        if norm == "x64":
            ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64)
        elif norm == "x86":
            ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_32)
        else:
            ks = keystone.Ks(keystone.KS_ARCH_ARM64, keystone.KS_MODE_LITTLE_ENDIAN)
        enc, _ = ks.asm(asm_text, base_addr)
        if not enc:
            raise ValueError("Keystone assembled zero bytes")
        return bytes(enc)
    raise ValueError("Provide either --bytes or --asm")


def _build_reg_maps(ctx: Any) -> dict[str, Any]:
    canonical: dict[tuple[int, int], str] = {}
    name_to_vn: dict[str, tuple[int, int, str]] = {}
    for name, vn in ctx.registers.items():
        off = int(vn.offset)
        sz = int(vn.size)
        name_to_vn[name.lower()] = (off, sz, name)
        key = (off, sz)
        prev = canonical.get(key)
        if prev is None or (len(name) < len(prev)) or (len(name) == len(prev) and name < prev):
            canonical[key] = name

    # Enclosing parent register for every (offset, size) — critical for AL/AH/EAX/RAX & W/X aliasing.
    # Never use truthiness on offset (RAX has offset == 0!).
    all_regs = sorted(
        [(off, sz, cname) for (off, sz), cname in canonical.items()],
        key=lambda item: (-item[1], item[0], item[2]),
    )
    parent_map: dict[tuple[int, int], tuple[int, int, str, int]] = {}
    for off, sz, cname in all_regs:
        parent = (off, sz, cname, 0)
        for p_off, p_sz, p_name in all_regs:
            if p_off <= off and off + sz <= p_off + p_sz and p_sz >= sz:
                parent = (p_off, p_sz, p_name, off - p_off)
                break
        parent_map[(off, sz)] = parent

    return {
        "canonical": canonical,
        "name_to_vn": name_to_vn,
        "parent_map": parent_map,
    }


def _parent_of(reg_maps: dict[str, Any], offset: int, size: int) -> tuple[int, int, str, int]:
    pmap = reg_maps["parent_map"]
    if (offset, size) in pmap:
        return pmap[(offset, size)]
    # Fallback synthetic parent for unnamed register offsets
    for (p_off, p_sz), p_info in pmap.items():
        if p_off <= offset and offset + size <= p_off + p_sz:
            return (p_info[0], p_info[1], p_info[2], offset - p_info[0])
    return (offset, size, f"reg_{hex(offset)}", 0)


def _format_vn(vn: Any, reg_maps: dict[str, Any], *, normalize_space: bool = True) -> str:
    space = vn.space.name
    if space == "register":
        cname = reg_maps["canonical"].get((int(vn.offset), int(vn.size)))
        if cname:
            return cname
        return f"reg[{hex(vn.offset)}:{vn.size}]"
    if space == "const":
        return f"0x{vn.offset:x}"
    if space == "unique":
        return f"u_{vn.offset:x}:{vn.size}"
    if space == "ram":
        return f"ram[{hex(vn.offset)}:{vn.size}]"
    return f"{space}[{hex(vn.offset)}:{vn.size}]"


def _format_op(op: Any, reg_maps: dict[str, Any]) -> str:
    mnem = op.opcode.name
    ins = []
    for idx, inp in enumerate(op.inputs):
        if idx == 0 and mnem in ("LOAD", "STORE"):
            ins.append("(ram)")
        else:
            ins.append(_format_vn(inp, reg_maps))
    rhs = f"{mnem} {', '.join(ins)}"
    if op.output is not None:
        return f"{_format_vn(op.output, reg_maps)} = {rhs}"
    return rhs


def _disasm_map(raw_bytes: bytes, base_addr: int, arch: str) -> dict[int, str]:
    import capstone
    norm = _normalize_arch(arch)
    if norm == "x64":
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    elif norm == "x86":
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    else:
        cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    return {insn.address: f"{insn.mnemonic} {insn.op_str}".strip() for insn in cs.disasm(raw_bytes, base_addr)}


def _translate_by_imark(raw_bytes: bytes, arch: str, base_addr: int) -> tuple[Any, dict[str, Any], list[dict[str, Any]]]:
    import pypcode
    norm = _normalize_arch(arch)
    ctx = pypcode.Context(_ARCH_LANG_MAP[norm])
    reg_maps = _build_reg_maps(ctx)
    tx = ctx.translate(raw_bytes, base_addr, 0)
    disasm = _disasm_map(raw_bytes, base_addr, norm)

    blocks: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for op in tx.ops:
        if op.opcode.name == "IMARK":
            if cur is not None:
                blocks.append(cur)
            ea = int(op.inputs[0].offset)
            length = int(op.inputs[0].size)
            slice_off = ea - base_addr
            insn_bytes = raw_bytes[slice_off:slice_off + length] if 0 <= slice_off < len(raw_bytes) else b""
            cur = {
                "ea": ea,
                "length": length,
                "bytes_hex": insn_bytes.hex(),
                "asm": disasm.get(ea, f"db {insn_bytes.hex()}"),
                "ops": [],
            }
        elif cur is not None:
            cur["ops"].append(op)
    if cur is not None:
        blocks.append(cur)
    return ctx, reg_maps, blocks


# ---------------------------------------------------------------------------
# Subcommand: pcode-lift (Gen1 + trace-folded Gen2)
# ---------------------------------------------------------------------------

def _signed_val(val: int, bits: int) -> int:
    mask = (1 << bits) - 1
    val &= mask
    if val & (1 << (bits - 1)):
        return val - (1 << bits)
    return val


def _eval_pure_pcode(mnem: str, vals: list[int], in_bits: list[int], out_bits: int, subpiece_off: int = 0) -> int | None:
    mask = (1 << out_bits) - 1
    if mnem == "COPY" and len(vals) == 1:
        return vals[0] & mask
    if mnem == "INT_ADD" and len(vals) == 2:
        return (vals[0] + vals[1]) & mask
    if mnem == "INT_SUB" and len(vals) == 2:
        return (vals[0] - vals[1]) & mask
    if mnem == "INT_MULT" and len(vals) == 2:
        return (vals[0] * vals[1]) & mask
    if mnem == "INT_XOR" and len(vals) == 2:
        return (vals[0] ^ vals[1]) & mask
    if mnem == "INT_AND" and len(vals) == 2:
        return (vals[0] & vals[1]) & mask
    if mnem == "INT_OR" and len(vals) == 2:
        return (vals[0] | vals[1]) & mask
    if mnem == "INT_NEGATE" and len(vals) == 1:
        return (~vals[0]) & mask
    if mnem == "INT_2COMP" and len(vals) == 1:
        return (-vals[0]) & mask
    if mnem == "INT_LEFT" and len(vals) == 2:
        return (vals[0] << (vals[1] & 0x3F)) & mask
    if mnem == "INT_RIGHT" and len(vals) == 2:
        return ((vals[0] & ((1 << in_bits[0]) - 1)) >> (vals[1] & 0x3F)) & mask
    if mnem == "INT_SRIGHT" and len(vals) == 2:
        return (_signed_val(vals[0], in_bits[0]) >> (vals[1] & 0x3F)) & mask
    if mnem == "INT_ZEXT" and len(vals) == 1:
        return (vals[0] & ((1 << in_bits[0]) - 1)) & mask
    if mnem == "INT_SEXT" and len(vals) == 1:
        return _signed_val(vals[0], in_bits[0]) & mask
    if mnem == "SUBPIECE" and len(vals) == 2:
        return (vals[0] >> (subpiece_off * 8)) & mask
    if mnem == "PIECE" and len(vals) == 2:
        return ((vals[0] << in_bits[1]) | (vals[1] & ((1 << in_bits[1]) - 1))) & mask
    if mnem == "INT_EQUAL" and len(vals) == 2:
        return 1 if vals[0] == vals[1] else 0
    if mnem == "INT_NOTEQUAL" and len(vals) == 2:
        return 1 if vals[0] != vals[1] else 0
    if mnem == "INT_LESS" and len(vals) == 2:
        return 1 if vals[0] < vals[1] else 0
    if mnem == "INT_SLESS" and len(vals) == 2:
        return 1 if _signed_val(vals[0], in_bits[0]) < _signed_val(vals[1], in_bits[1]) else 0
    return None


def _extract_trace_regs(reg_dict: dict[str, Any], reg_maps: dict[str, Any]) -> dict[tuple[int, int], int]:
    """Resolve concrete register values from trace read_regs/write_regs to parent (offset, size)."""
    out: dict[tuple[int, int], int] = {}
    for k, raw_v in reg_dict.items():
        if isinstance(raw_v, bool):
            continue
        if isinstance(raw_v, int):
            val = raw_v
        elif isinstance(raw_v, str):
            try:
                val = int(raw_v, 0)
            except ValueError:
                continue
        else:
            continue
        info = reg_maps["name_to_vn"].get(k.lower())
        if info is None:
            continue
        off, sz, _ = info
        p_off, p_sz, _p_name, byte_shift = _parent_of(reg_maps, off, sz)
        if sz == p_sz:
            out[(p_off, p_sz)] = val & ((1 << (p_sz * 8)) - 1)
        elif (p_off, p_sz) not in out:
            out[(off, sz)] = val & ((1 << (sz * 8)) - 1)
        else:
            mask = ((1 << (sz * 8)) - 1) << (byte_shift * 8)
            out[(p_off, p_sz)] = (out[(p_off, p_sz)] & ~mask) | ((val & ((1 << (sz * 8)) - 1)) << (byte_shift * 8))
    return out


def pcode_lift(
    raw_bytes: bytes,
    *,
    arch: str = "x64",
    base_addr: int = 0x1000,
    trace_records: list[dict[str, Any]] | None = None,
    addr_base: int = 16,
) -> dict[str, Any]:
    norm = _normalize_arch(arch)
    _, reg_maps, blocks = _translate_by_imark(raw_bytes, norm, base_addr)

    # Queue trace records by address (preserve multiple loop occurrences)
    trace_queues: dict[int, list[dict[str, Any]]] = {}
    if trace_records:
        for rec in trace_records:
            _, off = trace_diff.address_key(rec, addr_base=addr_base)
            trace_queues.setdefault(off, []).append(rec)

    out_insns: list[dict[str, Any]] = []
    for blk in blocks:
        ea = blk["ea"]
        gen1 = [_format_op(op, reg_maps) for op in blk["ops"]]
        entry: dict[str, Any] = {
            "ea": hex(ea),
            "length": blk["length"],
            "bytes_hex": blk["bytes_hex"],
            "asm": blk["asm"],
            "gen1": gen1,
        }

        if trace_records is not None:
            q = trace_queues.get(ea) or trace_queues.get(ea - base_addr)
            matched_rec = q.pop(0) if q else None
            pre_regs = _extract_trace_regs(matched_rec.get("read_regs", {}), reg_maps) if matched_rec else {}
            post_regs = _extract_trace_regs(matched_rec.get("write_regs", {}), reg_maps) if matched_rec else {}
            unique_vals: dict[tuple[int, int], int] = {}
            gen2: list[str] = []
            mem_events: list[dict[str, Any]] = []

            def read_concrete(vn: Any) -> int | None:
                if vn.space.name == "const":
                    return int(vn.offset)
                if vn.space.name == "unique":
                    return unique_vals.get((int(vn.offset), int(vn.size)))
                if vn.space.name == "register":
                    off, sz = int(vn.offset), int(vn.size)
                    if (off, sz) in pre_regs:
                        return pre_regs[(off, sz)]
                    p_off, p_sz, _, shift = _parent_of(reg_maps, off, sz)
                    if (p_off, p_sz) in pre_regs:
                        return (pre_regs[(p_off, p_sz)] >> (shift * 8)) & ((1 << (sz * 8)) - 1)
                return None

            def fmt_arg(vn: Any) -> str:
                c = read_concrete(vn)
                if c is not None and vn.space.name != "const":
                    return f"{_format_vn(vn, reg_maps)}=0x{c:x}"
                return _format_vn(vn, reg_maps)

            for op in blk["ops"]:
                mnem = op.opcode.name
                if mnem in ("LOAD", "STORE"):
                    addr_c = read_concrete(op.inputs[1])
                    size = op.output.size if mnem == "LOAD" else op.inputs[2].size
                    if addr_c is not None:
                        mem_events.append({
                            "kind": mnem,
                            "addr": hex(addr_c),
                            "size": size,
                        })
                    args_str = ["(ram)", fmt_arg(op.inputs[1])]
                    if mnem == "STORE":
                        args_str.append(fmt_arg(op.inputs[2]))
                    line = f"{_format_vn(op.output, reg_maps)} = {mnem} {', '.join(args_str)}" if op.output else f"{mnem} {', '.join(args_str)}"
                    gen2.append(line)
                    continue

                in_vals = [read_concrete(inp) for inp in op.inputs]
                in_bits = [int(inp.size) * 8 for inp in op.inputs]
                folded = None
                if op.output is not None and all(v is not None for v in in_vals):
                    sub_off = int(op.inputs[1].offset) if mnem == "SUBPIECE" and len(op.inputs) >= 2 else 0
                    folded = _eval_pure_pcode(mnem, [int(v) for v in in_vals if v is not None], in_bits, int(op.output.size) * 8, sub_off)

                if folded is not None and op.output.space.name == "unique":
                    unique_vals[(int(op.output.offset), int(op.output.size))] = folded

                args_str = [fmt_arg(inp) for inp in op.inputs]
                rhs = f"{mnem} {', '.join(args_str)}"
                if folded is not None:
                    rhs = f"{rhs}  /* =0x{folded:x} */"
                if op.output is not None:
                    out_str = _format_vn(op.output, reg_maps)
                    if op.output.space.name == "register":
                        p_off, p_sz, _, shift = _parent_of(reg_maps, int(op.output.offset), int(op.output.size))
                        if (p_off, p_sz) in post_regs:
                            pv = (post_regs[(p_off, p_sz)] >> (shift * 8)) & ((1 << (int(op.output.size) * 8)) - 1)
                            out_str = f"{out_str}=>0x{pv:x}"
                    gen2.append(f"{out_str} = {rhs}")
                else:
                    gen2.append(rhs)

            entry["trace_matched"] = matched_rec is not None
            entry["gen2"] = gen2
            entry["mem_events"] = mem_events

        out_insns.append(entry)

    return {
        "arch": norm,
        "language_id": _ARCH_LANG_MAP[norm],
        "base_addr": hex(base_addr),
        "instruction_count": len(out_insns),
        "instructions": out_insns,
    }


# ---------------------------------------------------------------------------
# Subcommand: varnode-anchor (offset-based, zero-safe)
# ---------------------------------------------------------------------------

def varnode_anchor(
    raw_bytes: bytes,
    *,
    arch: str = "x64",
    base_addr: int = 0x1000,
    seeds: dict[str, str] | None = None,
    auto: bool = False,
    top: int = 10,
) -> dict[str, Any]:
    norm = _normalize_arch(arch)
    _, reg_maps, blocks = _translate_by_imark(raw_bytes, norm, base_addr)

    reg_roles: dict[int, set[str]] = {}
    seeds_resolved: list[dict[str, Any]] = []
    for rname, role in (seeds or {}).items():
        info = reg_maps["name_to_vn"].get(rname.strip().lower())
        if info is None:
            raise ValueError(f"Unknown register {rname!r} for arch {norm}")
        off, sz, _ = info
        p_off, _p_sz, p_name, _shift = _parent_of(reg_maps, off, sz)
        reg_roles.setdefault(p_off, set()).add(role)
        seeds_resolved.append({"input": rname, "parent": p_name, "offset": hex(p_off), "role": role})

    # Pass 1: collect candidate memory-address root register offsets
    root_stats: dict[int, dict[str, Any]] = {}
    events: list[dict[str, Any]] = []

    def trace_addr_roots(vn: Any, unique_defs: dict[tuple[int, int], Any], depth: int = 0) -> list[tuple[int, str]]:
        if depth > 12:
            return []
        if vn.space.name == "register":
            p_off, _p_sz, p_name, _ = _parent_of(reg_maps, int(vn.offset), int(vn.size))
            return [(p_off, p_name)]
        if vn.space.name == "unique":
            def_op = unique_defs.get((int(vn.offset), int(vn.size)))
            if def_op is None:
                return []
            roots: list[tuple[int, str]] = []
            for inp in def_op.inputs:
                if inp.space.name in ("register", "unique"):
                    roots.extend(trace_addr_roots(inp, unique_defs, depth + 1))
            return roots
        return []

    def roles_of(vn: Any, unique_roles: dict[tuple[int, int], set[str]]) -> set[str]:
        if vn.space.name == "register":
            p_off, _, _, _ = _parent_of(reg_maps, int(vn.offset), int(vn.size))
            return set(reg_roles.get(p_off, set()))
        if vn.space.name == "unique":
            return set(unique_roles.get((int(vn.offset), int(vn.size)), set()))
        return set()

    def set_roles(vn: Any, roles: set[str], unique_roles: dict[tuple[int, int], set[str]]) -> None:
        if vn.space.name == "unique":
            key = (int(vn.offset), int(vn.size))
            if roles:
                unique_roles[key] = set(roles)
            else:
                unique_roles.pop(key, None)
        elif vn.space.name == "register":
            p_off, _, _, _ = _parent_of(reg_maps, int(vn.offset), int(vn.size))
            if roles:
                reg_roles[p_off] = set(roles)
            else:
                reg_roles.pop(p_off, None)

    for blk in blocks:
        ea = hex(blk["ea"])
        asm = blk["asm"]
        # Scope unique defs and unique roles strictly per IMARK; latest write wins
        unique_defs: dict[tuple[int, int], Any] = {}
        unique_roles: dict[tuple[int, int], set[str]] = {}

        for op in blk["ops"]:
            mnem = op.opcode.name
            if mnem in ("LOAD", "STORE"):
                addr_vn = op.inputs[1]
                roots = trace_addr_roots(addr_vn, unique_defs)
                dedup_roots: list[tuple[int, str]] = []
                seen_r: set[int] = set()
                for roff, rname in roots:
                    if roff not in seen_r:
                        seen_r.add(roff)
                        dedup_roots.append((roff, rname))
                        st = root_stats.setdefault(roff, {"register": rname, "offset": hex(roff), "hits": 0, "loads": 0, "stores": 0})
                        st["hits"] += 1
                        if mnem == "LOAD":
                            st["loads"] += 1
                        else:
                            st["stores"] += 1

                a_roles = sorted(roles_of(addr_vn, unique_roles))
                if not a_roles and dedup_roots:
                    for roff, _ in dedup_roots:
                        a_roles.extend(sorted(reg_roles.get(roff, set())))
                    a_roles = sorted(set(a_roles))

                ev: dict[str, Any] = {
                    "ea": ea,
                    "asm": asm,
                    "kind": mnem,
                    "size": op.output.size if mnem == "LOAD" else op.inputs[2].size,
                    "addr_roles": a_roles,
                    "addr_roots": [{"register": rn, "offset": hex(ro)} for ro, rn in dedup_roots],
                }
                if mnem == "STORE":
                    ev["val_roles"] = sorted(roles_of(op.inputs[2], unique_roles))
                else:
                    # LOAD changes address role -> <role>_val
                    out_roles = {f"{r}_val" if not r.endswith("_val") else r for r in a_roles}
                    set_roles(op.output, out_roles, unique_roles)
                events.append(ev)
            else:
                combined: set[str] = set()
                for inp in op.inputs:
                    combined |= roles_of(inp, unique_roles)
                if op.output is not None:
                    set_roles(op.output, combined, unique_roles)
                    if op.output.space.name == "unique":
                        unique_defs[(int(op.output.offset), int(op.output.size))] = op

    candidates = sorted(root_stats.values(), key=lambda c: (-c["hits"], c["register"]))[:top]
    if auto and not seeds_resolved and candidates:
        for i, cand in enumerate(candidates[:3]):
            cand["suggested_role"] = f"root_{i}"

    return {
        "arch": norm,
        "base_addr": hex(base_addr),
        "seeds_resolved": seeds_resolved,
        "candidate_roots": candidates,
        "events": events,
    }


# ---------------------------------------------------------------------------
# Subcommand: pcode-prove (straight-line P-code -> Z3 symbolic proof)
# ---------------------------------------------------------------------------

def _z3_popcount(bv: z3.BitVecRef, out_bits: int) -> z3.BitVecRef:
    w = bv.size()
    acc = z3.BitVecVal(0, out_bits)
    for i in range(w):
        acc = acc + z3.ZeroExt(out_bits - 1, z3.Extract(i, i, bv))
    return acc


def _z3_match_widths(a: z3.BitVecRef, b: z3.BitVecRef, a_const: int | None = None, b_const: int | None = None) -> tuple[z3.BitVecRef, z3.BitVecRef]:
    if a.size() == b.size():
        return a, b
    if a_const is not None and b_const is None:
        return z3.BitVecVal(a_const, b.size()), b
    if b_const is not None and a_const is None:
        return a, z3.BitVecVal(b_const, a.size())
    raise ValueError(f"Bit-width mismatch in claim: {a.size()}-bit vs {b.size()}-bit (use ZEXT/TRUNC)")


def _compile_claim_expr(
    node: ast.AST,
    reg_maps: dict[str, Any],
    init_mem: z3.ArrayRef,
    post_mem: z3.ArrayRef,
    ptr_bits: int,
    mem_reader: Any,
) -> tuple[z3.BitVecRef, int | None]:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return z3.BitVecVal(node.value, ptr_bits), int(node.value)

    if isinstance(node, ast.Name):
        info = reg_maps["name_to_vn"].get(node.id.lower())
        if info is None:
            raise ValueError(f"Unknown register name in claim: {node.id!r}")
        off, sz, _ = info
        p_off, p_sz, p_name, byte_shift = _parent_of(reg_maps, off, sz)
        base = z3.BitVec(f"init_{p_name.lower()}", p_sz * 8)
        if sz == p_sz:
            return base, None
        lo = byte_shift * 8
        hi = lo + sz * 8 - 1
        return z3.Extract(hi, lo, base), None

    if isinstance(node, ast.UnaryOp):
        v, c = _compile_claim_expr(node.operand, reg_maps, init_mem, post_mem, ptr_bits, mem_reader)
        if isinstance(node.op, ast.Invert):
            return ~v, (~c if c is not None else None)
        if isinstance(node.op, ast.USub):
            return -v, (-c if c is not None else None)
        if isinstance(node.op, ast.UAdd):
            return v, c
        raise ValueError(f"Unsupported unary op in claim: {type(node.op).__name__}")

    if isinstance(node, ast.BinOp):
        lv, lc = _compile_claim_expr(node.left, reg_maps, init_mem, post_mem, ptr_bits, mem_reader)
        rv, rc = _compile_claim_expr(node.right, reg_maps, init_mem, post_mem, ptr_bits, mem_reader)
        lv, rv = _z3_match_widths(lv, rv, lc, rc)
        if isinstance(node.op, ast.Add):
            return lv + rv, None
        if isinstance(node.op, ast.Sub):
            return lv - rv, None
        if isinstance(node.op, ast.Mult):
            return lv * rv, None
        if isinstance(node.op, ast.BitAnd):
            return lv & rv, None
        if isinstance(node.op, ast.BitOr):
            return lv | rv, None
        if isinstance(node.op, ast.BitXor):
            return lv ^ rv, None
        if isinstance(node.op, ast.LShift):
            return lv << rv, None
        if isinstance(node.op, ast.RShift):
            return z3.LShR(lv, rv), None
        raise ValueError(f"Unsupported binary op in claim: {type(node.op).__name__}")

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        fn = node.func.id.upper()
        for prefix, arr in (("LOAD", init_mem), ("POST_LOAD", post_mem)):
            if fn in (f"{prefix}8", f"{prefix}16", f"{prefix}32", f"{prefix}64"):
                if len(node.args) != 1:
                    raise ValueError(f"{fn} requires 1 address argument")
                nbytes = int(fn[len(prefix):]) // 8
                addr_bv, addr_c = _compile_claim_expr(node.args[0], reg_maps, init_mem, post_mem, ptr_bits, mem_reader)
                if addr_bv.size() != ptr_bits:
                    if addr_c is not None:
                        addr_bv = z3.BitVecVal(addr_c, ptr_bits)
                    else:
                        raise ValueError(f"{fn} address must be {ptr_bits}-bit, got {addr_bv.size()}-bit")
                return mem_reader(arr, addr_bv, nbytes), None

        if fn in ("ROL", "ROR"):
            if len(node.args) != 2:
                raise ValueError(f"{fn} requires (expr, const_shift)")
            val_bv, _ = _compile_claim_expr(node.args[0], reg_maps, init_mem, post_mem, ptr_bits, mem_reader)
            if not (isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, int)):
                raise ValueError(f"{fn} shift amount must be an integer constant (variable rotate unsupported)")
            sh = int(node.args[1].value) % val_bv.size()
            if sh == 0:
                return val_bv, None
            return (z3.RotateLeft(val_bv, sh) if fn == "ROL" else z3.RotateRight(val_bv, sh)), None

        if fn in ("ZEXT", "SEXT", "TRUNC"):
            if len(node.args) != 2 or not (isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, int)):
                raise ValueError(f"{fn} requires (expr, bit_width)")
            val_bv, _ = _compile_claim_expr(node.args[0], reg_maps, init_mem, post_mem, ptr_bits, mem_reader)
            dst_bits = int(node.args[1].value)
            if fn == "TRUNC":
                return z3.Extract(dst_bits - 1, 0, val_bv), None
            if dst_bits <= val_bv.size():
                return z3.Extract(dst_bits - 1, 0, val_bv), None
            diff = dst_bits - val_bv.size()
            return (z3.ZeroExt(diff, val_bv) if fn == "ZEXT" else z3.SignExt(diff, val_bv)), None

        raise ValueError(f"Unsupported function in claim: {fn}")

    raise ValueError(f"Unsupported AST construct in claim: {type(node).__name__}")


def pcode_prove(
    raw_bytes: bytes,
    claim: str,
    *,
    target: str | None = None,
    arch: str = "x64",
    base_addr: int = 0x1000,
    timeout_ms: int = 5000,
) -> dict[str, Any]:
    norm = _normalize_arch(arch)
    ptr_bits = 32 if norm == "x86" else 64
    _, reg_maps, blocks = _translate_by_imark(raw_bytes, norm, base_addr)

    init_mem = z3.Array("MEM", z3.BitVecSort(ptr_bits), z3.BitVecSort(8))
    mem = init_mem
    load_cache: dict[tuple[str, int], tuple[z3.BitVecRef, bool]] = {}
    reg_state: dict[int, z3.BitVecRef] = {}
    reg_taint: dict[int, bool] = {}
    unsupported_ops: list[str] = []
    stopped_at: str | None = None

    def mem_read(arr: z3.ArrayRef, addr_bv: z3.BitVecRef, nbytes: int) -> z3.BitVecRef:
        if nbytes == 1:
            return z3.Select(arr, addr_bv)
        bytes_list = [z3.Select(arr, addr_bv + z3.BitVecVal(i, ptr_bits)) for i in range(nbytes)]
        return z3.Concat(*reversed(bytes_list))

    def mem_write(arr: z3.ArrayRef, addr_bv: z3.BitVecRef, val_bv: z3.BitVecRef) -> z3.ArrayRef:
        nbytes = val_bv.size() // 8
        cur = arr
        for i in range(nbytes):
            byte_i = z3.Extract(i * 8 + 7, i * 8, val_bv)
            cur = z3.Store(cur, addr_bv + z3.BitVecVal(i, ptr_bits), byte_i)
        return cur

    def get_parent_reg(p_off: int, p_sz: int, p_name: str) -> tuple[z3.BitVecRef, bool]:
        if p_off not in reg_state:
            reg_state[p_off] = z3.BitVec(f"init_{p_name.lower()}", p_sz * 8)
            reg_taint[p_off] = False
        return reg_state[p_off], reg_taint.get(p_off, False)

    def read_vn(vn: Any, unique_state: dict[tuple[int, int], tuple[z3.BitVecRef, bool]]) -> tuple[z3.BitVecRef, bool]:
        space = vn.space.name
        sz = int(vn.size)
        bits = sz * 8
        if space == "const":
            return z3.BitVecVal(int(vn.offset), bits), False
        if space == "unique":
            key = (int(vn.offset), sz)
            if key not in unique_state:
                return z3.BitVec(f"undef_u_{vn.offset:x}_{sz}", bits), True
            return unique_state[key]
        if space == "register":
            p_off, p_sz, p_name, shift = _parent_of(reg_maps, int(vn.offset), sz)
            base, t = get_parent_reg(p_off, p_sz, p_name)
            if sz == p_sz:
                return base, t
            lo = shift * 8
            return z3.Extract(lo + bits - 1, lo, base), t
        return z3.BitVec(f"undef_{space}_{vn.offset:x}", bits), True

    def write_vn(vn: Any, val_bv: z3.BitVecRef, tainted: bool, unique_state: dict[tuple[int, int], tuple[z3.BitVecRef, bool]]) -> None:
        space = vn.space.name
        sz = int(vn.size)
        if space == "unique":
            unique_state[(int(vn.offset), sz)] = (val_bv, tainted)
        elif space == "register":
            p_off, p_sz, p_name, shift = _parent_of(reg_maps, int(vn.offset), sz)
            if sz == p_sz:
                reg_state[p_off] = val_bv
                reg_taint[p_off] = tainted
                return
            cur, cur_t = get_parent_reg(p_off, p_sz, p_name)
            lo = shift * 8
            hi = lo + sz * 8
            total_bits = p_sz * 8
            parts: list[z3.BitVecRef] = []
            if hi < total_bits:
                parts.append(z3.Extract(total_bits - 1, hi, cur))
            parts.append(val_bv)
            if lo > 0:
                parts.append(z3.Extract(lo - 1, 0, cur))
            reg_state[p_off] = z3.Concat(*parts) if len(parts) > 1 else parts[0]
            reg_taint[p_off] = tainted or cur_t

    halt = False
    for blk in blocks:
        if halt:
            break
        unique_state: dict[tuple[int, int], tuple[z3.BitVecRef, bool]] = {}
        for op in blk["ops"]:
            mnem = op.opcode.name
            if mnem in _CF_STOP_OPS:
                stopped_at = f"{hex(blk['ea'])}:{mnem}"
                halt = True
                break

            if mnem == "LOAD":
                addr_bv, addr_t = read_vn(op.inputs[1], unique_state)
                if addr_bv.size() != ptr_bits:
                    addr_bv = z3.ZeroExt(ptr_bits - addr_bv.size(), addr_bv) if addr_bv.size() < ptr_bits else z3.Extract(ptr_bits - 1, 0, addr_bv)
                out_sz = int(op.output.size)
                ckey = (addr_bv.sexpr(), out_sz)
                if ckey in load_cache:
                    val_bv, val_t = load_cache[ckey]
                else:
                    val_bv = mem_read(mem, addr_bv, out_sz)
                    val_t = addr_t
                    load_cache[ckey] = (val_bv, val_t)
                write_vn(op.output, val_bv, val_t, unique_state)
                continue

            if mnem == "STORE":
                addr_bv, addr_t = read_vn(op.inputs[1], unique_state)
                val_bv, val_t = read_vn(op.inputs[2], unique_state)
                if addr_bv.size() != ptr_bits:
                    addr_bv = z3.ZeroExt(ptr_bits - addr_bv.size(), addr_bv) if addr_bv.size() < ptr_bits else z3.Extract(ptr_bits - 1, 0, addr_bv)
                mem = mem_write(mem, addr_bv, val_bv)
                load_cache.clear()
                _ = (addr_t, val_t)
                continue

            in_pairs = [read_vn(inp, unique_state) for inp in op.inputs]
            in_bvs = [p[0] for p in in_pairs]
            in_taint = any(p[1] for p in in_pairs)
            out_bits = int(op.output.size) * 8 if op.output is not None else 0

            res_bv: z3.BitVecRef | None = None
            op_unsupported = False

            if mnem == "COPY" and len(in_bvs) == 1:
                res_bv = in_bvs[0]
            elif mnem == "INT_ADD" and len(in_bvs) == 2:
                res_bv = in_bvs[0] + in_bvs[1]
            elif mnem == "INT_SUB" and len(in_bvs) == 2:
                res_bv = in_bvs[0] - in_bvs[1]
            elif mnem == "INT_MULT" and len(in_bvs) == 2:
                res_bv = in_bvs[0] * in_bvs[1]
            elif mnem == "INT_AND" and len(in_bvs) == 2:
                res_bv = in_bvs[0] & in_bvs[1]
            elif mnem == "INT_OR" and len(in_bvs) == 2:
                res_bv = in_bvs[0] | in_bvs[1]
            elif mnem == "INT_XOR" and len(in_bvs) == 2:
                res_bv = in_bvs[0] ^ in_bvs[1]
            elif mnem == "INT_NEGATE" and len(in_bvs) == 1:
                res_bv = ~in_bvs[0]
            elif mnem == "INT_2COMP" and len(in_bvs) == 1:
                res_bv = -in_bvs[0]
            elif mnem == "INT_LEFT" and len(in_bvs) == 2:
                sh = in_bvs[1]
                if sh.size() != in_bvs[0].size():
                    sh = z3.ZeroExt(in_bvs[0].size() - sh.size(), sh) if sh.size() < in_bvs[0].size() else z3.Extract(in_bvs[0].size() - 1, 0, sh)
                res_bv = in_bvs[0] << sh
            elif mnem == "INT_RIGHT" and len(in_bvs) == 2:
                sh = in_bvs[1]
                if sh.size() != in_bvs[0].size():
                    sh = z3.ZeroExt(in_bvs[0].size() - sh.size(), sh) if sh.size() < in_bvs[0].size() else z3.Extract(in_bvs[0].size() - 1, 0, sh)
                res_bv = z3.LShR(in_bvs[0], sh)
            elif mnem == "INT_SRIGHT" and len(in_bvs) == 2:
                sh = in_bvs[1]
                if sh.size() != in_bvs[0].size():
                    sh = z3.ZeroExt(in_bvs[0].size() - sh.size(), sh) if sh.size() < in_bvs[0].size() else z3.Extract(in_bvs[0].size() - 1, 0, sh)
                res_bv = in_bvs[0] >> sh
            elif mnem == "INT_ZEXT" and len(in_bvs) == 1:
                diff = out_bits - in_bvs[0].size()
                res_bv = z3.ZeroExt(diff, in_bvs[0]) if diff > 0 else z3.Extract(out_bits - 1, 0, in_bvs[0])
            elif mnem == "INT_SEXT" and len(in_bvs) == 1:
                diff = out_bits - in_bvs[0].size()
                res_bv = z3.SignExt(diff, in_bvs[0]) if diff > 0 else z3.Extract(out_bits - 1, 0, in_bvs[0])
            elif mnem == "SUBPIECE" and len(in_bvs) == 2:
                byte_off = int(op.inputs[1].offset)
                lo = byte_off * 8
                res_bv = z3.Extract(lo + out_bits - 1, lo, in_bvs[0])
            elif mnem == "PIECE" and len(in_bvs) == 2:
                res_bv = z3.Concat(in_bvs[0], in_bvs[1])
            elif mnem == "POPCOUNT" and len(in_bvs) == 1:
                res_bv = _z3_popcount(in_bvs[0], out_bits)
            elif mnem in ("INT_EQUAL", "INT_NOTEQUAL", "INT_LESS", "INT_SLESS", "INT_LESSEQUAL", "INT_SLESSEQUAL") and len(in_bvs) == 2:
                a, b = in_bvs
                cond = (
                    a == b if mnem == "INT_EQUAL" else
                    a != b if mnem == "INT_NOTEQUAL" else
                    z3.ULT(a, b) if mnem == "INT_LESS" else
                    a < b if mnem == "INT_SLESS" else
                    z3.ULE(a, b) if mnem == "INT_LESSEQUAL" else
                    a <= b
                )
                res_bv = z3.If(cond, z3.BitVecVal(1, out_bits), z3.BitVecVal(0, out_bits))
            elif mnem == "BOOL_NEGATE" and len(in_bvs) == 1:
                res_bv = z3.If(in_bvs[0] == 0, z3.BitVecVal(1, out_bits), z3.BitVecVal(0, out_bits))
            elif mnem in ("BOOL_AND", "BOOL_OR", "BOOL_XOR") and len(in_bvs) == 2:
                ba = in_bvs[0] != 0
                bb = in_bvs[1] != 0
                cond = z3.And(ba, bb) if mnem == "BOOL_AND" else (z3.Or(ba, bb) if mnem == "BOOL_OR" else z3.Xor(ba, bb))
                res_bv = z3.If(cond, z3.BitVecVal(1, out_bits), z3.BitVecVal(0, out_bits))
            elif mnem == "INT_CARRY" and len(in_bvs) == 2:
                ext = in_bvs[0].size() + 1
                s = z3.ZeroExt(1, in_bvs[0]) + z3.ZeroExt(1, in_bvs[1])
                res_bv = z3.If(z3.Extract(ext - 1, ext - 1, s) == 1, z3.BitVecVal(1, out_bits), z3.BitVecVal(0, out_bits))
            elif mnem == "CALLOTHER":
                # Side-effect / opaque instruction (e.g. rdtsc): taint output and standard x64 volatile RAX/RDX if applicable
                op_unsupported = True
                unsupported_ops.append(f"{hex(blk['ea'])}:CALLOTHER")
                if norm in ("x64", "x86"):
                    for rname in ("rax", "rdx") if norm == "x64" else ("eax", "edx"):
                        if rname in reg_maps["name_to_vn"]:
                            ro, rs, _ = reg_maps["name_to_vn"][rname]
                            p_off, p_sz, _, _ = _parent_of(reg_maps, ro, rs)
                            reg_state[p_off] = z3.BitVec(f"opaque_{rname}_{blk['ea']:x}", p_sz * 8)
                            reg_taint[p_off] = True
                if op.output is not None:
                    res_bv = z3.BitVec(f"unsup_{mnem}_{blk['ea']:x}", out_bits)
            else:
                op_unsupported = True
                unsupported_ops.append(f"{hex(blk['ea'])}:{mnem}")
                if op.output is not None:
                    res_bv = z3.BitVec(f"unsup_{mnem}_{blk['ea']:x}", out_bits)

            if op.output is not None and res_bv is not None:
                write_vn(op.output, res_bv, in_taint or op_unsupported, unique_state)

    # Parse claim AST: "<lhs> == <rhs>" or "<lhs> != <rhs>", or bare RHS with --target
    tree = ast.parse(claim.strip(), mode="eval")
    cmp_op = "=="
    if isinstance(tree.body, ast.Compare):
        if len(tree.body.ops) != 1 or len(tree.body.comparators) != 1:
            raise ValueError("Claim comparison must have exactly one == or != operator")
        op_node = tree.body.ops[0]
        if isinstance(op_node, ast.Eq):
            cmp_op = "=="
        elif isinstance(op_node, ast.NotEq):
            cmp_op = "!="
        else:
            raise ValueError("Claim comparison supports only == or !=")
        if not isinstance(tree.body.left, ast.Name):
            raise ValueError("Left-hand side of claim comparison must be a register name")
        lhs_name = tree.body.left.id
        if target and target.lower() != lhs_name.lower():
            raise ValueError(f"--target {target!r} disagrees with claim LHS {lhs_name!r}")
        target_name = lhs_name
        rhs_node = tree.body.comparators[0]
    else:
        if not target:
            raise ValueError("Provide either '<reg> == <expr>' / '<reg> != <expr>' or --target <reg>")
        target_name = target
        rhs_node = tree.body

    t_info = reg_maps["name_to_vn"].get(target_name.lower())
    if t_info is None:
        raise ValueError(f"Unknown target register {target_name!r} for arch {norm}")
    t_off, t_sz, t_canon = t_info
    p_off, p_sz, p_name, byte_shift = _parent_of(reg_maps, t_off, t_sz)
    truth_parent, target_tainted = get_parent_reg(p_off, p_sz, p_name)
    if t_sz == p_sz:
        truth_bv = truth_parent
    else:
        lo = byte_shift * 8
        truth_bv = z3.Extract(lo + t_sz * 8 - 1, lo, truth_parent)

    if target_tainted:
        return {
            "status": "UNVERIFIED",
            "reason": "unsupported_op_in_target_cone",
            "target": t_canon,
            "claim": claim,
            "unsupported_ops": unsupported_ops,
            "stopped_at": stopped_at,
        }

    rhs_bv, rhs_const = _compile_claim_expr(rhs_node, reg_maps, init_mem, mem, ptr_bits, mem_read)
    truth_bv, rhs_bv = _z3_match_widths(truth_bv, rhs_bv, None, rhs_const)

    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    if cmp_op == "==":
        solver.add(truth_bv != rhs_bv)
    else:
        solver.add(truth_bv == rhs_bv)

    verdict = solver.check()
    if verdict == z3.unsat:
        return {
            "status": "PROVEN",
            "arch": norm,
            "target": t_canon,
            "operator": cmp_op,
            "claim": claim,
            "unsupported_ops": unsupported_ops,
            "stopped_at": stopped_at,
        }
    if verdict == z3.sat:
        model = solver.model()
        ce: dict[str, str] = {}
        for d in model.decls():
            val = model[d]
            if isinstance(val, z3.BitVecNumRef):
                ce[d.name()] = hex(val.as_long())
        return {
            "status": "REFUTED",
            "arch": norm,
            "target": t_canon,
            "operator": cmp_op,
            "claim": claim,
            "counterexample": ce,
            "unsupported_ops": unsupported_ops,
            "stopped_at": stopped_at,
        }
    return {
        "status": "UNVERIFIED",
        "reason": "z3_unknown_or_timeout",
        "arch": norm,
        "target": t_canon,
        "claim": claim,
        "unsupported_ops": unsupported_ops,
        "stopped_at": stopped_at,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="VM trace analyzer, SLEIGH P-code lifter/anchor, and Z3 MBA/P-code prover"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_tr = sub.add_parser("analyze-trace", help="Detect VM dispatcher, vIP register, and handler segments from a trace")
    p_tr.add_argument("trace_file")
    p_tr.add_argument("--top", type=int, default=10)
    p_tr.add_argument("--addr-base", choices=("hex", "dec"), default="hex")
    p_tr.add_argument("--json", action="store_true")
    p_tr.add_argument("--out")

    p_chk = sub.add_parser("mba-check", help="Prove or refute equivalence of two MBA expressions via Z3")
    p_chk.add_argument("expr_a")
    p_chk.add_argument("expr_b")
    p_chk.add_argument("--bits", type=int, choices=(8, 16, 32, 64), default=64)
    p_chk.add_argument("--json", action="store_true")

    p_smp = sub.add_parser("mba-simplify", help="Simplify an MBA expression and prove equivalence via Z3")
    p_smp.add_argument("expr")
    p_smp.add_argument("--bits", type=int, choices=(8, 16, 32, 64), default=64)
    p_smp.add_argument("--json", action="store_true")

    p_lift = sub.add_parser("pcode-lift", help="Lift bytes/asm to Gen1 SLEIGH P-code (and Gen2 trace-folded shadow)")
    p_lift_in = p_lift.add_mutually_exclusive_group(required=True)
    p_lift_in.add_argument("--bytes", dest="hex_bytes", help="Raw machine code hex")
    p_lift_in.add_argument("--asm", dest="asm_text", help="Assembly text (assembled with Keystone)")
    p_lift.add_argument("--arch", default="x64", choices=("x64", "x86", "arm64"))
    p_lift.add_argument("--base", default="0x1000")
    p_lift.add_argument("--trace", help="Optional execution trace (JSONL/TSV) for Gen2 folding")
    p_lift.add_argument("--addr-base", choices=("hex", "dec"), default="hex")
    p_lift.add_argument("--json", action="store_true")
    p_lift.add_argument("--out")

    p_anc = sub.add_parser("varnode-anchor", help="Track varnode-level register-offset anchors & memory roots")
    p_anc_in = p_anc.add_mutually_exclusive_group(required=True)
    p_anc_in.add_argument("--bytes", dest="hex_bytes")
    p_anc_in.add_argument("--asm", dest="asm_text")
    p_anc.add_argument("--arch", default="x64", choices=("x64", "x86", "arm64"))
    p_anc.add_argument("--base", default="0x1000")
    p_anc.add_argument("--seed", action="append", default=[], help="Seed register role, e.g. --seed r9=vip")
    p_anc.add_argument("--auto", action="store_true", help="Rank top memory-base root offsets")
    p_anc.add_argument("--top", type=int, default=10)
    p_anc.add_argument("--json", action="store_true")
    p_anc.add_argument("--out")

    p_prv = sub.add_parser("pcode-prove", help="Prove or refute a claim against lifted SLEIGH P-code via Z3")
    p_prv_in = p_prv.add_mutually_exclusive_group(required=True)
    p_prv_in.add_argument("--bytes", dest="hex_bytes")
    p_prv_in.add_argument("--asm", dest="asm_text")
    p_prv.add_argument("--claim", required=True, help="Claim e.g. 'al == (LOAD8(r9 - 1) ^ r11b)'")
    p_prv.add_argument("--target", help="Optional explicit target register when claim has no ==/!=")
    p_prv.add_argument("--arch", default="x64", choices=("x64", "x86", "arm64"))
    p_prv.add_argument("--base", default="0x1000")
    p_prv.add_argument("--timeout-ms", type=int, default=5000)
    p_prv.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)

    if args.cmd == "analyze-trace":
        records = trace_diff.load_trace(args.trace_file)
        addr_base = 16 if args.addr_base == "hex" else 10
        trace_diff.validate_trace(records, addr_base=addr_base)
        res = analyze_vm_trace(records, top=args.top, addr_base=addr_base)
        rendered = json.dumps(res, indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).write_text(rendered, encoding="utf-8")
            print(f"Wrote VM trace analysis -> {args.out}")
        elif args.json:
            print(rendered)
        else:
            print(f"Steps: {res['steps']} | Unique addrs: {res['unique_addresses']}")
            print("Top dispatchers:", res["dispatcher_candidates"][:3])
            print("Top vIPs:", res["vip_candidates"][:3])
            print("Top handlers:", res["handler_segments"][:5])
        return 0

    if args.cmd == "mba-check":
        res = mba_check(args.expr_a, args.expr_b, bits=args.bits)
        print(json.dumps(res, indent=2) if args.json else f"{res['status']}: {res}")
        return 0 if res["status"] == "PROVEN" else (2 if res["status"] == "REFUTED" else 1)

    if args.cmd == "mba-simplify":
        res = mba_simplify(args.expr, bits=args.bits)
        print(json.dumps(res, indent=2) if args.json else f"{res['status']}: {res['original']} => {res['simplified']}")
        return 0

    if args.cmd == "pcode-lift":
        base_addr = int(args.base, 0)
        raw = assemble_or_decode_bytes(args.hex_bytes, args.asm_text, args.arch, base_addr)
        trace_recs = None
        addr_base = 16 if args.addr_base == "hex" else 10
        if args.trace:
            trace_recs = trace_diff.load_trace(args.trace)
            trace_diff.validate_trace(trace_recs, addr_base=addr_base)
        res = pcode_lift(raw, arch=args.arch, base_addr=base_addr, trace_records=trace_recs, addr_base=addr_base)
        rendered = json.dumps(res, indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).write_text(rendered, encoding="utf-8")
            print(f"Wrote P-code lift -> {args.out}")
        elif args.json:
            print(rendered)
        else:
            for insn in res["instructions"]:
                print(f"{insn['ea']}: {insn['asm']}  [{insn['bytes_hex']}]")
                for op_line in insn.get("gen2", insn["gen1"]):
                    print(f"    {op_line}")
        return 0

    if args.cmd == "varnode-anchor":
        base_addr = int(args.base, 0)
        raw = assemble_or_decode_bytes(args.hex_bytes, args.asm_text, args.arch, base_addr)
        seeds: dict[str, str] = {}
        for item in args.seed:
            if "=" not in item:
                raise ValueError(f"Invalid --seed {item!r}; expected REG=ROLE")
            k, v = item.split("=", 1)
            seeds[k.strip()] = v.strip()
        res = varnode_anchor(raw, arch=args.arch, base_addr=base_addr, seeds=seeds, auto=args.auto, top=args.top)
        rendered = json.dumps(res, indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).write_text(rendered, encoding="utf-8")
            print(f"Wrote varnode anchor report -> {args.out}")
        elif args.json:
            print(rendered)
        else:
            print("Candidate roots:", res["candidate_roots"])
            for ev in res["events"]:
                print(f"  {ev['ea']} {ev['kind']} size={ev['size']} addr_roles={ev['addr_roles']} roots={ev['addr_roots']}")
        return 0

    if args.cmd == "pcode-prove":
        base_addr = int(args.base, 0)
        raw = assemble_or_decode_bytes(args.hex_bytes, args.asm_text, args.arch, base_addr)
        res = pcode_prove(raw, args.claim, target=args.target, arch=args.arch, base_addr=base_addr, timeout_ms=args.timeout_ms)
        print(json.dumps(res, indent=2, ensure_ascii=False) if args.json else f"{res['status']}: {res}")
        return 0 if res["status"] == "PROVEN" else (2 if res["status"] == "REFUTED" else 1)

    return 1


if __name__ == "__main__":
    sys.exit(main())
