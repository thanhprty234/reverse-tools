#!/usr/bin/env python3
"""
Differential Runtime Trace Diffing Engine (NghienHack AI V3.0 Specification)
Compares aligned single-thread traces for address or captured-data differences.
The first divergence is an investigation lead, not proof of a license decision.
"""

import argparse
import json
import re
import sys
from typing import Any, Dict, List, Optional, Tuple


def parse_trace_line(line: str) -> Optional[Dict[str, Any]]:
    """Phân tích một dòng trace thành dictionary chuẩn hóa."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    # 1. Định dạng JSON line (strict: do not swallow malformed JSON into TSV/regex)
    if line.startswith("{"):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON trace line: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError("JSON trace line must be an object")
        return obj

    # 2. Định dạng TSV (index \t va \t rva \t asm \t read_regs \t write_regs \t mem)
    parts = line.split("\t")
    if len(parts) >= 4:
        item = {
            "step": parts[0].strip(),
            "va": parts[1].strip(),
            "rva": parts[2].strip(),
            "asm": parts[3].strip().strip('"'),
            "read_regs": json.loads(parts[4]) if len(parts) > 4 and parts[4].startswith("{") else {},
            "write_regs": json.loads(parts[5]) if len(parts) > 5 and parts[5].startswith("{") else {},
            "mem": json.loads(parts[6]) if len(parts) > 6 and parts[6].startswith("{") else {}
        }
        return item

    # 3. Định dạng Text đơn giản: "0x140001000: cmp eax, ebx"
    m = re.match(r"(?:(\d+)[\s:]+)?(0x[0-9a-fA-F]+)[\s:]+(.*)", line)
    if m:
        step = m.group(1) or "0"
        addr = m.group(2)
        asm = m.group(3).strip()
        return {
            "step": step,
            "va": addr,
            "rva": addr,
            "asm": asm,
            "read_regs": {},
            "write_regs": {},
            "mem": {}
        }

    raise ValueError("Unsupported trace record; use documented JSONL or TSV")


def load_trace(filepath: str) -> List[Dict[str, Any]]:
    """Nạp danh sách các bước thực thi từ file trace."""
    records = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parsed = parse_trace_line(line)
            if parsed:
                records.append(parsed)
    return records


def validate_trace(records, addr_base: int = 16):
    """Require a single logical thread and comparable module-relative addresses."""
    if not isinstance(records, list):
        raise ValueError("Trace must be a list")
    threads = set()
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("asm"), str):
            raise ValueError("Each trace record requires asm text")
        address_key(record, addr_base=addr_base)
        if record.get("thread_id") is not None:
            threads.add(str(record["thread_id"]))
        for field in ("read_regs", "write_regs", "mem"):
            if not isinstance(record.get(field, {}), dict):
                raise ValueError(f"{field} must be an object")
    if len(threads) > 1:
        raise ValueError("Filter each trace to one logical thread before comparison")


def number(value, base: int = 16):
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError("Trace addresses must be integers or hexadecimal strings")
    if isinstance(value, int):
        result = value
    else:
        text = value.strip()
        try:
            if text.lower().startswith("0x"):
                result = int(text, 16)
            else:
                result = int(text, base)
        except ValueError as error:
            raise ValueError("Invalid trace address") from error
    if result < 0:
        raise ValueError("Trace addresses must be nonnegative")
    return result


def address_key(record, addr_base: int = 16):
    if record.get("rva") is not None:
        offset = number(record["rva"], base=addr_base)
    elif record.get("va") is not None:
        offset = number(record["va"], base=addr_base) - number(record.get("module_base", 0), base=addr_base)
    else:
        raise ValueError("Trace record requires rva or va")
    if offset < 0:
        raise ValueError("VA precedes module base")
    return str(record.get("module", "")), offset


def _align_traces(
    trace_a: List[Dict[str, Any]],
    trace_b: List[Dict[str, Any]],
    align_window: int,
    addr_base: int,
) -> Optional[Tuple[int, int]]:
    """Find earliest (i, j) within align_window sharing address_key, minimizing i + j."""
    limit_a = min(len(trace_a), align_window)
    limit_b = min(len(trace_b), align_window)
    first_b: Dict[Tuple[str, int], int] = {}
    for j in range(limit_b):
        key_b = address_key(trace_b[j], addr_base=addr_base)
        if key_b not in first_b:
            first_b[key_b] = j

    best: Optional[Tuple[int, int]] = None
    best_cost = limit_a + limit_b + 1
    for i in range(limit_a):
        key_a = address_key(trace_a[i], addr_base=addr_base)
        if key_a in first_b:
            j = first_b[key_a]
            cost = i + j
            if cost < best_cost:
                best_cost = cost
                best = (i, j)
    return best


def find_first_divergence(
    trace_a: List[Dict[str, Any]],
    trace_b: List[Dict[str, Any]],
    *,
    align_window: int = 0,
    addr_base: int = 16,
) -> Dict[str, Any]:
    """Compare aligned traces; a divergence is a candidate, not proof of entitlement logic."""
    if align_window < 0:
        raise ValueError("align_window must be non-negative")
    validate_trace(trace_a, addr_base=addr_base)
    validate_trace(trace_b, addr_base=addr_base)
    if not trace_a or not trace_b:
        return {"status": "INSUFFICIENT_TRACE", "message": "Both traces must contain records"}

    alignment_meta = None
    if address_key(trace_a[0], addr_base=addr_base) != address_key(trace_b[0], addr_base=addr_base):
        if align_window <= 0:
            return {"status": "UNALIGNED_TRACES", "message": "No common starting address; align captures first"}
        pair = _align_traces(trace_a, trace_b, align_window, addr_base)
        if pair is None:
            return {"status": "UNALIGNED_TRACES", "message": "No common starting address within align_window; align captures first"}
        skip_a, skip_b = pair
        trace_a = trace_a[skip_a:]
        trace_b = trace_b[skip_b:]
        alignment_meta = {"skipped_a": skip_a, "skipped_b": skip_b}

    first_data = None
    min_len = min(len(trace_a), len(trace_b))
    for index in range(min_len):
        a, b = trace_a[index], trace_b[index]
        key_a = address_key(a, addr_base=addr_base)
        key_b = address_key(b, addr_base=addr_base)
        if key_a != key_b:
            if index == 0:
                return {"status": "UNALIGNED_TRACES", "message": "No common starting address; align captures first"}
            previous = trace_a[index - 1]
            other_previous = trace_b[index - 1]
            prev_key = address_key(previous, addr_base=addr_base)
            instruction = previous["asm"].strip()
            mnemonic = instruction.split()[0].lower() if instruction else ""
            conditional = mnemonic in {"jz", "jnz", "je", "jne", "jg", "jl", "jge", "jle", "ja", "jb", "jae", "jbe", "js", "jns", "jo", "jno", "jp", "jnp", "jcxz", "jecxz", "jrcxz", "cbz", "cbnz", "tbz", "tbnz"} or mnemonic.startswith("b.")
            res: Dict[str, Any] = {
                "status": "DIVERGENCE_FOUND", "fdp_step_index": index,
                "first_data_difference_index": first_data,
                "first_divergence_point": {
                    "branch_rva": hex(prev_key[1]), "branch_instruction": instruction,
                    "branch_module": prev_key[0],
                    "is_conditional_branch": conditional,
                    "trace_a_target": hex(key_a[1]), "trace_b_target": hex(key_b[1]),
                    "trace_a_module": key_a[0], "trace_b_module": key_b[0],
                    "trace_a_next_asm": a["asm"], "trace_b_next_asm": b["asm"],
                },
                "registers_at_branch": {
                    "trace_a_read": previous.get("read_regs", {}), "trace_b_read": other_previous.get("read_regs", {}),
                    "trace_a_write": previous.get("write_regs", {}), "trace_b_write": other_previous.get("write_regs", {}),
                },
                "backward_context": [
                    f"{address_key(s, addr_base=addr_base)[0]}!{hex(address_key(s, addr_base=addr_base)[1])}: {s['asm']}"
                    for s in trace_a[max(0, index - 5):index]
                ],
                "hypothesis": "Candidate control-flow divergence. Check alignment, branch semantics and input provenance before assigning a cause.",
            }
            if alignment_meta is not None:
                res["alignment"] = alignment_meta
            return res
        if first_data is None and (a["asm"] != b["asm"] or any(a.get(field, {}) != b.get(field, {}) for field in ("read_regs", "write_regs", "mem"))):
            first_data = index
    if len(trace_a) != len(trace_b):
        res = {"status": "TRUNCATED_TRACE", "common_prefix_length": min_len, "first_data_difference_index": first_data}
        if alignment_meta is not None:
            res["alignment"] = alignment_meta
        return res
    if first_data is not None:
        res = {"status": "DATA_DIFFERENCE", "first_data_difference_index": first_data, "message": "Same address sequence; instruction or captured data differs"}
        if alignment_meta is not None:
            res["alignment"] = alignment_meta
        return res
    res = {"status": "IDENTICAL_TRACES", "message": "Address sequence and captured fields match; unrecorded state was not compared"}
    if alignment_meta is not None:
        res["alignment"] = alignment_meta
    return res


def run_self_test() -> bool:
    """Tự kiểm thử với hai trace mẫu."""
    sample_trace_valid = [
        {"va": "0x140001000", "rva": "0x1000", "asm": "mov rcx, [rsp+0x20]", "read_regs": {}, "write_regs": {}},
        {"va": "0x140001005", "rva": "0x1005", "asm": "call 0x140001800", "read_regs": {}, "write_regs": {}},
        {"va": "0x14000100a", "rva": "0x100a", "asm": "test eax, eax", "read_regs": {"EAX": "0x1"}, "write_regs": {}},
        {"va": "0x14000100c", "rva": "0x100c", "asm": "jnz 0x140001050", "read_regs": {"EFLAGS": "0x202"}, "write_regs": {}},
        {"va": "0x140001050", "rva": "0x1050", "asm": "mov edx, 1", "read_regs": {}, "write_regs": {}},
    ]

    sample_trace_invalid = [
        {"va": "0x140001000", "rva": "0x1000", "asm": "mov rcx, [rsp+0x20]", "read_regs": {}, "write_regs": {}},
        {"va": "0x140001005", "rva": "0x1005", "asm": "call 0x140001800", "read_regs": {}, "write_regs": {}},
        {"va": "0x14000100a", "rva": "0x100a", "asm": "test eax, eax", "read_regs": {"EAX": "0x0"}, "write_regs": {}},
        {"va": "0x14000100c", "rva": "0x100c", "asm": "jnz 0x140001050", "read_regs": {"EFLAGS": "0x246"}, "write_regs": {}},
        {"va": "0x14000100e", "rva": "0x100e", "asm": "call sub_show_error", "read_regs": {}, "write_regs": {}},
    ]

    res = find_first_divergence(sample_trace_valid, sample_trace_invalid)
    assert res.get("status") == "DIVERGENCE_FOUND"
    fdp = res["first_divergence_point"]
    assert fdp["branch_rva"] == "0x100c"
    assert "jnz" in fdp["branch_instruction"].lower()
    assert fdp["trace_a_target"] == "0x1050"
    assert fdp["trace_b_target"] == "0x100e"
    print("Trace Diff Self-Test: PASS (FDP successfully detected at 0x100c jnz)")
    return True


def main():
    parser = argparse.ArgumentParser(description="Differential Runtime Trace Diffing (Tìm Điểm Phân Kỳ Đầu Tiên FDP)")
    parser.add_argument("--trace-a", "-a", help="Đường dẫn file Trace A (Luồng hợp lệ/thành công)")
    parser.add_argument("--trace-b", "-b", help="Đường dẫn file Trace B (Luồng sai/thất bại)")
    parser.add_argument("--addr-base", choices=("hex", "dec"), default="hex",
                        help="Cơ số mặc định cho địa chỉ chuỗi không có tiền tố 0x (mặc định: hex)")
    parser.add_argument("--align-window", type=int, default=0,
                        help="Cửa sổ tự căn chỉnh điểm bắt đầu chung khi 2 trace lệch đầu (mặc định: 0 = nghiêm ngặt)")
    parser.add_argument("--self-test", action="store_true", help="Chạy kiểm thử mẫu")
    parser.add_argument("--out", "-o", help="Đường dẫn lưu file JSON kết quả")
    args = parser.parse_args()

    if args.self_test:
        ok = run_self_test()
        sys.exit(0 if ok else 1)

    if not args.trace_a or not args.trace_b:
        parser.print_help()
        sys.exit(1)

    trace_a = load_trace(args.trace_a)
    trace_b = load_trace(args.trace_b)

    print(f"Loaded Trace A: {len(trace_a)} steps, Trace B: {len(trace_b)} steps")
    addr_base = 16 if args.addr_base == "hex" else 10
    report = find_first_divergence(trace_a, trace_b, align_window=args.align_window, addr_base=addr_base)

    output_str = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(output_str)
        print(f"Report saved to: {args.out}")
    else:
        print(output_str)


if __name__ == "__main__":
    main()
