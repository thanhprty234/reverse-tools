#!/usr/bin/env python3
"""
Library Filter & Signature Stripper (NghienHack AI V3.0 Specification)
Conservative function annotation. Every input record is retained; name/constant
matches are leads rather than verified signatures or measured probabilities.
"""

import argparse
import json
import os
import sys
from typing import Any, Dict, List

HERE = os.path.dirname(os.path.abspath(__file__))
SIG_PATH = os.path.join(os.path.dirname(HERE), "signatures", "common_crt_hashes.json")


def load_signatures() -> Dict[str, Any]:
    """Nạp cơ sở dữ liệu chữ ký thư viện và hằng số mật mã."""
    if os.path.exists(SIG_PATH):
        try:
            with open(SIG_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print(f"Warning: Failed to load signatures: {e}", file=sys.stderr)
    return {"crt_names": [], "crypto_constants": [], "license_suspicious_keywords": []}


def classify_function(name: str, code_or_disasm: str = "", sigs: Dict[str, Any] = None) -> Dict[str, Any]:
    """
    Phân loại một hàm:
    - STANDARD_LIBRARY: Hàm CRT, compiler stub, STL
    - CRYPTO_ALGORITHM: Hàm mật mã chuẩn (MD5, SHA, CRC32, TEA)
    - LICENSE_CANDIDATE: Hàm chứa từ khóa/hành vi bản quyền nghi vấn cao
    - BUSINESS_LOGIC: Hàm mã nguồn tự viết của tác giả
    """
    if sigs is None:
        sigs = load_signatures()

    if not isinstance(name, str) or not isinstance(code_or_disasm, str):
        raise ValueError("Function name and code must be strings")
    name_lower = name.lower()
    code_lower = code_or_disasm.lower()

    # Domain-specific leads take precedence over library-looking names.
    for kw in sigs.get("license_suspicious_keywords", []):
        if kw.lower() in name_lower or kw.lower() in code_lower:
            return {"category": "LICENSE_CANDIDATE", "label": kw,
                    "should_strip": False, "evidence": "keyword_match",
                    "reason": "Name or code contains an entitlement-related keyword"}

    # 2. Kiểm tra hằng số mật mã (Crypto Constants)
    for crypto in sigs.get("crypto_constants", []):
        for c in crypto.get("constants", []):
            if c.lower() in code_lower:
                return {
                    "category": "CRYPTO_ALGORITHM",
                    "label": crypto.get("name"),
                    "evidence": "constant_match",
                    "should_strip": False,
                    "reason": f"Khớp hằng số đặc trưng {c} của thuật toán {crypto.get('name')}"
                }

    for crt in sigs.get("crt_names", []):
        if crt.lower() == name_lower:
            return {"category": "STANDARD_LIBRARY", "label": crt,
                    "evidence": "exact_name_only", "should_strip": False,
                    "reason": "Known library name; implementation identity is not verified"}

    # 4. Mặc định là hàm nghiệp vụ của tác giả
    return {
        "category": "UNKNOWN",
        "label": name,
        "evidence": "unclassified",
        "should_strip": False,
        "reason": "No classification established; retain for analysis"
    }


def filter_function_list(functions: List[Dict[str, str]], sigs: Dict[str, Any] = None) -> Dict[str, Any]:
    """Lọc danh sách hàm và xuất bảng thống kê tỷ lệ tối ưu token."""
    if sigs is None:
        sigs = load_signatures()

    if not isinstance(functions, list) or any(not isinstance(fn, dict) or not isinstance(fn.get("name"), str) or not isinstance(fn.get("code", ""), str) for fn in functions):
        raise ValueError("Functions must be an array of objects with name text and optional code text")

    stripped = []
    retained_business = []
    retained_crypto = []
    retained_license = []
    annotated = []
    library_candidates = []

    for fn in functions:
        fname = fn.get("name", "unknown")
        fcode = fn.get("code", "")
        res = classify_function(fname, fcode, sigs)
        merged = {**fn, **res}
        annotated.append(merged)
        if res["category"] == "STANDARD_LIBRARY":
            library_candidates.append(merged)

        if res["should_strip"]:
            stripped.append(merged)
        else:
            cat = res["category"]
            if cat == "LICENSE_CANDIDATE":
                retained_license.append(merged)
            elif cat == "CRYPTO_ALGORITHM":
                retained_crypto.append(merged)
            else:
                retained_business.append(merged)

    total = len(functions)

    return {
        "summary": {
            "total_functions": total,
            "stripped_standard_library": len(stripped),
            "retained_license_candidates": len(retained_license),
            "retained_crypto_algorithms": len(retained_crypto),
            "retained_custom_logic": len(retained_business),
            "library_name_candidates": len(library_candidates),
            "retained_function_count": len(annotated),
            "effective_focus_count": len(retained_license) + len(retained_crypto) + len(retained_business)
        },
        "license_candidates": retained_license,
        "functions": annotated,
        "library_candidates": library_candidates,
        "crypto_algorithms": retained_crypto,
        "custom_logic": retained_business,
        "stripped_functions": []
    }


def self_test() -> bool:
    """Kiểm thử tính năng tự lọc thư viện chuẩn."""
    sample_funcs = [
        {"name": "memcpy", "code": "rep movsb"},
        {"name": "memset", "code": "rep stosb"},
        {"name": "malloc", "code": "call HeapAlloc"},
        {"name": "free", "code": "call HeapFree"},
        {"name": "strlen", "code": "repne scasb"},
        {"name": "__security_check_cookie", "code": "cmp rcx, [__security_cookie]"},
        {"name": "_initterm", "code": "ret"},
        {"name": "std::vector::push_back", "code": "call sub_realloc"},
        {"name": "sub_check_license_key", "code": "test eax, eax; jnz loc_ok"},
        {"name": "sub_calc_sha256", "code": "mov eax, 0x6a09e667; mov ebx, 0xbb67ae85"},
        {"name": "sub_render_ui", "code": "call CreateWindowExA"}
    ]

    report = filter_function_list(sample_funcs)
    summary = report["summary"]
    assert summary["total_functions"] == 11
    assert summary["stripped_standard_library"] == 0
    assert summary["library_name_candidates"] == 8
    assert summary["retained_license_candidates"] == 1, "Failed to identify license candidate"
    assert summary["retained_crypto_algorithms"] == 1, "Failed to identify crypto algorithm"
    assert len(report["functions"]) == 11
    
    print("Lib Filter Self-Test: PASS (11 records retained, 8 library-name candidates)")
    return True


def main():
    parser = argparse.ArgumentParser(description="Library Filter & Signature Stripper (Lọc thư viện chuẩn tiết kiệm Token)")
    parser.add_argument("--json", "-j", help="File JSON chứa danh sách hàm [{name, code}, ...]")
    parser.add_argument("--self-test", action="store_true", help="Chạy kiểm thử mẫu")
    parser.add_argument("--out", "-o", help="File lưu kết quả phân loại JSON")
    args = parser.parse_args()

    if args.self_test:
        ok = self_test()
        sys.exit(0 if ok else 1)

    if not args.json:
        parser.print_help()
        sys.exit(1)

    with open(args.json, "r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, list):
        print("Error: Input JSON must be an array of function objects.", file=sys.stderr)
        sys.exit(1)

    report = filter_function_list(data)
    out_str = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(out_str)
        print(f"Filtered report saved to: {args.out}")
    else:
        print(out_str)


if __name__ == "__main__":
    main()
