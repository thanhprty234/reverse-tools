# reverse-tools

> Bộ công cụ dịch ngược đa năng trên Windows x64 kết hợp AI Agent Skill — chuẩn hóa theo mô hình **Git nhẹ (< 2 MB) + Binary Release Zip (< 2 GB)**.

![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D6)
![Python](https://img.shields.io/badge/python-3.12-3776AB)
![Selftest](https://img.shields.io/badge/rt__selftest-41%2F41%20PASS-2EA44F)
![Regressions](https://img.shields.io/badge/test__regressions-41%2F41%20PASS-2EA44F)
![Visibility](https://img.shields.io/badge/repo-public-2EA44F)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)

---

## Kiến trúc hệ thống (Archify)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/architecture-light.png">
    <img alt="Kiến trúc reverse-tools" src="docs/architecture-light.png" width="100%">
  </picture>
</p>

- Viewer tương tác (mở trực tiếp trên trình duyệt): [docs/architecture.html](docs/architecture.html)
- Đặc tả kiến trúc có kiểu (Archify JSON): [docs/architecture.json](docs/architecture.json)

### Phân tầng vận hành
1. **Lớp phân phối (Cách 1):** `main` trên GitHub Repo chỉ giữ mã nguồn Python, skill đã token hóa (`{{RT}}`, `{{USERPROFILE}}`), signatures, tài liệu nghiên cứu VMP và bộ đóng gói. Toàn bộ binary nặng nằm trong 1 file `reverse-tools-binaries-<date>.zip` trên GitHub Release; [`pack/install.ps1`](pack/install.ps1) hợp nhất hai phần tại máy đích.
2. **Mặt phẳng phân tích lõi:** [`triage.py`](scripts/triage.py) (LIEF/Capstone), [`patch_verify.py`](scripts/patch_verify.py) (diff/apply fail-closed + rollback), [`decompile.py`](scripts/decompile.py) (PyGhidra headless), [`trace_diff.py`](scripts/trace_diff.py) (FDP) và [`vm_assist.py`](scripts/vm_assist.py) (trace dispatcher/vIP, SLEIGH `pypcode` Gen1/Gen2, varnode anchor theo parent offset, Z3 `pcode-prove` & MBA).
3. **Biên cô lập & cầu nối:** Unpacker động (`unlicense`, `Magicmida`) chạy trong Sandboxie-Plus/VM; `binwalk` chạy qua cầu nối WSL Ubuntu (`binwalk_win.py`); `asar` và `rea-agents` MCP chạy qua Node.

---

## Thành phần Toolkit

### Python Toolkit (`scripts/`)
| Script | Chức năng chính |
|---|---|
| `triage.py` | Triage tĩnh 1 lệnh cho PE/ELF/Mach-O/raw: SHA-256/MD5, header, ASLR/DEP/CFG, TLS callbacks, debug PDB, entropy từng section, phân nhóm imports, quét hằng số crypto thô, `--die`, `--call-scan`. |
| `patch_verify.py` | `diff` gom vùng đổi byte + ánh xạ section/RVA/VA + Capstone `--disasm`; `apply` fail-closed (kiểm tra `--expected-sha256` & từng byte gốc trước khi ghi, xuất `.sha256` + `--rollback-out`); `scan-calls`. |
| `vm_assist.py` | `analyze-trace` (dispatcher, monotonic + fetch-base vIP, handler segments); `pcode-lift` (`pypcode` Gen1/Gen2); `varnode-anchor` (parent offset); `pcode-prove` & `mba-check`/`mba-simplify` (AST-to-Z3, không dùng `eval`). |
| `trace_diff.py` | So sánh 2 execution trace (JSONL/TSV/text) tìm First Divergence Point (FDP), hỗ trợ `--addr-base {hex,dec}` và `--align-window N`. |
| `decompile.py` | Decompile headless qua PyGhidra + Ghidra 12.x, cache theo content SHA-256, hỗ trợ `--filter <regex>` và `--sort {addr,size,name}`. |
| `binwalk_win.py` | Cầu nối Windows ↔ WSL Ubuntu cho `binwalk` (dịch đường dẫn `/mnt/<drive>/...`, tự gắn `--run-as=root` khi extract trừ khi truyền `--no-root`). |
| `binary_prompt_guard.py` | Trích xuất chuỗi ASCII/UTF-16 và bọc thẻ `<untrusted_binary_artifact>` kèm quét mẫu prompt injection (`--json`, `--min-len`, `--max-strings`, `--utf16be`). |
| `cpg_builder.py` | Nạp graph JSON vào NetworkX tìm đường đi Source→Sink, backward/forward slice và xuất sơ đồ Mermaid. |
| `lib_filter.py` | Gắn nhãn hàm CRT/Crypto/License từ [`signatures/common_crt_hashes.json`](signatures/common_crt_hashes.json) (giữ nguyên mọi record). |
| `deob_js_stringarray.py` | Giải mã JS string-array base64 (`permuted` / `standard`) + kiểm tra cú pháp qua Node. |
| `mcp_probe.py` | Kiểm tra MCP stdio server (`initialize` + `tools/list`, bỏ qua notification xen giữa, `--json`). |
| `rt_selftest.py` | Kiểm tra nhanh 41 hạng mục: engine tĩnh, unpackers, scripts, 12 thư viện Python và runtime ngoài. |
| `test_regressions.py` | Bộ regression test tự động (41 test cases). |

### Binary Pack (GitHub Release `reverse-tools-binaries-*.zip`)
| Thư mục | Công cụ | Vai trò |
|---|---|---|
| `ghidra/` | Ghidra 12.x | Decompiler & P-Code headless qua PyGhidra / REA MCP |
| `rizin/` | Rizin (`rizin`, `rz-bin`, `rz-diff`, `rz-find`) | Disassembly, CFG, binary diffing không cần IDA |
| `x64dbg/` | x64dbg + ScyllaHide + Scylla | Debug động x86/x64, bypass anti-debug, rebuild IAT |
| `die/` | Detect It Easy (`diec.exe`) | Triage compiler/packer/entropy chuẩn JSON |
| `jadx/` | JADX 1.5.6 | Dịch ngược Android APK / DEX |
| `de4dot/` | de4dot-cex | Deobfuscate .NET (ConfuserEx, Agile.NET) |
| `asar/` | Electron `asar` CLI | Liệt kê / giải nén / đóng gói `app.asar` |
| `unpackers/` | `unthemidator`, `unlicense`, `Magicmida` (x86/x64), `themida-unmutate` | Unpack & deobfuscate Themida / WinLicense / CodeVirtualizer |

### AI Agent Skill (`skill/`)
- Gồm [`skill/SKILL.md`](skill/SKILL.md), `skill/scripts/deob_js_stringarray.py` và 10 playbook trong `skill/references/` (PE phân lớp, VMProtect P-Code/Z3, protocol web-game, trace differential, license audit, patch verification, vmp-virtualprotect-bypass).
- Mọi đường dẫn trong `skill/` đã token hóa (`{{RT}}`, `{{USERPROFILE}}`) và được kiểm tra tự động không rò rỉ đường dẫn máy cá nhân.

---

## Cài đặt nhanh (Quick Start)

Xem hướng dẫn đầy đủ từng bước trong [SETUP.md](SETUP.md).

```powershell
# 1. Clone repo
git clone https://github.com/thanhprty234/reverse-tools.git D:\reverse-tools
cd D:\reverse-tools

# 2. Tải binary pack + checksum từ GitHub Release (trực tiếp HTTPS hoặc qua gh)
Invoke-WebRequest -Uri "https://github.com/thanhprty234/reverse-tools/releases/download/v2026.12.02/reverse-tools-binaries-2026-12-02.zip" -OutFile ".\reverse-tools-binaries-2026-12-02.zip"
Invoke-WebRequest -Uri "https://github.com/thanhprty234/reverse-tools/releases/download/v2026.12.02/reverse-tools-binaries-2026-12-02.zip.sha256" -OutFile ".\reverse-tools-binaries-2026-12-02.zip.sha256"
# Hoặc dùng GitHub CLI: gh release download v2026.12.02 -R thanhprty234/reverse-tools -p "reverse-tools-binaries-*"

# 3. Cài đặt toàn bộ (giải nén binary + venv-re 84 packages + pyghidra wheels + REA + WSL binwalk + skill + selftest)
powershell -ExecutionPolicy Bypass -File .\pack\install.ps1 -Root "D:\reverse-tools" -BinariesZip .\reverse-tools-binaries-*.zip
```

Cài bản nhẹ (chỉ Python scripts + Skill, không tải binary):
```powershell
uv venv .\venv-re --python 3.12
uv pip install -r .\requirements.txt --python .\venv-re\Scripts\python.exe
.\venv-re\Scripts\python.exe .\pack\sync_skill.py --install-to "$env:USERPROFILE\.agents\skills\reverse-tools" --root "$PWD"
```

---

## Quy trình bảo trì & phát hành

```powershell
# 1. Đồng bộ skill live (%USERPROFILE%\.agents\skills\reverse-tools) vào skill/ của repo
.\venv-re\Scripts\python.exe .\pack\sync_skill.py

# 2. Kiểm tra đồng bộ + selftest + 41 regression tests + đóng gói thử bản Release binary
powershell -ExecutionPolicy Bypass -File .\pack\publish_release.ps1 -Tag v2026.12.02

# 3. Đẩy lên GitHub Release khi sẵn sàng
powershell -ExecutionPolicy Bypass -File .\pack\publish_release.ps1 -Tag v2026.12.02 -Publish
```

---

## Giấy phép & Bên thứ ba

- Mã nguồn, script, tài liệu và AI Agent Skill gốc trong repo phát hành theo **Apache License 2.0** ([`LICENSE`](LICENSE)).
- Các công cụ binary đi kèm trong GitHub Release (`Ghidra`, `Rizin`, `x64dbg` + `ScyllaHide`, `de4dot`, `DIE`, `JADX`, `asar`, `unthemidator`, `unlicense`, `themida-unmutate`, `Magicmida`) tuân theo giấy phép upstream tương ứng — xem chi tiết và liên kết mã nguồn gốc tại [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
