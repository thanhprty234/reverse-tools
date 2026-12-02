# Hướng dẫn Setup & Phát hành (`reverse-tools`)

Tài liệu này mô tả đầy đủ 2 luồng:
- **Phần A:** Đóng gói và phát hành repo từ máy nguồn lên GitHub (Code nhẹ trên Git + Binary pack trên GitHub Release).
- **Phần B / C:** Cài đặt lại trên máy Windows mới (bản đầy đủ hoặc bản nhẹ chỉ dùng Python scripts + skill).

---

## Yêu cầu hệ thống (máy cài đặt)

| Thành phần | Mục đích | Lệnh cài nhanh |
|---|---|---|
| Windows 10/11 x64 | Chạy các binary RE (`x64dbg`, `DIE`, `de4dot`, unpackers) | — |
| `git` (+ tùy chọn `gh`) | Clone repo & tải/đăng Release asset | `winget install Git.Git GitHub.cli` |
| `uv` | Tạo `venv-re` Python 3.12 và cài 84 package từ `requirements.txt` | `winget install astral-sh.uv` |
| JDK 21+ | Chạy Ghidra 12.x & JADX | `winget install Microsoft.OpenJDK.21` |
| Node `^22.23.4 \|\| ^24.22.1 \|\| >=26.12.1` | Chạy `asar` và `rea-agents` MCP | `winget install OpenJS.NodeJS` |
| WSL2 + Ubuntu | Chạy `binwalk` v2 qua `scripts/binwalk_win.py` | `wsl --install -d Ubuntu` |

---

## Phần A — Phát hành từ máy nguồn lên GitHub

1. **Đăng nhập GitHub CLI (nếu xuất bản Release):**
   ```powershell
   gh auth login
   ```
2. **Kiểm tra trạng thái repo & chạy test trước khi commit:**
   ```powershell
   cd "<đường dẫn tới reverse-tools>"
   .\venv-re\Scripts\python.exe .\pack\sync_skill.py --check
   .\venv-re\Scripts\python.exe .\scripts\rt_selftest.py --quick
   $env:RT_TEST_SCRATCH = "$env:TEMP\rt_test"
   .\venv-re\Scripts\python.exe -B .\scripts\test_regressions.py -v
   ```
3. **Kiểm tra Git chỉ theo dõi phần nhẹ (< 2 MB) — không dính binary hay `.git` con:**
   ```powershell
   git status
   ```
4. **Commit và tạo/đẩy repo trên GitHub:**
   ```powershell
   git add .
   git commit -m "feat: standardized reverse-tools toolkit and skill"
   gh repo create reverse-tools --public --source=. --remote=origin --push
   ```
5. **Đóng gói và đẩy bộ Binary Engine (~0.85 GB nén) lên GitHub Release:**
   ```powershell
   # Chạy dry-run kiểm tra trước
   powershell -ExecutionPolicy Bypass -File .\pack\publish_release.ps1 -Tag v2026.12.02

   # Đẩy Release lên GitHub
   powershell -ExecutionPolicy Bypass -File .\pack\publish_release.ps1 -Tag v2026.12.02 -Publish
   ```

> **Lưu ý:** mỗi lần bạn sửa skill ở `%USERPROFILE%\.agents\skills\reverse-tools`, chạy lại `python pack\sync_skill.py` để cập nhật `skill/` (đã token hóa đường dẫn `{{RT}}` và `{{USERPROFILE}}`) rồi mới `git commit && git push`.

---

## Phần B — Cài mới đầy đủ trên máy Windows khác

```powershell
# 1. Clone phần code & skill từ GitHub
git clone https://github.com/thanhprty234/reverse-tools.git D:\reverse-tools
cd D:\reverse-tools

# 2. Tải binary pack + checksum từ GitHub Release (không bắt buộc đăng nhập gh)
Invoke-WebRequest -Uri "https://github.com/thanhprty234/reverse-tools/releases/download/v2026.12.02/reverse-tools-binaries-2026-12-02.zip" -OutFile ".\reverse-tools-binaries-2026-12-02.zip"
Invoke-WebRequest -Uri "https://github.com/thanhprty234/reverse-tools/releases/download/v2026.12.02/reverse-tools-binaries-2026-12-02.zip.sha256" -OutFile ".\reverse-tools-binaries-2026-12-02.zip.sha256"
# Hoặc: gh release download --repo thanhprty234/reverse-tools -p "reverse-tools-binaries-*"

# 3. Gỡ Mark-of-the-Web trên file tải từ internet & kiểm tra SHA-256
Unblock-File .\reverse-tools-binaries-*.zip
$expected = (Get-Content .\reverse-tools-binaries-*.zip.sha256).Split()[0].ToUpper()
$actual = (Get-FileHash .\reverse-tools-binaries-*.zip -Algorithm SHA256).Hash
if ($actual -ne $expected) { throw "SHA-256 mismatch!" }

# 4. Chạy installer (tạo venv-re, cài pyghidra wheels, REA, WSL binwalk, skill vào .agents\skills\reverse-tools)
powershell -ExecutionPolicy Bypass -File .\pack\install.ps1 -Root "D:\reverse-tools" -BinariesZip .\reverse-tools-binaries-*.zip
```

Cờ tùy chọn hữu ích của `install.ps1`:
- `-SkipBinwalk`: bỏ qua bước cài `binwalk` trong WSL.
- `-SkipRea`: bỏ qua bước cài global `rea-agents` qua npm.
- `-SkipSkill`: không ghi đè skill vào `-SkillDir`.
- `-SkillDir "<path>"`: cài skill sang thư mục khác ngoài `%USERPROFILE%\.agents\skills\reverse-tools`.
- `-Force`: tạo lại `venv-re` và ghi đè file khi cập nhật đè lên thư mục cũ.

---

## Phần C — Cài nhẹ (chỉ Python scripts + Skill, không tải binary ~0.85 GB)

Dùng khi chỉ cần chạy `triage.py`, `patch_verify.py`, `vm_assist.py` (`pcode-lift`, `varnode-anchor`, `pcode-prove`, `mba-*`), `trace_diff.py`, `cpg_builder.py`, `lib_filter.py`, `binary_prompt_guard.py`, `deob_js_stringarray.py`:

```powershell
git clone https://github.com/thanhprty234/reverse-tools.git D:\reverse-tools
cd D:\reverse-tools
uv venv .\venv-re --python 3.12
uv pip install -r .\requirements.txt --python .\venv-re\Scripts\python.exe
.\venv-re\Scripts\python.exe .\pack\sync_skill.py --install-to "$env:USERPROFILE\.agents\skills\reverse-tools" --root "D:\reverse-tools"
```

---

## Phần D — Cấu hình bổ sung & Khắc phục lỗi

1. **Khôi phục 5 repo nghiên cứu trong `VMP-Research/repos/` (nếu cần):**
   Repo Git chỉ lưu `VMP-Research/inventory.json` (chứa commit hash chuẩn) và báo cáo phân tích trong `VMP-Research/knowledge/`. Nếu cần checkout mã nguồn gốc 5 repo đó, đọc commit trong `VMP-Research/inventory.json` rồi `git clone` từng repo vào `VMP-Research/repos/<name>`.
2. **Sandboxie-Plus:**
   Không đóng gói trong binary zip vì cần driver kernel theo từng máy. Cài riêng từ trang chủ Sandboxie-Plus khi cần chạy dynamic unpack (`unlicense`, `Magicmida`, mẫu lạ).
3. **PyGhidra mismatch:**
   Luôn để `install.ps1` cài `pyghidra` và `jpype1` từ `ghidra\Ghidra\Features\PyGhidra\pypkg\dist\`, không cài trực tiếp từ PyPI (đó là lý do `requirements.txt` loại bỏ `pyghidra`/`jpype1`).
4. **Cập nhật sau này:**
   - Sửa script/skill → `sync_skill.py` → `git commit && git push`.
   - Nâng cấp Ghidra/Rizin/x64dbg/unpackers → chạy `publish_release.ps1 -Tag vYYYY.MM.DD -Publish`.
