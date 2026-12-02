# reverse-tools — bản đóng gói cho máy khác

Bộ công cụ dịch ngược + skill hướng dẫn cho Codex/Hermes. Installer cần các runtime và quyền cài đặt tương ứng trên máy đích.

## 1. Cài trên máy mới

```powershell
# 1. giải nén bundle (ví dụ vào D:\reverse-tools-drive)
# 2. chạy installer, chọn nơi đặt toolkit
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Root "D:\reverse-tools" -SkillDir "$env:USERPROFILE\.agents\skills\reverse-tools"
```

Installer làm 7 bước: copy tools → tạo venv Python 3.12 + cài deps → cài pyghidra từ wheel
của Ghidra → cài `rea-agents` (npm) và in snippet cấu hình MCP → cài binwalk trong WSL →
cài skill vào Hermes (đã thay đường dẫn thật) → chạy self-test.

Cờ hữu ích: `-SkipBinwalk`, `-SkipRea`, `-SkipSkill`, `-Force`, `-SkillDir "<path>"`.

## 2. Yêu cầu trên máy đích

| Thành phần | Vì sao cần | Cách có |
|---|---|---|
| Windows 10/11 x64 | Toàn bộ binary là PE | — |
| `uv` | tạo venv + cài deps | `winget install astral-sh.uv` |
| JDK 21+ | Ghidra 12.x cần JVM | `winget install Microsoft.OpenJDK.21` |
| Node ^22.23.4 \|\| ^24.22.1 \|\| >=26.12.1 | REA MCP | `winget install OpenJS.NodeJS` (bản ≥24.22.1) |
| WSL2 + Ubuntu | binwalk v2 là POSIX-only | `wsl --install -d Ubuntu` |

Thiếu món nào installer báo đúng món đó, không im lặng.

## 3. Cái gì nằm trong bundle, cái gì không

**Có:** `ghidra/` `rizin/` `x64dbg/` `die/` `jadx/` `de4dot/` `asar/` `VMP-Research/`
`signatures/` `scripts/` `unpackers/` + `skill/` (gồm scripts và references) + `requirements.txt` + `manifest.json`.

**Không (cố ý):**

- `venv-re/` — virtualenv Windows gắn cứng đường dẫn máy cũ, copy sang là hỏng. Installer tạo mới từ `requirements.txt` (86 package pin sẵn).
- `Sandboxie-Plus/` — cần installer để đăng ký driver + service; copy file thô không chạy được. Cài riêng từ sandboxie-plus.com nếu cần.
- `binwalk` — là package Linux; installer `apt-get install` trong WSL.
- `rea-agents` — package npm toàn cục; installer cài và in snippet config.

## 4. Đường dẫn: token `{{RT}}`

Các tài liệu trong `skill/` đã được thay đường dẫn tuyệt đối bằng token:

| Token | Ý nghĩa |
|---|---|
| `{{RT}}` | thư mục toolkit trên máy đích (`-Root`) |
| `{{USERPROFILE}}` | `C:\Users\<user>` trên máy đích |

`install.ps1` thay token bằng đường dẫn thật khi cài skill. Script trong `scripts/` đều
tự suy ra gốc từ `__file__`, nên **không cần sửa gì** kể cả khi đặt toolkit ở ổ khác.

## 5. Cấu hình MCP cho REA

Installer in ra snippet; dán vào `hermes` profile `config.yaml`:

```yaml
mcp_servers:
  rea:
    command: <node.exe>
    args:
      - <npm root -g>/rea-agents/scripts/rea.mjs
      - mcp
    env:
      GHIDRA_INSTALL_DIR: <RT>/ghidra
    enabled: true
```

Thiếu `GHIDRA_INSTALL_DIR` thì provider Ghidra có thể báo unavailable; số capability phụ thuộc phiên bản.
REA chỉ nạp tool ở **session mới**, không phải session đang mở.

## 6. Kiểm tra sau khi cài

```powershell
D:\reverse-tools\venv-re\Scripts\python.exe D:\reverse-tools\scripts\rt_selftest.py
```

In bảng PASS/WARN/FAIL cho từng engine, script, python dep, và các runtime ngoài
(java/node/npm/uv), kèm kiểm tra binwalk qua WSL và pyghidra mở được Ghidra.

## 7. Nếu bundle bị hỏng khi tải

`manifest.json` có sha256 từng file. Kiểm tra:

```powershell
Get-Content manifest.json -Raw | ConvertFrom-Json | ForEach-Object {
  $_.files | ForEach-Object {
    $p = Join-Path $Root $_.path
    if ((Get-FileHash $p -Algorithm SHA256).Hash -ne $_.sha256.ToUpper()) { "MISMATCH $($_.path)" }
  }
}
```

## 8. Hai cái bẫy của Google Drive

**Mark-of-the-Web:** file `.exe`/`.dll` tải từ Drive về sẽ bị Windows gắn cờ "from the internet",
SmartScreen có thể chặn. Gỡ hàng loạt sau khi giải nén:

```powershell
Get-ChildItem -Recurse -File | Unblock-File
```

**Drive quét virus:** zip chứa x64dbg / de4dot / frida rất dễ bị gắn cờ "malware" và bị chặn tải
hoặc chờ quét lâu. Cách xử lý: nén có mật khẩu (`7z a -p<pass> -mhe=on`) — Drive không quét được
nội dung file mã hoá nên không chặn, và bạn vẫn giữ sha256 trong `manifest.json` để kiểm tra.

## 9. Cập nhật về sau

Sửa toolkit trên máy gốc → chạy lại `pack\make_bundle.py` → upload file zip mới.
Máy đích chạy lại `install.ps1 -Force` (giữ nguyên `-Root`; `-Force` tạo lại venv).



## 10. Phạm vi kiểm chứng và tương thích

`make_bundle.py` mặc định lấy skill từ `%USERPROFILE%/.agents/skills/reverse-tools`; dùng
`--skill-dir` để chọn nguồn khác. Installer mặc định cài skill vào `$env:USERPROFILE\.agents\skills\reverse-tools` (truyền `-SkillDir` để ghi đè).
Giữ nguyên dependency `asar/node_modules` trong copy, manifest và zip. Skill resources được
copy và thay token đệ quy, bao gồm scripts và references. Self-test không chứng minh mọi
unpacker hoạt động trên sample thật. Chạy hồi quy bằng `scripts/test_regressions.py` với
`RT_TEST_SCRATCH` trỏ tới thư mục scratch riêng và `RT_SKILL_DIR` trỏ tới skill cần thử.
