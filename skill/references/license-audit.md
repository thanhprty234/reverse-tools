# License & Entitlement Architecture Auditing Playbook (NghienHack AI V3.0)

Khi phân tích cơ chế quản lý bản quyền (License / DRM / Token System), Agent bắt buộc phải lập bản đồ theo **8 thành phần cốt lõi** dưới đây và không được dừng lại ở việc chỉ đọc chuỗi text giao diện.

---

## 1. Bản đồ 8 thành phần kiến trúc bản quyền (8-Component Map)

| # | Thành phần | Trọng tâm kiểm toán nhị phân | Dấu hiệu kỹ thuật cần tìm |
|---|---|---|---|
| **1** | **Serial / Token System** | Cấu trúc chuỗi khóa, thuật toán kiểm tra định dạng và chữ ký số. | Hàm so sánh checksum, modulo 10/11, regex format, hoặc giải mã khóa RSA/ECC. |
| **2** | **HWID Binding** | Thuật toán thu thập định danh phần cứng (CPU, Disk, MAC, SMBIOS, TPM). | Gọi API `GetVolumeInformationA`, `GetAdaptersInfo`, lệnh `CPUID`, truy vấn WMI `Win32_BaseBoard`. |
| **3** | **Activation Flow** | Quy trình kích hoạt (Online vs Offline) và handshake máy chủ. | Gọi API `WinHttpConnect`, `InternetOpenUrl`, chuỗi endpoint `/api/activate`, TLS Pinning. |
| **4** | **Expiration & Clock** | Cơ chế tính hạn dùng và kiểm tra gian lận đồng hồ hệ thống. | Gọi `GetLocalTime`, `GetSystemTime`, `GetTickCount64`, so sánh timestamp UNIX với thời điểm cài đặt. |
| **5** | **Entitlement Engine** | Máy trạng thái bật/tắt tính năng dựa trên cấp độ bản quyền (Tier/Feature Flags). | Cờ bitmask (`0x01` Basic, `0x02` Pro, `0x04` Enterprise) điều khiển các khối tính năng. |
| **6** | **Trust Boundary** | Ranh giới xác thực giữa Client và Server (Xác thực thực sự vs Xác thực hình thức). | Client tự kiểm tra và tự ra quyết định (`Single Point of Failure`) hay Server ký số token ủy quyền? |
| **7** | **License Storage** | Vị trí và phương thức bảo vệ trạng thái kích hoạt cục bộ. | Ghi vào Registry (`HKCU\Software\...`), file `.lic` trong `AppData`, mã hóa bằng `CryptProtectData` (DPAPI). |
| **8** | **Self-Integrity** | Cơ chế tự kiểm tra tính toàn vẹn của file thực thi và bộ nhớ lúc chạy. | Quét mã băm section `.text`, kiểm tra bẫy breakpoint (`0xCC`), kiểm tra cờ PEB `BeingDebugged`. |

---

## 2. 4 Điểm yếu thiết kế phổ biến & Khuyến nghị Gia cố

### 1. Single Point of Entitlement Decision (Điểm quyết định đơn lẻ)
* **Hiện tượng:** Toàn bộ thuật toán kiểm tra khóa phức tạp cuối cùng chỉ trả về `true/false` (1 hoặc 0 trong thanh ghi `EAX`) và rẽ nhánh bằng một lệnh `JZ / JNZ`.
* **Rủi ro:** Dễ dàng bị vô hiệu hóa bằng việc patch 1 byte nhị phân hoặc hook API trả về 1.
* **Khuyến nghị gia cố:** Áp dụng **Phân tán kiểm tra (Distributed State Checks)** — biến trạng thái bản quyền thành một khóa giải mã dữ liệu nghiệp vụ (Decryption Key Derivation). Nếu không có key đúng, code nghiệp vụ vẫn nằm dưới dạng mã hóa và không thể chạy được.

### 2. Client-Side Trust Boundary Violation (Đặt sai ranh giới tin cậy)
* **Hiện tượng:** Thuật toán sinh key hoặc khóa đối xứng (AES/RC4 key) nằm ngay trong binary client.
* **Rủi ro:** Khi dịch ngược mã giả C, toàn bộ bí mật bị lộ diện (Key Generator - Keygen).
* **Khuyến nghị gia cố:** Sử dụng chữ ký số bất đối xứng (`Ed25519` / `RSA-PSS-2048`). Private Key chỉ lưu trên Server; Client chỉ giữ Public Key để xác thực chữ ký của Server.

### 3. Plaintext / Weak Local State Storage (Lưu trữ trạng thái yếu)
* **Hiện tượng:** Ghi cờ `IsActivated = 1` hoặc lưu ngày hết hạn dạng plain text trong Registry/File.
* **Rủi ro:** Người dùng có thể sao chép file cấu hình sang máy khác hoặc sửa Registry để kích hoạt.
* **Khuyến nghị gia cố:** Mã hóa dữ liệu lưu trữ bằng `Windows DPAPI` kết hợp ràng buộc băm phần cứng (HWID) và lưu trong TPM 2.0 nếu có.

### 4. Time-Spoofing Vulnerability (Giả mạo thời gian)
* **Hiện tượng:** Kiểm tra thời hạn dùng thử (Trial 30 ngày) bằng cách so sánh ngày hiện tại lấy từ máy tính cục bộ.
* **Rủi ro:** Chỉ cần chỉnh lùi ngày giờ hệ thống Windows là phần mềm tiếp tục chạy vô hạn.
* **Khuyến nghị gia cố:** Sử dụng bộ đếm thời gian đơn điệu (Monotonic Tick Counter) kết hợp Timestamp ký số từ máy chủ thời gian tin cậy (NTP / Server Sync) và lưu vết thời gian lớn nhất từng ghi nhận (Anti-Rollback Timestamp).
