# vmp-unpacker — tri thức kỹ thuật từ đọc tĩnh toàn bộ checkout

## Phạm vi và mức chứng cứ

- Repo: `D:/VMP-Research/repos/vmp-unpacker`; commit `922fc49eea16d3045d4a4acbe59a055c12a51e02`.
- Git status trước khảo sát không có thay đổi. Đọc đầy đủ mọi file ngoài `.git`, gồm toàn bộ source và header, bằng các đoạn có số dòng; chi tiết và SHA-256 nằm trong `vmp-unpacker-coverage.json`.
- **Chỉ phân tích tĩnh**: không build, không chạy source/binary/target, không thử API, không kiểm chứng PE đầu ra. “Lỗi” dưới đây là phát hiện hoặc giả thuyết từ source, không phải kết quả tái hiện. Không chỉnh checkout.
- Đây là unpacker/dumper và heuristic sửa imports cho PE x64, **không phải bộ devirtualization tổng quát**, không có IR/lifter/semantic equivalence checker. Không cung cấp quy trình vô hiệu hóa bản quyền.
- Không thấy README, LICENSE, build manifest, dependency lock, test hoặc fixture trong inventory ngoài `.git`. Vì vậy chưa xác định quyền tái sử dụng và chưa có bằng chứng build thành công.

## 1. Kiến trúc và luồng dữ liệu

`wmain → Debugger → Pipeline/on_event → PeImage + hook state → OepFinder hoặc snapshot → dumper → mutated scanner → resolver tùy chọn → IatFixer → file` (`main.cpp:22-46,333-393,514-675`). Nhánh passive là đường riêng: mở process/chọn module → đọc header → suspend → dump + liệt kê mutated sites → resume → return; **không đi vào IAT rebuild** (`main.cpp:394-511`).

### Các lớp dữ liệu

- `DebuggeeState`: PID, main TID/handles, base/entry và module list (`debugger.h:5-13`). Module list bao gồm mọi module được enumerate, không chỉ DLL hệ thống (`debugger.cpp:64-93`).
- `PeImage`: runtime base, SizeOfImage/Headers, EP RVA, machine, section views, bản sao headers (`pe.h:5-22`). Không phải PE parser có kiểm tra biên hoàn chỉnh.
- `Pipeline`: trạng thái `WaitInitBp → WaitOep`, mode, deadline, OEP candidate, hook state và **một** slot hook đang tạm tháo (`main.cpp:22-46`).
- `MutatedCall → ApiRef`: địa chỉ site/resolver, dạng encoding, register, API/module/name; `IatFixer` nhóm theo basename module rồi tạo descriptor/ILT/IAT/name data (`iat_mutated.h:7-22`; `iat.h:7-25`; `iat.cpp:281-295,317-437`).

### Máy trạng thái sự kiện

Breakpoint đầu tiên được coi là điểm khởi tạo: sửa PEB/debug registers, cài hooks, refresh modules, đọc image, tùy chọn cài direct-syscall hooks, rồi arm vùng code hoặc đặt deadline (`main.cpp:55-85`). Không xác thực đó thực sự là initial loader breakpoint.

TextGuard thực tế dùng **PAGE_NOACCESS**, không phải PAGE_GUARD. Execute AV trong section đủ điều kiện được coi là OEP; chỉ khôi phục protection của vùng trúng (`oep.cpp:9-46`). Snapshot/key lấy RIP nếu nằm trong executable section, nếu không quét tối đa 512 qword trên stack và lấy giá trị đầu tiên thỏa điều kiện; cuối cùng fallback EP cũ. Cả fallback vẫn đặt `oep_found=true` (`main.cpp:246-293`). Đây là **OEP guess**, không phải nhận diện OEP có chứng minh.

`on_event` xử lý breakpoint hooks, single-step rearm, một số exception chuyển cho target; snapshot còn có fallback thay RIP bằng `[RSP]`, tăng RSP và đặt RAX=0 khi AV lặp (`main.cpp:103-217`). Điều đó thay đổi hành vi chương trình, không phải quan sát thụ động.

## 2. Các invariant cần có nhưng chưa được đảm bảo

1. **Cùng kiến trúc x64**: CONTEXT.Rip/Rsp, IMAGE_NT_HEADERS64, pointer/thunk 8 byte là giả định xuyên suốt; không có nhánh WOW64 (`pe.cpp:26-39`; `iat.cpp:73-77,333-334`; `resolver_runner.cpp:40-57`).
2. **PE hợp lệ và mọi RVA nằm trong buffer**: header/section/directory từ target được dùng làm offset và size gần như trực tiếp (`pe.cpp:13-67,144-169`; `iat.cpp:349-383,443-468`). Đây là điều kiện an toàn bộ nhớ, không chỉ tính đúng đầu ra.
3. **Thread gây event phải là thread được đọc/sửa context**: callback dùng `state().main_thread` thay vì chọn `ev.dwThreadId` (`main.cpp:92,104,178,205`). Điều này chỉ hợp lý nếu mọi event liên quan đều ở main thread; code không bảo đảm.
4. **Mỗi lần restore breakpoint phải có đúng single-step và đúng chủ sở hữu**: chỉ có một `last_off` cho toàn process (`main.cpp:38-40,107-120,195-204`). Nhiều thread hoặc breakpoint lồng có thể phá invariant.
5. **RVA=raw offset** sau dump: code cố tình đổi PointerToRawData và SizeOfRawData theo virtual layout, rồi IAT rebuild index trực tiếp bằng RVA (`pe.cpp:162-169`; `iat.cpp:354-383`). Cần kiểm tra FileAlignment/SectionAlignment/header slack trước khi coi file là PE có thể load.
6. **Địa chỉ API local giống remote** khi cài hook: lấy GetProcAddress trong process của tool rồi ghi cùng VA vào target; không remap theo remote module base (`antidbg.cpp:89-123`). Cần kiểm tra từng môi trường, không được coi ASLR/address layout là bảo đảm giao diện.
7. **Resolved khác named và khác correct**: `resolved_count()` chỉ đếm VA khác 0, trong khi rebuild bỏ ref không có name (`iat.cpp:275-278,319-321`). Không diễn giải log số resolved thành imports chính xác.

## 3. Hồ sơ từng file — tất cả đã đọc đầy đủ

Mỗi mục nêu vai trò, chức năng, data flow, giả định và failure path. Các header không có I/O riêng: lỗi thực thi thuộc implementation liên quan.

### `common.h` (1–63)

**Vai trò/chức năng:** Windows/native type imports; aliases; `log_print`, macros log, `Range::contains/end`, `ModuleInfo` (`common.h:3-21,24-61`). **Luồng:** caller format → stderr, lọc theo global inline log level; ranges/modules là dữ liệu dùng chung. **Giả định:** C++17 cho inline variable; variadic format khớp đối số; phép `base+size` không overflow. **Failure:** không kiểm tra stderr; không tự kiểm tra overflow range. Có `va_list/va_start` nhưng không include trực tiếp `<cstdarg>`; cần kiểm tra compiler/header transitive, chưa phải lỗi build được xác nhận (`common.h:28-41`).

### `debugger.h` (1–46)

**Vai trò/chức năng:** định nghĩa `DebuggeeState`, callback bool/out-status, API launch/attach/event loop/timed callback/break/suspend/resume/detach/module lookup và read/write memory (`debugger.h:5-44`). **Luồng:** private state được trả bằng reference mutable; callback quyết định tiếp tục. **Giả định:** caller sở hữu lifecycle và thứ tự event. **Failure:** không destructor/RAII, không event-thread handle map; bool không mang chi tiết lỗi (`debugger.h:15-41`).

### `debugger.cpp` (1–219)

**Chức năng:** `read_mem/write_mem` đòi đủ byte; `launch`, `attach`, `detach`; `refresh_modules/module_containing`; `break_in`; helper `for_each_thread`, suspend/resume; hai event loops (`debugger.cpp:8-131,133-217`). **Luồng:** Win32 handles → state → callback → ContinueDebugEvent; timed callback chỉ được gọi khi timeout hoặc EXIT_PROCESS (`debugger.cpp:133-175`). **Giả định:** module array 1024 đủ; GetThreadContext thích hợp với trạng thái thread; callback có thể sửa trạng thái trước Continue. **Failure:** launch/attach trả false khi API lỗi; attach đã DebugActiveProcess nhưng OpenProcess lỗi thì không rollback; CREATE_PROCESS event không nhận hThread/hProcess vào state khi attach (`debugger.cpp:40-52,146-151,189-195`). Khi launch, detach chỉ đóng handles vì `attached_` false, không gọi DebugActiveProcessStop (`debugger.cpp:55-62`); outcome debuggee phụ thuộc lifecycle debugger. Module count từ `needed` không clamp vào array (`debugger.cpp:66-78`). Suspend/resume count là số thread được enumerate, không số API thành công (`debugger.cpp:103-130`). Nhiều event handles không có đường đóng rõ ràng. Callback trả false vẫn ContinueDebugEvent trước khi loop return, nên target có thể chạy khi dump bắt đầu (`debugger.cpp:169-174,210-215`).

### `antidbg.h` (1–52)

**Vai trò/chức năng:** `NtHook` lưu VA/byte cũ/installed/name; `HookSet` chứa hooks, target PID, hidden TIDs; API PEB/debug-register patch, cài/service hooks, Toolhelp filtering, freeze global và compatibility NtQip wrappers (`antidbg.h:6-50`). **Luồng:** mutable state nối install với event dispatcher. **Giả định/failure:** không ownership/thread synchronization/uninstall toàn bộ; `ntsip` có khai báo nhưng implementation cố ý không cài (`antidbg.cpp:140`).

### `antidbg.cpp` (1–558)

**Chức năng theo nhóm:**

- `get_peb_addr`, `patch_peb`, `clear_hw_breakpoints`: đọc PBI, sửa cờ/debug heap/OS version và DRx (`antidbg.cpp:16-87`).
- `install_one/install_one_in/install_all`, `register_hidden_tid/install_thread32_hooks`: lấy export local, lưu byte target và đặt breakpoint; thành công tổng thể chỉ cần một hook (`antidbg.cpp:89-160`).
- `synthesize_ret`: đọc stack return, sửa RIP/RSP/RAX; các service `ntqip`, `ntsit`, `ntqsi`, `ntsip`, `ntclose` tổng hợp một số trạng thái native query/set (`antidbg.cpp:162-285`). `service_ntsip` không được nối vào dispatcher thực tế.
- `service_ntterm`, `is_self_kill_code`, `service_ntrex/rtlrex/rtlrst/rtlexit/rtlsilex/ntrhe`: phân loại mã exit/exception, nuốt một số hành vi hoặc suspend để giữ snapshot (`antidbg.cpp:287-391`). Không phải mô phỏng đầy đủ semantics các API.
- `T32IterState`, `t32_cache/build_t32_cache`, `service_t32f/t32n`: cache snapshot theo handle target, trả danh sách thread của target lọc hidden TIDs (`antidbg.cpp:393-468`).
- `service_ods`, `service_any`, compatibility `install_ntqip_hook/service_ntqip_hook`: dispatch theo địa chỉ, synthetic return hoặc restore byte + TF để single-step (`antidbg.cpp:470-555`).

**Luồng:** breakpoint → lấy CONTEXT → phân tích register/stack x64 ABI → ghi output buffer/return context; pass-through khôi phục byte và trông chờ main rearm. **Giả định:** fixed PEB/heap offsets đúng trên target OS; export VA local dùng được ở target; memory/context writes thành công. **Failure:** rất nhiều writes/SetThreadContext không kiểm tra; `patch_peb` vẫn trả true khi một số ghi thất bại (`antidbg.cpp:26-65`). Fake query có thể trả success dù buffer quá nhỏ/ghi thất bại (`antidbg.cpp:210-216,244-253`). Toolhelp `SetLastError` cập nhật thread của **tool**, không TEB LastError của target; caller `dwSize` được đọc nhưng vẫn ghi sizeof(THREADENTRY32), cache không xóa theo close-handle và chỉ liệt kê target thay vì giữ toàn bộ snapshot semantics (`antidbg.cpp:402-465`). Hook exit có thể suspend mà không hoàn tất return; không suy ra đây là OEP thực (`antidbg.cpp:302-305,365-368`).

### `pe.h` (1–40)

**Vai trò/chức năng:** SectionView/PeImage và API đọc image process/file, lookup section, name/packer heuristic, dump, ghi file, normalize raw layout (`pe.h:5-38`). **Luồng:** giữ cả metadata gốc và header bytes; consumer tự giả định virtual layout. **Failure/giả định:** không kiểu riêng cho RVA/VA/raw offset; không biểu diễn validation status hay unreadable pages.

### `pe.cpp` (1–179)

**Chức năng:** helper `rpm`; `read_image_from_process` kiểm DOS/NT signature rồi lấy headers/sections; `read_image_from_file` đọc file và metadata không sections; `section_for_rva`; `name_matches_vmp`; entropy sampler; `is_packer_section`; `dump_full_image`; `patch_section_raw_sizes`; `write_pe_file` (`pe.cpp:7-176`). **Luồng:** remote metadata → PeImage → vector SizeOfImage zero-filled → headers + section reads → RVA-layout file.

**Giả định:** PE64 chuẩn, optional-header size chuẩn (`sect_off=e_lfanew+sizeof(nt)` thay vì SizeOfOptionalHeader); lengths/offsets hợp lệ; vector đủ lớn. **Failure:** file parser dereference trước kiểm tra length; không validate optional magic/machine, e_lfanew, section bounds/overflow, giới hạn allocation; file read không kiểm đầy đủ (`pe.cpp:26-51,70-88,144-156`). `dump_full_image` vẫn true khi section không đọc được; mất distinction giữa zero gốc và zero do lỗi (`pe.cpp:144-159`). Entropy chỉ được log, **không có ngưỡng quyết định**: mọi executable unknown section lớn đủ điều kiện đều bị coi packer (`pe.cpp:124-141`). Prefix safe names có thể bỏ qua section không thực sự an toàn. `read_image_from_file` không clear/populate sections/headers nên không tương đương parser remote (`pe.cpp:70-88`).

### `dumper.h` (1–15)

**Vai trò/chức năng:** `DumpOptions` default fix raw sizes, clear bound imports, OEP=0, DLL=false; API `dump_to_file` nhận process/metadata/output buffer (`dumper.h:6-13`). **Luồng:** options điều khiển mutations trên bản dump. **Giả định/failure:** caller phải biết DLL và OEP có ý nghĩa; không cấu hình phục hồi relocation/TLS/unwind hoặc báo mức đầy đủ dump.

### `dumper.cpp` (1–56)

**Chức năng:** `clear_data_dir`, `dump_to_file`: dump, normalize sections, sửa EP nếu nằm trong image, clear bound-import directory; DLL fix runtime ImageBase/characteristics rồi ghi file (`dumper.cpp:4-53`). **Luồng:** không ghi lại target; sửa vector đầu ra rồi disk. **Giả định:** header trong vector valid; OEP in-image đủ để chấp nhận. **Failure:** out-of-image OEP chỉ warning, không fail; DLL clear RELOCS_STRIPPED không tái tạo relocation table (`dumper.cpp:22-45`). Output success chỉ là stream write success; không PE validation/load test, không bảo đảm addresses đã reloc về preferred base. Không tự giải quyết memory-only state hoặc external allocations.

### `oep.h` (1–28)

**Vai trò/chức năng:** `GuardedRegion` lưu base/size/old protection; `OepFinder::arm/service_av/unguard_all/regions`; helper tên section (`oep.h:7-25`). **Luồng:** protection state → execute AV candidate. **Giả định/failure:** một DWORD protection đại diện toàn vùng; không destructor tự restore; caller phải gọi cleanup.

### `oep.cpp` (1–58)

**Chức năng:** tên VMP wrapper, arm mọi executable section không packer bằng NOACCESS; service chỉ AV kind=8 thuộc regions, restore protection, đánh dấu size=0; unguard_all restore các vùng còn lại (`oep.cpp:5-55`). **Giả định:** execute đầu tiên vào vùng là thời điểm dump hữu ích; reads/writes NOACCESS sẽ để target xử lý. **Failure:** arm có thể không có vùng, main bỏ qua return; restore API không kiểm tra; thread arg không dùng; main không gọi unguard_all, các vùng khác có thể còn NOACCESS (`main.cpp:74-75`; `oep.cpp:31-55`).

### `iat.h` (1–46)

**Vai trò/chức năng:** ApiRef; ScanOptions mặc định single-step 4096, dynamic=true/static=false; IatFixer scan/resolve/rebuild/add_mutated/refs/resolved_count và name resolver (`iat.h:7-44`). **Luồng:** refs vector nối các phase. **Giả định/failure:** bool không thể diễn tả completeness; count không đồng nghĩa có name; không có ordinal union riêng dù name resolver có thể sinh chuỗi `#ordinal`.

### `iat.cpp` (1–477)

**Chức năng và luồng chi tiết:**

1. `is_in_any_module/resolve_api_name`: kiểm address range; map DLL local bằng DONT_RESOLVE_DLL_REFERENCES, so RVA export, cho phép gần export tối đa 64 byte rồi lấy tên hoặc chuỗi ordinal (`iat.cpp:7-57`). Không chứng minh địa chỉ giữa hàm tương đương entry export.
2. `scan_section/scan`: quét từng byte executable section tìm indirect call/jmp RIP-relative; dereference pointer; target trong **bất kỳ** module coi resolved, nếu không để thunk chờ resolve (`iat.cpp:59-118`). `code_ranges` được xây nhưng không dùng để lọc.
3. `execute_thunk`: lưu CONTEXT main thread, đặt RIP/TF, Continue/WaitForDebugEvent, gặp RIP trong module là success; restore context (`iat.cpp:121-163`). Không rollback memory side effects và không có call-frame riêng.
4. `follow_thunk_static`: tối đa 16 hops; nhận một số jump/mov/push/ret encodings rồi dừng khi address thuộc module (`iat.cpp:165-220`). Module list bao gồm chính image nên có thể trả quá sớm trước khi follow in-image stub.
5. `resolve`: cache raw thunk→API, ưu tiên static theo options rồi dynamic, gán module/name; vẫn return true nếu không resolve được ref (`iat.cpp:222-273`). `resolved_count`, `add_mutated`, basename/wide-to-byte helpers nối dữ liệu (`iat.cpp:275-315`).
6. `rebuild`/`IatLayout`: group refs theo DLL basename; tính descriptors/64-bit thunk arrays/name strings; append vùng page-rounded `.vmpu`, tăng section count/SizeOfImage, ghi directory và đổi displacements của sites (`iat.cpp:297-474`). Không dedup APIs; số entries là số refs, không số API duy nhất.

**Giả định/failure:** byte scan không disassemble nên false positives giữa instruction/data; module membership không bảo đảm API export; static pattern đọc b[10..11] khi chỉ bảo đảm got>=6 (`iat.cpp:174-175,193-213`); execute_thunk không chọn thread theo event, không xử lý đầy đủ event/debug hook và không giữ memory transactional (`iat.cpp:137-162`). Rebuild không check slot header cho section mới, RVA bounds, allocation/32-bit overflow hoặc alignment mọi hint/name; không ordinal encoding đúng IMAGE_ORDINAL_FLAG64 (`iat.cpp:349-407`). API tên `#N` bị ghi như name string (`iat.cpp:52-55,402-410`). Wide→char là truncation, không Unicode conversion (`iat.cpp:311-314`). Disp overflow chỉ warning/skip, function vẫn true (`iat.cpp:447-474`).

### `iat_mutated.h` (1–27)

**Vai trò/chức năng:** enum hai dạng mutated, MutatedCall records; `scan`, `emulate_resolver` (`iat_mutated.h:7-26`). **Luồng:** pattern candidate → optional dynamic API result. **Giả định/failure:** record có register/tail nhưng không instruction-length field hoặc validity/confidence; static emulator declaration không đồng nghĩa implementation hoạt động.

### `iat_mutated.cpp` (1–113)

**Chức năng:** `scan` executable sections theo pattern push-register + relative call hoặc call + ret/int3, destination phải trong image và packer-classified section; skip pushed RSP encoding; append candidate (`iat_mutated.cpp:5-95`). `emulate_resolver` là **TODO trả false vô điều kiện**, comment liệt kê ý định chứ không phải emulator đã có (`iat_mutated.cpp:97-110`). **Luồng:** remote byte arrays → relative target → SectionView heuristic → MutatedCall vector. **Giả định/failure:** không instruction boundaries/CFG; read failure bỏ section nhưng trả true; REX handling có lỗi đáng kiểm tra: với prefix, `instr_va=secva+p` trỏ sau prefix trong khi rebuild dựa vào đó và ghi thêm NOP; hậu quả có thể để prefix cũ và ghi lấn byte kế tiếp (`iat_mutated.cpp:21-51`; `iat.cpp:443-459`). Skip `op==0x54` còn bỏ cả R12 khi REX.B bật (`iat_mutated.cpp:23-30`).

### `resolver_runner.h` (1–32)

**Vai trò/chức năng:** ResolverRunner init/resolve_one/resolve_all/cleanup/worker_tid; giữ non-owning Debugger/PeImage pointers, worker handle/TID, scratch code/stack, event flag; private preload/step/park (`resolver_runner.h:8-29`). **Luồng:** thread/scratch lifecycle phục vụ MutatedCall. **Giả định/failure:** pointers sống lâu hơn runner; cleanup gọi tường minh, không destructor; `drained_create_event_` được ghi nhưng không có consumer trong source này.

### `resolver_runner.cpp` (1–305)

**Chức năng:** hidden-thread helper dùng NtCreateThreadEx với fallback CreateRemoteThread; `reg_ptr`; `init` allocate executable loop và stack, tạo suspended worker, drain event; `try_find_preload` quét lùi 32 byte tìm immediate register; `park_worker`; `single_step_until_outside_image`; helper drain; `resolve_one/resolve_all`; `cleanup` terminate worker/free buffers (`resolver_runner.cpp:5-105,108-223,225-303`).

**Luồng:** candidate → context giả lập một phần trên worker tại site → resume → single-step đến RIP ngoài main image → gán resolved_api → caller tìm module/name (`resolver_runner.cpp:243-272`; `main.cpp:597-603`). **Giả định:** register immediate gần site đủ tái tạo resolver input; không cần TLS/caller state đầy đủ; thoát image là API; debug events vẫn đến từ worker hidden. **Failure:** hidden worker và single-step qua debugger là giả định cần kiểm tra về Windows semantics, chưa thử. Quét preload không decode instructions và kiểm opcode imm32 trước biến thể imm64 có thể lấy sai/truncate immediate (`resolver_runner.cpp:121-140`). Một số Get/SetThreadContext/WriteProcessMemory không kiểm tra. Event loop con consume/continue mọi event nhưng không gọi pipeline hooks; exceptions khác worker có thể bị nuốt (`resolver_runner.cpp:157-203,217-222`). Timeout có thể để worker chạy; path hết steps đưa RIP về busy loop nhưng không suspend (`resolver_runner.cpp:163-165,205-214`). Worker recreation đổi TID nhưng danh sách hidden chỉ register một lần ở caller (`resolver_runner.cpp:225-237`; `main.cpp:592-594`). Cleanup TerminateThread không rollback memory/locks/TLS side effects, và free scratch không chứng minh không còn code tham chiếu (`resolver_runner.cpp:286-303`). `park_worker` không được gọi trong file.

### `vmp_unhide.h` (1–42)

**Vai trò/chức năng:** SyscallKind, SyscallHook và ThreadHideBypass install/service/rearm/uninstall/count/owns, SSN extractor (`vmp_unhide.h:6-40`). **Luồng:** hook active/original byte/type nối scan với event context. **Giả định/failure:** không threading ownership/RAII, SSN=0 đồng thời làm sentinel thất bại và numeric value.

### `vmp_unhide.cpp` (1–204)

**Chức năng:** `get_syscall_ssn` lấy immediate đầu tiên sau opcode B8 trong cửa sổ local ntdll; install quét executable packer sections, tìm matching immediate rồi syscall trong cửa sổ 24 byte, đặt breakpoint; `owns`; `service` fake một số query/set native hoặc restore syscall byte+TF; `rearm/uninstall` (`vmp_unhide.cpp:6-76,79-201`). **Luồng:** local SSNs → target patterns → hook → register/buffer edits hoặc single-step. **Giả định:** cùng OS/syscall ABI, local stub không bị hook; pattern theo bytes là instruction thật; runtime syscall number chưa đổi giữa mov và syscall. **Failure:** SSN extractor fail=0 không chặn install; có thể classify số 0 sai (`vmp_unhide.cpp:6-32`). Service fake query chưa validate length/output-result semantics; fake syscall không tái tạo đầy đủ clobbers RCX/R11 (`vmp_unhide.cpp:106-166`). Nhiều writes không check, active flag vẫn đổi khi restore/rearm thất bại (`vmp_unhide.cpp:170-187`). Uninstall tồn tại nhưng main không gọi; breakpoint bytes có thể bị giữ trong dumped packer code vì dump không overlay original hook bytes (`main.cpp:565-575`; `pe.cpp:148-158`).

## 4. Hành vi main và lỗi liên module ưu tiên xác minh

### Ưu tiên cao: lifecycle và thay đổi ngoài ý muốn

- **Cờ tắt anti-debug không thực sự tắt**: parser chỉ set `do_ad=false`; sau đó chỉ log, hook/PEB vẫn chạy không điều kiện ở initial breakpoint; attach còn patch sớm (`main.cpp:55-61,358,514-530`). Đây là mâu thuẫn trực tiếp giữa help và data flow, không phải kết quả chạy.
- **Attach thiếu main_thread**: `attach()` không set thread handle/TID; CREATE_PROCESS processing chỉ base/EP. Mọi path dùng main_thread có thể nhận nullptr (`debugger.cpp:40-52,146-151,189-195`; `main.cpp:104,250`).
- **Passive failure bỏ resume**: sau suspend, dump lỗi return ngay trước resume block (`main.cpp:445-475,496-507`). Không có scope guard, không lưu chính xác thread nào đã suspend thành công; resume enumerate mới có race với thread mới/cũ.
- **Snapshot/key kết thúc target**, kể cả target được attach; không chỉ detach (`main.cpp:669-673`). Đây là side effect cần được thông báo rõ trong mọi đề xuất dùng tool.
- **Không rollback hooks/PEB/protection khi lỗi hoặc hoàn tất**: main không gọi unguard_all/uninstall; anti-debug module không có uninstall-all. Có nguy cơ target treo hoặc breakpoint không còn debugger xử lý sau detach (`main.cpp:553-570,673`; `oep.cpp:49-55`; `vmp_unhide.cpp:193-201`).
- **Giới hạn module array**: cả passive và refresh_modules dùng `needed/sizeof(HMODULE)` mà không clamp 1024 (`main.cpp:401-412`; `debugger.cpp:66-78`).

### Ưu tiên cao: tính đúng của file và imports

- TextGuard callback tiếp tục event trước khi dump, không suspend toàn bộ; đọc image/scan có thể race với target tự sửa memory (`debugger.cpp:210-215`; `main.cpp:562-575`). Snapshot suspend bằng enumeration cũng không atomic.
- `ok` từ run loop được gán nhưng không dùng; chỉ `oep_found` kiểm soát bước tiếp (`main.cpp:546-560`). Snapshot fallback và forced exit có thể đặt found dù image thiếu/chết.
- `dump_full_image` trả true cả khi remote section reads thất bại; pipeline có thể báo Done trên dump thiếu (`pe.cpp:144-159`; `main.cpp:674-675`).
- IAT rewrite lần cuối không kiểm return `write_pe_file`, log thành công vô điều kiện trong block (`main.cpp:662-665`). Output disk có thể vẫn là dump trước rebuild hoặc ghi dở.
- CALL_RET rewrite thay sáu byte bằng indirect **call**, tiêu thụ tail `ret`/`int3`; cần chứng minh stack/control-flow equivalence cho mỗi variant, không suy từ tên (`iat_mutated.cpp:55-83`; `iat.cpp:447-459`).
- Module containment nhận cả image target khiến direct resolution/static follow/dynamic stop có thể coi code nội bộ là API; export-nearness 64 byte lại có thể biến địa chỉ giữa hàm thành tên API không tương đương (`debugger.cpp:79-84`; `iat.cpp:29-40,79-88,147-151,170-171`).
- Dump DLL set ImageBase=runtime và clear stripped flag không tạo relocation; EXE không điều chỉnh base/undo loaded relocations. Chưa có import/TLS/CFG/unwind/relocation/loader validation.

### Ưu tiên vừa: CLI và báo cáo

Parser không validate số âm/NaN/overflow snapshot, numeric PID invalid và mutually exclusive modes; option cuối có thể ghi đè mode. Passive dùng sentinel `snap_ms=0xFFFFFFFF`, có thể bị option sau phá ý nghĩa (`main.cpp:353-393`). `target_module` chỉ dùng passive. CSV lỗi mở ở passive bị bỏ qua; chuỗi module/API không CSV-escape; wide→byte có thể hỏng Unicode (`main.cpp:480-494,614-637`). Help nói passive “bypasses all” chỉ là claim trong string, không được static implementation chứng minh (`main.cpp:320-323`).

## 5. OS/build/dependency và quyền sử dụng

Source phụ thuộc Windows SDK: windows.h, winternl.h, Toolhelp32, PSAPI, Win32 debug/process/thread/memory APIs; secure CRT (`_wfopen_s`, `sprintf_s`, `_wtof/_wtoi`), `wmain`, wide-path streams, C++17 nested namespaces/inline variables. Có pragma link psapi.lib (`debugger.cpp:1-5`); key trigger dùng GetAsyncKeyState nên cần xác định user32 linkage ở project thật (`main.cpp:237`). Không có build project để xác nhận compiler/linker flags hoặc libraries defaults. Không cài dependencies, không biên dịch để “đoán” build.

Native API/PEB/heap offsets và syscall extraction nhạy theo Windows version, architecture, hooks và process integrity. Quyền OpenProcess/DebugActiveProcess/remote-thread có thể bị integrity level, protection hoặc policy chặn; source log API failures không chứng minh môi trường hiện tại hỗ trợ (`debugger.cpp:40-50`; `main.cpp:396-405`; `resolver_runner.cpp:67-91`). Không thấy quyền license trong checkout: public source không đồng nghĩa được copy hoặc phát hành lại.

## 6. Giới hạn tri thức và security side effects

**Các tác động có thể có nếu ai đó chạy repo (không xảy ra trong khảo sát):** launch/debug/attach target; suspend/resume hoặc terminate target; sửa PEB, heap flags, OS version giả, DRx, API code bytes, syscall bytes, page protection, registers/stack/output buffers; allocate RWX remote memory; tạo/ẩn/terminate remote thread; map DLL vào process tool để đọc exports; ghi/truncate output PE/CSV tại đường dẫn chỉ định (`antidbg.cpp:26-160`; `oep.cpp:19-25`; `resolver_runner.cpp:62-105,286-301`; `main.cpp:396,445-475,669-670`; `pe.cpp:172-176`). Không có sandbox, rollback transaction hoặc output-path guard trong source.

Dữ liệu target cần coi là không tin cậy vì parser dùng unchecked offsets/sizes. Bộ đọc dump có thể xử lý dữ liệu nhạy cảm trong memory; output không có phân loại/redaction/permission hardening. Chưa có bằng chứng network exfiltration hay chỉnh service/registry từ các file đã đọc; không suy rộng điều này sang binary hay dependency ngoài checkout.

**Không kết luận:** tương thích mọi phiên bản protector, phục hồi tất cả imports, OEP thật, dump load được, giữ nguyên behavior, chạy an toàn, hay có thể build ngay. Static pattern recognition và API-name proximity không phải chứng minh semantics.

## 7. Các gate nghiên cứu còn thiếu (không thực hiện)

Cần review độc lập PE bounds/alignment/header capacity, event-thread ownership, rollback lifecycle, ABI semantics và ordinal import serialization; cần được cho phép riêng trước bất kỳ build/dynamic experiment nào trong VM dùng một lần, với target do chủ sở hữu cho phép. Các ca cần thiết gồm malformed PE, unreadable section, nhiều module/thread, API thất bại giữa suspend/dump, export ordinal/forwarder, relocated image, REX variants và incomplete resolution. Không đưa ra lệnh vận hành hoặc quy trình bypass. Tài liệu này là knowledge ingestion và danh mục giả thuyết có citation, không phải hướng dẫn khai thác hay bản vá.
