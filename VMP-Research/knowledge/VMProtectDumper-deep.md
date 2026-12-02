# VMProtectDumper — nghiên cứu tĩnh sâu và kiểm toán độ chính xác

## 1. Phạm vi, xuất xứ và mức bằng chứng

- Checkout: `D:/VMP-Research/repos/VMProtectDumper`.
- Commit đã đọc: `4ace1926c0cab30b85e106f8f9037f82f2abe55f`; `git status --short` trống trước khi đọc.
- Đã đọc trọn vẹn mọi tệp văn bản/source ngoài `.git`, theo các đợt có số dòng. Danh mục đối soát nằm trong `VMProtectDumper-coverage.json`. `fully_read` nghĩa là toàn bộ văn bản đã được đưa vào lượt đọc, **không** có nghĩa mọi đường chạy hoặc mọi byte machine-code nhúng đã được chứng minh đúng.
- Không chạy mã repository, build, mẫu PE, installer hoặc công cụ dumper; không dừng process, sửa service, registry hay checkout. Các kết luận dưới đây là quan sát source và suy luận tĩnh, không phải kết quả thử nghiệm runtime.
- Mọi trích dẫn `file:line` bên dưới tương ứng commit trên. Bản này chỉ giải thích kiến trúc và ranh giới độ tin cậy; không cung cấp quy trình vượt DRM/license.

**Kết luận chính:** đây là chương trình WinAPI chủ động chạy/quan sát/sửa process và thu thập dump, cộng với bộ giải mã và emulator concolic giới hạn sau dump. Không phải bộ devirtualizer tổng quát, cũng không phải chứng minh tương đương với CPU/Windows thật. Các nhãn `resolved`, `FORCED`, `DONE`, `OEP captured` và tên report phải được đọc trong ngữ cảnh heuristic. Có lỗi tĩnh nghiêm trọng trong dựng import directory, quản lý biểu thức, tạo truy vấn nhánh và SAT propagation; không nên dùng các nhãn này làm bằng chứng tự động.

## 2. Kiến trúc module và dữ liệu chung

| Module | Trách nhiệm thực tế và điểm nối |
|---|---|
| `VMProtectDumper.c` | Sở hữu cấu hình, lựa chọn mode, launch/attach, hai vòng monitor gần trùng nhau, pipeline `dump_all`, summary và archive (`49–69`, `186–985`). |
| `vmpd.h` | Hợp đồng WinAPI, giới hạn tài nguyên, các struct PE/import/harvest/dropper/archive, globals và prototypes (`24–99`, `101–239`, `242–316`). |
| `pe_parser.c` | Phát hiện kiến trúc/base từ PEB, đọc sections, fingerprint, chọn OEP heuristic, dump sections và image tự ánh xạ (`13–626`). |
| `hooks.c` | LDE riêng cho trampoline, tìm export remote, hook GPA/LoadLibrary x64, code cave và remote-thread patch, poll log, thay đổi PEB (`66–228`, `230–328`, `419–1318`). |
| `iat_rebuild.c` | Catalog exports, parser original imports, ghép imports theo thứ tự, tạo `.vid`, follow thunk, slot scan và patch dump (`19–975`). |
| `monitor.c` | Chuỗi raw, sao chép tệp, chấm dứt công cụ phân tích, harvester và PE-sieve/report (`11–758`). Không phải chỉ monitor thụ động. |
| `dropper.c` | Packer heuristic, baseline filesystem/PID, tìm payload, attach/assess, report (`18–578`). |
| `dll_launcher.c` | Tạo service svchost thực, registry và cleanup (`4–233`). |
| `reports.c` | JSON metadata lấy từ process sống, TLS callback census, serializer JSON đơn giản (`3–169`). |
| `smtengine.h` | CPU/memory/IR/state/context và budget; page allocator zero-fill (`23–51`, `84–228`, `251–286`). |
| `smtdecoder.c` | Decoder x86/x64 viết tay; không dùng Capstone/XED (`14–204`, `225–1160`). |
| `smtengine.c` | Concrete execution + register expressions, query scheduler, stub resolution, handler suspicion, patch kết quả vào dump (`6–2474`). |
| `smtsolver.h`, `smtsolver.c` | DAG bit-vector, evaluator, CNF bit-blaster, SAT kiểu CDCL và SMT-LIB printer nội bộ (`smtsolver.h:15–59`; `smtsolver.c:13–1325`). Không có dependency Z3 trong implementation này. |
| `zip_archive.c` | CRC32, ZipCrypto tùy chọn, ZIP stored writer, một cấp thư mục con (`8–263`). |
| `README.md`, `LICENSE` | Tuyên bố tác giả và điều khoản sử dụng; không phải kết quả kiểm thử. |

### Mô hình dữ liệu cần phân biệt

- `SectionInfo`: tên, RVA, VirtualSize, RawSize, characteristics và **64 byte đầu** fingerprint, cờ changed/was_zeroed (`vmpd.h:42–52`). Đây không phải hash toàn section.
- `ImportEntry`: module/function/địa chỉ remote; `g_imports` thực tế trộn **catalog toàn bộ export đã duyệt** với sự kiện hook (`vmpd.h:101–105`; `pe_parser.c:615–625`; `hooks.c:1231–1235`; `iat_rebuild.c:604–617`). Số exports không đồng nghĩa số imports mà ứng dụng thực sự dùng.
- `IATSlotEntry`: slot RVA và index vào catalog; pointer scan có thể tìm bất kỳ dữ liệu trùng địa chỉ export (`vmpd.h:107–110`; `iat_rebuild.c:934–968`).
- `OrigImport`: DLL/function/hint đọc từ file gốc; `VidFixEntry`: các thay thế live theo original cursor; `ResolvedIATEntry`: slot/thunk/final/index/tên từ đường follow-thunk (`vmpd.h:180–207`). Các collection này không phải cùng một nguồn chân lý.
- `RegionSnapshot`/`HarvestState`: metadata + fingerprint hiện tại/trước/all_seen/timeline/PE-sieve (`vmpd.h:112–151`). Không lưu nội dung đầy đủ của từng phiên bản region.
- `SmtContext`: dump, base/size/machine, original EP, catalog/slot và fixes; `SmtState`: concrete registers/XMM/flags, sparse memory, DAG, path và budgets (`smtengine.h:156–228`). Không có symbolic-memory array hay Windows loader model đầy đủ.

## 3. Call graph thực tế và thứ tự có ý nghĩa

### 3.1 Điều phối cấp chương trình

`main` → parse options/validate target/build output directory → xác định DLL qua đuôi tên → **`kill_monitor_processes` vô điều kiện sau validation** → một trong các nhánh sau (`VMProtectDumper.c:226–318`):

1. Service-DLL: `launch_service_dll` → `read_pe_sections` → `capture_oep` với thread NULL → `dump_all` → `capture_dropped_files` ở target dir và CWD → `cleanup_temp_service` (`327–358`). Không có vòng monitor chuẩn hoặc khởi tạo harvester/PE-sieve như direct mode.
2. Targeted/dropper: `wait_for_named_process` hoặc `dropper_mode` → `attach_and_assess` → nếu đã decrypted thì dump ngay; nếu cần quan sát thì vào vòng attached monitor (`368–643`).
3. Direct: `CreateProcessA(CREATE_SUSPENDED)` → tìm base từ context/fallback → `read_pe_sections` → tùy chọn sửa PEB/hook → resume → nếu DLL tìm module theo path/name → khởi tạo harvest → vòng direct monitor (`647–947`).
4. Sau các nhánh: `write_repair_summary` → `create_output_zip` → banner DONE → return 0 (`952–985`). Không có aggregation mã lỗi từ tất cả thành phần dump.

Ưu tiên mode: service DLL được xử lý bên ngoài cây EXE; trong cây còn lại wait-for EXE thắng direct/DLL, direct/DLL thắng force-dropper, sau đó packer heuristic (`327`, `368`, `410`, `413`, `432`). Không nên suy từ bảng README rằng mọi mode đều đi qua cùng lifecycle.

### 3.2 Pipeline dump, đúng thứ tự source

`dump_all` (`VMProtectDumper.c:49–69`):

```text
for sections -> dump_section
 dump_full_image
 reconstruct_iat
 rebuild_imports_vid
   -> read_original_imports (nếu chưa có)
   -> reconstruct_iat (lặp catalog lần nữa)
   -> vid_resolve_via_catalog / live memory writes
   -> vid_build_fresh_import_dir
 resolve_iat_thunks -> follow_thunk_chain
 patch_dumped_iat
 scan_iat_slots
 scan_for_iat_entries -> rewrite_resolved_imports_report
 write_dump_metadata
 smt_run -> smt_engine_run -> smt_run_stub / smt_exec_step
 scan_process_strings
 dump_dynamic_regions (nếu harvest)
```

Hệ quả:
- Full dump được chụp **trước** những write live của VID; không tự động là snapshot của trạng thái sau sửa. Một số sửa dump được thực hiện qua các bước riêng (`49–63`; `iat_rebuild.c:270–288`, `869–905`).
- Catalog có thể bị thêm trùng do `reconstruct_iat` được gọi trực tiếp rồi lại trong VID, không reset/dedupe (`VMProtectDumper.c:56–57`; `iat_rebuild.c:183`, `604–605`). `log_import` vẫn increment count khi đã vượt cap (`pe_parser.c:617–618`); `scan_iat_slots` lại bỏ hẳn nếu count > MAX_IMPORTS (`iat_rebuild.c:917–918`).
- Metadata JSON được ghi **trước** SMT patch. Summary ghi cuối, nên hai report có thể phản ánh hai thời điểm khác nhau (`VMProtectDumper.c:62–63`, `952`; `smtengine.c:2411–2444`).
- PE-sieve được gọi ở caller sau `dump_all`, không nằm trong hàm đó (`VMProtectDumper.c:565–566`, `877–878`).

### 3.3 Đường sâu của engine và solver

`smt_run` → kiểm tra dump/tạo catalog và queue slots/đọc EP của input gốc → `smt_engine_run` (`smtengine.c:2291–2407`). Engine load image → dựng TEB/PEB giả → tìm hook addresses → mở trace/SMT2/JSON → mỗi slot: ngoài image thì already_real; trong image thì thử tên import hoặc emulate stub → EP trace → summary/fixes → final solve (`2008–2288`).

`smt_run_stub` → reset CPU/DAG/path → zero concrete GPR và gán 16 symbolic register variables → sentinel stack → lặp `smt_exec_step` → catalog lookup ở RIP hoặc RAX (`1896–1973`).

`smt_exec_step` → `smt_decode` → concrete semantics + một phần symbolic semantics → JCC gọi `smt_jcc_symbolic` → `smt_branch_note` → `smt_query_run` → `smt_solve` (`867–1715`, `207–398`).

`smt_solve`: nếu assertions không có biến thì `smt_eval_rec`; nếu có biến: `blast` → mạch Boolean/CNF → init assignments/watchlists → `sat_search` → `sat_propagate` / `sat_decide`; xung đột thì `sat_analyze` / `sat_backtrack` / learned clauses và restart → SAT model được kiểm lại bằng evaluator (`smtsolver.c:1099–1255`, `1063–1097`). Không có proof certificate cho UNSAT, không có timeout/conflict cap trong search.

## 4. PE, OEP và import: mô hình và giới hạn

### 4.1 PE và dump

`read_pe_sections` đọc tối đa 4096 byte header, có kiểm section table trong buffer và cap 32 sections; machine lạ vẫn đi theo nhánh không-x64, không phải từ chối mọi ISA khác (`pe_parser.c:115–154`). Một số kiểm dùng `sizeof(hdr)` thay vì số byte thực đọc, nên short-read >=256 không bảo đảm toàn header/section table đã initialized (`120–140`). Phép cộng DWORD với `e_lfanew` chưa kiểm overflow cũng không phải parser hardened cho input độc hại.

`dump_section` cap 32 MiB; `dump_full_image` cap 128 MiB. Buffer zero-fill, nhiều `ReadProcessMemory` không kiểm thành công/số byte: khoảng trống hoặc process đã chết dễ bị trình bày thành byte 0, không có bitmap phân biệt unreadable với zero thật (`pe_parser.c:447–469`, `502–521`). `dump_full_image` còn in thành công ngay cả nếu fopen thất bại (`607–611`).

Dump là layout RVA≈file offset: raw size←VirtualSize, raw pointer←RVA, ImageBase←base thực, FileAlignment←SectionAlignment, có thể đổi EP, zero checksum, bỏ dynamic-base; nếu không thấy section tên `.reloc` thì bỏ relocation directory (`pe_parser.c:523–604`). Không tái tạo file gốc byte-for-byte, không chứng minh TLS/resources/unwind/load-config/relocations còn hợp lệ, không chứng minh có thể reload. Quyết định relocation dựa tên section, không chỉ directory semantics (`577–595`).

### 4.2 OEP

`capture_oep` ưu tiên CRT pattern hơn thread IP; CRT scan chỉ vào section ban đầu raw_size=0, đã changed, executable và tối đa 256 KiB (`pe_parser.c:247–256`, `350–425`). Pattern có thể chỉ là prologue/call+jmp thông thường. Thread IP chỉ kiểm nằm trong image, không chứng minh là entry của logic gốc. `oep_captured=true` là “chọn được candidate”, không phải đã xác nhận true OEP. Chỉ suspend thread được giữ handle; các thread khác có thể tiếp tục sửa memory (`VMProtectDumper.c:550–558`, `862–870`).

### 4.3 Original-import/VID

Parser file gốc lấy `off = imp_rva`, DLL name và thunks trực tiếp làm file offsets, không có RVA→raw mapping (`iat_rebuild.c:56–80`, `104–107`). Chỉ phù hợp tình cờ với file self-mapped; PE file layout thông thường có thể trả sai imports hoặc không có imports. Các string bound kiểm sơ bộ không bảo đảm đủ độ dài cho toàn strncpy, đặc biệt tên function gần EOF (`93–107`).

VID chọn original import theo **cursor toàn cục**, không kiểm tương đương descriptor/slot/name; slot đọc từ OFT nếu có, không nhất thiết FirstThunk (`iat_rebuild.c:241–268`). `DWORD slot_addr = base + ...` làm mất phần cao của VA x64 (`245`). Nó sửa live process bằng `VirtualProtectEx`/`WriteProcessMemory`, nên “read-based” không có nghĩa read-only (`270–288`).

**Lỗi directory quan trọng:** `vid_build_fresh_import_dir` ghi `pe + dd_base + 0` và `+4`, tức **DataDirectory[0] Export**, không phải Import [1]; log lại nói DD1 (`iat_rebuild.c:348`, `473–474`, `492–495`). Nếu đi tới nhánh này có nguy cơ phá export directory và không trỏ import directory mới. Đây là kết luận đối chiếu offset source, chưa build/test.

**Lỗi bố trí blob tiềm tàng:** tính `int_arrays` cộng mỗi tên function `strlen+1`, nhưng ghi IMAGE_IMPORT_BY_NAME thực tế `strlen+3` mỗi entry. Khoảng dự phòng tên DLL có thể che một phần, nhưng không bảo đảm tránh chồng name region và INT khi nhiều imports (`iat_rebuild.c:407–417`, `435–452`). Không thể khẳng định mọi input đều hỏng; layout không có invariant tách vùng đủ mạnh.

`.vid` chỉ được dựng từ VID fixes, không từ tất cả exports/slots hay SMT fixes; FirstThunk mới chứa VA live và được đặt ở vùng mới, chưa có rewrite toàn bộ code references tới FirstThunk cũ (`iat_rebuild.c:366–381`, `423–462`). Ordinal flag tính rồi bỏ, ordinal string có thể thành tên `#N` thay vì ordinal thunk (`439–440`, `437`). Không phải import rebuild tổng quát.

### 4.4 Catalog/thunk/slot

Catalog lấy named exports của module khác image, bỏ forwarders, không duyệt ordinal-only exports; chỉ kiểm đầu các arrays trong export block, không kiểm toàn chiều dài arrays/string trước truy cập (`iat_rebuild.c:545–607`). Module snapshot và địa chỉ remote phụ thuộc phiên chạy, không portable qua ASLR/process khác.

Follow thunk tối đa 16 hops, nhận một số jump/push-ret pattern, FF25 diễn giải theo `_WIN64` build thay vì machine target (`iat_rebuild.c:693–751`). x64 build theo WOW64 có thể diễn giải FF25 sai. `resolve_iat_thunks` chỉ xem directory IAT[12], tối đa 512 slots; bỏ final vẫn trong image hoặc zero (`770–785`, `829–830`). Các stub nội bộ chưa resolve thường bị bỏ trước khi điền `g_resolved_iat`; vì vậy queue “unresolved live-phase” sau đó không thể đại diện mọi slot thất bại (`smtengine.c:2328–2366`).

Slot scan quét tối đa 4 MiB/section, bước bằng pointer width, so trùng địa chỉ export, không xác minh instruction references hay import descriptor; có false positive và bỏ unaligned pointers (`iat_rebuild.c:934–968`). `patch_dumped_iat` ghi theo RVA=file offset, tăng patched mà không kiểm fwrite thành công (`895–904`).

## 5. Monitor, dropper và side effects

### 5.1 Quyết định dump là heuristic thời gian

Vòng monitor có hai bản tương tự cho attached và direct (`VMProtectDumper.c:512–640`, `824–944`). Chu kỳ sleep 50 ms; section trigger từ khác biệt 64 byte đầu, cờ changed sticky; bỏ qua mọi thay đổi sau lần đầu (`pe_parser.c:209–238`). Sau lần change đầu đợi 3 giây rồi suspend/resume 500 ms/re-suspend. Thông báo “VMProtect init complete” là giả định thời gian, không tín hiệu từ target (`VMProtectDumper.c:545–565`, `857–877`).

Harvester snapshot mỗi 10 ticks, behavioral mỗi 40 ticks, trigger khi >=3 region mới hoặc behavioral + có region; nếu đã thấy section change thì harvest trigger không vượt lên trước (`VMProtectDumper.c:531–543`, `584`; `vmpd.h:25`, `36–39`). Wall time thực tế còn gồm công việc scan, không phải timer chính xác 50 ms.

Process exit và timeout vẫn gọi dump, có thể sau khi không còn đọc được memory (`VMProtectDumper.c:608–636`, `912–940`). Không được hiểu “dump produced” là nội dung đầy đủ. `ec` chưa initialized nếu GetExitCodeProcess thất bại nhưng vẫn dùng trong exit log (`527–529`, `609`; `839–841`, `913`).

### 5.2 Harvester không giữ được dữ liệu đã giải phóng

Snapshot lọc MEM_COMMIT + **Protect** executable, loại image/module/cave, giữ tối đa 256 entries; all_seen tối đa 512, nhưng chỉ lưu metadata/fingerprint, không copy payload (`monitor.c:338–426`). Nếu module snapshot fail thì `is_module_region` trả 0, làm module có thể bị coi là vùng động (`314–335`).

“All seen” chỉ so với snapshot trước khi append, nên region biến mất rồi xuất hiện lại có thể được đếm trùng, không phải union unique toàn lịch sử (`monitor.c:391–413`). `dump_dynamic_regions` chỉ đọc memory tại thời điểm cuối, không khôi phục bytes đã free, dù README nói bắt cả transient shellcode (`monitor.c:488–525`; `README.md:406–408`). Việc đặt dumped=1 ngay cả khi không có dữ liệu có thể chặn lần thử tiếp ở current list (`monitor.c:514–540`). Metadata kích thước cũ cũng không tự theo dõi resize/reuse.

Behavioral trigger đếm file có creation time trong khoảng 30 giây ở các thư mục chung, không baseline process-specific, không attribution target, rồi latch true (`monitor.c:665–701`). File unrelated cũng gây trigger. Raw string scan cap 4 MiB mỗi region, reset tại chunk boundary và chỉ ASCII/UTF16LE ASCII subset; không phân loại BTC/onion/IOC như README (`monitor.c:37–98`; `README.md:46`, `66`).

### 5.3 Dropper và identity

Packer detection dùng tên `.vmp`/ratio raw-virtual/zeroed sections/overlay+no imports; không chứng minh VMProtect hay version (`dropper.c:56–117`). “Already decrypted” dựa mật độ/entropy của 64 byte ở >=2 sections, không kiểm semantics hay executable flag (`359–402`). `get_main_thread_handle` trả thread đầu có thể open, không chứng minh đó là main thread (`340–356`).

Filesystem baseline chỉ root, discovery lại đi thêm một cấp thư mục: PE có sẵn trong subdir cũng bị báo là mới (`dropper.c:160–188`, `224–253`). PID baseline giới hạn 1024, results giới hạn 64; không kiểm parent-child lineage (`261–297`, `527–548`). Named mode chọn process theo basename có thể đã tồn tại, không giới hạn newly spawned/descendant (`405–436`). Kết hợp với TerminateProcess trong main có thể chạm nhầm ứng dụng không liên quan.

Trường hợp attach assessment lỗi: main gán handle NULL, không đóng handles cũ trước fallback (`VMProtectDumper.c:400–403`, `426–429`, `450–453`). Dropper timeout đóng handle mà không terminate dropper; fallback direct có thể chạy input lần hai (`dropper.c:558–560`; `VMProtectDumper.c:454–455`, `663–664`). EXE direct và targeted command line không quote đường dẫn, application name NULL, có rủi ro phân giải sai path có space (`VMProtectDumper.c:371–378`, `647–664`).

### 5.4 Rủi ro host phải biết trước mọi thử nghiệm

**Nghiêm trọng: kill công cụ phân tích không được gate bởi `--no-antidebug` hay `--no-hooks`.** `main:318` luôn gọi `kill_monitor_processes(kill_vmtools)`; `monitor.c:172–220` enumerate theo tên rồi TerminateProcess. Flag kill_vmtools chỉ điều khiển phần VMware/VBox và service stop (`222–269`). Có thể mất dữ liệu chưa save, mất giám sát và network capture. Không thực hiện hành vi đó trong nghiên cứu này.

`hooks.c` có remote allocation RWX, entry patch, IAT write và remote thread thực; không phải emulator thuần (`653–655`, `795–826`, `942–952`, `1054–1071`). WOW64 và Wine bỏ inline hook (`595–614`); nhưng không vì thế mà toàn bộ chương trình read-only. Trampoline có LDE tự viết và INT32 displacement, không chứng minh relocation mọi instruction/range (`419–536`). Hook initial IAT scan gọi trước g_hook_cave được publish nên trả 0 trong lần gọi đó; vòng monitor sẽ thử lại (`823–836`, `842–844`). Hook self-check đọc 48 byte nhưng lấy displacement tại offset 53 của buffer chưa initialized phần đó (`758–767`). Ring/cache không phải trace đầy đủ: bounded 8192, cached module list một lần, reset counter có race với writers (`1099–1250`).

PEB WOW64 anti-debug branch lấy DWORD đầu ở địa chỉ PEB rồi coi là pointer PEB khác, trong khi architecture detector dùng địa chỉ wow64_peb trực tiếp; sự bất nhất này cần kiểm tra ở VM mới, không coi log “patched” là xác nhận write đúng (`hooks.c:1268–1279`; `pe_parser.c:27–38`).

Service mode dùng tên cố định VmpDumpTempSvc, có thể stop/delete service cùng tên đã có trước khi tạo, sửa HKLM và chạy DLL dưới service host (`dll_launcher.c:21–90`). Fallback chọn module non-system đầu tiên có thể sai DLL (`161–180`), và hProc vẫn có thể return dù out_dll_base chưa tìm được (`188–201`). Cleanup không transactional; RegDeleteKey không recursive, crash/permission failure có thể để lại trạng thái (`204–232`). Không có rollback đáng tin cậy cho mọi nhánh.

`capture_dropped_files` copy mọi file phù hợp extension tại target dir và CWD, không dùng baseline, có overwrite FALSE của CopyFile (cho phép đè), không bảo đảm file thực sự do sample thả (`monitor.c:116–165`). Archive có thể chứa input PE và tệp unrelated/nhạy cảm. Raw memory strings cũng có nguy cơ lộ dữ liệu.

## 6. Decoder/emulator: ranh giới correctness

### 6.1 Decoder không phải decoder CPU đầy đủ

- Fetch thiếu page sẽ tự tạo page toàn zero rồi trả success, không raise memory fault hoặc enforce execute permission (`smtdecoder.c:4–10`; `smtengine.h:272–286`). Decode rác trên địa chỉ unmapped có thể chạy tới budget cap thay vì báo lỗi địa chỉ.
- Prefix 0x67 được nhận nhưng `asize16` bỏ qua; nhiều đường gọi ModRM truyền 0; x64 branch bỏ asize64 (`smtdecoder.c:111`, `238–246`, `286–287`). Không đầy đủ address-size override/16-bit addressing.
- SIB base=5 mod=0 bị đánh `riprel=1` ở x64, rồi engine hiệu dụng lấy RIP+len+disp, bỏ index cho riprel; không đúng dạng no-base SIB tổng quát (`smtdecoder.c:43–64`; `smtengine.c:1723–1727`). 32-bit mod=0 rm=5 đọc disp nhưng giữ base=5, có thể cộng EBP sai (`smtdecoder.c:158–170`).
- `SmtOperand` memset zero khiến absent base/index mặc định không phải sentinel FF; một số đường không set index FF hoặc scale hợp lệ. Địa chỉ hiệu dụng phải được kiểm theo từng dạng, không tin rằng mọi ModRM đã đúng (`smtdecoder.c:228`, `37–40`, `82–109`; `smtengine.c:1726–1728`).
- Segment prefix chỉ được ghi biến local trong decoder, không thấy truyền `seg` vào operand trước return; FS/GS support trong engine vì thế không đủ bảo đảm hoạt động thực tế (`smtdecoder.c:238`, `250–251`; `smtengine.c:1729–1732`).
- High-byte registers AH/CH/DH/BH chưa biểu diễn đầy đủ; high8_reg reset 0, immediate byte MOV dùng index trực tiếp và bỏ REX extension (`smtdecoder.c:21–34`, `861–873`). Engine đa số write/read high8=0 (`smtengine.c:917–939`).
- Không mọi đường đọc immediate/ModRM đều kiểm đủ 15-byte buffer, nhất là nhiều prefix + immediate; có nguy cơ đọc ngoài buffer (`smtdecoder.c:584–594`, `884–887`, `1025–1028`).
- CMC/CLC/STC/CLD/STD sửa **CPU trong decoder**, không chỉ trong execute (`smtdecoder.c:1053–1080`). Các caller decode để in handler cũng có thể làm biến đổi state (`smtengine.c:1984–1992`).
- Unsupported syscall/UD2/CPUID và nhiều opcode abort, SSE chỉ MOV/XOR subset; không mô hình toàn ISA/AVX/x87/OS exceptions (`smtdecoder.c:354–357`, `364–419`, `543–545`, `1156–1159`).

### 6.2 Concrete semantics có sai lệch xác định từ source

| Bằng chứng | Hệ quả |
|---|---|
| `smtengine.c:1139`, `1232` dùng `if(ins.rel)` | Relative displacement bằng zero bị coi như indirect và đọc operand không tồn tại. |
| `smtengine.c:1626–1634` | LOOP/JRCXZ taken dùng RIP+rel, thiếu instruction length, khác các branch khác. |
| `smtengine.c:1333–1338` | NOT gọi flags_logic dù NOT x86 không thay flags. |
| `smtengine.c:1291–1295` | SAR kích thước nhỏ cast unsigned narrow value sang int64 mà chưa sign-extend theo operand width; CF tính sai vị trí bit so với shift-out cuối. |
| `smtengine.c:1299–1314` | Rotate thay Z/S/P dù x86 rotate không thay; count modulo width có thể về zero sau kiểm zero ban đầu, dẫn tới shift bằng 64 trên qword. |
| `smtengine.c:1360–1405`; `smtdecoder.c:502–515`, `1104–1108` | MUL/IMUL1/IMUL2 bị gộp trong một semantics thiên implicit RAX, không dùng đầy đủ src của IMUL2; high-half qword không có 128-bit product; shift `full >> bits8` khi bits8=64 là undefined C. |
| `smtengine.c:1440–1459` | DIV32 ở mode64 ghép quotient và remainder vào RAX thay vì EAX/EDX riêng; signed divisor không sign-extend theo 32 bit. |
| `smtengine.c:1461–1475` | DIV64 abort có chủ ý; các dạng 8/16-bit không có xử lý ở block này nhưng vẫn advance RIP. |
| `smtengine.c:1575–1615` | STOS cũng increment RSI; REP bị cắt count 1Mi nhưng vẫn advance instruction khi còn count, thay vì hoàn tất semantics. |
| `smtengine.c:1230–1244` đối chiếu `683–735` | CALL tới API hook được xử lý trước push return address; hook lại lấy retaddr từ stack và pop. Sai calling-frame khi gọi trực tiếp API. LoadLibraryW cùng đọc C-string, x86 stack argument cleanup không được mô hình đầy đủ. |
| `smtengine.c:1747–1755` | TEB/PEB synthetic chỉ vài offsets, không phải loader/TEB Windows thật; không dùng snapshot context thread thật. |

Những điểm trên là ranh giới semantics tĩnh, không phải khai thác runtime hay kết quả test CPU đối chiếu.

### 6.3 Symbolic semantics yếu hơn concrete semantics

Memory hoàn toàn concrete byte pages: load tạo constant, store không giữ expression (`smtengine.c:400–426`, `940–948`). LEA, MOVSX/ZX/SXD dùng giá trị concrete để tạo expression, mất dependency input (`956–993`). ADC/SBB symbolic được coi là ADD/SUB không carry trong expression (`1039–1048`). Nhiều lệnh thay concrete registers mà không invalidate/update symbolic registers (SETCC, bit ops, CDQ/CWDE, string ops, RDTSC: `1258–1262`, `1480–1522`, `1550–1571`, `1575–1615`, `1703–1707`). Flags concrete đổi nhưng cached cmp_a/cmp_b không invalidated sau mọi arithmetic, nên JCC symbolic có thể tham chiếu CMP/TEST cũ (`1018–1034`, `207–240`).

**Lỗi simplify shift zero:** SHL/SHR nếu toán hạng đếm bằng 0 trả constant 0 thay vì trả operand (`smtengine.c:135–141`). Execute có early return count0 ở một đường nên chưa chứng minh mọi input đi qua lỗi này, nhưng helper không đúng algebra.

**Concat không nhất quán:** solver định nghĩa `smt_concat(hi,lo)` (`smtsolver.c:82–85`, `204–206`, `704–711`); constant simplifier lại tính `(dv << width(b)) | low(cv)` và các register-write callers truyền theo convention low-first (`smtengine.c:190–196`, `482–500`). Constant và symbolic cases vì vậy có thể khác nghĩa. Các partial writes ở mode64 còn tạo expression width 32, không giữ upper 32 đúng (`487–500`). Nếu một operand expression=-1, `smt_build` thay bằng zero thay vì unknown/concrete value có thể đưa thông tin sai vào mô hình (`77–80`).

Register initial concrete thường zero, symbolic là biến tự do; stack pointer sau đó concrete set nhưng expression vẫn variable. Đây không phải symbolic replay của context runtime thật (`smtengine.c:1736–1744`, `1913–1925`). Fast mode vì loop/node cap ngừng tạo dependency, nhưng ra khỏi fast mode không tái đồng bộ mọi expression (`904–911`, `1075–1077`, `1325–1327`).

### 6.4 Truy vấn nhánh hiện tại không chứng minh branch forced

**Lỗi quyết định:** `smt_branch_note` push điều kiện nhánh vừa chọn vào path trước, rồi divergent query thêm phủ định chính điều kiện đó (`smtengine.c:297–316`). Với path chưa cap và hai constraint còn trong window, truy vấn là `P ∧ c ∧ ¬c` hoặc `P ∧ ¬c ∧ c`: UNSAT do cách dựng query, không chứng minh nhánh đối nghịch của prefix là bất khả thi. Vì vậy `q_forced` và log FORCED không đáng tin.

Chỉ lấy 128 path constraints cuối, path buffer cap 4096 không báo tràn và ngừng append (`smtengine.c:243–245`, `279–294`). `do_feas` mỗi 64 branches là bội của do_query mỗi 8: luôn rơi vào nhánh divergent, else feasibility thực tế không được scheduler chọn (`306–308`, `313`, `338`). Query cap 96 là toàn engine, không reset mỗi stub (`2019`, `1904–1912`). Không fork state hoặc thử lại execution theo SAT model: tìm divergent model chỉ log, không có symbolic path exploration đầy đủ (`317–325`).

EP trace reset CPU nhưng không reset instr_count, loop/indirect/path/DAG/cmp/reg_var như `smt_run_stub`; dễ kế thừa counters/constraints/memory của stub trước (`smtengine.c:2219–2240` so `1899–1925`). Memory cũng không restore pristine dump giữa stub runs (`1896–1927`, `2084–2162`); writes có thể gây phụ thuộc thứ tự slot. Final solve còn phụ thuộc smt2 file đang mở, nên I/O availability có thể gate cả computation (`362–369`).

## 7. SAT/bit-vector nội bộ: có kiểm model nhưng chưa đủ soundness

### 7.1 Thành phần thực sự tồn tại

DAG nodes có opcode,width,a,b,val,var_id; const mask, arithmetic modular, extract/concat/extensions, comparisons, logicals, ITE (`smtsolver.h:15–37`; `smtsolver.c:44–115`, `140–248`). CNF literals `v*2` và negate XOR1; variable0 unit true làm literal0=true,1=false (`392–395`, `1117–1121`). Có ripple-carry adder, truncated multiplication và barrel-shift mux (`425–554`). SAT có two-watched literals, trail/levels/reasons, activity heap, phase saving, conflict analysis, learned clauses và growing restarts (`754–1097`). Không nên rút gọn thành “chỉ giả lập SAT” — các thuật toán thực sự được viết, nhưng cần correctness audit.

### 7.2 Lỗi/rủi ro ưu tiên cao

1. **Bit-width mismatch trong shift blaster: OOB.** `blast_shift` dùng width của kết quả/data operand để đọc Bv[k] đến w-1, không width count operand (`smtsolver.c:499–543`). Engine tạo count constant width8 cho shift operand 32/64-bit (`smtengine.c:1316–1320`). Khi symbolic data đi qua blaster, Bv chỉ có 8 slots nhưng loop đọc tới 31/63: truy cập ngoài heap allocation, có thể crash hoặc tạo CNF không xác định. `smt_bin` không kiểm widths (`smtsolver.c:55–67`), nên không có guard ngăn.
2. **Propagation có thể enqueue khi chưa unit.** Sau khi tìm literal thay watcher, nếu c[0] false và c[1] unknown thì enqueue c[1] ngay (`smtsolver.c:921–937`). Các literal từ c[2...] vẫn có thể unknown/true, nên clause chưa nhất thiết unit. Ngoài ra sau swap ở 935, watcher vừa đăng ký cho c[1] cũ không được chuyển sang literal mới. Đây là rủi ro soundness của SAT/UNSAT, không chỉ hiệu năng.
3. **Signed evaluator width64 sai thứ tự.** Signed compare XOR sign bit rồi cast kết quả về signed64 (`smtsolver.c:214–235`); unsigned order sau bias không còn được giữ bởi signed comparison khi width64. Width nhỏ chưa qua sign64 có thể khác. SAT signed comparator dùng sign mux (`573–582`) và evaluator kiểm lại có thể bất đồng. Không nên coi evaluator là oracle độc lập đã đúng.
4. **SAT model verifier chỉ bảo vệ SAT.** Kết quả SAT được evaluate lại, fail trả -1 (`1205–1235`). Không có tương tự để bảo vệ UNSAT giả; không có DRAT/LRAT hay solver độc lập. Constant-only path còn dùng chính evaluator (`1102–1114`).
5. **Model scan dùng B.bits[n] không bound bằng bits_cap.** Vòng model reconstruction quét toàn C->count và lấy `B.bits[n]`, trong khi B chỉ allocate theo node đã blast; node không reachable ở cuối có thể vượt B.bits_cap (`smtsolver.c:403–417`, `1208–1212`). Rủi ro phụ thuộc hình dạng DAG/query.
6. **Không fail-closed cho mọi unsupported/malformed node.** Width/index/extract/concat constraints không được validate; fallback blast_bits output false và recurse a/b (`55–104`, `585–650`, `681–711`). Unknown operation không có status “unsupported semantics” rõ ràng. Allocation errors thường abort toàn process; một số cấp phát chưa check trước dereference (`13–32`, `509–521`, `1152–1166`).
7. `smt_solve` kiểm k.nvars quá lớn sau allocation, return2 không cleanup (`1149–1166`). SAT search không budget runtime (`1063–1097`), nên instruction cap emulator không đảm bảo toàn chương trình kết thúc đúng thời hạn.

### 7.3 SMT2 output không phải chứng thư tái lập được

File chỉ mở `(set-logic QF_BV)`, printer in `vN` nhưng không phát declare-fun; nhiều query nối bằng assert/check-sat không push/pop/reset, cả giữa các stub đã reset var IDs (`smtengine.c:250–270`, `1904–1919`, `2062–2067`). Rotate được in `bvrol`/`bvror` mà không định nghĩa; logical one-bit BV và Bool có thể bị trộn (`smtsolver.c:1258–1324`). Không được coi `.smt2` là bài chứng minh portable chỉ vì tên đuôi; chưa chạy parser SMT2 hoặc solver ngoài để kiểm.

## 8. Reporting, archive và độ chính xác tuyên bố

- `repair_summary.json` chứa OEP source/candidates, catalog count, resolved list, counters SMT (`VMProtectDumper.c:121–183`). Nó không có tiêu chí toàn cục khẳng định dump load được hay IAT đầy đủ; `iat_thunks_resolved` là số entry ghi nhận, kể cả direct (`iat_rebuild.c:840–865`).
- `dump_metadata.json` đọc process sống chứ không parse lại file repaired cuối. `pe_off` không được bounds-check ở reporter trước truy cập (`reports.c:30–48`), khác parser ở module khác. Trường file_alignment in sec_align thay vì biến file_align (`61–62`). JSON escape chỉ quote/backslash, không escape control chars trong section/function name (`3–10`). TLS census tối đa64 addresses, chưa xác nhận semantics callbacks (`93–126`).
- SMT JSON chia null/already_real/lazy-name/stub-emu/unresolved cap/decode/div; ngoài image nhưng chưa có catalog cũng được gọi already_real_unnamed (`smtengine.c:2102–2115`). “Resolved” là tra trùng catalog từ emulation/hint, không proof. Null slots không cộng vào ba summary totals (`2102–2105`, `2256–2265`).
- SMT update sửa bytes dump và tên resolved entries nhưng không cập nhật đầy đủ resolved_addr/import_idx trong cùng block; report có thể có tên mới với địa chỉ cũ (`smtengine.c:2425–2437`). Summary parser chỉ đọc 8191 byte đầu JSON, tìm summary bằng strstr nên file lớn có thể không thấy summary ở cuối (`2449–2470`).
- `zip_archive.c` ghi ZIP method0 (stored), CRC32 và ZipCrypto tùy password; default password empty (`VMProtectDumper.c:119`; `zip_archive.c:140–145`, `196–211`). Không AES, không authentication; đổi `.dat` không biến archive thành container an toàn. Password ở CLI cũng có thể lộ qua process metadata.
- Chỉ recurse từ root xuống một cấp (`zip_archive.c:97–100`); output sâu của PE-sieve có thể thiếu. Cap4096 files, classic32-bit size/offset, không ZIP64, không check toàn bộ fwrite/fclose errors (`102–111`, `154–157`, `186–250`). CRC và copy là hai pass không freeze source; file thay đổi giữa hai pass có thể làm CRC/size sai (`188–194`, `213–226`).
- RNG fallback XOR vào out chưa initialized ở caller rnd, dùng LCG/time/address không phải fallback cryptographic an toàn (`zip_archive.c:54–71`, `205–207`). Không chạy để kiểm xác suất hoặc extractability.

### Đối chiếu README với implementation

| Tuyên bố README | Quan sát source |
|---|---|
| Single translation unit/build chỉ main (`71`, `153–178`) | Main gọi nhiều external functions, header chỉ prototypes; không include toàn bộ `.c` (`VMProtectDumper.c:49–69`; `vmpd.h:275–316`). Recipe đã lỗi thời đối với checkout module hóa; không build để kiểm linker. |
| Password virus tự động (`48`, `68`, `342`) | Default empty và option explicit (`VMProtectDumper.c:119`, `252–254`, `961–966`). |
| PE-sieve search PATH/next-to (`63`, `182–190`) | Chỉ auto C:\Tools preferred/fallback trừ explicit path (`monitor.c:585–606`). Actual invocation khác README (`609–620`; README `427–429`). |
| IOC categorized (`46`, `66`, `337`) | Chỉ raw ASCII/UTF16 subset (`monitor.c:56–98`). |
| all_seen giữ bytes đã free (`408`) | Chỉ metadata/fingerprint và read cuối (`monitor.c:410–413`, `488–525`). |
| Default DLL export DllRegisterServer (`253`) | g_dll_export empty và thiếu thì error bắt buộc explicit (`VMProtectDumper.c:9`, `290–305`). |
| Danh sách kill có python/agent (`480–481`) | Mảng implementation không chứa các tên đó (`monitor.c:172–198`). Không được khuếch đại danh sách từ README thành hành vi source. |
| “true OEP”, IDA-ready/runs (`41`, `548`, `554`) | Chỉ candidates, partial reads, import model có lỗi; chưa chứng minh load/run/equivalence. |

## 9. Giấy phép, thiếu bằng chứng và tiêu chí sử dụng tri thức

LICENSE mang tiêu đề PolyForm Noncommercial nhưng cần đọc đúng **nội dung tại checkout**, không thay bằng diễn giải một giấy phép chuẩn khác. Có điều kiện phi thương mại, phân phối kèm license, giữ notices, không thu phí phần mềm; ngoại lệ analyst/IR defensive được trả lương (`LICENSE:36–66`, `82–102`). Không phải MIT/permissive/OSI mặc định. Bản này không đưa ý kiến pháp lý hoặc cấp quyền vượt hạn chế DRM.

Không thấy test suite, fixtures, build manifest hoặc binary trong danh mục checkout đã kiểm. README examples và log giả minh họa không phải test được chạy lại. Chưa xác minh compiler/linker, Windows/WOW64/Wine runtime, parseability SMT2, solver correctness, dump reloadability, archive roundtrip, hiệu quả PE-sieve hay mẫu thực.

**Cách dùng an toàn khi truy vấn Hermes:**
1. Phân biệt ba tầng: “README nói”, “source thực hiện”, “runtime được kiểm”. Hiện chỉ có hai tầng đầu.
2. Với câu hỏi về các counter FORCED/UNSAT, luôn kèm lỗi divergent constraint và SAT propagation/width mismatch; không suy ra semantic proof.
3. Với câu hỏi dump thành công, yêu cầu validation file cuối độc lập, phân biệt unreadable memory và zero thật, catalog exports và imports thực dùng.
4. Với câu hỏi chạy thử, dừng ở cảnh báo side effects mặc định; cần scope mới và VM disposable riêng. Bản đọc tĩnh này không cho phép chạy chương trình trên desktop.
5. Muốn tái sử dụng code phải kiểm license, chia tách parser/engine khỏi side-effect orchestration và có tests độc lập; không coi tri thức ingestion là phê chuẩn tích hợp.

## 10. Giới hạn coverage

Tất cả tệp ngoài `.git` trong inventory được đọc toàn bộ dưới dạng text ở commit đã pin. Các mảng byte nhúng trong hooks đã đọc nguyên văn nhưng **không** disassemble độc lập từng byte/kiểm calling-convention runtime. Call graph ở đây là các đường chính và nhánh lỗi có ý nghĩa, không phải đồ thị machine-generated bao quát mọi helper edge. Các lỗi nêu trên có vị trí source cụ thể, nhưng chưa có test tái hiện; vì vậy không có tuyên bố mọi input đều kích hoạt, không có tỷ lệ thành công, và không có bảo đảm đã tìm hết mọi lỗi.
