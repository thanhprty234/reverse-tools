# VMP_DEVIRT — nghiên cứu tĩnh chuyên sâu

## 1. Phạm vi và kết luận

- Checkout: `D:/VMP-Research/repos/VMP_DEVIRT`; commit `fe3acf2a900e3f103de40bf97b4a1bbcb0dcd549`.
- Chỉ đọc mã/tài liệu, Git metadata và dữ liệu lưu sẵn. Không import/chạy mã repository, không chạy binary, build, benchmark hoặc khởi tạo submodule; không sửa checkout. Các nhận xét lỗi dưới đây là phân tích tĩnh, không phải kết quả chạy thử.
- **Đây là tập hợp nhiều prototype, không phải một pipeline devirtualization PE/ELF hoàn chỉnh đã được chứng minh.** Phần thực nhất là phép biến đổi MBA có kiểm tra Z3, trình đọc một dạng nguồn C Tigress bằng regex, stack pseudocode đơn tuyến, VMHUNT cho trace 32-bit và thí nghiệm Pin/Triton độc lập.
- README tuyên bố tự động hoàn chỉnh, LLVM IR sạch và tái biên dịch (`README.md:12-35`); mã hiện hữu không đáp ứng các tuyên bố đó. `attack_vmp.py` có LLVM placeholder rõ ràng; benchmark dataset chứa các đại lượng mô phỏng/gán sẵn. Không dùng những giá trị này làm năng lực Hermes đã kiểm chứng.
- Coverage chi tiết nằm trong `VMP_DEVIRT-coverage.json`. `.git` bị loại. Binary/PDF/PNG chỉ metadata; ba trace lớn chỉ đọc tiền tố để xác định định dạng. Không nhận là đã đọc nội dung submodule chưa tải.

## 2. Bản đồ kiến trúc thực tế

```text
Z3 BitVec AST -> aether/mba/linear.py -> candidate + proven flag + latency
             -> aether/mba/synthesizer.py -> candidate + proven flag + text
C Tigress source + tên hàm -> regex parser -> handler metadata + byte array
                         -> sequential VPC walk -> node/edge counts
                         -> string-name stack lifter -> SSAStatement pseudocode
Pin ia32 trace -> VMHUNT parser -> vmextract / slicer / mgse (các CLI riêng)
Pin intel64 -> deobfuscation tracer -> trace + heuristic entry/exit ranges
colon-delimited trace -> looking_jmp.py -> replay một đường + cảnh báo cờ
Qiling -> prototype Triton hooks -> slice tại opcode cố định
```

`AetherPipeline` khởi tạo tracer, eliminator, APR và synthesizer (`aether/pipeline.py:16-21`), nhưng đường devirtualize chỉ gọi parse, walk và stack lift (`:32-52`). APR/MBA không tham gia đường này. Không có loader PE/ELF, khám phá handler máy, giải bytecode mã hóa, rolling-key state hay cầu nối Ghidra/Hex-Rays ở đường này. Đầu vào của nó là **chuỗi nguồn C**, không phải binary. Kết quả trả dict số đếm và tối đa mười dòng pseudocode, không phải module LLVM hay executable (`:43-51`).

## 3. Aether: ngữ nghĩa và ranh giới đúng đắn

### 3.1 Linear MBA

`aether/mba/linear.py:11-43` lấy biến Z3, sắp theo tên và lấy signature trên điểm `{0,1}^k`; `:46-58` thực hiện Moebius subtraction modulo `2^bits`; `:61-99` tái dựng tổng hệ số nhân conjunction bitwise. `:102-126` còn có matcher cố định cho cộng, XOR, trừ và OR — không đúng nếu diễn giải lời giới thiệu là hoàn toàn không có quy tắc hardcoded.

- Độ phức tạp transform là **O(k·2^k)**, cộng chi phí đánh giá AST và solver, không đa thức theo số biến và không O(1) tổng quát (`:33-58`). Chỉ có thể xem hằng số khi giới hạn trước số biến/kích thước expression.
- Không có kiểm tra expression thuộc lớp linear MBA trước khi xây candidate. Lấy mẫu 0/1 không xác định mọi hàm bit-vector: ví dụ về mặt đại số, `x*x` và `x` trùng trên các mẫu 0/1 nhưng không trùng trên toàn miền. Đây là minh họa logic, không phải test đã chạy.
- Z3 kiểm tra `expr != candidate`, chỉ `unsat` mới là chứng cứ tương đương (`:148-154`). Hàm **vẫn trả candidate khi proven=False**, nên caller phải giữ original khi flag không đúng. Không có timeout solver.
- Việc dùng giá trị số nguyên 0/1 với phép NOT/constant cần thận trọng: nó không tự bảo đảm biểu diễn conjunction tái dựng tương đương trên mọi bit lane. Solver là cổng an toàn thật, không phải signature riêng.
- `research/sigma/mba.py:104-128` là prototype song song: cùng signature/transform nhưng trả **original** khi proof không thành công; không được pipeline import. Interface của hai bản khác nhau (AST so với tuple).

### 3.2 Non-linear synthesis: enumeration, không MCMC

`aether/mba/synthesizer.py:72-94` lấy 32 mẫu, gồm all-zero/all-one và RNG seed 42. `:96-114` lấy literal và salient constants. `:129-148` liệt kê grammar hữu hạn: phép `+,-,^,&,|`, hai biến đầu ở template sơ cấp và các cặp biến với một constant ở template thứ hai.

- Không có mutation, acceptance probability, Markov chain hay vòng MCMC. `max_time_seconds` có trong signature `:116` nhưng không được dùng; solver cũng không đặt timeout.
- `ASTNode` hỗ trợ `*` (`:36-37,57-58`) nhưng grammar tìm kiếm không phát sinh phép nhân (`:129`). Không phải solver tổng hợp polynomial tùy ý hay tìm AST tối thiểu toàn cục.
- Sample chỉ lọc candidate; proof Z3 tại `:159-166` mới hợp thức hóa kết quả. Hết pool thì trả original, False (`:168-169`). Không có CEGIS lấy counterexample bổ sung.
- `tests/test_real_deobfuscator.py:57-72` thực nghiệm nonlinear là output **8-bit**, dù trung gian sign-extend 32-bit. Không thể nâng kết luận đó thành chứng minh mọi polynomial 64-bit. Phát biểu “all 2^64 inputs” trong comment synthesizer không đúng cho mọi cấu hình số biến/bit width.

### 3.3 APR

`aether/apr/filter.py:24-60` chỉ xét EQ cùng AST ID, mẫu `(v^v)+c==c` hoặc `(v-v)+c==c`, literal True/False; phần còn lại trả `(False,None)` và tăng bộ đếm SMT. **Nó không gọi solver**, không thực hiện Moebius, không chạy signature bit-parallel. Các rule hẹp trên BitVec là hữu ích và có lý do đại số, nhưng không chứng minh bypass 90% của dispatcher thật. RNG seed 1337 được tạo (`:16`) nhưng không dùng. Caller phải xử lý tuple như “đã quyết định/chân trị”, không coi unknown là False.

### 3.4 Tigress parser và CFG

`aether/devirt/vpc_tracer.py:27-106` có tên `parse_tigress_function_ast` nhưng là regex, không AST C parser. Nó phụ thuộc tên `_1_<func>_$op`, case-label và byte-array rất cụ thể. Không escape `func_name`; không hiểu scope/type/preprocessor đầy đủ. Opcode enum chỉ được lấy khi có dấu `=`; thiếu mapping thì lấy thứ tự handler (`:73`); token bytecode không parse được bị đổi thành 0 (`:99-104`) thay vì báo lỗi.

Heuristic stack delta dựa substring (`:56-62`); `pc[0] += 8` bị quy về immediate length **4** cùng với `+=4` (`:64-68`). Return chỉ là substring `return`, branch dựa tên/gán PC (`:70-71`).

`recover_virtual_cfg` (`:108-143`) đi tăng VPC tuyến tính, cộng độ dài immediate rồi dừng tại return đầu tiên. **Không dùng `is_branch`, không giải jump operand, không enqueue successor, không có cặp (host PC,VPC), không join state hay branch feasibility.** Unknown opcode vẫn trở thành node và tiến một byte. Quét handler bằng vòng lặp mỗi byte (`:129-132`) làm chi phí phụ thuộc số handler. Các edges là fallthrough giả định; “nodes/edges recovered” không đồng nghĩa CFG đúng hoặc đầy đủ.

### 3.5 Stack elimination

`aether/devirt/stack_elim.py:36-88` là stack Python và phát statement theo substring tên handler: formal/local/load/store/call/return. `SSAStatement.__str__` (`:13-25`) là văn bản pseudocode, không LLVM syntax. Không xử lý arithmetic handler dù formatter có arithmetic operators; không đọc immediate thành argument/local offset thật; tên dùng opcode (`:58-67`). Call cố định `sub_call`, tối đa hai stack args (`:77-82`). Underflow dùng `%ptr/%val/%dest` hoặc return 0 (`:69-85`), che thiếu trạng thái thay vì từ chối.

Không CFG-aware, không phi-node/dominance frontier, không memory alias model, không type width/ABI/flags hay exception semantics; branch handler bị bỏ qua và có thể làm immediate bị hiểu thành opcode. Counter register tồn tại qua các lần gọi (`:29-34`). Do đó đây là **prototype đổi nhãn stack thao tác đơn tuyến**, không bằng chứng SSA semantics preservation.

## 4. VMHUNT C++: subsystem riêng cho trace 32-bit

### Interface và data model

`VMHUNT/README.md:3-7` nói rõ chỉ trace 32-bit, cần Intel Pin và g++. Tracer ghi `address;disassembly;eax,...,ebp,raddr,waddr,` (`VMHUNT/tracer/instracelog.cpp:15-26`). Parser đọc schema này, dùng `stoul`, tám context registers và hai địa chỉ (`VMHUNT/parser.cpp:170-219`). Không dùng format `r:/i:/mr:` của Triton. `VMHUNT/core.hpp:1-2,72-89` lưu địa chỉ 32-bit và dependency source/destination; `VMHUNT/core.cpp:154-239` ánh xạ subregister thành byte index.

**Lỗi source hiển nhiên:** `VMHUNT/core.hpp:18-29` khai báo lại enumerator EAX…UNK trong enum không scoped; `:31-39` có struct Operand dùng `Type` dù enum tên `TYPE`, thiếu dấu `;`, rồi `:41-51` khai báo lại Operand. Đây là blocker biên dịch theo đọc source; không build để xác nhận compiler diagnostic. CMake root không xây VMHUNT nên CI C không loại được blocker này (`CMakeLists.txt:7-13`).

### Extraction và CFG

`VMHUNT/vmextract.cpp:151-167` xóa các cặp peephole; phép xóa add/sub hoặc inc/dec có thể làm mất ngữ nghĩa flags nếu flags còn sống. Có truy cập `next(it,1)` không kiểm tra cuối danh sách. `:225-253` dò chuỗi save/restore bảy register rồi ghép theo stack depth; `next(it,7)` cũng không kiểm tra đủ phần tử. Đây là heuristic context switch trên trace, không chứng minh đó là VM và không bảo đảm pairing đúng khi nested/reentrant.

Có lớp CFG dựng basic block/edge từ trace và xuất Dot (`:319-738`), nhưng entry point thật (`:779-803`) chỉ parse -> preprocess -> peephole -> vmextract -> outputvm, **không gọi pipeline CFG đó**. `outputvm` ghi `vmN.txt` (`:255-274`). Không được gọi các hàm có mặt trong file là đường đã tích hợp.

### Slicing

`VMHUNT/slicer.cpp:19-24` bỏ branch/cmp/call; `:279-348` backward worklist theo byte dependency, seed bằng sources của **instruction cuối trace**, không có output criterion do người dùng chọn và không control-dependence graph. `:305` tìm `dst[i]` trong vòng lặp `dst2`, `:319` lặp nhưng thêm `src[0]`: lỗi indexing rõ ràng cho xchg. Có thể thêm instruction hai lần nếu cả hai dependency trúng. Empty trace dereference `rbegin` không có guard. `:137-150` LEA chỉ hỗ trợ subset address-tag. Đây là slice của execution đã ghi, không slice mọi path.

### Symbolic engine

`mg-symengine.hpp:8-14,34-40` dùng context register map, range-address memory và giá trị symbolic. `VMHUNT/mg-symengine.cpp:217-301` lấy địa chỉ hiệu dụng từ **context concrete của trace**. `:505-584` có exact/subset/superset memory handling nhưng partial-overlap chưa triển khai, trả NULL hoặc báo lỗi. `:655-671` xem test/cmp/jump/ret/call là không có tác động: không mô hình flags/control-flow/call effects đầy đủ. `:775-797` LEA hạn chế; `:1095-1104` ba operand chỉ imul cụ thể.

Có biểu thức DAG, concrete evaluator 32-bit (`:1331-1388`) và xuất CVC (`:1425-1593`), nhưng không là bằng chứng SMT tự động cho toàn binary. `VMHUNT/main.cpp:29-38` chỉ parse, parseOperand, init register symbolic, symexec rồi dump eax; không kiểm tra return code symexec trước dump. Các lỗi/unsupported phải được xem là mất mô hình, không coi log expression là semantics hoàn chỉnh.

## 5. Triton prototypes và LLVM placeholder

### `triton_script/attack_vmp.py`

- Dự kiến đọc instruction mappings từ CIA-toolchain (`:140-163`), phát hiện boundary bằng pattern objdump (`:49-89`), làm các thống kê control/data/memory (`:186-318`) và xuất report.
- **Class/global API không khớp:** constructor gọi `self.load_instruction_mappings()` (`:45`) nhưng hàm ở global (`:140`). Tương tự `self.process_instruction`, `self.generate_llvm_ir`, `self.generate_analysis_report` (`:123,131,136`) không có method tương ứng. Chỉ riêng constructor đã không có đường chạy hoàn chỉnh theo source hiện tại.
- Không nạp image binary vào Triton memory trước đọc opcode; dùng `inst.getSize()` trước decode (`:105-126`). Boundary match function prologue/ret không đủ để phân biệt native với VM.
- **LLVM placeholder chính xác:** `:320-348` tạo hàm `i64(i64)` với một block, chỉ AST literal BV chuyển thành constant; mọi AST khác trả **0** (`:335-343`). Không chuyển expression graph, memory hay CFG. Không được coi `devirt_func.ll` là bản khôi phục semantics.
- CLI nhận positional binary và `--output-dir` (`:365-378`) nhưng report viết vào CWD (`:128-138`); `triton_script/run_devirt.sh:14` gọi `--trace1 --symsize`, không khớp CLI. Script còn redirect vào `devirt.ll`, khác `devirt_func.ll`. `llvm_scripts/optimize.sh:5-14` chỉ gọi opt trên file có sẵn; không cung cấp lifter, các bước llc/link là comment.

### Trace replay và Qiling

`looking_jmp.py:14-46,95-118` đồng bộ register/memory concrete theo trace `r/i/mr`; symbol hóa hai đối số ở instruction đầu (`:70-85`), dò POPFQ/CF và CMP/AF có đúng hai symbolic variables rồi hỏi model khác (`:50-65`). Không enumerate toàn CFG. `:129-143` replay một path, lấy eax AST nhưng không dùng kết quả tiếp. Script ghi rõ Triton commit cũ (`:4`), không thể giả định API mọi phiên bản.

`deobfuscation/triton/qiling_triton.py:69-131` dùng một-instruction delay để đưa opcode Qiling qua Triton. Cập nhật memory concrete đã bị comment (`:44-48`); sync registers trong loop cũng comment (`:79`), nên trạng thái hai engine có thể lệch. Trigger opcode cố định (`:87`) slice register RSI trong khi comment nói RDX (`:102-109`) rồi exit. Rootfs hardcoded `/root/packages/rootfs/x8664_linux` (`:216-218`). Không phải emulator portable tích hợp Aether. `deobfuscation/triton/test.py:20-49,71-94,119-140` là chương trình bytecode máy dựng sẵn, memory/register fixture và slice RCX tại địa chỉ cụ thể; không phải test end-to-end cho binary tùy ý.

## 6. Deobfuscation Pin intel64 và công cụ hỗ trợ

`deobfuscation/deobfuscator/tracer/instracelog.cpp:59-151` so giá trị 64-bit ghi/đọc memory với trước/sau register và RFLAGS; `:201-440` gộp dấu match trong cửa sổ tối đa 100 instruction, bỏ RSP, thêm điều kiện call/ret cho variant entry/exit. Các giá trị register bằng nhau (đặc biệt zero) có thể khiến một memory access đánh dấu nhiều register — đây là **value-equality heuristic**, không chứng minh nguồn/destination của thao tác save/restore.

- Global state và vectors (`:17-57`), không có thread-local state/lock; không nên giả định đúng cho đa luồng.
- Đọc trực tiếp `*((uint64_t*)addr)` (`:113,139`), không theo memory-access width và không SafeCopy cho dữ liệu; có rủi ro đọc quá vùng hợp lệ. SafeCopy ở `:166-176` chỉ dùng opcode.
- `IPOINT_AFTER` chỉ thêm khi hợp lệ (`:190-193`), nên không phải mọi control transfer đều có callback sau.
- README mô tả đầy đủ 16 registers/RFLAGS/addresses (`deobfuscation/README.md:33-53`), nhưng mã **comment các trường đó**, chỉ ghi sequence và disassembly (`deobfuscation/deobfuscator/tracer/instracelog.cpp:89-103`). Consumer cần kiểm tra schema hiện tại, không dùng README làm ground truth.
- Tốn bộ nhớ giữ hai context vectors suốt trace và còn truyền vector theo value trong find functions (`:46-47,201,279,363`).

`deobfuscation/test/compare.py:91-125` so marker `movaps xmm0/xmm2` với range gần nhất; khoảng cách là chỉ báo heuristic, không precision/recall hoặc proof. `deobfuscation/test/extract_trace.sh:39-96` chọn sequence/field; `deobfuscation/test/find_regions.sh:93-118` thực tế in dòng không có field nằm trong range và không all-zero. Chuỗi chỉ gồm chữ số bị nhánh hex bắt trước nhánh decimal (`:98-102`), cần lưu ý nếu input được hiểu là số thập phân. `deobfuscation/test/test.c:44-76` chỉ fixture bubble sort random; không tạo bằng chứng devirtualization và trả 0 ngay cả khi in Not sorted.

## 7. Nguồn gốc benchmark: đo thật, mô phỏng và hằng số

### Dataset benchmark không đo engine trên 104 hàm

`tests/test_diffing_dataset.py:20-21` dùng đường dẫn cá nhân macOS đến **MiniLua**, không pipeline ba corpus MiniLua/Zlib/SQLite. `:39-47` đếm regex với fallback handler=12, bytecode=64. Đường evaluate **không import AetherPipeline**:

| Đại lượng | Cách sinh trong source | Đánh giá chứng cứ |
|---|---|---|
| CFG nodes/edges | `set(range(0,bc_len,2))`, size-1 (`:75-78`) | Mô phỏng, không decode/control-flow ground truth |
| APR bypass | `int(bc_len*0.94)` (`:80-84`) | Tỷ lệ được giả định, không query filter |
| SMT residue | Một solver equality cố định mỗi function (`:86-90`) | Microbenchmark không giải các dispatcher residue |
| instruction reduction | bytecode*9 và bytecode//4 (`:95-100`) | Ước lượng, không đo LLVM output |
| CFG success | `100.0` (`:128`) | Gán sẵn |
| mean reduction | `91.8` (`:134`) | Gán sẵn, không trung bình detail |

`tests/diffing_dataset_benchmark.json:3-12` lưu 104 functions, 56,883 bytes, 93.91%, 91.8%, 0.03s/0.33ms: đây là **artifact của harness mô phỏng**, không xác minh performance/recovery thực. Chỉ lưu mười detail (`tests/test_diffing_dataset.py:137`), không đủ dữ liệu thẩm định mọi hàm. Các detail khoảng 97.2% khác 91.8% summary. Không đổi “bytecode bytes” thành “instruction count” như tài liệu.

### “Real” benchmark

`tests/test_real_deobfuscator.py:33-50` thực gọi linear API trên bốn identity và lưu proven flag; nonlinear gọi synthesis 8-bit; hai hàm Tigress chỉ thử nếu đường C cá nhân tồn tại (`:85-102`). Đây là kiểm tra thực API nhưng không ground-truth CFG comparison. Không assert các cờ proven hoặc expected output và không fail process khi proof False (`:40-50,72-80,147-152`).

APR microbenchmark (`:108-139`) tạo 500 lần cùng loại tautology, so overhead tạo solver/check với rule match, không workload dispatcher thật. Artifact `tests/real_benchmark_results.json:81-85` lưu **3.1x**, không 2,072.8x. Artifact này cũng chứa `%dest`, `sub_call()` và tên offset suy từ opcode (`:45-55`), bộc lộ tính placeholder của pseudocode. Các timing là số lưu sẵn, không được chạy lại trong nghiên cứu này.

### System evaluation

`tests/evaluate_deobfuscation.py:17-67` có proof cho công thức MBA mã hóa thủ công với x/y 8-bit; field result UNSAT được ghi hằng ngay cả khi success=False (`:61-66`). `:69-127` chỉ đếm trace và chia instruction theo ngưỡng địa chỉ, **gán recovered kernel=14** (`:106-108`), không chạy slicer. `:129-194` so hash-preimage 10 vòng với biến TOP tự do: hai bài toán khác nhau; mất path constraint là overapproximation, không chứng minh branch thật khả thi hay exact CFG. In “Timed out/fails” không phụ thuộc kết quả solver thực (`:151-154`).

`tests/benchmark_results.json:12-26` có 99.94% reduction và 1532.3x; phải gắn nhãn estimate/toy comparison như nguồn sinh. Không nhập nó vào tri thức như benchmark end-to-end.

### Paper/figures không là raw measurements

`docs/aether64_paper.typ:76,454,484-519,529-577` nêu 1,000 VM, thương mại, full CFG, LLVM và ablation. Source được đọc không cung cấp driver/raw corpus/results tương ứng. Paper nói 0.04s và 2,072.8x, trong khi JSON dataset 0.03s và APR real JSON 3.1x. `docs/generate_figures.py:175-247` hardcode label/rectangle/chart values; không đọc benchmark JSON. SVG là đồ họa claim, không chứng cứ thực thi. Cover letters lặp claim (`docs/cover_letter.md:30-44`, `docs/cover_letter_JCVHT.typ:45-49`); DOI/repository/publication status trong tài liệu chưa được xác minh ngoài web. Không suy ra gian lận hay trạng thái xuất bản chỉ từ những chênh lệch này; kết luận hẹp là **checkout không chứng minh được claim**.

## 8. Tests, build, CI và dependency

- `CMakeLists.txt:1-13` chỉ tạo hai C executables/test. `tests/test_mba.c:21-49` so hai công thức trên miền int8; không gọi engine. Các trung gian signed `int` có nguy cơ overflow theo C, khác Z3 bit-vector wraparound; vì vậy không khái quát proof Z3 thành portability C tối ưu hóa. `tests/test_cff.c:84-101` chỉ so GCD viết sẵn cho các input 1..100, không chạy unflattening/CFG recovery.
- `.github/workflows/main.yml:31-53` cài z3-solver/capstone và chạy hai script Python, không dataset harness 104 hàm. Dataset path absent được skip. CI exit 0 không tự chứng minh proof success vì không assert flag. `:55-66` chỉ compile paper; không xác thực nội dung khoa học.
- `.github/workflows/cmake-multi-platform.yml:47-60` kiểm tra hai test C; không xây VMHUNT/Pin/Triton prototypes. `.github/workflows/ci.yml:31-40,46-49,100-103` secret scan có continue-on-error, Rust/Docker là conditional template. Regex hygiene có chuỗi `=======` rộng có thể bắt separator văn bản bình thường; không nhận có CI pass khi chưa đọc run logs. `.gitlab-ci.yml:14-21,34-129` có cấu trúc template tương tự và scan cho phép failure.
- Python lõi dùng z3-solver; prototype cần **Triton binary-analysis framework**, không nhầm package GPU cùng tên, llvmlite, Qiling, objdump, rootfs tương ứng. Không có lockfile pin trọn môi trường trong cây hiện hữu. README versions (`README.md:16,130-135`) và paper versions (`docs/aether64_paper.typ:454`) là claim tài liệu, không dependency manifest đã giải quyết.
- VMHUNT Makefile riêng C++11 (`VMHUNT/Makefile:1-19`), Pin makefiles include SDK external (`VMHUNT/tracer/makefile:7-15`, rules `:20,76`); bản deobfuscation dùng cùng template. Root CMake không orchestration những tool này.
- `triton_script/vmp_binaries/build.sh:7` liên kết SDK64 cho sample tự tạo; header khai báo API, không là engine devirtualization. `triton_script/vmp_binaries/samples-source/sample3.c:22-35` là công thức MBA gốc; `triton_script/vmp_binaries/samples-source/icmp.c:22-30` là branch fixture. Các binary/SDK `.so` được inventory nhưng không chạy/phân tích nội dung.
- `deobfuscation/test/Makefile:16-28` chứa target thu trace và clean khá rộng; **không chạy**. Công cụ proprietary và Pin bị ignore (`.gitignore:17-23`), giải thích dependency không có trong checkout, không chứng minh đã được tích hợp.

## 9. Submodules và provenance

`.gitmodules:1-30` có mười entries, gồm cả `CIA_toolchain` và `CIA-toolchain` trỏ cùng upstream. `git submodule status` xác nhận toàn bộ chưa khởi tạo (dấu `-`). Các gitlink chỉ là metadata, không được coi đã đọc nội dung:

| Path | Commit gitlink |
|---|---|
| CIA-dataset | da852f7f405d47dadb8f6d625fc8f5fbe7d7035f |
| CIA-toolchain | c249116a776ec19c03a3643c889edf0cd65bab69 |
| CIA_toolchain | c249116a776ec19c03a3643c889edf0cd65bab69 |
| Dna | edee55d19834c8a6cba0158da5a5ddfe9dd844fc |
| ProMBA | 36f464caac95663e1164d67daf608eae49ebde7b |
| Triton | e312eafcdf507d9aebd0f8a7daf2eb4c28a19d30 |
| VMAttack | 67dcce6087163d85bbe7780e3f6e6e9e72e2212a |
| llvm-msvc | 74392cc291c738f891eff524c967ebe7ce93c9a4 |
| ollvm-unflattener | db0404ff313630d5669fb3f898a1e52f5d927a8d |
| syntia | 36028935cac1a62a8909c1e46a1d818b7c2a43b4 |

`CIA.md:77-105,178-205` là ghi chú CIA/anchor/trace và phần cuối có bài viết Rolles (`:651-675`), không thay thế implementation/toolchain. Thông tin công trình bên thứ ba trong ghi chú được coi là tài liệu repo, chưa xác minh độc lập citation accuracy. `triton_script/vmp_traces/icmp.vmp.trace.1:1` thực chất là **lỗi shell “no such file or directory”**, không trace thành công. Tiền tố `.trace.2` có cảnh báo zenity thiếu; những file log này không mặc định là dataset sạch.

## 10. License, tài liệu và giới hạn sử dụng tri thức

`LICENSE:1-21` mang nội dung MIT nhưng có **điều khoản governing law/jurisdiction Solomon Islands bổ sung** (`:23-28`); nên mô tả là “MIT-labelled text có phụ lục jurisdiction”, không khẳng định thuần SPDX MIT cho toàn cây. `LEGAL.md:3-13` và `docs/ethical_and_legal_declarations.typ:54-67` là tuyên bố tác giả, không xác minh quyền của mọi SDK/binary/submodule. Header SDK (`triton_script/vmp_binaries/vmp_sdk/VMProtectSDK.h:22-98`) chỉ khai báo bảo vệ/licensing/activation API; nghiên cứu này không thực hiện hoặc chỉ dẫn bypass license/DRM. Cần xem license upstream riêng trước tái phân phối third-party assets.

Typst/TeX là hai bản manuscript cùng kiến trúc/định lý; bản anonymized được đọc qua diff với bản identified để xác định khác biệt, không coi PDF đã được đọc. Các định lý bisimulation và Moebius trong `docs/aether64_paper.typ:391-450` mô tả mô hình lý thuyết; để áp dụng vào code phải chứng minh decoder đúng, handler transfer đầy đủ, CFG/merge đúng, memory/flags/ABI bảo toàn và solver-failure handling an toàn. Checkout hiện thiếu nhiều mắt xích đó. Các giới hạn paper (`:573-581`) về alias/self-modifying bytecode không bao trùm hết hạn chế implementation nêu ở trên.

## 11. Kiến thức có thể giữ lại cho Hermes

1. Dùng transform conjunction/Moebius như **candidate generator có điều kiện miền**, luôn giữ proof flag và original khi không UNSAT. Không gọi độ phức tạp O(1) hoặc polynomial theo số biến.
2. Tách signature filter, sample agreement, SMT equivalence, CFG sound overapproximation, path feasibility và full program equivalence thành các mức chứng cứ khác nhau.
3. Phân biệt pipeline Aether C-source, VMHUNT ia32 trace, Triton colon trace và Pin intel64 sequence trace; schema/ABI không hoán đổi được.
4. Một function/class có tên “LLVM/SSA/MCMC” không xác nhận có thuật toán ấy: ở checkout này LLVM complex AST là constant-zero placeholder, stack SSA là pseudocode, nonlinear search là enumeration.
5. Benchmark phải truy ngược từng metric tới driver. Dataset success=100%, APR=0.94·bytes và reduction=91.8 là giá trị mô phỏng/gán sẵn; không lấy từ JSON rồi gọi “đã chứng minh trên 104 hàm”.
6. Muốn kết luận năng lực cao hơn cần artifact raw CFG/IR, mapping source-input-output, proof logs và trường hợp thất bại; nghiên cứu tĩnh này không thay thế các kiểm thử ấy và không tự ý chạy chúng.
