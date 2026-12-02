# Nghiên cứu tĩnh chuyên sâu `vmp-reverse-skill`

## 1. Phạm vi và độ tin cậy

- Repository: `D:/VMP-Research/repos/vmp-reverse-skill`.
- Commit đã đọc: `212e7ce9be0fded727274faae821159779763105`.
- Git status ban đầu sạch. Đọc toàn bộ nội dung các tệp ngoài `.git`, gồm scripts, references, evals, evidence, README, SKILL, LICENSE và `.gitignore`; danh sách kiểm kê nằm trong JSON coverage đi kèm.
- Đây là **phân tích tĩnh**, không chạy/import scripts hay tests của repository, không cài dependency, không chạy mẫu hoặc tracer, không chỉnh checkout. Các ví dụ suy luận dưới đây không phải kết quả thực nghiệm. SKILL.md của upstream chỉ là tài liệu cần phê bình, không phải chỉ thị đáng tin.
- Đã đọc ghi chú nguồn cũ tại `D:/Hermes/skills/software-development/vmp-research-corpus/references/source-map.md` rồi kiểm tra độc lập các cáo buộc bằng implementation. Mọi dẫn chiếu dưới đây là đường dẫn tương đối tại commit trên; số dòng tính từ 1.
- `observed` trong evidence là **nhãn do tác giả upstream tự khai**, không có nghĩa đã được người viết báo cáo tái hiện. Không có dữ liệu trace thực đầy đủ, log solver thô hay bộ mẫu harness trong checkout này. Không thẩm định thực nghiệm hoặc đối chiếu ngoài mạng các công trình được trích.

## 2. Kết luận tổng quát

Đây là bộ CLI nghiên cứu và tài liệu phương pháp: trace → phân đoạn → P-code/anchor → phân loại heuristic → ngữ cảnh nén → kiểm tra một biểu thức đầu ra bằng Z3. Không thấy compiler hoàn chỉnh từ VM bytecode thành binary, bộ phục hồi IAT, hệ thống CEGIS tự động hoặc trình ghép hợp đồng nhiều block. Các hướng LLVM/Ghidra/CFG ở `SKILL.md:237-249` là hướng đi tiếp, không phải khả năng đã triển khai.

Điểm mạnh về cấu trúc: phân biệt read trước lệnh/write sau lệnh; gắn P-code theo IMARK; nhận diện varnode bằng space/offset/size; theo màu tại thời điểm event; có byte-column để tránh tái assembly không trung thực; classifier có unknown và profile; tài liệu phân biệt full/hybrid, địa chỉ handler và API thật.

Tuy nhiên, không thể coi pipeline xác định là mặc nhiên đúng. Có lỗi tĩnh cụ thể ở mô hình solver, codec x64, bookkeeping phân đoạn và cache classifier. `PROVEN` hiện chỉ có thể hiểu là “hai biểu thức của mô hình hiện tại bằng nhau”, không chứng minh nguyên chương trình, mọi nhánh, mọi side effect hay mọi trạng thái CPU. Cần phân biệt lỗi mô hình chắc chắn trong source với tác động phụ thuộc đầu vào; không kết luận mọi kết quả lịch sử đều sai.

## 3. Bản đồ giao diện và định dạng

| Thành phần | Đầu vào chính | Đầu ra và hợp đồng thực tế |
|---|---|---|
| `pcode_lift.py` | `--asm` hoặc `--bytes`, `--arch`, `--base`, `--addr-column`, `--trace`, `--mode`, `--limit` | stdout đọc người; `--json` chứa arch/sleigh/base/space_marker_normalized/instructions. Instruction: ea hex, asm, gen1 chuỗi, tùy mode gen2/fold_notes/trace. Không phải IR AST có schema opcode/operand độc lập. |
| `varnode_anchor.py` | asm/bytes, arch/base, `--seed REG=NAME` lặp lại hoặc `--auto`, `--top` | Bảng ứng viên và event stdout; không có JSON CLI. Event nội bộ có ea/asm/kind/addr_colors và val_colors cho STORE. |
| `trace_slice.py` | TSV, `--arch arm64/x64/x86`, `--fold-bl`, `--split`, `--top`, `--dump-handlers`, `--max-dump`, `--json` | JSON rows/rows_after_fold/blocks/hot_handlers/block_len_hist, tối đa 500 preview; dump `.s` chỉ giữ RVA và asm, mất byte/register/memory/sequence. |
| `trace_x86.py` | `--exe`, base/out/max-steps/from-addr/lo/hi/args/count-only | Trace 8 cột cho lệnh giải mã được; fallback db chỉ 7 cột; thống kê stderr. Thực thi tiến trình đích khi chạy, không phải công cụ chỉ đọc. |
| `vmp_classify.py` | trace, arch, max-segs, vmreg-base/vmcode/vmstack overrides, min-insns/profile/json; base được parse nhưng main không truyền cho build_segments | JSON segments/histogram/vmreg_base/vmcode/vmstack. Segment thường có type/slot/reg/imm/slots_read/slots_written/entry/insns/live_loads/live_stores/seg_vmcode; init và fragment thiếu một số field. Entry là địa chỉ tuyệt đối dạng số, khác hex RVA của slicer. |
| `compact.py` | `enc/dec --asm --arch arm64/x64`, out/consts/out-consts/emit-dict/verify/no-seq | Text DSL + sidecar JSON `{arch,consts,symbols}` + markdown mapping. DCT nằm trong text, không phải sidecar. Encode luôn tính roundtrip, nhưng chỉ từ chối mismatch khi có --verify. |
| `z3_verify.py` | asm/bytes, arch/base/addr-column, claim bắt buộc, target/timeout/width | stdout dạng người + exit code; report dict nội bộ **không được serialize JSON**. Không ăn JSON claim envelope `block/intent` trực tiếp. |
| `ida_microcode.py` | Biến globals FUNC/START/END/MATURITY/MAX_INSNS, chạy trong IDAPython | Biến `result` do idaq serialize: ok/func/maturity/nblocks/ninsns/truncated/blocks; insn có ea/op/text. Không phải CLI Python thông thường. |
| `doctor.py` | `--json` tùy chọn | Probe Python system/venv, idaq, tồn tại scripts, verdict; có chạy subprocess/import package khi được gọi. |
| `mkvenv.sh` | đường dẫn venv tùy chọn | Tạo venv, pip upgrade/install, smoke import và AArch64 context. Không khóa phiên bản. |
| `selftest.sh` | VMPPY/IDAQ environment | Sinh fixture tạm, grep assertions, optional IDA, PASS/FAIL cuối; không phải bộ test semantic toàn diện. |

### TSV chung và khác biệt parser

Hợp đồng tài liệu: `seq TAB absolute_address TAB RVA TAB "asm" TAB read_JSON TAB write_JSON TAB mem_JSON [TAB bytes_hex]`. Register và address values thường là chuỗi `0x...`; parser uppercase keys, nhưng không xác thực schema đầy đủ (`pcode_lift.py:225-257`; `trace_slice.py:34-80`). seq là chỉ số occurrence động, không chỉ là địa chỉ.

- Parser lifter trả **dict theo RVA**, dòng sau đè dòng trước cùng RVA (`pcode_lift.py:256`). Loop/đa lần gọi mất occurrence và trộn trạng thái nếu dùng như trace đầy đủ. Slicer giữ list theo thứ tự thực thi.
- Lifter tra ea/RVA rồi fallback bằng asm-text đầu tiên (`529-534`), có nguy cơ khớp nhầm cùng mnemonic/operands tại địa chỉ khác. Không có chứng thực module identity/rebase tự động.
- Slicer giữ byte-column sau khi xóa ký tự không phải hex (`75-78`); không kiểm tra độ dài/chẵn trước downstream `bytes.fromhex`.
- Lifter đọc mem nhưng fold hiện không sử dụng mem. Classifier giữ mem trong Insn nhưng phân loại chủ yếu dựa register pre-state, không dùng đó làm bộ nhớ chính xác.
- Absolute/RVA/base phải nhất quán do người dùng cung cấp. Không nên nói “đã chống ASLR” chỉ vì tài liệu khuyến cáo RVA: classifier dùng `row['abs']`, lifter dùng RVA, dump slicer bỏ tuyệt đối.

## 4. Lifting và mô hình hai đường IR

`ARCH_IDS` hỗ trợ tên arm64/aarch64, x64/x86-64, x86, arm; tất cả LE (`pcode_lift.py:28-44`). pypcode bắt buộc ngay import; Keystone tùy có, bỏ qua được với --bytes (`48-57`, `99-100`, `148-149`). Toàn bộ dòng có địa chỉ → assembly từng lệnh tại đúng địa chỉ; x86/x64 không có địa chỉ cũng assembly từng lệnh và tiến theo độ dài byte. ARM/AArch64 không địa chỉ → assembly cả khối rồi cắt 4 byte (`93-145`); giả định không có directive/pseudo sinh khác độ dài, không hỗ trợ Thumb từ CLI.

Lifter giữ một Context, tạo bảng `(offset,size)→name` và name→tuple có lowercase alias (`175-188`). `lift_block` chia `ctx.translate` bằng IMARK; với một --bytes dài nhiều lệnh, mọi instruction cùng nhãn asm `<bytes>` (`203-220`). LOAD/STORE space marker không được sửa trong đối tượng read-only: `_normalize_space_marker` chỉ ghi marker; `render` in operand đầu thành `(ram)` (`191-201`, `481-487`). Vì vậy normalization này là ở serialization, không phải biến đổi semantic IR.

Gen1 là danh sách P-code gốc. Gen2 tạo wrapper ConstVN, không thực thi CPU, không sửa gen1. Với từng instruction: tách env read/write; ưu tiên const_out đã sinh trong chính instruction; thay register source từ read; tính op toàn const; cuối cùng ép register output bằng write (`364-478`). `const_out` reset mỗi instruction: tránh dùng unique của lệnh khác. Mismatch giá trị tính và write chỉ thêm note, không fail. Khi --mode gen2, report vẫn dựng gen1, chỉ stdout ẩn gen1 (`521-550`).

**Bất biến nên giữ:** byte/arch/base đúng; source là pre-state, destination là post-state; unique cần scope instruction và định nghĩa theo thứ tự; alias cùng offset không có nghĩa mọi width có thể thay thế tương đương; gắn occurrence chứ không chỉ RVA.

**Giới hạn độc lập:** `_eval` liệt kê nhiều op nhưng không thực hiện toàn bộ; INT_DIV/SDIV/SUBPIECE/BOOL_NEGATE/LESSEQUAL... có trong whitelist nhưng rơi về None (`262-268`, `279-330`), tức thường không fold chứ không nhất thiết fold sai. Ngược lại INT_SRIGHT và INT_SLESS dùng signed-64 bất kể input width (`304-306`, `322-325`); negative 8/32-bit không được diễn giải đúng. Shift mask `b & 0xFF` không phải semantics P-code tổng quát. `_lookup_reg` zero-fill từ narrower alias (`386-401`) không an toàn cho trạng thái đọc x86 AL/AX→RAX; ARM64 quy tắc ghi W→X không biện minh cho suy luận đọc mọi alias.

## 5. Anchor và luồng màu

`address_roots` lần ngược unique trong một instruction, dừng depth>8; candidate đếm roots của LOAD/STORE input[1], không input[0] (`varnode_anchor.py:56-99`). `find_def_in_insn` lấy **định nghĩa đầu tiên** trùng triple trong cả instruction, không định nghĩa gần nhất trước use. Nếu có write lặp hoặc flow P-code nội bộ thì không phải SSA hoàn chỉnh.

`mark_colors`: seed cùng offset tất cả size; ordinary op hợp input colors, input không màu xóa output; LOAD đổi màu address c→cval; STORE ghi event ngay tại thời điểm đang quét (`102-168`). classify ưu tiên ip rồi regf rồi table (`171-195`). Đây là provenance taint, không chứng minh địa chỉ đó thực sự là VM IP/regfile/table.

--auto chỉ chọn ba candidate tần suất cao, gán ip nếu có read+store, table cho candidate cuối, còn lại regf; có thể nhiều ip, mất view do candidate theo offset+size (`246-262`). Seed ban đầu đồng bộ alias không đồng nghĩa mọi lần write sau đồng bộ sibling: cset chỉ cập nhật triple. Không có memory-taint map, CFG fixed point, kill unique tại IMARK hoặc validation anchor theo semantic template. Thuyết minh “P-code là SSA” phải hiểu hạn chế: raw register/unique có reuse, không có SSA-renaming tổng quát ở script.

## 6. Trace collector, slicing và thống kê

Tracer phụ thuộc Linux x86-64 ABI `user_regs_struct`, glibc `libc.so.6`, fork/exec/ptrace, `/proc/PID/mem`, os.pread, quyền ptrace và Capstone (`trace_x86.py:20-55`, `169-179`). Không chạy native Windows/macOS; không tự xử lý mọi thread/clone/signal/anti-debug. Nó single-step toàn bộ loader dù chỉ ghi cửa sổ, có giới hạn số bước và finally kill tiến trình con (`188-283`). Không phải sandbox an toàn cho mẫu lạ.

Pre-state decode rồi step và đọc post-state; explicit register operand được union với `regs_access`; parent mapping giúp R8..R15 và subregister; RIP/EFLAGS có thể được ghi (`58-110`, `228-250`). Tài liệu “trace không có flags/memory” không đúng cho collector này: có hỗ trợ lấy EFLAGS và memory theo access; nhưng folding tên RFLAGS so với SLEIGH từng flag vẫn là vấn đề riêng.

`mem_operand` chỉ lấy memory operand đầu, cộng disp/base/index; thiếu segment FS/GS, và RIP-relative dùng RIP hiện tại thay vì địa chỉ lệnh kế tiếp (`123-134`). Memory luôn 8 byte; một key ghi before hoặc after nếu thay đổi, không có access type/width hoặc cặp before-after (`204-206`, `251-257`). Không đủ để suy ra toàn bộ memory semantics hoặc chứng minh không có write nếu before==after. Phát biểu upstream rằng Capstone `regs_access()` “chỉ báo implicit” là mô tả kinh nghiệm upstream, không phải điều đã xác minh về mọi phiên bản API; vòng union explicit có trong code nhưng không chứng minh phát biểu tổng quát.

Slicer nhận indirect theo mnemonic và hình thức operand, không chứng minh provenance từ dispatch table (`trace_slice.py:92-110`). Call indirect bình thường cũng có thể bị coi là dispatch. `ret` không phải boundary trong hàm này. fold_bl dùng stack return addresses, ARM +4, x86 +5 cố định; chỉ đúng một số encoding call x86. Source hiện đã phân nhánh arch và cảnh báo stack chưa đóng/fold quá mức (`144-192`), vì thế ghi chú về lỗi cũ jl/BL không được kể như mọi đường code hiện tại vẫn mắc đúng lỗi lịch sử đó.

### Lỗi bookkeeping mới cần lưu ý

`split_handlers` tạo block có slice `[start:i+1]` nhưng **entry lấy rows[i+1]**, tức gán dữ liệu đoạn trước với tên/entry đoạn sau (`113-130`). Sau đó dump sử dụng entry làm tên nhưng ghi slice trước (`239-250`). Hotspot đang đếm arrival-next-entry, không nhất thiết mô tả đúng block n/dispatch cùng record. Tail chỉ thêm nếu `start < len(rows)-1`, làm mất tail đúng một lệnh. Đây là đọc source, chưa chạy fixture mới.

`ip_steps` thực chất đếm `b['n']` (`133-141`): histogram độ dài trace block, không đọc virtual IP trước/sau; không thể tạo negative VIP steps. Nhãn stdout “块长=IP步进; 负数是跳转” (`227`) sai với đại lượng được tính. Không nên dùng nó xác nhận phân bố slot +1/-10 của tài liệu nguồn.

## 7. Classifier: mô hình, thứ tự và bất biến

`build_segments` dùng absolute address, byte-column ưu tiên, fallback assembly có lỗi thì bỏ P-code lệnh mà không fail (`113-156`). Boundary đặt **trước current indirect-jump**, nên indirect exit thường thành đầu segment sau; khác slicer vốn bao gồm exit ở đoạn trước. Đồng địa chỉ trong current segment cắt fragment. Segment0 luôn bị xem init+dispatch (`819-826`), không kiểm tra trace thực bắt đầu ở init.

DCE: initial live tất cả GPR, EFLAGS không pre-live; side-effect STORE/branch/call/return giữ; CBRANCH ignore_eflag không propagate điều kiện, phù hợp phân tích **đường trace đã đi**, không là chứng minh mọi đường (`161-296`). Key liveness bỏ size. Memory STORE không DSE, LOAD chỉ sống nếu destination live. GPR_OFFS_ARM và RSP_X86 là assumptions kiến trúc, không bản đồ lấy động từ lifter.

Tự dò: vmRegBase lấy STORE sau CALL đến BRANCHIND/RETURN và chọn cửa sổ 20*8 dày nhất; classifier lại xét 32*8 slot. vmCode vote LOAD register có giá trị trong trang địa chỉ đã thực thi; bytecode không bắt buộc nằm trong trang đã thực thi, nên đây là heuristic chứ không định lý. vmStack vote roots STORE và RSP. per-segment vmCode dùng mapped code pages, khoảng cách khỏi RSP và loại regfile; dùng global fallback (`301-461`). `_eval_vn` depth12, const/register và COPY/ADD/SUB/extensions hạn chế, INT_SEXT không sign-extend thật (`474-499`). `trace_varnode` provenance giới hạn cùng instruction, có ngưỡng sâu, không SSA multi-block (`502-578`).

Thứ tự classifier (`641-751`):

1. vPopReg: STORE regfile + LOAD stack.
2. vPushReg: STORE stack + LOAD regfile.
3. vPushImm: STORE stack + LOAD code, không regfile LOAD; implementation còn chặn regfile STORE qua biến vreg_load.
4. vReadMem/vWriteMem: semantic S/L đúng 1/3 hoặc 2/2; đếm theo provenance stack/code.
5. vLogicalOp: regfile STORE, ít nhất hai regfile LOAD, không stack STORE được phát hiện; code **không loại stack LOAD** dù docs nói không tham gia stack.
6. vExit: live LOAD>=7, STORE=0, **không yêu cầu RETURN**.
7. unknown.

Slot = aligned `(addr-vmreg_base)//8` trong cửa sổ 32 slots; dùng pre-state cụ thể nên chỉ là quan sát đường trace. unknown vẫn có slots_read/written khi phân loại thông thường. fragment/init thiếu các field đó và vẫn được cộng histogram/tổng percentage, trái cách nói “không tham gia thống kê” trong reference.

### Các lỗi/độ lệch classifier thấy trực tiếp

- **Cache đóng băng trạng thái:** cache key `(addr,asm)` lưu cả Insn.regs/mem của occurrence đầu, sau đó tái sử dụng object (`132-153`). Khi cùng handler chạy với register/slot khác, snapshot không cập nhật. Byte thay đổi cùng addr+asm cũng không nằm trong key. Do đó khẳng định “slot unknown vẫn luôn đúng” không có cơ sở tổng quát.
- **DCE chia sẻ trạng thái:** Op.dead cũng nằm trong object cache dùng giữa segments; main tính eliminate_dead cho tất cả segment rồi mới classify (`782-784`, `815-838`). Một segment khác có thể sửa dead flags trước classification segment trước; live_counts cũ không còn đồng bộ flags hiện tại. Đây là aliasing tĩnh, tác động phụ thuộc việc địa chỉ/lệnh được lặp.
- **Early-removal không thể hoạt động như mô tả:** `found_alive = all_flag = False` (`198`); hàm chỉ gán all_flag=False, không bao giờ True, rồi `if not(found_alive and all_flag): continue` (`219`). Nhánh đánh dead ở 222-246 không tới được theo luồng bình thường. Không chỉ “có thể thiếu flags”, mà optimization được quảng cáo không chạy.
- **Offset 0 bị coi false:** checks `if vdr`, `if vso`, `if vmcode_off` (`509-515`) và `... [0] or vc/vdr` (`794-795`) làm RAX offset0 không được nhận như anchor bình thường. Cần sentinel None thay vì truthiness.
- **vmStack offset vote:** off_reg chỉ tăng cho root RSP (`414-428`), không phải offset-register còn lại trong `[rsp+reg]`; downstream có thể nhận RSP là vmstack_off. Chú giải “hai kiểu đều tự dò được” quá mạnh.
- Docs nói loại stack trước regfile nhưng hai vòng vPopReg/vPushReg dùng `_vmreg_hit` trực tiếp (`668-687`); cửa sổ runtime chồng nhau chưa được loại thống nhất. Không thể kết luận phần classified luôn đáng tin chỉ vì unknown cao.
- JSON `vmstack` lấy vstack_off (vso), không direct vdr mà người dùng đã chỉ định (`876-881`); thiếu direct anchor làm output khó tái hiện hoàn toàn context.

## 8. Compression: DSL không đồng nghĩa bảo toàn ngữ nghĩa kiến trúc

Các lớp thực có: normalize bỏ comment/address, tách Label; mnemonic map; register pool; repeated hex constants K0 và symbols $0; sequence dictionary DCT/`^n`; EF đánh dấu lệnh có side effect (`compact.py:43-336`). Sequence candidates 3..6 dòng, tránh qua BLK, thay hai giai đoạn, giữ lại definition được dùng. Decode mở sequence tối đa 8 vòng, từ chối unresolved `^n`, inverse register/mnemonic/constant/symbol và shift (`341-404`).

Roundtrip so normalized render/label, không so addresses, bytes, effects hay CPU behavior (`407-427`). Metadata có mapping nhưng standalone decoder vẫn dùng bảng hardcoded của phiên bản code. Tỷ lệ chars không bao gồm toàn bộ sidecar/markdown dictionary và không là tỷ lệ token model (`426-427`, `495-509`).

**Các phát hiện chắc chắn từ source:**

- W→X (`155-165`) xóa operand width ARM64, không phải alias đổi tên giữ semantics. Ví dụ đọc/ghi 32-bit so với 64-bit và số byte load/store khác nhau. Roundtrip có thể PASS vì cả hai vế cùng normalize mất thông tin. Cảnh báo cũ được xác nhận và cần nói mạnh hơn “chỉ text normalization”.
- x64 register pool chứa duplicate code `rax→a` và `ax→a`, `rbx→b` và bx... (`71-77`); `build_inv` **raise ngay duplicate** (`170-177`), và encode/decode đều gọi nó (`308`, `345`). Với pool hiện tại, toàn bộ đường x64 codec bị chặn trước input cụ thể; chưa chạy nhưng control flow tĩnh rõ.
- ARM mnemonic collision `bl`/`blr→jl` (`55`), inverse setdefault lấy `blr` vì đứng trước bl (`347-348`). Direct BL có thể decode thành BLR; --verify có thể bắt mismatch vì normalize không normalize mnemonic này. `eor/xor`, `b/jmp`, `mvn/not`, `test/tst` cũng có collision không được phân arch.
- “L5 address differential” chưa có: normalize parse address vào Line.addr nhưng encode không serialize addr hay delta (`123-151`, `313-324`), roundtrip bỏ addr. Đây là xóa address, không codec giữ address.
- EF vẫn qua enc_operands, mnemonic mapping và sequence extraction (`318-327`); cờ ef ở decoder không dùng để bảo vệ nội dung (`383-403`). Không phải opaque envelope bảo toàn nguyên văn như comment hứa.
- Unknown mnemonic được pass-through `inv_mn.get(code,code)` (`388`), thiếu const table có thể để nguyên K0; không có từ chối mọi ký hiệu lạ. Chỉ unresolved sequence/inverse-pool collision có hard rejection. Điều này trái `references/pitfalls.md:53`.

## 9. Proof model và kiểm tra độc lập các nghi vấn cũ

### Mô hình thực

ClaimParser tokenizes số/id/operators, recursive descent; top eq/ne, shift, add/bitwise cùng precedence, multiplication một lần, unary, funcs và LOAD brackets/calls (`z3_verify.py:53-289`). Precedence không phải C/Python; cú pháp `<= >= < >` có token nhưng không evaluator tương ứng; `!` unary có nhánh nhưng tokenizer không nhận. Variables theo tên, register width lấy lifter, không có mapping v0→register tự động. Infix operators không áp adapt_width như named FUNCS.

SymExec tạo MEM Array BV64→BV8 và vals keyed triple; memory little-endian Select/Store; register chưa viết thành symbolic input theo SLEIGH name lower. write_reg cập nhật sibling cùng offset: narrower write→fresh upper bits, không tái tạo chính xác mọi x86/ARM64 zero-extension trừ khi P-code tiếp tục ghi rộng (`294-379`). Aliases đầu vào khác width không bị ràng buộc chung một register value.

Hàm main lấy target từ phần trước `==` hoặc --target; lấy truth từ register cuối, chỉ compile **RHS** bằng memory cuối se.mem; nếu khác width zero-extend bên hẹp; hỏi solver `truth != rhs` (`550-588`). Vì vậy không kiểm tra output memory, exceptions, termination, branch effects, full register state hoặc whole-block observational equivalence. Equality input mem và post-state mem cần phân biệt rõ, hiện claim LOAD đọc memory sau các STORE của block.

### Bảng xác minh nghi vấn và giới hạn kết luận

| Nghi vấn | Bằng chứng chính xác | Kết luận được phép |
|---|---|---|
| Unsupported không bắt buộc downgrade | se.unsupported được đưa vào report ở 559-560; UNSAT→PROVEN 592-594; chỉ in cảnh báo 616-619 | Xác nhận. Unsupported ngoài cone target có thể vô hại, nên không nói mọi proof bị vô hiệu; nhưng không có kiểm chứng độc lập cone đó và unsupported có thể làm stale state. |
| Stop không dừng block | `step` append stop rồi return 392-394; `run` vẫn lặp toàn bộ op/instruction 381-385 | Xác nhận. Không có path constraints, chọn nhánh, CFG hay dừng tại branch. Cần input straight-line nghiêm ngặt, không chỉ tin tên “block-level”. |
| SUBPIECE bỏ byte offset | 422-425 chỉ Extract low bits từ ins[0], không đọc ins[1] | Xác nhận cho offset khác0; offset0 vẫn đúng trường hợp này. Không khẳng định mọi subregister extraction đều sai. |
| LOAD cache thiếu width | key chỉ addr.sexpr 395-403, mem_read nbytes=out.size | Xác nhận. Mixed-width cùng expression giữa các STORE có thể nhận BV width cũ/exception hoặc mô hình sai. STORE có xóa cache 408, nên không lặp cáo buộc cache bất biến qua write. |
| Timeout status/exit lệch | UNKNOWN(->FUZZED) 609; diff đặt report.differential nhưng không nâng report.status; exit map 621-623 | Xác nhận. stdout có thể FUZZED/REFUTED nhưng mã ngoài là4. Không có đường gán top-level FUZZED nên exit3 không tới từ main hiện tại. unknown của solver cũng không nhất thiết chỉ timeout. |
| Compression width normalize | compact 155-165, roundtrip 413-417 | Xác nhận mất width; PASS normalized text không là proof architecture semantics. |
| Bootstrap thiếu Capstone | mkvenv 13-24 chỉ pypcode/keystone/z3; tracer import 27-31 | Xác nhận trực tiếp, README install comment nói có capstone nhưng script không cài. |

### Các vấn đề bổ sung trong verifier

1. **STORE có lỗi API tĩnh:** `val` là Z3 expression nhưng `val.size // 8` ở 407 dùng method thay vì `val.size()`; TypeError khi tới STORE với BitVecRef chuẩn. Đây không phải kết quả đã chạy. Đồng thời CALLOTHER có output=None có thể dereference out.offset/out.size ở 459-461 trước _set kiểm tra None.
2. **`!=` được chấp nhận rồi nghĩa bị bỏ:** parser cho eq/ne và main chấp nhận cả hai (`161-167`, `571-573`) nhưng solver luôn kiểm tra truth!=RHS, không dùng tag ne hay LHS AST. Với --target, LHS thậm chí có thể là biến khác; không có kiểm tra consistency target/LHS. Claim “x != expression” có thể được báo PROVEN theo equality thực sự được kiểm tra.
3. **Variable rotate trở thành zero:** ROL/ROR trong FUNCS dùng shift simplified constant nếu có, ngược lại0 (`72-75`). Không báo UNVERIFIED cho variable rotate, dẫn tới claim semantics khác biểu thức người dùng.
4. **Compare/BOOL width:** INT_EQUAL/LESS... trả BV1, bất kể output.size; BOOL_NEGATE dùng bitwise ~ thay vì logical normalization (`430-452`). Có thể sort mismatch khi consumer kỳ vọng byte. Carry/scarry là fresh flags và unsupported, không mô hình hóa CPU flags hoàn chỉnh.
5. **Partial-register upper bits:** write_reg dùng fresh name theo offset/size không theo lần write (`353-362`); có nguy cơ đồng nhất upper unknown giữa write khác nhau, và không hỗ trợ high-byte alias offset khác. Input RAX/EAX/AL biểu tượng tách rời nếu chưa được write. Exact proof cần alias invariant chứ không chỉ tên giống.
6. **Missing opcode giữ state cũ:** unknown cuối step chỉ append unsupported (`465`), không havoc output. Một target đã có giá trị trước unsupported write có thể vẫn bị xem là giá trị cũ, và UNSAT vẫn nhận PROVEN.
7. **Differential không là emulator:** `concrete_eval` substitute/simplify chính hai biểu thức Z3 (`478-514`), không chạy CPU/Unicorn hoặc semantics độc lập. Nó không phát hiện sai mô hình chung. Nếu một số trials không concretize được thì vẫn ghi tổng trials như đã xét; parser.var dùng width mặc định cho internal vars chưa biết có thể lệch sort. Memory arrays không được sinh concrete memory states hoàn chỉnh. Tham số timeout_note không dùng.
8. **Input errors chưa theo exit5:** docstring hứa code5 (`33`), nhiều SystemExit(string)/argparse/exception không được map về5. Không có machine-readable evidence record được ghi ra ở cuối, dù report chứa truth_expr/claim_expr và model.

**Ranh giới chứng minh phù hợp:** chỉ chấp nhận phát biểu tương đương một target khi byte/arch/base đúng, input alias được ràng buộc đúng, path thật straight-line, mọi op trong cone được mô hình đúng với width/endian, trạng thái memory đã định nghĩa rõ và claim semantics được parse đúng. Source hiện chưa tự kiểm tra đủ các điều kiện đó.

## 10. Đọc toàn bộ references: đóng góp và phần chưa triển khai

| Tệp | Nội dung đã đọc và cách sử dụng hợp lý |
|---|---|
| `ir-foundations.md` | IR/varnode, IMARK, memory space marker, unique reuse, pre/post folding, trace shadow, địa chỉ PC-relative, anchor colors, mẫu VM32 slots/record0x30, microcode. Những offset và bố cục này là sample-specific. Câu “raw P-code tự cung cấp SSA/rename đầy đủ” quá mạnh so với scripts. |
| `trace-driven-handlers.md` | Dispatch pattern, trace layout, ordinary/control/composite/CALL handlers, nested BL và lựa chọn output. Các bước reverse-taint, structured semantic IR, function-boundary recovery là hướng phương pháp, không được CLI tự động làm hết. Tuyên bố fixed dispatch cần định chuẩn mẫu, không suy thành mọi indirect jump đều là dispatcher. |
| `llm-z3-pipeline.md` | DSL, roundtrip, CEGIS, proposer/verifier, instructor/few-shot/counterexample library và anti-symbolic caveats. Chưa có instructor/CEGIS agent, deletion certificates hoặc contract composition. Differential thực hiện trong Z3 AST, không emulator độc lập như diễn giải ở dòng123. |
| `pipeline-engineering.md` | Full vs hybrid/O3, giữ memory side effects, giữ dual-edge thông tin, không tạo fake condition, tên placeholder khác API, static import vs dynamic calls. Những pipeline Rust/LLVM/IAT kể trong nguồn không hiện diện như implementation trong repository này. |
| `pitfalls.md` | Tổng hợp A(IR), B(VM), C(LLM), D(pipeline), E(kỷ luật). Nhiều cảnh báo có giá trị, nhưng A9/A10 không bao trùm tracer x86 hiện có; C5 strict decoder chưa đúng code; B9 ghi kinh nghiệm lỗi cũ khác source đã sửa một phần. |
| `environment.md` | Arch/Python/package/IDA snapshot, offset SLEIGH, trace sources, tools tùy chọn. Không dùng snapshot này để khẳng định môi trường Windows hiện tại chạy được; capstone “nonessential” không áp cho trace_x86. |
| `harness.md` | Thiết kế probe per-semantics, noinline/fixed seed/so output, packing self-check và hình thái handler x86. Harness engineering directory nằm ngoài checkout, nên chỉ là tài liệu lịch sử. Các đoạn về license/runtime là nội dung đã đọc, không được triển khai hay chuyển thành chỉ dẫn bypass trong báo cáo này. |
| `handler-classes.md` | vmCode/VSP/regfile, hai kiểu stack, thứ tự 7 predicates, DCE/votes và giới hạn ARM. Source không đáp ứng hoàn toàn early-removal và stack-exclusion đã mô tả; fragment vẫn vào histogram. |
| `related-tools.md` | Tự mô tả ba project VmpHelper/DisassembleVmp/vmp3-import-fix, GPL methodological inspiration, LLVM/IAT gaps. Không xác minh độc lập source/version/star count của ba project trong nhiệm vụ này. Bảng so sánh về chỉ4 loại/no-dead đã lạc hậu với classifier hiện có. |
| `papers.md` | Bốn bài Kanxue 292911/293002/292120/292370; sáu bước WOOT; bảng vị trí lý thuyết và 29 mục tài liệu về virtualization, MBA, synthesis, SMT, LLM và related tools. Đây là danh mục upstream, không phải bản sao nội dung bài báo đã được thẩm định bibliographic hay reproducibility. |

Không đưa lại quy trình đăng ký/licensing, sửa sản phẩm bảo vệ hay thao tác DRM. Nghiên cứu này dừng ở cấu trúc source, tính đúng đắn mô hình và khả năng tái lập bằng chứng.

## 11. Evals, selftest và ma trận bằng chứng

`evals/evals.json` có bảy scenario E1..E7: handler semantics, slicing, compression, refutation, pipeline honesty, fake branch refusal, environment triage. Đây là prompt/expected behavior/negative examples/covers, không có measured score hoặc executable semantic oracle. E2 yêu cầu BL folding không nhắc arch guard; E7 nói IR/Z3 đều mất khi không pypcode nhưng bỏ trường hợp byte-input không Keystone. `how_to_run` vẫn nói31 assertions.

Selftest đầy đủ đã đọc: fixture ARM16 instructions/trace, nested-call trace17 rows, toy compression nhỏ, 3 solver claims XOR/rotate, optional IDA /bin/ls, x64 assembly/folding, classifier fixture với override (`selftest.sh:33-249`). `need/absent` chỉ grep output; nhiều subprocess exit không kiểm tra trực tiếp do không set-e (`15`, `23-27`). Grep thành công không là chứng minh semantic, absent có thể PASS khi subprocess thất bại/không tạo output phù hợp. IDA có thể SKIP nên số PASS tùy môi trường. Test không chạy tracer, doctor/mkvenv, mixed-width memory, STORE verifier, SUBPIECE offset khác0, unsupported proof gate, branch semantics, variable rotate, !=, x64 compact, classifier repeated-state/offset0/early-removal. Những khoảng trống này giải thích vì sao các lỗi tĩnh không nhất thiết bị bắt bởi test có sẵn.

### Inconsistency register

| Khẳng định/nguồn | Đối chiếu source và giới hạn |
|---|---|
| README dòng16/59 nói37, SKILL54 và evals3 nói31, matrix165/168 nói41 | Đếm bằng chương trình từ source: 41 vị trí assertion nếu gồm IDA tùy chọn, 40 nếu bỏ IDA. Con số41 khớp số vị trí hiện tại, không xác nhận PASS=41. README37 và evals/SKILL31 là số cũ. Chi tiết số dòng ở coverage metadata. |
| Matrix selftest depends=[] (166) | Shell phụ thuộc bash/grep/mktemp và Python venv packages; optional IDA. [] không phải khả năng test pure-stdlib. |
| README14 liệt kê capstone được cài | mkvenv15 không có capstone. environment12 coi tùy chọn chỉ đúng cho subset scripts. |
| Matrix observed handler-classifier reliable subset, unknown91.6%/85% | Không có dataset/confusion matrix/manual labels trong checkout, và cache/DCE/offset0 có lỗi; unknown rate không là precision measurement. |
| Matrix x86-real known_limits143-144 và related-tools95-96: chỉ4 loại/no-dead | Đã có vmp_classify bảy loại và Op.dead. Đây là snapshot cũ, không mô tả commit một cách nhất quán. |
| Matrix trace-slice17→13; trace-driven112 nói40→36 | Fixture hiện tại17 dòng; số lịch sử có thể từ fixture khác, không có provenance để nối chúng. Không gọi là cùng run. |
| Matrix codec45 instructions761→476 | Fixture toy trong selftest hiện khác quy mô; không có artifact output gốc để tái lập con số đó trong static review. |
| Matrix proof model “block-level, MULTIEQUAL/CALLOTHER unsupported” | Stop không stop, unsupported không gate, STORE API lỗi và CALLOTHER output=None nguy cơ crash. Documentation boundary rộng hơn implementation. |
| Evidence IDA MAX_INSNS guard có tác dụng | Source chỉ break while, không break outer for (`ida_microcode.py:82-100`): sau khi chạm cap, mỗi block sau có thể vẫn append thêm một instruction. MATURITY được khai báo30 nhưng không truyền vào gen_microcode72. Không phải hard cap hay maturity override hoạt động. |
| Evidence `vmp-harness` script là `VMP-unpack/vmp-lab` | Đường dẫn ngoài repo; không source probe/log/binary trong inventory hiện tại. Các claim compiler/VMP/toolchain hiệu năng không độc lập xác minh được. |
| CLI/JSON “CI-ready” | z3 verifier không xuất JSON và timeout code sai; nhiều script không schema-version, target identity/hash hay provenance dataset. Có thể tích hợp tùy chỉnh, chưa phải contract CI đầy đủ. |

Ma trận gồm các capability pcode-lift-gen1/gen2, varnode-anchor, trace-slice, compact-5layer, z3-verify, ida-microcode, doctor, trace-x86, vmp-harness, x86-64-real-vmp, handler-classifier, selftest. Các mục “methodology_claims_from_sources” cũng trộn observed/inferred theo tác giả; chúng không kèm raw run id/input hash/command+stdout/full exit/commit cho mỗi claim. Báo cáo này không đổi những nhãn đó thành sự thật đã kiểm chứng.

## 12. Dependency, platform và licensing

- Pure stdlib thực sự: compact và trace_slice. pcode_lift/anchor/classifier cần pypcode; Keystone chỉ cho input assembly. z3_verify còn cần z3-solver. Byte input không bảo đảm opcode đều modeled.
- Linux tracer cần Capstone, glibc x86-64, ptrace/procfs; không dùng Unicorn dù docs so sánh emulator. ARM trace từ unidbg/device là ngoài repository.
- POSIX bash/venv/bin assumptions ở mkvenv/selftest/doctor; doctor chỉ lấy modules của venv để verdict dù probe system thành công (`doctor.py:54-61`, `78-93`). Verdict tracer không kiểm tra Linux ABI/ptrace; verifier availability không xét Keystone khi asm, classifier matrix nói capstone nhưng script không import trực tiếp capstone.
- IDA microcode cần môi trường IDAPython + Hex-Rays license/architecture support + idaq ngoài repo, không chỉ cài Python package. Địa chỉ string `_as_ea` luôn parse base16 (`ida_microcode.py:34-37`), END chỉ dùng khi không tìm được function; input range không phải override cắt function phổ quát.
- Không có requirements/lockfile/pyproject trong inventory; mkvenv pip không pin version nên snapshot package4.0.0/0.9.2/5.1.0 trong docs không được bootstrap bảo đảm.
- LICENSE là MIT đầy đủ (`LICENSE:1-21`), copyright2026 wul7chaosN, cần giữ notice. `handler-classes.md:97-106` và script14 nói implementation độc lập chỉ mượn methods từ GPL projects; đây là khai báo upstream, không phải cuộc kiểm toán provenance/license của code ngoài. Không suy ra license các dependency, IDA hay mẫu thương mại là MIT.

## 13. Bất biến kiểm toán và hướng xác minh sau này

Các điều kiện kiểm toán nên được lưu thành kiến thức, **không thực hiện trong nhiệm vụ này**:

1. Gắn source commit và digest input, arch/language-id, module base, occurrence seq; giữ raw bytes xuyên suốt các tầng, không dùng text roundtrip thay byte-equivalence.
2. Unique phải scope instruction và order-sensitive; các biểu thức source/destination phải phân pre/post; không cache runtime snapshot dưới key chỉ address.
3. Alias width/offset và endian phải đúng ISA; không normalize W/X hay AL/AX/RAX như cùng giá trị toán học.
4. Boundary record entry/slice/exit phải cùng handler; histogram native instruction count không được gọi VIP delta.
5. Classification là heuristic, phải lưu anchor context/ranking/profile và unknown; cần precision/recall trên ground truth, không suy từ tỷ lệ unknown.
6. Codec cần injective maps theo kiến trúc và metadata grammar-version, phải giữ address nếu tự nhận L5 address codec. Proof xóa lệnh không tương đương roundtrip text.
7. Solver cần semantics supported rõ ràng, unsupported cone gate, path handling thực, memory pre/post tách rời, invariant alias, explicit full output contract. UNSAT không chữa được mô hình sai.
8. FUZZED cần oracle độc lập và thống kê số trial concretize thực; status/stdout/exit/JSON phải khớp. CEGIS/lưu counterexample là phương pháp, chưa có vòng tự động trong repo.

## 14. Khoảng trống đọc và khoảng trống kiểm chứng

**Không có khoảng trống đọc nội dung tệp trong checkout ngoài `.git` ở thời điểm inventory.** Coverage đánh dấu fully_read chỉ nghĩa đọc hết text source, không phải toàn bộ assertions đã đúng. Mọi tệp đã được đọc theo batch hoặc phân trang liên tiếp.

Khoảng trống bằng chứng: không chạy tests/scripts/mẫu theo yêu cầu; không có dynamic traces/logs/harness source ngoài repo; không tải dependency, không kiểm tra API thực theo version, không xác minh upstream articles/related repos/bibliography. Vì vậy phát hiện static được phân loại rõ, không tự tạo số PASS, solver verdict hay benchmark. Các thủ tục DRM/licensing trong tài liệu được nhận diện là nội dung nguồn nhưng không vận hành hoặc lặp lại thành hướng dẫn.
