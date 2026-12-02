# Devirtualization-Vmp-Sample — nghiên cứu tĩnh sâu

## 1. Phạm vi, định danh và mức chứng cứ

- Checkout: `D:/VMP-Research/repos/Devirtualization-Vmp-Sample`.
- Commit đã đọc: `66e179ca29704e2f89357e3d7f6a76146fd5a906`.
- `git status --porcelain=v1` rỗng trước nghiên cứu. Không sửa checkout; không import/chạy bất kỳ script, mẫu EXE hay mã repository nào. Chỉ dùng parser nghiên cứu độc lập để đọc văn bản, đếm và đối chiếu dữ liệu.
- Toàn bộ 17 file ngoài `.git` là văn bản; đã đọc toàn văn 7 script Python, README và 7 artifact nhỏ/trung bình. Hai artifact lớn `trace.txt`, `steps.txt` được parse **toàn bộ** để kiểm tra cấu trúc và thống kê, nhưng chỉ đọc/nghiên cứu ngữ nghĩa các đoạn đại diện: coverage ghi `partial`, không đánh đồng việc máy quét hết dòng với việc con người/mô hình hiểu từng sự kiện. `handlers_asm.txt` đã đọc đủ 878 dòng hiển thị, nhưng bản thân nó chỉ là trích lọc ngắn của disassembly, không phải toàn bộ handler.
- Tất cả trích dẫn `file:Lx-Ly` dưới đây là đường dẫn tương đối trong checkout/commit trên. Dòng là dòng nội dung sau giải mã BOM; `read_file` đôi khi tính thêm dòng trống cuối, vì vậy dùng số dòng có nội dung. Các ảnh README là URL ngoài checkout, chưa tải/xem; không dùng nội dung ảnh để suy luận.
- `handlers_asm.txt`, `lift.txt`, `out.txt` mã hóa UTF-16LE BOM; các file còn lại đọc UTF-8. Đây là dữ kiện quan trọng với parser ngoài repo: không mặc định mọi `.txt` là UTF-8.

**Kết luận chính:** đây là case study một đường chạy của chương trình Hello World, gồm bộ ghi trace theo địa chỉ cố định, bộ trình bày thao tác bộ nhớ và bộ **thay thế `main` viết tay**. Không có compiler từ VM bytecode/IR sang native, không có chứng minh tương đương, không có đủ input để tái lập kết quả. Các số liệu artifact khớp nhau đáng kể nhưng không chứng minh chúng được tạo bởi đúng phiên bản script hiện tại.

## 2. Bản đồ dữ liệu và các thành phần

```text
Mẫu PE được nhắc tới nhưng không có trong checkout
  ├─ vmtrace.py → trace / handlers / handler_ctx / steps / rets / vip
  │                └─ stdout lịch sử trong out.txt (bằng redirect bên ngoài)
  ├─ disasm.py → stdout disassembly địa chỉ người dùng cung cấp
  ├─ classify.py + handlers.txt → disassembly đầu mỗi handler duy nhất
  ├─ classify2.py + handlers.txt → trích lọc toán hạng r11 / [r10
  │                                 └─ handlers_asm.txt phù hợp định dạng này
  └─ devirt_inject.py → EXE đầu ra được nhắc tới nhưng không có
                            └─ devirt_verify.py → stdout, không có log riêng được lưu
steps.txt tại đường dẫn máy tác giả → lift.py → stdout (lift.txt là bản redirect lịch sử)
```

Không tồn tại cạnh `lift.txt → devirt_inject.py`: injector không mở `steps.txt`, `lift.txt`, `handlers.txt` hay `out.txt`. Tên gọi “lift” và “generate recovered code” trong README không biến hai công đoạn này thành pipeline dịch tự động. Chứng cứ: `lift.py:L3-L19,L59-L75`; `devirt_inject.py:L4-L14,L21-L63`.

### Danh mục toàn bộ file

| File | Dòng nội dung | Vai trò / độ phủ |
|---|---:|---|
| README.md | 294 | Đọc hết; tài liệu tác giả, có tuyên bố mạnh hơn mã |
| vmtrace.py | 205 | Đọc hết; loader tối giản + hooks + serialize |
| disasm.py | 33 | Đọc hết; viewer Capstone, không CFG |
| classify.py | 26 | Đọc hết; viewer handler đầu tiên theo thứ tự xuất hiện |
| classify2.py | 22 | Đọc hết; viewer lọc chuỗi toán hạng |
| lift.py | 75 | Đọc hết; parser + hàm suy luận không được gọi + formatter |
| devirt_inject.py | 111 | Đọc hết; emitter thủ công riêng mẫu và writer PE |
| devirt_verify.py | 54 | Đọc hết; smoke emulator không oracle |
| handlers.txt | 113 | Đọc hết; dãy đích dispatch |
| handler_ctx.txt | 113 | Đọc hết; 6 cột context |
| rets.txt | 167 | Đọc hết; cạnh sau instruction có byte đầu C2/C3 |
| vip.txt | 2 | Đọc hết; VIP/dword tại hook dispatcher đầu |
| out.txt | 184 | Đọc hết; stdout lịch sử, UTF-16LE |
| lift.txt | 114 | Đọc hết; header + 113 hàng, UTF-16LE |
| handlers_asm.txt | 878 | Đọc hết; 88 nhóm trích lọc, UTF-16LE |
| steps.txt | 4236 | Parse tất cả, đọc sâu mẫu đầu/cuối và chuyển VM; partial |
| trace.txt | 29002 | Parse tất cả, mẫu đầu/cuối/callout/dispatch; partial |

## 3. `vmtrace.py`: entry, trạng thái máy và giới hạn mô hình

### 3.1 Loader, địa chỉ và điều kiện ban đầu

`PE` là tên file tương đối, entry mặc định là địa chỉ VM stub cố định chứ không phải PE AddressOfEntryPoint; LIMIT lấy đối số đầu, mặc định 300000 (`vmtrace.py:L6-L9`). PE được map ở ImageBase trong header, kích thước làm tròn trang; headers và raw section data được chép vào Unicorn x86-64 (`L11-L22`). Không có Windows loader thật, CRT startup, TLS callback, nạp DLL hay thực thi relocation ở base khác. Không thiết lập permission từng section: mô hình bảo vệ trang của PE không được tái dựng.

Stack 32 MiB có đỉnh `0x70000000`; RSP khởi tạo `0x6ffff000`, cách đỉnh 4096 byte, **không ở giữa stack** như README:L130 mô tả (`vmtrace.py:L24-L29`). Map TEB/PEB tổng 8192 byte, ghi GS base, TEB Self, con trỏ PEB và BeingDebugged bằng 0 (`L31-L38`); đây không phải mô phỏng hệ điều hành/anti-debug hoàn chỉnh. Zero 15 GPR còn lại (`L72-L76`), không phục hồi snapshot register/flags/XMM từ một tiến trình thật.

Chạy thẳng VM entry không thực hiện `call main → vm_entry`. Không có return address thật do caller đẩy vào stack và không có sentinel return được ghi rõ ràng. README:L67-L75 cho thấy entry sửa ô `[rsp+8]` sau `pushfq`, tức mã phụ thuộc ngữ cảnh stack đầu vào. Trace thu được vẫn là đường chạy của **ngữ cảnh giả lập này**, không mặc nhiên là mọi ngữ cảnh runtime hợp lệ. RFLAGS và các phần trạng thái khác dựa vào mặc định Unicorn; script không ghi lại một hợp đồng đầy đủ về chúng.

### 3.2 Import và đối tượng giả

Map vùng stub 4096 byte; mỗi import function nhận một slot cách nhau 8 byte trong IAT. Import có tên chứa `?cout@` được coi là data import và trỏ tới object giả `0x51000000`, có field đầu trỏ tới một trang hợp lệ (`vmtrace.py:L40-L58`). Đây là so khớp substring, không phải mô hình hóa hệ kiểu C++ hay vtable/stream đúng ABI.

Hook code trong vùng stub lấy return từ `[RSP]`, tăng RSP 8, ghi RAX=0 rồi nhảy về caller; chỉ lưu tên API (`L61-L70`). Không đọc chuỗi, không tạo stdout/cửa sổ thật, không thực hiện `strlen`, không sửa buffer/out-parameter, không mô hình hóa các volatile register hay last-error đúng API. Ví dụ `strlen` luôn trả 0 có thể đổi đường đi trong ostream; danh sách API giống nhau trong môi trường stub không chứng minh console thực sự in đúng. Số slot không được kiểm tra chống tràn vùng stub; phù hợp 78 import được ghi trong `out.txt:L1` nhưng không tổng quát.

### 3.3 Hook trace và ý nghĩa thật của “handler”

- Mọi instruction hook append RIP vào `trace` (`vmtrace.py:L86-L103`). Trace chứa địa chỉ, **không** chứa instruction bytes, toàn bộ register, flags hay memory snapshot.
- VM→native được nhận diện bằng chuyển khỏi khoảng địa chỉ tĩnh `[0x140025000,0x140274000)` (`L84,L89-L93`), không bằng phân tích call instruction. Vì vậy các điểm tiếp tục native cũng được đếm là callout.
- RET event dùng **byte đầu tiên** C2/C3 để nhận diện và lấy instruction tiếp theo làm target (`L94-L100`); không phải decoder đầy đủ, có thể bỏ sót RET có prefix và không chứng minh target là return ngữ nghĩa thay vì computed dispatch.
- Hook `0x14003EE4E` đọc R10 và 4 byte little-endian tại đó, lỗi đọc thì `None` (`L105-L112`). Hai lần hit hook không đồng nghĩa chỉ hai handler.
- Hook hai site cố định ghi `RDI`, R10, R11, RBP, RSP. Bản `steps` chỉ giữ site/h/R10/R11, không giữ key hay RSP (`L114-L125`). `h` là giá trị thanh ghi tại hook, không phải kết quả classifier phát hiện opcode.
- RD/WR chỉ được ghi khi **địa chỉ bắt đầu** ở trong `[r11_snapshot-0x100, r11_snapshot+0x400]`; VI khi địa chỉ bắt đầu trong `[0x14001D000,0x140021000)`. Không kiểm tra toàn bộ span của access, không theo dõi R11 thay đổi trong handler, bỏ qua truy cập bên ngoài cửa sổ (`L127-L142`). Các đọc VI được ưu tiên hơn RD do `if/elif`.
- Quan trọng: hook READ append tham số `val` callback, **không** gọi `mem_read` lấy dữ liệu thực. Trong artifact, cả 1785 RD và 642 VI đều có giá trị 0. Không được coi đây là bằng chứng bộ nhớ thực sự toàn zero. Hook WRITE có 46 giá trị âm; file không chuẩn hóa mọi write về unsigned theo width. `steps.txt:L15` đã ghi một giá trị khác 0 mà các read liên quan ở `L21-L23` vẫn là 0; xem mã `vmtrace.py:L127-L140`.
- `cur` không bị đóng ở biên API/native. Mọi memory event đến hook tiếp theo có thể bị gán vào step đang mở, dù không còn trong đúng handler. Bản serialize nhóm tất cả RD trước WR trước VI nên **mất thứ tự thời gian liên loại**, dù mỗi list giữ thứ tự nội bộ (`L187-L195`). Thiếu instruction RIP gắn với event; không dựng được dataflow chính xác chỉ từ file này.

Cả instruction count của Unicorn và hook count đều giới hạn theo LIMIT (`L101-L102,L145`). “returned without exception” có thể chỉ là dừng do budget, `emu_stop`, hoặc chạm địa chỉ kết thúc 0; không phân loại nguyên nhân. Exception bị in ra rồi vẫn viết artifact (`L144-L158,L181-L205`), không có footer đánh dấu trace hoàn chỉnh hay exit code thất bại bắt buộc.

## 4. Ba viewer: hiểu đầy đủ nhưng không nhầm với phân tích ngữ nghĩa

### `disasm.py` (33 dòng)

Loader PE fast_load, Capstone x86-64. Hàm `read` tìm section chứa RVA, giới hạn số byte theo `max(VirtualSize, len(raw_data))`, trả `None` nếu không map (`L4-L15`). Mỗi đối số dạng VA hex hoặc VA:count, count thập phân; mặc định 40; đọc tối đa 16*count byte và dừng sau count instruction (`L17-L33`). Không parse symbol, không resolve branch, không chạy CFG hay bỏ junk sau unconditional jump, không biết bytes bị thay đổi lúc emulation. Địa chỉ sai format/PE thiếu có thể ném exception; không validation count dương.

### `classify.py` (26 dòng)

Cùng section-reader nhưng miss trả bytes rỗng. Đọc từng hàng `handlers.txt` thành hex, dedupe giữ thứ tự, thống kê tổng/unique và số lần dùng, disassemble tuyến tính tối đa `n_insn`, mặc định 8 (`L9-L26`). Không gán ADD/PUSH hay suy luận semantic: tên “classify” ở đây chỉ là cách tổ chức disassembly. Khi n_insn lớn, chuyển toàn bộ byte đã đọc thành list trước khi cắt; không stop theo branch/return.

### `classify2.py` (22 dòng)

Reader gọi `pe.get_data` trực tiếp, lỗi thì bytes rỗng (`L9-L13`), không section-bound như viewer trước. Mỗi địa chỉ unique đọc 3200 byte, lấy tối đa 200 instruction đầu. Chọn bằng phép tìm chuỗi `r11` hoặc `[r10` trong op_str rồi in tối đa 9 instruction (`L15-L22`). Đây không phải taint tracking: không chọn alias r11d nếu phép match khác biểu diễn? Thực tế substring `r11` **có** chọn r11d/r11w/r11b, nhưng các alias r10d không tự động trúng điều kiện `[r10`; các sử dụng R10 ngoài memory operand bị bỏ. Instruction trung gian quyết định giá trị/flags cũng bị bỏ; các dòng liền nhau trong output không nhất thiết liền trong chương trình. `handlers_asm.txt` có header `== VA (n=count) ==`, mỗi nhóm tối đa 9 dòng, khớp formatter này; không có provenance command để khẳng định đã chạy chính xác phiên bản nào.

## 5. `lift.py`: formatter trace, không phải lifter có IR

1. Đường dẫn STEPS tuyệt đối còn sót từ máy tác giả; không trỏ mặc định tới `steps.txt` cùng checkout (`lift.py:L3`). Parser regex đọc trường site/h/R10/R11; RD/WR/VI parse địa chỉ và value hex, width decimal (`L6-L19`). Không schema/version, không kiểm tra index STEP liên tiếp, thiếu field/line sai gây lỗi; RD trước STEP làm `cur` chưa hợp lệ.
2. Bảng OPS có ADD/SUB modulo 64-bit, XOR/AND/OR và ADC/SBB với carry **luôn là 1**, không lấy cờ CPU (`L21-L29`). Các toán tử bitwise không áp mask ở đây; dữ liệu âm sẽ có ngữ nghĩa số nguyên Python chứ không mặc định bitvector 64-bit.
3. `infer` dedupe read width 8 theo (address,value), thử quan hệ với zero, NOT, shift một bit; rồi thử mọi cặp read/write width 8 và mọi toán tử, trả match đầu (`L31-L57`). Nó không kiểm tra flags, width khác, alias, full effect hay nhiều input độc lập. Nhánh đầu dễ gán ADD khi write bằng read, và với read callback toàn zero thì suy luận càng không đáng tin.
4. **Không có lời gọi `infer`** trong đường chạy thực. Vòng in chỉ dùng FAM hardcode bốn địa chỉ ADD và hai IMM/PUSH, SITE hardcode hai dispatcher (`L59-L75`). Vì vậy README:L288 nói runtime arithmetic inference đang xác định semantics là mô tả không khớp code thực thi.
5. Cột `byt` là chênh R10 giữa hai context liên tiếp nếu cùng site; lần đầu/đổi site ghi 0, không phải instruction length hay chiều dài bytecode đã decode (`L65-L68`). Trampoline dùng R10 làm giá trị khác, dẫn tới số âm/cực lớn tại `lift.txt:L53-L86`; không dùng cột này làm parser bytecode.
6. Chỉ in tối đa bốn write width 8 trong cửa sổ R11, giữ cả write tạm bị ghi đè; bỏ mọi read, VI, flags, write 1/2/4 byte và write thứ năm trở đi (`L69-L75`). Đây là bảng quan sát, không có SSA, control flow, typing hay output machine code.

Đối chiếu độc lập toàn bộ 113 hàng với context/steps theo định dạng formatter cho **0 sai khác** (bỏ trailing whitespace). Chỉ 10 hàng có FAM label, và chỉ 156 trong 345 write width 8 được hiển thị. Sự khớp là bằng chứng provenance định dạng, không xác nhận nhãn ADD/IMM đúng ngữ nghĩa.

## 6. Tương quan artifact, số liệu và những điều chúng không chứng minh

### 6.1 Định dạng chính xác

| Artifact | Record | Nguồn |
|---|---|---|
| trace.txt | một RIP hex không tiền tố / dòng | `vmtrace.py:L196-L198` |
| handlers.txt | một RDI target hex / dòng, không unique | `L181-L183` |
| handler_ctx.txt | `site target r10 r11 rbp rsp`, sáu số hex | `L184-L186` |
| steps.txt | `STEP index site=... h=... r10=... r11=...`; các dòng `RD/WR/VI addr width value` | `L187-L195` |
| rets.txt | `origin target`, hex | `L199-L201` |
| vip.txt | `r10 dwordhex` hoặc `r10 ?` | `L202-L204` |
| out.txt | stdout summary và handler sequence, không schema | `L59,L159-L180,L205` |
| lift.txt | header và hàng tóm tắt width cố định | `lift.py:L64-L75` |
| handlers_asm.txt | header VA/count + tối đa 9 instruction đã lọc, không instruction VA | `classify2.py:L18-L22` |

Các số trong steps có thể âm dưới dạng `-hex`; callback READ val không phải memory read-value. VI là khoảng địa chỉ tác giả chọn, không có metadata PE trong file chứng minh nó thuộc `.pdata`.

### 6.2 Kiểm tra toàn bộ bằng parser độc lập

- `trace.txt` có 29002 instruction; 28558 nằm trong VM range, khớp `out.txt:L3,L56`. Đầu là VM entry (`trace.txt:L1-L8`), cuối là `0x1401738cc` (`trace.txt:L29002`), không phải một dấu kết thúc được gắn nhãn.
- 113 context/handler/step; target trong mọi hàng handlers bằng cột thứ hai context, và site/h/R10/R11 mọi STEP bằng context tương ứng. Có 88 target unique; phổ biến nhất `0x1401f8da3` sáu lần. `handlers.txt:L63,L79-L83`; `out.txt:L62,L71-L183`.
- 79 site `0x14003efa5`, 34 site `0x140025279`. Các đoạn context là main 0–50, trampoline 51–84, main 85–112 (`handler_ctx.txt:L1-L113`).
- 167 cặp RET đều tìm thấy trong tập cạnh RIP liên tiếp của trace. Đây là kiểm tra sự hiện diện, không chứng minh mọi cặp là function return hay mapping duy nhất khi địa chỉ lặp. `rets.txt:L1-L167`; nguồn detector `vmtrace.py:L94-L100`.
- `vip.txt:L1-L2` là `14001e405 3ff1e67f` và `14001e291 65f1e0ab`; hook dispatcher chỉ xuất hiện ở `trace.txt:L96,L23549`, phù hợp `out.txt:L61`. Không nhầm hai VIP này với VIP bước đầu `0x14001e452` (`handler_ctx.txt:L1`).
- 4123 memory records: 1785 RD, 1696 WR, 642 VI. Theo width: RD có 1385 byte/22 word/31 dword/347 qword; WR có 1224 byte/51 word/76 dword/345 qword; VI có 305 byte/7 word/303 dword/27 qword. Không step nào hoàn toàn rỗng; ở trampoline nhiều step chỉ còn VI vì cửa sổ R11 đã không trỏ stack VM.
- 88 header `handlers_asm.txt` khớp thứ tự unique và toàn bộ số lần dùng với handlers/context. Vì output lọc operand nên việc một nhóm ADD không có instruction `add` không phải phản chứng đơn lẻ; đồng thời trích lọc đó không đủ xác nhận ADD.

### 6.3 Các tương quan tiêu biểu có dòng cụ thể

**Push/địa chỉ và bảng lift:** `steps.txt:L14-L19` (STEP 1) có write `0x140012382` tại `0x6fffeff8`, write 0 tại `0x6fffeff0`; khớp context hàng 2 và `lift.txt:L3` với `[r11-8]`, `[r11-16]`. STEP 2 `steps.txt:L20-L30` chuyển R11 sang `0x6fffeff0`, ghi lại các giá trị; `lift.txt:L4` chọn nhãn ADD bởi FAM, không bởi inference. Không có đủ read-value thật để chứng minh phép toán.

**Đổi vai trò register:** `handler_ctx.txt:L51-L53` chuyển từ R10=`0x14001e6f0`, R11 gần stack sang R10=`0xffff2ac3`, R11=`0x2e9b6409`, trong khi RBP=`0x14001e17d`. `steps.txt:L3681-L3683` có VI tại `0x14001e17c/178`, tức gần RBP chứ không gần R10 snapshot. Nhóm ASM trampoline có truy cập `[rbp + ...]` (`handlers_asm.txt:L519-L538,L599-L628`), nhất quán với **thay đổi vai trò** VIP/key/base giữa các VM hoặc phase; chưa đủ PE để chứng minh ánh xạ đầy đủ. Khẳng định “R10 luôn VIP, R11 luôn VM register base” là sai với chính artifact.

**Site trampoline không phải nhảy tức thì:** với 79 main-site, RIP tiếp theo bằng target ghi lại. Với cả 34 trampoline-site, còn RIP trung gian `0x14002527e` trước target. Ví dụ `trace.txt:L17804-L17806`: `0x140025279 → 0x14002527e → 0x14002561e`, khớp `handler_ctx.txt:L52`. Vì vậy không mô tả hai site đều là cùng primitive `jmp rdi` chỉ dựa vào tên hook; thiếu bytes để xác minh instruction tại site thứ hai.

**Biên native:** parser tìm đúng sáu cạnh được ghi trong `out.txt:L64-L69`:

| Dòng trace origin→target | Ý nghĩa quan sát |
|---|---|
| L13588→L13589 | `0x140043248 → 0x140011424` (README gọi JMC check) |
| L13610→L13611 | `0x1401fc64e → 0x1400123a0`, native continuation |
| L16420→L16421 | `0x140047803 → 0x140011348`, cout thunk theo README |
| L16843→L16844 | `0x1401fc573 → 0x1400123b5`, continuation |
| L23441→L23442 | `0x14002930a → 0x50000000`, stub MessageBoxW theo out log |
| L23454→L23455 | `0x1401fc5d9 → 0x1400123c3`, continuation |

`out.txt:L66` ghi cout giả và địa chỉ chuỗi; `L68` ghi đối số MessageBox, nhưng **không dump nội dung chuỗi**. Liên kết VA→string dựa vào README:L184-L198; không thể đọc bytes `.rdata` vì EXE thiếu. Chỉ `devirt_inject.py:L45-L47` chứa chuỗi literal thật. Không lấy native continuation `0x1401fc5d9 → 0x1400123c3` làm chính lệnh gọi MessageBox; log có cạnh stub rõ ràng trước đó.

**Step kéo dài qua phase:** STEP 50 chiếm `steps.txt:L3252-L3680`, có 428 events (130 RD,181 WR,117 VI), kéo đến trước trampoline context. Đây là minh họa bucket “từ hook đến hook”, không đảm bảo một virtual instruction đơn nhất. STEP 84 `L3858-L3884` đã có VI ở `0x14001e291`, tương ứng VIP dòng 2, trước khi STEP 85 main bắt đầu `L3885`.

**Đuôi exit:** `steps.txt:L4199-L4206` ghi caption VA `0x14001ac38`; khớp `lift.txt:L113`. STEP cuối `L4207-L4236` chứa nhiều read callback zero và write tạm trong quá trình khôi phục stack; ASM nhóm cuối có `mov rsp,r11` (`handlers_asm.txt:L869-L878`). Không có snapshot final full-state hoặc trace instruction bytes để chứng minh exit semantics.

### 6.4 Dấu hiệu khác phiên bản / provenance chưa đủ

`out.txt:L184` ghi output tại đường dẫn tuyệt đối máy tác giả, trong khi `vmtrace.py:L9` hiện ghi `trace.txt` tương đối. Tương tự `lift.py:L3` giữ đường dẫn tuyệt đối. Chưa có manifest hash sample, timestamp command, full environment hay phiên bản script tạo từng artifact. Điều này không bác bỏ artifact nhưng cấm suy luận “checkout hiện tại đã được chạy thành công trên máy này”. README:L136 và log là bằng chứng lịch sử, không phải test đã rerun.

## 7. `devirt_inject.py`: tái dựng thủ công khác khôi phục compiler

Đã đọc toàn bộ emitter, fixup và PE writer; không chạy, không biến mô tả này thành hướng dẫn can thiệp phần mềm thương mại.

- Mọi địa chỉ quan trọng, tên input/output và ImageBase đều hardcode (`devirt_inject.py:L4-L12`). Các target được chú thích “recovered from VM trace” nhưng script không tự tìm/recover chúng. Không kiểm tra hash/sample identity trước khi thao tác.
- `emit` chỉ nối byte, `ripfix` tạo placeholder 4 byte và lưu (offset,kind,target); không assembler backend hay IR (`L21-L30`). Chuỗi hành vi cố định là cout với literal, MessageBox với literal, trả zero (`L32-L47`). Không có phụ thuộc dữ liệu từ trace/lift, không sinh branch theo input, không phục hồi các handler chưa biết.
- Xếp code và chuỗi trong buffer mới, tính địa chỉ chuỗi rồi điền displacement relative; Capstone chỉ in disassembly của phần code đã tạo (`L49-L68`). In được disassembly không xác nhận code có semantics đúng. `struct.pack('<i')` phát hiện ngoài miền signed 32-bit bằng exception, nhưng không có fallback/thông báo riêng.
- PE writer đọc raw, kiểm magic PE32+ và còn chỗ section header bằng assert, append vùng data được align, thêm section executable/read-only, tăng số section và SizeOfImage (`L70-L98`). Không cập nhật checksum, chứng thư số, CFG/load-config, unwind/exception metadata cho function mới, SizeOfCode, hay xác minh tổng thể PE. Signature nếu có không còn đáng tin sau sửa; không có phân tích signature của sample vì thiếu file.
- `rva_to_off` dùng section gốc và max(VirtualSize,RawSize); RVA trong virtual tail không nhất thiết có backing byte thật. Script không xác nhận bytes/function prologue tại `main`, không chứng minh branch overwrite đúng mẫu, không có rollback/transaction (`L100-L110`). Đây là nhận xét về rủi ro writer, không là recipe patch.
- Relative references nội ảnh có thể bảo toàn displacement nếu tất cả cùng slide; nhưng ImageBase cố định và target VA cố định làm generator riêng mẫu. Không có rebasing test, loader thật hay unwind/exception test. “ASLR-safe” ở README:L258 là tính chất thiết kế dự kiến của tham chiếu tương đối, không là kết quả đã đo cho toàn executable.
- Stack frame emitter được chọn thủ công theo x64 calling convention; verifier khởi tạo RSP mod16=0 dù entry function sau CALL thực thường mod16=8. Trừ 0x28 trong môi trường entry giả không kiểm tra đúng alignment call-site thực tế; stub cũng không bắt lỗi ABI. Xem `devirt_inject.py:L32,L42-L43`, `devirt_verify.py:L16-L18,L49`.

**Phân biệt cần giữ:** tác giả có thể đã quan sát và tái dựng hành vi mẫu bằng tay; repo chứng minh có mã viết lại hành vi dự định đó. Nó không chứa bằng chứng rằng hành vi này là toàn bộ semantics của chương trình bảo vệ, cũng không “biên dịch `lift.txt` thành native”. README tự thừa nhận hướng generic vẫn là mở rộng tương lai (`README.md:L284-L288`), nhưng câu “semantically equivalent” vẫn vượt bằng chứng hiện có.

## 8. `devirt_verify.py`: smoke run, không verifier tương đương

Loader PE map ở preferred ImageBase, raw sections; stack 1 MiB và fake cout; import stubs cùng mô hình return-zero (`devirt_verify.py:L5-L46`). Không TEB/PEB/GS như tracer, không zero GPR tường minh, không thực thi CRT/startup; bắt đầu thẳng địa chỉ `main` cố định, count 200000 (`L48-L54`). Không lấy PE entry mới hay tìm symbol.

Các yếu điểm cụ thể:

1. **Không oracle**: chỉ mở EXE đầu ra, không mở/chạy input bảo vệ để so sánh trong cùng harness; không assert call list/return value/bộ nhớ (`L5,L39-L54`).
2. **Không đối số/nội dung**: `calls` chỉ là tên API, không ghi RCX/RDX/R8/R9 hoặc chuỗi, side effects, số byte output, exception, buffer. Chương trình gọi MessageBox với chuỗi sai vẫn có thể ra cùng log.
3. **Stub che sai lệch**: strlen và mọi import trả zero, cout giả không phải stream thực; đường native lỗi/nhánh bỏ qua có thể trông giống đường hợp lệ. Không chứng minh UI hay stdout.
4. **Không termination oracle**: câu “devirt main ran OK” được in ngay khi emu_start trả về, kể cả hết count; không assert RIP đã return qua sentinel, count chưa cạn, RSP cân bằng hay trạng thái ABI.
5. **Không return sentinel thật**: stack mới zero, không caller; end address 0 có thể làm Unicorn dừng tự nhiên. Không tách trạng thái kết thúc dự kiến khỏi một luồng nhảy tới zero khác.
6. **Không tín hiệu fail bắt buộc**: UcError bị in rồi tiếp tục in calls/RAX; không re-raise/sys.exit nonzero (`L51-L54`). Lỗi loader trước try có thể văng exception, nhưng lỗi emulation trong try không biến thành verdict máy đọc được.
7. Không input đa dạng, path coverage, test relocation/ASLR, mapping permission, TLS, unwind, ABI stack alignment hay OS loader. RAX=0 cũng được emitter cố ý đặt nên không tự chứng minh nguyên bản trả 0.

README:L246-L252 chứa output thành công và kết luận identical; **không có file log verifier tương ứng trong checkout**. `out.txt` là tracer log, không được dùng làm log verifier. Chưa có test thực nào được chạy trong nghiên cứu này.

## 9. Đối chiếu README và bằng chứng

| Tuyên bố tác giả | Phán đoán từ source/artifact |
|---|---|
| lift native code from trace (`README.md:L26`) | Thực tế formatter + FAM cố định, rồi emitter riêng biệt viết tay |
| stack ở giữa; TEB một page (`L130-L131`) | RSP cách đỉnh 4096; map 2 trang chứa TEB và PEB (`vmtrace.py:L24-L38`) |
| count 600000 (`L134`) | Lệnh tài liệu có thể chỉ định; mặc định source 300000 (`vmtrace.py:L8`) |
| 29002/28558,113/88 (`L136,L149-L153`) | Khớp parse artifact; chưa tái lập runtime |
| r10 VIP và r11 VM slots (`L170-L175`) | Đúng phase main quan sát; sai nếu áp toàn trace, phase trampoline đổi vai trò |
| inference xác định semantics (`L288`) | Hàm infer tồn tại nhưng không được gọi; READ val không đáng tin |
| behavior identical (`L252`) | Không so sánh tự động, đối số/side effect/return proof thiếu |
| code ASLR-safe (`L258-L260`) | Relative-reference thiết kế hợp lý nội ảnh, chưa có test slide/loader đầy đủ |
| có EXE đầu ra (`L49`) | Được liệt kê trong tài liệu nhưng không tồn tại trong checkout này |

## 10. Thiếu input, phụ thuộc và giới hạn tái lập

- Không có `VMPTestAndResearch.vmp.exe` hoặc `VMPTestAndResearch.devirt.exe`; không có source C/C++, PDB, IDB hay cấu hình bảo vệ. Không biết chính xác hash/sample provenance/VMProtect build. Không thể kiểm tra bytes, sections, import names/ordinals, literal strings hay actual instruction ở các địa chỉ chỉ qua artifact.
- README:L6-L21 tham chiếu ảnh từ GitHub attachments; ảnh không có trong repository. Không tải hay suy luận nội dung ảnh.
- Không requirements/lockfile/build manifest/setup/test harness hay LICENSE trong 17 tracked files. README ghi Python/Unicorn/Capstone/Keystone versions (`L32-L37`) nhưng source chỉ import `pefile`, `unicorn`, `capstone`; không script nào dùng Keystone. Không kiểm tra cài dependency hay runtime ở host này. Không mặc định public source là có quyền tái sử dụng thương mại.
- Tracer dùng file tương đối, lifter dùng đường dẫn tác giả; ví dụ tài liệu chỉ nói chạy lift, không nhắc phải redirect stdout để tạo `lift.txt` (`README.md:L269-L279`; `lift.py:L64-L75`). Tương tự `out.txt`, `handlers_asm.txt` là artifact stdout có sẵn, không phải output file được script mở trực tiếp.
- Thiếu trace full memory/register, instruction bytes, per-event RIP, flags, callout argument buffer, IR/CFG, handler semantics proof, raw protected/output execution logs và manifest tạo artifact. Một đường trace dù dài vẫn không bao trùm các input/path khác.
- Các giới hạn này chưa được “sửa” bằng cách chạy code: theo phạm vi người dùng, toàn bộ nghiên cứu chỉ là đọc tĩnh và thống kê văn bản.

## 11. Điều có thể dùng lại trong kho tri thức

**Đủ bằng chứng:** schema trace; cơ chế instrumentation theo hook cố định; tương quan context/handler/step; thay đổi register-role giữa phase; lỗi ghi read-value từ tham số callback; formatter không gọi infer; emitter hardcode độc lập lifter; verifier thiếu oracle và verdict.

**Chỉ là giả thuyết hoặc dữ liệu lịch sử:** xref/section name từ IDA; VA→nội dung `.rdata`; semantics thật từng handler; equivalence với protected main; chạy ổn dưới Windows thật/ASLR; artifact được tạo bởi nguyên trạng source hiện tại. Không gộp các lớp chứng cứ này.

Không có hướng dẫn bypass giấy phép hoặc cách gỡ cơ chế cấp phép trong báo cáo. Phần emitter được đánh giá như artifact nghiên cứu mẫu và rủi ro tính đúng đắn, không cung cấp patch recipe hay lệnh tái tạo.

## 12. Artifact báo cáo

- Báo cáo: `D:/VMP-Research/knowledge/Devirtualization-Vmp-Sample-deep.md`
- Coverage manifest: `D:/VMP-Research/knowledge/Devirtualization-Vmp-Sample-coverage.json`

Coverage được đối chiếu với toàn bộ cây file ngoài `.git`, không chỉ README hoặc file tracked một phần. Các parser nghiên cứu độc lập nằm ngoài checkout tại scratch Hermes; chúng chỉ đọc nội dung repository và không import/chạy module của repo.
