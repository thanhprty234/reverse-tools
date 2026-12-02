# VMP Devirtualization Playbook (P-Code, Varnode Anchors & VMP2/VMP3 Architecture)

Distilled from two audited reference corpora without importing their buggy scripts or large binary archives:
- `wul7chaos/vmp-reverse-skill` (`212e7ce9`, MIT; local source in `{{RT}}/VMP-Research/repos/vmp-reverse-skill`)
- `CKCat/VMProtect-2-Reverse-Engineering` (`db2457ed`, VMP2 MIT C++ subprojects; 89.5 MB binary archive and VS2019/LLVM builds excluded)

---

## 1. Core Invariants (Non-Negotiable)

1. **Anchor at SLEIGH varnode `(space, offset)`, not register name or runtime value.**
   Each VM-protected function can assign different host registers to `VIP`, `VSP`, and `VREG` (e.g., `r9`/`r11` in one function, `rbx`/`r8`/`rsi` in another). Alias widths (`RAX`/`EAX`/`AX`/`AL`/`AH`) share parent offset `0`. Never use truthiness on register offsets (`RAX` offset is `0`!).
2. **Scope `unique` varnodes strictly per `IMARK`.**
   SLEIGH reuses `unique` offsets across instructions. Never carry a `unique` definition or color across an instruction boundary, and always take the most recent write before use.
3. **Separate pre-state (`read_regs`) from post-state (`write_regs`) in trace folding.**
   Inputs read pre-state; outputs bind post-state. Preserve occurrence order across loops rather than collapsing traces by address key.
4. **Architecture discipline (`x64` vs `arm64`).**
   Never apply ARM64 BL-folding heuristics on x86-64 (`jl` is a conditional jump; x86 handlers chain via direct `jmp` rather than self-calls).
5. **Strict proof discipline.**
   Do not synthesize fake `cmp`/`jcc` branches without recorded flags. Treat `PROVEN`, `REFUTED` (with concrete hex counterexample), and `UNVERIFIED` as the only admissible equivalence outcomes (`vm_assist.py pcode-prove` / `mba-check`). Any unsupported op (`CALLOTHER`, etc.) inside the target register cone forces `UNVERIFIED`.

---

## 2. Local P-Code & Z3 Workflow (`scripts/vm_assist.py`)

```powershell
$RT = '{{RT}}'
$Py = "$RT/venv-re/Scripts/python.exe"

# 1. Identify dispatcher, monotonic + fetch-base vIP register, and handler runs from trace
& $Py "$RT/scripts/vm_assist.py" analyze-trace "trace.jsonl" --json

# 2. Lift handler bytes (or --asm) to Gen1 SLEIGH P-code, optionally folded with trace
& $Py "$RT/scripts/vm_assist.py" pcode-lift --bytes "4983e901f6d0410fb6014430d8" --arch x64 --trace "trace.jsonl"

# 3. Track varnode-offset anchors & rank memory-base root registers
& $Py "$RT/scripts/vm_assist.py" varnode-anchor --bytes "4983e901f6d0410fb6014430d8" --seed r9=vip --auto --json

# 4. Formally prove or refute a simplified semantic claim via Z3 over straight-line P-code
& $Py "$RT/scripts/vm_assist.py" pcode-prove --bytes "4983e901f6d0410fb6014430d8" --claim "al == (LOAD8(r9 - 1) ^ r11b)" --json

# 5. Standalone MBA equivalence check / simplification
& $Py "$RT/scripts/vm_assist.py" mba-check "(x ^ y) + 2*(x & y)" "x + y"
& $Py "$RT/scripts/vm_assist.py" mba-simplify "(x | y) + (x & y)"
```

---

## 3. VMP Architecture Reference (VMP2 Baseline -> VMP3 Delta)

### Execution Cycle
1. **`vm_enter`:** pushes host GP registers + `RFLAGS`, establishes `VSP` (virtual stack pointer), decrypts initial bytecode offset, loads `VIP` and rolling decryption key (`BL`/`R11B`/etc.), jumps to first handler.
2. **Handler body:** fetches encrypted opcode/operand via `VIP` (`add`/`sub` depending on `exec_type` — VMP2/VMP3 vary direction per VM entry), applies rolling-key transforms, executes stack-machine operation on `VSP`/`VREG`, updates rolling key.
3. **`calc_jmp` / Dispatch:** fetches next encrypted handler offset (or handler table index), decrypts target VA, jumps via indirect `jmp reg` / `jmp [reg]` / `push+ret`.
4. **`vm_exit`:** pops restored host registers and `RFLAGS`, returns to native code.

### Rolling-Key Decryption Transforms (`vmprofiler` baseline)
Operand/opcode decryption chains compose invertible 1/2/4/8-byte operations in forward/inverse order:
`add`, `sub`, `xor`, `inc`, `dec`, `neg`, `not`, `rol`, `ror`, `bswap`.

### Handler Family Reference (VMP2 Canonical <-> VMP3 P-Code Triage)

| Canonical VMP2 Family | Stack / Register / Memory Effect | VMP3 P-Code Triage Class (`unknown` kept explicit) |
|---|---|---|
| `LREGQ/DW/W/B` | `LOAD` from `vmRegFile` slot -> `STORE` onto `VSP` | `vPushReg` (`STORE` stack + `LOAD` regfile) |
| `SREGQ/DW/W/B` | `LOAD` from `VSP` -> `STORE` into `vmRegFile` slot | `vPopReg` (`STORE` regfile + `LOAD` stack) |
| `LCONST*` (zx/sx) | `LOAD` immediate from `VIP` stream -> `STORE` onto `VSP` | `vPushImm` (`STORE` stack + `LOAD` code, no regfile `LOAD`) |
| `READQ/DW/W/B` (+ `GS`) | Pop address from `VSP` -> `LOAD` memory -> push value | `vReadMem` (semantic `1 STORE / 3 LOAD` gate) |
| `WRITEQ/DW/W/B` (+ `GS`) | Pop address + value from `VSP` -> `STORE` to memory | `vWriteMem` (semantic `2 STORE / 2 LOAD` gate) |
| `ADD`, `NAND`, `SHL/SHR/SHLD/SHRD`, `MUL/IMUL/DIV/IDIV` | Pop operands from `VSP`, compute result + flags, push result + `RFLAGS` | `vLogicalOp` / arithmetic (`regfile STORE`, `>=2 regfile LOAD` or stack ALU) |
| `PUSHVSP`, `POPVSP`, `LFLAGS`, `RDTSC`, `READCR*/WRITECR*` | Stack pointer / flags / timestamp / control-register transfer | Specialized / `unknown` (record live `LOAD`/`STORE` profile) |
| `JMP`, `CALL`, `VMEXIT` | `JMP` reloads `VIP`; `CALL` bridges native API; `VMEXIT` pops >=7 host regs | `vExit` (`live LOAD >= 7`, `STORE == 0`, return/exit) |

### Scope Boundary (VMP2 vs VMP3)
- VMP2 static profilers (`vmprofiler`/`vmdevirt`) assume VMP2 handler patterns and do **not** emit VMP3 IL.
- VMP3 increases handler mutation, dead/opaque code, MBA obfuscation, and per-function host register allocation — always calibrate anchors per VM entry, inspect unknown segments empirically, and prove stripped expressions via `pcode-prove`.
