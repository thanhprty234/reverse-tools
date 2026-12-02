# Local tool catalog and conditional playbooks

These paths and versions describe the existing Windows installation, not portable prerequisites.
Check the selected executable and its help before relying on a version-specific flag. Read only the
section needed for the target. Commands below are PowerShell; Bash-only notes are explicitly marked.

## 1. Core Tool Catalog

| Tool / Engine | Purpose | Location / Execution Command |
| :--- | :--- | :--- |
| **Sandboxie-Plus** | Isolated Copy-on-Write Sandbox | `& "{{RT}}/Sandboxie-Plus/Start.exe" /box:DefaultBox "<target.exe>"` |
| **Detect It Easy (DIE)** | PE triage, compiler, packer, entropy | `& "{{RT}}/die/diec.exe" -j "<target_file>"` |
| **LIEF Engine** | Low-level PE/ELF parsing & TLS callbacks | `& "{{RT}}/venv-re/Scripts/python.exe" -c "import lief; pe=lief.parse(r'<file>'); ..."` |
| **x64dbg + ScyllaHide** | Dynamic debugging, anti-debug bypass | `"{{RT}}/x64dbg/x64/x64dbg.exe"` (Plugin: `ScyllaHideX64DBGPlugin.dp64`) |
| **Ghidra Headless** | Batch decompilation without GUI | `& "{{RT}}/ghidra/support/analyzeHeadless.bat" <proj_dir> <name> -import <file>` |
| **de4dot-cex** | .NET deobfuscation (ConfuserEx, Agile.NET) | `& "{{RT}}/de4dot/de4dot.exe" "<assembly.exe>"` |
| **JADX** | Android APK / DEX decompilation | `& "{{RT}}/jadx/bin/jadx.bat" -d "<out_folder>" "<target.apk>"` |
| **VMP-Research** | VMProtect devirtualization & P-Code reference corpus | `"{{RT}}/VMP-Research"` (`repos/vmp-reverse-skill` local source; not installed as `.agents/skills/vmp-reverse`) |
| **Rizin** | IDA-free static analysis, patching, diffing | `"{{RT}}/rizin/bin/rizin.exe"` (also `rz-bin`, `rz-find`, `rz-diff`, `rz-asm`, `rz-hash`) |
| **asar** | Electron `app.asar` list / extract / pack | `"{{RT}}/asar/node_modules/.bin/asar.cmd"` |
| **Binwalk** | Firmware signature scan & carve (v2.4.3 in WSL) | `& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/binwalk_win.py" -e "<file>"` |
| **UPX** | Static unpack of UPX-compressed PEs (v5.2.1, on PATH via winget) | `upx -d -o "<out.exe>" "<in.exe>"` — GUARD_CF restrictions described below concern packing, not normal unpacking |
| **unthemidator** | Themida / WinLicense / CodeVirtualizer 3.0–4.0 unpack + VM map | `& "{{RT}}/unpackers/unthemidator/unthemidator.exe" "<t.exe>" --vms-file v.json --imports-file i.json` |
| **unlicense** | Dynamic unpack + IAT unwrap, Themida/WinLicense 2.x–3.x (PE32/64, .NET) | `& "{{RT}}/unpackers/unlicense/unlicense.exe" "<t.exe>"` (runs the sample — sandbox it) |
| **Magicmida** | Themida 3.x auto-unpack, HW-BP bypass, TLS + `.rdata` repair | `"{{RT}}/unpackers/magicmida64/Magicmida.exe"` (GUI; x86 build in `unpackers/magicmida/`) |
| **themida-unmutate** | Static deobfuscation of Themida mutation/trampolines (post-dump) | `& "{{RT}}/unpackers/themida-unmutate/themida-unmutate.exe" "<dump.exe>" -a 0xADDR -o "<out.exe>"` |

---

## 2. Advanced Scripts & Engines (`reverse-tools\scripts\`)

### A. Binary Prompt Guard (`scripts\binary_prompt_guard.py`)
Isolates untrusted binary strings from LLM context and labels extracted text as untrusted data. Regex detection and escaped tags do not neutralize instructions:
```powershell
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/binary_prompt_guard.py" --file "<file>" --strings
```

### B. Differential Runtime Trace Diffing (`scripts\trace_diff.py`)
Computes Trace_A minus Trace_B to pinpoint the **First Divergence Point (FDP)** — a candidate control-flow divergence:
```powershell
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/trace_diff.py" --trace-a "valid.tsv" --trace-b "invalid.tsv" --out "fdp.json"
```

### C. Library Signature Stripping (`scripts\lib_filter.py`)
Annotates library-name, crypto and entitlement candidates while retaining all input records:
```powershell
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/lib_filter.py" --json "funcs.json" --out "filtered.json"
```

### D. Code Property & Call Graph Engine (`scripts\cpg_builder.py`)
Loads supplied graph JSON into NetworkX and generates reachability queries and Mermaid diagrams; no AST/CFG/dataflow extraction occurs:
```powershell
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/cpg_builder.py" --json "graph.json" --find-paths -s "<input>" -d "<verify>" --mermaid
```

### E. Fast Static Triage (`scripts\triage.py`)
Single-command PE/ELF/Mach-O header, mitigation, TLS callback, PDB, section entropy/anomaly, grouped import, crypto-constant, optional DIE (`--die`), and Capstone call-site scan (`--call-scan 0xVA`):
```powershell
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/triage.py" "<target.exe>" --die --json
```

### F. Binary Diff, Patch & Call-Site Verification (`scripts\patch_verify.py`)
Deterministic `diff` (with LIEF offset resolution + Capstone `--disasm`), fail-closed `apply` (precondition byte check + `--expected-sha256` + `--rollback-out`), and `scan-calls`:
```powershell
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/patch_verify.py" diff "<orig.exe>" "<patched.exe>" --disasm
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/patch_verify.py" apply "<orig.exe>" --out "<patched.exe>" --patch 0x1000:7405:EB05 --rollback-out rollback.json --write-sha256
```

### G. VM Trace, SLEIGH P-Code & Z3 Engine (`scripts\vm_assist.py`)
Post-trace dispatcher/vIP/handler segmentation (`analyze-trace`), SLEIGH P-code lifting with trace-folded Gen2 (`pcode-lift`), varnode-offset anchor tracking (`varnode-anchor`), straight-line P-code claim proving (`pcode-prove`), and AST-to-Z3 BitVec MBA equivalence proving/simplification (`mba-check`, `mba-simplify`):
```powershell
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/vm_assist.py" analyze-trace "trace.jsonl" --json
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/vm_assist.py" pcode-lift --bytes "4983e901f6d0410fb6014430d8" --arch x64
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/vm_assist.py" varnode-anchor --bytes "4983e901f6d0410fb6014430d8" --seed r9=vip --auto
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/vm_assist.py" pcode-prove --bytes "4983e901f6d0410fb6014430d8" --claim "al == (LOAD8(r9 - 1) ^ r11b)"
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/vm_assist.py" mba-simplify "(x | y) + (x & y)"
```

Script wrappers that bridge a tool class are documented next to the tool they wrap, in Section 4 —
`scripts/decompile.py`, `scripts/binwalk_win.py`, `scripts/mcp_probe.py`. Use the documented probe for the selected wrapper; do not run unrelated providers.

---


## 3. Packers & Protectors: UPX, Themida / WinLicense

Unpack before static analysis. Everything below lives in `reverse-tools\unpackers\` (prebuilt Windows
binaries, no build step) except UPX, which is on PATH.

### UPX (free, fully static)

```powershell
upx -d -o "<out.exe>" "<packed.exe>"      # restore sections, IAT, exception/unwind metadata
upx -l "<packed.exe>"                     # is it UPX at all?
```

Pitfall: `CantPackException: GUARD_CF enabled PE files are not supported` — a binary carrying `/guard:cf` may be refused for *packing* without `--force`. This is a packing
limitation, not a broken install; unpacking a real UPX sample is unaffected.

A DIE line reading `Packer: UPX (x.y) [NRV, brute]` does **not** mean the header was tampered with —
`brute` only says DIE brute-forced the version field. Run `upx -d` anyway before routing to the
header-repair branch; verify the output headers and existence before claiming success.

`-o` must be a **native Windows path**. A shell `$TMPDIR`/`/tmp` path reaches `upx.exe` untranslated
and it answers `IOException: <path>: No such file or directory` while still exiting 0 — the tell is
an empty output directory, not a non-zero status.

If `upx -d` genuinely refuses, repair the metadata first (restore the `UPX!` magic, fix the
`p_info`/`l_info` sizes and checksum) and retry. `caprinux/uupx` is the *last* resort, not the first
fallback: it ignores that metadata and rebuilds from the `b_info` chain, but **its only release asset
is a Linux ELF**, so it needs a source build (C++) or must run inside WSL. Not installed here.

### Themida / WinLicense / CodeVirtualizer 3.x–4.x — order of attack

Route by **what the tool does to the sample**, not by which one you trust more: `unthemidator`
emulates the stub on its own vCPU rather than starting the target process; this reduces native-execution exposure but does not prove the emulator/parser is isolated; `unlicense` and `Magicmida` both launch the real binary, so those two go inside Sandboxie/VM and
nowhere else. Choose parser/emulator isolation according to the input and installed tool; do not infer it from the tool name.

1. **Triage.** `diec.exe -j "<t.exe>"` → confirm protector and version. If it is VMProtect, check whether `vmp-reverse` is available; otherwise inspect installed VMP-Research/Ghidra P-Code and report the missing capability; if it is plain UPX, stop here.
2. **`unthemidator` first.** No target debugger; it can emit the two artefacts the rest of
   the pipeline needs: `--vms-file` (VM entry list) and `--imports-file` (resolved imports). Bump
   `--vm-depth` to walk nested virtualization; pass `--license-file` for WinLicense `.dat` licences.
   **Invoke it from its own install directory** (`cd unpackers/unthemidator`) and pass the target and
   every output as absolute native paths — it loads `catalog.json` / `catalog_32.json` from its own
   folder, and launched from anywhere else it dies with
   `failed to setup emulator: failed to load ntdll.dll`, which looks like a missing system DLL and is
   actually a missing catalog. Run it using a bounded background process with a log and timeout: emulator init takes ~10 s, the
   decompressor then reports `OEP address - 0x...`, and the Themida runtime stage that follows can
   run for many minutes.
3. **`unlicense` when unthemidator stalls** (2.x/3.x, PE32/64, .NET EXEs). It *executes* the target to
   locate the OEP and unwrap the IAT — run it inside Sandboxie: `Start.exe /box:DefaultBox`.
4. **`Magicmida` when anti-debug wins.** Ships its own `scylla_hide.ini` + `HookLibraryx64.dll` +
   `InjectorCLIx64.exe`; bypasses the Hardware-Breakpoint checks in newer 3.x builds and repairs the
   two things that break after a dump: TLS directory and `.rdata`/`.data` sections.
5. **`themida-unmutate` after the dump.** Needs the addresses of the mutated functions (taken from
   the dump / Ghidra), then collapses trampolines and mutation chains. `--no-trampoline` and
   `--reassemble-in-place` control how aggressive the rewrite is. It cannot run standalone.
6. **Rebuild the IAT** with Scylla (`x64dbg\x64\Scylla.dll`, also x32) if the dump's import table is
   still mangled, then decompile with Ghidra headless.

Honest status: `unthemidator` is validated up to the decompressor on a real Themida 3.x PE32 sample —
it parses the image, bypasses `DebugPort` / `DebugObject` / remote-debugger checks inside the
emulator, decompresses the packed image and reports an OEP inside the original `.text`. Its runtime
stage (import resolution + VM map) is slow and may need a long background run. `unlicense`,
`Magicmida` and `themida-unmutate` are installed with working CLIs but have **not** been validated
end-to-end on a real sample; treat them as "ready to try", not "proven to unpack".

### Verifying an unpacker install — and when to stop

The acceptance bar for a prebuilt third-party unpacker is `<tool>.exe --help` (or `--version`)
exiting 0 when invoked from its installed path, plus the flags the playbook relies on appearing in
that help text. Do not manufacture a protected sample to prove it unpacks: Themida is commercial,
and a real protected fixture is not required merely to establish CLI readiness. Report "installed, unvalidated against a real
sample" and move on — a probe loop that keeps failing to find a fixture is worse than a documented
gap, and the user will call it out as looping.

Install provenance for every unpacker (repos, release assets, versions, refresh recipe) is in
[unpacker provenance](unpacker-installs.md).

---


## 4. Firmware, Electron and IDA-less Static Analysis

### Rizin (replaces IDA for static work)
Rizin is statically linked, needs no install, and covers most of what REA expects from `idaq`:
```powershell
& "{{RT}}/rizin/bin/rz-bin.exe" -I "<file>"           # header: arch, bits, bintype, baddr
& "{{RT}}/rizin/bin/rz-bin.exe" -i "<file>"           # imports
& "{{RT}}/rizin/bin/rz-bin.exe" -s "<file>"           # symbols
& "{{RT}}/rizin/bin/rizin.exe" -Aqc "afl" "<file>"    # analyze + list functions
& "{{RT}}/rizin/bin/rizin.exe" -Aqc "pdf @ main" "<file>"
& "{{RT}}/rizin/bin/rz-diff.exe" -C "<a>" "<b>"       # function-level binary diff
& "{{RT}}/rizin/bin/rz-hash.exe" -a sha256 "<file>"
& "{{RT}}/rizin/bin/rz-find.exe" -x "deadbeef" "<file>"   # signature / pattern search
```
`rizin.exe` is interactive by default — always pass `-q` with `-c` for one-shot commands,
and `-A` when function-level output (`afl`, `pdf`) is needed.

### asar (Electron payloads)
```powershell
& "{{RT}}/asar/node_modules/.bin/asar.cmd" list    "<app.asar>"
& "{{RT}}/asar/node_modules/.bin/asar.cmd" extract "<app.asar>" "<out_dir>"
& "{{RT}}/asar/node_modules/.bin/asar.cmd" pack    "<src_dir>" "<out.asar>"
```
`asar list` prints paths with a leading backslash — strip it before joining to a directory.
Native modules live beside the archive in `app.asar.unpacked\` and are NOT inside `app.asar`;
extract both, then grep `package.json` for `main` to find the real entry point.

### Headless decompiler (`scripts/decompile.py`)
Rizin here ships without rz-ghidra, so `pdg` does not exist and decompilation runs through
Ghidra + PyGhidra instead. Do not try to add `pdg`: rz-ghidra publishes only a source tarball
(~79 MB, meson + ninja + MSVC) with no Windows binary, so the build costs more than it returns.
Install PyGhidra from Ghidra's own bundled wheels so the versions match exactly — resolving it
from a package index is the failure path:
```powershell
$WheelDir="{{RT}}/ghidra/Ghidra/Features/PyGhidra/pypkg/dist"
uv pip install "$WheelDir/pyghidra-3.1.0-py3-none-any.whl" "$WheelDir/jpype1-1.5.2-cp312-cp312-win_amd64.whl" `
  --python "{{RT}}/venv-re/Scripts/python.exe"
```
The script sets `GHIDRA_INSTALL_DIR` itself, defaulting to the sibling `ghidra/` folder; export it
only when driving `analyzeHeadless.bat` or `rea` directly.
First run analyzes the binary (slow); the Ghidra project is cached per file
content hash under `$TMPDIR/pyghidra_cache`, so repeat runs are fast. `--reanalyze` forces
a fresh analysis.
```powershell
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/decompile.py" "<file>" --list --limit 20
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/decompile.py" "<file>" -f main -f WinMain
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/decompile.py" "<file>" --offset 0x140001008
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/decompile.py" "<file>" --all --limit 10 --json --out out.json
```
`--offset` matches a function entry point, not an arbitrary instruction address.
When the REA MCP is alive, prefer its Evidence-carrying call for one function:
```powershell
$env:GHIDRA_INSTALL_DIR="{{RT}}/ghidra"
# Requires Node ^22.23.4 || ^24.22.1 || >=26.12.1 (standalone: {{USERPROFILE}}/AppData/Local/Programs/nodejs/node.exe)
& "{{USERPROFILE}}/AppData/Local/Programs/nodejs/node.exe" `
  "{{USERPROFILE}}/AppData/Roaming/npm/node_modules/rea-agents/scripts/rea.mjs" `
  decompile "<file>" 0x140001008 --provider ghidra
```
Firmware / raw blobs need a language hint (Ghidra builds by default) — import via
`analyzeHeadless.bat -processor <lang>` when auto-detect fails.

### Binwalk (firmware signature scan and carve)
binwalk v2 imports `pwd` and forks, so it cannot run on native Windows; v3 needs a Rust
toolchain. Binwalk v2.4.3 therefore runs inside WSL Ubuntu and `scripts/binwalk_win.py`
bridges Windows paths, quoting and exit codes:
```powershell
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/binwalk_win.py" --selftest
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/binwalk_win.py" "<firmware.bin>"
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/binwalk_win.py" --entropy "<firmware.bin>"
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/binwalk_win.py" -e "<firmware.bin>"
```
Paths are auto-converted `D:\x` -> `/mnt/d/x`. `-e` elevates the WSL call to root, injects a
missing `--run-as=root`, and defaults `-C` to the target's own folder, so extraction output
(`_<name>.extracted/`) appears next to the sample instead of in the current directory.
Pass your own `-C` / `--run-as=<user>` to override. Set `BINWALK_WSL_DISTRO` for another distro.
WSL must be running — the first call after boot pays a ~10 s start penalty.

Two extractor gates block a naive call and both must be satisfied: a non-root run aborts with
"must be run with root privileges", and a root run without an explicit `--run-as` aborts with
"must pass --run-as=root". The wrapper satisfies both — do not strip either half when editing it.
Do not attempt a pip/uv install of binwalk into the Windows venv: it resolves an ancient sdist,
pulls no dependencies, and dies on import. Go straight to the WSL path.

Any other Linux-only RE utility follows the same pattern: `wsl -d Ubuntu -u root -e apt-get
install -y <pkg>` needs no sudo password on this host, then wrap it the same way.

### REA MCP server (durable install)
REA tools live behind a global MCP server spawned at client startup (`Antigravity`, `Codex`, `Claude Code`, `OpenCode`, `Hermes`). Avoid registering `npm-cache/_npx/...`, which npm garbage-collects — install globally and wire each client's MCP config via `rea setup --client <client>` (or manually with the durable entry point):
```powershell
# entry point (registered in each client's MCP config)
{{USERPROFILE}}/AppData/Roaming/npm/node_modules/rea-agents/scripts/rea.mjs
# REA 7.0.0 needs Node ^22.23.4 || ^24.22.1 || >=26.12.1
# Use system Node on PATH or a standalone user-space Node (e.g. {{USERPROFILE}}/AppData/Local/Programs/nodejs/node.exe)
& "{{USERPROFILE}}/AppData/Local/Programs/nodejs/node.exe" --version
```
Verify the server and its tool count without opening a session:
```powershell
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/mcp_probe.py" `
  "{{USERPROFILE}}/AppData/Local/Programs/nodejs/node.exe" `
  "{{USERPROFILE}}/AppData/Roaming/npm/node_modules/rea-agents/scripts/rea.mjs" mcp
```
`GHIDRA_INSTALL_DIR` is passed to the server via its `env:` block in the client's MCP config. Without it the
Ghidra provider stays unavailable. Note: `rea-agents` 7.0.0 requires **Ghidra `12.x (>= 12.2)`** for its built-in Ghidra provider (whereas `scripts/decompile.py` accepts `12.1.4`). On Windows these providers work without extra setup:
**rea-dotnet-static**, **rea-artifact-graph**, **sqlite**. Dead/unconfigured on win32 unless supplied: **hopper** (macOS only),
**ida** (needs `REA_IDA_MCP_CONFIG`), **kuna** (needs `REA_KUNA_COMMAND`), **native-macos**.
Windows Ghidra P0 rejects managed / hostile / mutable-path targets and does not admit database
mutation (no annotation writes).
Reinstall after a Node upgrade with `npm i -g rea-agents@<version>`; do not re-register the
npx cache path. REA tool changes only take effect in a NEW session — an MCP server is spawned
once at startup. `npm i -g` may skip `frida` install scripts under default `allow-scripts` policy, so frida-based
runtime providers need `npm i -g --allow-scripts=frida rea-agents@<version>` once.

### IDA Pro is NOT installed
REA's workflows cite `idaq` (IDA Pro 9.x CLI) as the static base. It is proprietary and absent
here, so substitute:
- **Decompilation** -> Ghidra Headless (`analyzeHeadless.bat`).
- **Disassembly / CFG / patching / diffing** -> Rizin (`rizin.exe`, `rz-diff.exe`).
- **Microcode-grade IR** -> `vmp-reverse` scripts (`pcode_lift.py`, `pypcode`), or Ghidra P-Code.
If IDA is licensed later, drop it under `{{RT}}/ida` and add `idaq` to PATH; nothing else changes.

### Scope: independent of the `rea` skill
This skill is the local toolbox map — explicit binaries, explicit paths, no server required. The
`rea` / `reverse-engineer-anything` skill is a separate global skill carrying an investigation
methodology plus its own MCP server. Neither invokes the other and neither is contained in the
other. The name also collides with the D: folder that stores the binaries; that folder is storage,
not a skill. When asked which one calls which: `rea` supplies the sequence and its MCP tools, this
skill supplies the locally installed engines and the scripts `rea` does not ship.

### Maintaining this skill

Paths in Markdown are literal; backslashes only require escaping when embedded in formats such
as JSON or language string literals. Preserve UTF-8 and verify the resulting path on disk.
A wrapper should expose a bounded probe and document its actual side effects.

---

## 5. Packaging for another machine (legacy details)

The toolkit is portable except for two things that must be rebuilt/installed on the target:
`venv-re/` (a Windows virtualenv is machine-bound) and `Sandboxie-Plus/` (needs its installer
to register the driver). binwalk must be apt-installed in WSL; rea-agents must be npm-installed.

Build a Drive-ready bundle (folder + zip, with sha256 manifest, tokenised skill and installer):
```powershell
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/pack/make_bundle.py" --skill-dir "$env:USERPROFILE/.agents/skills/reverse-tools" --clean
```
- `--no-zip` skips compression, `--trim-docs` drops Ghidra docs (~109 MB), `--skill-dir` overrides source.
- Output: `dist/reverse-tools-drive/` (~1.85 GB, ~9.0k files, includes `unpackers/`) and `dist/reverse-tools-drive-<date>.zip`.
- Absolute paths inside skill text resources are replaced by `{{RT}}` and `{{USERPROFILE}}`;
  `pack/install.ps1` recursively substitutes the real paths at install time, so the target machine can put the
  toolkit anywhere.
- Scripts under `scripts/` resolve the toolkit root from `__file__`, so they need no rewriting.
- A new tool directory must be registered in BOTH places: `TOOL_DIRS` in `pack/make_bundle.py` **and**
  the copy array in `pack/install.ps1`. Registering only the first ships a bundle that contains the
  folder but whose installer never copies it to the target — the build stays green while the target
  silently lacks the tool.
- Refresh payload and manifest together; see [maintenance](maintenance.md). A manifest-only update cannot ship changed scripts.
- `rt_selftest.py` covers selected engines, scripts and runtimes but **not** successful unpacking; check those by
  running each `--help` from inside the built bundle, which also proves the copy landed.

On the target: unzip, then `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Root "D:\reverse-tools"`.
It copies tools, builds the venv from `requirements.txt` (86 pinned packages), installs pyghidra
from Ghidra's bundled wheels, installs rea-agents, apt-installs binwalk in WSL, writes the skill
with real paths, then runs the self-test.

Validate any install (including this machine) at any time:
```powershell
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/rt_selftest.py"          # full: JVM + WSL + rea
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/rt_selftest.py" --quick  # static checks only
```
Check counts vary by mode and installed components: engines on disk, every script's `--help`, python deps (lief/capstone/angr/frida/
pyghidra/keystone), external runtimes (java/node/npm/uv), binwalk WSL bridge, pyghidra→Ghidra,
and rea CLI with a node that satisfies its `engines` field (set `RT_NODE` to override).
