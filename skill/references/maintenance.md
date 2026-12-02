# Verification levels, operational tips and packaging

## Evidence levels for tools

| State | Evidence | Does not prove |
|---|---|---|
| Present | Expected file exists | Runtime dependencies load |
| CLI-ready | Exit 0 and expected help/version fields | Correct analysis of a sample |
| Fixture-tested | Known input gives independently checked output | All protectors/architectures work |
| End-to-end verified | Exact target, tool version and resulting behavior recorded | Future versions behave identically |

Run `rt_selftest.py --quick` for presence and imports; full mode also probes selected CLI,
JVM and WSL paths. Neither result proves an unpacker handles a real protected target.
Run `scripts/test_regressions.py` with the toolkit venv and a dedicated `RT_TEST_SCRATCH`
directory. `RT_SKILL_DIR` selects a relocated skill; `RT_ROOT` selects a staged toolkit.
Synthetic fixture tests do not launch protected programs or contact a service.

For findings, record claim, target hash, tool version/command, evidence path, expected vs
observed result and remaining gap. Label VA/RVA/file offset explicitly; a raw VA comparison
across ASLR launches is insufficient. Repeated controlled runs help separate signal from noise.

## Retain useful rare cases

Keep a tip if it changes a decision or prevents a demonstrated failure. Put it beside the
relevant tool/playbook. Use **Trigger → Action → Verification → Tested scope**. Merge exact
duplicates; retain older behavior under `Legacy` when it explains an older install. Unverified
anecdotes stay marked as leads, not mandatory rules for every target.

- **unthemidator catalog failure:** when `failed to load ntdll.dll` appears, first check its
  catalog files and run from its own install directory. Verify emulator initialization proceeds.
  This is a known local failure mode, not proof every such error has that cause.
- **UPX native path:** for a Windows `upx.exe`, use an absolute Windows output path. Verify
  the output exists and headers are plausible even if the process exits 0.
- **PyGhidra mismatch:** inspect Ghidra's bundled wheels and use the matching Python ABI.
  Verify `pyghidra.start()` with the selected installation; wheel names are version-specific.
- **Bitness:** match Scylla/debugger/plugin architecture to the target. Verify the plugin loads
  before concluding an anti-debug check defeated it.
- **Windows console encoding:** use `Console.OutputEncoding` for UTF-8 output; do not assume
  a matching `Console.ErrorEncoding` API. Compile the actual harness after the change.
- **WSL cold start:** allow for startup time and record whether failure occurred during distro
  startup or extraction. Do not interpret a startup delay as analysis failure.

## Experimental: VMProtect memory-protection hooks

Reference: [yubie-re/vmp-virtualprotect-bypass, pinned revision e9e1ec0](https://github.com/yubie-re/vmp-virtualprotect-bypass/tree/e9e1ec0cbfc8f6192653129fee3332607fb58f50).
Recorded status: source-reviewed only; not built or runtime-validated locally. This is a
conditional investigation tip, not an installed engine or default workflow step.

- **Trigger:** reproducible debugger/API evidence shows a VMProtect-related memory-protection
  hook/check is obstructing the intended analysis. A VMProtect signature, failed write or crash
  alone does not establish this cause; first exclude permissions and architecture mismatches.
- **Action:** consult the pinned source. The DLL modifies part of the in-process
  `NtProtectVirtualMemory` entry and derives a syscall byte from `NtQuerySection`. It is not an
  unpacker or devirtualizer. Keep it as reference until the validation gate below passes;
  do not auto-install, auto-load, or apply it to every VMProtect target.
- **Verification gate:** before using it on an investigation target, reproduce the exact
  obstruction in a controlled fixture with matching Windows build and process architecture.
  Independently verify the syscall/stub assumptions and expected original bytes. Record a
  baseline run, before/after bytes, return codes, restored page protection and the previously
  blocked operation succeeding; confirm the process remains stable. Build success or DLL-load
  success alone does not pass. If assumptions or results differ, stop this route and retain
  the failed evidence rather than applying a guessed patch.
- **Tested scope:** record Windows build, x86/x64, protector version when established, pinned
  source revision, DLL hash, fixture/target hash and evidence paths. A passing fixture permits
  use only within that verified scope and an authorized dynamic investigation; a static-only
  request does not authorize loading the DLL. Revalidate after a relevant environment change.

Source-review limits: the implementation assumes a relative syscall ID, rewrites only 5 bytes,
lacks API-result/null checks, and has no instruction-cache flush or thread synchronization.
These limitations require explicit verification; do not advertise general VMProtect support.

## Reference audit: poppopjmp/VMDragonSlayer

Audited revisions: `main` (`370eb24b`) and `dev-0.9.1` (`0289704e`, GPLv3).

- `main` is an empty skeleton (core `dragonslayer/` modules are 0-byte files).
- `dev-0.9.1` contains working post-trace structural VM discovery, Z3 symbolic/MBA modules, and
  a Unicorn trace engine, but its E2E/multilayer tests run only against synthetic ELF fixtures, its
  Unicorn `TraceEngine` lacks PE relocation/IAT/WinAPI emulation, `VMDragonTaint` (Intel Pin) is
  absent from the repo, and its pretrained `*.pkl` handler models load via raw `joblib.load`
  without hash/signature verification.
- Decision: keep `VMDragonSlayer` out of the `reverse-tools` core toolkit and `install.ps1`. Use
  `scripts/vm_assist.py` for clean AST-to-Z3 MBA proving/simplification and trace-driven
  dispatcher/vIP segmentation.

## Reference audit: wul7chaos/vmp-reverse-skill & CKCat/VMProtect-2-Reverse-Engineering

- `wul7chaos/vmp-reverse-skill` (`212e7ce9`, MIT; identical to local `VMP-Research/repos/vmp-reverse-skill`):
  kept out as an installed standalone skill because `trace_x86.py` is Linux-only, `ida_microcode.py`
  needs IDA 9.x, `compact.py` has x64 duplicate register codes, and `vmp_classify.py`/`z3_verify.py`
  have static cache, zero-offset truthiness, `STORE val.size`, `SUBPIECE`, and `!=` bugs. Its
  SLEIGH P-code Gen1/Gen2, varnode-offset anchoring, and straight-line Z3 proving concepts were
  cleanly re-implemented without those defects in `scripts/vm_assist.py` (`pcode-lift`,
  `varnode-anchor`, `pcode-prove`).
- `CKCat/VMProtect-2-Reverse-Engineering` (`db2457ed`, 99.7 MB; VMP2 MIT C++ subprojects): excluded
  from the toolkit/bundle (`samples.rar` 89.5 MB, packed test binaries, and VS2019/LLVM C++ builds
  are VMP2-only and trigger AV/Drive bloat). Its VMP2 rolling-key transform list and canonical
  handler catalog are distilled alongside `vmp-reverse-skill` invariants in
  [vmp-devirt-playbook.md](vmp-devirt-playbook.md).

## Packaging (PowerShell)

```powershell
$RT = '{{RT}}'
$SkillDir = "$env:USERPROFILE/.agents/skills/reverse-tools"
& "$RT/venv-re/Scripts/python.exe" "$RT/pack/make_bundle.py" --skill-dir $SkillDir --no-zip
```

The source default is now `.agents/skills/reverse-tools`. `--skill-dir` or `RT_SKILL_DIR`
overrides it. Toolkit `node_modules` are runtime dependencies and must survive copying,
manifest generation and zip creation. Skill scripts/assets/references are copied together;
text resources are tokenized recursively. Keep the toolkit and skill JS helper copies identical.

On a new machine, run the installer from the repo or extracted bundle:

```powershell
powershell -ExecutionPolicy Bypass -File .\pack\install.ps1 -Root 'D:\reverse-tools'
```

The installer defaults `-SkillDir` to `$env:USERPROFILE\.agents\skills\reverse-tools` (pass `-SkillDir` to override). Test syntax,
copy/merge and token expansion without running the package-install steps. Verify the built
manifest includes dependency files and exercise the relocated asar CLI on a small fixture.
Full fresh-machine installation still requires its real Python/JDK/Node/WSL prerequisites.

Do not refresh an old distribution's manifest alone after changing runtime scripts: regenerate
the affected payload and manifest together. Preserve an original snapshot before replacement;
store backups in the destination selected by the operator and avoid accumulating local copies.
