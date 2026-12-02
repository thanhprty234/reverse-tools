# Third-Party Notices & Attributions

First-party files in this repository (`scripts/`, `pack/`, `skill/`, `docs/`, `signatures/`, `VMP-Research/`) are licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE)).

Companion binary tools distributed in the GitHub Release archive (`reverse-tools-binaries-*.zip`) remain governed by their respective upstream licenses, including copyleft licenses (**GPL-3.0** and **LGPL-3.0**). Corresponding upstream source repositories and license terms are listed below.

---

## Companion Binary Tools (GitHub Release Archive)

| Component | Version / Build | License | Upstream Repository / Source | Notes |
|---|---|---|---|---|
| **Ghidra** | `12.1.4` | Apache-2.0 (+ GPL-3.0 / LGPL modules in `ghidra/GPL/`) | https://github.com/NationalSecurityAgency/ghidra | Includes bundled PyGhidra and JPype wheels |
| **Rizin** | `0.9.1` (`c3a90e9226d977f58f4e9c75f78fa6b07afe13c7`) | LGPL-3.0 / GPL-3.0 | https://github.com/rizinorg/rizin | `rizin`, `rz-bin`, `rz-diff`, `rz-find` |
| **x64dbg**, **Scylla**, **ScyllaHide** | `2026.05.27` | GPL-3.0 | https://github.com/x64dbg/x64dbg<br>https://github.com/NtQuery/Scylla<br>https://github.com/x64dbg/ScyllaHide | Windows x86/x64 debugger and anti-debug plugins |
| **Detect It Easy (DIE)** | `4.0.0` | MIT | https://github.com/horsicq/Detect-It-Easy | User-specific `die.ini` excluded from release zip |
| **JADX** | `1.5.6` | Apache-2.0 | https://github.com/skylot/jadx | Android APK / DEX decompiler |
| **de4dot / de4dot-cex** | prebuilt binaries | GPL-3.0 (+ MIT / BSD / public-domain bundled deps) | https://github.com/de4dot/de4dot | Full upstream `LICENSES/` directory preserved inside `de4dot/LICENSES/` (`COPYING`, `LICENSE.de4dot.txt`, `LICENSE.dnlib.txt`, `LICENSE.ICSharpCode.SharpZipLib.txt`, `LICENSE.lzma.txt`, `LICENSE.lzmat.txt`, `LICENSE.QuickLZ.txt`, `LICENSE.randomc.txt`) |
| **@electron/asar** | `4.3.2` | MIT | https://github.com/electron/asar | Electron archive extractor |
| **unthemidator** | prebuilt `win64` | See upstream repository | https://github.com/x86rc/unthemidator | Themida / WinLicense unpacker |
| **unlicense** | `py3.11-x64` | MIT | https://github.com/ergrelet/unlicense | Dynamic unpacker for Themida / WinLicense |
| **themida-unmutate** | `py3.11-x64` | MIT | https://github.com/ergrelet/themida-unmutate | Post-dump devirtualizer / unmutator |
| **Magicmida** (x86/x64) | prebuilt GUI + `ScyllaHide` DLL/INI | Freeware (see upstream repo) + GPL-3.0 (`ScyllaHide`) | https://github.com/Hendi48/Magicmida | Bundles `HookLibraryx64.dll` and `InjectorCLIx64.exe` from `ScyllaHide` |

---

## Skill, Research & Python Ecosystem Attributions

- **`wul7chaos/vmp-reverse-skill`** (commit `212e7ce9be0fded727274faae821159779763105`, **MIT License**): https://github.com/wul7chaos/vmp-reverse-skill — reference architecture and techniques for SLEIGH `pypcode` Gen1/Gen2 lifting, varnode parent-offset anchoring, and Z3 equivalence verification implemented in [`scripts/vm_assist.py`](scripts/vm_assist.py) and documented in [`skill/references/vmp-devirt-playbook.md`](skill/references/vmp-devirt-playbook.md).
- **`VMP-Research/inventory.json`**: catalogs 5 public upstream repositories reviewed during research (`Devirtualization-Vmp-Sample`, `vmp-reverse-skill`, `vmp-unpacker`, `VMProtectDumper`, `VMP_DEVIRT`). Only audit notes and metadata are stored in this repository; upstream source trees are not redistributed in Git.
- **Python runtime packages (`requirements.txt`)**: installed directly from PyPI (`lief`, `capstone`, `unicorn`, `z3-solver`, `pypcode`, `networkx`, etc.) under their respective open-source licenses.
- **Documentation font & brand marks (`docs/architecture.html`)**: rendered with Archify (`@fontsource/jetbrains-mono` / SIL Open Font License 1.1 and catalog brand SVG marks).
