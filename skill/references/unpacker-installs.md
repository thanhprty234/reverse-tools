# Unpacker installs: provenance and refresh

All unpackers live under `reverse-tools\unpackers\<name>\` and are prebuilt Windows binaries — no
Python venv, no build step, no PATH entry. `unpackers/` is part of the Drive bundle (see [maintenance.md](maintenance.md#packaging-powershell)).

## What is installed, and where it came from

| Folder | Repo | Release asset | Flags that matter |
| :--- | :--- | :--- | :--- |
| `unthemidator/` | `x86rc/unthemidator` | `unthemidator-<ver>-win64.zip` (~3.7 MB) | `--vms-file`, `--imports-file`, `--vm-depth`, `--license-file`, `--no-startup`, `--no-vm-lookup` |
| `unlicense/` | `ergrelet/unlicense` | `unlicense-py3.11-x64.zip` (~47 MB) | positional `PE_TO_DUMP`; PyInstaller onefile, runs the sample |
| `magicmida64/` | `Hendi48/Magicmida` | `Magicmida64.zip` (~1.6 MB) | GUI; ships `HookLibraryx64.dll`, `InjectorCLIx64.exe`, `scylla_hide.ini` |
| `magicmida/` | `Hendi48/Magicmida` | `Magicmida.zip` (~1.0 MB) | 32-bit build of the same GUI |
| `themida-unmutate/` | `ergrelet/themida-unmutate` | `themida-unmutate-py3.11-x64.zip` (~19 MB) | `-a ADDRESSES...`, `-o`, `--no-trampoline`, `--reassemble-in-place` |

UPX itself is not here: it is installed system-wide by winget (`UPX.UPX`), v5.2.1, already on PATH.

## Refresh / re-download recipe

1. Enumerate assets instead of guessing filenames — asset names change between releases:
   ```bash
   curl -s https://api.github.com/repos/<owner>/<repo>/releases \
     | python -c "import json,sys;[print(a['name'], round(a['size']/1048576,1),'MB') for r in json.load(sys.stdin)[:2] for a in r['assets']]"
   ```
2. Download the **x64 Windows** asset. `ergrelet/*` publishes `py3.11-x64` / `py3.11-x86` standalone
   builds — these embed their own interpreter and dependencies, so they need no venv and no pip.
3. Extract into `unpackers/<name>/` and delete the archive: the extracted tree is what ships in the
   bundle, and keeping both doubles the folder size for nothing.
4. Verify by running `--help` **from the installed path**, not from a shell cwd:
   ```bash
   "{{RT}}/unpackers/unthemidator/unthemidator.exe" --help
   ```
   `Magicmida` is a GUI: launch it and confirm it stays alive for a few seconds instead of exiting.

## Traps

- **`caprinux/uupx` ships no Windows binary.** Its only release asset is a Linux ELF, so it cannot be
  dropped in beside the others — it needs a C++ build or a WSL invocation. Do not present it as
  installed until one of those exists; the mangled-UPX case it covers is documented in Section 3 of [tool-catalog.md](tool-catalog.md).
- **Do not run `unlicense` on a bare host.** It executes the target to find the OEP and unwrap the
  IAT; wrap it in Sandboxie (`Start.exe /box:DefaultBox`).
- **`themida-unmutate` is a post-processing step, not an unpacker.** Without addresses harvested from
  a dump or Ghidra it has nothing to act on.
- **`unthemidator` extracted size (~46 MB) is far larger than its 3.7 MB zip** because it carries a
  runtime; that is expected, not a corrupt download.
- Manifest counts are the check that the copy landed: `manifest.json` `file_count` must equal the file
  count on disk, and `unpackers/` must contribute its own entries.
