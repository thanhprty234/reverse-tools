# Layered packed PEs: pipeline, role split, artefact handoff

Applies to a shipped "tool" folder that contains more than one executable and almost never means
what the folder name suggests: a small packed launcher plus a large protected client, with config and
data files beside them. The two exes carry different layers and need different pipelines; Section 3
of [tool-catalog.md](tool-catalog.md) has the per-executable detail, this file is the whole-job view.

## 1. Triage every exe before touching either

```powershell
& "{{RT}}/venv-re/Scripts/python.exe" "{{RT}}/scripts/triage.py" "<f.exe>" --die
```

```bash
for f in *.exe; do "{{RT}}/die/diec.exe" -j "$f"; done
"{{RT}}/rizin/bin/rz-bin.exe" -I "<f.exe>"    # bits, subsystem, stripped
"{{RT}}/rizin/bin/rz-bin.exe" -S "<f.exe>"    # section table, perms
```

Read the section table as evidence of role, not decoration:

| Observation | Means |
| :--- | :--- |
| `UPX0` (vsize huge, size 0) + `UPX1` | plain UPX, `upx -d` will handle it |
| unnamed sections + `.themida` RWX with `SizeOfRawData = 0` + EP in last `.boot` | Themida 3.x, stub-only on disk, real code materialises at runtime |
| `-r-x` code section with plausible size + normal `.rdata/.reloc` | already unpacked, go straight to analysis |

## 2. UPX layer (launcher)

```bash
upx -d -o "C:/abs/out/launcher_unpacked.exe" "launcher.exe"
```

Verify by `rz-bin -S` showing real `.text/.rdata/.data/.pdata/.rsrc/.reloc` — if the section table
still shows `UPX0/UPX1`, the unpack silently failed. See the UPX block in [tool-catalog.md](tool-catalog.md) for the native-path
and `[NRV, brute]` pitfalls.

## 3. Decide which exe owns the logic — before deep-diving either

The packed/large split usually inverts the intuition: the UPX-packed one is the **launcher/updater**
(tray UI, account store, HTTP update check, `CreateProcessW` handoff), and the protected one is the
**engine**. Cheap discriminators on the unpacked launcher:

- imports: `WinHttp*` = updater; `CreateToolhelp32Snapshot` / `WriteProcessMemory` / `SetWindowsHookEx` = it injects into the client
- `rz-bin -zz | grep -i <client name>` = exact command line it hands over
- a vendor PDB path left in `.rdata` = build layout, module name, sometimes feature list
- literals for config files (`accounts.xml`, `*.pak`, `version.txt`) = what it owns vs what the client owns

## 4. Format-magic-looking strings are claims, not evidence

A string like `vendorPK/1.0` sitting next to a data file named `*.pak` reads like the file's magic.
Verify with xrefs before writing a parser:

```bash
rizin -Aqc "axt @ 0x<va-of-string>" unpacked.exe
```

If the only xrefs are inside a `WinHttpOpenRequest` argument build, it is a **User-Agent**, and the
data file is encrypted by something else entirely. One `axt` costs seconds; a decryptor built on a
wrong assumption costs the afternoon.

## 5. Config/credential obfuscation in the launcher

Self-rolled schemes are the norm here, and they are reversible:

- a literal wide string adjacent to the encode/decode pair is the key (`L"<vendor>-enc-key"`)
- hex-per-word + repeating XOR reads as "4 hex chars per 16-bit word, key indexed `i % len(key)`"
- decode = `byte = int(hex4, 16) ^ key[i % n]`; encode is the mirror image
- write the round-trip in Python and diff against a known plaintext before trusting it

## 6. Legacy launcher replacement and staging master adapter

When a legacy launcher contains an opaque or encrypted account/config contract but the retired client must be replaced, keep the launcher and original data untouched and build the replacement control plane beside them.

1. Copy the complete legacy folder into staging and record the original launcher SHA-256. Never use a plaintext fixture to justify modifying the original binary.
2. Extract strings and xrefs for config filenames, XML tags, `CreateProcessW`, and the old client arguments. Treat `<user>`, `<pass>`, or an embedded filename as hypotheses until xrefs and a runtime fixture prove the contract.
3. If a synthetic config does not make the launcher spawn, stop blind schema mutation. The file may be encrypted, transformed, or gated by state that the static strings do not reveal.
4. Implement a separate staging master that reads the tested account formats, validates count/required fields, and launches the replacement client with the legacy argument contract or an equivalent environment contract. Prefer a WinForms master for the shipped UX; retain a console `--dry-run` path for deterministic CI-style checks.
5. Separate metadata from secrets: store user/player/server/channel/mode in XML or JSON, store passwords in Windows Credential Manager under a stable account-hash target, and reject `<pass>` elements in metadata rather than persisting or silently rewriting them.
6. Keep credentials out of arguments and logs. Put them in child-process environment variables or collect them interactively; use temporary synthetic fixtures for parser tests, assert they are absent from output, and restore the staging config in a `finally` block.
7. Accept in layers: build client/master, run `--dry-run` with two synthetic accounts, run parser and public API smoke tests, run client self-tests and account-lock tests, launch the real GUI artifact, then perform authenticated WebView2 tests. Do not call an authenticated test complete until the real service accepts the session.

A staging master is an adapter, not proof that the legacy launcher contract has been recovered. Report the two facts separately: whether the original launcher spawned the replacement, and whether the replacement master can launch the client correctly.

## 7. Themida layer (engine)

```bash
cd "{{RT}}/unpackers/unthemidator"
./unthemidator.exe "C:/abs/client.exe" \
  --out-file "C:/abs/client.unpacked.exe" \
  --imports-file "C:/abs/imports.json" \
  --vms-file "C:/abs/vms.json"
```

Background it (runtime stage is minutes, not seconds), then:

1. `themida-unmutate` on the dump with the mutated-function addresses.
2. `rizin -A` on the cleaned dump; load `imports.json` to re-label API calls and recover xrefs.
3. Treat RVAs listed in `vms.json` as virtualised bytecode: exclude them from normal x86/x64
   decompilation instead of forcing a wrong function body out of them.
4. 32-bit target → x86 Scylla and the `unpackers/magicmida/` build, not the x64 pair.

## 8. What stays unreachable statically

A high-entropy data blob (entropy ≈ 8.0) that fails XOR and RC4 against every literal key in the
launcher is decrypted inside the protected image. Test that cheaply first:

```python
# xor16 (repeating wide key), rc4, and raw — print hex of the first 32 bytes of each
# a real header (MZ / CWS / FWS / vendor magic) at offset 0 is the only pass condition
```

If none produce a header, stop guessing and plan the dynamic route: sandboxed run plus API/file
monitoring to catch the blob after in-memory decryption. That is the honest boundary of the static
pipeline and worth stating to the user up front rather than after three failed key guesses.


## Compatibility acceptance when rebuilding a legacy client

Use these rules for an explicitly requested replacement or migration, not every audit.

- Order the work by dependency, not by symptom: license/gate layer first, then transport (relay/protocol), then feature parity, then packaging. Fixing visible symptoms one at a time leaves layers half-verified and hides the real blocker.
- For a legacy-client migration, separate compatibility into layers before proposing a patch: hostname/DNS, exact HTTP method and path, request/response schema, session and ticket semantics, game transport/protocol, and renderer/assets. Test the legacy request against the legacy host, the same request against each candidate host, and the candidate's native current API; a reachable hostname or a successful health endpoint is not protocol compatibility.
- Treat a host/API rewrite as sufficient only when the old client can consume the new response and continue through its original transport and renderer. If the client embeds a retired runtime or game protocol (for example, Flash/ActiveX plus an old HTTP/game contract while the service is H5/WebSocket/WebGL), an adapter must translate the session and wire protocol and the renderer still needs replacement; changing strings alone cannot revive it.
- Before editing a binary, record embedded endpoint strings, request shapes, and file hashes, then prove the candidate contract with live status/body evidence. Keep host-file, binary, and server changes separate; for an investigation-only request, leave all artifacts unchanged and report the exact blocking layer.
- Do not infer service viability from a surviving update channel: a version file or downloadable asset proves distribution only, not that authentication and gameplay endpoints still exist.
- "Complete" means every claim carries evidence: a byte-diff, a compiled harness run, or a live launch. Any analysis report found on disk (including one a subagent wrote earlier) is a snapshot, not current truth — re-grep the claimed call sites / dead code against HEAD before repeating it.
- Acceptance is end-to-end on the shipped artifact. A green suite plus static analysis is a precondition; the thing that counts is the deployed build running against the real service, or a differential live run that isolates why it cannot.
