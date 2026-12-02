# Patch Claim & Harness Verification

Rules for turning static-analysis claims into verified, testable facts when replacing or patching a binary.

## 1. Verify byte-level claims against the files, not the report

- Before writing any test or apply-script around a claimed patch, byte-diff the actual ORIG vs PATCHED binaries (`scripts/patch_verify.py diff <orig> <patched> --disasm`) and take the offset/bytes from the diff. A report's derived RVA/file offset can be off by a large margin, and a wrong offset in a test can pass vacuously (both files contain the same unpatched bytes at the wrong address).
- Apply patches fail-closed with `scripts/patch_verify.py apply <orig> --out <patched> --spec <spec.json> --rollback-out rollback.json --write-sha256` so every precondition byte and expected SHA-256 is checked before writing.
- Write assertions on the POST-patch bytes (JMP opcode + its displacement, the NOP run, neighboring bytes), not on a derived address alone.
- Re-verify the same region in every deployed/published copy of the binary — republishing can ship older or differently-patched files.

## 2. Live-run evidence beats plausible static hypothesis

- When a script that actually ran against a live service disagrees with a static-analysis "fix" (e.g. a corrected length/offset computation), keep the live-proven behavior unless you can falsify the live artifact. Plausible-looking corrections from reading code are hypotheses, not facts; label them as such and do not swap them in without a run that proves the old behavior wrong.

## 3. Test the real source, not a copy

- Build harnesses that `Compile Include` the actual project source files instead of re-implementing the logic. Copy-pasted logic tests your copy; including the real files tests the shipped code and has surfaced real config-propagating bugs (a default value being overwritten unconditionally, breaking every caller that relied on the default).
- Run the real filesystem/config path the tool uses (same directories, same APIs) in the harness, not a synthetic substitute, when the behavior depends on where files live.

## 4. Restore anything the test touches outside the workspace, byte-exact

- Any harness step that rewrites user files under `%LOCALAPPDATA%` etc. must save the pre-test bytes in memory before running and restore them in a `finally` block; verify with sha256 in the harness output. Report the restore, not just the mutation.

## 5. Publish, then smoke-test the deliverable

- After every source fix that touches a deployed tool, republish the deploy folder and smoke-test the actual deployed entrypoint (launch briefly, assert still running, then kill) — a green unit suite does not prove the shipped binary starts.

## 5b. Shipping a patched deliverable

- Keep the run folder lean: move large pristine backups (`*.orig`, `*.orig_*mb`) into a sibling `_backup_orig/` and keep them out of the archive's run path — the tool never reads them at runtime.
- Write a README into the deliverable carrying: how to launch, the exact patch table (file offsets + byte bytes + what each patch does), how to re-apply the patches after a client update, and the list of components deliberately removed. A future session (or the user a year later) re-patches from that table, not from memory.
- Ship `zip` + `<zip>.sha256` side by side; re-run the test suite after moving files so the assertions still point at real paths.

## 6. Windows/.NET mechanics that cost retries

- On the MSYS-bash host, Python `subprocess.run(["bash", script])` mangles backslash paths and argv for Windows-side tools — invoke the underlying tool directly (`dotnet run` in the target dir) from Python instead of wrapping it in a bash script, and use forward-slash paths.
- When a fuzzy file-patch produces mangled indentation in a C#/structured file twice in a row, stop patching and rewrite the region deterministically in Python: read the file with `newline=""`, split on the real line separator, replace the exact line slice, rejoin. Do not attempt a third fuzzy patch.
- Publishing a WPF self-contained build: `dotnet publish -c Release -r win-x64 --self-contained true -o <deploy_dir>`; confirm the deploy's entrypoint exe/dll timestamps moved.
- A property whose default value is already proven correct can be overwritten by a call site with a worse value (a fixed upstream IP replaced by a hostname that resolves through a deferring DNS pool). When a default is right, grep every call site for an override and delete it rather than "configuring" the same thing twice.
- Native Windows CLIs launched from MSYS bash mangle `//SWITCH` forms (`tasklist //FI ...` arrives as `/FI` and errors). Filter in bash/Python (`tasklist | grep`, `psutil`) instead of translating switch syntax.

## 7. Bypass at function entry, and know every call site

- When a license/verify call must be neutralized for all execution paths, patch the **function's entry** (`xor eax,eax; ret` style, returning the success value) rather than each call site. An obfuscated binary can hold a second call site inside a VM-idiom function with no standard prologue — no static caller tree finds it, and site-by-site patching silently misses it. First count the target function's call sites with a full `.text` call/jmp scan (`scripts/patch_verify.py scan-calls <bin> --target-va 0xVA` or `scripts/triage.py --call-scan 0xVA`) to know how many paths the patch must cover; an entry patch then covers known and future sites alike.
- A `jmp` that skips past a guard block (rather than NOP-ing the guard) does not execute the guard at all — no need to analyze what the guard reads. Distinguish "guard bypassed by control flow" from "guard still executed with faked state".
- After patching, assert the whole-file diff vs the ORIG contains ONLY the intended regions (group differing byte indexes with a small gap threshold) — this catches accidental edits and proves the patch is exactly scoped.

## 8. Delegated analysis that dies mid-write

- A subagent dispatched to write an analysis report can burn its whole budget on tool calls and fail (repetition-loop / stream cut) before the report file exists. Before treating delegated findings as facts, check the claimed output path on disk; if absent, recover the findings from the subagent's live transcript log (`cache/delegation/live/<id>/task-0.log`) — tool results there are real, only the final synthesis is missing. Never re-dispatch the same goal unchanged; finish the decisive step directly instead.
- Check file_deployment for the reported path and re-derive report content from the returned text if the file is missing.

## 9. Attribute a runtime exit before blaming the patch

- A client that shuts down `rc=0` after N seconds may be hitting a connection timeout, not a license kill. Before concluding anything about the patch, run the ORIG and the PATCHED binary under identical conditions and compare exit time and code — a difference between them is signal, an identical behaviour is environment.
- Isolate transport from logic with a stub listener on the port the client dials: bind, `listen`, accept and hold without answering. If the client then survives well past the no-listener exit time, the earlier shutdown was "no server", and the license path is not implicated.
- Never call `p.stdout.read()` on a still-running child — it blocks until EOF, so the watchdog hangs forever and the hang itself masquerades as "client stayed alive". Redirect child output to `DEVNULL` (or `log=` file) and terminate the child before any final read.
- Run long-window checks (>2 min) in the background and write progress to a result file; a foreground poll loop both blocks the session and tempts a shorter, less meaningful window.

## 10. A shipped component that stalls: instrument, do not guess

- `catch { }` in relay/proxy/socket code is the diagnosis killer: a swallowed `SocketException` looks exactly like "server sent nothing". Replace every empty catch in the shipped component with a log of `ex.GetType().Name` + `ex.Message` before theorising about protocol behaviour.
- Ship the logging inside the deliverable, not in a side probe: write timestamped lines (per-direction packet `len` + first bytes hex + decrypted-ascii when a key is known + rewrite/handshake/close events) to a file next to the executable (`AppContext.BaseDirectory`), so the user reproduces once and the trace is readable afterwards. Guessing from symptoms costs more than one rebuild with instrumentation.
- An empty capture log means the probe was NEVER EXERCISED, not that no traffic exists. Confirm the listener logged at least one accept before drawing any conclusion, and remember that launching the client binary directly often skips the network path entirely — reproduce through the real launcher/account flow the user runs.
- Triage a packet trace by layer: handshake exchanged + session key derived + version/resource responses delivered, then silence with no further client packet, means the transport is healthy and the stall is above it (launcher argv, auto-login/credential injection, UI step). `netstat` pairs in `TIME_WAIT` prove the relay did open and close an upstream connection even with no log file.
- A rebuilt launcher must reproduce the ORIGINAL launcher's argv contract byte-for-byte in shape (field count, delimiter, encoding of each field). When the client carries `AutoLogin` / `GetCommandLineArgs`, the credentials are argv-driven: read the command line of the client process running under the WORKING original tool (`Get-CimInstance Win32_Process | select CommandLine`) and copy that format, instead of reverse-engineering the parser or inventing fields.
