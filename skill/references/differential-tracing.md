# Differential runtime traces: capture, contract and limits

## Capture

Preserve hashes of the target and configuration. Change one input/state between runs and
record the difference. Use a dedicated Sandboxie configuration or VM appropriate to the
target; the name `DefaultBox` alone does not establish network or host isolation.

Frida hooks, x64dbg traces and platform-specific debugger tracing are possible producers.
`trace_x86.py` is a legacy producer name, not a dependency supplied by this skill. Export
into the format below. Normalize module identity, select one equivalent logical thread per
run and start at the same known point. Thread IDs may differ between runs.

## Input contract

Preferred JSONL: one object per line, `asm` text plus `rva` or `va`. Addresses are nonnegative
integers or hexadecimal strings. Add `module_base` when providing VAs across ASLR launches,
and `module` when more than one image can contain the same RVA. Register/memory snapshots
are optional objects. Do not compare cross-run absolute pointers as meaningful data without
normalizing them first.

```json
{"step":0,"module":"client.exe","rva":"0x1000","asm":"test eax, eax","thread_id":12,"read_regs":{"eax":1}}
{"step":1,"module":"client.exe","rva":"0x1002","asm":"jnz 0x1050","thread_id":12}
{"step":2,"module":"client.exe","rva":"0x1050","asm":"mov edx, 1","thread_id":12}
```

Legacy TSV columns, without a header: `step<TAB>va<TAB>rva<TAB>asm<TAB>read_regs<TAB>write_regs<TAB>mem`.
The last 3 JSON-object columns are optional. Empty/comment lines are ignored. Simple
`0xADDRESS: instruction` text is accepted but lacks module-base normalization; prefer JSONL.
Unsupported records are rejected rather than becoming fake `0x0` instructions.

```powershell
$RT = '{{RT}}'
& "$RT/venv-re/Scripts/python.exe" "$RT/scripts/trace_diff.py" --trace-a 'valid.jsonl' --trace-b 'invalid.jsonl' --out 'fdp.json'
```

Optional alignment/base flags:
- `--addr-base {hex,dec}` (default `hex`): sets base for string addresses lacking a `0x` prefix.
- `--align-window N` (default `0` = strict): when trace start addresses differ, searches the first
  `N` entries of each trace for the earliest shared `(module, offset)` pair and attaches
  `alignment: {skipped_a, skipped_b}` to the report.

## Interpret the result

| Status | Meaning |
|---|---|
| `INSUFFICIENT_TRACE` | At least one trace is empty |
| `UNALIGNED_TRACES` | The starting addresses differ; no preceding branch can be inferred |
| `TRUNCATED_TRACE` | One capture ends after a common address prefix |
| `DATA_DIFFERENCE` | Address sequence matches, but captured instructions/registers/memory differ |
| `IDENTICAL_TRACES` | Address sequence and recorded data match; unrecorded state remains unknown |
| `DIVERGENCE_FOUND` | First address mismatch after a shared prefix; inspect the previous instruction |

For a divergence, `first_divergence_point` carries candidate `branch_rva`, instruction,
conditional-branch flag and the two next addresses; `backward_context` carries up to 5
preceding instructions. A non-branch predecessor can indicate missing records or scheduling
noise. `cmp`/`test` alone are not conditional branches. A first mismatch need not govern
entitlement: follow input provenance and repeat controlled runs before making that claim.

This helper compares aligned sequences, not arbitrary execution graphs. It does not perform
automatic sequence realignment or remove nondeterministic events. Filter multi-thread captures
at the producer; do not silently merge or reorder them.
