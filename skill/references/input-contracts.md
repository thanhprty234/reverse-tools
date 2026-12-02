# Script contracts and compatibility

## Function annotations: lib_filter.py

Input is a JSON array of objects. `name` is required text; `code` is optional text.
Additional fields (address, module, provenance) are retained unchanged.

```json
[{"name":"verify_license_memcmp","code":"call memcmp","rva":"0x1000"}]
```

Output `functions` retains all input records with category, evidence, label, reason and
`should_strip=false`. Exact library names remain candidates: a name does not prove the
implementation is a standard library routine. Keywords/constants are heuristic leads.
`library_candidates`, `license_candidates`, `crypto_algorithms` and `custom_logic` are views;
`custom_logic` is a compatibility bucket for records outside license/crypto, not proof of authorship.
Legacy `stripped_functions` is now empty; `token_reduction_rate` and numeric `confidence`
are removed because neither was measured. Consumers should use `functions` as the full dataset.

## Supplied graphs: cpg_builder.py

```json
{"nodes":[{"id":"input","label":"User input","type":"source"},{"id":"verify","type":"sink"}],"edges":[{"source":"input","target":"verify","type":"calls"},{"source":"input","target":"verify","type":"dataflow"}]}
```

Nodes need unique nonempty string IDs; every edge must reference a declared node. Node
labels/types and edge types are strings. `from`/`to` remain accepted aliases for source/target.
Different edge types between the same nodes are preserved. Repeating the same type updates
that typed edge. Path queries project to unique node paths across all edge types, default
depth 10 and maximum 1000 returned paths. These are reachability queries, not a dataflow proof.
No AST/CFG/taint extraction occurs. Supply the graph from a disassembler or validated analysis.

## JS string-array helper

Run `scripts/deob_js_stringarray.py` from this skill; the toolkit scripts directory also
contains a synchronized copy for packaging. Python stdlib plus Node syntax checking are used;
no target JavaScript is executed. `--table` with one file prints the decoded lookup table.

Supported shape: one unrotated, single-quoted base64 string array in a zero-argument function,
the documented permuted alphabet, a decoder with a hexadecimal subtraction offset, and
direct calls of the form `decoder(0xNN)`. Properties, strings and comments are not substituted.
Recursive mode preserves the relative tree and copies non-JS files.

Templates and non-comment slash syntax (regex or division) are conservatively copied unchanged.
Rotation, RC4, aliases, multiple decoder tables, shadowed decoder bindings and computed indices
require separate analysis. A syntax pass proves parseability, not equivalence; compare selected
decoded strings with the original decoder in an isolated harness before treating them as facts.
Exit 0 can mean copied unchanged: read the recognition/substitution count and stderr.
Output must be separate from the source; never feed the transformed artifact back over originals.
Use `--alphabet standard` when a bundle uses standard base64 instead of the permuted alphabet, and `--json` for machine-readable output.

## Static triage: triage.py

Input is one file path (PE, ELF, Mach-O, or raw). Outputs `file` (`sha256`, `md5`, `format`),
`header`, `mitigations`, `tls_callbacks`, `debug_pdb`, `sections`, `packer_clues`,
`imports_grouped`, and `crypto_hits` (unless `--no-crypto`). `--call-scan 0xVA` scans executable
sections with Capstone; `--die` appends `diec.exe -j` output. Packer clues and crypto hits are
triage leads, not proof of packer identity or active cipher use.

## Patch verification: patch_verify.py

- `diff <orig> <patched> [--gap 16] [--disasm]`: groups differing byte ranges and resolves file
  offsets to PE/ELF `section`, `rva`, and `va`.
- `apply <orig> --out <patched> (--spec <patches.json> | --patch OFFSET:ORIG_HEX:NEW_HEX)`:
  requires `--out != orig`, checks `--expected-sha256` (or `target_sha256`) and every `orig_hex`
  precondition byte before writing, and optionally emits `--rollback-out` and `<out>.sha256`.
  Spec schema: `{"target_sha256": "...", "patches": [{"offset": "0x1000", "orig_hex": "7405", "new_hex": "eb05"}]}`.
- `scan-calls <binary> --target-va 0xVA`: lists direct `call`/`jmp` sites targeting `0xVA`.

## VM trace, P-code & Z3 prover: vm_assist.py

- `analyze-trace <trace_file>`: accepts `trace_diff.py` JSONL/TSV/text traces; scores repeated
  indirect-transfer dispatchers, monotonic + fetch-base vIP register candidates, and per-handler
  segments.
- `pcode-lift (--bytes HEX | --asm TEXT) [--arch x64|x86|arm64] [--trace FILE]`: lifts bytes/asm
  via `pypcode` (SLEIGH) to Gen1 P-code (normalized `(ram)` space) and optional Gen2 trace-folded
  output with per-`IMARK` `unique` scoping and occurrence-ordered trace matching.
- `varnode-anchor (--bytes HEX | --asm TEXT) [--seed REG=ROLE] [--auto]`: tracks roles by parent
  register `(space, offset)` (zero-offset `RAX` supported) and ranks memory-base root offsets.
- `pcode-prove (--bytes HEX | --asm TEXT) --claim EXPR [--target REG]`: symbolically executes
  straight-line P-code in Z3 with subregister aliasing, `STORE`/`LOAD` byte memory, and
  unsupported-cone taint gating; accepts AST-parsed `==` / `!=`, `LOAD8..64`, `POST_LOAD8..64`,
  `ROL`/`ROR` (constant shift), `ZEXT`/`SEXT`/`TRUNC` and exits `0` (`PROVEN`), `2` (`REFUTED`),
  or `1` (`UNVERIFIED`).
- `mba-check <expr_a> <expr_b> [--bits 64]` and `mba-simplify <expr> [--bits 64]`: parses
  expressions via Python `ast` (never `eval`) into Z3 `BitVec` and reports `PROVEN` (`unsat`),
  `REFUTED` (with concrete hex counterexample), or `UNCHANGED`/`UNKNOWN`.
