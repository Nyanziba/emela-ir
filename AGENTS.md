# emela-ir

- Start at `src/ir_pipeline.emel`. Read the relevant pass and its adjacent `@test` cases. The generated seed is a bootstrap artifact.
- For an API lookup, use `../emela-ai/api List.fold --hint` with the desired symbol, then `--brief` if needed. Check the selfhost declaration in `lib/`.
- With a trusted checkout and an Owl build supporting selfhost, use `emela-owl --selfhost . --review --json --limit 5 .`. Inspect `selfhost.compiler_passed`, `selfhost.syntax_skipped` and the active rules. The regular Owl frontend uses a different standard library.
- Run `bin/test` for the fast loop and `bin/test js` for portability. For pass changes, use `bin/integration --target all` with the compatible sibling compiler, Git and Wasmtime. This builds the compiler once for asm, JS and Wasm. The integration adapter applies the backend patches to a temporary copy. Use `bin/integration` and `bin/integration --target js` if Wasmtime is unavailable.
