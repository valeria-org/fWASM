# Changelog

## 0.1.1 — 2026-10-14

- Add WAT-style instruction formatting through `Display`, `FmtFormatter`, and
  `format_to_string`, including typed operands and invalid byte ranges.
- Show readable instructions and nested control-flow indentation in the
  disassembly example.

## 0.1.0 — 2026-10-14

Initial release.

- Decode WebAssembly instructions with an iced-style API, typed operands,
  instruction editing, control-flow metadata, configurable validation, and
  byte position/IP controls.
- Encode instructions from typed fields, with canonical encodings or optional
  preservation of unmodified original bytes.
- Parse and validate core modules, inventory sections and index spaces, resolve
  custom names, retain custom payloads, and re-encode complete modules.
- Support the core proposal operators exposed by wasm-tools 0.254.
- Include examples for constructing and disassembling a module.

The crate requires Rust 1.85 and the standard library, and is licensed under MIT.
