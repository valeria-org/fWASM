# fWASM

A standalone MIT-licensed Rust decoder and encoder for WebAssembly binaries.
The instruction API follows applicable
[iced_x86 conventions](https://docs.rs/iced-x86/1.21.0/iced_x86/struct.Decoder.html).
Rust 1.85 or later is required.

```toml
[dependencies]
fWASM = "0.1"
```

## Decode and edit instructions

```rust
use fWASM::{Code, Decoder, DecoderError, DecoderOptions, Encoder, Mnemonic};

// i32.const 42; end
let bytes = [0x41, 0x2a, 0x0b];
let mut decoder = Decoder::with_ip(&bytes, 0x1000, DecoderOptions::NONE);
let mut instruction = decoder.decode();
assert_eq!(instruction.code(), Code::I32Const);
assert_eq!(instruction.mnemonic(), Mnemonic::I32Const);
assert_eq!(instruction.immediate_i32(), Some(42));
assert_eq!(instruction.ip(), 0x1000);
assert_eq!(instruction.next_ip(), 0x1002);
assert_eq!(instruction.len(), 2);
assert_eq!(decoder.last_error(), DecoderError::None);

instruction.set_immediate_i32(1000)?;
let mut encoder = Encoder::new();
let length = encoder.encode(&instruction, instruction.ip())?;
assert_eq!(length, 3);
assert_eq!(encoder.take_buffer(), [0x41, 0xe8, 0x07]);
# Ok::<(), fWASM::EncodeError>(())
```

The main decoder entry points are:

- `Decoder::new(data, options)` and `Decoder::with_ip(data, ip, options)`.
  `try_new` and `try_with_ip` return errors for unknown or conflicting options.
  The ordinary constructors panic for invalid options.
- `decode()` returns an `Instruction`; failures return `Code::INVALID`.
  `decode_out(&mut instruction)` and `decode_into` overwrite a reusable value.
- `can_decode()`, `position()`, `max_position()`, `set_position()`,
  `ip()`, `set_ip()`, `options()`, and `last_error()` provide decoder control.
  `last_error_detail()` exposes the parser diagnostic and buffer byte position.
- `iter()` and `IntoIterator` yield instructions, including invalid sentinels.
  `try_decode()` and `try_iter()` provide detailed `Result` failures instead.

`DecoderOptions` exposes combinable `u32` flags:

| Flag | Behavior |
| --- | --- |
| `NONE` | Decode fragments while checking nesting, lane bounds, and natural alignment. |
| `NO_INVALID_CHECK` | Allow isolated control operators, out-of-range lanes, and invalid natural alignment. Binary immediate encoding checks remain enabled. |
| `VALIDATE_EXPRESSION` | Require a complete expression with its final `end`. A missing end produces one invalid instruction at EOF. |
| `STOP_ON_ERROR` | Stop after the first invalid instruction. |

`NO_INVALID_CHECK` and `VALIDATE_EXPRESSION` cannot be combined. Raw
decoding does not check module indices or stack types. Parsing features control
byte interpretation; module validation enforces proposal eligibility. Use
`with_features(data, ip, options, features)` to select parsing features.

Every failed decode with remaining input consumes bytes. A truncated
instruction consumes the remaining tail. Default recovery resumes after the
consumed invalid range; it cannot guarantee that a damaged stream remains
synchronized. Seeking rebuilds the control stack from the beginning and accepts
only decodable instruction boundaries. Failed seeks leave state unchanged.

## Instruction and operand API

`Instruction::default()` is the invalid sentinel. Construct instructions with
`Instruction::with(code)` for operators without immediates, `with_i32`,
`with_i64`, `with_u32` for common immediate/index forms, or `with_opcode`
for any typed `wasmparser::Operator`. The code-based builders are fallible when
the selected code does not support the requested operand shape.

Instructions expose `code()`, `mnemonic()`, `op_code()`, `op_count()`,
`op_kind(index)`, `operand(index)`, `flow_control()`, `is_invalid()`,
`decode_error()`, `ip()`, `next_ip()`, `len()`, and `raw()`.
Typed `Operand` values cover every encoded field, including memory arguments,
branch tables, block types, lanes, references, and exception/continuation tables.
A compound immediate counts as one operand. WebAssembly operand-stack values
are not encoded operands.

`opcode()` returns `Option<&wasmparser::Operator>`; an invalid instruction
has no opcode. Edit via `set_opcode`, `set_immediate_i32`, or
`set_immediate_i64`. The original bytes and decoded length remain available
after an edit. The encoder's return value is the length of the new encoding.
Constructed instructions have no original bytes and a decoded length of zero.

WebAssembly has no global decoder bitness or machine register operands.
Memory64 comes from module declarations and parsing features. Branch operands
remain label depths; calls retain function/type/table indices. IP is metadata
and wraps as a `u64`. Changing IP does not relocate these operands.
Variable-size instruction data can borrow the original buffer, so
`Instruction<'a>` is cloneable and is not a `Copy` value.

## Format instructions

`Instruction` implements `Display` with readable WAT-style names and operands:

```rust
use fWASM::{Decoder, DecoderOptions, format_to_string};

let instruction = Decoder::new(&[0x41, 0x2a], DecoderOptions::NONE).decode();
assert_eq!(instruction.to_string(), "i32.const 42");
assert_eq!(format_to_string(&instruction), "i32.const 42");
```

`FmtFormatter` implements `Formatter` and writes directly to any
`std::fmt::Write` sink. Set `formatter.options_mut().uppercase_mnemonics` to
uppercase instruction names. Formatting reflects edited operands and leaves
the decoded instruction unchanged.

The formatter prints numeric indices and branch depths, block signatures,
branch-table targets followed by the default target, and structured exception
and continuation clauses. Memory arguments omit default memory zero, offset
zero, and natural alignment; explicit `align=` values are byte alignments.
Floating-point text preserves signed zero and NaN payloads, and SIMD constants
use four hexadecimal `i32x4` lanes. Invalid instructions print `.invalid`
followed by any consumed bytes.

The `disasm` example prints file offsets and indents nested control flow.
This is instruction disassembly; formatting does not resolve module symbols
or produce a complete WAT module.

## Encode instructions and modules

`Encoder::encode(&instruction, ip)` appends one instruction and returns its
length. The IP parameter supports iced-style call sites and does not affect
WebAssembly bytes. `Encoder::new()`, `with_capacity()`, `buffer()`,
`get_buffer()`, `take_buffer()`, `set_buffer()`, and `write_u8()`
manage the output buffer. A failed encode leaves the buffer unchanged.

The default encoder reconstructs all supported operators from their typed
fields using canonical immediate encodings. It preserves floating-point bits,
NaN payloads, SIMD bytes, and 64-bit memory offsets. It checks binary syntax,
lane bounds, and natural alignment; stack typing and module indices require
module validation.

Use `Encoder::with_options(EncoderOptions::PRESERVE_ORIGINAL_BYTES)` to retain
the exact original bytes of unmodified decoded instructions, including padded
LEB128 values. Edited and constructed instructions are reconstructed.
`Instruction::encode()` and the free `encode()` helper encode one instruction
using the default canonical behavior.

`encode_operator()` accepts a parser operator directly.
`encode_instruction()` accepts a `wasm_encoder::Instruction` builder,
including newly constructed variable-size fields:

```rust
use fWASM::{Encoder, wasm_encoder::Instruction};

let mut encoder = Encoder::new();
encoder.encode_instruction(&Instruction::BrTable(vec![0, 1, 128].into(), 2))?;
assert_eq!(encoder.take_buffer(), [0x0e, 3, 0, 1, 0x80, 1, 2]);
# Ok::<(), fWASM::EncodeError>(())
```

`WasmModule::encode()` reconstructs a validated core binary with canonical
standard sections and instruction encodings, preserving custom-section data.
The re-exported `wasm_encoder` provides section builders for new modules; see
the `encode` example. No execution or lifting layer is included.

## Module inventory

`WasmModule::parse` validates a complete core module before exposing metadata.
Use `module.decoder(index)` for typed instructions; its default options require
a complete expression and stop on errors:

```rust,no_run
use fWASM::WasmModule;

let bytes = std::fs::read("program.wasm")?;
let module = WasmModule::parse(&bytes)?;
for function in module.functions().iter().filter(|f| !f.is_imported()) {
    for instruction in module.decoder(function.index)?.try_iter() {
        let instruction = instruction?;
        println!("{:08x} {instruction}", instruction.ip());
    }
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

- `function_body(index)` and `decode_function(index)` return an owned
  expression/operator inventory, including stack arities and block signatures.
  Owned operators and borrowed instructions share the same binary operator
  and mnemonic enums.
- `types()`, `raw_types()`, `imports()`, `exports()`, `functions()`,
  `tables()`, `memories()`, `globals()`, `tags()`, `start()`, `elements()`,
  and `data()` expose module metadata. Imports come first in each index space.
  Declared locals exclude parameters; signatures retain parameter types.
- `sections()` lists section payload ranges in file order.
  `custom_sections()` retains custom payload ranges, including debug data.
- `names()`, `function_name()`, `local_name()`, and `global_name()`
  resolve the custom name section on a best effort basis.

The default validator features are WebAssembly 3.0. Select proposal gates with
`WasmModule::parse_with_features` and `WasmFeatures::set`, use
`WasmFeatures::mvp()` for the original MVP, or `from_wasmparser` for a custom
feature set. Decoding and encoding include scalar, bulk-memory, reference, SIMD,
atomic, exception, tail-call, GC, and other parser-supported core proposals.
WebAssembly components are outside the module API.

## Run

```text
cargo run --example encode -- program.wasm
cargo run --example disasm -- program.wasm
cargo test
cargo clippy --all-targets -- -D warnings
```

The crate uses the Rust standard library and allocates for module inventories,
encoding buffers, and control stacks. Parser and encoder types are re-exported
from matching wasm-tools 0.254 releases.
