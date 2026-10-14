#![forbid(unsafe_code)]
#![allow(non_snake_case)]
#![doc = include_str!("../README.md")]

pub mod code;
pub mod decoder;
pub mod encoder;
pub mod error;
pub mod format;
pub mod instruction;
pub mod module;
pub mod operand;

pub use code::{Code, FlowControl, Mnemonic, OpCodeInfo};
pub use decoder::{
    Decoder, DecoderError, DecoderIntoIter, DecoderIter, DecoderOptions, TryDecoderIter,
};
pub use encoder::{Encoder, EncoderOptions, encode};
pub use error::{EncodeError, WasmDecodeError};
pub use format::{FmtFormatter, Formatter, FormatterOptions, format_to_string};
pub use instruction::Instruction;
pub use module::*;
pub use operand::{OpKind, Operand};
/// Builders for core module sections and additional typed encoding APIs.
pub use wasm_encoder;
/// The parser release used by the public typed instruction and module APIs.
pub use wasmparser;

/// Value types retained in function signatures, locals, and type definitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WasmValueType {
    I32,
    I64,
    F32,
    F64,
    V128,
    Reference(wasmparser::RefType),
}
