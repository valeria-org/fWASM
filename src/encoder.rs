use crate::code::{operator_code, operator_operand};
use crate::{Decoder, DecoderOptions, EncodeError, Instruction, Operand, WasmFeatures, WasmModule};
use wasm_encoder::{
    Encode,
    reencode::{Reencode, RoundtripReencoder},
};
use wasmparser::Operator;

/// Bit flags controlling output encoding.
#[derive(Debug)]
pub struct EncoderOptions;
impl EncoderOptions {
    pub const NONE: u32 = 0;
    /// Reuse unmodified decoded bytes, preserving padded LEB128 encodings.
    /// Edited and constructed instructions are always reconstructed.
    pub const PRESERVE_ORIGINAL_BYTES: u32 = 1;
}

/// An iced-style encoder with an owned output buffer.
///
/// Each encode call appends one operator and returns its encoded length.
/// A failure leaves the buffer unchanged. Module/type/stack validation remains
/// the responsibility of WasmModule; standalone encoding checks binary syntax.
#[derive(Clone, Debug, Default)]
pub struct Encoder {
    buffer: Vec<u8>,
    options: u32,
}
impl Encoder {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buffer: Vec::with_capacity(capacity),
            options: EncoderOptions::NONE,
        }
    }
    pub fn with_options(options: u32) -> Result<Self, EncodeError> {
        if options & !EncoderOptions::PRESERVE_ORIGINAL_BYTES != 0 {
            return Err(EncodeError::InvalidOptions);
        }
        Ok(Self {
            buffer: Vec::new(),
            options,
        })
    }
    pub fn options(&self) -> u32 {
        self.options
    }
    /// The IP argument is accepted for iced-style call sites. No encoded Wasm
    /// operand is PC-relative, so IP never changes an operator's output bytes.
    pub fn encode(
        &mut self,
        instruction: &Instruction<'_>,
        _ip: u64,
    ) -> Result<usize, EncodeError> {
        let opcode = instruction
            .opcode()
            .ok_or(EncodeError::InvalidInstruction)?;
        if self.options & EncoderOptions::PRESERVE_ORIGINAL_BYTES != 0
            && !instruction.is_modified()
            && !instruction.raw().is_empty()
        {
            if !instruction.valid_immediates() {
                return Err(EncodeError::InvalidOperand);
            }
            self.buffer.extend_from_slice(instruction.raw());
            return Ok(instruction.raw().len());
        }
        self.encode_operator(opcode)
    }
    /// Encode a parser operator directly, using canonical immediate encodings.
    pub fn encode_operator(&mut self, opcode: &Operator<'_>) -> Result<usize, EncodeError> {
        for index in 0..operator_code(opcode).op_count() {
            if let Some(Operand::Memory(memarg)) = operator_operand(opcode, index) {
                if memarg.align >= 64 {
                    return Err(EncodeError::InvalidOperand);
                }
            }
        }
        let encoded = RoundtripReencoder
            .instruction(opcode.clone())
            .map_err(|error| EncodeError::Reencode {
                detail: error.to_string(),
            })?;
        self.encode_instruction(&encoded)
    }
    /// Encode an instruction builder, including owned branch-table targets and
    /// other variable-size immediates exposed by the wasm_encoder API.
    pub fn encode_instruction(
        &mut self,
        instruction: &wasm_encoder::Instruction<'_>,
    ) -> Result<usize, EncodeError> {
        validate_builder_memargs(instruction)?;
        let mut bytes = Vec::new();
        instruction.encode(&mut bytes);
        // Decode in an isolated frame so else/catch/delegate can be emitted.
        // This also catches invalid lanes, reserved bits, and truncated fields.
        let features = WasmFeatures::from_wasmparser(wasmparser::WasmFeatures::all());
        let mut decoder =
            Decoder::with_features(&bytes, 0, DecoderOptions::NO_INVALID_CHECK, features)
                .map_err(EncodeError::Decode)?;
        let parsed = decoder
            .try_decode()
            .map_err(EncodeError::Decode)?
            .ok_or(EncodeError::InvalidOperand)?;
        if parsed.len() != bytes.len() || !parsed.valid_immediates() {
            return Err(EncodeError::InvalidOperand);
        }
        let len = bytes.len();
        self.buffer.extend_from_slice(&bytes);
        Ok(len)
    }
    pub fn buffer(&self) -> &[u8] {
        &self.buffer
    }
    pub fn get_buffer(&self) -> &[u8] {
        self.buffer()
    }
    pub fn take_buffer(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buffer)
    }
    pub fn set_buffer(&mut self, buffer: Vec<u8>) {
        self.buffer = buffer;
    }
    pub fn write_u8(&mut self, value: u8) {
        self.buffer.push(value);
    }
}

// A memory index uses bit 6 of the alignment flags. Reject alignments which
// overlap that flag before the builder can OR the fields together.
macro_rules! check_builder_memarg {
    ($instruction:ident, $op:ident { memarg: $ty:ty }) => {
        if let wasm_encoder::Instruction::$op(memarg) = $instruction {
            if memarg.align >= 64 {
                return Err(EncodeError::InvalidOperand);
            }
        }
    };
    ($instruction:ident, $op:ident { memarg: $ty:ty, lane: $lane_ty:ty }) => {
        if let wasm_encoder::Instruction::$op { memarg, .. } = $instruction {
            if memarg.align >= 64 {
                return Err(EncodeError::InvalidOperand);
            }
        }
    };
    ($($rest:tt)*) => {};
}
macro_rules! define_builder_validation {
    ($(@$proposal:ident $op:ident $({ $($arg:ident: $argty:ty),* })? => $visit:ident ($($ann:tt)*))*) => {
        fn validate_builder_memargs(instruction: &wasm_encoder::Instruction<'_>) -> Result<(), EncodeError> {
            $(check_builder_memarg!(instruction, $op $({ $($arg: $argty),* })?);)*
            Ok(())
        }
    }
}
wasmparser::for_each_operator!(define_builder_validation);

/// Reconstruct one instruction with canonical immediates.
pub fn encode(instruction: &Instruction<'_>) -> Result<Vec<u8>, EncodeError> {
    let mut encoder = Encoder::new();
    encoder.encode(instruction, instruction.ip())?;
    Ok(encoder.take_buffer())
}

impl WasmModule {
    /// Re-encode a validated core module, preserving custom-section data.
    /// Standard sections and instruction immediates use canonical encodings.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut module = wasm_encoder::Module::new();
        let mut parser = wasmparser::Parser::new(0);
        parser.set_features(self.features().as_wasmparser());
        RoundtripReencoder
            .parse_core_module(&mut module, parser, self.bytes())
            .map_err(|error| EncodeError::Reencode {
                detail: error.to_string(),
            })?;
        Ok(module.finish())
    }
}
