use crate::{Instruction, WasmDecodeError, WasmFeatures};
use std::iter::FusedIterator;
use wasmparser::{BinaryReader, FrameKind, FrameStack, Operator, VisitOperator, VisitSimdOperator};

/// Bit flags accepted by the decoder constructors.
#[derive(Debug)]
pub struct DecoderOptions;
impl DecoderOptions {
    pub const NONE: u32 = 0;
    /// Skip control nesting, lane bounds, and natural-alignment checks.
    /// Immediate binary encoding checks are always performed.
    pub const NO_INVALID_CHECK: u32 = 1;
    /// Require one complete expression, including its final end.
    /// Incomplete expressions yield an invalid instruction at EOF.
    pub const VALIDATE_EXPRESSION: u32 = 2;
    /// Stop after the first invalid instruction instead of attempting recovery.
    pub const STOP_ON_ERROR: u32 = 4;
    const ALL: u32 = 7;
}

/// Status of the most recent decode operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DecoderError {
    #[default]
    None,
    InvalidInstruction,
    NoMoreBytes,
    InvalidExpression,
}

/// An iced-style decoder. IP is a byte address; branch depths are not relocated.
///
/// Default decoding accepts instruction fragments and tracks control nesting.
/// Use VALIDATE_EXPRESSION to require closure of the outer expression.
#[derive(Clone, Debug)]
pub struct Decoder<'a> {
    bytes: &'a [u8],
    reader: BinaryReader<'a>,
    controls: Vec<FrameKind>,
    ip: u64,
    options: u32,
    features: WasmFeatures,
    stopped: bool,
    eof_checked: bool,
    last_error: DecoderError,
    last_error_detail: Option<WasmDecodeError>,
}

impl<'a> Decoder<'a> {
    pub fn new(bytes: &'a [u8], options: u32) -> Self {
        Self::with_ip(bytes, 0, options)
    }
    pub fn with_ip(bytes: &'a [u8], ip: u64, options: u32) -> Self {
        Self::try_with_ip(bytes, ip, options).expect("invalid WebAssembly decoder options")
    }
    pub fn try_new(bytes: &'a [u8], options: u32) -> Result<Self, WasmDecodeError> {
        Self::try_with_ip(bytes, 0, options)
    }
    pub fn try_with_ip(bytes: &'a [u8], ip: u64, options: u32) -> Result<Self, WasmDecodeError> {
        Self::with_features(bytes, ip, options, WasmFeatures::default())
    }
    /// Parsing features control byte interpretation. Module validation enforces
    /// proposal eligibility and index/type correctness.
    pub fn with_features(
        bytes: &'a [u8],
        ip: u64,
        options: u32,
        features: WasmFeatures,
    ) -> Result<Self, WasmDecodeError> {
        if options & !DecoderOptions::ALL != 0
            || options & DecoderOptions::NO_INVALID_CHECK != 0
                && options & DecoderOptions::VALIDATE_EXPRESSION != 0
        {
            return Err(WasmDecodeError::invalid(
                0,
                "invalid or conflicting decoder options",
            ));
        }
        Ok(Self {
            bytes,
            reader: BinaryReader::new_features(bytes, 0, features.as_wasmparser()),
            controls: vec![FrameKind::Block],
            ip,
            options,
            features,
            stopped: false,
            eof_checked: false,
            last_error: DecoderError::None,
            last_error_detail: None,
        })
    }
    pub fn position(&self) -> usize {
        self.reader.original_position()
    }
    pub fn max_position(&self) -> usize {
        self.bytes.len()
    }
    pub fn ip(&self) -> u64 {
        self.ip
    }
    pub fn set_ip(&mut self, ip: u64) {
        self.ip = ip;
    }
    /// Compatibility alias for the next instruction's IP.
    pub fn offset(&self) -> u64 {
        self.ip()
    }
    pub fn options(&self) -> u32 {
        self.options
    }
    pub fn features(&self) -> WasmFeatures {
        self.features
    }
    pub fn last_error(&self) -> DecoderError {
        self.last_error
    }
    /// Parser diagnostics use byte positions in the supplied buffer, not IP.
    pub fn last_error_detail(&self) -> Option<&WasmDecodeError> {
        self.last_error_detail.as_ref()
    }

    /// Seek to an instruction boundary, rebuilding the enclosing control stack.
    /// Failed seeks leave position, IP, and error state unchanged.
    pub fn set_position(&mut self, position: usize) -> Result<(), WasmDecodeError> {
        if position > self.bytes.len() {
            return Err(WasmDecodeError::invalid(
                position,
                "position is outside the buffer",
            ));
        }
        let mut probe = Self::with_features(self.bytes, 0, self.options, self.features)?;
        while probe.position() < position {
            let instruction = probe.decode();
            if instruction.is_invalid() || probe.position() > position {
                return Err(WasmDecodeError::invalid(
                    position,
                    "position is not a decodable instruction boundary",
                ));
            }
        }
        let new_ip = self
            .ip
            .wrapping_sub(self.position() as u64)
            .wrapping_add(position as u64);
        self.reader = probe.reader;
        self.controls = probe.controls;
        self.ip = new_ip;
        self.stopped = false;
        self.eof_checked = false;
        self.last_error = DecoderError::None;
        self.last_error_detail = None;
        Ok(())
    }

    pub fn can_decode(&self) -> bool {
        !self.stopped
            && (!self.reader.eof()
                || !self.eof_checked
                    && self.options & DecoderOptions::VALIDATE_EXPRESSION != 0
                    && !self.controls.is_empty())
    }

    /// Decode one instruction. Failures return Code::INVALID and update last_error.
    /// Every failure with remaining input consumes at least one byte.
    pub fn decode(&mut self) -> Instruction<'a> {
        self.last_error = DecoderError::None;
        self.last_error_detail = None;
        let start = self.position();
        let ip = self.ip;
        if self.reader.eof() || self.stopped {
            let invalid_expression = !self.stopped
                && !self.eof_checked
                && self.options & DecoderOptions::VALIDATE_EXPRESSION != 0
                && !self.controls.is_empty();
            self.eof_checked = true;
            let error = if invalid_expression {
                DecoderError::InvalidExpression
            } else {
                DecoderError::NoMoreBytes
            };
            self.last_error = error;
            self.last_error_detail = Some(WasmDecodeError::invalid(
                start,
                if invalid_expression {
                    "expression is missing its final end"
                } else {
                    "no more bytes"
                },
            ));
            return Instruction::invalid(ip, &self.bytes[start..start], error);
        }
        let relaxed = self.options & DecoderOptions::NO_INVALID_CHECK != 0;
        let frame = if relaxed {
            permissive_frame(self.bytes[start])
        } else {
            self.controls.last().copied()
        };
        let result = self.reader.visit_operator(&mut OperatorFactory { frame });
        match result {
            Ok(opcode) => {
                let end = self.position();
                self.ip = ip.wrapping_add((end - start) as u64);
                let instruction = Instruction::decoded(opcode, ip, &self.bytes[start..end]);
                if !relaxed && !instruction.valid_immediates() {
                    self.last_error = DecoderError::InvalidInstruction;
                    self.last_error_detail = Some(WasmDecodeError::invalid(
                        start,
                        "invalid lane or memory alignment",
                    ));
                    if self.options & DecoderOptions::STOP_ON_ERROR != 0 {
                        self.stopped = true;
                    }
                    return Instruction::invalid(ip, &self.bytes[start..end], self.last_error);
                }
                if !relaxed {
                    update_controls(
                        &mut self.controls,
                        instruction.opcode().expect("decoded opcode"),
                    );
                }
                instruction
            }
            Err(error) => {
                if self.position() == start {
                    let _ = self.reader.read_bytes(1);
                }
                let error_kind = if error.message().contains("unexpected end") {
                    DecoderError::NoMoreBytes
                } else {
                    DecoderError::InvalidInstruction
                };
                if error_kind == DecoderError::NoMoreBytes {
                    let _ = self.reader.read_bytes(self.bytes.len() - self.position());
                }
                let end = self.position();
                self.ip = ip.wrapping_add((end - start) as u64);
                self.last_error = error_kind;
                self.last_error_detail = Some(error.into());
                if self.options & DecoderOptions::STOP_ON_ERROR != 0 {
                    self.stopped = true;
                }
                Instruction::invalid(ip, &self.bytes[start..end], error_kind)
            }
        }
    }
    pub fn decode_out(&mut self, instruction: &mut Instruction<'a>) {
        *instruction = self.decode();
    }
    pub fn decode_into(&mut self, instruction: &mut Instruction<'a>) {
        self.decode_out(instruction);
    }
    /// Fallible decoding for callers that prefer parser diagnostics to sentinels.
    pub fn try_decode(&mut self) -> Result<Option<Instruction<'a>>, WasmDecodeError> {
        if !self.can_decode() {
            return Ok(None);
        }
        let instruction = self.decode();
        if instruction.is_invalid() {
            Err(self
                .last_error_detail
                .clone()
                .expect("decode failure has diagnostics"))
        } else {
            Ok(Some(instruction))
        }
    }
    pub fn iter(&mut self) -> DecoderIter<'a, '_> {
        DecoderIter { decoder: self }
    }
    pub fn try_iter(&mut self) -> TryDecoderIter<'a, '_> {
        TryDecoderIter { decoder: self }
    }
}
/// Borrowed iterator yielding instructions, including invalid sentinels.
#[derive(Debug)]
pub struct DecoderIter<'a, 'b> {
    decoder: &'b mut Decoder<'a>,
}
impl<'a> Iterator for DecoderIter<'a, '_> {
    type Item = Instruction<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        self.decoder.can_decode().then(|| self.decoder.decode())
    }
}
impl FusedIterator for DecoderIter<'_, '_> {}
/// Borrowed iterator yielding detailed decoding failures.
#[derive(Debug)]
pub struct TryDecoderIter<'a, 'b> {
    decoder: &'b mut Decoder<'a>,
}
impl<'a> Iterator for TryDecoderIter<'a, '_> {
    type Item = Result<Instruction<'a>, WasmDecodeError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.decoder.try_decode().transpose()
    }
}
impl FusedIterator for TryDecoderIter<'_, '_> {}
/// Owning iterator yielding instructions.
#[derive(Debug)]
pub struct DecoderIntoIter<'a> {
    decoder: Decoder<'a>,
}
impl<'a> Iterator for DecoderIntoIter<'a> {
    type Item = Instruction<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        self.decoder.can_decode().then(|| self.decoder.decode())
    }
}
impl FusedIterator for DecoderIntoIter<'_> {}
impl<'a> IntoIterator for Decoder<'a> {
    type Item = Instruction<'a>;
    type IntoIter = DecoderIntoIter<'a>;
    fn into_iter(self) -> Self::IntoIter {
        DecoderIntoIter { decoder: self }
    }
}
impl<'a, 'b> IntoIterator for &'b mut Decoder<'a> {
    type Item = Instruction<'a>;
    type IntoIter = DecoderIter<'a, 'b>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

fn permissive_frame(opcode: u8) -> Option<FrameKind> {
    Some(match opcode {
        0x05 => FrameKind::If,
        0x07 | 0x18 | 0x19 => FrameKind::LegacyTry,
        _ => FrameKind::Block,
    })
}
fn update_controls(controls: &mut Vec<FrameKind>, opcode: &Operator<'_>) {
    match opcode {
        Operator::Block { .. } => controls.push(FrameKind::Block),
        Operator::Loop { .. } => controls.push(FrameKind::Loop),
        Operator::If { .. } => controls.push(FrameKind::If),
        Operator::Try { .. } => controls.push(FrameKind::LegacyTry),
        Operator::TryTable { .. } => controls.push(FrameKind::TryTable),
        Operator::Else => {
            if let Some(frame) = controls.last_mut() {
                *frame = FrameKind::Else;
            }
        }
        Operator::Catch { .. } => {
            if let Some(frame) = controls.last_mut() {
                *frame = FrameKind::LegacyCatch;
            }
        }
        Operator::CatchAll => {
            if let Some(frame) = controls.last_mut() {
                *frame = FrameKind::LegacyCatchAll;
            }
        }
        Operator::End | Operator::Delegate { .. } => {
            controls.pop();
        }
        _ => {}
    }
}
struct OperatorFactory {
    frame: Option<FrameKind>,
}
impl FrameStack for OperatorFactory {
    fn current_frame(&self) -> Option<FrameKind> {
        self.frame
    }
}
macro_rules! define_factory {
    ($(@$proposal:ident $op:ident $({ $($arg:ident: $argty:ty),* })? => $visit:ident ($($ann:tt)*))*) => {$(
        fn $visit(&mut self $($(, $arg: $argty)*)?) -> Self::Output {
            Operator::$op $({ $($arg,)* })?
        }
    )*}
}
impl<'a> VisitOperator<'a> for OperatorFactory {
    type Output = Operator<'a>;
    wasmparser::for_each_visit_operator!(define_factory);
    fn simd_visitor(&mut self) -> Option<&mut dyn VisitSimdOperator<'a, Output = Self::Output>> {
        Some(self)
    }
}
impl<'a> VisitSimdOperator<'a> for OperatorFactory {
    wasmparser::for_each_visit_simd_operator!(define_factory);
}
