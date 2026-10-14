use crate::code::{operator_code, operator_operand};
use crate::{Code, DecoderError, EncodeError, FlowControl, Mnemonic, OpCodeInfo, OpKind, Operand};
use wasmparser::Operator;

/// A decoded or constructed instruction. Variable-size immediates may borrow
/// their original bytes. IP and length are metadata, not WebAssembly operands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction<'a> {
    opcode: Option<Operator<'a>>,
    ip: u64,
    raw: &'a [u8],
    error: DecoderError,
    modified: bool,
}
impl Default for Instruction<'_> {
    fn default() -> Self {
        Self {
            opcode: None,
            ip: 0,
            raw: &[],
            error: DecoderError::None,
            modified: false,
        }
    }
}
impl<'a> Instruction<'a> {
    pub(crate) fn decoded(opcode: Operator<'a>, ip: u64, raw: &'a [u8]) -> Self {
        Self {
            opcode: Some(opcode),
            ip,
            raw,
            error: DecoderError::None,
            modified: false,
        }
    }
    pub(crate) fn invalid(ip: u64, raw: &'a [u8], error: DecoderError) -> Self {
        Self {
            opcode: None,
            ip,
            raw,
            error,
            modified: false,
        }
    }
    pub fn new() -> Self {
        Self::default()
    }
    /// Construct any operator using the parser's typed immediate fields.
    pub fn with_opcode(opcode: Operator<'a>) -> Self {
        Self::decoded(opcode, 0, &[])
    }
    /// Construct a code with no immediate fields.
    pub fn with(code: Code) -> Result<Self, EncodeError> {
        code.empty_opcode()
            .map(Self::with_opcode)
            .ok_or(EncodeError::InvalidOperand)
    }
    pub fn with_i32(code: Code, value: i32) -> Result<Self, EncodeError> {
        if code != Code::I32Const {
            return Err(EncodeError::InvalidOperand);
        }
        Ok(Self::with_opcode(Operator::I32Const { value }))
    }
    pub fn with_i64(code: Code, value: i64) -> Result<Self, EncodeError> {
        if code != Code::I64Const {
            return Err(EncodeError::InvalidOperand);
        }
        Ok(Self::with_opcode(Operator::I64Const { value }))
    }
    /// Common instructions with one index or branch-depth immediate.
    pub fn with_u32(code: Code, value: u32) -> Result<Self, EncodeError> {
        let opcode = match code {
            Code::LocalGet => Operator::LocalGet { local_index: value },
            Code::LocalSet => Operator::LocalSet { local_index: value },
            Code::LocalTee => Operator::LocalTee { local_index: value },
            Code::GlobalGet => Operator::GlobalGet {
                global_index: value,
            },
            Code::GlobalSet => Operator::GlobalSet {
                global_index: value,
            },
            Code::Call => Operator::Call {
                function_index: value,
            },
            Code::ReturnCall => Operator::ReturnCall {
                function_index: value,
            },
            Code::RefFunc => Operator::RefFunc {
                function_index: value,
            },
            Code::Br => Operator::Br {
                relative_depth: value,
            },
            Code::BrIf => Operator::BrIf {
                relative_depth: value,
            },
            Code::BrOnNull => Operator::BrOnNull {
                relative_depth: value,
            },
            Code::BrOnNonNull => Operator::BrOnNonNull {
                relative_depth: value,
            },
            Code::MemorySize => Operator::MemorySize { mem: value },
            Code::MemoryGrow => Operator::MemoryGrow { mem: value },
            Code::TableGet => Operator::TableGet { table: value },
            Code::TableSet => Operator::TableSet { table: value },
            _ => return Err(EncodeError::InvalidOperand),
        };
        Ok(Self::with_opcode(opcode))
    }
    pub fn opcode(&self) -> Option<&Operator<'a>> {
        self.opcode.as_ref()
    }
    pub fn code(&self) -> Code {
        self.opcode.as_ref().map_or(Code::INVALID, operator_code)
    }
    pub fn mnemonic(&self) -> Mnemonic {
        self.code().mnemonic()
    }
    pub fn op_code(&self) -> OpCodeInfo {
        self.code().op_code()
    }
    pub fn is_invalid(&self) -> bool {
        self.opcode.is_none()
    }
    pub fn decode_error(&self) -> DecoderError {
        self.error
    }
    pub fn ip(&self) -> u64 {
        self.ip
    }
    pub fn set_ip(&mut self, ip: u64) {
        self.ip = ip;
    }
    pub fn next_ip(&self) -> u64 {
        self.ip.wrapping_add(self.len() as u64)
    }
    pub fn offset(&self) -> u64 {
        self.ip()
    }
    pub fn next_offset(&self) -> u64 {
        self.next_ip()
    }
    /// Original decoded length, or zero for a constructed instruction.
    /// Use Encoder::encode's return value to obtain the edited encoding length.
    pub fn len(&self) -> usize {
        self.raw.len()
    }
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }
    pub fn byte_len(&self) -> usize {
        self.len()
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn op_count(&self) -> u32 {
        self.code().op_count()
    }
    pub fn operand(&self, index: u32) -> Option<Operand<'_, 'a>> {
        operator_operand(self.opcode.as_ref()?, index)
    }
    pub fn op_kind(&self, index: u32) -> OpKind {
        self.operand(index).map_or(OpKind::None, Operand::kind)
    }
    pub fn flow_control(&self) -> FlowControl {
        self.code().flow_control()
    }
    pub fn is_modified(&self) -> bool {
        self.modified
    }
    /// Replacing an opcode retains historical raw bytes and length, and prevents
    /// the encoder from reusing those bytes.
    pub fn set_opcode(&mut self, opcode: Operator<'a>) {
        self.opcode = Some(opcode);
        self.error = DecoderError::None;
        self.modified = true;
    }
    pub fn immediate_i32(&self) -> Option<i32> {
        match self.opcode()? {
            Operator::I32Const { value } => Some(*value),
            _ => None,
        }
    }
    pub fn immediate_i64(&self) -> Option<i64> {
        match self.opcode()? {
            Operator::I64Const { value } => Some(*value),
            _ => None,
        }
    }
    pub fn set_immediate_i32(&mut self, value: i32) -> Result<(), EncodeError> {
        if self.code() != Code::I32Const {
            return Err(EncodeError::InvalidOperand);
        }
        self.set_opcode(Operator::I32Const { value });
        Ok(())
    }
    pub fn set_immediate_i64(&mut self, value: i64) -> Result<(), EncodeError> {
        if self.code() != Code::I64Const {
            return Err(EncodeError::InvalidOperand);
        }
        self.set_opcode(Operator::I64Const { value });
        Ok(())
    }
    pub fn memory_displacement64(&self) -> Option<u64> {
        (0..self.op_count()).find_map(|index| match self.operand(index) {
            Some(Operand::Memory(memarg)) => Some(memarg.offset),
            _ => None,
        })
    }
    pub fn memory_index(&self) -> Option<u32> {
        (0..self.op_count()).find_map(|index| match self.operand(index) {
            Some(Operand::Memory(memarg)) => Some(memarg.memory),
            _ => None,
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        crate::encode(self)
    }

    pub(crate) fn valid_immediates(&self) -> bool {
        let code = self.code();
        let lane_count = match code {
            Code::I8x16ExtractLaneS
            | Code::I8x16ExtractLaneU
            | Code::I8x16ReplaceLane
            | Code::V128Load8Lane
            | Code::V128Store8Lane => 16,
            Code::I16x8ExtractLaneS
            | Code::I16x8ExtractLaneU
            | Code::I16x8ReplaceLane
            | Code::V128Load16Lane
            | Code::V128Store16Lane => 8,
            Code::I32x4ExtractLane
            | Code::I32x4ReplaceLane
            | Code::F32x4ExtractLane
            | Code::F32x4ReplaceLane
            | Code::V128Load32Lane
            | Code::V128Store32Lane => 4,
            Code::I64x2ExtractLane
            | Code::I64x2ReplaceLane
            | Code::F64x2ExtractLane
            | Code::F64x2ReplaceLane
            | Code::V128Load64Lane
            | Code::V128Store64Lane => 2,
            _ => 256,
        };
        (0..self.op_count()).all(|index| match self.operand(index) {
            Some(Operand::Lane(lane)) => u32::from(lane) < lane_count,
            Some(Operand::Lanes(lanes)) => lanes.iter().all(|lane| *lane < 32),
            Some(Operand::Memory(memarg)) => {
                memarg.align <= memarg.max_align
                    && (code.proposal() != "threads" || memarg.align == memarg.max_align)
            }
            _ => true,
        })
    }
}
