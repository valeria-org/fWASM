use crate::{Operand, operand::ToOperand};
use wasmparser::Operator;

/// Instruction control-flow classification. Branch operands are label depths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlowControl {
    Next,
    UnconditionalBranch,
    ConditionalBranch,
    IndirectBranch,
    Call,
    IndirectCall,
    Return,
    Exception,
    /// A continuation transfer which does not map to ordinary call/return flow.
    Other,
}

/// Binary operator metadata, independent of an instruction's immediate values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OpCodeInfo {
    code: Code,
}
impl OpCodeInfo {
    pub const fn code(self) -> Code {
        self.code
    }
    pub const fn mnemonic(self) -> Mnemonic {
        self.code.mnemonic()
    }
    /// Parser proposal group name; this is not a validator feature mask.
    pub const fn proposal(self) -> &'static str {
        self.code.proposal()
    }
    /// Number of encoded immediate fields, with compound fields counted once.
    pub const fn op_count(self) -> u32 {
        self.code.op_count()
    }
    pub const fn flow_control(self) -> FlowControl {
        self.code.flow_control()
    }
}

macro_rules! empty_operator {
    ($op:ident) => {
        Some(Operator::$op)
    };
    ($op:ident { $($fields:tt)* }) => {
        None
    };
}
macro_rules! define_codes {
    ($(@$proposal:ident $op:ident $({ $($arg:ident: $argty:ty),* })? => $visit:ident ($($ann:tt)*))*) => {
        /// A WebAssembly binary operator identity.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum Code { #[default] Invalid, $($op,)* }
        /// A WebAssembly mnemonic. Each binary operator has one mnemonic.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum Mnemonic { #[default] Invalid, $($op,)* }
        impl Mnemonic {
            pub const INVALID: Self = Self::Invalid;
            /// The Rust catalog name, for example I32Const.
            pub const fn as_str(self) -> &'static str {
                match self { Self::Invalid => "INVALID", $(Self::$op => stringify!($op),)* }
            }
            pub(crate) const fn visitor_name(self) -> &'static str {
                match self { Self::Invalid => "visit_invalid", $(Self::$op => stringify!($visit),)* }
            }
        }
        impl Code {
            pub const INVALID: Self = Self::Invalid;
            pub const fn values() -> &'static [Self] { &[Self::Invalid, $(Self::$op,)*] }
            pub const fn mnemonic(self) -> Mnemonic {
                match self { Self::Invalid => Mnemonic::Invalid, $(Self::$op => Mnemonic::$op,)* }
            }
            pub const fn op_code(self) -> OpCodeInfo { OpCodeInfo { code: self } }
            pub const fn op_count(self) -> u32 {
                match self { Self::Invalid => 0, $(Self::$op => 0 $($(+ { let _ = stringify!($arg); 1 })*)?,)* }
            }
            pub const fn proposal(self) -> &'static str {
                match self { Self::Invalid => "", $(Self::$op => stringify!($proposal),)* }
            }
            pub(crate) fn empty_opcode<'a>(self) -> Option<Operator<'a>> {
                match self { Self::Invalid => None, $(Self::$op => empty_operator!($op $({ $($arg: $argty),* })?),)* }
            }
        }
        pub(crate) fn operator_code(opcode: &Operator<'_>) -> Code {
            match opcode { $(Operator::$op $({ $($arg: _,)* })? => Code::$op,)* _ => Code::Invalid }
        }
        pub(crate) fn operator_operand<'b, 'a>(
            opcode: &'b Operator<'a>, index: u32,
        ) -> Option<Operand<'b, 'a>> {
            match opcode {
                $(Operator::$op $({ $($arg,)* })? => {
                    let operands: &[Operand<'b, 'a>] = &[$($($arg.to_operand(),)*)?];
                    operands.get(index as usize).copied()
                },)*
                _ => None,
            }
        }
    }
}
wasmparser::for_each_operator!(define_codes);
impl Code {
    pub const fn flow_control(self) -> FlowControl {
        match self {
            Self::Br | Self::Else => FlowControl::UnconditionalBranch,
            Self::If
            | Self::BrIf
            | Self::BrOnNull
            | Self::BrOnNonNull
            | Self::BrOnCast
            | Self::BrOnCastFail
            | Self::BrOnCastDescEq
            | Self::BrOnCastDescEqFail => FlowControl::ConditionalBranch,
            Self::BrTable => FlowControl::IndirectBranch,
            Self::Call | Self::ReturnCall => FlowControl::Call,
            Self::CallIndirect | Self::CallRef | Self::ReturnCallIndirect | Self::ReturnCallRef => {
                FlowControl::IndirectCall
            }
            Self::Return => FlowControl::Return,
            Self::Resume
            | Self::ResumeThrow
            | Self::ResumeThrowRef
            | Self::Switch
            | Self::Suspend => FlowControl::Other,
            Self::Unreachable | Self::Throw | Self::ThrowRef | Self::Rethrow | Self::Delegate => {
                FlowControl::Exception
            }
            _ => FlowControl::Next,
        }
    }
}
impl std::fmt::Display for Mnemonic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
