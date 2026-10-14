use std::fmt;

/// A binary decoding or validation failure with its absolute byte offset.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WasmDecodeError {
    Invalid { offset: usize, detail: String },
    Unsupported { offset: usize, detail: String },
}

impl WasmDecodeError {
    pub(crate) fn invalid(offset: usize, detail: impl Into<String>) -> Self {
        Self::Invalid {
            offset,
            detail: detail.into(),
        }
    }

    pub(crate) fn unsupported(offset: usize, detail: impl Into<String>) -> Self {
        Self::Unsupported {
            offset,
            detail: detail.into(),
        }
    }

    pub fn offset(&self) -> usize {
        match self {
            Self::Invalid { offset, .. } | Self::Unsupported { offset, .. } => *offset,
        }
    }
}

impl From<wasmparser::Error> for WasmDecodeError {
    fn from(error: wasmparser::Error) -> Self {
        Self::invalid(error.offset(), error.message())
    }
}

impl fmt::Display for WasmDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid { offset, detail } => {
                write!(f, "invalid wasm at byte {offset}: {detail}")
            }
            Self::Unsupported { offset, detail } => {
                write!(f, "unsupported wasm at byte {offset}: {detail}")
            }
        }
    }
}

impl std::error::Error for WasmDecodeError {}

/// A failure to encode an instruction or module.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    InvalidInstruction,
    InvalidOperand,
    InvalidOptions,
    Reencode { detail: String },
    Decode(WasmDecodeError),
}
impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInstruction => f.write_str("invalid instruction has no encoding"),
            Self::InvalidOperand => f.write_str("operand cannot be represented by this encoding"),
            Self::InvalidOptions => f.write_str("unknown encoder options"),
            Self::Reencode { detail } => write!(f, "cannot encode wasm: {detail}"),
            Self::Decode(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for EncodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decode(error) => Some(error),
            _ => None,
        }
    }
}
