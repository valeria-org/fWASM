use wasmparser::*;

/// Kind of an encoded immediate field. Compound immediates are one operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OpKind {
    None,
    Index,
    Lane,
    Immediate32,
    Immediate64,
    Float32,
    Float64,
    Vector128,
    BlockType,
    Memory,
    BranchTable,
    ValueType,
    ValueTypes,
    HeapType,
    Lanes,
    TryTable,
    ResumeTable,
    Ordering,
    ReferenceType,
}
/// Typed access to every immediate field in the operator catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operand<'b, 'a> {
    Index(u32),
    Lane(u8),
    Immediate32(i32),
    Immediate64(i64),
    Float32(Ieee32),
    Float64(Ieee64),
    Vector128(V128),
    BlockType(BlockType),
    Memory(MemArg),
    BranchTable(&'b BrTable<'a>),
    ValueType(ValType),
    ValueTypes(&'b [ValType]),
    HeapType(HeapType),
    Lanes(&'b [u8; 16]),
    TryTable(&'b TryTable),
    ResumeTable(&'b ResumeTable),
    Ordering(Ordering),
    ReferenceType(RefType),
}
impl Operand<'_, '_> {
    pub const fn kind(self) -> OpKind {
        match self {
            Self::Index(_) => OpKind::Index,
            Self::Lane(_) => OpKind::Lane,
            Self::Immediate32(_) => OpKind::Immediate32,
            Self::Immediate64(_) => OpKind::Immediate64,
            Self::Float32(_) => OpKind::Float32,
            Self::Float64(_) => OpKind::Float64,
            Self::Vector128(_) => OpKind::Vector128,
            Self::BlockType(_) => OpKind::BlockType,
            Self::Memory(_) => OpKind::Memory,
            Self::BranchTable(_) => OpKind::BranchTable,
            Self::ValueType(_) => OpKind::ValueType,
            Self::ValueTypes(_) => OpKind::ValueTypes,
            Self::HeapType(_) => OpKind::HeapType,
            Self::Lanes(_) => OpKind::Lanes,
            Self::TryTable(_) => OpKind::TryTable,
            Self::ResumeTable(_) => OpKind::ResumeTable,
            Self::Ordering(_) => OpKind::Ordering,
            Self::ReferenceType(_) => OpKind::ReferenceType,
        }
    }
}
pub(crate) trait ToOperand<'a> {
    fn to_operand(&self) -> Operand<'_, 'a>;
}
macro_rules! copy_operand {
    ($($ty:ty => $variant:ident),* $(,)?) => {$(
        impl<'a> ToOperand<'a> for $ty {
            fn to_operand(&self) -> Operand<'_, 'a> { Operand::$variant(*self) }
        }
    )*}
}
copy_operand!(
    u32 => Index, u8 => Lane, i32 => Immediate32, i64 => Immediate64,
    Ieee32 => Float32, Ieee64 => Float64, V128 => Vector128,
    BlockType => BlockType, MemArg => Memory, ValType => ValueType,
    HeapType => HeapType, Ordering => Ordering, RefType => ReferenceType,
);
impl<'a> ToOperand<'a> for BrTable<'a> {
    fn to_operand(&self) -> Operand<'_, 'a> {
        Operand::BranchTable(self)
    }
}
impl<'a> ToOperand<'a> for Vec<ValType> {
    fn to_operand(&self) -> Operand<'_, 'a> {
        Operand::ValueTypes(self)
    }
}
impl<'a> ToOperand<'a> for [u8; 16] {
    fn to_operand(&self) -> Operand<'_, 'a> {
        Operand::Lanes(self)
    }
}
impl<'a> ToOperand<'a> for TryTable {
    fn to_operand(&self) -> Operand<'_, 'a> {
        Operand::TryTable(self)
    }
}
impl<'a> ToOperand<'a> for ResumeTable {
    fn to_operand(&self) -> Operand<'_, 'a> {
        Operand::ResumeTable(self)
    }
}
