//! Readable, WAT-style instruction disassembly without module context.
//!
//! Indices and branch depths stay numeric. This is a disassembly formatter,
//! not a complete module-to-WAT serializer.

use crate::{Code, Instruction, Mnemonic, Operand};
use std::fmt::{self, Write};
use wasmparser::{AbstractHeapType, BlockType, Catch, Handle, HeapType, Operator, Ordering};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FormatterOptions {
    /// Uppercase instruction names; operand syntax is unchanged.
    pub uppercase_mnemonics: bool,
}

pub trait Formatter {
    /// Write a single instruction without an address, indentation, or newline.
    fn format(&mut self, instruction: &Instruction<'_>, output: &mut dyn Write) -> fmt::Result;
}

/// A formatter that writes directly to a caller-provided text sink.
#[derive(Clone, Copy, Debug, Default)]
pub struct FmtFormatter {
    options: FormatterOptions,
}

impl FmtFormatter {
    pub const fn new() -> Self {
        Self {
            options: FormatterOptions {
                uppercase_mnemonics: false,
            },
        }
    }

    pub const fn options(&self) -> &FormatterOptions {
        &self.options
    }

    pub fn options_mut(&mut self) -> &mut FormatterOptions {
        &mut self.options
    }
}

impl Formatter for FmtFormatter {
    fn format(&mut self, instruction: &Instruction<'_>, output: &mut dyn Write) -> fmt::Result {
        if instruction.is_invalid() {
            output.write_str(".invalid")?;
            for byte in instruction.raw() {
                write!(output, " 0x{byte:02x}")?;
            }
            return Ok(());
        }

        write_mnemonic(
            instruction.mnemonic(),
            self.options.uppercase_mnemonics,
            output,
        )?;
        match instruction.opcode() {
            Some(
                Operator::CallIndirect {
                    type_index,
                    table_index,
                }
                | Operator::ReturnCallIndirect {
                    type_index,
                    table_index,
                },
            ) => {
                return write!(output, " {table_index} (type {type_index})");
            }
            Some(Operator::MemoryInit { data_index, mem }) => {
                return write!(output, " {mem} {data_index}");
            }
            Some(Operator::TableInit { elem_index, table }) => {
                return write!(output, " {table} {elem_index}");
            }
            _ => (),
        }
        for index in 0..instruction.op_count() {
            if let Some(operand) = instruction.operand(index) {
                write_operand(operand, instruction.code(), output)?;
            }
        }
        Ok(())
    }
}

/// Format using the default options.
pub fn format_to_string(instruction: &Instruction<'_>) -> String {
    let mut text = String::new();
    FmtFormatter::new()
        .format(instruction, &mut text)
        .expect("writing to a String cannot fail");
    text
}

impl fmt::Display for Instruction<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        FmtFormatter::new().format(self, f)
    }
}

fn write_mnemonic(mnemonic: Mnemonic, uppercase: bool, output: &mut dyn Write) -> fmt::Result {
    let name = match mnemonic {
        Mnemonic::TypedSelect | Mnemonic::TypedSelectMulti => "select",
        Mnemonic::RefTestNonNull | Mnemonic::RefTestNullable => "ref.test",
        Mnemonic::RefCastNonNull | Mnemonic::RefCastNullable => "ref.cast",
        Mnemonic::RefCastDescEqNonNull | Mnemonic::RefCastDescEqNullable => "ref.cast_desc_eq",
        _ => &mnemonic.visitor_name()[6..],
    };
    let mut parts = name.split('_');
    let first = parts.next().unwrap_or(name);
    let namespace = matches!(
        first,
        "i32"
            | "i64"
            | "f32"
            | "f64"
            | "v128"
            | "i8x16"
            | "i16x8"
            | "i32x4"
            | "i64x2"
            | "f32x4"
            | "f64x2"
            | "local"
            | "global"
            | "memory"
            | "table"
            | "data"
            | "elem"
            | "ref"
            | "struct"
            | "array"
            | "any"
            | "extern"
            | "i31"
            | "cont"
            | "atomic"
    );
    write_case(first, uppercase, output)?;
    let mut previous = first;
    for (index, part) in parts.enumerate() {
        let separator = if (index == 0 && namespace)
            || previous == "atomic"
            || matches!(previous, "rmw" | "rmw8" | "rmw16" | "rmw32")
        {
            '.'
        } else {
            '_'
        };
        output.write_char(separator)?;
        write_case(part, uppercase, output)?;
        previous = part;
    }
    Ok(())
}

fn write_case(text: &str, uppercase: bool, output: &mut dyn Write) -> fmt::Result {
    if uppercase {
        for byte in text.bytes() {
            output.write_char(byte.to_ascii_uppercase() as char)?;
        }
        Ok(())
    } else {
        output.write_str(text)
    }
}

fn write_operand(operand: Operand<'_, '_>, code: Code, output: &mut dyn Write) -> fmt::Result {
    match operand {
        Operand::Index(value) => write!(output, " {value}"),
        Operand::Lane(value) => write!(output, " {value}"),
        Operand::Immediate32(value) => write!(output, " {value}"),
        Operand::Immediate64(value) => write!(output, " {value}"),
        Operand::Float32(value) => write_float(u64::from(value.bits()), 23, 8, output),
        Operand::Float64(value) => write_float(value.bits(), 52, 11, output),
        Operand::Vector128(value) => {
            output.write_str(" i32x4")?;
            for bytes in value.bytes().chunks_exact(4) {
                let word = u32::from_le_bytes(bytes.try_into().expect("four-byte lane"));
                write!(output, " 0x{word:08x}")?;
            }
            Ok(())
        }
        Operand::BlockType(ty) => write_block_type(ty, output),
        Operand::Memory(memarg) => {
            if memarg.memory != 0 {
                write!(output, " {}", memarg.memory)?;
            }
            if memarg.offset != 0 {
                write!(output, " offset={}", memarg.offset)?;
            }
            if memarg.align != memarg.max_align {
                if let Some(alignment) = 1u64.checked_shl(u32::from(memarg.align)) {
                    write!(output, " align={alignment}")?;
                } else {
                    // Constructed operators can contain invalid alignment exponents.
                    write!(output, " align=2^{}", memarg.align)?;
                }
            }
            Ok(())
        }
        Operand::BranchTable(table) => {
            for target in table.targets() {
                match target {
                    Ok(depth) => write!(output, " {depth}")?,
                    Err(_) => output.write_str(" <invalid-target>")?,
                }
            }
            write!(output, " {}", table.default())
        }
        Operand::ValueType(ty) => write!(output, " (result {ty})"),
        Operand::ValueTypes(types) => {
            output.write_str(" (result")?;
            for ty in types {
                write!(output, " {ty}")?;
            }
            output.write_char(')')
        }
        Operand::HeapType(ty) => {
            output.write_char(' ')?;
            let nullable = matches!(
                code,
                Code::RefTestNullable | Code::RefCastNullable | Code::RefCastDescEqNullable
            );
            let reference = nullable
                || matches!(
                    code,
                    Code::RefTestNonNull | Code::RefCastNonNull | Code::RefCastDescEqNonNull
                );
            if reference {
                output.write_str(if nullable { "(ref null " } else { "(ref " })?;
            }
            write_heap_type(ty, output)?;
            if reference {
                output.write_char(')')?;
            }
            Ok(())
        }
        Operand::Lanes(lanes) => {
            for lane in lanes {
                write!(output, " {lane}")?;
            }
            Ok(())
        }
        Operand::TryTable(table) => {
            write_block_type(table.ty, output)?;
            for catch in &table.catches {
                match catch {
                    Catch::One { tag, label } => write!(output, " (catch {tag} {label})")?,
                    Catch::OneRef { tag, label } => write!(output, " (catch_ref {tag} {label})")?,
                    Catch::All { label } => write!(output, " (catch_all {label})")?,
                    Catch::AllRef { label } => write!(output, " (catch_all_ref {label})")?,
                }
            }
            Ok(())
        }
        Operand::ResumeTable(table) => {
            for handler in &table.handlers {
                match handler {
                    Handle::OnLabel { tag, label } => write!(output, " (on {tag} {label})")?,
                    Handle::OnSwitch { tag } => write!(output, " (on {tag} switch)")?,
                }
            }
            Ok(())
        }
        Operand::Ordering(order) => output.write_str(match order {
            Ordering::AcqRel => " acq_rel",
            Ordering::SeqCst => " seq_cst",
        }),
        Operand::ReferenceType(ty) => write!(output, " {ty}"),
    }
}

fn write_block_type(ty: BlockType, output: &mut dyn Write) -> fmt::Result {
    match ty {
        BlockType::Empty => Ok(()),
        BlockType::Type(ty) => write!(output, " (result {ty})"),
        BlockType::FuncType(index) => write!(output, " (type {index})"),
    }
}

fn write_heap_type(ty: HeapType, output: &mut dyn Write) -> fmt::Result {
    match ty {
        HeapType::Concrete(index) => write!(output, "{index}"),
        HeapType::Exact(index) => write!(output, "(exact {index})"),
        HeapType::Abstract { shared, ty } => {
            if shared {
                output.write_str("(shared ")?;
            }
            output.write_str(match ty {
                AbstractHeapType::Func => "func",
                AbstractHeapType::Extern => "extern",
                AbstractHeapType::Any => "any",
                AbstractHeapType::None => "none",
                AbstractHeapType::NoExtern => "noextern",
                AbstractHeapType::NoFunc => "nofunc",
                AbstractHeapType::Eq => "eq",
                AbstractHeapType::Struct => "struct",
                AbstractHeapType::Array => "array",
                AbstractHeapType::I31 => "i31",
                AbstractHeapType::Exn => "exn",
                AbstractHeapType::NoExn => "noexn",
                AbstractHeapType::Cont => "cont",
                AbstractHeapType::NoCont => "nocont",
            })?;
            if shared {
                output.write_char(')')?;
            }
            Ok(())
        }
    }
}

// Decimal finite values round-trip at their original precision. Handle special
// values explicitly so the sign of zero and every NaN payload remain visible.
fn write_float(
    bits: u64,
    fraction_bits: u32,
    exponent_bits: u32,
    output: &mut dyn Write,
) -> fmt::Result {
    let fraction_mask = (1u64 << fraction_bits) - 1;
    let exponent_mask = ((1u64 << exponent_bits) - 1) << fraction_bits;
    let negative = bits >> (fraction_bits + exponent_bits) != 0;
    if bits & exponent_mask == exponent_mask {
        output.write_str(if negative { " -" } else { " " })?;
        let fraction = bits & fraction_mask;
        if fraction == 0 {
            output.write_str("inf")
        } else {
            write!(output, "nan:0x{fraction:x}")
        }
    } else if fraction_bits == 23 {
        write!(output, " {:?}", f32::from_bits(bits as u32))
    } else {
        write!(output, " {:?}", f64::from_bits(bits))
    }
}
