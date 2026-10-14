use fWASM::{
    Code, Decoder, DecoderOptions, FmtFormatter, Formatter, Instruction, Mnemonic,
    format_to_string,
    wasmparser::{
        AbstractHeapType, BlockType, Catch, Handle, HeapType, Ieee32, Ieee64, MemArg, Operator,
        Ordering, RefType, ResumeTable, TryTable, V128, ValType,
    },
};
use std::fmt::{self, Write};

fn text(opcode: Operator<'_>) -> String {
    format_to_string(&Instruction::with_opcode(opcode))
}

#[test]
fn decoded_and_edited_instructions_use_wat_names_and_current_operands() {
    let mut instruction = Decoder::new(&[0x41, 42], DecoderOptions::NONE).decode();
    assert_eq!(instruction.to_string(), "i32.const 42");
    instruction.set_immediate_i32(-123).unwrap();
    assert_eq!(format_to_string(&instruction), "i32.const -123");
    assert_eq!(instruction.raw(), &[0x41, 42]);
    assert_eq!(Mnemonic::I32Const.as_str(), "I32Const");
    assert_eq!(Mnemonic::I32Const.to_string(), "I32Const");
    assert_eq!(text(Operator::LocalGet { local_index: 3 }), "local.get 3");
    assert_eq!(text(Operator::BrIf { relative_depth: 2 }), "br_if 2");
    assert_eq!(
        text(Operator::I64Const { value: i64::MIN }),
        "i64.const -9223372036854775808"
    );
    assert_eq!(
        Instruction::with(Code::I32TruncSatF64U)
            .unwrap()
            .to_string(),
        "i32.trunc_sat_f64_u"
    );
    assert_eq!(
        Instruction::with(Code::I16x8ExtAddPairwiseI8x16S)
            .unwrap()
            .to_string(),
        "i16x8.extadd_pairwise_i8x16_s"
    );
    assert_eq!(
        Instruction::with(Code::I32x4RelaxedTruncF32x4S)
            .unwrap()
            .to_string(),
        "i32x4.relaxed_trunc_f32x4_s"
    );
}

#[test]
fn block_signatures_select_and_indirect_calls_are_explicit() {
    assert_eq!(
        text(Operator::Block {
            blockty: BlockType::Empty
        }),
        "block"
    );
    assert_eq!(
        text(Operator::Loop {
            blockty: BlockType::Type(ValType::I64)
        }),
        "loop (result i64)"
    );
    assert_eq!(
        text(Operator::If {
            blockty: BlockType::FuncType(4)
        }),
        "if (type 4)"
    );
    assert_eq!(
        text(Operator::TypedSelect { ty: ValType::I32 }),
        "select (result i32)"
    );
    assert_eq!(
        text(Operator::TypedSelectMulti {
            tys: vec![ValType::I32, ValType::I64]
        }),
        "select (result i32 i64)"
    );
    assert_eq!(
        text(Operator::CallIndirect {
            type_index: 7,
            table_index: 2
        }),
        "call_indirect 2 (type 7)"
    );
    assert_eq!(
        text(Operator::ReturnCallIndirect {
            type_index: 7,
            table_index: 2
        }),
        "return_call_indirect 2 (type 7)"
    );
    assert_eq!(
        text(Operator::MemoryInit {
            data_index: 7,
            mem: 2
        }),
        "memory.init 2 7"
    );
    assert_eq!(
        text(Operator::TableInit {
            elem_index: 7,
            table: 2
        }),
        "table.init 2 7"
    );
}

#[test]
fn memory_arguments_omit_defaults_and_keep_memory64_offsets() {
    let mut memarg = MemArg {
        align: 2,
        max_align: 2,
        offset: 0,
        memory: 0,
    };
    assert_eq!(text(Operator::I32Load { memarg }), "i32.load");
    memarg.align = 0;
    memarg.offset = (1 << 32) + 17;
    memarg.memory = 3;
    assert_eq!(
        text(Operator::I32Load { memarg }),
        "i32.load 3 offset=4294967313 align=1"
    );
    assert_eq!(
        text(Operator::I32AtomicRmw8AddU { memarg }),
        "i32.atomic.rmw8.add_u 3 offset=4294967313 align=1"
    );
    memarg.align = 255;
    assert_eq!(
        text(Operator::I32Load { memarg }),
        "i32.load 3 offset=4294967313 align=2^255"
    );
    assert_eq!(
        text(Operator::GlobalAtomicRmwCmpxchg {
            ordering: Ordering::AcqRel,
            global_index: 4
        }),
        "global.atomic.rmw.cmpxchg acq_rel 4"
    );
    assert_eq!(
        text(Operator::GlobalAtomicGet {
            ordering: Ordering::SeqCst,
            global_index: 4
        }),
        "global.atomic.get seq_cst 4"
    );
}

#[test]
fn floating_point_text_preserves_signs_payloads_and_precision() {
    assert_eq!(
        text(Operator::F32Const {
            value: Ieee32::from(f32::from_bits(1))
        }),
        "f32.const 1e-45"
    );
    assert_eq!(
        text(Operator::F64Const {
            value: Ieee64::from(-0.0)
        }),
        "f64.const -0.0"
    );
    for bits in [0, 0x80000000, 1, 0x7f7fffff, 0x3f800001, 0x00800000] {
        let output = text(Operator::F32Const {
            value: Ieee32::from(f32::from_bits(bits)),
        });
        let value = output
            .strip_prefix("f32.const ")
            .unwrap()
            .parse::<f32>()
            .unwrap();
        assert_eq!(value.to_bits(), bits);
    }
    for bits in [
        0,
        0x8000000000000000,
        1,
        0x7fefffffffffffff,
        0x3ff0000000000001,
    ] {
        let output = text(Operator::F64Const {
            value: Ieee64::from(f64::from_bits(bits)),
        });
        let value = output
            .strip_prefix("f64.const ")
            .unwrap()
            .parse::<f64>()
            .unwrap();
        assert_eq!(value.to_bits(), bits);
    }
    assert_eq!(
        text(Operator::F32Const {
            value: Ieee32::from(f32::from_bits(0x7fc00001))
        }),
        "f32.const nan:0x400001"
    );
    assert_eq!(
        text(Operator::F64Const {
            value: Ieee64::from(f64::from_bits(0xfff0000000000001))
        }),
        "f64.const -nan:0x1"
    );
    assert_eq!(
        text(Operator::F32Const {
            value: Ieee32::from(f32::from_bits(0x7f800000))
        }),
        "f32.const inf"
    );
    assert_eq!(
        text(Operator::F64Const {
            value: Ieee64::from(f64::from_bits(0xfff0000000000000))
        }),
        "f64.const -inf"
    );
}

#[test]
fn vectors_lanes_and_branch_tables_are_readable() {
    assert_eq!(
        text(Operator::V128Const {
            value: V128::from(u128::from_le_bytes([
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
            ]))
        }),
        "v128.const i32x4 0x03020100 0x07060504 0x0b0a0908 0x0f0e0d0c"
    );
    assert_eq!(
        text(Operator::I8x16ExtractLaneS { lane: 15 }),
        "i8x16.extract_lane_s 15"
    );
    assert_eq!(
        text(Operator::I8x16Shuffle {
            lanes: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 31]
        }),
        "i8x16.shuffle 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 31"
    );
    let instruction = Decoder::new(
        &[0x0e, 3, 0, 1, 0x80, 1, 2],
        DecoderOptions::NO_INVALID_CHECK,
    )
    .decode();
    assert_eq!(instruction.to_string(), "br_table 0 1 128 2");
    let instruction = Decoder::new(&[0x0e, 0, 7], DecoderOptions::NO_INVALID_CHECK).decode();
    assert_eq!(instruction.to_string(), "br_table 7");
}

#[test]
fn reference_gc_exception_and_continuation_fields_keep_their_meaning() {
    assert_eq!(
        text(Operator::RefNull {
            hty: HeapType::FUNC
        }),
        "ref.null func"
    );
    assert_eq!(
        text(Operator::RefTestNullable {
            hty: HeapType::EXTERN
        }),
        "ref.test (ref null extern)"
    );
    assert_eq!(
        text(Operator::RefCastNonNull {
            hty: HeapType::Abstract {
                shared: true,
                ty: AbstractHeapType::Struct
            }
        }),
        "ref.cast (ref (shared struct))"
    );
    assert_eq!(
        text(Operator::BrOnCast {
            relative_depth: 2,
            from_ref_type: RefType::ANYREF,
            to_ref_type: RefType::STRUCTREF
        }),
        "br_on_cast 2 anyref structref"
    );
    assert_eq!(
        text(Operator::StructGet {
            struct_type_index: 4,
            field_index: 1
        }),
        "struct.get 4 1"
    );
    assert_eq!(
        text(Operator::TryTable {
            try_table: TryTable {
                ty: BlockType::Type(ValType::I32),
                catches: vec![
                    Catch::One { tag: 1, label: 2 },
                    Catch::OneRef { tag: 3, label: 4 },
                    Catch::All { label: 5 },
                    Catch::AllRef { label: 6 }
                ]
            }
        }),
        "try_table (result i32) (catch 1 2) (catch_ref 3 4) (catch_all 5) (catch_all_ref 6)"
    );
    assert_eq!(
        text(Operator::Resume {
            cont_type_index: 2,
            resume_table: ResumeTable {
                handlers: vec![
                    Handle::OnLabel { tag: 3, label: 4 },
                    Handle::OnSwitch { tag: 5 }
                ]
            }
        }),
        "resume 2 (on 3 4) (on 5 switch)"
    );
}

#[test]
fn invalid_instructions_show_consumed_bytes_and_eof_sentinels() {
    assert_eq!(Instruction::default().to_string(), ".invalid");
    let instruction = Decoder::new(&[0x41, 0x80], DecoderOptions::NONE).decode();
    assert_eq!(instruction.to_string(), ".invalid 0x41 0x80");
    let instruction = Decoder::new(&[], DecoderOptions::VALIDATE_EXPRESSION).decode();
    assert_eq!(instruction.to_string(), ".invalid");
}

#[test]
fn uppercase_option_and_sink_errors_are_respected() {
    let mut formatter = FmtFormatter::new();
    assert!(!formatter.options().uppercase_mnemonics);
    formatter.options_mut().uppercase_mnemonics = true;
    let instruction = Instruction::with_opcode(Operator::Block {
        blockty: BlockType::Type(ValType::I32),
    });
    let mut output = String::new();
    formatter.format(&instruction, &mut output).unwrap();
    assert_eq!(output, "BLOCK (result i32)");
    struct FailingSink;
    impl Write for FailingSink {
        fn write_str(&mut self, _: &str) -> fmt::Result {
            Err(fmt::Error)
        }
    }
    assert!(formatter.format(&instruction, &mut FailingSink).is_err());
}
