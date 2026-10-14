mod common;
use common::*;
use fWASM::{
    Code, Decoder, DecoderOptions, Encoder, EncoderOptions, Instruction, WasmFeatures, WasmModule,
    WasmProposal,
    wasmparser::{self, Operator},
};

fn all_features() -> WasmFeatures {
    WasmFeatures::from_wasmparser(wasmparser::WasmFeatures::all())
}

#[test]
fn constructs_and_encodes_an_expression_and_reuses_the_output_buffer() {
    let instructions = [
        Instruction::with_i32(Code::I32Const, 42).unwrap(),
        Instruction::with_u32(Code::LocalSet, 3).unwrap(),
        Instruction::with(Code::End).unwrap(),
    ];
    let mut encoder = Encoder::with_capacity(32);
    for instruction in &instructions {
        encoder.encode(instruction, 0x1000).unwrap();
    }
    assert_eq!(encoder.buffer(), &[0x41, 42, 0x21, 3, 0x0b]);
    let bytes = encoder.take_buffer();
    assert!(encoder.buffer().is_empty());
    encoder.set_buffer(bytes);
    encoder.write_u8(0x01);
    assert_eq!(encoder.get_buffer(), &[0x41, 42, 0x21, 3, 0x0b, 1]);
    assert!(Instruction::with(Code::I32Const).is_err());
    assert!(Instruction::with_i32(Code::I64Const, 1).is_err());
    assert!(Encoder::with_options(0x8000).is_err());
}

#[test]
fn encoding_reconstructs_values_and_preserves_original_bytes_only_when_requested() {
    let bytes = [0x41, 0xaa, 0]; // padded encoding of i32.const 42
    let mut instruction = Decoder::with_ip(&bytes, 10, DecoderOptions::NONE).decode();
    assert_eq!(instruction.encode().unwrap(), [0x41, 42]);
    let mut encoder = Encoder::with_options(EncoderOptions::PRESERVE_ORIGINAL_BYTES).unwrap();
    assert_eq!(encoder.encode(&instruction, 100).unwrap(), 3);
    assert_eq!(encoder.take_buffer(), bytes);
    instruction.set_ip(999);
    encoder.encode(&instruction, 0).unwrap();
    assert_eq!(encoder.take_buffer(), bytes);
    instruction.set_immediate_i32(1000).unwrap();
    assert!(instruction.is_modified());
    assert_eq!(instruction.raw(), bytes);
    assert_eq!(encoder.encode(&instruction, u64::MAX).unwrap(), 3);
    assert_eq!(encoder.take_buffer(), [0x41, 0xe8, 7]);
    instruction.set_opcode(Operator::I64Const { value: i64::MIN });
    assert!(instruction.set_immediate_i32(3).is_err());
    let encoded = instruction.encode().unwrap();
    assert_eq!(
        Decoder::new(&encoded, 0).decode().immediate_i64(),
        Some(i64::MIN)
    );
}

#[test]
fn integer_boundary_values_round_trip() {
    for value in [
        i32::MIN,
        -129,
        -128,
        -65,
        -64,
        -1,
        0,
        63,
        64,
        127,
        128,
        i32::MAX,
    ] {
        let encoded = Instruction::with_i32(Code::I32Const, value)
            .unwrap()
            .encode()
            .unwrap();
        assert_eq!(
            Decoder::new(&encoded, 0).decode().immediate_i32(),
            Some(value)
        );
    }
    for value in [i64::MIN, i64::MAX, -1, 0, 1 << 40] {
        let encoded = Instruction::with_i64(Code::I64Const, value)
            .unwrap()
            .encode()
            .unwrap();
        assert_eq!(
            Decoder::new(&encoded, 0).decode().immediate_i64(),
            Some(value)
        );
    }
    let encoded = Instruction::with_u32(Code::Call, u32::MAX)
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(encoded, [0x10, 0xff, 0xff, 0xff, 0xff, 0x0f]);
}

#[test]
fn float_simd_branch_table_and_multi_memory_immediates_round_trip() {
    let branch = [0x0e, 2, 0x80, 0, 1, 0];
    assert_eq!(
        Decoder::new(&branch, 0).decode().encode().unwrap(),
        [0x0e, 2, 0, 1, 0]
    );
    let bytes = [0x43, 1, 0, 0xc0, 0x7f];
    assert_eq!(Decoder::new(&bytes, 0).decode().encode().unwrap(), bytes);
    let mut encoder = Encoder::new();
    encoder
        .encode_instruction(&fWASM::wasm_encoder::Instruction::BrTable(
            vec![0, 1, 128].into(),
            2,
        ))
        .unwrap();
    assert_eq!(encoder.take_buffer(), [0x0e, 3, 0, 1, 0x80, 1, 2]);
    let memarg = wasmparser::MemArg {
        align: 3,
        max_align: 3,
        offset: u64::MAX,
        memory: 7,
    };
    let instruction = Instruction::with_opcode(Operator::I64Load { memarg });
    let encoded = instruction.encode().unwrap();
    let decoded = Decoder::new(&encoded, 0).decode();
    assert_eq!(decoded.opcode(), instruction.opcode());
    assert_eq!(decoded.memory_index(), Some(7));
    let bytes = [
        0xfd, 0x0c, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    ];
    assert_eq!(Decoder::new(&bytes, 0).decode().encode().unwrap(), bytes);
}

#[test]
fn every_catalog_operator_without_immediates_can_be_constructed_and_encoded() {
    for code in Code::values()
        .iter()
        .copied()
        .filter(|c| *c != Code::INVALID && c.op_count() == 0)
    {
        let instruction = Instruction::with(code).unwrap();
        let bytes = instruction
            .encode()
            .unwrap_or_else(|error| panic!("{code:?}: {error}"));
        let mut decoder =
            Decoder::with_features(&bytes, 0, DecoderOptions::NO_INVALID_CHECK, all_features())
                .unwrap();
        assert_eq!(decoder.decode().code(), code, "{code:?}");
        assert_eq!(decoder.position(), bytes.len());
    }
}

#[test]
fn failures_do_not_append_partial_encodings() {
    let mut encoder = Encoder::new();
    encoder.write_u8(0xab);
    assert!(encoder.encode(&Instruction::default(), 0).is_err());
    let lane = Instruction::with_opcode(Operator::I8x16ExtractLaneS { lane: 16 });
    assert!(encoder.encode(&lane, 0).is_err());
    let memarg = wasmparser::MemArg {
        align: 64,
        max_align: 2,
        memory: 0,
        offset: 0,
    };
    assert!(
        encoder
            .encode_operator(&Operator::I32Load { memarg })
            .is_err()
    );
    let memarg = wasmparser::MemArg {
        align: 3,
        max_align: 3,
        memory: 0,
        offset: 0,
    };
    assert!(
        encoder
            .encode_operator(&Operator::I32Load { memarg })
            .is_err()
    );
    let mut lanes = [0; 16];
    lanes[3] = 32;
    assert!(
        encoder
            .encode_operator(&Operator::I8x16Shuffle { lanes })
            .is_err()
    );
    let native = fWASM::wasm_encoder::Instruction::I32Load(fWASM::wasm_encoder::MemArg {
        align: 65,
        offset: 0,
        memory_index: 1,
    });
    assert!(encoder.encode_instruction(&native).is_err());
    assert_eq!(encoder.buffer(), [0xab]);
}

#[test]
fn reference_exception_and_continuation_fields_round_trip() {
    use wasmparser::{BlockType, Catch, Handle, RefType, ResumeTable, TryTable};
    let operators = [
        Operator::BrOnCast {
            relative_depth: 7,
            from_ref_type: RefType::ANYREF,
            to_ref_type: RefType::EQREF,
        },
        Operator::TryTable {
            try_table: TryTable {
                ty: BlockType::FuncType(17),
                catches: vec![Catch::One { tag: 2, label: 3 }, Catch::AllRef { label: 4 }],
            },
        },
        Operator::Resume {
            cont_type_index: 5,
            resume_table: ResumeTable {
                handlers: vec![
                    Handle::OnLabel { tag: 6, label: 7 },
                    Handle::OnSwitch { tag: 8 },
                ],
            },
        },
        Operator::F64Const {
            value: f64::from_bits(0xfff0000000000001).into(),
        },
    ];
    for opcode in operators {
        let instruction = Instruction::with_opcode(opcode);
        let bytes = instruction.encode().unwrap();
        let decoded =
            Decoder::with_features(&bytes, 0, DecoderOptions::NO_INVALID_CHECK, all_features())
                .unwrap()
                .decode();
        assert_eq!(decoded.opcode(), instruction.opcode());
        for index in 0..instruction.op_count() {
            assert_eq!(decoded.operand(index), instruction.operand(index));
        }
    }
}

#[test]
fn reencodes_validated_modules_and_all_their_proposal_instructions() {
    for bytes in [
        tiny_module(),
        multi_value_block_module(),
        simd_module(),
        extended_simd_module(),
        atomic_module(),
        memory64_module(),
        legacy_exception_module(),
        tail_call_module(),
        try_table_module(),
        gc_module(),
    ] {
        let mut features = WasmFeatures::default();
        features.set(WasmProposal::LegacyExceptions, true);
        let module = WasmModule::parse_with_features(&bytes, features).unwrap();
        assert_eq!(module.encode().unwrap(), bytes);
        for function in module.functions().iter().filter(|f| !f.is_imported()) {
            let mut encoder = Encoder::new();
            let body = module.function_body(function.index).unwrap();
            for instruction in module.decoder(function.index).unwrap() {
                encoder.encode(&instruction, instruction.ip()).unwrap();
            }
            assert_eq!(encoder.take_buffer(), body.expression);
        }
    }
}

#[test]
fn builds_a_new_binary_with_section_builders_and_preserves_custom_data() {
    use fWASM::wasm_encoder::{
        CodeSection, CustomSection, Function, FunctionSection, Module, TypeSection, ValType,
    };
    let mut encoder = Encoder::new();
    encoder
        .encode(&Instruction::with_i32(Code::I32Const, 42).unwrap(), 0)
        .unwrap();
    encoder
        .encode(&Instruction::with(Code::End).unwrap(), 0)
        .unwrap();
    let mut types = TypeSection::new();
    types.ty().function([], [ValType::I32]);
    let mut functions = FunctionSection::new();
    functions.function(0);
    let mut body = Function::new([]);
    body.raw(encoder.take_buffer());
    let mut code = CodeSection::new();
    code.function(&body);
    let mut module = Module::new();
    module.section(&types).section(&functions).section(&code);
    module.section(&CustomSection {
        name: "test".into(),
        data: (&b"payload"[..]).into(),
    });
    let bytes = module.finish();
    let module = WasmModule::parse(&bytes).unwrap();
    assert_eq!(
        module.decoder(0).unwrap().decode().immediate_i32(),
        Some(42)
    );
    let encoded = module.encode().unwrap();
    let reparsed = WasmModule::parse(&encoded).unwrap();
    let range = reparsed.custom_section("test").unwrap().data_range.clone();
    assert_eq!(&reparsed.bytes()[range], b"payload");
}
