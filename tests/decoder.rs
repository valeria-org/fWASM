use fWASM::{
    Code, Decoder, DecoderError, DecoderOptions, Instruction, Mnemonic, OpKind, Operand,
    wasmparser::Operator,
};

fn decode_all(bytes: &[u8]) -> Vec<Instruction<'_>> {
    Decoder::new(bytes, DecoderOptions::VALIDATE_EXPRESSION)
        .try_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

#[test]
fn iced_decode_out_metadata_and_positions() {
    let bytes = [0x41, 0x7f, 0x42, 0x80, 1, 0x0b];
    let mut decoder = Decoder::with_ip(&bytes, 0x1000, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    assert!(instruction.is_invalid());
    decoder.decode_out(&mut instruction);
    assert_eq!(instruction.code(), Code::I32Const);
    assert_eq!(instruction.mnemonic(), Mnemonic::I32Const);
    assert_eq!(
        instruction.opcode(),
        Some(&Operator::I32Const { value: -1 })
    );
    assert_eq!(instruction.immediate_i32(), Some(-1));
    assert_eq!(instruction.ip(), 0x1000);
    assert_eq!(instruction.next_ip(), 0x1002);
    assert_eq!(instruction.len(), 2);
    assert_eq!(instruction.raw(), &bytes[..2]);
    assert_eq!(decoder.position(), 2);
    assert_eq!(decoder.max_position(), 6);
    assert_eq!(decoder.ip(), 0x1002);
    assert_eq!(decoder.last_error(), DecoderError::None);
    decoder.decode_into(&mut instruction);
    assert_eq!(instruction.immediate_i64(), Some(128));
    assert_eq!(decoder.iter().next().unwrap().code(), Code::End);
    assert!(!decoder.can_decode());
    assert!(decoder.decode().is_invalid());
    assert_eq!(decoder.last_error(), DecoderError::NoMoreBytes);
    assert_eq!(decoder.position(), 6);
}

#[test]
fn typed_immediates_keep_nan_vector_and_memory64_bits() {
    let mut bytes = vec![0x43, 1, 0, 0xc0, 0x7f, 0xfd, 0x0c];
    bytes.extend(0..16);
    bytes.extend([0x29, 0, 0x80, 0x80, 0x80, 0x80, 0x10, 0x0b]);
    let instructions = decode_all(&bytes);
    assert!(
        matches!(instructions[0].opcode(), Some(Operator::F32Const { value }) if value.bits() == 0x7fc00001)
    );
    assert_eq!(instructions[0].op_kind(0), OpKind::Float32);
    assert!(
        matches!(instructions[1].operand(0), Some(Operand::Vector128(value)) if value.bytes() == &(0..16).collect::<Vec<_>>()[..])
    );
    assert_eq!(instructions[1].len(), 18);
    assert_eq!(instructions[2].memory_displacement64(), Some(1 << 32));
    assert_eq!(instructions[2].memory_index(), Some(0));
    assert_eq!(instructions[2].op_kind(0), OpKind::Memory);
    assert_eq!(instructions[2].op_kind(1), OpKind::None);
}

#[test]
fn complete_expressions_require_closure_and_report_eof_failure_once() {
    for bytes in [&[][..], &[0x01][..], &[0x02, 0x40, 0x0b][..]] {
        let mut decoder = Decoder::new(bytes, DecoderOptions::VALIDATE_EXPRESSION);
        let instructions: Vec<_> = decoder.iter().collect();
        let last = instructions.last().unwrap();
        assert!(last.is_invalid());
        assert_eq!(last.decode_error(), DecoderError::InvalidExpression);
        assert_eq!(last.len(), 0);
        assert!(!decoder.can_decode());
        assert!(decoder.try_decode().unwrap().is_none());
    }
    assert_eq!(
        Decoder::new(&[0x01], DecoderOptions::NONE)
            .into_iter()
            .count(),
        1
    );
}

#[test]
fn invalid_encodings_advance_and_can_recover_or_stop() {
    let bytes = [0xff, 0x41, 42];
    let mut decoder = Decoder::new(&bytes, DecoderOptions::NONE);
    let bad = decoder.decode();
    assert_eq!(bad.code(), Code::INVALID);
    assert_eq!(bad.raw(), &[0xff]);
    assert_eq!(decoder.last_error(), DecoderError::InvalidInstruction);
    assert_eq!(decoder.last_error_detail().unwrap().offset(), 0);
    assert!(decoder.can_decode());
    assert_eq!(decoder.decode().immediate_i32(), Some(42));
    assert_eq!(decoder.last_error(), DecoderError::None);
    assert!(decoder.last_error_detail().is_none());
    let mut decoder = Decoder::new(&bytes, DecoderOptions::STOP_ON_ERROR);
    assert!(decoder.try_decode().is_err());
    assert_eq!(decoder.position(), 1);
    assert!(!decoder.can_decode());
    for bytes in [&[0x41][..], &[0x41, 0x80][..], &[0x43, 0, 0][..]] {
        let mut decoder = Decoder::new(bytes, DecoderOptions::NONE);
        assert!(decoder.decode().is_invalid());
        assert_eq!(decoder.last_error(), DecoderError::NoMoreBytes);
        assert_eq!(decoder.position(), bytes.len());
    }
    let bad = [0x41, 0xff, 0xff, 0xff, 0xff, 0x0f];
    assert!(
        Decoder::new(&bad, DecoderOptions::NO_INVALID_CHECK)
            .decode()
            .is_invalid()
    );
}

#[test]
fn relaxed_option_skips_nesting_lanes_and_natural_alignment() {
    for bytes in [&[0x05][..], &[0xfd, 0x15, 16][..], &[0x28, 3, 0][..]] {
        assert!(
            Decoder::new(bytes, DecoderOptions::NONE)
                .decode()
                .is_invalid()
        );
        assert!(
            !Decoder::new(bytes, DecoderOptions::NO_INVALID_CHECK)
                .decode()
                .is_invalid()
        );
    }
    assert!(Decoder::try_new(&[], 0x8000).is_err());
    assert!(
        Decoder::try_new(
            &[],
            DecoderOptions::NO_INVALID_CHECK | DecoderOptions::VALIDATE_EXPRESSION
        )
        .is_err()
    );
}

#[test]
fn seeking_rebuilds_control_stack_and_failures_are_atomic() {
    // if; nop; else; block; end; end; end
    let bytes = [0x04, 0x40, 0x01, 0x05, 0x02, 0x40, 0x0b, 0x0b, 0x0b];
    let mut decoder = Decoder::with_ip(&bytes, 100, DecoderOptions::VALIDATE_EXPRESSION);
    decoder.set_position(3).unwrap();
    assert_eq!(decoder.ip(), 103);
    assert_eq!(decoder.decode().code(), Code::Else);
    let before = (decoder.position(), decoder.ip(), decoder.last_error());
    assert!(decoder.set_position(5).is_err());
    assert!(decoder.set_position(10).is_err());
    assert_eq!(
        (decoder.position(), decoder.ip(), decoder.last_error()),
        before
    );
    decoder.set_position(6).unwrap();
    let clone = decoder.clone();
    assert_eq!(
        decoder.iter().collect::<Vec<_>>(),
        clone.into_iter().collect::<Vec<_>>()
    );
    decoder.set_position(0).unwrap();
    decoder.set_ip(u64::MAX);
    assert_eq!(decoder.decode().next_ip(), 1);
    assert_eq!(decoder.ip(), 1);
    decoder.set_position(3).unwrap();
    assert_eq!(decoder.ip(), 2);
    let mut broken = Decoder::new(&[0xff, 0x01], DecoderOptions::NONE);
    assert!(broken.set_position(1).is_err());
    assert_eq!(broken.position(), 0);
}

#[test]
fn branch_tables_operand_count_and_flow_control() {
    let instructions = decode_all(&[0x0e, 2, 0, 0, 0, 0x0b]);
    let Some(Operand::BranchTable(targets)) = instructions[0].operand(0) else {
        panic!("branch table")
    };
    assert_eq!(targets.default(), 0);
    assert_eq!(
        targets.targets().collect::<Result<Vec<_>, _>>().unwrap(),
        [0, 0]
    );
    assert_eq!(instructions[0].op_count(), 1);
    assert_eq!(
        instructions[0].flow_control(),
        fWASM::FlowControl::IndirectBranch
    );
    let instruction = Instruction::with_opcode(Operator::CallIndirect {
        type_index: 4,
        table_index: 2,
    });
    assert_eq!(instruction.op_code().op_count(), 2);
    assert_eq!(instruction.operand(0), Some(Operand::Index(4)));
    assert_eq!(instruction.operand(1), Some(Operand::Index(2)));
    assert_eq!(instruction.op_code().mnemonic(), Mnemonic::CallIndirect);
    assert_eq!(instruction.flow_control(), fWASM::FlowControl::IndirectCall);
}
