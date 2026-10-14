mod common;

use common::*;
use fWASM::{
    Mnemonic, WasmFeatures, WasmModule, WasmProposal, WasmTypeDef, WasmValueType,
    wasmparser::Operator,
};

#[test]
fn parses_and_indexes_a_complete_core_module() {
    let bytes = tiny_module();
    let module = WasmModule::parse(&bytes).unwrap();
    assert_eq!(module.bytes(), bytes);
    assert!(matches!(module.types(), [WasmTypeDef::Func(_)]));
    assert_eq!(module.functions().len(), 1);
    assert_eq!(module.exports()[0].name, "run");
    assert_eq!(
        module.sections().iter().map(|s| s.id).collect::<Vec<_>>(),
        [1, 3, 7, 10]
    );
    let body = module.decode_function(0).unwrap();
    assert_eq!(body.operators[0].mnemonic(), Mnemonic::I32Const);
    assert_eq!(
        (
            body.operators[0].stack_inputs,
            body.operators[0].stack_outputs
        ),
        (0, 1)
    );
    assert_eq!(body.operators.last().unwrap().mnemonic(), Mnemonic::End);
    assert_eq!(
        (
            body.operators.last().unwrap().stack_inputs,
            body.operators.last().unwrap().stack_outputs
        ),
        (1, 1)
    );
    let typed = module
        .decoder(0)
        .unwrap()
        .try_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(typed[0].opcode(), Some(&Operator::I32Const { value: 42 }));
    assert_eq!(typed[0].byte_len(), 2);
    for (owned, borrowed) in body.operators.iter().zip(&typed) {
        assert_eq!(owned.offset as u64, borrowed.ip());
        assert_eq!(owned.raw, borrowed.raw());
        assert_eq!(owned.code(), borrowed.code());
        assert_eq!(owned.mnemonic(), borrowed.mnemonic());
        assert_eq!(
            &bytes[owned.offset..owned.offset + owned.byte_len],
            borrowed.raw()
        );
    }
}

#[test]
fn resolves_multi_value_block_type_indices() {
    let module = WasmModule::parse(&multi_value_block_module()).unwrap();
    let body = module.function_body(0).unwrap();
    assert_eq!(
        body.operators[0].result_types,
        [WasmValueType::I32, WasmValueType::I64]
    );
    assert!(matches!(
        module.decoder(0).unwrap().decode().opcode(),
        Some(Operator::Block {
            blockty: fWASM::wasmparser::BlockType::FuncType(0)
        })
    ));
}

#[test]
fn validates_simd_and_honors_the_simd_feature_gate() {
    let module = WasmModule::parse(&simd_module()).unwrap();
    assert_eq!(
        module.function_body(0).unwrap().operators[0].mnemonic(),
        Mnemonic::V128Const
    );
    let mut features = WasmFeatures::default();
    assert!(features.is_enabled(WasmProposal::Simd));
    features.set(WasmProposal::Simd, false);
    assert!(!features.is_enabled(WasmProposal::Simd));
    assert!(WasmModule::parse_with_features(&simd_module(), features).is_err());
}

#[test]
fn decodes_proposal_operators_and_their_stack_arities() {
    for (bytes, expected, arity) in [
        (extended_simd_module(), Mnemonic::I8x16Add, (2, 1)),
        (atomic_module(), Mnemonic::I32AtomicLoad, (1, 1)),
        (tail_call_module(), Mnemonic::ReturnCall, (0, 0)),
        (try_table_module(), Mnemonic::TryTable, (0, 0)),
        (gc_module(), Mnemonic::StructNewDefault, (0, 1)),
    ] {
        let module = WasmModule::parse(&bytes).unwrap();
        let body = module.function_body(0).unwrap();
        let op = body
            .operators
            .iter()
            .find(|op| op.mnemonic() == expected)
            .unwrap();
        assert_eq!((op.stack_inputs, op.stack_outputs), arity, "{expected:?}");
        assert!(
            module
                .decoder(0)
                .unwrap()
                .into_iter()
                .any(|op| op.mnemonic() == expected)
        );
    }
}

#[test]
fn decodes_memory64_and_legacy_exception_control() {
    let module = WasmModule::parse(&memory64_module()).unwrap();
    assert!(module.memories()[0].memory64);
    let body = module.function_body(0).unwrap();
    assert_eq!(body.operators[1].mnemonic(), Mnemonic::I64Load);
    let mut features = WasmFeatures::default();
    features.set(WasmProposal::LegacyExceptions, true);
    let module = WasmModule::parse_with_features(&legacy_exception_module(), features).unwrap();
    assert!(
        module
            .function_body(0)
            .unwrap()
            .operators
            .iter()
            .any(|op| op.mnemonic() == Mnemonic::Catch)
    );
    assert!(
        module
            .decoder(0)
            .unwrap()
            .try_iter()
            .collect::<Result<Vec<_>, _>>()
            .is_ok()
    );
}

#[test]
fn rejects_invalid_modules_indices_and_components() {
    assert!(WasmModule::parse(b"not wasm").is_err());
    let mut bytes = tiny_module();
    bytes.pop();
    assert!(WasmModule::parse(&bytes).is_err());
    let module = WasmModule::parse(&tiny_module()).unwrap();
    assert!(module.function_body(1).is_err());
    assert!(module.decoder(1).is_err());
    assert!(matches!(
        WasmModule::parse(&[0, 0x61, 0x73, 0x6d, 0x0d, 0, 1, 0]),
        Err(fWASM::WasmDecodeError::Unsupported { .. })
    ));
    // Valid encoding with the wrong result type must be rejected by validation.
    let mut bytes = tiny_module();
    bytes[33] = 0x42;
    assert!(WasmModule::parse(&bytes).is_err());
}

fn module_sections(sections: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut module = vec![0, 0x61, 0x73, 0x6d, 1, 0, 0, 0];
    for (id, payload) in sections {
        assert!(payload.len() < 128);
        module.extend([*id, payload.len() as u8]);
        module.extend(payload);
    }
    module
}

fn function_sections(signature: Vec<u8>, expression: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut types = vec![1];
    types.extend(signature);
    let mut code = vec![1, (expression.len() + 1) as u8, 0];
    code.extend(expression);
    vec![(1, types), (3, vec![1, 0]), (10, code)]
}

#[test]
fn a_delegate_closes_its_control_frame_before_the_next_end() {
    // block; try (result i32); i32.const 7; delegate 0; drop; end; end
    let expression = [0x02, 0x40, 0x06, 0x7f, 0x41, 7, 0x18, 0, 0x1a, 0x0b, 0x0b];
    let bytes = module_sections(&function_sections(vec![0x60, 0, 0], &expression));
    let mut features = WasmFeatures::default();
    features.set(WasmProposal::LegacyExceptions, true);
    let module = WasmModule::parse_with_features(&bytes, features).unwrap();
    let body = module.function_body(0).unwrap();
    assert_eq!(body.operators[3].mnemonic(), Mnemonic::Delegate);
    assert_eq!(
        (
            body.operators[3].stack_inputs,
            body.operators[3].stack_outputs
        ),
        (1, 1)
    );
    assert_eq!(body.operators[5].mnemonic(), Mnemonic::End);
    assert_eq!(
        (
            body.operators[5].stack_inputs,
            body.operators[5].stack_outputs
        ),
        (0, 0)
    );
}

#[test]
fn call_signatures_have_no_fixed_arity_limit() {
    let mut signature = vec![0x60, 17];
    signature.extend([0x7f; 17]);
    signature.push(17);
    signature.extend([0x7f; 17]);
    let mut expression = Vec::new();
    for index in 0..17 {
        expression.extend([0x20, index]);
    }
    expression.extend([0x10, 0, 0x0b]);
    let bytes = module_sections(&function_sections(signature, &expression));
    let module = WasmModule::parse(&bytes).unwrap();
    let body = module.function_body(0).unwrap();
    let call = &body.operators[17];
    assert_eq!(call.mnemonic(), Mnemonic::Call);
    assert_eq!((call.stack_inputs, call.stack_outputs), (17, 17));
    assert_eq!(body.operators[18].stack_outputs, 17);
    assert!(body.locals.is_empty());
    assert_eq!(module.function_type(0).unwrap().params().len(), 17);
}

#[test]
fn retains_data_elements_start_and_all_import_index_spaces() {
    // Imported table, memory, mutable global, and function; one defined function.
    let mut imports = vec![4];
    for (name, descriptor) in [
        (b't', vec![1, 0x70, 0, 1]),
        (b'm', vec![2, 0, 1]),
        (b'g', vec![3, 0x7f, 1]),
        (b'f', vec![0, 0]),
    ] {
        imports.extend([1, b'e', 1, name]);
        imports.extend(descriptor);
    }
    let bytes = module_sections(&[
        (1, vec![1, 0x60, 0, 0]),
        (2, imports),
        (3, vec![1, 0]),
        (8, vec![1]),
        // active element segment: table 0, offset 0, function 1
        (9, vec![1, 0, 0x41, 0, 0x0b, 1, 1]),
        (10, vec![1, 2, 0, 0x0b]),
        // active data segment: memory 0, offset 0, bytes "hi"
        (11, vec![1, 0, 0x41, 0, 0x0b, 2, b'h', b'i']),
    ]);
    let module = WasmModule::parse(&bytes).unwrap();
    assert_eq!(module.imports().len(), 4);
    assert_eq!(module.tables().len(), 1);
    assert_eq!(module.memories().len(), 1);
    assert_eq!(module.globals().len(), 1);
    assert!(module.function(0).unwrap().is_imported());
    assert_eq!(module.start(), Some(1));
    assert_eq!(module.elements()[0].item_count, 1);
    assert_eq!(module.data()[0].data, b"hi");
    assert!(matches!(
        module.data()[0].kind,
        fWASM::WasmDataKind::Active {
            memory_index: 0,
            ..
        }
    ));
    assert!(module.function_body(0).is_err());
    assert!(module.decoder(0).is_err());
    assert_eq!(module.decoder(1).unwrap().into_iter().count(), 1);
}
