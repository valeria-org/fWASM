use fWASM::{Code, WasmModule};
use std::io::{self, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("usage: disasm <module.wasm>")?;
    let module = WasmModule::parse(&std::fs::read(path)?)?;
    let stdout = io::stdout();
    let mut output = io::BufWriter::new(stdout.lock());
    write_disassembly(&module, &mut output)?;
    output.flush()?;
    Ok(())
}

fn write_disassembly(
    module: &WasmModule,
    output: &mut impl Write,
) -> Result<(), Box<dyn std::error::Error>> {
    for (index, function) in module.functions().iter().enumerate() {
        if index != 0 {
            writeln!(output)?;
        }
        let name = module.function_name(function.index).unwrap_or("<unnamed>");
        writeln!(
            output,
            "function {} ({name:?}), type {}",
            function.index, function.type_index
        )?;
        if function.is_imported() {
            writeln!(output, "  imported")?;
            continue;
        }
        let mut depth = 0usize;
        for instruction in module.decoder(function.index)?.try_iter() {
            let instruction = instruction?;
            let code = instruction.code();
            if matches!(
                code,
                Code::End | Code::Else | Code::Catch | Code::CatchAll | Code::Delegate
            ) {
                depth = depth.saturating_sub(1);
            }
            write!(output, "  {:08x}  ", instruction.ip())?;
            for _ in 0..depth {
                write!(output, "  ")?;
            }
            writeln!(output, "{instruction}")?;
            if matches!(
                code,
                Code::Block
                    | Code::Loop
                    | Code::If
                    | Code::Try
                    | Code::TryTable
                    | Code::Else
                    | Code::Catch
                    | Code::CatchAll
            ) {
                depth += 1;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fWASM::wasm_encoder::{
        CodeSection, Function, FunctionSection, Instruction, Module, TypeSection,
    };

    #[test]
    fn nested_control_flow_has_aligned_addresses_and_indentation() {
        let mut types = TypeSection::new();
        types.ty().function([], []);
        let mut functions = FunctionSection::new();
        functions.function(0);
        let mut body = Function::new([]);
        body.instruction(&Instruction::Block(fWASM::wasm_encoder::BlockType::Empty))
            .instruction(&Instruction::I32Const(1))
            .instruction(&Instruction::If(fWASM::wasm_encoder::BlockType::Empty))
            .instruction(&Instruction::Nop)
            .instruction(&Instruction::Else)
            .instruction(&Instruction::Nop)
            .instruction(&Instruction::End)
            .instruction(&Instruction::End)
            .instruction(&Instruction::End);
        let mut code = CodeSection::new();
        code.function(&body);
        let mut binary = Module::new();
        binary.section(&types).section(&functions).section(&code);
        let module = WasmModule::parse(&binary.finish()).unwrap();
        let mut output = Vec::new();
        write_disassembly(&module, &mut output).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            concat!(
                "function 0 (\"<unnamed>\"), type 0\n",
                "  00000017  block\n",
                "  00000019    i32.const 1\n",
                "  0000001b    if\n",
                "  0000001d      nop\n",
                "  0000001e    else\n",
                "  0000001f      nop\n",
                "  00000020    end\n",
                "  00000021  end\n",
                "  00000022  end\n",
            )
        );
    }
}
