use fWASM::WasmModule;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("usage: disasm <module.wasm>")?;
    let module = WasmModule::parse(&std::fs::read(path)?)?;
    for function in module.functions() {
        let name = module.function_name(function.index).unwrap_or("<unnamed>");
        println!(
            "function {} ({name}), type {}",
            function.index, function.type_index
        );
        if function.is_imported() {
            println!("  imported");
            continue;
        }
        for instruction in module.decoder(function.index)?.try_iter() {
            let instruction = instruction?;
            if let Some(opcode) = instruction.opcode() {
                println!("  {:08x}  {opcode:?}", instruction.ip());
            }
        }
    }
    Ok(())
}
