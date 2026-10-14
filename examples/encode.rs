use fWASM::{
    Code, Encoder, Instruction, WasmModule,
    wasm_encoder::{CodeSection, Function, FunctionSection, Module, TypeSection, ValType},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("usage: encode <output.wasm>")?;
    let mut encoder = Encoder::new();
    encoder.encode(&Instruction::with_i32(Code::I32Const, 42)?, 0)?;
    encoder.encode(&Instruction::with(Code::End)?, 0)?;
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
    let bytes = module.finish();
    WasmModule::parse(&bytes)?;
    std::fs::write(path, bytes)?;
    Ok(())
}
