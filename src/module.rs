//! Whole-module WebAssembly parsing and validated function-body inventory.
//!
//! This layer intentionally owns the module-level index spaces.  A WebAssembly
//! instruction is not independently decodable in the same way as a native
//! instruction: its type, control labels, memory index, table index, and call
//! signature are all resolved against the module.  The byte parser therefore
//! validates the complete module before exposing function bodies and instructions.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

use wasmparser::{
    BinaryReader, BlockType, CompositeInnerType, DataKind, ElementItems, ElementKind, Encoding,
    ExternalKind, FrameKind, FunctionBody, Imports, IndirectNameMap, KnownCustom, ModuleArity,
    Name, NameMap, Operator, Parser, Payload, TypeRef, ValType, Validator,
};

use crate::code::operator_code;
use crate::{Code, Mnemonic, WasmDecodeError, WasmValueType};

/// Proposal gates used when parsing a core WebAssembly module.
///
/// The default is the current WebAssembly 3.0 core feature set exposed by
/// `wasmparser`.  Component-model parsing is deliberately outside this crate's
/// core-module boundary and is not enabled by this wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WasmFeatures(wasmparser::WasmFeatures);

impl WasmFeatures {
    /// The WebAssembly 3.0 core feature set.
    pub const fn core() -> Self {
        Self(wasmparser::WasmFeatures::WASM3)
    }

    /// The original WebAssembly MVP feature set.
    pub const fn mvp() -> Self {
        Self(wasmparser::WasmFeatures::MVP)
    }

    /// Use a parser feature set, including gates not listed by [WasmProposal].
    /// The module API still accepts only core modules.
    pub const fn from_wasmparser(features: wasmparser::WasmFeatures) -> Self {
        Self(features)
    }

    /// Return the underlying validator/parser feature set.
    pub const fn as_wasmparser(self) -> wasmparser::WasmFeatures {
        self.0
    }

    /// Enable or disable one proposal gate.
    pub fn set(&mut self, proposal: WasmProposal, enabled: bool) {
        let flag = proposal.flag();
        if enabled {
            self.0.insert(flag);
        } else {
            self.0.remove(flag);
        }
    }

    /// Test a proposal gate.
    pub fn is_enabled(self, proposal: WasmProposal) -> bool {
        self.0.contains(proposal.flag())
    }
}

impl Default for WasmFeatures {
    fn default() -> Self {
        Self::core()
    }
}

/// Feature gates that can materially change the core binary/instruction model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WasmProposal {
    MutableGlobals,
    ReferenceTypes,
    MultiValue,
    BulkMemory,
    Simd,
    RelaxedSimd,
    Threads,
    SharedEverythingThreads,
    TailCall,
    MultiMemory,
    Exceptions,
    Memory64,
    ExtendedConst,
    FunctionReferences,
    Gc,
    GcTypes,
    SignExtension,
    SaturatingFloatToInt,
    Floats,
    MemoryControl,
    CustomPageSizes,
    LegacyExceptions,
    StackSwitching,
    WideArithmetic,
    CustomDescriptors,
    CompactImports,
}

impl WasmProposal {
    fn flag(self) -> wasmparser::WasmFeatures {
        match self {
            Self::MutableGlobals => wasmparser::WasmFeatures::MUTABLE_GLOBAL,
            Self::ReferenceTypes => wasmparser::WasmFeatures::REFERENCE_TYPES,
            Self::MultiValue => wasmparser::WasmFeatures::MULTI_VALUE,
            Self::BulkMemory => wasmparser::WasmFeatures::BULK_MEMORY,
            Self::Simd => wasmparser::WasmFeatures::SIMD,
            Self::RelaxedSimd => wasmparser::WasmFeatures::RELAXED_SIMD,
            Self::Threads => wasmparser::WasmFeatures::THREADS,
            Self::SharedEverythingThreads => wasmparser::WasmFeatures::SHARED_EVERYTHING_THREADS,
            Self::TailCall => wasmparser::WasmFeatures::TAIL_CALL,
            Self::MultiMemory => wasmparser::WasmFeatures::MULTI_MEMORY,
            Self::Exceptions => wasmparser::WasmFeatures::EXCEPTIONS,
            Self::Memory64 => wasmparser::WasmFeatures::MEMORY64,
            Self::ExtendedConst => wasmparser::WasmFeatures::EXTENDED_CONST,
            Self::FunctionReferences => wasmparser::WasmFeatures::FUNCTION_REFERENCES,
            Self::Gc => wasmparser::WasmFeatures::GC,
            Self::GcTypes => wasmparser::WasmFeatures::GC_TYPES,
            Self::SignExtension => wasmparser::WasmFeatures::SIGN_EXTENSION,
            Self::SaturatingFloatToInt => wasmparser::WasmFeatures::SATURATING_FLOAT_TO_INT,
            Self::Floats => wasmparser::WasmFeatures::FLOATS,
            Self::MemoryControl => wasmparser::WasmFeatures::MEMORY_CONTROL,
            Self::CustomPageSizes => wasmparser::WasmFeatures::CUSTOM_PAGE_SIZES,
            Self::LegacyExceptions => wasmparser::WasmFeatures::LEGACY_EXCEPTIONS,
            Self::StackSwitching => wasmparser::WasmFeatures::STACK_SWITCHING,
            Self::WideArithmetic => wasmparser::WasmFeatures::WIDE_ARITHMETIC,
            Self::CustomDescriptors => wasmparser::WasmFeatures::CUSTOM_DESCRIPTORS,
            Self::CompactImports => wasmparser::WasmFeatures::COMPACT_IMPORTS,
        }
    }
}

/// A function signature in the module type index space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmFuncType {
    params: Vec<WasmValueType>,
    results: Vec<WasmValueType>,
}

impl WasmFuncType {
    pub fn new(params: Vec<WasmValueType>, results: Vec<WasmValueType>) -> Self {
        Self { params, results }
    }

    pub fn params(&self) -> &[WasmValueType] {
        &self.params
    }

    pub fn results(&self) -> &[WasmValueType] {
        &self.results
    }
}

/// A GC field type retained in the module type graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WasmFieldType {
    PackedI8,
    PackedI16,
    Value(WasmValueType),
}

/// A type definition, including non-function GC types.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WasmTypeDef {
    Func(WasmFuncType),
    Struct {
        fields: Vec<WasmFieldType>,
        shared: bool,
    },
    Array {
        element: WasmFieldType,
        shared: bool,
    },
    Continuation {
        type_index: u32,
        shared: bool,
    },
}

/// Module-level external type descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WasmExternalType {
    Function { type_index: u32 },
    ExactFunction { type_index: u32 },
    Table(wasmparser::TableType),
    Memory(wasmparser::MemoryType),
    Global(wasmparser::GlobalType),
    Tag(wasmparser::TagType),
}

/// One imported external.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmImport {
    pub module: String,
    pub name: String,
    pub ty: WasmExternalType,
    /// Byte offset of this entry in the module's import section. An imported
    /// function has no body, so this is the only address it owns.
    pub offset: usize,
}

/// One export entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmExport {
    pub name: String,
    pub kind: ExternalKind,
    pub index: u32,
    /// Byte offset of this entry in the module's export section.
    pub offset: usize,
}

/// Function index-space entry. Imported functions have no body range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmFunctionInfo {
    pub index: u32,
    pub type_index: u32,
    /// Declared locals only. Parameters are in the function signature.
    pub locals: Vec<WasmValueType>,
    body_range: Option<Range<usize>>,
}

impl WasmFunctionInfo {
    pub fn is_imported(&self) -> bool {
        self.body_range.is_none()
    }

    pub fn body_range(&self) -> Option<Range<usize>> {
        self.body_range.clone()
    }
}

/// A data segment with its bytes and initialization location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmDataSegment {
    pub range: Range<usize>,
    pub data: Vec<u8>,
    pub kind: WasmDataKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WasmDataKind {
    Passive,
    Active {
        memory_index: u32,
        offset: Range<usize>,
    },
}

/// A table element segment with its type and initialization location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmElementSegment {
    pub range: Range<usize>,
    pub kind: WasmElementKind,
    pub element_type: Option<wasmparser::RefType>,
    pub item_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WasmElementKind {
    Passive,
    Declared,
    Active {
        table_index: Option<u32>,
        offset: Range<usize>,
    },
}

/// One section of the module, with the byte range it occupies.
///
/// The whole inventory, in declaration order, is what gives a WebAssembly
/// binary the same "what is where" view a native container gets from its
/// section table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmSectionInfo {
    /// The section id. Custom sections are 0.
    pub id: u8,
    /// `"type"`, `"import"`, … for the standard sections; the section's own
    /// name for a custom section.
    pub name: String,
    /// Byte range of the section's contents in the module's bytes.
    pub range: Range<usize>,
}

/// One custom section retained verbatim.
///
/// Custom sections carry the symbol
/// information a stripped-of-DWARF WebAssembly binary usually has (`name`),
/// the toolchain that produced it (`producers`), the dynamic-linking tables
/// (`dylink.0`, `linking`), and any DWARF (`.debug_*`). A consumer that wants
/// to name functions or read debug info needs the bytes, so the parser keeps
/// the ranges rather than discarding the payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmCustomSection {
    /// The section's name (`"name"`, `"producers"`, `".debug_info"`, …).
    pub name: String,
    /// Byte range of the section's payload — after the name, to the end of the
    /// section — in the module's own bytes.
    pub data_range: Range<usize>,
    /// Byte range of the whole section body, including the encoded name.
    pub range: Range<usize>,
}

/// The `name` custom section, resolved into index -> name maps.
///
/// Every map is keyed by the index space the subsection names, so a lookup is
/// exactly the index the module's own instructions carry. Absent subsections
/// are empty maps, never an error: the `name` section is unvalidated by the
/// spec, so a malformed subsection is skipped and the rest is kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WasmNames {
    /// The module's own name.
    pub module: Option<String>,
    /// Function index (the *whole* index space: imports first) -> name.
    pub functions: BTreeMap<u32, String>,
    /// Function index -> (local index -> name). Parameters come first, so a
    /// local index is offset by the function type's parameter count.
    pub locals: BTreeMap<u32, BTreeMap<u32, String>>,
    /// Function index -> (label/depth index -> name).
    pub labels: BTreeMap<u32, BTreeMap<u32, String>>,
    pub types: BTreeMap<u32, String>,
    pub tables: BTreeMap<u32, String>,
    pub memories: BTreeMap<u32, String>,
    pub globals: BTreeMap<u32, String>,
    pub elements: BTreeMap<u32, String>,
    pub data: BTreeMap<u32, String>,
    pub tags: BTreeMap<u32, String>,
    /// Type index -> (field index -> name), for GC struct fields.
    pub fields: BTreeMap<u32, BTreeMap<u32, String>>,
}

fn collect_name_map(map: NameMap<'_>, into: &mut BTreeMap<u32, String>) {
    // Every read is best effort: the `name` section is not validated, and a
    // truncated or repeated entry must not cost us the names that decoded.
    for naming in map {
        let Ok(naming) = naming else { break };
        into.insert(naming.index, naming.name.to_string());
    }
}

fn collect_indirect_name_map(
    map: IndirectNameMap<'_>,
    into: &mut BTreeMap<u32, BTreeMap<u32, String>>,
) {
    for naming in map {
        let Ok(naming) = naming else { break };
        collect_name_map(naming.names, into.entry(naming.index).or_default());
    }
}

impl WasmNames {
    /// Merge one `name` custom section into this map set.
    ///
    /// Skips what it cannot read instead of failing: the section is outside
    /// the validated core module, so a producer bug there must not make an
    /// otherwise valid module unopenable. A later subsection of the same kind
    /// overwrites an earlier entry for the same index.
    fn absorb(&mut self, section: wasmparser::NameSectionReader<'_>) {
        for subsection in section {
            let Ok(subsection) = subsection else { break };
            match subsection {
                Name::Module { name, .. } => self.module = Some(name.to_string()),
                Name::Function(map) => collect_name_map(map, &mut self.functions),
                Name::Local(map) => collect_indirect_name_map(map, &mut self.locals),
                Name::Label(map) => collect_indirect_name_map(map, &mut self.labels),
                Name::Type(map) => collect_name_map(map, &mut self.types),
                Name::Table(map) => collect_name_map(map, &mut self.tables),
                Name::Memory(map) => collect_name_map(map, &mut self.memories),
                Name::Global(map) => collect_name_map(map, &mut self.globals),
                Name::Element(map) => collect_name_map(map, &mut self.elements),
                Name::Data(map) => collect_name_map(map, &mut self.data),
                Name::Tag(map) => collect_name_map(map, &mut self.tags),
                Name::Field(map) => collect_indirect_name_map(map, &mut self.fields),
                Name::Unknown { .. } => {}
            }
        }
    }

    /// `true` when the module carried no usable `name` section at all.
    pub fn is_empty(&self) -> bool {
        self.module.is_none()
            && self.functions.is_empty()
            && self.locals.is_empty()
            && self.labels.is_empty()
            && self.types.is_empty()
            && self.tables.is_empty()
            && self.memories.is_empty()
            && self.globals.is_empty()
            && self.elements.is_empty()
            && self.data.is_empty()
            && self.tags.is_empty()
            && self.fields.is_empty()
    }
}

/// A parsed and fully validated core WebAssembly module.
#[derive(Clone, Debug)]
pub struct WasmModule {
    bytes: Arc<[u8]>,
    features: WasmFeatures,
    types: Vec<WasmTypeDef>,
    raw_types: Vec<wasmparser::SubType>,
    imports: Vec<WasmImport>,
    functions: Vec<WasmFunctionInfo>,
    tables: Vec<wasmparser::TableType>,
    memories: Vec<wasmparser::MemoryType>,
    globals: Vec<wasmparser::GlobalType>,
    tags: Vec<wasmparser::TagType>,
    exports: Vec<WasmExport>,
    start: Option<u32>,
    elements: Vec<WasmElementSegment>,
    data: Vec<WasmDataSegment>,
    custom_sections: Vec<WasmCustomSection>,
    names: WasmNames,
    sections: Vec<WasmSectionInfo>,
}

impl WasmModule {
    /// Parse and validate a core module with the WebAssembly 3.0 feature set.
    pub fn parse(bytes: &[u8]) -> Result<Self, WasmDecodeError> {
        Self::parse_with_features(bytes, WasmFeatures::default())
    }

    /// Parse and validate a core module under explicit proposal gates.
    pub fn parse_with_features(
        bytes: &[u8],
        features: WasmFeatures,
    ) -> Result<Self, WasmDecodeError> {
        let owned: Arc<[u8]> = bytes.to_vec().into();
        let source_owner = owned.clone();
        let source = source_owner.as_ref();

        if let Some(Ok(Payload::Version {
            encoding: Encoding::Component,
            range,
            ..
        })) = Parser::new(0).parse_all(source).next()
        {
            return Err(WasmDecodeError::unsupported(
                range.start,
                "WebAssembly components are outside the core module API",
            ));
        }
        let mut validator = Validator::new_with_features(features.as_wasmparser());
        validator
            .validate_all(source)
            .map_err(WasmDecodeError::from)?;

        let mut module = Self {
            bytes: owned,
            features,
            types: Vec::new(),
            raw_types: Vec::new(),
            imports: Vec::new(),
            functions: Vec::new(),
            tables: Vec::new(),
            memories: Vec::new(),
            globals: Vec::new(),
            tags: Vec::new(),
            exports: Vec::new(),
            start: None,
            elements: Vec::new(),
            data: Vec::new(),
            custom_sections: Vec::new(),
            names: WasmNames::default(),
            sections: Vec::new(),
        };

        let mut imported_function_types = Vec::new();
        let mut defined_function_types = Vec::new();
        let mut bodies = Vec::new();
        let mut parser = Parser::new(0);
        parser.set_features(features.as_wasmparser());

        for payload in parser.parse_all(source) {
            let payload = payload.map_err(WasmDecodeError::from)?;
            match payload {
                Payload::Version {
                    encoding, range, ..
                } => {
                    if encoding != Encoding::Module {
                        return Err(WasmDecodeError::unsupported(
                            range.start,
                            "WebAssembly components are outside the core module API",
                        ));
                    }
                }
                Payload::TypeSection(reader) => {
                    module
                        .sections
                        .push(section_info(1, "type", reader.range()));
                    for group in reader {
                        let group = group.map_err(WasmDecodeError::from)?;
                        for subtype in group.into_types() {
                            module.types.push(type_def(&subtype)?);
                            module.raw_types.push(subtype);
                        }
                    }
                }
                Payload::ImportSection(reader) => {
                    module
                        .sections
                        .push(section_info(2, "import", reader.range()));
                    // Every import keeps its own byte offset: an imported
                    // function has no body, so this is the only address in the
                    // module that belongs to it. The compact encodings put many
                    // imports in one group, so their offsets come from the
                    // inner readers rather than the group's.
                    for group in reader {
                        let group = group.map_err(WasmDecodeError::from)?;
                        match group {
                            Imports::Single(offset, import) => {
                                let ty = external_type(import.ty);
                                if let WasmExternalType::Function { type_index }
                                | WasmExternalType::ExactFunction { type_index } = ty
                                {
                                    imported_function_types.push(type_index);
                                }
                                add_import(&mut module, import.module, import.name, ty, offset);
                            }
                            Imports::Compact1 {
                                module: name,
                                items,
                            } => {
                                for item in items.into_iter_with_offsets() {
                                    let (offset, item) = item.map_err(WasmDecodeError::from)?;
                                    let ty = external_type(item.ty);
                                    if let WasmExternalType::Function { type_index }
                                    | WasmExternalType::ExactFunction { type_index } = ty
                                    {
                                        imported_function_types.push(type_index);
                                    }
                                    add_import(&mut module, name, item.name, ty, offset);
                                }
                            }
                            Imports::Compact2 {
                                module: name,
                                ty,
                                names,
                            } => {
                                let ty = external_type(ty);
                                for item in names.into_iter_with_offsets() {
                                    let (offset, item) = item.map_err(WasmDecodeError::from)?;
                                    if let WasmExternalType::Function { type_index }
                                    | WasmExternalType::ExactFunction { type_index } = ty
                                    {
                                        imported_function_types.push(type_index);
                                    }
                                    add_import(&mut module, name, item, ty.clone(), offset);
                                }
                            }
                        }
                    }
                }
                Payload::FunctionSection(reader) => {
                    module
                        .sections
                        .push(section_info(3, "function", reader.range()));
                    for type_index in reader {
                        defined_function_types.push(type_index.map_err(WasmDecodeError::from)?);
                    }
                }
                Payload::TableSection(reader) => {
                    module
                        .sections
                        .push(section_info(4, "table", reader.range()));
                    for table in reader {
                        module.tables.push(table.map_err(WasmDecodeError::from)?.ty);
                    }
                }
                Payload::MemorySection(reader) => {
                    module
                        .sections
                        .push(section_info(5, "memory", reader.range()));
                    for memory in reader {
                        module.memories.push(memory.map_err(WasmDecodeError::from)?);
                    }
                }
                Payload::GlobalSection(reader) => {
                    module
                        .sections
                        .push(section_info(6, "global", reader.range()));
                    for global in reader {
                        module
                            .globals
                            .push(global.map_err(WasmDecodeError::from)?.ty);
                    }
                }
                Payload::TagSection(reader) => {
                    module
                        .sections
                        .push(section_info(13, "tag", reader.range()));
                    for tag in reader {
                        module.tags.push(tag.map_err(WasmDecodeError::from)?);
                    }
                }
                Payload::ExportSection(reader) => {
                    module
                        .sections
                        .push(section_info(7, "export", reader.range()));
                    for export in reader.into_iter_with_offsets() {
                        let (offset, export) = export.map_err(WasmDecodeError::from)?;
                        module.exports.push(WasmExport {
                            name: export.name.to_owned(),
                            kind: export.kind,
                            index: export.index,
                            offset,
                        });
                    }
                }
                Payload::StartSection { func, range } => {
                    module.sections.push(section_info(8, "start", range));
                    module.start = Some(func);
                }
                Payload::CodeSectionEntry(body) => bodies.push(body),
                Payload::ElementSection(reader) => {
                    module
                        .sections
                        .push(section_info(9, "element", reader.range()));
                    for element in reader {
                        module
                            .elements
                            .push(element_segment(element.map_err(WasmDecodeError::from)?));
                    }
                }
                Payload::DataSection(reader) => {
                    module
                        .sections
                        .push(section_info(11, "data", reader.range()));
                    for data in reader {
                        module
                            .data
                            .push(data_segment(data.map_err(WasmDecodeError::from)?));
                    }
                }
                Payload::CustomSection(reader) => {
                    // The `name` subsection is the only symbol source a
                    // release-mode WebAssembly binary normally has. It is not
                    // covered by validation, so a malformed one is skipped
                    // rather than failing the whole module parse.
                    if let KnownCustom::Name(names) = reader.as_known() {
                        module.names.absorb(names);
                    }
                    module
                        .sections
                        .push(section_info(0, reader.name(), reader.range()));
                    module.custom_sections.push(WasmCustomSection {
                        name: reader.name().to_string(),
                        data_range: reader.data_offset()
                            ..reader.data_offset() + reader.data().len(),
                        range: reader.range(),
                    });
                }
                Payload::DataCountSection { range, .. } => {
                    module.sections.push(section_info(12, "datacount", range));
                }
                Payload::CodeSectionStart { range, .. } => {
                    module.sections.push(section_info(10, "code", range));
                }
                Payload::End(_) => {}
                Payload::UnknownSection { id, range, .. } => {
                    return Err(WasmDecodeError::unsupported(
                        range.start,
                        format!("unknown core section id {id}"),
                    ));
                }
                _ => {
                    return Err(WasmDecodeError::unsupported(
                        0,
                        "unknown WebAssembly payload",
                    ));
                }
            }
        }

        if bodies.len() != defined_function_types.len() {
            return Err(WasmDecodeError::invalid(
                0,
                format!(
                    "function/code section length mismatch: {} declarations, {} bodies",
                    defined_function_types.len(),
                    bodies.len()
                ),
            ));
        }

        for (index, type_index) in imported_function_types.into_iter().enumerate() {
            module.functions.push(WasmFunctionInfo {
                index: index as u32,
                type_index,
                locals: Vec::new(),
                body_range: None,
            });
        }
        let import_count = module.functions.len();
        for (offset, (type_index, body)) in
            defined_function_types.into_iter().zip(bodies).enumerate()
        {
            let locals = read_locals(&body)?;
            module.functions.push(WasmFunctionInfo {
                index: (import_count + offset) as u32,
                type_index,
                locals,
                body_range: Some(body.range()),
            });
        }

        Ok(module)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn features(&self) -> WasmFeatures {
        self.features
    }

    pub fn types(&self) -> &[WasmTypeDef] {
        &self.types
    }

    /// Original flattened subtype declarations, including field mutability,
    /// shared-type, and descriptor information.
    pub fn raw_types(&self) -> &[wasmparser::SubType] {
        &self.raw_types
    }

    pub fn function_type(&self, index: u32) -> Option<&WasmFuncType> {
        match self.types.get(index as usize) {
            Some(WasmTypeDef::Func(signature)) => Some(signature),
            _ => None,
        }
    }

    pub fn imports(&self) -> &[WasmImport] {
        &self.imports
    }

    pub fn functions(&self) -> &[WasmFunctionInfo] {
        &self.functions
    }

    pub fn function(&self, index: u32) -> Option<&WasmFunctionInfo> {
        self.functions.get(index as usize)
    }

    pub fn tables(&self) -> &[wasmparser::TableType] {
        &self.tables
    }

    pub fn memories(&self) -> &[wasmparser::MemoryType] {
        &self.memories
    }

    pub fn globals(&self) -> &[wasmparser::GlobalType] {
        &self.globals
    }

    pub fn tags(&self) -> &[wasmparser::TagType] {
        &self.tags
    }

    pub fn exports(&self) -> &[WasmExport] {
        &self.exports
    }

    pub fn start(&self) -> Option<u32> {
        self.start
    }

    pub fn elements(&self) -> &[WasmElementSegment] {
        &self.elements
    }

    pub fn data(&self) -> &[WasmDataSegment] {
        &self.data
    }

    /// Every section, standard and custom, in declaration order.
    pub fn sections(&self) -> &[WasmSectionInfo] {
        &self.sections
    }

    /// Every custom section, in the order the module declares them.
    pub fn custom_sections(&self) -> &[WasmCustomSection] {
        &self.custom_sections
    }

    /// The named custom section, when the module has one. A module may repeat
    /// a custom-section name; this returns the first.
    pub fn custom_section(&self, name: &str) -> Option<&WasmCustomSection> {
        self.custom_sections.iter().find(|s| s.name == name)
    }

    /// The resolved `name` custom section. Empty when the module has none.
    pub fn names(&self) -> &WasmNames {
        &self.names
    }

    /// The `name`-section name of a function in the whole function index
    /// space (imports first), when the module names it.
    pub fn function_name(&self, index: u32) -> Option<&str> {
        self.names.functions.get(&index).map(String::as_str)
    }

    /// One local's name. `local` indexes parameters first, then declared
    /// locals — the same numbering the function's instructions use.
    pub fn local_name(&self, function: u32, local: u32) -> Option<&str> {
        self.names
            .locals
            .get(&function)
            .and_then(|m| m.get(&local))
            .map(String::as_str)
    }

    /// A global's `name`-section name, when the module names it.
    pub fn global_name(&self, index: u32) -> Option<&str> {
        self.names.globals.get(&index).map(String::as_str)
    }

    /// Decode the complete operator stream for a defined function.
    ///
    /// Validation is performed at module parse time, so this method accepts
    /// every operator enabled by the selected feature set, including prefixed
    /// SIMD, bulk-memory, atomics, exception-handling, reference, and GC
    /// operators.
    pub fn function_body(&self, index: u32) -> Result<WasmFunctionBody, WasmDecodeError> {
        let info = self
            .function(index)
            .ok_or_else(|| WasmDecodeError::invalid(0, "function index is out of range"))?;
        let range = info
            .body_range()
            .ok_or_else(|| WasmDecodeError::invalid(0, "imported functions have no body"))?;
        let body_bytes = self.bytes.get(range.clone()).ok_or_else(|| {
            WasmDecodeError::invalid(range.start, "function body range is invalid")
        })?;
        let body = FunctionBody::new(BinaryReader::new_features(
            body_bytes,
            range.start,
            self.features.as_wasmparser(),
        ));
        let expression_reader = body
            .get_binary_reader_for_operators()
            .map_err(WasmDecodeError::from)?;
        let expression_start = expression_reader.original_position();
        let expression = self
            .bytes
            .get(expression_start..range.end)
            .ok_or_else(|| WasmDecodeError::invalid(expression_start, "operator range is invalid"))?
            .to_vec();
        let mut operators = body.get_operators_reader().map_err(WasmDecodeError::from)?;
        let mut decoded = Vec::new();
        let mut arity = WasmArityState {
            module: self,
            controls: vec![(BlockType::FuncType(info.type_index), FrameKind::Block)],
        };
        while !operators.eof() {
            let (operator, offset) = operators
                .read_with_offset()
                .map_err(WasmDecodeError::from)?;
            let (stack_inputs, stack_outputs) =
                operator.operator_arity(&arity).ok_or_else(|| {
                    WasmDecodeError::invalid(offset, "could not resolve operator stack arity")
                })?;
            let result_types = operator_result_types(self, &operator);
            let end = operators.original_position();
            let raw = self
                .bytes
                .get(offset..end)
                .ok_or_else(|| WasmDecodeError::invalid(offset, "operator range is invalid"))?
                .to_vec();
            decoded.push(WasmOperator {
                code: operator_code(&operator),
                offset,
                byte_len: end - offset,
                raw,
                stack_inputs,
                stack_outputs,
                block_params: operator_block_params(self, &operator),
                result_types,
            });
            arity.update(&operator);
        }
        operators.finish().map_err(WasmDecodeError::from)?;
        Ok(WasmFunctionBody {
            function_index: index,
            type_index: info.type_index,
            locals: info.locals.clone(),
            expression_start,
            expression,
            operators: decoded,
        })
    }

    /// Decode a defined function and retain its complete operator inventory.
    pub fn decode_function(&self, index: u32) -> Result<WasmFunctionBody, WasmDecodeError> {
        self.function_body(index)
    }

    /// Borrow the typed instruction stream of a defined function.
    pub fn decoder(&self, index: u32) -> Result<crate::Decoder<'_>, WasmDecodeError> {
        let info = self
            .function(index)
            .ok_or_else(|| WasmDecodeError::invalid(0, "function index is out of range"))?;
        let range = info
            .body_range()
            .ok_or_else(|| WasmDecodeError::invalid(0, "imported functions have no body"))?;
        let body = FunctionBody::new(BinaryReader::new_features(
            &self.bytes[range.clone()],
            range.start,
            self.features.as_wasmparser(),
        ));
        let reader = body
            .get_binary_reader_for_operators()
            .map_err(WasmDecodeError::from)?;
        let start = reader.original_position();
        crate::Decoder::with_features(
            &self.bytes[start..range.end],
            start as u64,
            crate::DecoderOptions::VALIDATE_EXPRESSION | crate::DecoderOptions::STOP_ON_ERROR,
            self.features,
        )
    }
}

/// A fully decoded function body with all validated operators represented.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmFunctionBody {
    pub function_index: u32,
    pub type_index: u32,
    pub locals: Vec<WasmValueType>,
    pub expression_start: usize,
    pub expression: Vec<u8>,
    pub operators: Vec<WasmOperator>,
}

/// One operator, including its original byte range for exact diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmOperator {
    /// Binary operator identity shared with the instruction decoder.
    pub code: Code,
    pub offset: usize,
    pub byte_len: usize,
    pub raw: Vec<u8>,
    pub stack_inputs: u32,
    pub stack_outputs: u32,
    /// Validated block parameter types for structured control operators such as
    /// `try` and `try_table`. Other operators carry an empty vector.
    pub block_params: Vec<WasmValueType>,
    /// Validated block result types for structured control operators such as
    /// `try` and `try_table`. Other operators carry an empty vector.
    pub result_types: Vec<WasmValueType>,
}

impl WasmOperator {
    /// The binary operator identity.
    pub fn code(&self) -> Code {
        self.code
    }

    /// The mnemonic shared with the instruction API.
    pub fn mnemonic(&self) -> Mnemonic {
        self.code.mnemonic()
    }
}

struct WasmArityState<'a> {
    module: &'a WasmModule,
    controls: Vec<(BlockType, FrameKind)>,
}

impl ModuleArity for WasmArityState<'_> {
    fn sub_type_at(&self, type_idx: u32) -> Option<&wasmparser::SubType> {
        self.module.raw_types.get(type_idx as usize)
    }

    fn tag_type_arity(&self, at: u32) -> Option<(u32, u32)> {
        let type_index = self.module.tags.get(at as usize)?.func_type_idx;
        let subtype = self.sub_type_at(type_index)?;
        match &subtype.composite_type.inner {
            CompositeInnerType::Func(func) => Some((func.params().len() as u32, 0)),
            _ => None,
        }
    }

    fn type_index_of_function(&self, function_idx: u32) -> Option<u32> {
        self.module
            .function(function_idx)
            .map(|function| function.type_index)
    }

    fn func_type_of_cont_type(
        &self,
        continuation: &wasmparser::ContType,
    ) -> Option<&wasmparser::FuncType> {
        let type_index = continuation.0.as_module_index()?;
        match &self.sub_type_at(type_index)?.composite_type.inner {
            CompositeInnerType::Func(func) => Some(func),
            _ => None,
        }
    }

    fn sub_type_of_ref_type(
        &self,
        reference: &wasmparser::RefType,
    ) -> Option<&wasmparser::SubType> {
        self.sub_type_at(reference.type_index()?.as_module_index()?)
    }

    fn control_stack_height(&self) -> u32 {
        self.controls.len() as u32
    }

    fn label_block(&self, depth: u32) -> Option<(BlockType, FrameKind)> {
        let index = self.controls.len().checked_sub(depth as usize + 1)?;
        self.controls.get(index).copied()
    }
}

impl WasmArityState<'_> {
    fn update(&mut self, operator: &Operator<'_>) {
        match operator {
            Operator::Block { blockty } => self.controls.push((*blockty, FrameKind::Block)),
            Operator::Loop { blockty } => self.controls.push((*blockty, FrameKind::Loop)),
            Operator::If { blockty } => self.controls.push((*blockty, FrameKind::If)),
            Operator::TryTable { try_table } => {
                self.controls.push((try_table.ty, FrameKind::TryTable));
            }
            Operator::Try { blockty } => self.controls.push((*blockty, FrameKind::LegacyTry)),
            Operator::Else => {
                if let Some((blockty, kind)) = self.controls.last_mut() {
                    if *kind == FrameKind::If {
                        *kind = FrameKind::Else;
                        let _ = blockty;
                    }
                }
            }
            Operator::End | Operator::Delegate { .. } => {
                let _ = self.controls.pop();
            }
            Operator::Catch { .. } => {
                if let Some((blockty, kind)) = self.controls.last_mut() {
                    *kind = FrameKind::LegacyCatch;
                    let _ = blockty;
                }
            }
            Operator::CatchAll => {
                if let Some((blockty, kind)) = self.controls.last_mut() {
                    *kind = FrameKind::LegacyCatchAll;
                    let _ = blockty;
                }
            }
            _ => {}
        }
    }
}

fn section_info(id: u8, name: &str, range: Range<usize>) -> WasmSectionInfo {
    WasmSectionInfo {
        id,
        name: name.to_owned(),
        range,
    }
}

fn add_import(
    module: &mut WasmModule,
    module_name: &str,
    item_name: &str,
    ty: WasmExternalType,
    offset: usize,
) {
    match &ty {
        WasmExternalType::Function { .. } | WasmExternalType::ExactFunction { .. } => {}
        WasmExternalType::Table(ty) => module.tables.push(*ty),
        WasmExternalType::Memory(ty) => module.memories.push(*ty),
        WasmExternalType::Global(ty) => module.globals.push(*ty),
        WasmExternalType::Tag(ty) => module.tags.push(*ty),
    }
    module.imports.push(WasmImport {
        module: module_name.to_owned(),
        name: item_name.to_owned(),
        ty,
        offset,
    });
}

fn external_type(ty: TypeRef) -> WasmExternalType {
    match ty {
        TypeRef::Func(type_index) => WasmExternalType::Function { type_index },
        TypeRef::FuncExact(type_index) => WasmExternalType::ExactFunction { type_index },
        TypeRef::Table(ty) => WasmExternalType::Table(ty),
        TypeRef::Memory(ty) => WasmExternalType::Memory(ty),
        TypeRef::Global(ty) => WasmExternalType::Global(ty),
        TypeRef::Tag(ty) => WasmExternalType::Tag(ty),
    }
}

fn type_def(subtype: &wasmparser::SubType) -> Result<WasmTypeDef, WasmDecodeError> {
    let shared = subtype.composite_type.shared;
    match &subtype.composite_type.inner {
        CompositeInnerType::Func(func) => Ok(WasmTypeDef::Func(WasmFuncType::new(
            func.params().iter().copied().map(value_type).collect(),
            func.results().iter().copied().map(value_type).collect(),
        ))),
        CompositeInnerType::Struct(structure) => Ok(WasmTypeDef::Struct {
            fields: structure.fields.iter().map(field_type).collect(),
            shared,
        }),
        CompositeInnerType::Array(array) => Ok(WasmTypeDef::Array {
            element: field_type(&array.0),
            shared,
        }),
        CompositeInnerType::Cont(cont) => Ok(WasmTypeDef::Continuation {
            type_index: cont.0.as_module_index().ok_or_else(|| {
                WasmDecodeError::invalid(0, "continuation type index is not a module index")
            })?,
            shared,
        }),
    }
}

fn field_type(field: &wasmparser::FieldType) -> WasmFieldType {
    match field.element_type {
        wasmparser::StorageType::I8 => WasmFieldType::PackedI8,
        wasmparser::StorageType::I16 => WasmFieldType::PackedI16,
        wasmparser::StorageType::Val(ty) => WasmFieldType::Value(value_type(ty)),
    }
}

fn value_type(ty: ValType) -> WasmValueType {
    match ty {
        ValType::I32 => WasmValueType::I32,
        ValType::I64 => WasmValueType::I64,
        ValType::F32 => WasmValueType::F32,
        ValType::F64 => WasmValueType::F64,
        ValType::V128 => WasmValueType::V128,
        ValType::Ref(reference) => WasmValueType::Reference(reference),
    }
}

fn read_locals(body: &FunctionBody<'_>) -> Result<Vec<WasmValueType>, WasmDecodeError> {
    let reader = body.get_locals_reader().map_err(WasmDecodeError::from)?;
    let mut locals = Vec::new();
    for local in reader {
        let (count, ty) = local.map_err(WasmDecodeError::from)?;
        let count = usize::try_from(count)
            .map_err(|_| WasmDecodeError::invalid(0, "local count does not fit host usize"))?;
        locals.extend(std::iter::repeat_n(value_type(ty), count));
    }
    Ok(locals)
}

fn element_segment(element: wasmparser::Element<'_>) -> WasmElementSegment {
    let element_type = match &element.items {
        ElementItems::Functions(_) => Some(wasmparser::RefType::FUNCREF),
        ElementItems::Expressions(ty, _) => Some(*ty),
    };
    let item_count = match &element.items {
        ElementItems::Functions(items) => items.count(),
        ElementItems::Expressions(_, items) => items.count(),
    };
    let kind = match element.kind {
        ElementKind::Passive => WasmElementKind::Passive,
        ElementKind::Declared => WasmElementKind::Declared,
        ElementKind::Active {
            table_index,
            offset_expr,
        } => WasmElementKind::Active {
            table_index,
            offset: offset_expr.get_binary_reader().range(),
        },
    };
    WasmElementSegment {
        range: element.range,
        kind,
        element_type,
        item_count,
    }
}

fn data_segment(data: wasmparser::Data<'_>) -> WasmDataSegment {
    let kind = match data.kind {
        DataKind::Passive => WasmDataKind::Passive,
        DataKind::Active {
            memory_index,
            offset_expr,
        } => WasmDataKind::Active {
            memory_index,
            offset: offset_expr.get_binary_reader().range(),
        },
    };
    WasmDataSegment {
        range: data.range,
        data: data.data.to_vec(),
        kind,
    }
}

fn operator_result_types(module: &WasmModule, operator: &Operator<'_>) -> Vec<WasmValueType> {
    operator_block_signature(module, operator)
        .map(|(_, results)| results)
        .unwrap_or_default()
}

fn operator_block_params(module: &WasmModule, operator: &Operator<'_>) -> Vec<WasmValueType> {
    operator_block_signature(module, operator)
        .map(|(params, _)| params)
        .unwrap_or_default()
}

fn operator_block_signature(
    module: &WasmModule,
    operator: &Operator<'_>,
) -> Option<(Vec<WasmValueType>, Vec<WasmValueType>)> {
    let block_type = match operator {
        Operator::Try { blockty }
        | Operator::Block { blockty }
        | Operator::Loop { blockty }
        | Operator::If { blockty } => Some(*blockty),
        Operator::TryTable { try_table } => Some(try_table.ty),
        _ => None,
    };
    let block_type = block_type?;
    match block_type {
        BlockType::Empty => Some((Vec::new(), Vec::new())),
        BlockType::Type(value) => Some((Vec::new(), vec![value_type(value)])),
        BlockType::FuncType(index) => module.raw_types.get(index as usize).and_then(|subtype| {
            match &subtype.composite_type.inner {
                CompositeInnerType::Func(function) => Some((
                    function.params().iter().copied().map(value_type).collect(),
                    function.results().iter().copied().map(value_type).collect(),
                )),
                _ => None,
            }
        }),
    }
}
