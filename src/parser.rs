#![allow(unused)]

use crate::resolve_plugins::{ self, CsMetaError, CsMetaPlugin };
use crate::utils::{ self, CLOSE_BLOCKS, OMACROS, OPEN_BLOCKS, OPENER, SEMANTIC_TOKENS };
use crate::resolve_udos;
use crate::assets;
use regex::{ Regex, Captures };
use ropey::Rope;

use rust_embed::{ EmbeddedFile, RustEmbed };
use tokio::process::Child;
use tower_lsp::lsp_types::{
    lsif::ItemKind,
    Position,
    Range,
    Diagnostic,
    SemanticTokenType,
    SemanticToken,
    SemanticTokensResult,
    SemanticTokens,
    SemanticTokensLegend,
    SemanticTokenModifier,
    Url
};

use std::io::Cursor;
use std::{
    fmt::{ self, Display, Formatter },
    path::{ Path, PathBuf },
    collections::{ HashMap, HashSet },
    fs
};

use tree_sitter::{
    Node, Parser, Point, Query, QueryCursor, StreamingIterator, Tree
};

use serde::Deserialize;
use tree_sitter_python;
use tree_sitter_html;
use tree_sitter_json;
use tree_sitter_toml_ng;
use tree_sitter_csound::{ LANGUAGE, INJECTIONS_QUERY, HIGHLIGHTS_QUERY };
use once_cell::sync::Lazy;

static SHAPE_VAR_REGEX: Lazy<Regex> = Lazy::new(|| Regex::new(r"\[\]").unwrap());
static TOKENIZE_VAR: Lazy<Regex> = Lazy::new(|| Regex::new(r"[ijkaopOKVJSbfw](?:\[\])*").unwrap());
// static TOKENIZE_VAR_LEGACY: Lazy<Regex> = Lazy::new(|| Regex::new(r"^([a-z]).*?((?:\[\])*)$").unwrap());
static TOKENIZE_VAR_LEGACY: Lazy<Regex> = Lazy::new(|| Regex::new(r"^([a-z])(.*?)((?:\[\])*)$").unwrap());


pub fn get_token_lengend() -> SemanticTokensLegend {
    SemanticTokensLegend {
        token_types: SEMANTIC_TOKENS.to_vec(),
        token_modifiers: vec![SemanticTokenModifier::DECLARATION]
    }
}

pub struct ParsedTree {
    pub tree: Tree,
    pub tree_type: TreeType
}

pub struct InternalParsers {
    pub csound_parser: Parser,
    pub py_parser: Parser,
    pub html_parser: Parser,
    pub json_parser: Parser,
    pub toml_parser: Parser,
}

pub struct Queries {
    pub csound_highlights: Query,
    pub csound_injection: Query,
    pub py_highlights: Query,
    pub html_highlights: Query,
    pub json_highlights: Query,
    pub toml_highlights: Query
}

pub fn load_queries() -> Queries {
    Queries {
        csound_highlights: Query::new(&LANGUAGE.into(), HIGHLIGHTS_QUERY).unwrap(),
        csound_injection: Query::new(&LANGUAGE.into(), INJECTIONS_QUERY).unwrap(),
        py_highlights: Query::new(&tree_sitter_python::LANGUAGE.into(), tree_sitter_python::HIGHLIGHTS_QUERY).unwrap(),
        html_highlights: Query::new(&tree_sitter_html::LANGUAGE.into(), tree_sitter_html::HIGHLIGHTS_QUERY).unwrap(),
        json_highlights: Query::new(&tree_sitter_json::LANGUAGE.into(), tree_sitter_json::HIGHLIGHTS_QUERY).unwrap(),
        toml_highlights: Query::new(&tree_sitter_toml_ng::LANGUAGE.into(), tree_sitter_toml_ng::HIGHLIGHTS_QUERY).unwrap()
    }
}

pub fn load_parsers() -> InternalParsers {
    let mut p = Parser::new();
    let language = LANGUAGE.into();
    p.set_language(&language).unwrap();

    let mut py = Parser::new();
    let py_language = tree_sitter_python::LANGUAGE.into();
    py.set_language(&py_language).unwrap();

    let mut html = Parser::new();
    let html_language = tree_sitter_html::LANGUAGE.into();
    html.set_language(&html_language).unwrap();

    let mut json = Parser::new();
    let json_language = tree_sitter_json::LANGUAGE.into();
    json.set_language(&json_language).unwrap();

    let mut toml = Parser::new();
    let toml_language = tree_sitter_toml_ng::LANGUAGE.into();
    toml.set_language(&toml_language).unwrap();

    InternalParsers {
        csound_parser: p,
        py_parser: py,
        html_parser: html,
        json_parser: json,
        toml_parser: toml
    }
}

pub fn parse_doc(text: &str, old_tree: Option<&Tree>) -> ParsedTree {
    let mut p = Parser::new();
    let language = LANGUAGE.into();
    p.set_language(&language).unwrap();
    parse_with(&mut p, text, old_tree)
}

// parser must be set to the csound language
pub fn parse_with(parser: &mut Parser, text: &str, old_tree: Option<&Tree>) -> ParsedTree {
    let tree = parser.parse(text, old_tree).expect("csound parser without language");
    let tree_type = get_doc_type(tree.root_node());

    ParsedTree {
        tree,
        tree_type
    }
}

fn has_ancestor_of_kind(node: Node, kind: &str) -> bool {
    let mut parent = node.parent();
    while let Some(p) = parent {
        if p.kind() == kind {
            return true;
        }
        parent = p.parent();
    }
    false
}

#[derive(Debug)]
pub enum GErrors {
    Syntax,
    ExplicitType,
    ScoreStatement,
    MissingPfield,
    ControlLoopSyntaxError,
    InstrBlockSyntaxError,
    UdoBlockSyntaxError,
    UdoInputParamsError,
    UdoOutputsParamsError,
    CabbageBlockError,
    Missing
}

#[derive(Debug)]
pub struct GenericError<'a> {
    pub node: Node<'a>,
    pub error_type: GErrors
}

#[derive(Debug)]
pub struct NodeCollects<'a> {
    pub opcodes: Vec<Node<'a>>,
    pub udo: HashSet<String>,
    pub types: Vec<Node<'a>>,
    pub generic_errors: Vec<GenericError<'a>>,
    pub udt: HashSet<String>,
    pub typed_vars: HashMap<String, String>,
    pub user_definitions: UserDefinitions,
    // folder of the document, None when it is not saved yet
    pub doc_dir: Option<PathBuf>,
    // paths of the #include lines, as written
    pub included_udo_files: Vec<String>,
    // --env:INCDIR arguments of <CsOptions>
    pub incdir_flags: Vec<String>,
    pub flags: HashMap<String, Node<'a>>,
    // (flag, value) of the <CsOptions> flags that load plugins, e.g. ("--opcode-lib", "a.dylib,b.dylib")
    pub plugin_flags: Vec<(String, String)>,
    // plugins required by <CsMeta> and its syntax errors
    pub csmeta_plugins: Vec<CsMetaPlugin>,
    pub csmeta_errors: Vec<CsMetaError>
}

impl<'a> NodeCollects<'a> {
    fn new(plugin_types: &HashMap<String, UserDefinedType>) -> Self {
        let mut user_definitions = UserDefinitions::new();
        user_definitions.user_defined_types = plugin_types.clone();
        Self {
            opcodes: Vec::new(),
            udo: HashSet::new(),
            types: Vec::new(),
            generic_errors: Vec::new(),
            udt: plugin_types.keys().cloned().collect(),
            typed_vars: HashMap::new(),
            user_definitions,
            doc_dir: None,
            included_udo_files: Vec::new(),
            incdir_flags: Vec::new(),
            flags: HashMap::new(),
            plugin_flags: Vec::new(),
            csmeta_plugins: Vec::new(),
            csmeta_errors: Vec::new()
        }
    }
}

// <CsOptions> flags whose value names plugins to load
pub const PLUGIN_FLAGS: [&str; 2] = ["--opcode-lib", "--opcode-dir"];

#[derive(Debug, Hash, PartialEq, Eq, Clone)]
pub enum Scope {
    Instr(String),
    Udo(String),
    Score,
    Global,
    Unknown
}

#[derive(Debug, PartialEq)]
pub enum AccessVariableType {
    Read,
    Write,
    WithoutDefinition,
    Update
}

#[derive(Debug, Clone)]
pub struct UserDefinedType {
    pub udt_name: String,
    pub udt_format: String,
    pub udt_members: Option<Vec<(String, String)>>,
    // known before the file is read: registered by a plugin (`csound --list-structs`)
    // or by a host such as Cabbage (from the manual), so a struct in the file may replace it
    pub from_plugin: bool,
    // the host that registers it, e.g. "Cabbage"; None for plugin and file types
    pub source: Option<String>,
    // markdown shown on hover below the definition
    pub documentation: Option<String>
}

impl UserDefinedType {
    pub fn new() -> Self {
        Self {
            udt_name: String::new(),
            udt_format: String::new(),
            udt_members: None,
            from_plugin: false,
            source: None,
            documentation: None
        }
    }

    pub fn hover_title(&self) -> String {
        match &self.source {
            Some(source) => format!("{} Type", source),
            None if self.from_plugin => "Plugin Type".to_string(),
            None => "User-Defined Type".to_string()
        }
    }
}

impl Display for UserDefinedType {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        writeln!(f, "{} {}", self.udt_name, self.udt_format)?;
        if let Some(ref members) = self.udt_members {
            for member in members {
                write!(f, "{}:{}", member.0, member.1)?;
            }
        } else {
            write!(f, "No members")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarDataShape {
    Scalar,
    Array(u8),
    Boolean,
    Spectra,
    Expression,
    Struct(String),
    NoShape,
    Unknown
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarDataType {
    InitTime,
    KontrolRate,
    AudioRate,
    String,
    Spectral,
    Macro,
    InstrDef,
    Instr,
    Opcode,
    OpcodeDef,
    Complex,
    Bool,
    Typedef(String),
    Void,
    Unknown
}

#[derive(Debug, Clone)]
pub struct VariableData {
    pub data_type: VarDataType,
    pub data_shape: VarDataShape,
    pub is_array: bool
}

impl Display for VariableData {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "Type: {:?}, Shape: {:?}", self.data_type, self.data_shape)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdoType {
    Legacy,
    Modern,
    Unknown
}

#[derive(Debug, Clone)]
pub struct UdoArg {
    pub position: usize,
    pub arg: VariableData
}

#[derive(Debug, Clone)]
pub struct Udo {
    pub node_position: (Point, Point),
    pub signature: String,
    pub inputs: Vec<UdoArg>,
    pub outputs: Vec<UdoArg>,
    // inputs and outputs as written in the definition, for the signature help
    pub inputs_text: String,
    pub outputs_text: String,
    pub udo_type: UdoType,
    pub is_valid: bool
}

impl Display for Udo {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "Udo: {}", self.signature)
    }
}

// must be is_valid udo args check first!
fn get_udo_data_type(arg_list: &String) -> Vec<VariableData> {
    let trimmed = arg_list.trim();

    if matches!(trimmed, "void" | "0" | "") {
        return vec![VariableData { data_type: VarDataType::Void, data_shape: VarDataShape::NoShape, is_array: false }]
    }

    let tokens: Vec<&str> = TOKENIZE_VAR.find_iter(&trimmed).map(|c| c.as_str()).collect();

    let mut data = Vec::new();
    for t in tokens.iter() {
        let base_type = t.chars().find(|c| c.is_alphabetic()).unwrap();
        let dimension = t.matches("[]").count();

        let dtype = match base_type {
            'i' | 'j' |
            'o' | 'p'   => VarDataType::InitTime,
            'k' | 'O' |
            'P' | 'V' |
            'J' | 'K'   => VarDataType::KontrolRate,
            'a'         => VarDataType::AudioRate,
            'S'         => VarDataType::String,
            'b'         => VarDataType::Bool,
            'f' | 'w'   => VarDataType::Spectral,
            _           => VarDataType::Unknown
        };

        let shape = {
            if dimension != 0 {
                VarDataShape::Array(dimension as u8)
            } else {
                match dtype {
                    VarDataType::InitTime    |
                    VarDataType::KontrolRate |
                    VarDataType::AudioRate   |
                    VarDataType::String     => VarDataShape::Scalar,
                    VarDataType::Bool       => VarDataShape::Boolean,
                    VarDataType::Spectral   => VarDataShape::Spectra,
                    VarDataType::Void       => VarDataShape::NoShape,
                    _                       => VarDataShape::Unknown
                }
            }
        };
        data.push(VariableData { data_type: dtype, data_shape: shape, is_array: dimension != 0 });
    }

    data
}

// modern udo signatures: comma separated, elements longer than one char are type names
fn get_modern_udo_data_type(arg_list: &str, udt: &HashMap<String, UserDefinedType>) -> Vec<VariableData> {
    let elements: Vec<&str> = arg_list.split(',').map(|e| e.trim()).filter(|e| !e.is_empty()).collect();
    if elements.is_empty() {
        return get_udo_data_type(&String::new())
    }

    elements.iter().map(|e| {
        let base = e.split('[').next().unwrap_or("");
        if base.chars().count() <= 1 {
            return get_udo_data_type(&e.to_string()).into_iter().next()
                .unwrap_or(VariableData { data_type: VarDataType::Unknown, data_shape: VarDataShape::Unknown, is_array: false })
        }

        let dimension = e.matches("[]").count();
        let dtype = match base {
            "InstrDef"  => VarDataType::InstrDef,
            "Instr"     => VarDataType::Instr,
            "Opcode"    => VarDataType::Opcode,
            "OpcodeDef" => VarDataType::OpcodeDef,
            "Complex"   => VarDataType::Complex,
            _ if base.eq_ignore_ascii_case("void") => VarDataType::Void,
            _           => VarDataType::Typedef(base.to_string())
        };
        let shape = if dimension != 0 {
            VarDataShape::Array(dimension as u8)
        } else if dtype == VarDataType::Void {
            VarDataShape::NoShape
        } else {
            udt.get(base).map(struct_shape).unwrap_or(VarDataShape::Expression)
        };
        VariableData { data_type: dtype, data_shape: shape, is_array: dimension != 0 }
    }).collect()
}

fn struct_shape(struct_def: &UserDefinedType) -> VarDataShape {
    if let Some(ref m) = struct_def.udt_members {
        let mut members = Vec::new();
        for member in m.iter() {
            members.push(format!("{}:{}", member.0, member.1));
        }
        VarDataShape::Struct(members.join(", "))
    } else {
        VarDataShape::Struct("Unknown members".to_string())
    }
}

// also use for modern udo inputs parse
pub fn get_variable_data_type(vnode: Node, text: &String, udt: &HashMap<String, UserDefinedType>) -> Option<VariableData> {
    let vnode_type = match vnode.kind() {
        "typed_identifier" | "global_typed_identifier" =>  vnode.child_by_field_name("type")?,
        "type_identifier_legacy" => vnode,
        _ => { return None }
    };

    let typed = get_node_name(vnode_type, &text)?;
    let absolute_trimmed = typed.trim();

    let legacy_flag = vnode.kind() == "type_identifier_legacy";
    let trimmed = if legacy_flag {
        let nog = absolute_trimmed.strip_prefix("g").unwrap_or(&absolute_trimmed);
        nog.chars().next().map(|c| &nog[..c.len_utf8()]).unwrap_or("")
    } else {
        absolute_trimmed
    };

    let mut is_struct = None;

    let var_type =  trimmed.split("[").next().unwrap_or(&trimmed);
    let dtype = match var_type {
        "i"         => VarDataType::InitTime,
        "k"         => VarDataType::KontrolRate,
        "a"         => VarDataType::AudioRate,
        "S"         => VarDataType::String,
        "b"         => VarDataType::Bool,
        "f" | "w"   => VarDataType::Spectral,
        "InstrDef"  => VarDataType::InstrDef,
        "Instr"     => VarDataType::Instr,
        "Opcode"    => VarDataType::Opcode,
        "OpcodeDef" => VarDataType::OpcodeDef,
        "Complex"   => VarDataType::Complex,
        _           => {
            if let Some(t) = udt.get(trimmed) {
                is_struct = Some(t);
                VarDataType::Typedef(trimmed.to_string())
            } else {
                VarDataType::Unknown
            }

        }
    };

    let dimension = SHAPE_VAR_REGEX.find_iter(&absolute_trimmed).count();
    let shape = {
        if dimension != 0 {
            VarDataShape::Array(dimension as u8)
        } else {
            match dtype {
                VarDataType::InitTime    |
                VarDataType::KontrolRate |
                VarDataType::AudioRate   |
                VarDataType::String     => VarDataShape::Scalar,
                VarDataType::Bool       => VarDataShape::Boolean,
                VarDataType::Spectral   => VarDataShape::Spectra,
                VarDataType::Void       => VarDataShape::NoShape,
                VarDataType::Unknown    => VarDataShape::Unknown,
                _                       => is_struct.map(struct_shape).unwrap_or(VarDataShape::Expression)
            }
        }
    };
    Some(VariableData { data_type: dtype, data_shape: shape, is_array: dimension != 0 })
}

#[derive(Debug, Clone)]
pub struct UserDefinedVariable {
    pub node_location: usize,
    pub definition_location: Option<usize>, // first write, used to offer the variable only after it
    pub var_name: String,
    pub var_scope: Scope,
    pub var_calls: usize,
    pub is_undefined: bool,
    pub is_unused: bool,
    pub references: Vec<Range>,
    pub data_type: Option<VariableData>
}

#[derive(Debug, Clone)]
pub struct UserDefinedMacro {
    pub node_location: usize,
    pub macro_name: String,
    pub macro_label: String,
    pub macro_values: String
}

#[derive(Debug)]
pub struct UserDefinitions {
    pub user_defined_types: HashMap<String, UserDefinedType>,
    pub user_defined_opcodes: HashMap<String, Udo>,
    pub user_defined_macros: HashMap<String, UserDefinedMacro>,
    pub undefined_vars: Vec<UserDefinedVariable>,
    pub unused_vars: Vec<UserDefinedVariable>,
    pub local_defined_vars: HashMap<Scope, HashMap<String, UserDefinedVariable>>,
    pub global_defined_vars: HashMap<String, UserDefinedVariable>,
    pub vars_without_definition: HashSet<String>
}

impl UserDefinitions {
    pub fn new() -> Self {
        Self {
            user_defined_types: HashMap::new(),
            user_defined_opcodes: HashMap::new(),
            user_defined_macros: HashMap::new(),
            undefined_vars: Vec::new(),
            unused_vars: Vec::new(),
            local_defined_vars: HashMap::new(),
            global_defined_vars: HashMap::new(),
            vars_without_definition: HashSet::new()
        }
    }

    fn update_var_use<'a>(
        node: Node<'a>, map: &mut HashMap<String, UserDefinedVariable>, nodef_args: &mut HashSet<String>, k: &String, acc: &AccessVariableType
    ) -> bool {
        let node_range = get_node_range(&node, None);

        let check = if let Some(var) = map.get_mut(k) {
            var.var_calls += 1;
            let pkind = node.parent().map(|p| p.kind()).unwrap_or("");

            match acc {
                AccessVariableType::Read => {
                    var.is_unused = false;
                    if var.is_undefined { var.references.push(node_range); }
                },
                AccessVariableType::Write => {
                    if pkind == "label_statement" { var.references.clear(); }
                    var.is_undefined = false;
                    var.node_location = node.start_byte();
                    var.definition_location.get_or_insert(node.start_byte());
                }
                AccessVariableType::WithoutDefinition => {
                    var.is_undefined = false;
                    var.is_unused = false;
                    var.node_location = node.start_byte();
                    var.definition_location.get_or_insert(node.start_byte());
                }
                AccessVariableType::Update => {
                    var.is_unused = false;
                    if var.is_undefined { var.references.push(node_range); }
                    var.is_undefined = false;
                    var.definition_location.get_or_insert(node.start_byte());
                }
            }
            true
        } else {
            if acc == &AccessVariableType::WithoutDefinition {
                nodef_args.insert(k.clone()); // TODO: only for opcode arg
                true
            } else {
                false
            }
        };
        check
    }

    pub fn add_udv<'a>(&mut self, node: Node<'a>, key: &String, text: &String) {
        if key == "" { return }

        let physical_scope = find_scope(node, text, &self.user_defined_types);
        let access_type = get_access_type(node, text, &self.user_defined_types);

        let parent = node.parent();
        let pkind = parent.map(|p| p.kind()).unwrap_or("");

        let is_global_syntax = pkind == "global_typed_identifier";
        // let is_typed_local_def = pkind == "typed_identifier";

        let preferred_scope = if self.global_defined_vars.contains_key(key) {
            Scope::Global
        } else if is_global_syntax || physical_scope == Scope::Global {
            Scope::Global
        } else if key.starts_with("g") {
            Scope::Global
        } else  {
            physical_scope.clone()
        };

        let mut found = false;
        if preferred_scope == Scope::Global {
            found = UserDefinitions::update_var_use(
                node, &mut self.global_defined_vars, &mut self.vars_without_definition, &key, &access_type
            );
        } else {
            if let Some(local_map) = self.local_defined_vars.get_mut(&preferred_scope) {
                found = UserDefinitions::update_var_use(
                    node, local_map, &mut self.vars_without_definition, &key, &access_type
                );
            }
        }

        if !found && preferred_scope != Scope::Global && access_type != AccessVariableType::Write {
            found = UserDefinitions::update_var_use(
                node, &mut self.global_defined_vars, &mut self.vars_without_definition, &key, &access_type
            );
        }

        if !found && preferred_scope == Scope::Global && access_type != AccessVariableType::WithoutDefinition {
            found = UserDefinitions::update_var_use(
                node, &mut self.global_defined_vars, &mut self.vars_without_definition, &key, &access_type
            );
        }

        if !found {
            let mut udv = UserDefinedVariable {
                node_location: node.start_byte(),
                definition_location: None,
                var_name: key.clone(),
                var_scope: preferred_scope.clone(),
                var_calls: 1,
                is_undefined: false,
                is_unused: false,
                references: Vec::new(),
                data_type: None
            };

            if OMACROS.contains(&key.as_str()) {
                udv.var_scope = Scope::Global;
                udv.var_calls = 2;
                udv.data_type = Some(VariableData {
                    data_type: VarDataType::Macro,
                    data_shape: VarDataShape::Expression,
                    is_array: false
                });

                udv.definition_location = Some(node.start_byte());
                self.global_defined_vars.insert(key.clone(), udv);
            } else {
                let is_write = access_type == AccessVariableType::Write;
                udv.is_undefined = !is_write;
                udv.is_unused = is_write;
                if is_write { udv.definition_location = Some(node.start_byte()); }

                let node_to_check = if is_global_syntax { parent.unwrap_or(node) } else { node };
                udv.data_type = get_variable_data_type(node_to_check, &text, &self.user_defined_types);

                if !is_write { udv.references.push(get_node_range(&node, None)); }

                if preferred_scope == Scope::Global {
                    self.global_defined_vars.insert(key.clone(), udv);
                } else {
                    self.local_defined_vars
                        .entry(preferred_scope)
                        .or_insert_with(HashMap::new)
                        .insert(key.clone(), udv);
                }
            }
        }
    }

    pub fn add_udt<'a>(&mut self, node: Node<'a>, key: &String, text: &String) {
        let mut formats = Vec::new();
        let mut completion_items = Vec::new();
        let mut cursor = node.walk();
        let mut local_udt = UserDefinedType::new();
        for child in node.children_by_field_name("struct_field", &mut cursor) {
            let child_name = child.child_by_field_name("name").and_then(|n| get_node_name(n, &text));
            let child_type = child.child_by_field_name("type").and_then(|n| get_node_name(n, &text));

            if let (Some(nc), Some(tc)) = (child_name, child_type) {
                formats.push(format!("{}:{}", nc, tc));
                completion_items.push((nc, tc));
            } else {
                if child.kind() == "type_identifier_legacy" {
                    let cname = get_node_name(child, &text).unwrap_or("".to_string());
                    let (cn_notype, ltype) = get_name_and_type_from_legacy(cname.as_str());
                    let clean_cname = cname.chars().filter(|c| !matches!(*c, '[' | ']')).collect();
                    formats.push(format!("{}:{}", cn_notype, ltype));
                    completion_items.push((clean_cname, ltype));
                }
            }
        }

        let struct_format = format!("struct {} {}", key, formats.join(", "));
        if !formats.is_empty() {
            local_udt.udt_members = Some(completion_items);
        }

        // a struct written in the file replaces a plugin type with the same name
        let replaces_plugin_type = self.user_defined_types.get(key).is_some_and(|t| t.from_plugin);
        if replaces_plugin_type || !self.user_defined_types.contains_key(&key.clone()) {
            local_udt.udt_name = key.clone();
            local_udt.udt_format = struct_format;
            self.user_defined_types.insert(key.clone(), local_udt);
        } else {
            if let Some (f) = self.user_defined_types.get_mut(key) {
                (*f).udt_format = struct_format;
            }
        }
    }

    pub fn add_udo<'a>(&mut self, node: Node<'a>, key: &String, text: &String) {
        let mut formats = Vec::new();
        let inputs_node = node.child_by_field_name("inputs");
        if let Some(inputs) = inputs_node {
            let inputs_text = get_node_name(inputs, &text).unwrap_or_default();
            let outputs_text = node.child_by_field_name("outputs")
                .and_then(|outputs| get_node_name(outputs, &text))
                .unwrap_or_default();
            formats.push(inputs_text);
            formats.push(outputs_text);

            let (opcode_format, inputs, outputs, udo_type) = match node.kind() {
                "udo_definition_legacy" => {
                    let form = format!("opcode {} {}, {}", key, formats[1], formats[0]);
                    let inps = get_udo_data_type(&formats[0]);
                    let outs = get_udo_data_type(&formats[1]);
                    (form, inps, outs, UdoType::Legacy)
                },
                "udo_definition_modern" => {
                    let form = format!("opcode {} {}", key, formats.join(":"));
                    let inp_text: String = formats[0].chars().filter(|c| !matches!(*c, '(' | ')')).collect();
                    let inp_text = inp_text
                        .split(',')
                        .filter_map(|i| {
                            if i.contains(':') {
                                i.split(':').last().map(|s| s.to_string())
                            } else {
                                let (_, utype) = get_name_and_type_from_legacy(i.trim());
                                Some(utype)
                            }
                        })
                        .map(|s| s.trim().to_string())
                        .collect::<Vec<String>>()
                        .join(",");

                    let out_text: String = formats[1].chars().filter(|c| !matches!(*c, '(' | ')')).collect();

                    let inps = get_modern_udo_data_type(&inp_text, &self.user_defined_types);
                    let outs = get_modern_udo_data_type(&out_text, &self.user_defined_types);
                    (form, inps, outs, UdoType::Modern)
                },
                _ => { ("".to_string(), vec![], vec![], UdoType::Unknown) }
            };

            let arg_inputs: Vec<UdoArg> = inputs.iter().enumerate().map(|(p, v)| UdoArg { position: p, arg: v.clone()}).collect();
            let arg_outputs: Vec<UdoArg> = outputs.iter().enumerate().map(|(p, v)| UdoArg { position: p, arg: v.clone()}).collect();

            let udo = Udo {
                node_position: (node.start_position(), node.end_position()),
                signature: opcode_format,
                inputs: arg_inputs,
                outputs: arg_outputs,
                inputs_text: formats[0].clone(),
                outputs_text: formats[1].clone(),
                udo_type: udo_type,
                is_valid: true
            };

            if !self.user_defined_opcodes.contains_key(key) {
                self.user_defined_opcodes.insert(key.clone(), udo);
            } else {
                if let Some (f) = self.user_defined_opcodes.get_mut(key) {
                    *f = udo;
                }
            }
        }
    }
}

pub fn is_diagnostic_cached(diag_key: &Diagnostic, cached_diagnostics: &mut HashSet<(u32, u32, u32, u32, String)>) -> bool {
    let range = diag_key.range;
    let dkey = (
        range.start.line,
        range.start.character,
        range.end.line,
        range.end.character,
        diag_key.message.clone()
    );
    !cached_diagnostics.insert(dkey)
}

pub fn get_node_name<'a>(node: Node<'a>, text: &String) -> Option<String> {
    if let Ok(name) = node.utf8_text(text.as_bytes()) {
        let clean_name = name.trim_end_matches(":").trim();
        return Some(clean_name.to_string())
    }
    None
}

// opcode name of a call (`out oscili ...`, `oscili(...)`), also inside udo bodies
fn is_opcode_call(node: Node) -> bool {
    if node.kind() != "opcode_name" { return false; }

    let mut cnode = node.parent();
    while let Some(n) = cnode {
        if matches!(n.kind(), "function_call" | "opcode_statement") {
            return true;
        }
        cnode = n.parent();
    }
    false
}

pub fn is_valid_type(type_identifier: &String) -> bool {
    let trimmed = type_identifier.trim_end_matches("[]");
    match trimmed {
        "InstrDef" | "Instr" | "Opcode" | "OpcodeDef" | "Complex" => true,
        "a" | "i" | "k" | "S" | "f" | "w" | "b" => true,
        _ => false
    }
}

fn is_valid_output_udo_types<'a>(type_identifier: &String, node: Node<'a>) -> bool {
    let trimmed = type_identifier.trim();

    match node.kind() {
        "modern_udo_outputs" => {
            // elements longer than one char are type names (void, user-defined types)
            let base = trimmed.split('[').next().unwrap_or("");
            if base.chars().count() > 1 {
                return true
            }
        },
        "udo_definition_legacy" => {
            if trimmed.contains('0') {
                if trimmed.len() == 1 {
                    return true
                } else {
                    return false
                }
            }
        },
        _ => { }
    }

    let mut chars = trimmed.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            'a' | 'f' | 'i' | 'j' | 'k' | 'K' | 'S'  => { },
            '[' => {
                if chars.next() != Some(']') {
                    return false
                }
            },
            _ => return false
        }
    }

    true
}

fn is_valid_input_udo_types(type_identifier: &String) -> bool {
    let trimmed = type_identifier.trim();

    let mut chars = trimmed.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            'a' | 'f' | 'k' | 'o' | 'p' | 'i' | 'j' | 'O' | 'P' | 'V' | 'K' | 'S' | '0' => { },
            '[' => {
                if chars.next() != Some(']') {
                    return false
                }
            },
            _ => return false
        }
    }

    true
}

fn valid_modern_udo_signature_type<'a>(type_identifier: &String, type_node: Node<'a>) -> bool {
    match type_node.parent().map(|p| p.kind()) {
        Some("modern_udo_inputs") => is_valid_input_udo_types(type_identifier),
        Some("modern_udo_outputs") => {
            type_node
                .parent()
                .map(|p| is_valid_output_udo_types(type_identifier, p))
                .unwrap_or(false)
        },
        Some("typed_identifier") | Some("typed_opcode_name") => {
            match type_node.parent().and_then(|p| p.parent()).map(|p| p.kind()) {
                Some("modern_udo_inputs") => is_valid_input_udo_types(type_identifier),
                Some("modern_udo_outputs") => {
                    type_node
                        .parent()
                        .and_then(|p| p.parent())
                        .map(|p| is_valid_output_udo_types(type_identifier, p))
                        .unwrap_or(false)
                },
                _ => false
            }
        },
        _ => false
    }
}

// The path of an #include line. Csound accepts any extension: .udo, .orc, .inc, none.
pub fn included_path(include: Node, text: &String) -> Option<String> {
    let file = get_node_name(include.child_by_field_name("included_file")?, text)?;
    let file = file
        .trim_start_matches(&['<', '"'][..])
        .trim_end_matches(&['>', '"'][..])
        .trim();
    (!file.is_empty()).then(|| file.to_string())
}

pub fn iterate_tree<'a>(tree: &'a Tree, text: &String, uri: &Url) -> NodeCollects<'a> {
    iterate_tree_with_types(tree, text, uri, &HashMap::new())
}

// `plugin_types` are known before the file is read, as Csound registers them when it loads the plugins
pub fn iterate_tree_with_types<'a>(
    tree: &'a Tree,
    text: &String,
    uri: &Url,
    plugin_types: &HashMap<String, UserDefinedType>
) -> NodeCollects<'a> {

    let root_node = tree.root_node().walk();
    let mut to_visit = vec![root_node.node()];
    let mut nodes_to_diagnostics = NodeCollects::new(plugin_types);
    let mut flag_cabbage_start = 0;
    let mut flag_cabbage_ara_start = 0;

    nodes_to_diagnostics.doc_dir = uri.to_file_path().ok().and_then(|p| p.parent().map(Path::to_path_buf));
    let mut tested_macros: HashSet<String> = HashSet::new();
    while let Some(node) = to_visit.pop() {
        // check opcodes
        if is_opcode_call(node) {
            nodes_to_diagnostics.opcodes.push(node);
        }

        // missing tokens inserted by error recovery
        if node.is_missing() {
            nodes_to_diagnostics.generic_errors.push(GenericError {
                node: node,
                error_type: GErrors::Missing
            });
        }

        match node.kind() {
            // check types
            "typed_identifier" | "typed_opcode_name" => {
                if let Some(p) = node.parent() {
                    let name_and_type = node.child_by_field_name("type")
                        .zip(node.child_by_field_name("name"))
                        .and_then(|(t, n)| Some((t, get_node_name(n, &text)?, get_node_name(t, &text)?)));
                    if let Some((node_explicit_type, name, ty)) = name_and_type {
                        if node_explicit_type.kind() == "identifier" && !valid_modern_udo_signature_type(&ty, node_explicit_type) {
                            nodes_to_diagnostics.types.push(node_explicit_type);
                        }

                        if let Some(n) = nodes_to_diagnostics.typed_vars.get_mut(&name) {
                            *n = ty
                        } else {
                            nodes_to_diagnostics.typed_vars.insert(name.clone(), ty);
                        }

                        let is_struct_field = node.parent().map(|p| p.kind() == "struct_definition").unwrap_or(false);
                        let is_opcode_name = node.parent().map(|p| p.kind() == "opcode_name").unwrap_or(false);
                        if !is_struct_field && !is_opcode_name {
                            nodes_to_diagnostics.user_definitions.add_udv(node, &name, text);
                        }
                    }
                }
            },
            "identifier" | "type_identifier_legacy" => {
                let parent = node.parent();
                let should_skip = parent.map(|p| {
                    let pk = p.kind();
                    pk == "ERROR"                   ||
                    pk == "typed_identifier"        ||
                    pk == "typed_opcode_name"       ||
                    pk == "global_typed_identifier" ||
                    pk == "struct_definition"       ||
                    pk == "macro_args"              ||
                    pk == "flag_content"            ||
                    pk == "ifdef_directive"         ||
                    pk == "instrument_definition"   ||
                    (pk == "struct_access"    && p.child_by_field_name("struct_member").map(|m| m.id() == node.id()).unwrap_or(false)) ||
                    (pk == "opcode_statement" && p.child_by_field_name("op").map(|op| op.id() == node.id()).unwrap_or(false))          ||
                    (pk == "opcode_statement" && p.child_by_field_name("op_macro").map(|op| op.id() == node.id()).unwrap_or(false))    ||
                    (pk == "function_call"    && p.child_by_field_name("function").map(|f| f.id() == node.id()).unwrap_or(false))
                }).unwrap_or(false);

                if !should_skip {
                    if let Some(name) = get_node_name(node, text) {
                        if !vec!["CsScore", "CsoundSynthesizer", "CsoundSynthesiser", "CsOptions", "CsInstruments", "CsTest", "CsMeta"].contains(&name.as_str()) {
                            let name = name.split("[").next().unwrap();
                            nodes_to_diagnostics.user_definitions.add_udv(node, &name.to_string(), text);
                        }
                    }
                }

                if let Some(p) = parent {
                    match p.kind() {
                        "ERROR" => {
                            let scope = find_scope(node, &text, &nodes_to_diagnostics.user_definitions.user_defined_types);
                            let nkind = node.kind();
                            if scope == Scope::Score && nkind != "type_identifier_legacy" {
                                nodes_to_diagnostics.generic_errors.push(GenericError {
                                        node: node,
                                        error_type: GErrors::ScoreStatement
                                    }
                                );
                            }
                        },
                        _ => { }
                    }
                }
            },
            // check global vars
            "global_typed_identifier" => {
                if let Some(node_name) = node.child_by_field_name("name") {
                    if let Some(name) = get_node_name(node_name, text) {
                        nodes_to_diagnostics.user_definitions.add_udv(node_name, &name, text);
                    }
                }
            },
            "score_nestable_loop" | "score_statement" => {
                 if let Some(macro_name) = node.child_by_field_name("macro_identifier") {
                    if let Some(macro_name_text) = get_node_name(macro_name, &text) {
                        let mname = macro_name_text.trim().to_string();
                        nodes_to_diagnostics.user_definitions.user_defined_macros
                            .entry(mname.clone())
                            .and_modify(|m| {
                                m.node_location = macro_name.start_byte();
                                m.macro_label = mname.clone();
                                m.macro_values = "Score statement macro".to_string()
                            })
                            .or_insert_with(|| UserDefinedMacro {
                                node_location: macro_name.start_byte(),
                                macro_name: mname.clone(),
                                macro_label: mname.clone(),
                                macro_values: "Score statement macro".to_string()
                            });
                    }
                 }
            }
            // check macros
            "ifdef_directive" => {
                // the name may be undefined, that is what the directive asks
                let mut cursor = node.walk();
                let name = node.children(&mut cursor).find(|c| c.kind() == "identifier");
                if let Some(name) = name.and_then(|n| get_node_name(n, text)) {
                    tested_macros.insert(name);
                }
            },
            "macro_define" => {
                if let Some(macro_name) = node.child_by_field_name("macro_name") {
                    if let Some(macro_name_text) = get_node_name(macro_name, &text) {
                        if let Some(macro_id) = macro_name.child_by_field_name("id") {
                            let mid = get_node_name(macro_id, &text).unwrap_or_default();
                            let mv = node.child_by_field_name("macro_values")
                                .and_then(|values| get_node_name(values, &text))
                                .unwrap_or_default();

                            nodes_to_diagnostics.user_definitions.user_defined_macros
                                .entry(mid.clone())
                                .and_modify(|m| {
                                    m.node_location = node.start_byte();
                                    m.macro_label = macro_name_text.clone();
                                    m.macro_values = mv.clone();
                                })
                                .or_insert_with(|| UserDefinedMacro {
                                    node_location: node.start_byte(),
                                    macro_name: mid.clone(),
                                    macro_label: macro_name_text.clone(),
                                    macro_values: mv.clone()
                                });
                        }
                    }
                }
            },
            // check user defined types
            "struct_definition" => {
                if let Some(node_type) = node.child_by_field_name("struct_name") {
                    if let Some(node_name) = get_node_name(node_type, &text) {
                        let node_key = node_name.clone();
                        nodes_to_diagnostics.udt.insert(node_name);
                        nodes_to_diagnostics.user_definitions.add_udt(node, &node_key, &text);
                    };
                }
            },
            "udo_definition_legacy" | "udo_definition_modern" => {
                if let Some(node_name) = node.child_by_field_name("name") {
                    if let Some(op_name) = get_node_name(node_name, &text) {
                        nodes_to_diagnostics.user_definitions.add_udo(node, &op_name, &text);
                        nodes_to_diagnostics.udo.insert(op_name);
                    }
                }
            },
            "legacy_udo_args" => {
                if let Some(text_content) = get_node_name(node, &text) {

                    let is_inputs_context = node.parent()
                        .and_then(|p| p.child_by_field_name("inputs"))
                        .map(|in_node| in_node.id() == node.id())
                        .unwrap_or(false);

                    let is_valid = if is_inputs_context {
                        is_valid_input_udo_types(&text_content)
                    } else {
                        let parent = node.parent();
                        if let Some(p) = parent {
                            is_valid_output_udo_types(&text_content, p)
                        } else {
                            false
                        }
                    };
                    if !is_valid {
                        nodes_to_diagnostics.generic_errors.push(GenericError {
                            node: node,
                            error_type: GErrors::ExplicitType,
                        });
                    }
                }
            },
            "score_statement_func" => {
                let node_mode = node.child(0);

                let name = node_mode.map(|c| {
                    c.child_by_field_name("id").and_then(|n| get_node_name(n, &text))
                }).unwrap_or(None);

                // a macro standing for an instrument statement needs p1, p2 and p3
                let is_incomplete_instr = name
                    .as_deref()
                    .is_some_and(|n| n.trim().starts_with('i') && node.child_count() < 3);

                if is_incomplete_instr {
                    nodes_to_diagnostics.generic_errors.push(GenericError {
                        node: node,
                        error_type: GErrors::MissingPfield
                    });
                }
            },
            "score_statement_instr" => {
                let p1 = node.field_name_for_child(0);
                if let Some(c) = p1 {
                    let mode = (c == "statement") as u32;
                    let is_valid_instr = {
                        let p1 = node.field_name_for_child(0 + mode);
                        let p2 = node.field_name_for_child(1 + mode);
                        let p3 = node.field_name_for_child(2 + mode);
                        let ans = if !p1.is_some() || !p2.is_some() || !p3.is_some() {
                            false
                        } else {
                            let p1 = p1.unwrap_or("");
                            let p2 = p2.unwrap_or("");
                            let p3 = p3.unwrap_or("");
                            if !matches!(p1, "instr" | "statement_instr" | "statement_macro_instr") || p2 != "start_time" || p3 != "duration" {
                                false
                            } else {
                                true
                            }
                        };
                        ans
                    };
                    if !is_valid_instr {
                        nodes_to_diagnostics.generic_errors.push(GenericError {
                            node: node,
                            error_type: GErrors::MissingPfield
                        });
                    }
                }
            },
            "include_directive" => nodes_to_diagnostics.included_udo_files.extend(included_path(node, text)),
            "control_statement" => {
                let mut c = node.walk();
                let control_kind = node
                    .children(&mut c)
                    .find_map(|n| {
                        let close = match n.kind() {
                            "if_statement" => vec!["kw_endif", "kw_fi", "then_goto"],
                            "while_loop" | "for_loop" | "until_loop" => vec!["kw_od", "od"],
                            "switch_statement" => vec!["kw_switch_end", "endsw"],
                            _ => return None
                        };
                        Some((n, close))
                    });

                if let Some((cnode, expected)) = control_kind {
                    if has_specific_node(cnode, "control_statement_bounded_error") {
                        nodes_to_diagnostics.generic_errors.push(GenericError {
                                node: node,
                                error_type: GErrors::ControlLoopSyntaxError
                            }
                        );
                    } else {
                        let is_closed = expected
                            .iter()
                            .map(|closer| {
                                if *closer == "then_goto" {
                                    cnode.child_by_field_name("then_goto").is_some()
                                } else {
                                    has_specific_node(cnode, closer)
                                }
                            })
                            .any(|c| c == true);

                        if !is_closed {
                            nodes_to_diagnostics.generic_errors.push(GenericError {
                                    node: node,
                                    error_type: GErrors::ControlLoopSyntaxError
                                }
                            );
                        }
                    }
                }
            },
            "instrument_definition" | "udo_definition" => {
                let first_child = node.child(0);
                if let Some(n) = first_child {
                    match n.kind() {
                        "instr" => {
                            if has_specific_node(node, "instr_udo_bounded_error") {
                                nodes_to_diagnostics.generic_errors.push(GenericError {
                                        node: node,
                                        error_type: GErrors::InstrBlockSyntaxError
                                    }
                                );
                            }
                        },
                        "udo_definition_legacy" | "udo_definition_modern" => {
                            if has_specific_node(node, "instr_udo_bounded_error") {
                                nodes_to_diagnostics.generic_errors.push(GenericError {
                                        node: node,
                                        error_type: GErrors::UdoBlockSyntaxError
                                    }
                                );
                            }
                        },
                        _ => { }
                    }
                }
            },
            "options_block" => {
                nodes_to_diagnostics.incdir_flags.extend(resolve_udos::incdir_flags(&text[node.byte_range()]));
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() == "flag_content" {
                        if let (Some(fi), Some(ft)) = {
                            let mut child_cursor = child.walk();
                            (
                                child.children(&mut child_cursor).find(|n| n.kind() == "flag_identifier"),
                                child.child_by_field_name("flag_type")
                            )
                        } {
                            let flag = format!(
                                "{}{}",
                                get_node_name(fi, &text).unwrap_or_default(),
                                get_node_name(ft, &text).unwrap_or_default()
                            );
                            let flag = flag.trim().to_string();
                            if PLUGIN_FLAGS.contains(&flag.as_str()) {
                                let value = child.child_by_field_name("flag_value")
                                    .and_then(|v| get_node_name(v, &text))
                                    .map(|v| v.trim_matches('"').to_string())
                                    .filter(|v| !v.is_empty());
                                if let Some(value) = value {
                                    nodes_to_diagnostics.plugin_flags.push((flag.clone(), value));
                                }
                            }
                            nodes_to_diagnostics.flags.insert(flag, child);
                        }
                    }
                }
            }
            "tag_cabbage_start" | "tag_cabbageara_start" => {
                if node.kind() == "tag_cabbage_start" {
                    flag_cabbage_start = 1;
                } else {
                    flag_cabbage_ara_start = 1
                }

                if flag_cabbage_ara_start == 1 && flag_cabbage_start == 1 {
                    nodes_to_diagnostics.generic_errors.push(GenericError {
                        node,
                        error_type: GErrors::CabbageBlockError
                    });
                }
            },
            "csmeta_block" => {
                // the content is split into several raw_script nodes (at every `<`): take the text between the tags
                let start_tag = node.child_by_field_name("csmeta_start_tag");
                let end_tag = node.child_by_field_name("csmeta_end_tag");
                if let (Some(st), Some(et)) = (start_tag, end_tag) {
                    if let Some(content) = text.get(st.end_byte()..et.start_byte()) {
                        let (plugins, errors) = resolve_plugins::parse_csmeta(content, st.end_byte());
                        nodes_to_diagnostics.csmeta_plugins.extend(plugins);
                        nodes_to_diagnostics.csmeta_errors.extend(errors);
                    }
                }
            },
            "csmeta_block_comment" => {
                // read only outside a .csd; a .csd with syntax errors can lose its csd_file node
                if !text.contains("<CsoundSynthesizer") {
                    if let Some(child) = node.child_by_field_name("content") {
                        if let Some(content) = get_node_name(child, &text) {
                            let (plugins, errors) = resolve_plugins::parse_csmeta(&content, child.start_byte());
                            nodes_to_diagnostics.csmeta_plugins.extend(plugins);
                            nodes_to_diagnostics.csmeta_errors.extend(errors);
                        }
                    }
                }
            },
            // check ERROR node
            "ERROR" => {
                if let Some(node_name) = get_node_name(node, &text) {
                    let trim_name = node_name.trim();
                    let condition = {
                        (!trim_name.contains("<CsInstruments>") && !trim_name.contains("</CsInstruments>")) ||
                        (!trim_name.contains("<CsScore>") && !trim_name.contains("</CsScore>")) ||
                        (!trim_name.contains("csd_file") && !trim_name.contains("cs_legacy_file"))
                    };
                    if condition {
                        let scope = find_scope(node, &text, &nodes_to_diagnostics.user_definitions.user_defined_types);
                        let current_parent_kind = node.parent()
                            .map(|p| p.kind())
                            .unwrap_or("");

                        let condition = {
                            !trim_name.contains(")") &&
                            !trim_name.contains(",") &&
                            !trim_name.contains("]") &&
                            !trim_name.contains("<")
                        };

                        if scope != Scope::Score && current_parent_kind != "modern_udo_outputs" && condition {
                            if trim_name.len() == 1 || trim_name.contains(":") {
                                nodes_to_diagnostics.generic_errors.push(GenericError {
                                        node: node,
                                        error_type: GErrors::ExplicitType
                                    }
                                );
                            } else {
                                if scope == Scope::Score {
                                    nodes_to_diagnostics.generic_errors.push(GenericError {
                                            node: node,
                                            error_type: GErrors::ScoreStatement
                                        }
                                    );
                                } else {
                                    nodes_to_diagnostics.generic_errors.push(GenericError {
                                            node: node,
                                            error_type: GErrors::Syntax
                                        }
                                    );
                                }
                            }
                        }
                    }
                }
            },
            _ => {}
        };

        for i in (0..node.child_count()).rev() {
            if let Some(c) = node.child(i) {
                to_visit.push(c);
            }
        }
    }

    // a macro tested by #ifdef or #ifndef is used, even when the #define comes later (include guards)
    let user_definitions = &mut nodes_to_diagnostics.user_definitions;
    for scope in user_definitions.local_defined_vars.values_mut().chain([&mut user_definitions.global_defined_vars]) {
        for name in &tested_macros {
            if let Some(var) = scope.get_mut(name) { var.is_unused = false; }
        }
    }

    for (_, lscope) in nodes_to_diagnostics.user_definitions.local_defined_vars.iter() {
        for (_, var) in lscope.iter() {
            if !var.references.is_empty() { nodes_to_diagnostics.user_definitions.undefined_vars.push(var.clone()); }
            if var.is_unused { nodes_to_diagnostics.user_definitions.unused_vars.push(var.clone()); }
        }
    }

    for (_, var) in nodes_to_diagnostics.user_definitions.global_defined_vars.iter() {
        if !var.references.is_empty() { nodes_to_diagnostics.user_definitions.undefined_vars.push(var.clone()); }
        if var.is_unused { nodes_to_diagnostics.user_definitions.unused_vars.push(var.clone()); }
    }

    nodes_to_diagnostics
}

pub fn get_node_range(node: &Node, expand_line: Option<&String>) -> Range {
    let mut start = node.start_position();
    let mut end = node.end_position();

    if let Some(text) = expand_line {
        end.row = start.row;
        end.column = text
            .lines()
            .nth(start.row)
            .map(|l| l.len())
            .unwrap_or(start.column);

        start.column = 0;
    }

    Range {
        start: Position {
            line: start.row as u32,
            character: start.column as u32
        },
        end: Position {
            line: end.row as u32,
            character: end.column as u32
        }
    }
}

// LSP range of a byte span, columns in bytes as in get_node_range
pub fn get_byte_span_range(text: &str, span: &std::ops::Range<usize>) -> Range {
    let position = |byte: usize| {
        let byte = byte.min(text.len());
        let before = &text.as_bytes()[..byte];
        let line = before.iter().filter(|b| **b == b'\n').count();
        let line_start = before.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        Position { line: line as u32, character: (byte - line_start) as u32 }
    };
    Range { start: position(span.start), end: position(span.end) }
}

pub fn find_node_at_point<'a>(tree: &'a Tree, point: Point) -> Option<Node<'a>> {
    tree.root_node().descendant_for_point_range(point, point)
}

// find local scope
pub fn find_scope<'a>(node: Node<'a>, text: &String, udt: &HashMap<String, UserDefinedType>) -> Scope {
    let mut current_node = node;
    if current_node.kind() == "ERROR" { return Scope::Unknown }
    loop {
        let ckind = current_node.kind();

        let p = current_node.parent();
        if let Some(gparent) = p {
            match gparent.kind() {
                "opcode_statement" => {
                    if is_valid_not_defined_arg(&gparent, text, udt) { return Scope::Global; }
                },
                _ => { }
            }
        }

        if let Some(node_child) = current_node.child_by_field_name("name") {
            if let Some(n) = get_node_name(node_child, &text) {
                match ckind {
                    "instrument_definition" | "instr"  => return  Scope::Instr(n),
                    "udo_definition_modern" | "udo_definition_legacy" => return Scope::Udo(n),
                    _ => { }
                }
            }
        }

        if ckind == "score_block" || ckind == "cs_score" {
            let pflag = node.parent().map(|p| p.kind() == "macro_name").unwrap_or(false);
            if pflag { return Scope::Global } else { return Scope::Score }
        }

        if ckind == "instrument_block" || ckind == "cs_legacy_file" {
            return Scope::Global
        }

        if let Some(p) = current_node.parent() {
            current_node = p;
        } else {
            break;
        }
    };
    Scope::Global
}

fn get_access_type(node: Node, text: &String, udt: &HashMap<String, UserDefinedType>) -> AccessVariableType {
    let mut current_node = node;
    for i in 0..12 {
        let parent = match current_node.parent() {
            Some(p) => p,
            None => return AccessVariableType::Read
        };

        let p_kind = parent.kind();

        if node.kind() == "identifier" {
            if p_kind == "macro_usage" || p_kind == "array_access" { return AccessVariableType::Read; }

            if {
                p_kind == "score_nestable_loop"   || p_kind == "score_statement"      ||
                p_kind == "score_statement_instr" || p_kind == "score_statement_func" ||
                p_kind == "score_statement_wm"
            } { return AccessVariableType::Write; }
        }

        if {
            p_kind == "xin_statement" || p_kind == "modern_udo_inputs"   ||
            p_kind == "macro_define"
        } { return AccessVariableType::Write; }

        // only the iterators (before `in`) are written; the iterable and the body are reads
        if p_kind == "for_loop" {
            let mut cursor = parent.walk();
            let kw_in = parent.children(&mut cursor).find(|c| c.kind() == "kw_in");
            let before_in = kw_in.map_or(false, |k| current_node.end_byte() <= k.start_byte());
            return if before_in { AccessVariableType::Write } else { AccessVariableType::Read };
        }

        if current_node.kind() == "identifier" && p_kind == "argument_list" {
            match parent.parent() {
                Some(gparent) => {
                    match gparent.kind() {
                        "opcode_statement" => {
                            if is_valid_not_defined_arg(&gparent, text, udt) {
                                return AccessVariableType::WithoutDefinition;
                            }
                        },
                        _ => { }
                    }
                },
                None => { }
            }
        }

        if p_kind.contains("assignment_statement") {
            let mut cursor = current_node.walk();
            let childrens = parent.children_by_field_name("left", &mut cursor);
            for child in childrens {
                if node.start_byte() >= child.start_byte() && current_node.end_byte() <= child.end_byte() {
                    if let Some(op) = parent.child_by_field_name("operator") {
                        if let Some(op_text) = get_node_name(op, text) {
                            if ["+=", "-=", "*=", "/=", "%="].contains(&op_text.as_str()) {
                                return AccessVariableType::Update;
                            }
                        }
                    }
                    if child.kind() != "," {
                        return AccessVariableType::Write;
                    }
                }
            }
            return AccessVariableType::Read;
        }

        if current_node.kind() == "identifier" {
            if let Some(out_node) = parent.child_by_field_name("outputs") {
                if out_node.kind() == "identifier" && out_node.id() == current_node.id() {
                    return AccessVariableType::Write;
                }
            }
        }

        if p_kind == "opcode_statement" {
            if let Some(op_node) = parent.child_by_field_name("op").or_else(|| parent.child_by_field_name("op_macro")) {
                if current_node.end_byte() <= op_node.start_byte() {
                    return AccessVariableType::Write;
                }
                if current_node.start_byte() >= op_node.end_byte() {
                    return AccessVariableType::Read;
                }
            }
        }

        if p_kind == "label_statement" {
            if let Some(op_node) = parent.child_by_field_name("label_name") {
                return AccessVariableType::Write
            }
        }

        if p_kind == "goto_statement" || p_kind == "rigoto_statement" {
            if let Some(op_node) = parent.child_by_field_name("label_name") {
                return AccessVariableType::Read
            }
        }

        current_node = parent;
    }

    AccessVariableType::Read
}

fn capture_to_token_type(capture: &str) -> Option<SemanticTokenType> {
    match capture {
        "attribute"                 => Some(SemanticTokenType::DECORATOR),
        "variable.parameter"        => Some(SemanticTokenType::PARAMETER),
        "macro.emphasis.strong"     => Some(SemanticTokenType::MACRO),
        "type"                      => Some(SemanticTokenType::TYPE),
        "comment"                   => Some(SemanticTokenType::COMMENT),
        "keyword" |
        "keyword.emphasis.strong"   => Some(SemanticTokenType::KEYWORD),
        "constant" |
        "constant.builtin" |
        "constant.builtin.emphasis" |
        "string.special.key" |
        "property"                  => Some(SemanticTokenType::PROPERTY),
        "tag" |
        "tag.emphsis"               => Some(SemanticTokenType::NAMESPACE),
        "variable" |
        "label"                     => Some(SemanticTokenType::VARIABLE),
        "string" |
        "string.special"            => Some(SemanticTokenType::STRING),
        "number"                    => Some(SemanticTokenType::NUMBER),
        "function" |
        "entity.name.function"      => Some(SemanticTokenType::FUNCTION),
        "operator"              |
        "punctuation.delimiter" |
        "punctuation.bracket"       => Some(SemanticTokenType::OPERATOR),
        _ => None,
    }
}

// tokens are (line, byte column, byte length, type, modifiers); get_delta_pos converts them to UTF-16
pub fn get_semantic_tokens(query: &Query, tree: &Tree, text: &String, offset: Option<Point>) -> Vec<(u32, u32, u32, u32, u32)> {
    let mut cursor = QueryCursor::new();
    // captures (not matches) come in position order and, for the same node, in pattern
    // order; get_delta_pos keeps the first token, so earlier, more specific patterns win
    let mut qcaptures = cursor.captures(&query, tree.root_node(), text.as_bytes());
    let mut tokens: Vec<(u32, u32, u32, u32, u32)> = Vec::new();

    while let Some((m, capture_index)) = qcaptures.next() {
        let capture = &m.captures[*capture_index];
        let capture_name = &query.capture_names()[capture.index as usize];
        let Some(token_type) = capture_to_token_type(&capture_name) else { continue };
        let ttype = SEMANTIC_TOKENS.iter().position(|t| t == &token_type).unwrap_or(8) as u32;

        let start_position = capture.node.start_position();
        let node_text = &text[capture.node.start_byte()..capture.node.end_byte()];

        // multi-line nodes (block comments, strings) become one token per line
        for (i, line_content) in node_text.lines().enumerate() {
            if line_content.is_empty() { continue; }

            let mut row = start_position.row + i;
            let mut column = if i == 0 { start_position.column } else { 0 };
            if let Some(off) = offset {
                if row == 0 { column += off.column; }
                row += off.row;
            }

            tokens.push((row as u32, column as u32, line_content.len() as u32, ttype, 0));
        }
    }
    tokens
}

pub fn get_delta_pos(semantic_tokens: &mut Vec<(u32, u32, u32, u32, u32)>, text: &Rope) -> Vec<SemanticToken> {
    // stable sort: on equal starts the first capture wins
    semantic_tokens.sort_by_key(|t| (t.0, t.1));
    let mut stokens = Vec::new();

    let mut prev_line = 0u32;
    let mut prev_start = 0u32;
    let mut prev_end = 0u32;
    for &(line, col, length, ttype, bitmask) in semantic_tokens.iter() {
        let start = utils::point_to_lsp_position(text, line as usize, col as usize).character;
        let end = utils::point_to_lsp_position(text, line as usize, (col + length) as usize).character;

        // LSP does not allow overlapping tokens
        if end <= start || (line == prev_line && start < prev_end) {
            continue;
        }

        let delta_line = line - prev_line;
        stokens.push(SemanticToken {
            delta_line,
            delta_start: if delta_line == 0 { start - prev_start } else { start },
            length: end - start,
            token_type: ttype,
            token_modifiers_bitset: bitmask,
        });

        prev_line = line;
        prev_start = start;
        prev_end = end;
    }
    stokens
}

pub fn get_injections(
    query_injection: &Query,
    tree: &Tree,
    text: &String,
    cs_parser: &mut Parser,
    cs_query: &Query,
    py_parser: &mut Parser,
    py_query: &Query,
    html_parser: &mut Parser,
    html_query: &Query,
    json_parser: &mut Parser,
    json_query: &Query,
    toml_parser: &mut Parser,
    toml_query: &Query,
) -> Vec<(u32, u32, u32, u32, u32)>
{
    let mut cursor = QueryCursor::new();
    let mut qmatches = cursor.matches(&query_injection, tree.root_node(), text.as_bytes());
    let index_content = query_injection.capture_index_for_name("injection.content").unwrap();

    // (language, start byte, end byte, start position) of each block to parse
    let mut blocks: Vec<(String, usize, usize, Point)> = Vec::new();
    // with `injection.combined` the captures under the same node form one block
    let mut combined: HashMap<usize, usize> = HashMap::new();

    while let Some(m) = qmatches.next() {
        let settings = query_injection.property_settings(m.pattern_index);

        let mut lang = "";
        let mut is_combined = false;
        for p in settings {
            match &(*p.key) {
                "injection.language" => if let Some(val) = &p.value { lang = val; },
                "injection.combined" => is_combined = true,
                _ => { }
            }
        }

        let capture_content = m.captures.iter().find(|c| c.index == index_content);
        if let Some(cap) = capture_content {
            let node = cap.node;
            let parent_id = node.parent().map(|p| p.id());

            match parent_id.filter(|_| is_combined).and_then(|id| combined.get(&id)) {
                Some(&i) => {
                    let block = &mut blocks[i];
                    block.1 = block.1.min(node.start_byte());
                    block.2 = block.2.max(node.end_byte());
                    if node.start_byte() == block.1 { block.3 = node.start_position(); }
                },
                None => {
                    if let (true, Some(id)) = (is_combined, parent_id) {
                        combined.insert(id, blocks.len());
                    }
                    blocks.push((lang.to_string(), node.start_byte(), node.end_byte(), node.start_position()));
                }
            }
        }
    }

    let mut stokens = Vec::new();
    for (lang, start_byte, end_byte, start_position) in blocks {
        let block = &text[start_byte..end_byte].to_string();

        let (parser, query) = match lang.as_str() {
            "python" => (&mut *py_parser, py_query),
            "html" => (&mut *html_parser, html_query),
            "json" => (&mut *json_parser, json_query),
            "toml" => (&mut *toml_parser, toml_query),
            "csound" => (&mut *cs_parser, cs_query),
            _ => continue
        };
        if let Some(injected_tree) = parser.parse(&block, None) {
            stokens.extend(get_semantic_tokens(query, &injected_tree, &block, Some(start_position)));
        }
    }
    stokens
}

fn find_first_node_down_in_list<'a>(node: &Node<'a>, names: &[&'static str]) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .find(|c| {
            let ck = c.kind();
            names.contains(&ck)
        })
}

pub fn make_indent(tree: &Tree, text: &String, line: usize) -> usize {
    let mut indent: i32 = 0;
    let root = tree.root_node();

    let line_text = text.lines().nth(line).unwrap_or("");
    let first_non_whitespace = line_text.chars().take_while(|c| c.is_whitespace()).count();

    let spoint = Point { row: line, column: first_non_whitespace };
    // let epoint = Point { row: line, column: 9999 };

    if let Some(node) = root.descendant_for_point_range(spoint, spoint) {
        let mut current = Some(node);
        let mut  depth = 0;
        while let Some(n) = current {
            if depth > 128 {
                break;
            }

            let nkind = n.kind();
            let start_row = n.start_position().row;

            if nkind == "raw_script" {
                let start_line_text = text.lines().nth(start_row).unwrap_or("");
                let base_indent = start_line_text.chars().take_while(|c| c.is_whitespace()).count() as i32;
                indent = base_indent;
                for i in start_row..line {
                    if let Some(l) = text.lines().nth(i) {
                        let clean_line = l.split("//").next().unwrap().split(';').next().unwrap().trim_end();

                        for c in clean_line.chars() {
                            match c {
                                '{' | '[' | '(' => indent += 1,
                                '}' | ']' | ')' => indent -= 1,
                                _ => {}
                            }
                        }
                        if clean_line.ends_with(':') {
                            indent += 1;
                        }
                    }
                }

                let current_trimmed = line_text.trim();
                if current_trimmed.starts_with('}') || current_trimmed.starts_with(']') || current_trimmed.starts_with(')') {
                    indent -= 1;
                }
                if indent < 0 { return 0 } else { return indent as usize };
            }


            if OPEN_BLOCKS.iter().any(|k| *k == n.kind()) {
                if start_row < line { indent += 1; }
            }

            if nkind == "ERROR" {
                if let Some(_) = find_first_node_down_in_list(&n, &OPENER) {
                    indent += 1;
                }
            }

            if CLOSE_BLOCKS.iter().any(|k| *k == n.kind()) {
                if indent > 0 { indent -= 1; }
            }

            let is_middle = nkind == "kw_elseif" || nkind == "kw_else";
            if is_middle && start_row == line {
                indent -= 1;
            }

            current = n.parent();
            depth += 1;

        }
    }
    if indent < 0 { return 0 } else { return indent as usize };
}

fn has_specific_node(node: Node, expected_kind: &str) -> bool {
    let mut cursor = node.walk();
    let mut skip_root = false;
    loop {
        let n = cursor.node();
        if skip_root {
            if n.kind() == "ERROR" { return false; }
            if n.kind() == expected_kind {
                if !n.is_missing() { return true; }
            }
        }

        if cursor.goto_first_child() {
            skip_root = true;
            continue;
        }

        if cursor.goto_next_sibling() { continue; }

        let mut block = false;
        while cursor.goto_parent() {
            if cursor.goto_next_sibling() {
                block = true;
                break;
            }
        }
        if !block { break; }
    }
    false
}

#[derive(PartialEq)]
pub enum TreeType {
    Csd,
    Sco,
    Orc,
    Unknown
}

pub fn get_doc_type(root_node: Node) -> TreeType {
    let mut cursor = root_node.walk();
    loop {
        let n = cursor.node();
        match n.kind() {
            "csd_file" =>  return TreeType::Csd,
            "cs_orchestra" => return TreeType::Orc,
            "cs_score" => return TreeType::Sco,
            _ => { }
        }

        if cursor.goto_first_child() { continue; }
        if cursor.goto_next_sibling() { continue; }

        let mut block = false;
        while cursor.goto_parent() {
            if cursor.goto_next_sibling() {
                block = true;
                break;
            }
        }
        if !block { break; }
    }
    TreeType::Unknown
}

pub fn is_valid_not_defined_arg(node: &Node, text: &String, udt: &HashMap<String, UserDefinedType>) -> bool {
    node
        .child_by_field_name("outputs")
        .and_then(|out_arg| get_variable_data_type(out_arg, text, udt))
        .and_then(|vdata| Some(
            (vdata.data_type == VarDataType::Opcode || vdata.data_type == VarDataType::Instr) && vdata.is_array
        )).unwrap_or(false)
}

pub fn get_name_and_type_from_legacy(var: &str) -> (String, String) {
    TOKENIZE_VAR_LEGACY
        .captures(var)
        .map(|c| (c[2].to_string(), format!("{}{}", &c[1], &c[3])))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cstest_toml_is_highlighted_as_one_block() {
        let text = "<CsTest>\ndescription = \"binary < and <= errors\"\n[expect]\nexit = 0\n</CsTest>\n<CsoundSynthesizer>\n</CsoundSynthesizer>\n".to_string();
        let parsed = parse_doc(&text, None);
        let mut parsers = load_parsers();
        let queries = load_queries();
        let tokens = get_injections(
            &queries.csound_injection, &parsed.tree, &text,
            &mut parsers.csound_parser, &queries.csound_highlights,
            &mut parsers.py_parser, &queries.py_highlights,
            &mut parsers.html_parser, &queries.html_highlights,
            &mut parsers.json_parser, &queries.json_highlights,
            &mut parsers.toml_parser, &queries.toml_highlights
        );

        let string_type = SEMANTIC_TOKENS.iter().position(|t| *t == SemanticTokenType::STRING).unwrap() as u32;
        let value = "\"binary < and <= errors\"";
        assert!(
            tokens.contains(&(1, 14, value.len() as u32, string_type, 0)),
            "TOML string split at '<': {tokens:?}"
        );
        assert!(tokens.iter().any(|t| t.0 == 3), "no TOML token after the '<' fragments: {tokens:?}");
    }

    #[test]
    fn modern_udo_input_type_accepts_csound_signature_chars() {
        for ty in ["a", "f", "k", "o", "p", "i", "j", "O", "P", "V", "K", "S", "0", "k[]", "o[]"] {
            assert!(is_valid_input_udo_types(&ty.to_string()), "{ty} should be a valid modern UDO input type");
        }

        for ty in ["b", "w", "z", "oo[", "o[1]"] {
            assert!(!is_valid_input_udo_types(&ty.to_string()), "{ty} should not be a valid modern UDO input type");
        }
    }

    #[test]
    fn modern_udo_input_type_is_not_checked_as_regular_type() {
        let text = "opcode osc_bank(amp:k[], freq:k[], dim:i, cnt:o):(a)\nendop\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.orc").unwrap());

        assert!(
            !nodes.types.iter().any(|node| get_node_name(*node, &text).as_deref() == Some("o")),
            "modern UDO input type 'o' should not be sent through regular type diagnostics"
        );
    }

    #[test]
    fn invalid_modern_udo_input_type_is_checked_as_regular_type() {
        let text = "opcode bad_input(cnt:z):(a)\nendop\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.orc").unwrap());

        assert!(
            nodes.types.iter().any(|node| get_node_name(*node, &text).as_deref() == Some("z")),
            "invalid modern UDO input type should still be sent through regular type diagnostics"
        );
    }

    #[test]
    fn modern_udo_output_user_defined_type_is_not_an_error() {
        let text = "opcode get_time_vector(vec:CsnArr, pulses:i, bpm:i):(CsnArr)\n  xout vec\nendop\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.orc").unwrap());

        assert!(
            !nodes.generic_errors.iter().any(|e| matches!(e.error_type, GErrors::ExplicitType)),
            "user-defined type in modern UDO outputs should not be reported"
        );
    }

    #[test]
    fn modern_udo_output_single_char_types_are_checked() {
        let explicit_type_errors = |sig: &str| -> Vec<String> {
            let text = format!("opcode foo(x:k):{sig}\n  xout x\nendop\n");
            let parsed = parse_doc(&text, None);
            let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.orc").unwrap());
            nodes.generic_errors.iter()
                .filter(|e| matches!(e.error_type, GErrors::ExplicitType))
                .filter_map(|e| get_node_name(e.node, &text))
                .collect()
        };

        for sig in ["(a)", "(k[])", "(void)", "(kk)", "(CsnArr[])", "(CsnArr, i, i)", "(k[], a)", "a", "void"] {
            assert!(explicit_type_errors(sig).is_empty(), "{sig} should be a valid modern UDO output");
        }
        for (sig, ty) in [("(z)", "z"), ("(k[)", "k["), ("(CsnArr, z)", "z")] {
            assert_eq!(explicit_type_errors(sig), vec![ty.to_string()], "{sig} should be reported");
        }
    }

    #[test]
    fn modern_udo_args_use_type_names() {
        let text = "struct CsnArr a:k\nopcode foo(vec:CsnArr, kAmp, cnt:k[], d:InstrDef):(CsnArr, i)\n  xout vec, 1\nendop\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.orc").unwrap());
        let udo = nodes.user_definitions.user_defined_opcodes.get("foo").unwrap();
        let types = |args: &Vec<UdoArg>| args.iter().map(|a| (a.arg.data_type.clone(), a.arg.data_shape.clone())).collect::<Vec<_>>();
        let csn_arr = (VarDataType::Typedef("CsnArr".to_string()), VarDataShape::Struct("a:k".to_string()));

        assert_eq!(types(&udo.inputs), vec![
            csn_arr.clone(),
            (VarDataType::KontrolRate, VarDataShape::Scalar),
            (VarDataType::KontrolRate, VarDataShape::Array(1)),
            (VarDataType::InstrDef, VarDataShape::Expression),
        ]);
        assert_eq!(types(&udo.outputs), vec![csn_arr, (VarDataType::InitTime, VarDataShape::Scalar)]);
    }

    #[test]
    fn modern_udo_void_and_empty_signatures() {
        let text = "opcode foo():(void)\nendop\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.orc").unwrap());
        let udo = nodes.user_definitions.user_defined_opcodes.get("foo").unwrap();

        for args in [&udo.inputs, &udo.outputs] {
            assert_eq!(args.len(), 1);
            assert_eq!(args[0].arg.data_type, VarDataType::Void);
        }
    }

    #[test]
    fn invalid_legacy_udo_output_type_is_an_error() {
        let text = "opcode bad_output, z, k\nendop\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.orc").unwrap());

        assert!(
            nodes.generic_errors.iter().any(|e| matches!(e.error_type, GErrors::ExplicitType)
                && get_node_name(e.node, &text).as_deref() == Some("z")),
            "invalid legacy UDO output type should still be reported"
        );
    }

    #[test]
    fn opcode_output_identifier_is_a_definition() {
        let text = "instr 1\nReset:\n    writePointer init 0\n    readPointer init 0\nendin\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.orc").unwrap());

        assert!(
            !nodes.user_definitions.undefined_vars.iter().any(|var| var.var_name == "readPointer"),
            "readPointer output should be a definition, not an undefined read"
        );
        assert!(
            nodes.user_definitions.unused_vars.iter().any(|var| var.var_name == "readPointer"),
            "readPointer output should be tracked as an unused definition until it is read"
        );
        assert!(
            nodes.user_definitions.unused_vars.iter().any(|var| var.var_name == "writePointer"),
            "legacy-typed writePointer output should keep the existing unused-definition behavior"
        );
    }

    #[test]
    fn for_loop_iterable_is_a_read() {
        let text = "instr 1\n    range:i[] = [1, 2, 3]\n    for i in range do\n        print i\n    od\nendin\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.orc").unwrap());

        assert!(
            !nodes.user_definitions.unused_vars.iter().any(|var| var.var_name == "range"),
            "the array iterated by a for loop is read, not unused"
        );
        assert!(
            !nodes.user_definitions.unused_vars.iter().any(|var| var.var_name == "i"),
            "the loop iterator read in the body is not unused"
        );
    }

    #[test]
    fn csmeta_block_is_read_between_tags() {
        let text = "<CsoundSynthesizer>\n<CsMeta>\nplugins = [\"klib>=0.1,<0.2\", \"else\", \"x!=1\"]\n</CsMeta>\n<CsInstruments>\ninstr 1\nendin\n</CsInstruments>\n</CsoundSynthesizer>\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.csd").unwrap());

        assert_eq!(nodes.csmeta_plugins.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), vec!["klib", "else"]);
        assert_eq!(nodes.csmeta_plugins[0].constraints.len(), 2, "both constraints survive the `<` split of raw_script");

        assert_eq!(nodes.csmeta_errors.len(), 1);
        let range = get_byte_span_range(&text, &nodes.csmeta_errors[0].span);
        assert_eq!((range.start.line, range.start.character), (2, 37));
        assert_eq!((range.end.line, range.end.character), (2, 43));
    }

    fn decode_tokens(tokens: &[SemanticToken]) -> Vec<(u32, u32, u32, u32)> {
        let (mut line, mut start) = (0, 0);
        tokens.iter().map(|t| {
            if t.delta_line != 0 { start = 0; }
            line += t.delta_line;
            start += t.delta_start;
            (line, start, t.length, t.token_type)
        }).collect()
    }

    #[test]
    fn opcodes_inside_udo_bodies_are_checked() {
        let text = "opcode Foo, a, a\n  ain xin\n  aout typoOscil ain\n  xout aout\nendop\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.orc").unwrap());
        let calls: Vec<String> = nodes.opcodes.iter().filter_map(|n| get_node_name(*n, &text)).collect();

        assert!(calls.contains(&"typoOscil".to_string()), "{calls:?}");
        assert!(nodes.udo.contains("Foo"), "{:?}", nodes.udo);
        assert!(!nodes.udo.contains("typoOscil"), "{:?}", nodes.udo);
    }

    #[test]
    fn missing_nodes_are_reported() {
        let text = "instr 1\n  kv = $\nendin\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.orc").unwrap());
        let missing: Vec<&str> = nodes.generic_errors.iter()
            .filter(|e| matches!(e.error_type, GErrors::Missing))
            .map(|e| e.node.kind())
            .collect();
        assert_eq!(missing, vec!["identifier"]);
    }

    #[test]
    fn include_in_unsaved_document_does_not_panic() {
        let text = "#include \"lib.udo\"\n#include \"defs.inc\"\n#include \"noext\"\ninstr 1\nendin\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("untitled:Untitled-1").unwrap());
        assert_eq!(nodes.included_udo_files, vec!["lib.udo", "defs.inc", "noext"]);
        assert!(nodes.doc_dir.is_none());
    }

    #[test]
    fn multiline_semantic_tokens_are_split_per_line_in_utf16() {
        let text = "instr 1\n/* \u{e8}\nabcdef */\nendin\n".to_string();
        let parsed = parse_doc(&text, None);
        let queries = load_queries();
        let mut tokens = get_semantic_tokens(&queries.csound_highlights, &parsed.tree, &text, None);
        let decoded = decode_tokens(&get_delta_pos(&mut tokens, &Rope::from_str(&text)));
        let comment = SEMANTIC_TOKENS.iter().position(|t| *t == SemanticTokenType::COMMENT).unwrap() as u32;

        let comments: Vec<(u32, u32, u32)> = decoded.iter()
            .filter(|t| t.3 == comment)
            .map(|t| (t.0, t.1, t.2))
            .collect();
        // "/* è" is 5 bytes but 4 UTF-16 units
        assert_eq!(comments, vec![(1, 0, 4), (2, 0, 9)]);
    }

    #[test]
    fn semantic_tokens_use_utf16_columns_and_do_not_overlap() {
        let text = "instr 1\n  S1 = \"\u{1F3B5}\" ; x\n  aSig oscili 0.5, 440\nendin\n".to_string();
        let parsed = parse_doc(&text, None);
        let queries = load_queries();
        let mut tokens = get_semantic_tokens(&queries.csound_highlights, &parsed.tree, &text, None);
        let decoded = decode_tokens(&get_delta_pos(&mut tokens, &Rope::from_str(&text)));

        for pair in decoded.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            assert!(a.0 < b.0 || a.1 + a.2 <= b.1, "overlapping tokens {a:?} {b:?}");
        }
        // the comment after the emoji string starts at UTF-16 column 12
        let comment = SEMANTIC_TOKENS.iter().position(|t| *t == SemanticTokenType::COMMENT).unwrap() as u32;
        assert!(decoded.contains(&(1, 12, 3, comment)), "{decoded:?}");
    }


    #[test]
    fn options_block_collects_plugin_flags() {
        let text = "<CsoundSynthesizer>\n<CsOptions>\n-odac --opcode-lib=libs/a.dylib,/abs/b.dylib --opcode-dir=\"/my dir\" -d\n</CsOptions>\n<CsInstruments>\ninstr 1\nendin\n</CsInstruments>\n</CsoundSynthesizer>\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.csd").unwrap());
        assert_eq!(nodes.plugin_flags, vec![
            ("--opcode-lib".to_string(), "libs/a.dylib,/abs/b.dylib".to_string()),
            ("--opcode-dir".to_string(), "/my dir".to_string())
        ]);
        assert!(nodes.flags.contains_key("--opcode-lib"), "plugin flags are still checked as flags");
    }

    #[test]
    fn plugin_types_are_known_before_the_file_is_read() {
        let mut udt = UserDefinedType::new();
        udt.udt_name = "NoteTuplet".to_string();
        udt.udt_members = Some(vec![("inote".to_string(), "i".to_string())]);
        udt.from_plugin = true;
        let types = HashMap::from([(udt.udt_name.clone(), udt)]);

        let text = "instr 1\n  note:NoteTuplet init 60\nendin\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree_with_types(&parsed.tree, &text, &Url::parse("file:///test.orc").unwrap(), &types);
        assert!(nodes.udt.contains("NoteTuplet"));
        assert!(nodes.user_definitions.user_defined_types["NoteTuplet"].from_plugin);
    }

    #[test]
    fn include_guard_is_not_an_error() {
        let text = "#ifndef MY_GUARD\n#define MY_GUARD ##\n\nopcode Half(x:i):i\n  xout(x * 0.5)\nendop\n\n#endif\n\ninstr 1\n  print Half(1)\n  #ifdef NEVER_DEFINED\n    prints \"a\"\n  #end\nendin\n".to_string();
        let parsed = parse_doc(&text, None);
        let nodes = iterate_tree(&parsed.tree, &text, &Url::parse("file:///test.orc").unwrap());

        assert!(!parsed.tree.root_node().has_error());
        assert!(nodes.user_definitions.undefined_vars.is_empty(), "the tested name may be undefined");
        assert!(!nodes.user_definitions.unused_vars.iter().any(|var| var.var_name == "MY_GUARD"));
        assert!(nodes.user_definitions.user_defined_opcodes.contains_key("Half"));
    }
}
