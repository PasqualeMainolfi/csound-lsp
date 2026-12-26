use crate::parser::{ UdoType, VarDataType };
use crate::{
    assets, code_action, completion, parser, resolve_cabbage, resolve_plugins, resolve_udos, signature_help, utils
};

use ropey::Rope;
use serde_json::Value;
use tower_lsp::jsonrpc::Result;
use tower_lsp::lsp_types::*;
use tower_lsp::{ Client, LanguageServer };
use tree_sitter::{ InputEdit, Tree };
use tokio::sync::RwLock;
use std::{
    collections::{ HashMap, HashSet },
    path::{ Path, PathBuf },
    sync::{ Arc, Mutex, atomic::{ AtomicBool, Ordering } }
};

const GLOBAL_TEMP_DIR: &str = "csound-lsp_temp_folder";

fn listing_cache_dir() -> PathBuf {
    std::env::temp_dir().join(GLOBAL_TEMP_DIR)
}

// Manual structs, those of the installed Cabbage that the manual lacks, then the plugin ones.
fn known_types(
    jr: &assets::CsoundJsonData,
    plugin_types: &resolve_plugins::ListedStructs,
    cabbage: Option<&resolve_cabbage::CabbageInstall>
) -> HashMap<String, parser::UserDefinedType> {
    let mut types = jr.known_types(plugin_types);
    if let Some(manifest) = cabbage.and_then(|c| c.manifest.as_ref()) {
        for (name, udt) in manifest.structs.iter() {
            types.entry(name.clone()).or_insert_with(|| udt.clone());
        }
    }
    types
}

pub struct CurrentDocument {
    pub text: Rope,
    pub doc_type: parser::TreeType,
    pub tree: Tree,
    pub user_definitions: parser::UserDefinitions,
    pub cached_typed_vars: HashMap<String, String>,
    pub cached_included_udo_files: HashMap<PathBuf, resolve_udos::UdoFile>,
    // behind a mutex so that read-only requests (semantic tokens) can use them
    pub internal_parsers: Mutex<parser::InternalParsers>,
    // --opcode-lib / --opcode-dir of its <CsOptions>, with the paths resolved
    pub plugin_args: Vec<String>
}

impl CurrentDocument {
    pub fn new(text: &str) -> Self {
        let mut parsers = parser::load_parsers();
        let parsed = parser::parse_with(&mut parsers.csound_parser, text, None);
        Self {
            text: Rope::from_str(text),
            doc_type: parsed.tree_type,
            tree: parsed.tree,
            user_definitions: parser::UserDefinitions::new(),
            cached_typed_vars: HashMap::new(),
            cached_included_udo_files: HashMap::new(),
            internal_parsers: Mutex::new(parsers),
            plugin_args: Vec::new()
        }
    }

    fn parsers(&mut self) -> &mut parser::InternalParsers {
        self.internal_parsers.get_mut().unwrap_or_else(|e| e.into_inner())
    }
}

// Applies the changes to the text and the tree, then reparses once.
pub fn get_incremental_parsing(doc: &mut CurrentDocument, content_changes: &Vec<TextDocumentContentChangeEvent>) {
    if content_changes.is_empty() {
        return;
    }

    let mut full_reparse = false;
    for change in content_changes {
        let Some(range) = change.range else {
            doc.text = Rope::from_str(&change.text);
            full_reparse = true;
            continue;
        };

        let start_char = utils::lsp_position_to_char(&doc.text, &range.start);
        let old_end_char = utils::lsp_position_to_char(&doc.text, &range.end).max(start_char);

        let start_byte = doc.text.char_to_byte(start_char);
        let old_end_byte = doc.text.char_to_byte(old_end_char);
        let start_position = utils::char_to_point(&doc.text, start_char);
        let old_end_position = utils::char_to_point(&doc.text, old_end_char);

        doc.text.remove(start_char..old_end_char);
        doc.text.insert(start_char, &change.text);

        let new_end_char = start_char + change.text.chars().count();
        doc.tree.edit(&InputEdit {
            start_byte,
            old_end_byte,
            new_end_byte: start_byte + change.text.len(),
            start_position,
            old_end_position,
            new_end_position: utils::char_to_point(&doc.text, new_end_char)
        });
    }

    let text = doc.text.to_string();
    let old_tree = if full_reparse { None } else { Some(doc.tree.clone()) };
    let parsed = parser::parse_with(&mut doc.parsers().csound_parser, &text, old_tree.as_ref());
    doc.tree = parsed.tree;
    doc.doc_type = parsed.tree_type;
}

// Edit that re-indents `line`, or None when the indentation is already right.
pub fn indent_edit(text: &Rope, tree: &Tree, line: usize, options: &FormattingOptions) -> Option<TextEdit> {
    if line >= text.len_lines() {
        return None;
    }
    let line_text = text.line(line).to_string();
    let content = line_text.trim_end_matches(['\n', '\r']);
    let current_indent = &content[..content.len() - content.trim_start_matches([' ', '\t']).len()];

    let indent_level = parser::make_indent(tree, &text.to_string(), line);
    let indent = if options.insert_spaces {
        " ".repeat(indent_level * options.tab_size as usize)
    } else {
        "\t".repeat(indent_level)
    };

    if current_indent == indent {
        return None;
    }

    Some(TextEdit {
        range: Range {
            start: Position::new(line as u32, 0),
            end: Position::new(line as u32, current_indent.len() as u32)
        },
        new_text: indent
    })
}

#[derive(Clone)]
pub struct Backend {
    client: Client,
    document_state: Arc<RwLock<HashMap<Url, CurrentDocument>>>,
    opcodes: Arc<RwLock<HashMap<String, String>>>,
    json_reference_completion_list: Arc<RwLock<assets::CsoundJsonData>>,
    manual_temp_path: Arc<RwLock<PathBuf>>,
    plugins_opcodes: Arc<RwLock<HashMap<String, resolve_plugins::CsoundPlugin>>>,
    scoregens: Arc<RwLock<HashMap<String, String>>>,
    queries: Arc<RwLock<parser::Queries>>,
    // manual and plugins are loaded in the background after `initialized`
    resources_ready: Arc<AtomicBool>,
    settings: Arc<RwLock<CsoundSettings>>,
    // types registered by the plugins, from `csound --list-structs`
    plugin_types: Arc<RwLock<resolve_plugins::ListedStructs>>,
    // input and output types of every opcode Csound lists (or the cached / bundled list), for the signature help
    listed_opcodes: Arc<RwLock<resolve_plugins::ListedOpcodes>>,
    // opcode -> signatures written in the manual and plugin pages
    page_signatures: Arc<RwLock<HashMap<String, Vec<signature_help::Sig>>>>,
    // executable, plugin arguments and their file stamps at the last listing,
    // so that Csound runs again only when one of them changes
    listed_with: Arc<RwLock<Option<ListingKey>>>,
    listing_lock: Arc<tokio::sync::Mutex<()>>,
    // the installed Cabbage (None: not installed) and the files it was found with
    cabbage: Arc<RwLock<Option<resolve_cabbage::CabbageInstall>>>,
    cabbage_found_with: Arc<RwLock<Option<CabbageKey>>>,
    // plugin folder of the user (None: the scan failed, so no "not installed" warning)
    installed_plugins: Arc<RwLock<Option<HashMap<String, resolve_plugins::InstalledPlugin>>>>,
    // plugin names in the other folders Csound searches (OPCODE*DIR*, the Csound installation)
    csound_dir_plugins: Arc<RwLock<HashSet<String>>>
}

#[derive(Clone, PartialEq)]
struct CabbageKey {
    binary_dir: Option<PathBuf>,
    stamps: Vec<(PathBuf, Option<std::time::SystemTime>)>
}

impl CabbageKey {
    fn new(binary_dir: Option<&Path>) -> Self {
        Self { binary_dir: binary_dir.map(Path::to_path_buf), stamps: resolve_cabbage::cabbage_stamps(binary_dir) }
    }
}

#[derive(Clone, PartialEq)]
struct ListingKey {
    executable: String,
    plugin_args: Vec<String>,
    stamps: resolve_plugins::ListingStamps
}

impl ListingKey {
    fn new(executable: &str, plugin_args: &[String]) -> Self {
        Self {
            executable: executable.to_string(),
            plugin_args: plugin_args.to_vec(),
            stamps: resolve_plugins::listing_stamps(executable, plugin_args)
        }
    }
}

// How the user runs Csound: from `initializationOptions` and `workspace/didChangeConfiguration`,
// both shaped as `{ "csound": { "executable": "csound", "playArgs": ["-odac", "--opcode-lib=..."] },
// "cabbage": { "pathToCabbageBinary": "..." } }`.
#[derive(Debug, Clone, PartialEq)]
pub struct CsoundSettings {
    pub executable: String,
    pub plugin_args: Vec<String>,
    // --env:INCDIR arguments of playArgs
    pub incdir_flags: Vec<String>,
    // folder of a custom CabbageApp build (vscabbage `cabbage.pathToCabbageBinary`)
    pub cabbage_binary_dir: Option<PathBuf>
}

impl Default for CsoundSettings {
    fn default() -> Self {
        Self { executable: "csound".to_string(), plugin_args: Vec::new(), incdir_flags: Vec::new(), cabbage_binary_dir: None }
    }
}

impl CsoundSettings {
    pub fn from_json(value: Option<&Value>) -> Self {
        let mut settings = Self::default();
        settings.cabbage_binary_dir = resolve_cabbage::binary_dir_from_json(value);
        let Some(csound) = value.and_then(|v| v.get("csound")) else { return settings };

        if let Some(executable) = csound.get("executable").and_then(Value::as_str).map(str::trim).filter(|e| !e.is_empty()) {
            settings.executable = executable.to_string();
        }
        if let Some(args) = csound.get("playArgs").and_then(Value::as_array) {
            let args: Vec<String> = args.iter().filter_map(Value::as_str).map(str::to_string).collect();
            settings.plugin_args = resolve_plugins::plugin_args_from_cli(&args);
            settings.incdir_flags = args.into_iter().filter(|arg| arg.starts_with(resolve_udos::INCDIR_FLAG)).collect();
        }
        settings
    }
}

impl Backend {
    pub fn new(client: Client) -> Self {
        let queries = parser::load_queries();
        Self {
            client,
            document_state: Arc::new(RwLock::new(HashMap::new())),
            opcodes: Arc::new(RwLock::new(HashMap::new())),
            json_reference_completion_list: Arc::new(RwLock::new(assets::CsoundJsonData::default())),
            manual_temp_path: Arc::new(RwLock::new(PathBuf::new())),
            plugins_opcodes: Arc::new(RwLock::new(HashMap::new())),
            scoregens: Arc::new(RwLock::new(HashMap::new())),
            queries: Arc::new(RwLock::new(queries)),
            resources_ready: Arc::new(AtomicBool::new(false)),
            settings: Arc::new(RwLock::new(CsoundSettings::default())),
            plugin_types: Arc::new(RwLock::new(HashMap::new())),
            listed_opcodes: Arc::new(RwLock::new(HashMap::new())),
            page_signatures: Arc::new(RwLock::new(HashMap::new())),
            listed_with: Arc::new(RwLock::new(None)),
            listing_lock: Arc::new(tokio::sync::Mutex::new(())),
            cabbage: Arc::new(RwLock::new(None)),
            cabbage_found_with: Arc::new(RwLock::new(None)),
            installed_plugins: Arc::new(RwLock::new(None)),
            csound_dir_plugins: Arc::new(RwLock::new(HashSet::new()))
        }
    }
}

impl Backend {
    // Loads manual, opcode references and plugins into local maps, then swaps them in:
    // requests are never blocked by the downloads.
    async fn load_resources(&self) {
        let mut opcodes = HashMap::new();
        let mut scoregens = HashMap::new();
        let mut manual_path = PathBuf::new();
        let mut cs_references = assets::CsoundJsonData::default();
        let mut plugins_opcodes = HashMap::new();

        let mut global_temp = std::env::temp_dir();
        global_temp.push(GLOBAL_TEMP_DIR);

        // Manual
        if let Err(e) = assets::load_manual_resources(&mut global_temp, &mut opcodes, &mut scoregens, &mut manual_path).await {
            self.client.log_message(
                MessageType::WARNING,
                format!("[WARNING] Csound manual unavailable: {}", e)
            ).await;
        }

        if let Err(e) = assets::read_csound_json_data(&mut cs_references,  &manual_path).await {
            self.client.log_message(
                MessageType::WARNING,
                format!("[WARNING] Csound opcodes references unavailable: {}", e)
            ).await;
        }

        // Plugins
        let csound_dir_plugins = tokio::task::spawn_blocking(resolve_plugins::plugin_names_in_csound_dirs).await.unwrap_or_default();
        *self.csound_dir_plugins.write().await = csound_dir_plugins;
        match resolve_plugins::find_installed_plugins().await {
            Ok(plugs) => {
                *self.installed_plugins.write().await = Some(plugs.clone());
                let p_installed = plugs.iter().map(|(ln, _)| ln).cloned().collect::<Vec<String>>().join(", ");
                self.client.log_message(MessageType::INFO, format!("[INFO] Installed plugins: {}", p_installed)).await;
                if !plugs.is_empty() {
                    if let Err(e) = resolve_plugins::load_plugins_resources(&mut global_temp, &plugs, &mut plugins_opcodes).await {
                        self.client.log_message(MessageType::WARNING, format!("[WARNING] Impossible to load plugins: {}", e)).await;
                    } else {
                        let keys = &plugins_opcodes.keys().cloned().collect::<Vec<String>>().join(", ");
                        self.client.log_message(MessageType::INFO, format!("[INFO] Loaded plugins: {}", keys)).await;
                        // add plugins in cs_references for completion
                        if let Err(e) = resolve_plugins::add_plugins_to_cs_references(&plugins_opcodes, &mut cs_references).await {
                            self.client.log_message(MessageType::WARNING, format!("[WARNING] Plugins opcodes: {}", e)).await;
                        }
                    };
                }
            },
            Err(e) => {
                self.client.log_message(MessageType::INFO, format!("[WARNING] Installed plugins: {}", e)).await;
            }
        };

        // Independent from Risset: also covers plugins missing from its index, or an offline start.
        let settings = self.settings.read().await.clone();
        match self.list_csound(&settings, &settings.plugin_args).await {
            Some(listing) => {
                let listed = listing.opcodes;
                *self.plugin_types.write().await = listing.structs;
                *self.listed_with.write().await = Some(ListingKey::new(&settings.executable, &settings.plugin_args));

                match resolve_plugins::load_csound_plugins_repo_resources(&global_temp, &listed, &mut plugins_opcodes).await {
                    Ok(added) => {
                        self.client.log_message(MessageType::INFO, format!("[INFO] Opcodes from csound/plugins: {}", added)).await;
                        if let Err(e) = resolve_plugins::add_plugins_to_cs_references(&plugins_opcodes, &mut cs_references).await {
                            self.client.log_message(MessageType::WARNING, format!("[WARNING] Plugins opcodes: {}", e)).await;
                        }
                    },
                    Err(e) => {
                        self.client.log_message(MessageType::WARNING, format!("[WARNING] Impossible to read csound/plugins: {}", e)).await;
                    }
                }

                // last, so that manual and plugin entries keep their documentation
                resolve_plugins::add_listed_opcodes_to_cs_references(&listed, resolve_plugins::INSTALLED_CSOUND, &mut cs_references);
                *self.listed_opcodes.write().await = listed;
            },
            None => {
                // opcodes without a manual page (printfi, eventi, ...) must not look unknown:
                // the last listing of the installed Csound, else the list bundled with the server
                let (source, listed) = match resolve_plugins::load_listing_cache(&listing_cache_dir()) {
                    Some(cached) => cached,
                    None => resolve_plugins::bundled_opcodes()
                };
                self.client.log_message(MessageType::INFO,
                    format!("[INFO] Using the opcode list of {}: {} opcodes", source, listed.len())
                ).await;
                resolve_plugins::add_listed_opcodes_to_cs_references(&listed, &source, &mut cs_references);
                *self.listed_opcodes.write().await = listed;
            }
        };

        // Cabbage, last: its manifest only adds the opcodes the manual does not document
        let cabbage = self.find_cabbage(&settings).await;
        if let Some(manifest) = cabbage.as_ref().and_then(|c| c.manifest.as_ref().map(|m| (c.label(), m))) {
            resolve_plugins::add_listed_opcodes_to_cs_references(&manifest.1.opcodes, &manifest.0, &mut cs_references);
        }
        *self.cabbage.write().await = cabbage;

        // manual pages first: a plugin page never replaces them
        let pages = opcodes.iter().chain(plugins_opcodes.iter().map(|(name, plugin)| (name, &plugin.documentation)));
        *self.page_signatures.write().await = signature_help::signature_index(pages.map(|(n, p)| (n.as_str(), p.as_str())));

        *self.opcodes.write().await = opcodes;
        *self.manual_temp_path.write().await = manual_path;
        *self.json_reference_completion_list.write().await = cs_references;
        *self.plugins_opcodes.write().await = plugins_opcodes;
        *self.scoregens.write().await = scoregens;
        self.resources_ready.store(true, Ordering::SeqCst);
    }

    async fn analyze_open_documents(&self) {
        let uris: Vec<Url> = self.document_state.read().await.keys().cloned().collect();
        for uri in uris {
            self.analyze_document(uri).await;
        }
    }

    // Lists opcodes and plugin types; a wrong plugin path makes Csound fail, so it then lists without them.
    async fn list_csound(&self, settings: &CsoundSettings, plugin_args: &[String]) -> Option<resolve_plugins::CsoundListing> {
        let mut result = resolve_plugins::list_csound(&settings.executable, plugin_args).await;
        if let Err(ref e) = result {
            if !plugin_args.is_empty() {
                self.client.log_message(MessageType::WARNING,
                    format!("[WARNING] Csound could not load the plugins in {:?} ({}): listing without them", plugin_args, e)
                ).await;
                result = resolve_plugins::list_csound(&settings.executable, &[]).await;
            }
        }

        match result {
            Ok(listing) => {
                if let Err(e) = resolve_plugins::save_listing_cache(&listing_cache_dir(), &listing.opcodes) {
                    self.client.log_message(MessageType::WARNING, format!("[WARNING] Opcode list not cached: {}", e)).await;
                }
                self.client.log_message(MessageType::INFO, format!(
                    "[INFO] Listed by Csound: {} opcodes, {} plugin types{}",
                    listing.opcodes.len(),
                    listing.structs.len(),
                    if plugin_args.is_empty() { String::new() } else { format!(" (with {:?})", plugin_args) }
                )).await;
                Some(listing)
            },
            Err(e) => {
                self.client.log_message(MessageType::WARNING, format!("[WARNING] Opcodes listed by Csound: {}", e)).await;
                None
            }
        }
    }

    // Plugin flags from the settings and from the <CsOptions> of every open document.
    async fn wanted_plugin_args(&self) -> Vec<String> {
        let mut args = self.settings.read().await.plugin_args.clone();
        for doc in self.document_state.read().await.values() {
            args.extend(doc.plugin_args.iter().cloned());
        }
        args.sort();
        args.dedup();
        args
    }

    // Asks Csound again when the plugin flags change, so that their opcodes and types are known.
    async fn refresh_csound_listing(&self) {
        if !self.resources_ready.load(Ordering::SeqCst) { return; } // the first listing is still running

        let _guard = self.listing_lock.lock().await;
        let wanted = self.wanted_plugin_args().await;
        let settings = self.settings.read().await.clone();
        let key = ListingKey::new(&settings.executable, &wanted);
        if self.listed_with.read().await.as_ref() == Some(&key) { return; }

        // recorded even if it fails, so that a wrong path is retried only once a file it names changes
        *self.listed_with.write().await = Some(key);
        let Some(listing) = self.list_csound(&settings, &wanted).await else { return; };

        {
            let mut references = self.json_reference_completion_list.write().await;
            resolve_plugins::add_listed_opcodes_to_cs_references(&listing.opcodes, resolve_plugins::INSTALLED_CSOUND, &mut references);
        }
        *self.listed_opcodes.write().await = listing.opcodes;
        *self.plugin_types.write().await = listing.structs;
        self.analyze_open_documents().await;
    }

    fn spawn_listing_refresh(&self) {
        let backend = self.clone();
        tokio::spawn(async move {
            backend.refresh_cabbage().await;
            backend.refresh_csound_listing().await;
        });
    }

    // Looks for CabbageApp and its opcodes.json (rorywalsh/cabbage#181) and logs what it found.
    async fn find_cabbage(&self, settings: &CsoundSettings) -> Option<resolve_cabbage::CabbageInstall> {
        let binary_dir = settings.cabbage_binary_dir.clone();
        *self.cabbage_found_with.write().await = Some(CabbageKey::new(binary_dir.as_deref()));

        let found = tokio::task::spawn_blocking(move || resolve_cabbage::find_cabbage(binary_dir.as_deref())).await;
        match found {
            Ok(Ok(install)) => {
                let what = match &install.manifest {
                    Some(m) => format!("{} opcodes, {} types", m.opcodes.len(), m.structs.len()),
                    None => format!("no {}, opcodes from the manual", resolve_cabbage::CABBAGE_MANIFEST)
                };
                let what = match install.build_info() {
                    Some(info) => format!("{}; {}", what, info),
                    None => what
                };
                self.client.log_message(MessageType::INFO,
                    format!("[INFO] {} in {} ({})", install.label(), install.binaries_dir.display(), what)
                ).await;
                Some(install)
            },
            Ok(Err(e)) => {
                self.client.log_message(MessageType::INFO, format!("[INFO] Cabbage not installed: {}", e)).await;
                None
            },
            Err(e) => {
                self.client.log_message(MessageType::WARNING, format!("[WARNING] Cabbage lookup failed: {}", e)).await;
                None
            }
        }
    }

    // Cabbage installed, updated or removed while the server runs, or a new custom binary folder.
    async fn refresh_cabbage(&self) {
        if !self.resources_ready.load(Ordering::SeqCst) { return; }

        let settings = self.settings.read().await.clone();
        let key = CabbageKey::new(settings.cabbage_binary_dir.as_deref());
        if self.cabbage_found_with.read().await.as_ref() == Some(&key) { return; }

        let cabbage = self.find_cabbage(&settings).await;
        if let Some(c) = cabbage.as_ref() {
            if let Some(m) = c.manifest.as_ref() {
                let mut references = self.json_reference_completion_list.write().await;
                resolve_plugins::add_listed_opcodes_to_cs_references(&m.opcodes, &c.label(), &mut references);
            }
        }
        *self.cabbage.write().await = cabbage;
        self.analyze_open_documents().await;
    }

    // Re-analyses a document after it has been (re)parsed and publishes its diagnostics.
    async fn analyze_document(&self, uri: Url) {
        // read before the document lock: other tasks take these locks first and then the documents one
        let (settings_plugin_args, settings_incdir_flags) = {
            let settings = self.settings.read().await;
            (settings.plugin_args.clone(), settings.incdir_flags.clone())
        };
        let installed_plugin_names: Option<HashSet<String>> = match self.installed_plugins.read().await.as_ref() {
            Some(installed) => {
                let mut names: HashSet<String> = installed.keys().map(|k| code_action::plugin_name_from_lib(k)).collect();
                names.extend(self.csound_dir_plugins.read().await.iter().cloned());
                Some(names)
            },
            None => None
        };

        let mut d = self.document_state.write().await;
        let opcodes = self.opcodes.read().await;
        let plugins = self.plugins_opcodes.read().await;
        let jr = self.json_reference_completion_list.read().await;
        let plugin_types = self.plugin_types.read().await;
        let cabbage = self.cabbage.read().await;

        // without the manual every opcode and flag would look unknown
        let resources_ready = self.resources_ready.load(Ordering::SeqCst);

        let mut diagnostics = Vec::new();
        let mut cached_diag: HashSet<(u32, u32, u32, u32, String)> = HashSet::new();
        if let Some(doc) = d.get_mut(&uri) {
            let text = doc.text.to_string();
            let nodes_to_diagnostics = parser::iterate_tree_with_types(&doc.tree, &text, &uri, &known_types(&jr, &plugin_types, cabbage.as_ref()));
            doc.cached_typed_vars = nodes_to_diagnostics.typed_vars;
            doc.user_definitions = nodes_to_diagnostics.user_definitions;
            let doc_dir = nodes_to_diagnostics.doc_dir;
            doc.plugin_args = resolve_plugins::plugin_args_from_options(&nodes_to_diagnostics.plugin_flags, doc_dir.as_deref());

            for (flag, flag_node) in nodes_to_diagnostics.flags.iter().filter(|_| resources_ready) {
                if let Some(ref flags) = jr.oflag_data {
                    let mut found = false;
                    'outer: for values in flags.values() {
                        let prex: Vec<&str> = values.prefix.split(',').collect();
                        for p in prex.iter() {
                            // "--env:NAME=VAL", "--devices[=in|out]", "-H#": keep only the flag name
                            let p = p.split(|c: char| matches!(c, '=' | ':' | '[' | '#') || c.is_whitespace())
                                .next()
                                .unwrap_or("")
                                .trim();

                            if p == *flag {
                                found = true;
                                break 'outer;
                            }
                        }
                    }

                    if !found {
                        let diag = utils::diagnostic_helper(
                            &flag_node, DiagnosticSeverity::ERROR, format!("Unknown flag type: <{}>", &flag), None
                        );
                        if !parser::is_diagnostic_cached(&diag, &mut cached_diag) {
                            diagnostics.push(diag);
                        }
                    }
                }
            }

            let includes = &nodes_to_diagnostics.included_udo_files;
            let include_dirs = if includes.is_empty() {
                Vec::new()
            } else {
                resolve_udos::include_dirs(&settings_incdir_flags, &nodes_to_diagnostics.incdir_flags, doc_dir.as_deref())
            };
            let parsers = doc.internal_parsers.get_mut().unwrap_or_else(|e| e.into_inner());
            let errors = resolve_udos::refresh_included_files(
                &mut doc.cached_included_udo_files, includes, doc_dir.as_deref(), &include_dirs, &mut parsers.csound_parser
            );
            for e in errors {
                self.client.log_message(MessageType::WARNING, format!("[WARNING]: {}", e)).await
            }

            for var in &doc.user_definitions.unused_vars {
                if let Some(finded_node) = doc.tree.root_node()
                    .descendant_for_byte_range(var.node_location, var.node_location) {
                    let parent_finded_kind = finded_node
                        .parent()
                        .map(|p| p.kind())
                        .unwrap_or("");

                    #[cfg(debug_assertions)]
                    {
                        self.client.log_message(MessageType::INFO,
                            format!("UNUSED DEBUG: Kind='{}', parent={}, Text='{}', calls={}, scope={:?}",
                            finded_node.kind(),
                            parent_finded_kind,
                            var.var_name,
                            var.var_calls,
                            var.var_scope,
                        )).await;
                    }

                    let diag = utils::diagnostic_helper(
                        &finded_node, DiagnosticSeverity::HINT, utils::unused_message_from_kind(parent_finded_kind), Some(vec![DiagnosticTag::UNNECESSARY])
                    );

                    if !parser::is_diagnostic_cached(&diag, &mut cached_diag) { diagnostics.push(diag); }
                }
            }

            for var in &doc.user_definitions.undefined_vars {
                if let Some(finded_node) = doc.tree.root_node()
                    .descendant_for_byte_range(var.node_location, var.node_location) {
                    let parent_finded_kind = finded_node
                        .parent()
                        .map(|p| p.kind())
                        .unwrap_or("");

                    #[cfg(debug_assertions)]
                    {
                        self.client.log_message(MessageType::INFO,
                            format!("UNDEFINED DEBUG: Kind='{}', parent={}, Text='{}', calls={}, scope={:?}",
                            finded_node.kind(),
                            parent_finded_kind,
                            var.var_name,
                            var.var_calls,
                            var.var_scope
                        )).await;
                    }

                    for node_range in &var.references {
                        let is_macro = parent_finded_kind == "macro_usage";
                        let pflag = doc.cached_included_udo_files
                            .values()
                            .any(|v| if is_macro { &v.macro_list } else { &v.global_list }.contains(&var.var_name));

                        if !pflag {
                            let diag = Diagnostic {
                                range: *node_range,
                                severity: Some(DiagnosticSeverity::ERROR),
                                source: Some("csound-lsp".into()),
                                message: utils::undefined_message_from_kind(&parent_finded_kind),
                                ..Default::default()
                            };
                            if !parser::is_diagnostic_cached(&diag, &mut cached_diag) { diagnostics.push(diag); }
                        }
                    }
                }
            }
            // check arg types in xin and xout
            for udo in doc.user_definitions.user_defined_opcodes.values() {
                if !udo.is_valid || udo.udo_type == UdoType::Unknown {
                    continue;
                }

                let udo_node = &doc.tree.root_node().descendant_for_point_range(udo.node_position.0, udo.node_position.1);
                if let Some(n) = udo_node {
                    // check inputs
                    match udo.udo_type {
                        UdoType::Legacy => {
                            'xin_outer: for child_index in 0..n.child_count() {
                                let xin_node = n.child(child_index).and_then(|c| if c.kind() == "xin_statement" { Some(c) } else { None });
                                if let Some(xin_node) = xin_node {
                                    let mut arg_count = 0;
                                    for xin_child in xin_node.named_children(&mut xin_node.walk()) {
                                        if matches!(xin_child.kind(), "type_identifier_legacy" | "typed_identifier") {
                                            let vdata = parser::get_variable_data_type(xin_child, &text, &doc.user_definitions.user_defined_types);
                                            if let Some(vd) = vdata {
                                                if arg_count < udo.inputs.len() {
                                                    let source_type = &udo.inputs[arg_count].arg.data_type;
                                                    let source_shape = &udo.inputs[arg_count].arg.data_shape;
                                                    if vd.data_type != *source_type || vd.data_shape != *source_shape {
                                                        let diag = utils::diagnostic_helper(
                                                            &xin_child, DiagnosticSeverity::ERROR, format!("Positional argument type mismatch in udo signature. Should be: {:?} {:?}", source_type, source_shape), None
                                                        );

                                                        if !parser::is_diagnostic_cached(&diag, &mut cached_diag) {
                                                            diagnostics.push(diag);
                                                        }
                                                    }
                                                    if *source_type == VarDataType::Void {
                                                        break
                                                    }
                                                    arg_count += 1;
                                                } else {
                                                    let diag = utils::diagnostic_helper(
                                                        &xin_node, DiagnosticSeverity::ERROR, "Positional argument type mismatch in udo signature: too many arguments".to_string(), None
                                                    );

                                                    if !parser::is_diagnostic_cached(&diag, &mut cached_diag) {
                                                        diagnostics.push(diag);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if arg_count < udo.inputs.len() {
                                        let diag = utils::diagnostic_helper(
                                            &xin_node, DiagnosticSeverity::ERROR, "Positional argument type mismatch in udo signature: missing arguments".to_string(), None
                                        );

                                        if !parser::is_diagnostic_cached(&diag, &mut cached_diag) {
                                            diagnostics.push(diag);
                                        }
                                    }
                                    break 'xin_outer;
                                }
                            }
                        }
                        _ => { }
                    };
                }
                // TODO: check outputs
            }

            for node in nodes_to_diagnostics.opcodes.iter().filter(|_| resources_ready) {
                if let Some(nt) = parser::get_node_name(*node, &text) {
                    let node_type = nt.split_once(":").map(|(prefix, _)| prefix.to_string()).unwrap_or(nt.clone());
                    let is_included_udo = doc.cached_included_udo_files.values().any(|u| u.udo_list.contains(&node_type));

                    let is_in_completion = jr.opcodes_data.as_ref().map(|op| op.contains_key(&node_type)).unwrap_or(false);

                    // Cabbage opcodes run only inside CabbageApp, and only those it registers
                    let is_udo = nodes_to_diagnostics.udo.contains(&node_type) || is_included_udo;
                    if resolve_cabbage::is_cabbage_opcode(&node_type) && !is_udo {
                        let problem = match cabbage.as_ref() {
                            None => Some((DiagnosticSeverity::WARNING, format!("<{}> runs only in Cabbage, which is not installed", node_type))),
                            Some(c) if !c.has_opcode(&node_type) => Some((DiagnosticSeverity::ERROR, format!("Unknown opcode: <{}> is not available in {}", node_type, c.label()))),
                            Some(_) => None
                        };
                        if let Some((severity, message)) = problem {
                            let diag = utils::diagnostic_helper(&node, severity, message, None);
                            if !parser::is_diagnostic_cached(&diag, &mut cached_diag) { diagnostics.push(diag); }
                        }
                        continue;
                    }

                    if {
                        !nodes_to_diagnostics.udo.contains(&node_type) &&
                        !nodes_to_diagnostics.udt.contains(&node_type) &&
                        !plugins.contains_key(&node_type)              &&
                        !is_in_completion                              &&
                        !is_included_udo
                    } {
                        match opcodes.get(&node_type) {
                            Some(_) => { },
                            None => {
                                let diag = utils::diagnostic_helper(
                                    &node, DiagnosticSeverity::ERROR, format!("Unknown opcode: <{}>", node_type), None // also check if arg are corrects
                                );

                                if !parser::is_diagnostic_cached(&diag, &mut cached_diag) {
                                    diagnostics.push(diag);
                                }
                            }
                        }
                    }
                }
            }

            // opcodes of installed plugins that the <CsMeta> block of the .csd does not declare
            let mut undeclared: HashMap<String, bool> = HashMap::new();
            for node in nodes_to_diagnostics.opcodes.iter().filter(|_| resources_ready) {
                let Some(opcode) = parser::get_node_name(*node, &text).map(|n| n.split(':').next().unwrap_or("").to_string()) else { continue };
                if nodes_to_diagnostics.udo.contains(&opcode) { continue; }
                let Some(plugin) = plugins.get(&opcode) else { continue };

                let name = code_action::plugin_name_from_lib(&plugin.libname);
                let is_undeclared = *undeclared.entry(name.clone())
                    .or_insert_with(|| code_action::declare_plugin(&text, &doc.tree, &name, &name).is_some());
                if is_undeclared {
                    let diag = utils::diagnostic_helper(node, DiagnosticSeverity::INFORMATION, code_action::undeclared_plugin_message(&name), None);
                    if !parser::is_diagnostic_cached(&diag, &mut cached_diag) { diagnostics.push(diag); }
                }
            }

            // For the time being, it is not possible to trace back to a new type.
            // for node in nodes_to_diagnostics.types {
            //     let type_identifier = parser::get_node_name(node, &text).unwrap_or_default();
            //     let is_type_included = doc.cached_included_udo_files.values().any(|t| t.type_list.contains(&type_identifier));

            //     if !parser::is_valid_type(&type_identifier) && !nodes_to_diagnostics.udt.contains(&type_identifier) && !is_type_included {
            //         let diag = utils::diagnostic_helper(
            //             &node, DiagnosticSeverity::ERROR, format!("Unknown type identifier: <{}>", type_identifier), None
            //         );

            //         if !parser::is_diagnostic_cached(&diag, &mut cached_diag) { diagnostics.push(diag); }
            //     }
            // }

            // plugins declared in CsMeta that Csound cannot load
            if let Some(mut available) = installed_plugin_names {
                // plugins Csound loads (Risset index, csound/plugins checked against the listing)
                available.extend(plugins.values().map(|p| code_action::plugin_name_from_lib(&p.libname)));
                available.extend(resolve_plugins::plugin_names_from_args(&settings_plugin_args));
                available.extend(resolve_plugins::plugin_names_from_args(&doc.plugin_args));
                for p in resolve_plugins::not_installed(&nodes_to_diagnostics.csmeta_plugins, &available) {
                    let diag = Diagnostic {
                        range: parser::get_byte_span_range(&text, &p.span),
                        severity: Some(DiagnosticSeverity::WARNING),
                        source: Some("csound-lsp".into()),
                        message: format!("Plugin \"{}\" is not installed", p.name),
                        ..Default::default()
                    };
                    if !parser::is_diagnostic_cached(&diag, &mut cached_diag) { diagnostics.push(diag); }
                }
            }

            for err in nodes_to_diagnostics.csmeta_errors.iter() {
                let diag = Diagnostic {
                    range: parser::get_byte_span_range(&text, &err.span),
                    severity: Some(DiagnosticSeverity::ERROR),
                    source: Some("csound-lsp".into()),
                    message: err.message.clone(),
                    ..Default::default()
                };

                if !parser::is_diagnostic_cached(&diag, &mut cached_diag) { diagnostics.push(diag); }
            }

            for node in nodes_to_diagnostics.generic_errors.iter() {
                let node_name = parser::get_node_name(node.node, &text).unwrap_or_default();
                let mut expand_error = false;
                let message = match node.error_type {
                    parser::GErrors::Syntax => {
                        format!("Syntax error: <{}>", node_name)
                    },
                    parser::GErrors::ExplicitType => {
                        format!("Unknown type identifier: <{}>", node_name)
                    },
                    parser::GErrors::ScoreStatement => {
                        "Unknown score statement syntax or missing mandatory p-fields".to_string()
                    },
                    parser::GErrors::MissingPfield => {
                        "Missing mandatory p-fields (p1, p2, p3)".to_string()
                    }
                    parser::GErrors::ControlLoopSyntaxError => {
                        expand_error = true;
                        "Unclosed control block".to_string()
                    },
                    parser::GErrors::InstrBlockSyntaxError => {
                        expand_error = true;
                        "Unclosed instr block".to_string()
                    },
                    parser::GErrors::UdoBlockSyntaxError => {
                        expand_error = true;
                        "Unclosed udo block".to_string()
                    },
                    parser::GErrors::CabbageBlockError=> {
                        expand_error = true;
                        "It is not possible to have a Cabbage and a Cabbage ARA block in the same .csd file".to_string()
                    },
                    parser::GErrors::UdoInputParamsError => {
                        format!("Invalid udo input types: <{}>", node_name)
                    },
                    parser::GErrors::UdoOutputsParamsError => {
                        format!("Invalid udo output types: <{}>", node_name)
                    },
                    parser::GErrors::Missing => {
                        let kind = node.node.kind();
                        if node.node.is_named() { format!("Missing {}", kind) } else { format!("Missing \"{}\"", kind) }
                    }
                };

                let diag = Diagnostic {
                    range: parser::get_node_range(&node.node, expand_error.then_some(&text)),
                    severity: Some(DiagnosticSeverity::ERROR),
                    source: Some("csound-lsp".into()),
                    message: message,
                    ..Default::default()
                };

                if !parser::is_diagnostic_cached(&diag, &mut cached_diag) { diagnostics.push(diag); }
            }

            for diag in diagnostics.iter_mut() {
                diag.range = utils::range_to_utf16(&doc.text, diag.range);
            }
        }
        self.client.publish_diagnostics(uri, diagnostics, None).await;
    }
}

#[tower_lsp::async_trait]
impl LanguageServer for Backend {
    async fn initialize(&self, params: InitializeParams) -> Result<InitializeResult> {
        *self.settings.write().await = CsoundSettings::from_json(params.initialization_options.as_ref());

        Ok(InitializeResult {
            capabilities: ServerCapabilities {
                hover_provider: Some(HoverProviderCapability::Simple(true)),
                text_document_sync: Some(TextDocumentSyncCapability::Options(TextDocumentSyncOptions {
                    open_close: Some(true),
                    change: Some(TextDocumentSyncKind::INCREMENTAL),
                    // <CsOptions> plugin flags are read again on save, not while typing a path
                    save: Some(TextDocumentSyncSaveOptions::Supported(true)),
                    ..Default::default()
                })),
                completion_provider: Some(CompletionOptions {
                    resolve_provider: Some(false),
                    trigger_characters: Some(vec![
                        ".".to_string(),
                        ":".to_string(),
                        "$".to_string(),
                        "-".to_string()
                    ]),
                    work_done_progress_options: Default::default(),
                    all_commit_characters: None,
                    ..Default::default()
                }),
                signature_help_provider: Some(SignatureHelpOptions {
                    // space: the classic form `aout oscili kamp, kcps` has no parentheses
                    trigger_characters: Some(vec!["(".to_string(), ",".to_string(), " ".to_string()]),
                    retrigger_characters: Some(vec![",".to_string()]),
                    work_done_progress_options: Default::default()
                }),
                semantic_tokens_provider: Some(SemanticTokensServerCapabilities::SemanticTokensOptions(
                    SemanticTokensOptions {
                        legend: parser::get_token_lengend(),
                        full: Some(SemanticTokensFullOptions::Bool(true)),
                        ..Default::default()
                    }
                )),
                execute_command_provider: Some(ExecuteCommandOptions {
                    commands: vec![
                        "csound-lsp.run_file".into(),
                        "csound-lsp.to_audio_file".into(),
                        "csound-lsp.open_manual".into()
                    ],
                    ..Default::default()
                }),
                code_lens_provider: Some(CodeLensOptions {
                    resolve_provider: Some(false)
                }),
                code_action_provider: Some(CodeActionProviderCapability::Options(CodeActionOptions {
                    code_action_kinds: Some(vec![CodeActionKind::QUICKFIX]),
                    ..Default::default()
                })),
                document_on_type_formatting_provider: Some(DocumentOnTypeFormattingOptions {
                    first_trigger_character: "}".to_string(),
                    more_trigger_character: Some(vec![
                        "n".to_string(),
                        "p".to_string(),
                        "i".to_string(),
                        "d".to_string(),
                        "\n".to_string()
                    ])
                }),
                ..Default::default()
            },
            ..Default::default()
        })
    }

    async fn initialized(&self, _: InitializedParams) {
        self.client
            .log_message(MessageType::INFO, "[INFO] Csound LSP initialized!")
            .await;

        let backend = self.clone();
        tokio::spawn(async move {
            backend.load_resources().await;
            backend.client.log_message(MessageType::INFO, "[INFO] Csound resources loaded").await;
            backend.analyze_open_documents().await;
            // documents opened meanwhile may load plugins in their <CsOptions>
            backend.refresh_csound_listing().await;
        });
    }

    async fn shutdown(&self) -> Result<()> {
        Ok(())
    }

    async fn did_open(&self, params: DidOpenTextDocumentParams) {
        let uri = params.text_document.uri;
        let doc = CurrentDocument::new(&params.text_document.text);
        self.document_state.write().await.insert(uri.clone(), doc);
        self.analyze_document(uri).await;
        self.spawn_listing_refresh();
    }

    async fn did_save(&self, _: DidSaveTextDocumentParams) {
        self.spawn_listing_refresh();
    }

    async fn did_change_configuration(&self, params: DidChangeConfigurationParams) {
        let settings = CsoundSettings::from_json(Some(&params.settings));
        let incdir_changed;
        let changed = {
            let mut current = self.settings.write().await;
            let changed = *current != settings;
            incdir_changed = current.incdir_flags != settings.incdir_flags;
            *current = settings;
            changed
        };
        if incdir_changed { self.analyze_open_documents().await; }
        if changed {
            self.spawn_listing_refresh();
        }
    }

    async fn did_close(&self, params: DidCloseTextDocumentParams) {
        let uri = params.text_document.uri;
        self.document_state.write().await.remove(&uri);
        self.client.publish_diagnostics(uri, Vec::new(), None).await;
    }

    async fn did_change(&self, params: DidChangeTextDocumentParams) {
        let uri = params.text_document.uri;
        {
            let mut d = self.document_state.write().await;
            if let Some(doc) = d.get_mut(&uri) {
                get_incremental_parsing(doc, &params.content_changes); // incremental parsing
            }
        }
        self.analyze_document(uri).await;
    }


    async fn hover(&self, params: HoverParams) -> Result<Option<Hover>> {
        let uri = params.text_document_position_params.text_document.uri.clone();
        let pos = params.text_document_position_params.position;

        let dc = self.document_state.read().await;
        if let Some(doc) = dc.get(&uri) {
            if let Some(node) = parser::find_node_at_point(&doc.tree, utils::lsp_position_to_point(&doc.text, &pos)) {
                let node_kind = node.kind();
                let node_type = parser::get_node_name(node, &doc.text.to_string()).unwrap_or("".to_string()); // opcode key
                let opcodes = self.opcodes.read().await;
                let plugins = self.plugins_opcodes.read().await;
                let scoregens = self.scoregens.read().await;

                #[cfg(debug_assertions)]
                {
                    let sib = node.prev_named_sibling().map(|p| p.kind()).unwrap_or("None");
                    self.client.log_message(MessageType::INFO,
                        format!("HOVER DEBUG: Kind='{}', Text='{}', Parent='{}', scope={:?}, sib={}",
                        node_kind,
                        node_type,
                        node.parent().map(|p| p.kind()).unwrap_or("None"),
                        parser::find_scope(node, &doc.text.to_string(), &doc.user_definitions.user_defined_types),
                        sib
                    )).await;
                }

                // dbg!(node_kind);
                match node_kind {
                    "opcode_name" => {
                        if let Some(ud) = doc.user_definitions.user_defined_opcodes.get(&node_type.to_string()) {
                            let md = format!("## User-Defined Opcode\n```csound\n{}\n```", ud.signature);
                            // self.client.log_message(MessageType::INFO, format!("[INPUTS]: {:?}, [OUTPUTS]: {:?}", ud.inputs, ud.outputs)).await;
                            return Ok(Some(utils::hover_helper(md)))
                        }

                        for (_, udo_file) in doc.cached_included_udo_files.iter() {
                            if let Some(ud) = udo_file.user_defined_opcodes.get(&node_type.to_string()) {
                                let udo_source = udo_file.path.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
                                let md = format!("## User-Defined Opcode (from `{}`)\n```csound\n{}\n```", udo_source, ud.signature);
                                return Ok(Some(utils::hover_helper(md)))
                            }
                        }

                        if let Some(plug) = plugins.get(&node_type) {
                            let pdoc = format!("## Plugin Opcodes (from `{}`)\n{}", plug.libname, plug.documentation);
                            return Ok(Some(utils::hover_helper(pdoc)))
                        }

                        if let Some(reference) = opcodes.get(&node_type) {
                            return Ok(Some(utils::hover_helper(utils::op_with_manual_link(&node_type, reference))));
                        }

                        let cabbage = self.cabbage.read().await;
                        let cabbage_signatures = cabbage.as_ref()
                            .and_then(|c| c.manifest.as_ref().and_then(|m| m.opcodes.get(&node_type)).map(|s| (c.label(), s)));
                        if let Some((label, signatures)) = cabbage_signatures {
                            let description = resolve_plugins::listed_opcode_description(&label, signatures);
                            let md = format!("## Cabbage Opcode\n```\n{}\n```", description);
                            return Ok(Some(utils::hover_helper(md)));
                        } else {
                            self.client.log_message(MessageType::WARNING,
                                format!("Manual not found for opcode <{}>", node_type)
                            ).await;
                        }
                    },
                    "identifier" => {
                        let is_type = node.parent()
                            .map(|p| p.kind() == "typed_identifier" || p.kind() == "type_identifier" || p.kind() == "typed_opcode_name")
                            .unwrap_or(false);

                        if is_type {
                            if let Some(child_type_name) = parser::get_node_name(node, &doc.text.to_string()) {
                                if let Some(sd) = doc.user_definitions.user_defined_types.get(&child_type_name) {
                                    let mut md = format!("## {}\n```csound\n{}\n```", sd.hover_title(), sd.udt_format);
                                    if let Some(documentation) = &sd.documentation {
                                        md.push_str("\n\n");
                                        md.push_str(documentation);
                                    }
                                    return Ok(Some(utils::hover_helper(md)))
                                }

                                for (_, udo_file) in doc.cached_included_udo_files.iter() {
                                    if let Some(sd) = udo_file.user_defined_types.get(&node_type.to_string()) {
                                        let udo_source = udo_file.path.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
                                        let md = format!("## User-Defined Type (from `{}`)\n```csound\n{}\n```", udo_source, sd.udt_format);
                                        return Ok(Some(utils::hover_helper(md)))
                                    }
                                }

                                let splitted_name = node_type.split_once(":").map(|(p, _)| p).unwrap_or(&node_type);
                                if let Some(reference) = opcodes.get(splitted_name) {
                                    return Ok(Some(utils::hover_helper(utils::op_with_manual_link(splitted_name, reference))));
                                }
                            }

                        }
                    },
                    "number" | "string" | "-" => {
                        if let Some(gen_key) = utils::get_gen_key(node, &doc.text.to_string()) {
                            if let Some(gen_doc) = scoregens.get(&gen_key) {
                                return Ok(Some(utils::hover_helper(utils::sg_with_manual_link(&gen_key, &gen_doc))));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(None)
    }

    async fn completion(&self, params: CompletionParams) -> Result<Option<CompletionResponse>> {
        let uri = &params.text_document_position.text_document.uri;
        let pos = params.text_document_position.position;

        let dc = self.document_state.read().await;
        let Some(doc) = dc.get(uri) else { return Ok(None) };
        let jr = self.json_reference_completion_list.read().await;
        let plugins = self.plugins_opcodes.read().await;
        let text = doc.text.to_string();

        let sources = completion::CompletionSources {
            text: &text,
            tree: &doc.tree,
            uri,
            doc_type: &doc.doc_type,
            user_definitions: &doc.user_definitions,
            typed_vars: &doc.cached_typed_vars,
            included_udo_files: &doc.cached_included_udo_files,
            references: &jr,
            plugins: &plugins
        };

        Ok(completion::complete(&sources, &pos, params.context.as_ref()).map(CompletionResponse::Array))
    }

    async fn signature_help(&self, params: SignatureHelpParams) -> Result<Option<SignatureHelp>> {
        let uri = &params.text_document_position_params.text_document.uri;
        let pos = params.text_document_position_params.position;

        let dc = self.document_state.read().await;
        let Some(doc) = dc.get(uri) else { return Ok(None) };
        let text = doc.text.to_string();
        let Some(ctx) = completion::cursor_context(&text, &pos) else { return Ok(None) };
        if completion::region_at(&text, ctx.offset, uri, &doc.doc_type) != completion::Region::Orchestra
            || completion::in_block_comment(&doc.tree, ctx.offset) {
            return Ok(None);
        }

        let jr = self.json_reference_completion_list.read().await;
        let listed = self.listed_opcodes.read().await;
        let udo_of = |name: &str| doc.user_definitions.user_defined_opcodes.get(name)
            .or_else(|| doc.cached_included_udo_files.values().find_map(|f| f.user_defined_opcodes.get(name)));
        let pages = self.page_signatures.read().await;
        let is_opcode = |name: &str| udo_of(name).is_some()
            || jr.opcodes_data.as_ref().is_some_and(|o| o.contains_key(name))
            || listed.contains_key(name)
            || pages.contains_key(name);
        let Some(call) = signature_help::call_at(signature_help::window_before(&text, ctx.offset), &is_opcode) else {
            return Ok(None)
        };
        let name = call.name.as_str();

        if let Some(udo) = udo_of(name) {
            return Ok(signature_help::help(&call, &[signature_help::udo_signature(name, udo)], None));
        }

        // the manual or plugin page, else the types Csound or Cabbage list
        let reference = jr.opcodes_data.as_ref().and_then(|o| o.get(name));
        let description = reference.map(|r| r.description.as_str());
        if let Some(sigs) = pages.get(name) {
            return Ok(signature_help::help(&call, sigs, description));
        }

        let cabbage = self.cabbage.read().await;
        let cabbage_listed = cabbage.as_ref().and_then(|c| c.manifest.as_ref()).and_then(|m| m.opcodes.get(name));
        if let Some(types) = listed.get(name).or(cabbage_listed) {
            return Ok(signature_help::help(&call, &signature_help::typed_signatures(name, types), None));
        }

        let from_prefix = reference.and_then(|r| signature_help::parse_syntax_line(name, &r.prefix));
        Ok(from_prefix.and_then(|sig| signature_help::help(&call, &[sig], description)))
    }

    async fn semantic_tokens_full(&self, params: SemanticTokensParams) -> Result<Option<SemanticTokensResult>> {
        let uri = params.text_document.uri;
        let dc = self.document_state.read().await;
        let queries = self.queries.read().await;
        if let Some(doc) = dc.get(&uri) {
            let text = doc.text.to_string();
            let mut st = parser::get_semantic_tokens(&queries.csound_highlights, &doc.tree, &text, None);
            let inj = {
                let mut parsers = doc.internal_parsers.lock().unwrap_or_else(|e| e.into_inner());
                let parsers = &mut *parsers;
                parser::get_injections(
                    &queries.csound_injection,
                    &doc.tree,
                    &text,
                    &mut parsers.csound_parser,
                    &queries.csound_highlights,
                    &mut parsers.py_parser,
                    &queries.py_highlights,
                    &mut parsers.html_parser,
                    &queries.html_highlights,
                    &mut parsers.json_parser,
                    &queries.json_highlights,
                    &mut parsers.toml_parser,
                    &queries.toml_highlights
                )
            };

            st.extend(inj);
            let stokens = parser::get_delta_pos(&mut st, &doc.text);

            return Ok(Some(SemanticTokensResult::Tokens(SemanticTokens{
                result_id: None, data: stokens
            })))
        }
        Ok(None)
    }

    async fn execute_command(&self, params: ExecuteCommandParams) -> Result<Option<Value>> {
        let cmd = params.command.as_str();
        match cmd {
            "csound-lsp.run_file" | "csound-lsp.to_audio_file" => {
                let mut file_paths:Vec<String> = Vec::new();
                for args in &params.arguments {
                    match args {
                        Value::String(s) => file_paths.push(s.clone()),
                        Value::Array(paths) => {
                            for p in paths {
                                if let Some(path) = p.as_str() {
                                    file_paths.push(path.to_string());
                                }
                            }
                        },
                        _ => { }
                    }
                }

                if cmd == "csound-lsp.run_file" {
                    return Ok(Some(serde_json::json!({
                        "action": "run csound file",
                        "exec": "csound",
                        "args": "-o dac",
                        "path": file_paths
                    })))
                }

                if let Some(file_name) = file_paths.first().and_then(|p| Path::new(p).file_stem()) {
                    return Ok(Some(serde_json::json!({
                        "action": "save as audio file",
                        "exec": "csound",
                        "args": format!("-o {}.wav", file_name.to_string_lossy()),
                        "path": file_paths
                    })))
                } else {
                    return Ok(None)
                }
            },
            "csound-lsp.open_manual" => {
                let p = self.manual_temp_path.read().await;

                return Ok(Some(serde_json::json!({
                    "action": "open html csound manual",
                    "exec": "",
                    "args": "",
                    "path": p.to_string_lossy()
                })))
            }
            _ => { return Ok(None) }
        }
    }

    // On an opcode of an installed plugin: declare the plugin in the <CsMeta> block of the .csd.
    async fn code_action(&self, params: CodeActionParams) -> Result<Option<CodeActionResponse>> {
        let uri = params.text_document.uri;
        let dc = self.document_state.read().await;
        let Some(doc) = dc.get(&uri) else { return Ok(None) };
        let text = doc.text.to_string();

        let point = utils::lsp_position_to_point(&doc.text, &params.range.start);
        let Some(node) = parser::find_node_at_point(&doc.tree, point) else { return Ok(None) };
        let Some(opcode) = code_action::opcode_at(node, &text) else { return Ok(None) };

        // a UDO with the name of a plugin opcode replaces it
        if doc.user_definitions.user_defined_opcodes.contains_key(&opcode) { return Ok(None); }

        let plugins = self.plugins_opcodes.read().await;
        let Some(plugin) = plugins.get(&opcode) else { return Ok(None) };
        let name = code_action::plugin_name_from_lib(&plugin.libname);

        let Some(edit) = code_action::declare_plugin_edit(&text, &doc.text, &doc.tree, &name) else { return Ok(None) };

        // the diagnostic it fixes, so that the editor offers it from the diagnostic too
        let message = code_action::undeclared_plugin_message(&name);
        let fixed: Vec<Diagnostic> = params.context.diagnostics.iter().filter(|d| d.message == message).cloned().collect();

        let action = CodeAction {
            title: format!("Declare plugin \"{}\" in <CsMeta>", name),
            kind: Some(CodeActionKind::QUICKFIX),
            diagnostics: (!fixed.is_empty()).then_some(fixed),
            edit: Some(WorkspaceEdit {
                changes: Some(HashMap::from([(uri, vec![edit])])),
                ..Default::default()
            }),
            is_preferred: Some(true),
            ..Default::default()
        };
        Ok(Some(vec![CodeActionOrCommand::CodeAction(action)]))
    }

    async fn code_lens(&self, _: CodeLensParams) -> Result<Option<Vec<CodeLens>>> {
        let mut lense = Vec::new();

        lense.push(CodeLens {
            range: Range {
                start: Position { line: 0, character: 0 },
                end: Position { line: 0, character: 0 }
            },
            command: Some(Command {
                title: "📓 Csound Manual".into(),
                command: "csound.openManual".into(),
                arguments: None
            }),
            data: None
        });

        lense.push(CodeLens {
            range: Range {
                start: Position { line: 0, character: 0 },
                end: Position { line: 0, character: 0 }
            },
            command: Some(Command {
                title: "▶ Run".into(),
                command: "csound.runFile".to_string(),
                arguments: Some(vec![])
            }),
            data: None
        });

        lense.push(CodeLens {
            range: Range {
                start: Position { line: 0, character: 0 },
                end: Position { line: 0, character: 0 }
            },
            command: Some(Command {
                title: "⏹ Stop".into(),
                command: "csound.stopExecution".to_string(),
                arguments: Some(vec![])
            }),
            data: None
        });

        lense.push(CodeLens {
            range: Range {
                start: Position { line: 0, character: 0 },
                end: Position { line: 0, character: 0 }
            },
            command: Some(Command {
                title: "🔊 To Audio File".into(),
                command: "csound.saveAsAudioFile".to_string(),
                arguments: Some(vec![])
            }),
            data: None
        });

        Ok(Some(lense))
    }

    async fn on_type_formatting(&self, params: DocumentOnTypeFormattingParams) -> Result<Option<Vec<TextEdit>>> {
        let uri = params.text_document_position.text_document.uri;
        let line = params.text_document_position.position.line as usize;

        let dc = self.document_state.read().await;
        let Some(doc) = dc.get(&uri) else { return Ok(None) };
        Ok(indent_edit(&doc.text, &doc.tree, line, &params.options).map(|edit| vec![edit]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(text: &str) -> CurrentDocument {
        CurrentDocument::new(text)
    }

    fn dump(node: tree_sitter::Node, out: &mut String) {
        out.push_str(&format!("{} {:?} {:?}-{:?}\n", node.kind(), node.byte_range(), node.start_position(), node.end_position()));
        for i in 0..node.child_count() {
            dump(node.child(i).unwrap(), out);
        }
    }

    fn change(start: (u32, u32), end: (u32, u32), text: &str) -> TextDocumentContentChangeEvent {
        TextDocumentContentChangeEvent {
            range: Some(Range::new(Position::new(start.0, start.1), Position::new(end.0, end.1))),
            range_length: None,
            text: text.to_string()
        }
    }

    #[test]
    fn incremental_edits_use_utf16_positions() {
        let mut doc = document("; \u{1F3B5} x\ninstr 1\n  kx = 1\nendin\n");
        // after the emoji: UTF-16 column 5 is char 4
        get_incremental_parsing(&mut doc, &vec![
            change((0, 5), (0, 6), "y\u{e8}"),
            change((2, 7), (2, 8), "22")
        ]);
        assert_eq!(doc.text.to_string(), "; \u{1F3B5} y\u{e8}\ninstr 1\n  kx = 22\nendin\n");

        let fresh = parser::parse_doc(&doc.text.to_string(), None);
        let (mut edited, mut expected) = (String::new(), String::new());
        dump(doc.tree.root_node(), &mut edited);
        dump(fresh.tree.root_node(), &mut expected);
        assert_eq!(edited, expected);
    }

    #[test]
    fn positions_past_the_end_of_a_line_are_clamped() {
        let text = Rope::from_str("ab\ncd\n");
        assert_eq!(utils::lsp_position_to_char(&text, &Position::new(0, 99)), 2);
        assert_eq!(utils::lsp_position_to_char(&text, &Position::new(9, 0)), 6);
        let point = utils::lsp_position_to_point(&Rope::from_str("; \u{1F3B5} x"), &Position::new(0, 5));
        assert_eq!(point.column, 7);
    }

    fn options(tab_size: u32, insert_spaces: bool) -> FormattingOptions {
        FormattingOptions { tab_size, insert_spaces, ..Default::default() }
    }

    #[test]
    fn indent_edit_replaces_the_current_indentation() {
        let doc = document("instr 1\nkx = 1\n     \nendin\n");
        let edit = indent_edit(&doc.text, &doc.tree, 1, &options(2, true)).unwrap();
        assert_eq!((edit.range.end.character, edit.new_text.as_str()), (0, "  "));

        let edit = indent_edit(&doc.text, &doc.tree, 1, &options(4, false)).unwrap();
        assert_eq!(edit.new_text, "\t");

        // the line break is not part of the indentation
        let edit = indent_edit(&doc.text, &doc.tree, 2, &options(2, true)).unwrap();
        assert_eq!(edit.range.end.character, 5);
    }

    #[test]
    fn indent_edit_works_on_lines_split_across_rope_chunks() {
        let body = "  kx = 1\n".repeat(400);
        let doc = document(&format!("instr 1\n{}endin\n", body));
        let line = (1..401)
            .find(|l| doc.text.line(*l).as_str().is_none())
            .expect("no line crosses a chunk boundary");

        let edit = indent_edit(&doc.text, &doc.tree, line, &options(4, true)).unwrap();
        assert_eq!((edit.range.end.character, edit.new_text.as_str()), (2, "    "));
    }

    #[test]
    fn settings_keep_the_executable_and_the_plugin_flags() {
        let json = serde_json::json!({ "csound": {
            "executable": "/opt/csound/bin/csound",
            "playArgs": ["-odac", "--opcode-lib=/a/x.dylib", "--env:INCDIR+=/lib"]
        }});
        let settings = CsoundSettings::from_json(Some(&json));
        assert_eq!(settings.executable, "/opt/csound/bin/csound");
        assert_eq!(settings.plugin_args, vec!["--opcode-lib=/a/x.dylib".to_string()]);
        assert_eq!(settings.incdir_flags, vec!["--env:INCDIR+=/lib".to_string()]);

        let defaults = CsoundSettings::from_json(Some(&serde_json::json!({ "isOnWeb": false })));
        assert_eq!(defaults, CsoundSettings::default());
        assert_eq!(CsoundSettings::from_json(None).executable, "csound");
    }
}
