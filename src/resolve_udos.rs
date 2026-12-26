use crate::parser::{ self, UserDefinedMacro, UserDefinedType };
use tree_sitter::Parser;
use tower_lsp::lsp_types::Url;

use std::{
    collections::{HashMap, HashSet},
    hash::{ DefaultHasher, Hash, Hasher },
    path::{ Path, PathBuf },
    time::SystemTime
};


#[derive(Debug, Clone)]
pub struct UdoFile {
    pub path: PathBuf,
    pub content: Option<String>,
    pub content_hash: Option<u64>,
    pub modified: Option<SystemTime>,
    pub user_defined_opcodes: HashMap<String, parser::Udo>,
    pub user_defined_types: HashMap<String, UserDefinedType>,
    pub user_defined_macros: HashMap<String, UserDefinedMacro>,
    pub udo_list: HashSet<String>,
    pub type_list: HashSet<String>,
    pub macro_list: HashSet<String>,
    // global variables it defines
    pub global_list: HashSet<String>,
    // paths of its own #include lines, as written
    pub includes: Vec<String>
}

impl UdoFile {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            content: None,
            content_hash: None,
            modified: None,
            user_defined_opcodes: HashMap::new(),
            user_defined_types: HashMap::new(),
            user_defined_macros: HashMap::new(),
            udo_list: HashSet::new(),
            type_list: HashSet::new(),
            macro_list: HashSet::new(),
            global_list: HashSet::new(),
            includes: Vec::new()
        }
    }

    // Re-reads the file when its modification time changes.
    // Returns true when the content differs from the last read.
    pub fn refresh(&mut self) -> bool {
        let modified = std::fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        if modified.is_some() && modified == self.modified {
            return false;
        }
        self.modified = modified;

        let content = std::fs::read(&self.path).ok();
        let hash = content.as_ref().map(|bytes| {
            let mut hasher = DefaultHasher::new();
            bytes.hash(&mut hasher);
            hasher.finish()
        });
        if hash == self.content_hash {
            return false;
        }

        self.content_hash = hash;
        self.content = content.map(|bytes| String::from_utf8_lossy(&bytes).to_string());
        true
    }

    pub fn iterate_included_udo_file(&mut self, parser: &mut Parser) -> Result<(), String> {
        if let Some(ref text) = self.content {
            let udo_tree = parser.parse(text.as_str(), None)
                .ok_or_else(|| format!("Impossible to parse included file: {:?}", self.path))?;
            let mut user_definitions = parser::UserDefinitions::new();
            let mut udo_list = HashSet::new();
            let mut type_list = HashSet::new();

            let root = udo_tree.root_node().walk();
            let mut to_visit = vec![root.node()];
            let mut macro_list = HashSet::new();
            let mut includes = Vec::new();

            while let Some(node) = to_visit.pop() {
                let nkind = node.kind();
                match nkind {
                    "udo_definition_legacy" | "udo_definition_modern" => {
                        if let Some(node_name) = node.child_by_field_name("name") {
                            if let Some(op_name) = parser::get_node_name(node_name, text) {
                                let node_key = op_name.clone();
                                user_definitions.add_udo(node, &node_key, text);
                                udo_list.insert(node_key);
                            }
                        }
                    },
                    "struct_definition" => {
                        if let Some(node_type) = node.child_by_field_name("struct_name") {
                            if let Some(node_name) = parser::get_node_name(node_type, text) {
                                let node_key = node_name.clone();
                                user_definitions.add_udt(node, &node_key, text);
                                type_list.insert(node_key);
                            };
                        }
                    },
                    "include_directive" => includes.extend(parser::included_path(node, text)),
                    "macro_define" => {
                        if let Some(macro_name) = node.child_by_field_name("macro_name") {
                            if let Some(macro_name_text) = parser::get_node_name(macro_name, text) {
                                if let Some(macro_id) = macro_name.child_by_field_name("id") {
                                    let mid = parser::get_node_name(macro_id, &text).unwrap_or_default();
                                    let mv = node.child_by_field_name("macro_values")
                                        .and_then(|values| parser::get_node_name(values, &text))
                                        .unwrap_or_default();

                                    user_definitions.user_defined_macros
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

                                    macro_list.insert(mid);
                                }
                            }
                        }
                    },
                    _ => { }
                }

                for i in (0..node.child_count()).rev() {
                    if let Some(c) = node.child(i) {
                        to_visit.push(c);
                    }
                }
            }

            self.user_defined_opcodes = user_definitions.user_defined_opcodes.clone();
            self.user_defined_types = user_definitions.user_defined_types.clone();
            self.user_defined_macros = user_definitions.user_defined_macros.clone();
            self.udo_list = udo_list;
            self.type_list = type_list;
            self.macro_list = macro_list;
            self.includes = includes;
            // same rules as an open document
            self.global_list = Url::from_file_path(&self.path)
                .map(|uri| parser::iterate_tree(&udo_tree, text, &uri).user_definitions.global_defined_vars)
                .unwrap_or_default()
                .into_iter()
                .filter(|(_, var)| !var.is_undefined && var.definition_location.is_some())
                .map(|(name, _)| name)
                .collect();
        } else {
            // the file is gone: its definitions are gone too
            self.user_defined_opcodes.clear();
            self.user_defined_types.clear();
            self.user_defined_macros.clear();
            self.udo_list.clear();
            self.type_list.clear();
            self.macro_list.clear();
            self.includes.clear();
            self.global_list.clear();
            return Err(format!("Impossible to read included file: {}", self.path.display()))
        }
        Ok(())
    }
}

pub const INCDIR_FLAG: &str = "--env:INCDIR";

// The `--env:INCDIR=...` and `--env:INCDIR+=...` arguments of a <CsOptions> block or of a .csound7rc.
// Read from the text: a list of folders is separated by `;`, which the grammar takes for a comment.
pub fn incdir_flags(options: &str) -> Vec<String> {
    let mut flags = Vec::new();
    for line in options.lines() {
        let mut args = vec![String::new()];
        let mut quoted = false;
        for c in line.chars() {
            match c {
                '"' => quoted = !quoted,
                c if c.is_whitespace() && !quoted => args.push(String::new()),
                c => args.last_mut().unwrap().push(c)
            }
        }
        flags.extend(args.into_iter()
            .take_while(|arg| !arg.starts_with(';') && !arg.starts_with('#'))
            .filter(|arg| arg.starts_with(INCDIR_FLAG)));
    }
    flags
}

fn split_incdir(value: &str) -> Vec<PathBuf> {
    // on Windows `:` belongs to the drive letter
    value.split(|c| c == ';' || (c == ':' && !cfg!(windows)))
        .map(str::trim)
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .collect()
}

// `=` replaces the folders set before, `+=` adds to them.
fn apply_incdir_flags(dirs: &mut Vec<PathBuf>, flags: &[String]) {
    for flag in flags {
        let Some(assignment) = flag.strip_prefix(INCDIR_FLAG) else { continue };
        if let Some(value) = assignment.strip_prefix("+=") {
            dirs.extend(split_incdir(value));
        } else if let Some(value) = assignment.strip_prefix('=') {
            *dirs = split_incdir(value);
        }
    }
}

// The folders of INCDIR as Csound sees them when it runs from the folder of the document:
// environment, .csound7rc, command line of the settings, then <CsOptions>.
pub fn include_dirs(settings_flags: &[String], options_flags: &[String], doc_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = std::env::var("INCDIR").map(|value| split_incdir(&value)).unwrap_or_default();

    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    let user_rc = std::env::var_os("CSOUND7RC").map(PathBuf::from)
        .or_else(|| home.map(|home| Path::new(&home).join(".csound7rc")));
    for rc in user_rc.into_iter().chain(doc_dir.map(|dir| dir.join(".csound7rc"))) {
        if let Ok(content) = std::fs::read_to_string(rc) {
            apply_incdir_flags(&mut dirs, &incdir_flags(&content));
        }
    }

    apply_incdir_flags(&mut dirs, settings_flags);
    apply_incdir_flags(&mut dirs, options_flags);

    dirs.into_iter()
        .filter_map(|dir| if dir.is_absolute() { Some(dir) } else { doc_dir.map(|d| d.join(dir)) })
        .collect()
}

// Looks for an included file as Csound does: next to the file that includes it, next to the
// document, then in the INCDIR folders. The path is canonical, so that a file has one name.
fn find_included(file: &str, including_dir: Option<&Path>, doc_dir: Option<&Path>, include_dirs: &[PathBuf]) -> Option<PathBuf> {
    let file = Path::new(file);
    if file.is_absolute() {
        return file.is_file().then(|| file.canonicalize().ok()).flatten();
    }
    including_dir.into_iter()
        .chain(doc_dir)
        .chain(include_dirs.iter().map(PathBuf::as_path))
        .map(|dir| dir.join(file))
        .find(|path| path.is_file())
        .and_then(|path| path.canonicalize().ok())
}

// Updates the cache with the included files and with the files they include in turn.
// Files no longer included are dropped; the others are read again only when they change on disk.
pub fn refresh_included_files(
    cache: &mut HashMap<PathBuf, UdoFile>, includes: &[String], doc_dir: Option<&Path>, include_dirs: &[PathBuf], parser: &mut Parser
) -> Vec<String> {
    let mut errors = Vec::new();
    let mut seen = HashSet::new();
    let mut to_visit: Vec<PathBuf> = includes.iter()
        .filter_map(|file| find_included(file, doc_dir, doc_dir, include_dirs))
        .collect();

    while let Some(path) = to_visit.pop() {
        // also stops files that include each other
        if !seen.insert(path.clone()) { continue; }

        let file = cache.entry(path.clone()).or_insert_with(|| UdoFile::new(path.clone()));
        if file.refresh() {
            if let Err(e) = file.iterate_included_udo_file(parser) { errors.push(e); }
        }
        to_visit.extend(file.includes.iter().filter_map(|f| find_included(f, path.parent(), doc_dir, include_dirs)));
    }

    cache.retain(|path, _| seen.contains(path));
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    const HALF: &str = "opcode Half(x:i):i\n  xout(x * 0.5)\nendop\n";

    // A folder of its own for each test, removed at the end.
    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str, files: &[(&str, &str)]) -> Self {
            let dir = std::env::temp_dir().join(format!("csound-lsp-test-{}-{}", name, std::process::id()));
            for (file, content) in files {
                let path = dir.join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, content).unwrap();
            }
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    fn has_half(cache: &HashMap<PathBuf, UdoFile>) -> bool {
        cache.values().any(|f| f.user_defined_opcodes.contains_key("Half"))
    }

    fn refresh(cache: &mut HashMap<PathBuf, UdoFile>, include: &str, doc_dir: &Path, dirs: &[PathBuf]) {
        let mut parser = parser::load_parsers().csound_parser;
        let errors = refresh_included_files(cache, &[include.to_string()], Some(doc_dir), dirs, &mut parser);
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn nested_includes_are_followed() {
        let dir = TestDir::new("nested", &[
            // relative to the including file, then to the document; the files include each other
            ("sub/outer.udo", "#include \"near.udo\"\n#include \"main.udo\"\n"),
            ("sub/near.udo", "#include \"outer.udo\"\nopcode Near(x:i):i\n  xout(x)\nendop\n"),
            ("main.udo", HALF)
        ]);
        let mut cache = HashMap::new();
        refresh(&mut cache, "sub/outer.udo", &dir.0, &[]);
        assert_eq!(cache.len(), 3);
        assert!(has_half(&cache));

        // no longer included by outer.udo
        std::fs::write(dir.0.join("sub/outer.udo"), "opcode Other(x:i):i\n  xout(x)\nendop\n").unwrap();
        cache.values_mut().for_each(|f| f.modified = None);
        refresh(&mut cache, "sub/outer.udo", &dir.0, &[]);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn global_variables_of_included_files_are_known() {
        let dir = TestDir::new("globals", &[
            ("outer.orc", "#include \"defs.inc\"\ngiSine ftgen 0, 0, 1024, 10, 1\n"),
            ("defs.inc", "gkAmp init 0.5\namount@global:k init 1\ninstr 1\n  gaMix = 0\n  iLocal = 1\n  print giMissing, iLocal\nendin\n")
        ]);
        let mut cache = HashMap::new();
        refresh(&mut cache, "outer.orc", &dir.0, &[]);

        let known = |name: &str| cache.values().any(|f| f.global_list.contains(name));
        for name in ["giSine", "gkAmp", "amount", "gaMix"] { assert!(known(name), "{name}"); }
        assert!(!known("iLocal"), "local to its instrument");
        assert!(!known("giMissing"), "read, never defined");
    }

    #[test]
    fn incdir_folders_are_searched() {
        let dir = TestDir::new("incdir", &[("lib/half.udo", HALF), ("project/main.csd", "")]);
        let project = dir.0.join("project");
        let mut cache = HashMap::new();
        refresh(&mut cache, "half.udo", &project, &[]);
        assert!(cache.is_empty());

        let dirs = include_dirs(&[], &["--env:INCDIR+=../lib".to_string()], Some(&project));
        refresh(&mut cache, "half.udo", &project, &dirs);
        assert!(has_half(&cache));
    }

    #[test]
    fn incdir_is_read_from_the_options() {
        let options = "-odac --env:INCDIR=/a;/b --env:SSDIR=/s ; --env:INCDIR=/comment\n\"--env:INCDIR+=../my lib\" -d";
        let flags = incdir_flags(options);
        assert_eq!(flags, vec!["--env:INCDIR=/a;/b", "--env:INCDIR+=../my lib"]);

        let mut dirs = vec![PathBuf::from("/env")];
        apply_incdir_flags(&mut dirs, &flags);
        assert_eq!(dirs, ["/a", "/b", "../my lib"].map(PathBuf::from));
    }

    #[test]
    fn relative_include_without_a_folder_is_not_found() {
        assert_eq!(find_included("lib.udo", None, None, &[]), None);
    }
}
