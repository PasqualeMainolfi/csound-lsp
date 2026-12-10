#![allow(unused)]

use crate::{
    assets::{ self, OpcodesData },
    parser::{ self, UserDefinedType },
    utils::{ GitHubEntry, PVersion, PVersionAge, parse_plugins_git_url }
};
use std::{
    collections::{ HashMap, HashSet }, env, path::{ Path, PathBuf }, process::{ self, Stdio }, time::{ Duration, SystemTime }
};

use serde::{Deserialize, Serialize};
use regex::Regex;
use once_cell::sync::Lazy;


// read risset index to capture opcode docs
pub const GITHUB_RISSET_PLUGINS_INDEX: &str = "https://raw.githubusercontent.com/csound-plugins/risset-data/master/rissetindex.json"; // for raw download


const TEMP_CSOUND_PLUGINS_DIR: &str = "temp_csound_plugins";

// plugins of this repo are not in the Risset index: same layout (src/<plugin>/risset.json, doc/<opcode>.md)
const CSOUND_PLUGINS_REPO: (&str, &str) = ("csound", "plugins");
const CSOUND_PLUGINS_REPO_DIR: &str = "csound_plugins_repo";
const PLUGIN_MANIFEST: &str = "risset.json";

const LIST_OPCODES_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_LISTED_SIGNATURES: usize = 8;

// plugin metadata record (csound/csound#3739, Release_Notes/Csound7/Module_API.md "Record format"):
// anywhere in the library file, `CSPLMETA`, format, 3 reserved bytes, u32 LE payload length,
// payload = version NUL text NUL
const CSPL_MAGIC: &[u8; 8] = b"CSPLMETA";
const CSPL_FORMAT: u8 = 1;
const CSPL_RESERVED: &[u8; 3] = &[0_u8, 0_u8, 0_u8];
const CSPL_HEADER_SIZE: usize = 16;
const CSPL_MAX_PAYLOAD: usize = 65536;
const CSPL_MAX_VERSION: usize = 63;
const CSPL_MAX_RECORDS: usize = 16;

#[derive(Deserialize)]
struct RissetIndex {
    version: String,
    plugins: HashMap<String, RPlugin>
}

#[derive(Debug, Deserialize)]
struct RPlugin {
    url: String,
    path: Option<String>
}

#[derive(Deserialize)]
struct GitTree {
    tree: Vec<GitTreeEntry>
}

#[derive(Deserialize)]
struct GitTreeEntry {
    path: String
}

struct PluginDocFormat {
    csound_block: Regex,
    block_end: Regex,
    line_break: Regex
}

impl PluginDocFormat {
    fn new() -> Self {
        Self {
            csound_block: Regex::new(r"```[ \t]*csound[^\n]*").unwrap(),
            block_end: Regex::new(r"[ \t]*(```\n)").unwrap(),
            line_break: Regex::new(r"<br\s*/?>").unwrap()
        }
    }
}

// where a plugin lives and how it is shown
struct PluginSource<'a> {
    owner: &'a str,
    repo: &'a str,
    remote_path: &'a str,
    plugin_name: &'a str,
    libname: &'a str
}

// the TOML text of a plugin metadata record; by convention `opcodes` lists what the plugin registers
#[derive(Deserialize, Serialize, Debug, Default)]
pub struct PluginMetaText {
    #[serde(default)]
    pub opcodes: Vec<String>
}

// what the library file says about itself
#[derive(Debug, Clone, PartialEq)]
pub enum PluginMeta {
    NoMeta,       // no record: plugin built before #3739 or without the macro
    Invalid,      // a record breaks the format
    Ambiguous,    // copies differ (e.g. slices of a universal binary)
    Unreadable,   // the file could not be read
    Ok { version: String, text: String }
}

// a plugin library found in the plugin folder
#[derive(Debug, Clone)]
pub struct InstalledPlugin {
    pub path: PathBuf,
    pub meta: PluginMeta,
    pub opcodes: Vec<String>
}

impl InstalledPlugin {
    pub fn version(&self) -> Option<PVersion> {
        match &self.meta {
            PluginMeta::Ok { version, .. } => Some(PVersion::new(version)),
            _ => None
        }
    }
}

// documentation of an opcode that a plugin provides
#[derive(Debug)]
pub struct CsoundPlugin {
    pub libname: String,
    pub documentation: String
}

#[derive(Deserialize, Serialize, Debug)]
struct CsoundPluginOpcodes {
    #[serde(default)]
    version: String,
    opcodes: Vec<String>,
}

// version operators of a <CsMeta> plugin entry (csound/csound#3792)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VersionOp {
    VEqual,
    VLess,
    VGreater,
    VLessEqual,
    VGreaterEqual
}

impl VersionOp {
    pub fn get_version_operator(op: &str) -> Option<Self> {
        match op {
            "==" => Some(Self::VEqual),
            "<"  => Some(Self::VLess),
            ">"  => Some(Self::VGreater),
            "<=" => Some(Self::VLessEqual),
            ">=" => Some(Self::VGreaterEqual),
            _    => None
        }
    }

    // does `installed` satisfy `<op> reference`?
    pub fn matches(&self, installed: &PVersion, reference: &PVersion) -> bool {
        let age = installed.compare(reference);
        match self {
            Self::VEqual        => matches!(age, PVersionAge::Same),
            Self::VLess         => matches!(age, PVersionAge::Oldest),
            Self::VGreater      => matches!(age, PVersionAge::Newest),
            Self::VLessEqual    => !matches!(age, PVersionAge::Newest),
            Self::VGreaterEqual => !matches!(age, PVersionAge::Oldest)
        }
    }
}

// one entry of `plugins = [...]` in <CsMeta>, e.g. "klib>=0.1,<0.2"
#[derive(Debug, Clone)]
pub struct CsMetaPlugin {
    pub name: String,
    // all must hold; empty = any version
    pub constraints: Vec<(VersionOp, PVersion)>,
    // byte range of the entry (quotes included) in the document
    pub span: std::ops::Range<usize>
}

impl CsMetaPlugin {
    pub fn accepts(&self, installed: &PVersion) -> bool {
        self.constraints.iter().all(|(op, reference)| op.matches(installed, reference))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CsMetaError {
    // byte range in the document
    pub span: std::ops::Range<usize>,
    pub message: String
}

// the TOML text of <CsMeta>
#[derive(Deserialize, Debug, Default)]
struct CsMetaText {
    #[serde(default)]
    plugins: Vec<toml::Spanned<String>>
}

static CSMETA_PLUGIN_NAME: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(.*?)\s*$").unwrap()
});
static CSMETA_CONSTRAINT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(==|>=|<=|>|<)\s*([0-9]+(?:\.[0-9]+){0,2})$").unwrap()
});

// "klib", "klib==1.2.0", "klib >= 0.1, < 0.2"
pub fn parse_csmeta_plugin(spec: &str) -> Result<(String, Vec<(VersionOp, PVersion)>), String> {
    let caps = CSMETA_PLUGIN_NAME.captures(spec)
        .ok_or_else(|| format!("Invalid plugin name: <{}>", spec.trim()))?;
    let name = caps[1].to_string();
    let rest = &caps[2];

    let mut constraints = Vec::new();
    if rest.is_empty() {
        return Ok((name, constraints));
    }

    for part in rest.split(',').map(str::trim) {
        let c = CSMETA_CONSTRAINT.captures(part)
            .ok_or_else(|| format!("Invalid version constraint for <{}>: <{}> (use == > >= < <=)", name, part))?;
        let op = VersionOp::get_version_operator(&c[1]).expect("operator matched by regex");
        constraints.push((op, PVersion::new(&c[2])));
    }

    Ok((name, constraints))
}

// `content` is the text between <CsMeta> and </CsMeta>, `offset` its start byte in the document
pub fn parse_csmeta(content: &str, offset: usize) -> (Vec<CsMetaPlugin>, Vec<CsMetaError>) {
    let mut plugins: Vec<CsMetaPlugin> = Vec::new();
    let mut errors = Vec::new();

    let meta = match toml::from_str::<CsMetaText>(content) {
        Ok(meta) => meta,
        Err(e) => {
            let span = e.span().unwrap_or(0..content.len());
            errors.push(CsMetaError {
                span: (offset + span.start)..(offset + span.end),
                message: format!("Invalid CsMeta TOML: {}", e.message())
            });
            return (plugins, errors);
        }
    };

    for entry in meta.plugins {
        let span = (offset + entry.span().start)..(offset + entry.span().end);
        match parse_csmeta_plugin(entry.get_ref()) {
            Ok((name, constraints)) => {
                if plugins.iter().any(|p| p.name == name) {
                    errors.push(CsMetaError { span, message: format!("Duplicate plugin: <{}>", name) });
                } else {
                    plugins.push(CsMetaPlugin { name, constraints, span });
                }
            },
            Err(message) => errors.push(CsMetaError { span, message })
        }
    }

    (plugins, errors)
}

enum OperativeSystem {
    Linux,
    MacOs,
    Windows
}

enum CsoundVersion {
    Six,
    Seven
}

struct EnvMode {
    pub op_system: OperativeSystem,
    pub cs_version: CsoundVersion
}

async fn check_csound_env() -> Result<EnvMode, Box<dyn std::error::Error + Send + Sync>> {
    let op_system = match env::consts::OS {
        "linux" => OperativeSystem::Linux,
        "macos" => OperativeSystem::MacOs,
        "windows" => OperativeSystem::Windows,
        _ => return Err("Can't check current OS".into())
    };

    let cs_command = tokio::process::Command::new("csound")
        .arg("--version")
        .output()
        .await
        .map_err(Box::new)?;

    let cstring = String::from_utf8_lossy(&cs_command.stderr);
    let version = cstring
        .lines()
        .find(|l| l.contains("version"))
        .and_then(|line| line.split_whitespace().find(|w| w.contains('.')))
        .and_then(|v| v.split('.').next())
        .and_then(|v| v.parse::<u8>().ok())
        .ok_or(format!("Can't parse Csound version from {:?}", &cs_command.stderr))?;

    let cs_version = match version {
        6 => CsoundVersion::Six,
        7 => CsoundVersion::Seven,
        _ => return Err("Unsupported Csound version".into())
    };

    Ok(EnvMode { op_system, cs_version })

}

fn resolve_plugins_env_path_linux(cs_version: CsoundVersion) -> Option<PathBuf> {
    let home = env::var_os("HOME").map(PathBuf::from);
    if let Some(h) = home {
        let h = h.join(".local").join("bin").join("csound");
        match cs_version {
            CsoundVersion::Six => {
                let pbuf = h.join("6.0").join("plugins64");
                return Some(pbuf)
            },
            CsoundVersion::Seven => {
                let pbuf = h.join("7.0").join("plugins64");
                return Some(pbuf)
            }
        }
    }
    None
}

fn resolve_plugins_env_path_macos(cs_version: CsoundVersion) -> Option<PathBuf> {
    let home = env::var_os("HOME").map(PathBuf::from);
    if let Some(h) = home {
        let h = h.join("Library").join("csound");
        match cs_version {
            CsoundVersion::Six => {
                let pbuf = h.join("6.0").join("plugins64");
                return Some(pbuf)
            },
            CsoundVersion::Seven => {
                let pbuf = h.join("7.0").join("plugins64");
                return Some(pbuf)
            }
        }
    }
    None
}

fn resolve_plugins_env_path_windows(cs_version: CsoundVersion) -> Option<PathBuf> {
    let home = env::var_os("USERPROFILE").map(PathBuf::from);
    if let Some(h) = home {
        let h = h.join("AppData").join("Local").join("csound");
        match cs_version {
            CsoundVersion::Six => {
                let pbuf = h.join("6.0").join("plugins64");
                return Some(pbuf)
            },
            CsoundVersion::Seven => {
                let pbuf = h.join("7.0").join("plugins64");
                return Some(pbuf)
            }
        }
    }
    None
}

pub async fn find_installed_plugins() -> Result<HashMap<String, InstalledPlugin>, Box<dyn std::error::Error + Send + Sync>> {
    let env: EnvMode = check_csound_env().await?;

    let (path, ext) = match env.op_system {
        OperativeSystem::Linux => {
            match env.cs_version {
                CsoundVersion::Six => {
                    (resolve_plugins_env_path_linux(CsoundVersion::Six), "so")
                },
                CsoundVersion::Seven => {
                    (resolve_plugins_env_path_linux(CsoundVersion::Seven), "so")
                }
            }
        },
        OperativeSystem::MacOs => {
            match env.cs_version {
                CsoundVersion::Six => {
                    (resolve_plugins_env_path_macos(CsoundVersion::Six), "dylib")
                },
                CsoundVersion::Seven => {
                    (resolve_plugins_env_path_macos(CsoundVersion::Seven), "dylib")
                }
            }
        },
        OperativeSystem::Windows => {
            match env.cs_version {
                CsoundVersion::Six => {
                    (resolve_plugins_env_path_windows(CsoundVersion::Six), "dll")
                },
                CsoundVersion::Seven => {
                    (resolve_plugins_env_path_windows(CsoundVersion::Seven), "dll")
                }
            }
        }
    };

    let path = path.ok_or("Plugins environment path could be not resolved!")?;
    if !path.exists() {
        return Err(format!("Plugins path does not exists: {}", path.display()).into());
    }

    let mut libs = Vec::new();
    for entry in std::fs::read_dir(&path)? {

        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue
        };

        let plug_path = entry.path();
        if plug_path.extension().and_then(|e| e.to_str()) == Some(ext) {
            libs.push(plug_path);
        }
    }

    // every library is listed, with or without metadata; reading whole binaries stays off the async runtime
    let plugins = tokio::task::spawn_blocking(move || {
        libs.into_iter()
            .filter_map(|p| {
                let libname = p.file_name()?.to_string_lossy().to_string();
                Some((libname, read_installed_plugin(p)))
            })
            .collect::<HashMap<String, InstalledPlugin>>()
    }).await?;

    return Ok(plugins)
}

fn read_installed_plugin(path: PathBuf) -> InstalledPlugin {
    let meta = match std::fs::read(&path) {
        Ok(contents) => read_plugin_meta(&contents),
        Err(_) => PluginMeta::Unreadable
    };
    let opcodes = match &meta {
        PluginMeta::Ok { text, .. } => toml::from_str::<PluginMetaText>(text).map(|t| t.opcodes).unwrap_or_default(),
        _ => Vec::new()
    };
    InstalledPlugin { path, meta, opcodes }
}

// the payload is valid when it is a printable version of 1..=63 bytes, a NUL, then a text
// ending with its only NUL, without control bytes but tab, LF and CR
fn valid_plugin_payload(payload: &[u8]) -> Option<(String, String)> {
    let nul = payload.iter().position(|&b| b == 0)?;
    let (version, rest) = (&payload[..nul], &payload[nul + 1..]);
    if version.is_empty() || version.len() > CSPL_MAX_VERSION || !version.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return None;
    }

    let (&last, text) = rest.split_last()?;
    if last != 0 { return None; }
    if text.iter().any(|&b| b == 0 || b == 0x7f || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))) {
        return None;
    }

    Some((String::from_utf8_lossy(version).into_owned(), std::str::from_utf8(text).ok()?.to_string()))
}

// find every record in the library file: copies with the same payload count once
pub fn read_plugin_meta(contents: &[u8]) -> PluginMeta {
    let mut found: Option<&[u8]> = None;
    let mut records = 0;
    let mut from = 0;

    while let Some(pos) = contents.get(from..).and_then(|c| c.windows(CSPL_MAGIC.len()).position(|w| w == CSPL_MAGIC)) {
        let start = from + pos;
        from = start + 1;
        records += 1;
        if records > CSPL_MAX_RECORDS { return PluginMeta::Invalid; }

        let Some(header) = contents.get(start..start + CSPL_HEADER_SIZE) else { return PluginMeta::Invalid };
        if header[8] != CSPL_FORMAT || header[9..12] != *CSPL_RESERVED { return PluginMeta::Invalid; }

        let length = u32::from_le_bytes([header[12], header[13], header[14], header[15]]) as usize;
        if length == 0 || length > CSPL_MAX_PAYLOAD { return PluginMeta::Invalid; }

        let payload_start = start + CSPL_HEADER_SIZE;
        let Some(payload) = contents.get(payload_start..payload_start + length) else { return PluginMeta::Invalid };
        if valid_plugin_payload(payload).is_none() { return PluginMeta::Invalid; }

        match found {
            Some(previous) if previous != payload => return PluginMeta::Ambiguous,
            _ => found = Some(payload)
        }
    }

    match found.and_then(valid_plugin_payload) {
        Some((version, text)) => PluginMeta::Ok { version, text },
        None => PluginMeta::NoMeta
    }
}


pub async fn load_plugins_resources(
    global_temp: &mut Path,
    installed_plugins: &HashMap<String, InstalledPlugin>,
    plugin_opcodes: &mut HashMap<String, CsoundPlugin>
) -> Result<(), Box<dyn std::error::Error + Sync + Send>> {

    let temp_dir = global_temp.join(TEMP_CSOUND_PLUGINS_DIR);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .user_agent("csound-lsp")
        .build()?;

    let pjson: RissetIndex = client
        .get(GITHUB_RISSET_PLUGINS_INDEX)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    tokio::fs::create_dir_all(&temp_dir).await?;

    let format = PluginDocFormat::new();

    let mut map = HashMap::new();

    for (plugin_name, pvalue) in &pjson.plugins {
        let libplugin = installed_plugins
            .iter()
            .map(|(lib, _)| {
                let pname = lib
                    .strip_suffix(".dylib")
                    .or_else(|| lib.strip_suffix(".so"))
                    .or_else(|| lib.strip_suffix(".dll"))
                    .unwrap_or(lib);

                let pname = pname.strip_prefix("lib").unwrap_or(pname);

                (lib, pname)
            })
            .find(|(_, pname)| *pname == plugin_name);

        let Some((libname, _)) = libplugin else { continue; };

        let (owner, repo) = match parse_plugins_git_url(&pvalue.url) {
            Ok((o, r)) => (o, r),
            Err(_) => continue,
        };

        let src_path = pvalue.path.as_ref().map(PathBuf::from).unwrap_or_default();
        let remote_path = src_path.to_string_lossy();
        let source = PluginSource { owner: &owner, repo: &repo, remote_path: &remote_path, plugin_name, libname };
        load_plugin_from_repo(&client, &source, &temp_dir, &format, None, &mut map).await?;
    }

    *plugin_opcodes = map;

    Ok(())
}

async fn load_plugin_from_repo(
    client: &reqwest::Client,
    source: &PluginSource<'_>,
    temp_dir: &Path,
    format: &PluginDocFormat,
    listed: Option<&ListedOpcodes>,
    map: &mut HashMap<String, CsoundPlugin>
) -> Result<(), Box<dyn std::error::Error + Sync + Send>> {
    let local_plugin_dir = temp_dir.join(source.plugin_name);
    let local_plugin_doc_dir = local_plugin_dir.join("doc");
    let local_plugin_data_man = local_plugin_dir.join("data.json");

    // raw download: unlike the GitHub API it is not rate limited, and csound/plugins needs every manifest
    let manifest_url = if source.remote_path.is_empty() {
        format!(
            "https://raw.githubusercontent.com/{}/{}/HEAD/{}",
            source.owner, source.repo, PLUGIN_MANIFEST
        )
    } else {
        format!(
            "https://raw.githubusercontent.com/{}/{}/HEAD/{}/{}",
            source.owner, source.repo, source.remote_path, PLUGIN_MANIFEST
        )
    };

    let remote_opcodes_man = match client.get(manifest_url).send().await {
        Ok(resp) => match resp.error_for_status() {
            Ok(resp) => match resp.bytes().await {
                Ok(manifest_bytes) => serde_json::from_slice::<CsoundPluginOpcodes>(&manifest_bytes).ok(),
                Err(_) => None,
            },
            Err(_) => None,
        },
        Err(_) => None,
    };

    let opcodes_man = match remote_opcodes_man {
        Some(m) => m,
        None => match tokio::fs::read_to_string(&local_plugin_data_man).await {
            Ok(f) => match serde_json::from_str::<CsoundPluginOpcodes>(&f) {
                Ok(m) => m,
                Err(_) => return Ok(()),
            },
            Err(_) => return Ok(()),
        }
    };

    // with a listing, only what the installed Csound can really load counts
    let opcodes: Vec<String> = opcodes_man.opcodes
        .iter()
        .filter(|opcode| listed.map_or(true, |l| l.contains_key(*opcode)))
        .cloned()
        .collect();
    if opcodes.is_empty() { return Ok(()); }

    let version: PVersion = PVersion::new(&opcodes_man.version);

    tokio::fs::create_dir_all(&local_plugin_dir).await?;

    let mut should_download_docs = true;
    if local_plugin_data_man.exists() && local_plugin_data_man.is_file() {
        if let Ok(f) = tokio::fs::read_to_string(&local_plugin_data_man).await {
            if let Ok(local_pdata) = serde_json::from_str::<CsoundPluginOpcodes>(&f) {
                let local_version = PVersion::new(&local_pdata.version);
                match local_version.compare(&version) {
                    PVersionAge::Newest | PVersionAge::Same => {
                        let docs_are_cached = opcodes.iter().all(|opcode| {
                            local_plugin_doc_dir.join(format!("{}.md", opcode)).is_file()
                        });
                        if local_pdata.opcodes == opcodes_man.opcodes && docs_are_cached {
                            should_download_docs = false;
                        }
                    },
                    PVersionAge::Oldest => { }
                }
            }
        }
    }

    if should_download_docs {
        let doc_api_url = if source.remote_path.is_empty() {
            format!(
                "https://api.github.com/repos/{}/{}/contents/doc",
                source.owner, source.repo
            )
        } else {
            format!(
                "https://api.github.com/repos/{}/{}/contents/{}/doc",
                source.owner, source.repo, source.remote_path
            )
        };

        // a failing plugin must not stop the others
        let gh_entries: Vec<GitHubEntry> = match client.get(doc_api_url).send().await {
            Ok(resp) => match resp.error_for_status() {
                Ok(resp) => resp.json().await.unwrap_or_default(),
                Err(_) => Vec::new(),
            },
            Err(_) => Vec::new(),
        };

        if !gh_entries.is_empty() {
            if local_plugin_doc_dir.exists() {
                let _ = tokio::fs::remove_dir_all(&local_plugin_doc_dir).await;
            }
            tokio::fs::create_dir_all(&local_plugin_doc_dir).await?;
        }

        for entry in gh_entries {
            if entry.kind != "file" { continue; }

            let is_md = Path::new(&entry.name)
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"));

            if !is_md { continue; }
            let Some(download_url) = entry.download_url else { continue; };

            let fbytes = match client.get(download_url).send().await {
                Ok(resp) => match resp.error_for_status() {
                    Ok(resp) => match resp.bytes().await {
                        Ok(bytes) => bytes,
                        Err(_) => continue,
                    },
                    Err(_) => continue,
                },
                Err(_) => continue,
            };

            tokio::fs::write(local_plugin_doc_dir.join(&entry.name), &fbytes).await?;
        }

        let djson = serde_json::to_string_pretty(&opcodes_man)?;
        tokio::fs::write(&local_plugin_data_man, djson).await?;
    }

    for opcode in &opcodes {
        if map.contains_key(opcode) { continue; }

        let doc_path = local_plugin_doc_dir.join(format!("{}.md", opcode));

        let documentation = match tokio::fs::read_to_string(&doc_path).await {
            Ok(content_file) => {
                let content = format.csound_block
                    .replace_all(&content_file, "\n```csound\n")
                    .to_string();

                let content = format.block_end
                    .replace_all(&content, "\n```\n")
                    .to_string();

                format.line_break
                    .replace_all(&content, "\n\n")
                    .to_string()
            }
            Err(_) => String::new(),
        };

        map.insert(
            opcode.clone(),
            CsoundPlugin {
                libname: source.libname.to_string(),
                documentation,
            },
        );
    }

    Ok(())
}

// Plugins of csound/plugins. Folder and library names differ (hdf5 builds hdf5ops), so a
// plugin counts as installed when Csound lists one of its opcodes. Entries already known win.
pub async fn load_csound_plugins_repo_resources(
    global_temp: &Path,
    listed: &ListedOpcodes,
    plugin_opcodes: &mut HashMap<String, CsoundPlugin>
) -> Result<usize, Box<dyn std::error::Error + Sync + Send>> {
    load_plugins_of_repo(global_temp, CSOUND_PLUGINS_REPO, listed, plugin_opcodes).await
}

async fn load_plugins_of_repo(
    global_temp: &Path,
    (owner, repo): (&str, &str),
    listed: &ListedOpcodes,
    plugin_opcodes: &mut HashMap<String, CsoundPlugin>
) -> Result<usize, Box<dyn std::error::Error + Sync + Send>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .user_agent("csound-lsp")
        .build()?;

    let tree: GitTree = client
        .get(format!("https://api.github.com/repos/{}/{}/git/trees/HEAD?recursive=1", owner, repo))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    let temp_dir = global_temp.join(TEMP_CSOUND_PLUGINS_DIR).join(CSOUND_PLUGINS_REPO_DIR);
    let format = PluginDocFormat::new();
    let known_before = plugin_opcodes.len();

    for plugin_name in plugin_dirs_with_manifest(&tree) {
        let remote_path = format!("src/{}", plugin_name);
        let source = PluginSource { owner, repo, remote_path: &remote_path, plugin_name: &plugin_name, libname: &plugin_name };
        load_plugin_from_repo(&client, &source, &temp_dir, &format, Some(listed), plugin_opcodes).await?;
    }

    Ok(plugin_opcodes.len() - known_before)
}

fn plugin_dirs_with_manifest(tree: &GitTree) -> Vec<String> {
    tree.tree
        .iter()
        .filter_map(|entry| entry.path.strip_prefix("src/")?.strip_suffix(PLUGIN_MANIFEST)?.strip_suffix('/'))
        .filter(|dir| !dir.contains('/'))
        .map(str::to_string)
        .collect()
}

pub async fn add_plugins_to_cs_references(plugins: &HashMap<String, CsoundPlugin>, cs_references: &mut assets::CsoundJsonData) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let opdata = cs_references.opcodes_data.as_mut().ok_or("Internal opcode cache corrupted!")?;
    for (opcode, value) in plugins.iter() {
        if let None = opdata.get(opcode) {
            opdata.insert(opcode.clone(), OpcodesData {
                prefix: opcode.clone(),
                body: assets::BodyOpCompletion::SingleLine(opcode.clone()),
                description: format!("plugin opcode from {}", value.libname)
            });
        }
    }
    Ok(())
}

// --- Plugins that Csound can load, to check the ones declared in CsMeta ---

const PLUGIN_EXTENSIONS: [&str; 3] = ["dylib", "so", "dll"];

// `.../libklib.dylib` -> `klib`; None for a file that is not a plugin library (README, viewer, ...)
fn library_plugin_name(path: &Path) -> Option<String> {
    let ext = path.extension()?.to_str()?;
    if !PLUGIN_EXTENSIONS.contains(&ext) { return None; }
    path.file_name()?.to_str().map(crate::code_action::plugin_name_from_lib)
}

fn plugin_names_in_dir(dir: &Path) -> HashSet<String> {
    std::fs::read_dir(dir)
        .map(|entries| entries.flatten().filter_map(|e| library_plugin_name(&e.path())).collect())
        .unwrap_or_default()
}

// the subfolders of `dir` whose name starts with `prefix`, joined with `tail`
fn matching_subdirs(dir: &Path, prefix: &str, tail: &[&str]) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    entries.flatten()
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(prefix)))
        .map(|e| tail.iter().fold(e.path(), |p, t| p.join(t)))
        .collect()
}

// Where the Csound installers put the plugins shipped with Csound.
fn system_plugin_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    // macOS: CsoundLib64.framework/Versions/<v>/Resources/Opcodes64, in /Library or ~/Library
    let mut frameworks = vec![PathBuf::from("/Library/Frameworks")];
    if let Some(home) = env::var_os("HOME") { frameworks.push(PathBuf::from(home).join("Library").join("Frameworks")); }
    for f in frameworks {
        dirs.extend(matching_subdirs(&f.join("CsoundLib64.framework").join("Versions"), "", &["Resources", "Opcodes64"]));
    }
    // Linux: <lib>/csound/plugins64-<v>
    for lib in ["/usr/lib", "/usr/local/lib", "/usr/lib64", "/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu"] {
        dirs.extend(matching_subdirs(&Path::new(lib).join("csound"), "plugins64", &[]));
    }
    // Windows: Program Files\Csound<v>\plugins64
    if let Some(pf) = env::var_os("ProgramFiles") {
        dirs.extend(matching_subdirs(Path::new(&pf), "Csound", &["plugins64"]));
    }
    dirs
}

// Plugin names in the folders Csound searches besides the user one: the OPCODE*DIR* variables
// (a list of folders, `:` or `;` separated) and the folders of the Csound installation.
pub fn plugin_names_in_csound_dirs() -> HashSet<String> {
    let mut dirs: Vec<PathBuf> = ["OPCODE6DIR", "OPCODE6DIR64", "OPCODE7DIR", "OPCODE7DIR64"].iter()
        .filter_map(env::var_os)
        .flat_map(|v| env::split_paths(&v).collect::<Vec<_>>())
        .collect();
    dirs.extend(system_plugin_dirs());
    dirs.iter().flat_map(|d| plugin_names_in_dir(d)).collect()
}

// Plugin names loaded by `--opcode-lib=a,b` and `--opcode-dir=dir` arguments.
pub fn plugin_names_from_args(args: &[String]) -> HashSet<String> {
    let mut names = HashSet::new();
    for arg in args {
        let Some((flag, value)) = arg.trim().split_once('=') else { continue };
        match flag {
            // a library can be given without its extension: keep every file name
            "--opcode-lib" => names.extend(value.split(',')
                .filter_map(|lib| Path::new(lib.trim()).file_name()?.to_str().map(crate::code_action::plugin_name_from_lib))),
            "--opcode-dir" => names.extend(plugin_names_in_dir(Path::new(value.trim()))),
            _ => {}
        }
    }
    names
}

// The CsMeta plugins missing from `available`. Names compare without case: file systems on macOS
// and Windows ignore it.
pub fn not_installed<'a>(declared: &'a [CsMetaPlugin], available: &HashSet<String>) -> Vec<&'a CsMetaPlugin> {
    let available: HashSet<String> = available.iter().map(|n| n.to_lowercase()).collect();
    declared.iter().filter(|p| !available.contains(&p.name.to_lowercase())).collect()
}

// opcode name -> (outputs, inputs), one entry per overload
pub type ListedOpcodes = HashMap<String, Vec<(String, String)>>;

// struct name -> type, as registered by the plugins Csound loads
pub type ListedStructs = HashMap<String, UserDefinedType>;

pub struct CsoundListing {
    pub opcodes: ListedOpcodes,
    pub structs: ListedStructs
}

// Asks the installed Csound what it can load, so plugins missing from the Risset index are known too.
// `plugin_args` are the --opcode-lib / --opcode-dir flags the user runs Csound with.
pub async fn list_csound(executable: &str, plugin_args: &[String]) -> Result<CsoundListing, Box<dyn std::error::Error + Send + Sync>> {
    // Csound releases before the deferred listing print the opcodes while decoding the options:
    // --list-opcodes1 comes before --list-structs so that they still print the opcodes,
    // and the plugin flags come first so that --opcode-dir is applied before the list on those too.
    let command = tokio::process::Command::new(executable)
        .args(plugin_args)
        .args(["--list-opcodes1", "--list-structs"])
        .stdin(Stdio::null())
        .kill_on_drop(true) // a plugin hanging while it loads must not outlive the timeout
        .output();

    let output = tokio::time::timeout(LIST_OPCODES_TIMEOUT, command)
        .await
        .map_err(|_| format!("{} --list-opcodes1 timed out", executable))??;

    // Csound prints the lists on stderr, and older releases exit with an error (no orchestra name),
    // so the exit code says nothing: only the closing count line proves a list is complete.
    let stderr = String::from_utf8_lossy(&output.stderr);
    let opcodes = parse_opcode_list(&stderr)
        .ok_or_else(|| format!("Can't parse the output of {} --list-opcodes1", executable))?;
    // releases without --list-structs simply have no structs to offer
    let structs = parse_struct_list(&stderr).unwrap_or_default();
    Ok(CsoundListing { opcodes, structs })
}

fn is_opcode_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_count_line(columns: &[&str], what: &str) -> bool {
    matches!(columns, [count, w] if *w == what && count.chars().all(|c| c.is_ascii_digit()))
}

fn parse_opcode_list(list: &str) -> Option<ListedOpcodes> {
    let mut opcodes = ListedOpcodes::new();
    for line in list.lines() {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if is_count_line(&columns, "opcodes") {
            return Some(opcodes);
        }
        if let [name, outputs, inputs] = columns.as_slice() {
            if is_opcode_name(name) {
                let signature = (outputs.to_string(), inputs.to_string());
                // a library loaded twice repeats its entries
                let signatures = opcodes.entry(name.to_string()).or_default();
                if !signatures.contains(&signature) {
                    signatures.push(signature);
                }
            }
        }
    }
    None
}

// `struct Name a:i, b:Other[]` lines, closed by `N structs`
fn parse_struct_list(list: &str) -> Option<ListedStructs> {
    let mut structs = ListedStructs::new();
    for line in list.lines() {
        let line = line.trim();
        if is_count_line(&line.split_whitespace().collect::<Vec<_>>(), "structs") {
            return Some(structs);
        }
        if let Some(udt) = parse_struct_line(line) {
            structs.insert(udt.udt_name.clone(), udt);
        }
    }
    None
}

pub(crate) fn parse_struct_line(line: &str) -> Option<UserDefinedType> {
    let (name, members) = line.strip_prefix("struct ")?.trim().split_once(char::is_whitespace)?;
    if !is_opcode_name(name) { return None; }

    let members = members
        .split(',')
        .map(|member| {
            let (member_name, member_type) = member.trim().split_once(':')?;
            let (member_name, member_type) = (member_name.trim(), member_type.trim());
            (is_opcode_name(member_name) && !member_type.is_empty())
                .then(|| (member_name.to_string(), member_type.to_string()))
        })
        .collect::<Option<Vec<_>>>()?;
    if members.is_empty() { return None; }

    let mut udt = UserDefinedType::new();
    udt.udt_name = name.to_string();
    udt.udt_format = line.to_string();
    udt.udt_members = Some(members);
    udt.from_plugin = true;
    Some(udt)
}

// Keeps the flags that load plugins from the arguments the user runs Csound with (e.g. `csound.playArgs`).
pub fn plugin_args_from_cli(args: &[String]) -> Vec<String> {
    args.iter()
        .map(|arg| arg.trim())
        .filter(|arg| parser::PLUGIN_FLAGS.iter().any(|flag| {
            arg.strip_prefix(flag).is_some_and(|value| value.len() > 1 && value.starts_with('='))
        }))
        .map(str::to_string)
        .collect()
}

// Turns the plugin flags of <CsOptions> into arguments. Csound resolves relative paths from its
// working directory, which is the folder of the file when the editor runs it.
pub fn plugin_args_from_options(flags: &[(String, String)], base_dir: Option<&Path>) -> Vec<String> {
    let resolve = |path: &str| -> String {
        let path = path.trim();
        match base_dir {
            Some(dir) if Path::new(path).is_relative() => dir.join(path).to_string_lossy().to_string(),
            _ => path.to_string()
        }
    };

    flags.iter()
        .map(|(flag, value)| {
            let value = if flag == "--opcode-lib" {
                // a comma separated list of libraries
                value.split(',').filter(|lib| !lib.trim().is_empty()).map(resolve).collect::<Vec<_>>().join(",")
            } else {
                resolve(value)
            };
            format!("{}={}", flag, value)
        })
        .collect()
}

// The executable as the shell would find it: a bare name is looked up in PATH.
fn resolve_executable(executable: &str) -> Option<PathBuf> {
    let path = Path::new(executable);
    if path.components().count() > 1 {
        return Some(path.to_path_buf());
    }
    let names: Vec<String> = if cfg!(windows) && path.extension().is_none() {
        vec![format!("{}.exe", executable), executable.to_string()]
    } else {
        vec![executable.to_string()]
    };
    env::split_paths(&env::var_os("PATH")?)
        .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
        .find(|candidate| candidate.is_file())
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

// Last change of the executable and of every library or folder named by the plugin flags.
// The listing is done again when one of them changes: a Csound update, a rebuilt plugin.
pub type ListingStamps = Vec<Option<SystemTime>>;

pub fn listing_stamps(executable: &str, plugin_args: &[String]) -> ListingStamps {
    let mut stamps = vec![resolve_executable(executable).and_then(|p| modified(&p))];
    for arg in plugin_args {
        if let Some((flag, value)) = arg.split_once('=') {
            let paths: Vec<&str> = if flag == "--opcode-lib" { value.split(',').collect() } else { vec![value] };
            stamps.extend(paths.iter().map(|p| modified(Path::new(p.trim()))));
        }
    }
    stamps
}

pub const INSTALLED_CSOUND: &str = "the installed Csound";

pub fn listed_opcode_description(source: &str, signatures: &[(String, String)]) -> String {
    let mut description = format!("Opcode listed by {} (outputs, inputs):", source);
    for (outputs, inputs) in signatures.iter().take(MAX_LISTED_SIGNATURES) {
        description.push_str(&format!("\n{} {}", outputs, inputs));
    }
    if signatures.len() > MAX_LISTED_SIGNATURES {
        description.push_str(&format!("\n... and {} more", signatures.len() - MAX_LISTED_SIGNATURES));
    }
    description
}

// Entries from the manual and from Risset are richer, so they are never replaced.
// `source` names where the list comes from, for the completion documentation.
pub fn add_listed_opcodes_to_cs_references(listed: &ListedOpcodes, source: &str, cs_references: &mut assets::CsoundJsonData) {
    let opdata = cs_references.opcodes_data.get_or_insert_with(HashMap::new);
    for (opcode, signatures) in listed {
        // one-letter names are type casts (B, b), not opcodes to suggest
        if opcode.len() < 2 { continue; }
        opdata.entry(opcode.clone()).or_insert_with(|| OpcodesData {
            prefix: opcode.clone(),
            body: assets::BodyOpCompletion::SingleLine(opcode.clone()),
            description: listed_opcode_description(source, signatures)
        });
    }
}

// The opcodes of the latest published Csound, written by scripts/list_csound_opcodes.mjs at release time.
// Last resort when neither the installed Csound nor a cached listing is available,
// so that opcodes without a manual page are still known.
const BUNDLED_OPCODES: &str = include_str!("../resources/csound_opcodes.json");

// Same shape for the bundled list and for the cache of the last listing of the installed Csound.
#[derive(Deserialize, Serialize)]
struct OpcodeList {
    generated_with: String,
    opcodes: ListedOpcodes
}

// (source, opcodes), source being e.g. "Csound 7.0.0"
pub fn bundled_opcodes() -> (String, ListedOpcodes) {
    serde_json::from_str::<OpcodeList>(BUNDLED_OPCODES)
        .map(|list| (list.generated_with, list.opcodes))
        .unwrap_or_default()
}

const LISTING_CACHE: &str = "csound_opcodes_cache.json";

// Keeps the last listing of the installed Csound, for when it can't be asked on a later start
// (e.g. an editor started without the PATH of the shell).
pub fn save_listing_cache(dir: &Path, opcodes: &ListedOpcodes) -> std::io::Result<()> {
    let list = OpcodeList { generated_with: INSTALLED_CSOUND.to_string(), opcodes: opcodes.clone() };
    std::fs::create_dir_all(dir)?;
    // written aside and renamed, so that a crash never leaves half a file
    let temp = dir.join(format!("{}.tmp", LISTING_CACHE));
    std::fs::write(&temp, serde_json::to_vec(&list)?)?;
    std::fs::rename(temp, dir.join(LISTING_CACHE))
}

// (source, opcodes) of the last listing saved by save_listing_cache
pub fn load_listing_cache(dir: &Path) -> Option<(String, ListedOpcodes)> {
    let text = std::fs::read_to_string(dir.join(LISTING_CACHE)).ok()?;
    let list = serde_json::from_str::<OpcodeList>(&text).ok()?;
    (!list.opcodes.is_empty()).then(|| (format!("{} (last listing)", list.generated_with), list.opcodes))
}




#[cfg(test)]
mod tests {
    use super::*;

    fn declared(names: &[&str]) -> Vec<CsMetaPlugin> {
        names.iter().map(|n| CsMetaPlugin { name: n.to_string(), constraints: Vec::new(), span: 0..0 }).collect()
    }

    #[test]
    fn declared_plugins_not_installed() {
        let available: HashSet<String> = ["klib", "Else"].iter().map(|s| s.to_string()).collect();
        let plugins = declared(&["klib", "else", "poly"]);
        let missing: Vec<&str> = not_installed(&plugins, &available).iter().map(|p| p.name.as_str()).collect();
        assert_eq!(missing, vec!["poly"], "names compare without case");
        assert!(not_installed(&plugins, &HashSet::new()).len() == 3);
    }

    #[test]
    fn plugin_names_from_opcode_flags() {
        let dir = env::temp_dir().join(format!("csound-lsp-test-opcode-dir-{}", process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for f in ["libpoly.dylib", "else.so", "README.md", "watch_viewer"] {
            std::fs::write(dir.join(f), b"").unwrap();
        }

        let args = vec![
            "--opcode-lib=/opt/plugins/libklib.dylib, rel/libfoo".to_string(),
            format!("--opcode-dir={}", dir.display()),
            "-odac".to_string()
        ];
        let mut names: Vec<String> = plugin_names_from_args(&args).into_iter().collect();
        names.sort();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(names, vec!["else", "foo", "klib", "poly"], "only libraries from --opcode-dir");
    }

    // a metadata record as CSOUND_PLUGIN_METADATA writes it
    fn plugin_record(version: &str, text: &str) -> Vec<u8> {
        let mut payload = version.as_bytes().to_vec();
        payload.push(0);
        payload.extend_from_slice(text.as_bytes());
        payload.push(0);

        let mut record = CSPL_MAGIC.to_vec();
        record.push(CSPL_FORMAT);
        record.extend_from_slice(CSPL_RESERVED);
        record.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        record.extend_from_slice(&payload);
        record
    }

    // the record sits somewhere inside the library, after the object-format header
    fn library_with(records: &[Vec<u8>]) -> Vec<u8> {
        let mut lib = b"\xcf\xfa\xed\xfe fake mach-o header and code".to_vec();
        for r in records {
            lib.extend_from_slice(r);
            lib.extend_from_slice(b"more code");
        }
        lib
    }

    #[test]
    fn plugin_meta_is_found_inside_the_library() {
        let lib = library_with(&[plugin_record("1.4.2", "opcodes = ['myop', 'myfilter']\n")]);
        let PluginMeta::Ok { version, text } = read_plugin_meta(&lib) else { panic!("record not found") };
        assert_eq!(version, "1.4.2");
        let parsed: PluginMetaText = toml::from_str(&text).unwrap();
        assert_eq!(parsed.opcodes, vec!["myop", "myfilter"]);
    }

    #[test]
    fn plugin_without_record_has_no_meta() {
        assert_eq!(read_plugin_meta(&library_with(&[])), PluginMeta::NoMeta);
        assert_eq!(read_plugin_meta(b""), PluginMeta::NoMeta);
    }

    #[test]
    fn plugin_meta_copies() {
        let same = plugin_record("1.0.0", "");
        assert!(matches!(read_plugin_meta(&library_with(&[same.clone(), same])), PluginMeta::Ok { .. }));

        let other = plugin_record("1.0.1", "");
        assert_eq!(read_plugin_meta(&library_with(&[plugin_record("1.0.0", ""), other])), PluginMeta::Ambiguous);

        let many = vec![plugin_record("1.0.0", ""); CSPL_MAX_RECORDS + 1];
        assert_eq!(read_plugin_meta(&library_with(&many)), PluginMeta::Invalid);
    }

    #[test]
    fn invalid_plugin_records() {
        // empty version, control byte in the version, NUL inside the text
        for record in [plugin_record("", ""), plugin_record("1.0\u{1}", ""), plugin_record("1.0", "a\0b")] {
            assert_eq!(read_plugin_meta(&library_with(&[record])), PluginMeta::Invalid);
        }

        // wrong format byte
        let mut record = plugin_record("1.0", "");
        record[8] = 2;
        assert_eq!(read_plugin_meta(&library_with(&[record])), PluginMeta::Invalid);

        // length past the end of the file, and a marker cut by the end of the file: no panic
        let mut record = plugin_record("1.0", "");
        record[12..16].copy_from_slice(&1000u32.to_le_bytes());
        assert_eq!(read_plugin_meta(&record), PluginMeta::Invalid);
        assert_eq!(read_plugin_meta(b"codeCSPLMETA\x01"), PluginMeta::Invalid);
    }

    const LISTING: &str = "\
B           B           k
beosc       a           akjop
beosc       a           kkjop
sid6581adsr :Sid6581ADSR; kkkk

4 opcodes

Usage:      csound [-flags] orchfile scorefile
-U unam     run utility program unam
";

    #[test]
    fn parses_overloads_and_stops_at_the_count_line() {
        let listed = parse_opcode_list(LISTING).unwrap();
        assert_eq!(listed.len(), 3);
        assert_eq!(listed["beosc"], vec![
            ("a".to_string(), "akjop".to_string()),
            ("a".to_string(), "kkjop".to_string())
        ]);
        assert_eq!(listed["sid6581adsr"], vec![(":Sid6581ADSR;".to_string(), "kkkk".to_string())]);
        assert!(!listed.contains_key("-U"), "usage text after the count must be ignored");
    }

    #[test]
    fn a_listing_without_the_count_line_is_rejected() {
        assert!(parse_opcode_list("beosc a akjop\n").is_none());
        assert!(parse_opcode_list("csound: command failed\n").is_none());
    }

    #[test]
    fn listed_opcodes_never_replace_known_ones_and_skip_casts() {
        let mut references = assets::CsoundJsonData::default();
        references.opcodes_data = Some(HashMap::from([("beosc".to_string(), OpcodesData {
            prefix: "beosc".to_string(),
            body: assets::BodyOpCompletion::SingleLine("beosc".to_string()),
            description: "from risset".to_string()
        })]));

        add_listed_opcodes_to_cs_references(&parse_opcode_list(LISTING).unwrap(), INSTALLED_CSOUND, &mut references);

        let opcodes = references.opcodes_data.unwrap();
        assert_eq!(opcodes["beosc"].description, "from risset");
        assert!(opcodes["sid6581adsr"].description.contains(":Sid6581ADSR; kkkk"));
        assert!(!opcodes.contains_key("B"));
    }

    #[test]
    fn listed_opcodes_work_without_the_manual_data() {
        let mut references = assets::CsoundJsonData::default();
        add_listed_opcodes_to_cs_references(&parse_opcode_list(LISTING).unwrap(), INSTALLED_CSOUND, &mut references);
        assert!(references.opcodes_data.unwrap().contains_key("beosc"));
    }

    #[test]
    fn only_direct_plugin_folders_with_a_manifest_are_kept() {
        let entries = ["README.md", "src/chips/risset.json", "src/chips/sid6581.cpp", "src/stk/doc/a.md",
                       "src/py/src/risset.json", "risset.json", "src/notrisset.json", "src/hdf5/risset.json"];
        let tree = GitTree { tree: entries.iter().map(|p| GitTreeEntry { path: p.to_string() }).collect() };
        assert_eq!(plugin_dirs_with_manifest(&tree), vec!["chips".to_string(), "hdf5".to_string()]);
    }

    // csound-plugins already has the layout expected from csound/plugins
    #[tokio::test]
    #[ignore = "needs network access"]
    async fn loads_only_listed_opcodes_of_a_repo_with_docs() {
        let temp = env::temp_dir().join(format!("csound-lsp-test-{}", process::id()));
        let listed = ListedOpcodes::from([("crackle".to_string(), vec![("a".to_string(), "P".to_string())])]);
        let mut map = HashMap::new();

        let added = load_plugins_of_repo(&temp, ("csound-plugins", "csound-plugins"), &listed, &mut map).await.unwrap();
        let _ = std::fs::remove_dir_all(&temp);

        assert_eq!(added, 1);
        assert_eq!(map["crackle"].libname, "else");
        assert!(map["crackle"].documentation.contains("# crackle"));
    }

    #[test]
    fn long_overload_lists_are_truncated() {
        let signatures = vec![("a".to_string(), "k".to_string()); MAX_LISTED_SIGNATURES + 2];
        let description = listed_opcode_description(INSTALLED_CSOUND, &signatures);
        assert_eq!(description.matches("\na k").count(), MAX_LISTED_SIGNATURES);
        assert!(description.ends_with("... and 2 more"));
    }

    #[test]
    fn bundled_list_knows_opcodes_without_a_manual_page() {
        let (source, opcodes) = bundled_opcodes();
        assert!(source.starts_with("Csound 7"), "{source}");
        assert!(opcodes.len() > 1000);
        for opcode in ["printf", "printfi", "eventi", "oscil"] {
            assert!(opcodes.contains_key(opcode), "{opcode} missing from resources/csound_opcodes.json");
        }
        assert!(opcodes.keys().all(|name| is_opcode_name(name)), "internal names like poscil3.a must be cut at the dot");

        let mut references = assets::CsoundJsonData::default();
        add_listed_opcodes_to_cs_references(&opcodes, &source, &mut references);
        assert!(references.opcodes_data.unwrap()["printfi"].description.starts_with(&format!("Opcode listed by {}", source)));
    }

    const STRUCT_LISTING: &str = "\
2 opcodes

struct NoteTuplet inote:i, ivelocity:i
struct Group note:NoteTuplet, notes:NoteTuplet[], values:k[]
struct broken
2 structs
";

    #[test]
    fn parses_plugin_structs_until_the_count_line() {
        let structs = parse_struct_list(STRUCT_LISTING).unwrap();
        assert_eq!(structs.len(), 2);
        let group = &structs["Group"];
        assert!(group.from_plugin);
        assert_eq!(group.udt_format, "struct Group note:NoteTuplet, notes:NoteTuplet[], values:k[]");
        assert_eq!(group.udt_members.as_ref().unwrap(), &vec![
            ("note".to_string(), "NoteTuplet".to_string()),
            ("notes".to_string(), "NoteTuplet[]".to_string()),
            ("values".to_string(), "k[]".to_string())
        ]);
    }

    #[test]
    fn a_csound_without_list_structs_gives_no_structs() {
        assert!(parse_struct_list(LISTING).is_none());
        assert!(parse_struct_list("Csound Command ERROR: unknown flag --list-structs\n").is_none());
    }

    #[test]
    fn repeated_signatures_are_kept_once() {
        let listed = parse_opcode_list("accum a koO\naccum k koO\naccum a koO\n3 opcodes\n").unwrap();
        assert_eq!(listed["accum"], vec![
            ("a".to_string(), "koO".to_string()),
            ("k".to_string(), "koO".to_string())
        ]);
    }

    #[test]
    fn only_plugin_flags_are_taken_from_the_play_arguments() {
        let args: Vec<String> = ["-odac", "--opcode-lib=/a/x.dylib", "--opcode-dir=/plugins", "--opcode-lib=", "--opcode-libs=/b", "-m0"]
            .iter().map(|a| a.to_string()).collect();
        assert_eq!(plugin_args_from_cli(&args), vec!["--opcode-lib=/a/x.dylib".to_string(), "--opcode-dir=/plugins".to_string()]);
    }

    #[test]
    fn relative_plugin_paths_are_resolved_from_the_file_folder() {
        let flags = vec![
            ("--opcode-lib".to_string(), "libs/a.dylib,/abs/b.dylib".to_string()),
            ("--opcode-dir".to_string(), "plugins".to_string())
        ];
        let base = Path::new("/project");
        assert_eq!(plugin_args_from_options(&flags, Some(base)), vec![
            format!("--opcode-lib={},/abs/b.dylib", base.join("libs/a.dylib").display()),
            format!("--opcode-dir={}", base.join("plugins").display())
        ]);
        assert_eq!(plugin_args_from_options(&flags[1..], None), vec!["--opcode-dir=plugins".to_string()]);
    }

    #[test]
    fn listing_stamps_change_when_a_plugin_library_changes() {
        let dir = env::temp_dir().join(format!("csound-lsp-stamps-test-{}", process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lib = dir.join("libx.dylib");
        let args = vec![format!("--opcode-lib={},/missing/liby.dylib", lib.display())];

        let missing = listing_stamps("/missing/csound", &args);
        assert_eq!(missing, vec![None, None, None]);

        std::fs::write(&lib, "a").unwrap();
        let built = listing_stamps("/missing/csound", &args);
        assert!(built[1].is_some(), "an existing library has a stamp");

        let file = std::fs::OpenOptions::new().write(true).open(&lib).unwrap();
        file.set_modified(SystemTime::now() + Duration::from_secs(60)).unwrap();
        assert_ne!(listing_stamps("/missing/csound", &args), built, "a rebuilt library asks Csound again");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bare_executable_names_are_looked_up_in_path() {
        assert!(resolve_executable(if cfg!(windows) { "cmd" } else { "sh" }).is_some());
        assert!(resolve_executable("surely-not-an-installed-program").is_none());
        assert_eq!(resolve_executable("/abs/csound"), Some(PathBuf::from("/abs/csound")));
    }

    #[test]
    fn the_last_listing_is_cached_for_the_next_start() {
        let dir = env::temp_dir().join(format!("csound-lsp-cache-test-{}", process::id()));
        assert!(load_listing_cache(&dir).is_none());

        let listed = parse_opcode_list(LISTING).unwrap();
        save_listing_cache(&dir, &listed).unwrap();
        let (source, cached) = load_listing_cache(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(cached, listed);
        assert_eq!(source, format!("{} (last listing)", INSTALLED_CSOUND));
    }

    #[test]
    fn csmeta_plugin_specs() {
        let (name, c) = parse_csmeta_plugin("else").unwrap();
        assert_eq!(name, "else");
        assert!(c.is_empty());

        let (name, c) = parse_csmeta_plugin("klib>=0.1,<0.2").unwrap();
        assert_eq!(name, "klib");
        assert_eq!(c, vec![(VersionOp::VGreaterEqual, PVersion::new("0.1")), (VersionOp::VLess, PVersion::new("0.2"))]);

        let (name, c) = parse_csmeta_plugin(" my-plug.x == 1.2.3 ").unwrap();
        assert_eq!(name, "my-plug.x");
        assert_eq!(c, vec![(VersionOp::VEqual, PVersion::new("1.2.3"))]);

        for bad in ["", "klib!=1.0", "klib~=1.0", "klib===1.0", "klib>=", "klib>=0.1,", "klib 1.0", "-klib", "klib>=1.0.0.1"] {
            assert!(parse_csmeta_plugin(bad).is_err(), "<{}> should be rejected", bad);
        }
    }

    #[test]
    fn csmeta_version_constraints() {
        let (name, constraints) = parse_csmeta_plugin("klib>=0.1,<0.2").unwrap();
        let p = CsMetaPlugin { name, constraints, span: 0..0 };
        assert!(p.accepts(&PVersion::new("0.1.0")));
        assert!(p.accepts(&PVersion::new("0.1.9")));
        assert!(!p.accepts(&PVersion::new("0.2.0")));
        assert!(!p.accepts(&PVersion::new("0.0.9")));

        let (name, constraints) = parse_csmeta_plugin("else").unwrap();
        assert!(CsMetaPlugin { name, constraints, span: 0..0 }.accepts(&PVersion::new("9.9.9")));

        assert!(VersionOp::VLessEqual.matches(&PVersion::new("1.0"), &PVersion::new("1.0.0")));
        assert!(!VersionOp::VGreater.matches(&PVersion::new("1.0"), &PVersion::new("1.0")));
    }

    #[test]
    fn csmeta_block_parsing() {
        let content = "\nplugins = [\"klib>=0.1,<0.2\", \"else\", \"bad!=1\", \"else\"]\n";
        let offset = 100;
        let (plugins, errors) = parse_csmeta(content, offset);

        assert_eq!(plugins.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), vec!["klib", "else"]);
        let klib = &plugins[0];
        assert_eq!(&content[klib.span.start - offset..klib.span.end - offset], "\"klib>=0.1,<0.2\"");

        assert_eq!(errors.len(), 2);
        assert!(errors[0].message.contains("<bad>: <!=1>"));
        assert_eq!(&content[errors[0].span.start - offset..errors[0].span.end - offset], "\"bad!=1\"");
        assert!(errors[1].message.contains("Duplicate plugin"));

        let (plugins, errors) = parse_csmeta("plugins = [\"klib\"", 0);
        assert!(plugins.is_empty());
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.starts_with("Invalid CsMeta TOML"));

        let (plugins, errors) = parse_csmeta("\n  \n", 0);
        assert!(plugins.is_empty() && errors.is_empty());
    }
}
