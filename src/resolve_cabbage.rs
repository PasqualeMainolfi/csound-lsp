// Cabbage registers its opcodes and struct types inside CabbageApp, so `csound --list-opcodes` never sees them.
// Since rorywalsh/cabbage#181 CabbageApp writes `opcodes.json` next to itself, and vscabbage ships it in
// `<extension>/src/CabbageBinaries/`. The extension folder is found through the settings file that
// vscabbage shares with CabbageApp (`currentConfig.jsSourceDir[0]` = `<extension>/src`).

use crate::parser::UserDefinedType;
use crate::resolve_plugins::{ ListedOpcodes, ListedStructs };
use serde::Deserialize;
use serde_json::Value;
use std::path::{ Path, PathBuf };
use std::time::SystemTime;

pub const CABBAGE_MANIFEST: &str = "opcodes.json";
const CABBAGE_BINARIES_DIR: &str = "CabbageBinaries";
// what manifests before rorywalsh/cabbage#185 write without -DCABBAGE_VERSION, and the fallback of the
// version fields: not a real version (since #185, development builds are `0.0.100-dev+<sha>`)
const PLACEHOLDER_VERSIONS: [&str; 2] = ["0.0.100", "unknown"];

pub fn is_cabbage_opcode(name: &str) -> bool {
    name.starts_with("cabbage")
}

fn app_name() -> &'static str {
    if cfg!(windows) { "CabbageApp.exe" } else { "CabbageApp" }
}

// Where vscabbage and CabbageApp keep their shared settings (vscabbage `Settings.getCabbageSettingsFilePath`).
pub fn settings_file() -> Option<PathBuf> {
    let home = dirs_home()?;
    if cfg!(target_os = "macos") {
        Some(home.join("Library").join("Application Support").join("Cabbage").join("settings.json"))
    } else if cfg!(windows) {
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(|| home.join("AppData").join("Local"));
        Some(local.join("Cabbage").join("settings.json"))
    } else {
        Some(home.join(".config").join("Cabbage").join("settings.json"))
    }
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
}

// `currentConfig.jsSourceDir` is an array (older settings: a string); the first entry is the extension in use.
fn js_source_dir(settings: &Value) -> Option<PathBuf> {
    let dirs = settings.get("currentConfig")?.get("jsSourceDir")?;
    let dir = match dirs {
        Value::Array(dirs) => dirs.first()?.as_str()?,
        Value::String(dir) => dir.as_str(),
        _ => return None
    };
    let dir = dir.trim();
    (!dir.is_empty()).then(|| PathBuf::from(dir))
}

// The folder that holds CabbageApp: the `cabbage.pathToCabbageBinary` setting of vscabbage when set,
// else `<extension>/src/CabbageBinaries`. Also returns the extension `src` folder, when known.
fn locate(binary_dir: Option<&Path>, settings_file: Option<&Path>) -> (Option<PathBuf>, Option<PathBuf>) {
    let src_dir = settings_file
        .and_then(|f| std::fs::read_to_string(f).ok())
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| js_source_dir(&v));

    let binaries = match binary_dir {
        Some(dir) => Some(dir.to_path_buf()),
        None => src_dir.as_ref().map(|src| src.join(CABBAGE_BINARIES_DIR))
    };
    (binaries, src_dir)
}

// CabbageApp is versioned apart from vscabbage, and one CabbageApp build can ship with several extension
// releases (rorywalsh/cabbage#185): both versions are kept, for display only.
#[derive(Debug, Clone)]
pub struct CabbageInstall {
    pub binaries_dir: PathBuf,
    // vscabbage release (e.g. "3.0.83-beta"), unknown for a custom binary folder
    pub extension_version: Option<String>,
    // None: a Cabbage build without the manifest, its opcodes are then taken from the manual
    pub manifest: Option<CabbageManifest>
}

impl CabbageInstall {
    // CabbageApp backend version from the manifest (e.g. "3.1.0", "0.0.100-dev+abc1234")
    pub fn app_version(&self) -> Option<&str> {
        self.manifest.as_ref().and_then(|m| m.version.as_deref())
    }

    // "Cabbage 3.0.83-beta (CabbageApp 0.0.100-dev+abc1234)"
    pub fn label(&self) -> String {
        let mut label = "Cabbage".to_string();
        if let Some(v) = &self.extension_version {
            label.push_str(&format!(" {}", v));
        }
        if let Some(v) = self.app_version() {
            label.push_str(&format!(" (CabbageApp {})", v));
        }
        label
    }

    // "commit abc1234, built 2026-12-09T14:30:00Z", for the log
    pub fn build_info(&self) -> Option<String> {
        let m = self.manifest.as_ref()?;
        let parts: Vec<String> = [
            m.git_commit.as_ref().map(|c| format!("commit {}", c)),
            m.build_date.as_ref().map(|d| format!("built {}", d))
        ].into_iter().flatten().collect();
        (!parts.is_empty()).then(|| parts.join(", "))
    }

    // false only when the manifest is there and does not list it
    pub fn has_opcode(&self, name: &str) -> bool {
        self.manifest.as_ref().map_or(true, |m| m.opcodes.contains_key(name))
    }
}

#[derive(Debug, Clone, Default)]
pub struct CabbageManifest {
    pub version: Option<String>,
    pub git_commit: Option<String>,
    pub build_date: Option<String>,
    pub opcodes: ListedOpcodes,
    pub structs: ListedStructs
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawManifest {
    #[serde(default)]
    version: Option<String>,
    // since rorywalsh/cabbage#185
    #[serde(default)]
    git_commit: Option<String>,
    #[serde(default)]
    build_date: Option<String>,
    #[serde(default)]
    opcodes: Vec<RawOpcode>,
    #[serde(default)]
    structs: Vec<RawStruct>
}

#[derive(Deserialize)]
struct RawOpcode {
    name: String,
    #[serde(default)]
    outypes: String,
    #[serde(default)]
    intypes: String
}

#[derive(Deserialize)]
struct RawStruct {
    name: String,
    members: Vec<(String, String)>
}

// `{ "schemaVersion": 1, "version": "...", "gitCommit": "...", "buildDate": "...",
//    "opcodes": [{ "name", "outypes", "intypes" }], "structs": [{ "name", "members": [["val", "k"], ...] }] }`,
// types in the notation of `--list-opcodes1`
pub fn parse_manifest(json: &str) -> serde_json::Result<CabbageManifest> {
    let raw = serde_json::from_str::<RawManifest>(json)?;

    let mut opcodes = ListedOpcodes::new();
    for op in raw.opcodes {
        let signature = (op.outypes, op.intypes);
        // an overload registered for i and k time is listed twice
        let signatures = opcodes.entry(op.name).or_default();
        if !signatures.contains(&signature) {
            signatures.push(signature);
        }
    }

    let structs = raw.structs.into_iter()
        .filter(|s| !s.members.is_empty())
        .map(|s| {
            let members = s.members.iter().map(|(n, t)| format!("{}:{}", n, t)).collect::<Vec<_>>().join(", ");
            let mut udt = UserDefinedType::new();
            udt.udt_format = format!("struct {} {}", s.name, members);
            udt.udt_name = s.name.clone();
            udt.udt_members = Some(s.members);
            udt.from_plugin = true;
            udt.source = Some("Cabbage".to_string());
            (s.name, udt)
        })
        .collect();

    let known = |v: Option<String>| v.map(|v| v.trim().to_string()).filter(|v| is_real_version(v));
    Ok(CabbageManifest {
        version: known(raw.version),
        git_commit: known(raw.git_commit),
        build_date: known(raw.build_date),
        opcodes,
        structs
    })
}

fn is_real_version(v: &str) -> bool {
    let v = v.trim();
    !v.is_empty() && !PLACEHOLDER_VERSIONS.contains(&v)
}

// vscabbage CI stamps its release in `<extension>/package.json`
fn extension_version(src_dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(src_dir.parent()?.join("package.json")).ok()?;
    let version = serde_json::from_str::<Value>(&text).ok()?.get("version")?.as_str()?.trim().to_string();
    (is_real_version(&version) && version != "0.0.1").then_some(version)
}

// The installed Cabbage, or the reason it was not found.
pub fn find_cabbage(binary_dir: Option<&Path>) -> Result<CabbageInstall, String> {
    find_cabbage_with(binary_dir, settings_file().as_deref())
}

fn find_cabbage_with(binary_dir: Option<&Path>, settings_file: Option<&Path>) -> Result<CabbageInstall, String> {
    let (binaries, src_dir) = locate(binary_dir, settings_file);
    let binaries_dir = binaries.ok_or_else(|| "no Cabbage settings file".to_string())?;
    if !binaries_dir.join(app_name()).is_file() {
        return Err(format!("{} not found in {}", app_name(), binaries_dir.display()));
    }

    let manifest = match std::fs::read_to_string(binaries_dir.join(CABBAGE_MANIFEST)) {
        Ok(json) => Some(parse_manifest(&json).map_err(|e| format!("invalid {}: {}", CABBAGE_MANIFEST, e))?),
        Err(_) => None
    };

    // a custom binary folder is not the build shipped with the extension
    let extension_version = src_dir.as_deref().filter(|_| binary_dir.is_none()).and_then(extension_version);

    Ok(CabbageInstall { binaries_dir, extension_version, manifest })
}

// Files whose change means Cabbage must be looked for again.
pub fn cabbage_stamps(binary_dir: Option<&Path>) -> Vec<(PathBuf, Option<SystemTime>)> {
    let settings = settings_file();
    let (binaries, _) = locate(binary_dir, settings.as_deref());
    let mut files: Vec<PathBuf> = settings.into_iter().collect();
    if let Some(dir) = binaries {
        files.push(dir.join(app_name()));
        files.push(dir.join(CABBAGE_MANIFEST));
    }
    files.into_iter()
        .map(|f| {
            let modified = std::fs::metadata(&f).and_then(|m| m.modified()).ok();
            (f, modified)
        })
        .collect()
}

// `{ "cabbage": { "pathToCabbageBinary": "..." } }`, the vscabbage setting forwarded by the editor
pub fn binary_dir_from_json(value: Option<&Value>) -> Option<PathBuf> {
    let dir = value?.get("cabbage")?.get("pathToCabbageBinary")?.as_str()?.trim();
    (!dir.is_empty()).then(|| PathBuf::from(dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = r#"{
      "schemaVersion": 1,
      "version": "0.0.100",
      "opcodes": [
        { "name": "cabbageGetValue", "outypes": "k", "intypes": "S" },
        { "name": "cabbageGetValue", "outypes": ":CabbageNumTrig;", "intypes": "S" },
        { "name": "cabbageJsonGet", "outypes": "S", "intypes": "SS" },
        { "name": "cabbageJsonGet", "outypes": "S", "intypes": "SS" },
        { "name": "cabbageJoinPath", "outypes": "S", "intypes": "SW" }
      ],
      "structs": [
        { "name": "CabbageNumTrig", "members": [["val", "k"], ["trig", "k"]] }
      ]
    }"#;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("csound-lsp-cabbage-test-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // <root>/settings.json -> <root>/ext/src, with CabbageApp and the manifest in src/CabbageBinaries
    fn fake_install(name: &str, manifest: Option<&str>, package_version: &str) -> (PathBuf, PathBuf) {
        let root = temp_dir(name);
        let src = root.join("ext").join("src");
        let binaries = src.join(CABBAGE_BINARIES_DIR);
        std::fs::create_dir_all(&binaries).unwrap();
        std::fs::write(binaries.join(app_name()), b"").unwrap();
        if let Some(m) = manifest {
            std::fs::write(binaries.join(CABBAGE_MANIFEST), m).unwrap();
        }
        std::fs::write(root.join("ext").join("package.json"), format!(r#"{{ "name": "vscabbage", "version": "{}" }}"#, package_version)).unwrap();

        let settings = root.join("settings.json");
        let settings_json = serde_json::json!({ "currentConfig": { "jsSourceDir": [src.to_string_lossy(), "/old/path"] } });
        std::fs::write(&settings, settings_json.to_string()).unwrap();
        (root, settings)
    }

    #[test]
    fn manifest_is_parsed() {
        let m = parse_manifest(MANIFEST).unwrap();
        assert_eq!(m.version, None, "0.0.100 is the CMake placeholder");
        assert_eq!(m.opcodes["cabbageGetValue"], vec![
            ("k".to_string(), "S".to_string()),
            (":CabbageNumTrig;".to_string(), "S".to_string())
        ]);
        assert_eq!(m.opcodes["cabbageJsonGet"].len(), 1, "duplicate i/k overloads are listed once");

        let udt = &m.structs["CabbageNumTrig"];
        assert_eq!(udt.udt_format, "struct CabbageNumTrig val:k, trig:k");
        assert_eq!(udt.hover_title(), "Cabbage Type");

        assert_eq!((m.git_commit.clone(), m.build_date.clone()), (None, None), "fields added by cabbage#185");

        let real = parse_manifest(r#"{ "version": "3.1.0", "opcodes": [] }"#).unwrap();
        assert_eq!(real.version.as_deref(), Some("3.1.0"));

        let dev = parse_manifest(r#"{ "version": "0.0.100-dev+abc1234", "gitCommit": "abc1234",
            "buildDate": "2026-12-09T14:30:00Z", "opcodes": [] }"#).unwrap();
        assert_eq!(dev.version.as_deref(), Some("0.0.100-dev+abc1234"), "a development build is a real version");
        assert_eq!(dev.git_commit.as_deref(), Some("abc1234"));
        assert_eq!(dev.build_date.as_deref(), Some("2026-12-09T14:30:00Z"));

        let unknown = parse_manifest(r#"{ "version": "unknown", "gitCommit": "unknown", "buildDate": "unknown" }"#).unwrap();
        assert_eq!((unknown.version, unknown.git_commit, unknown.build_date), (None, None, None));
        assert!(parse_manifest("{ \"opcodes\": 3 }").is_err());
    }

    #[test]
    fn cabbage_is_found_from_its_settings() {
        let (root, settings) = fake_install("found", Some(MANIFEST), "3.0.83-beta");
        let install = find_cabbage_with(None, Some(&settings)).unwrap();
        assert_eq!(install.extension_version.as_deref(), Some("3.0.83-beta"));
        assert_eq!(install.app_version(), None, "0.0.100 is the old placeholder");
        assert_eq!(install.label(), "Cabbage 3.0.83-beta");
        assert_eq!(install.build_info(), None);
        assert!(install.has_opcode("cabbageJoinPath"));
        assert!(!install.has_opcode("cabbageGetWidgets"), "not registered by this CabbageApp");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cabbage_without_manifest_accepts_every_opcode() {
        let (root, settings) = fake_install("nomanifest", None, "0.0.1");
        let install = find_cabbage_with(None, Some(&settings)).unwrap();
        assert_eq!(install.extension_version, None, "0.0.1 is the package.json of the repository, not a release");
        assert_eq!(install.label(), "Cabbage");
        assert!(install.manifest.is_none());
        assert!(install.has_opcode("cabbageAnything"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cabbage_not_installed() {
        let root = temp_dir("missing");
        assert!(find_cabbage_with(None, Some(&root.join("settings.json"))).is_err(), "no settings file");

        let (root2, settings) = fake_install("noapp", Some(MANIFEST), "3.0.83-beta");
        std::fs::remove_file(root2.join("ext/src").join(CABBAGE_BINARIES_DIR).join(app_name())).unwrap();
        let err = find_cabbage_with(None, Some(&settings)).unwrap_err();
        assert!(err.contains("not found"), "{}", err);

        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(root2).unwrap();
    }

    #[test]
    fn custom_binary_folder_wins() {
        let (root, settings) = fake_install("custom", None, "3.0.83-beta");
        let custom = root.join("build");
        std::fs::create_dir_all(&custom).unwrap();
        std::fs::write(custom.join(app_name()), b"").unwrap();
        let manifest = MANIFEST.replace(r#""version": "0.0.100","#,
            r#""version": "0.0.100-dev+abc1234", "gitCommit": "abc1234", "buildDate": "2026-12-09T14:30:00Z","#);
        std::fs::write(custom.join(CABBAGE_MANIFEST), manifest).unwrap();

        let install = find_cabbage_with(Some(&custom), Some(&settings)).unwrap();
        assert_eq!(install.binaries_dir, custom);
        assert_eq!(install.extension_version, None, "a custom build is not the extension release");
        assert_eq!(install.label(), "Cabbage (CabbageApp 0.0.100-dev+abc1234)");
        assert_eq!(install.build_info().as_deref(), Some("commit abc1234, built 2026-12-09T14:30:00Z"));
        assert!(install.manifest.is_some());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn binary_dir_setting() {
        let v = serde_json::json!({ "cabbage": { "pathToCabbageBinary": " /opt/cabbage " } });
        assert_eq!(binary_dir_from_json(Some(&v)), Some(PathBuf::from("/opt/cabbage")));
        let empty = serde_json::json!({ "cabbage": { "pathToCabbageBinary": "" } });
        assert_eq!(binary_dir_from_json(Some(&empty)), None);
        assert_eq!(binary_dir_from_json(None), None);
    }
}
