// Quick fix "Declare plugin in <CsMeta>": on an opcode of an installed plugin that the <CsMeta> block
// of the .csd does not list, adds the plugin to `plugins = [...]`, or writes the block.
// Only a .csd has <CsMeta> (csound/csound#3792): .orc and .udo files get no action.

use crate::{ parser, utils };
use ropey::Rope;
use serde::Deserialize;
use tower_lsp::lsp_types::TextEdit;
use tree_sitter::{ Node, Tree };

// `libklib.dylib`, `libklib.so`, `klib.dll`, `klib` -> `klib`: the plugin name is the library one
pub fn plugin_name_from_lib(libname: &str) -> String {
    let name = ["dylib", "so", "dll"].iter()
        .find_map(|ext| libname.strip_suffix(&format!(".{}", ext)))
        .unwrap_or(libname);
    name.strip_prefix("lib").filter(|n| !n.is_empty()).unwrap_or(name).to_string()
}

#[derive(Deserialize)]
struct CsMetaArray {
    plugins: Option<toml::Spanned<Vec<toml::Spanned<String>>>>
}

// text to insert at a byte offset of the document
#[derive(Debug, PartialEq)]
pub struct Insertion {
    pub at: usize,
    pub text: String
}

fn csd_file(tree: &Tree) -> Option<Node<'_>> {
    let root = tree.root_node();
    let mut cursor = root.walk();
    let csd = root.children(&mut cursor).find(|n| n.kind() == "csd_file");
    csd
}

fn csmeta_block<'a>(csd: Node<'a>) -> Option<Node<'a>> {
    let mut cursor = csd.walk();
    let block = csd.children(&mut cursor)
        .filter(|n| n.kind() == "csd_element")
        .find_map(|e| e.named_child(0).filter(|c| c.kind() == "csmeta_block"));
    block
}

// Where and what to write so that <CsMeta> lists `spec` (e.g. "klib").
// None when the file is not a .csd, the plugin is already declared, or the block is not valid TOML
// (its errors are reported by the diagnostics, an edit could make it worse).
pub fn declare_plugin(text: &str, tree: &Tree, name: &str, spec: &str) -> Option<Insertion> {
    let csd = csd_file(tree)?;
    let quoted = format!("\"{}\"", spec);

    let Some(block) = csmeta_block(csd) else {
        // no block: right after <CsoundSynthesizer>
        let mut cursor = csd.walk();
        let start = csd.children(&mut cursor).find(|n| n.kind() == "tag_synthesizer_start")?;
        return Some(Insertion { at: start.end_byte(), text: format!("\n<CsMeta>\nplugins = [{}]\n</CsMeta>", quoted) });
    };

    let start_tag = block.child_by_field_name("csmeta_start_tag")?;
    let end_tag = block.child_by_field_name("csmeta_end_tag")?;
    let content_start = start_tag.end_byte();
    let content = text.get(content_start..end_tag.start_byte())?;

    let meta = toml::from_str::<CsMetaArray>(content).ok()?;
    let Some(plugins) = meta.plugins else {
        // a block without the key: a new line before </CsMeta>
        let newline = if content.ends_with('\n') { "" } else { "\n" };
        return Some(Insertion { at: end_tag.start_byte(), text: format!("{}plugins = [{}]\n", newline, quoted) });
    };

    let declared = plugins.get_ref().iter().any(|entry| {
        crate::resolve_plugins::parse_csmeta_plugin(entry.get_ref()).map_or(false, |(n, _)| n == name)
    });
    if declared { return None; }

    match plugins.get_ref().last() {
        // after the last entry, so a trailing comma or a multiline array stay as they are
        Some(last) => Some(Insertion { at: content_start + last.span().end, text: format!(", {}", quoted) }),
        // `[]`: inside the brackets
        None => Some(Insertion { at: content_start + plugins.span().start + 1, text: quoted })
    }
}

// The edit that declares plugin `name` in <CsMeta>, in LSP (UTF-16) coordinates.
pub fn declare_plugin_edit(text: &str, rope: &Rope, tree: &Tree, name: &str) -> Option<TextEdit> {
    let insertion = declare_plugin(text, tree, name, name)?;
    let at = parser::get_byte_span_range(text, &(insertion.at..insertion.at));
    Some(TextEdit { range: utils::range_to_utf16(rope, at), new_text: insertion.text })
}

// Message of the diagnostic on an opcode whose plugin is not declared: the code action finds it by this text.
pub fn undeclared_plugin_message(name: &str) -> String {
    format!("Plugin \"{}\" is not declared in <CsMeta>", name)
}

// The opcode name under the cursor, without its type annotation (`moogladder2:a` -> `moogladder2`).
pub fn opcode_at<'a>(node: Node<'a>, text: &String) -> Option<String> {
    if node.kind() != "opcode_name" { return None; }
    let name = parser::get_node_name(node, text)?;
    Some(name.split(':').next().unwrap_or(&name).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(text: &str, name: &str) -> Option<String> {
        let parsed = parser::parse_doc(text, None);
        let ins = declare_plugin(text, &parsed.tree, name, name)?;
        Some(format!("{}{}{}", &text[..ins.at], ins.text, &text[ins.at..]))
    }

    const BODY: &str = "<CsInstruments>\ninstr 1\n  aout moogladder2 0, 1000, 0.5\nendin\n</CsInstruments>\n</CsoundSynthesizer>\n";

    #[test]
    fn plugin_names() {
        assert_eq!(plugin_name_from_lib("libklib.dylib"), "klib");
        assert_eq!(plugin_name_from_lib("libklib.so"), "klib");
        assert_eq!(plugin_name_from_lib("klib.dll"), "klib");
        assert_eq!(plugin_name_from_lib("else"), "else");
        assert_eq!(plugin_name_from_lib("lib.dylib"), "lib");
    }

    #[test]
    fn block_is_written_after_the_synthesizer_tag() {
        let text = format!("<CsoundSynthesizer>\n{}", BODY);
        assert_eq!(apply(&text, "klib").unwrap(), format!("<CsoundSynthesizer>\n<CsMeta>\nplugins = [\"klib\"]\n</CsMeta>\n{}", BODY));
    }

    #[test]
    fn plugin_is_added_to_the_array() {
        let text = format!("<CsoundSynthesizer>\n<CsMeta>\nplugins = [\"else\"]\n</CsMeta>\n{}", BODY);
        assert!(apply(&text, "klib").unwrap().contains("plugins = [\"else\", \"klib\"]\n</CsMeta>"));

        let multiline = format!("<CsoundSynthesizer>\n<CsMeta>\nplugins = [\n  \"else>=1.0,<2\",\n]\n</CsMeta>\n{}", BODY);
        assert!(apply(&multiline, "klib").unwrap().contains("plugins = [\n  \"else>=1.0,<2\", \"klib\",\n]"));

        let empty = format!("<CsoundSynthesizer>\n<CsMeta>\nplugins = []\n</CsMeta>\n{}", BODY);
        assert!(apply(&empty, "klib").unwrap().contains("plugins = [\"klib\"]"));
    }

    #[test]
    fn key_is_added_to_a_block_without_it() {
        let text = format!("<CsoundSynthesizer>\n<CsMeta>\nother = 1\n</CsMeta>\n{}", BODY);
        assert!(apply(&text, "klib").unwrap().contains("<CsMeta>\nother = 1\nplugins = [\"klib\"]\n</CsMeta>"));

        let inline = format!("<CsoundSynthesizer>\n<CsMeta></CsMeta>\n{}", BODY);
        assert!(apply(&inline, "klib").unwrap().contains("<CsMeta>\nplugins = [\"klib\"]\n</CsMeta>"));
    }

    #[test]
    fn no_action() {
        let declared = format!("<CsoundSynthesizer>\n<CsMeta>\nplugins = [\"klib>=0.1,<0.2\"]\n</CsMeta>\n{}", BODY);
        assert_eq!(apply(&declared, "klib"), None, "already declared, with a version");

        let broken = format!("<CsoundSynthesizer>\n<CsMeta>\nplugins = [\"else\"\n</CsMeta>\n{}", BODY);
        assert_eq!(apply(&broken, "klib"), None, "invalid TOML is left to the diagnostics");

        assert_eq!(apply("instr 1\n  aout moogladder2 0, 1000, 0.5\nendin\n", "klib"), None, "an .orc has no <CsMeta>");
    }
}
