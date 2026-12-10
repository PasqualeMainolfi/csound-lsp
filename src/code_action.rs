// Quick fix "Declare plugin in <CsMeta>": on an opcode of an installed plugin that the file does not
// declare, adds the plugin to `plugins = [...]`, or writes the block (csound/csound#3792):
// <CsMeta> in a .csd, a `/*<CsMeta> ... */` comment at the top of .orc/.udo/.instr/.inc files.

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

fn meta_file<'a>(tree: &'a Tree, mode: &'a str) -> Option<Node<'a>> {
    let root = tree.root_node();
    let mut cursor = root.walk();
    let csd = root.children(&mut cursor).find(|n| n.kind() == mode);
    csd
}

fn csmeta_comment_block(tree: &Tree) -> Option<Node<'_>> {
    let root = tree.root_node();
    let mut cursor = root.walk();
    let childrens: Vec<Node> = root.children(&mut cursor).collect();
    if childrens.iter().any(|n| n.kind() == "csd_file") { return None }
    childrens.into_iter().find(|n| n.kind() == "csmeta_block_comment")
}

fn csmeta_block<'a>(csd: Node<'a>) -> Option<Node<'a>> {
    let mut cursor = csd.walk();
    let block = csd.children(&mut cursor)
        .filter(|n| n.kind() == "csd_element")
        .find_map(|e| e.named_child(0).filter(|c| c.kind() == "csmeta_block"));
    block
}

fn declare_plugin_comment(text: &str, tree: &Tree, name: &str, spec: &str) -> Option<Insertion> {
    // a .csd with syntax errors can lose its csd_file node: never write the comment block there
    if text.contains("<CsoundSynthesizer") { return None }
    let quoted = format!("\"{}\"", spec);

    let Some(block) = csmeta_comment_block(tree) else {
        return Some(Insertion { at: 0, text: format!("/*<CsMeta>\nplugins = [{}]\n*/\n", quoted) });
    };

    let (content_start, content) = match block.child_by_field_name("content") {
        Some(c) => (c.start_byte(), text.get(c.byte_range())?),
        None => {
            let start_tag = block.child_by_field_name("csmeta_comment_start_tag")?;
            return Some(Insertion { at: start_tag.end_byte(), text: format!("\nplugins = [{}]\n", quoted) });
        }
    };

    let meta = toml::from_str::<CsMetaArray>(content).ok()?;
    let Some(plugins) = meta.plugins else {
        return Some(Insertion { at: content_start, text: format!("\nplugins = [{}]\n", quoted) });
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

fn declare_plugin_csd(text: &str, csd: Node<'_>, name: &str, spec: &str) -> Option<Insertion> {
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

// Where and what to write so that the file declares `spec` (e.g. "klib").
// None when the plugin is already declared or the block is not valid TOML
// (its errors are reported by the diagnostics, an edit could make it worse).
pub fn declare_plugin(text: &str, tree: &Tree, name: &str, spec: &str) -> Option<Insertion> {
    match meta_file(tree, "csd_file") {
        Some(csd) => declare_plugin_csd(text, csd, name, spec),
        None => declare_plugin_comment(text, tree, name, spec)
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
    }

    #[test]
    fn comment_block_in_legacy_file() {
        let orc = "instr 1\n  aout moogladder2 0, 1000, 0.5\nendin\n";
        assert_eq!(apply(orc, "klib").unwrap(), format!("/*<CsMeta>\nplugins = [\"klib\"]\n*/\n{}", orc));

        let block = format!("/*<CsMeta>\nplugins = [\"else\"]\n*/\n{}", orc);
        assert!(apply(&block, "klib").unwrap().starts_with("/*<CsMeta>\nplugins = [\"else\", \"klib\"]\n*/"));

        let empty = format!("/*<CsMeta>*/\n{}", orc);
        assert!(apply(&empty, "klib").unwrap().starts_with("/*<CsMeta>\nplugins = [\"klib\"]\n*/"));

        let without_key = format!("/*<CsMeta>\n*/\n{}", orc);
        assert!(apply(&without_key, "klib").unwrap().starts_with("/*<CsMeta>\nplugins = [\"klib\"]\n\n*/"));

        let declared = format!("/*<CsMeta>\nplugins = [\"klib\"]\n*/\n{}", orc);
        assert_eq!(apply(&declared, "klib"), None, "already declared");

        // missing endin: the tree has no csd_file node
        let broken_csd = "<CsoundSynthesizer>\n<CsInstruments>\ninstr 1\n  a1 moogladder2 0, 1000, 0.5\n</CsInstruments>\n</CsoundSynthesizer>\n";
        assert_eq!(apply(broken_csd, "klib"), None, "never a comment block in a .csd");
    }
}
