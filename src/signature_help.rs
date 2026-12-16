// Signature help: the opcode called at the cursor, the argument being typed,
// and the signatures of the opcode from the UDOs, the manual, the plugins or the Csound listing.
use crate::parser::{ Udo, UdoType };

use std::collections::HashMap;

use tower_lsp::lsp_types::{
    Documentation,
    ParameterInformation,
    ParameterLabel,
    SignatureHelp,
    SignatureInformation
};

// lines read before the cursor: a call can be split over lines (`\`, or inside its parentheses)
const WINDOW_LINES: usize = 20;
// overloads listed by Csound can be dozens (arithmetic, casts)
const MAX_SIGNATURES: usize = 20;
// single type letters of variables and signatures
const RATES: &str = "aikSfw";
// optional inputs of an opcode entry (o p q v j h at i-time, O J V P at k-rate)
const OPTIONAL_TYPES: &str = "opqvjhOJVP";
// inputs that take any number of arguments
const VARIADIC_TYPES: &str = "mMNnWyzZ*.";

// statement words that have a manual page but take no arguments list
const KEYWORDS: [&str; 22] = [
    "instr", "endin", "opcode", "endop", "struct", "if", "elseif", "else", "endif", "fi",
    "then", "ithen", "kthen", "while", "until", "do", "od", "switch", "case", "default", "endsw", "for"
];

#[derive(Debug, PartialEq)]
pub struct Call {
    pub name: String,
    // index of the argument at the cursor
    pub active: usize,
    // rate of the first output, to pick the overload (`kres` -> k)
    pub output_rate: Option<char>
}

#[derive(Debug, Clone, PartialEq)]
pub struct Sig {
    pub label: String,
    // byte ranges of the parameters in the label
    pub params: Vec<(usize, usize)>,
    // the last parameter repeats
    pub variadic: bool,
    pub output_rate: Option<char>
}

// The text the call is looked for in: the current line up to the cursor and the lines before it.
pub fn window_before(text: &str, offset: usize) -> &str {
    let head = &text[..offset];
    let start = head.rmatch_indices('\n').nth(WINDOW_LINES).map(|(i, _)| i + 1).unwrap_or(0);
    &head[start..]
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '$')
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

// `aout` -> a, `gkx` -> k, `sig:a` -> a, `k[]` -> k; None for struct types and unknown names
pub fn rate_of(word: &str) -> Option<char> {
    let word = word.trim().trim_start_matches('[');
    if let Some((_, ty)) = word.split_once(':') {
        let ty = ty.trim().trim_end_matches("[]");
        let mut chars = ty.chars();
        return match (chars.next(), chars.next()) {
            (Some(c), None) if RATES.contains(c) => Some(c),
            _ => None
        };
    }
    let mut chars = word.chars();
    let first = chars.next()?;
    let rate = if first == 'g' { chars.next()? } else { first };
    RATES.contains(rate).then_some(rate)
}

#[derive(Debug)]
enum Tok {
    Word { text: String, end: usize },
    Comma,
    Eq,
    Group,
    Other
}

struct Frame {
    paren: bool,
    name: Option<String>,
    rate: Option<char>,
    commas: usize
}

fn skip_until(s: &str, from: usize, end: &str) -> Option<usize> {
    s[from..].find(end).map(|i| from + i + end.len())
}

// `oscili:a` -> (oscili, Some(a))
fn split_typed_name(word: &str) -> (String, Option<char>) {
    match word.split_once(':') {
        Some((name, ty)) => (name.to_string(), rate_of(&format!(":{}", ty))),
        None => (word.to_string(), None)
    }
}

fn first_output_rate(tokens: &[Tok]) -> Option<char> {
    tokens.iter().find_map(|t| match t {
        Tok::Word { text, .. } => Some(rate_of(text)),
        _ => None
    }).flatten()
}

// `outs [, outs] =`, the outputs of a call written as `out = opcode(...)`
fn assignment_outputs(tokens: &[Tok]) -> Option<char> {
    let (last, outputs) = tokens.split_last()?;
    if !matches!(last, Tok::Eq) { return None; }
    if !outputs.iter().all(|t| matches!(t, Tok::Word { .. } | Tok::Comma | Tok::Group)) { return None; }
    first_output_rate(outputs)
}

// The opcode called at the end of `before` and the index of the argument there.
// `is_opcode` tells the opcode names from variables, for the classic form `aout oscili kamp, kcps`.
pub fn call_at(before: &str, is_opcode: &dyn Fn(&str) -> bool) -> Option<Call> {
    let known = |name: &str| !KEYWORDS.contains(&name) && is_opcode(name);
    let bytes = before.as_bytes();
    let mut stack: Vec<Frame> = Vec::new();
    // tokens of the statement, outside parentheses and brackets
    let mut tokens: Vec<Tok> = Vec::new();
    // last word at any depth, the name of a call when `(` follows it
    let mut last_word: Option<(String, usize)> = None;
    // last character outside comments, to tell a call continuing on the next line from an unfinished line
    let mut last_char: Option<char> = None;
    let mut i = 0;

    while i < bytes.len() {
        let c = bytes[i] as char;
        let next = bytes.get(i + 1).map(|b| *b as char);
        match c {
            '"' => {
                let mut j = i + 1;
                loop {
                    match bytes.get(j) {
                        None => return None, // cursor in a string
                        Some(b'\\') => j += 2,
                        Some(b'"') => break,
                        Some(_) => j += 1
                    }
                }
                if stack.is_empty() { tokens.push(Tok::Other); }
                last_char = Some('"');
                i = j + 1;
                continue;
            },
            '{' if next == Some('{') => {
                i = skip_until(before, i + 2, "}}")?;
                if stack.is_empty() { tokens.push(Tok::Other); }
                last_char = Some('}');
                continue;
            },
            ';' => {
                i = before[i..].find('\n').map(|n| i + n)?; // the newline is handled next
                continue;
            },
            '/' if next == Some('/') => {
                i = before[i..].find('\n').map(|n| i + n)?;
                continue;
            },
            '/' if next == Some('*') => {
                i = skip_until(before, i + 2, "*/")?;
                continue;
            },
            '\\' => {
                // line continuation
                let rest = &before[i + 1..];
                let blank = rest.len() - rest.trim_start_matches([' ', '\t', '\r']).len();
                if rest[blank..].starts_with('\n') {
                    i += 1 + blank + 1;
                    continue;
                }
                if stack.is_empty() { tokens.push(Tok::Other); }
            },
            '\n' => {
                // a new statement, unless a call goes on after `(`, `[` or `,`
                if stack.is_empty() || !matches!(last_char, Some('(' | '[' | ',')) {
                    stack.clear();
                    tokens.clear();
                    last_word = None;
                }
            },
            '(' => {
                let named = last_word.take().filter(|(_, end)| *end == i);
                let (name, rate) = match named {
                    Some((word, _)) => {
                        if stack.is_empty() { tokens.pop(); }
                        let (name, rate) = split_typed_name(&word);
                        (Some(name), rate)
                    },
                    None => (None, None)
                };
                let rate = if stack.is_empty() { rate.or_else(|| assignment_outputs(&tokens)) } else { rate };
                stack.push(Frame { paren: true, name, rate, commas: 0 });
            },
            '[' => stack.push(Frame { paren: false, name: None, rate: None, commas: 0 }),
            ')' | ']' => {
                if stack.last().is_some_and(|f| f.paren == (c == ')')) {
                    stack.pop();
                    if stack.is_empty() { tokens.push(Tok::Group); }
                }
            },
            ',' => match stack.last_mut() {
                Some(frame) => frame.commas += 1,
                None => tokens.push(Tok::Comma)
            },
            '=' | '<' | '>' | '!' => {
                let double = next == Some('=');
                if stack.is_empty() {
                    tokens.push(if c == '=' && !double { Tok::Eq } else { Tok::Other });
                }
                last_char = Some(c);
                i += if double { 2 } else { 1 };
                continue;
            },
            c if is_word_char(c) => {
                let end = before[i..].find(|c: char| !is_word_char(c)).map(|n| i + n).unwrap_or(before.len());
                let word = before[i..end].to_string();
                if stack.is_empty() { tokens.push(Tok::Word { text: word.clone(), end }); }
                last_word = Some((word, end));
                last_char = before[..end].chars().next_back();
                i = end;
                continue;
            },
            c if c.is_whitespace() => { },
            _ => if stack.is_empty() { tokens.push(Tok::Other); }
        }
        if !c.is_whitespace() { last_char = Some(c); }
        i += 1;
    }

    // innermost call of a known opcode: `oscili(abs(|` is in abs
    for frame in stack.iter().rev() {
        if let Some(name) = frame.name.as_ref().filter(|n| frame.paren && known(n)) {
            return Some(Call { name: name.clone(), active: frame.commas, output_rate: frame.rate });
        }
    }

    // classic form: `outputs opcode inputs`
    let position = tokens.iter().position(|t| match t {
        Tok::Word { text, .. } => known(text),
        _ => false
    })?;
    if !tokens[..position].iter().all(|t| matches!(t, Tok::Word { .. } | Tok::Comma | Tok::Group)) {
        return None;
    }
    let Tok::Word { text, end } = &tokens[position] else { return None };
    // still typing the name: completion's turn
    if *end == before.len() { return None; }
    let active = tokens[position + 1..].iter().filter(|t| matches!(t, Tok::Comma)).count();
    Some(Call { name: text.clone(), active, output_rate: first_output_rate(&tokens[..position]) })
}

// Parameters of `xamp, xcps[, ifn, iphs]`, as byte ranges shifted by `base`.
fn parse_params(args: &str, base: usize) -> (Vec<(usize, usize)>, bool) {
    let mut params = Vec::new();
    let mut variadic = false;
    let mut segments = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in args.char_indices() {
        match c {
            '(' | '{' => depth += 1,
            ')' | '}' => depth -= 1,
            ',' if depth == 0 => {
                segments.push((start, i));
                start = i + 1;
            },
            _ => { }
        }
    }
    segments.push((start, args.len()));

    for (mut s, mut e) in segments {
        if let Some(dots) = args[s..e].find("...") {
            variadic = true;
            e = s + dots;
        }
        while s < e && args[s..e].starts_with(|c: char| c.is_whitespace() || c == '[') {
            s += 1;
        }
        while s < e && !args[s..e].ends_with("[]") && args[s..e].ends_with(|c: char| c.is_whitespace() || c == '[' || c == ']') {
            e -= 1;
        }
        if s < e {
            params.push((base + s, base + e));
        }
    }
    (params, variadic)
}

// the first occurrence of `name` as a whole word
fn find_name(line: &str, name: &str) -> Option<usize> {
    line.match_indices(name).map(|(i, _)| i).find(|&i| {
        let before = line[..i].chars().next_back();
        let after = line[i + name.len()..].chars().next();
        !before.is_some_and(is_name_char) && !after.is_some_and(is_name_char)
    })
}

// One line of a syntax block: `ares = oscili(xamp, xcps[, ifn, iphs])`,
// `kres:k = opcode:k(...)` or `ares oscili xamp, xcps[, ifn, iphs]`.
pub fn parse_syntax_line(name: &str, line: &str) -> Option<Sig> {
    let label = line.split_whitespace().collect::<Vec<_>>().join(" ");
    let at = find_name(&label, name)?;
    let after = &label[at + name.len()..];
    let typed = after.strip_prefix(':')
        .map(|t| t.len() - t.trim_start_matches(is_name_char).len() + 1)
        .unwrap_or(0);

    let (outputs, args_start, args_end) = if after[typed..].starts_with('(') {
        let open = at + name.len() + typed;
        let close = label.rfind(')').filter(|c| *c > open)?;
        (label[..at].trim().trim_end_matches('=').trim(), open + 1, close)
    } else if typed == 0 && (after.is_empty() || after.starts_with(' ')) {
        let start = (at + name.len() + 1).min(label.len());
        (label[..at].trim(), start, label.len())
    } else {
        return None
    };

    let (params, variadic) = parse_params(&label[args_start..args_end], args_start);
    let output_rate = outputs.split(',').next().and_then(rate_of);
    Some(Sig { label, params, variadic, output_rate })
}

// Code lines of the `## Syntax` section of a manual (or plugin) page, continuations joined:
// (Modern tab or untabbed blocks, Classic tab).
fn syntax_lines(page: &str) -> (Vec<String>, Vec<String>) {
    let (mut main, mut classic) = (Vec::new(), Vec::new());
    let mut in_classic = false;
    let mut in_fence = false;
    let mut pending = String::new();
    let section = page.lines()
        .skip_while(|l| !l.trim_start().starts_with("## Syntax"))
        .skip(1)
        .take_while(|l| !l.trim_start().starts_with('#'));
    for line in section {
        let line = line.trim();
        if let Some(tab) = line.strip_prefix("=== ") {
            in_classic = tab == "\"Classic\"";
            continue;
        }
        if line.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence { continue; }
        let line = line.split(';').next().unwrap_or("").trim_end();
        match line.strip_suffix('\\') {
            Some(head) => {
                pending.push_str(head);
                pending.push(' ');
            },
            None => {
                pending.push_str(line);
                let code = std::mem::take(&mut pending);
                if in_classic { classic.push(code) } else { main.push(code) }
            }
        }
    }
    (main, classic)
}

// The opcode called in a modern syntax line: `ar = atsadd(` -> atsadd
fn call_name(line: &str) -> Option<String> {
    let open = line.find('(')?;
    let head = &line[..open];
    let word_start = head.rfind(|c: char| !(is_name_char(c) || c == ':')).map(|i| i + 1).unwrap_or(0);
    let before = head[..word_start].trim_end();
    if !(before.is_empty() || before.ends_with('=')) { return None; }
    let name = head[word_start..].split(':').next()?;
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_').then(|| name.to_string())
}

fn signatures_of(name: &str, lines: &[String]) -> Vec<Sig> {
    let mut sigs: Vec<Sig> = Vec::new();
    for sig in lines.iter().filter_map(|line| parse_syntax_line(name, line)) {
        if !sigs.iter().any(|s| s.label == sig.label) {
            sigs.push(sig);
        }
    }
    sigs
}

// The opcodes documented on a page and their signatures. A page can document several opcodes (harmon2, harmon3, ...)
// and name them differently from its file (ATSadd.md: `atsadd(` in the Modern tab, `ATSadd` in the Classic one);
// the Modern signatures come first, the Classic ones only for names the Modern tab lacks.
pub fn page_signatures(page_name: &str, page: &str) -> Vec<(String, Vec<Sig>)> {
    let (main, classic) = syntax_lines(page);
    let mut names = vec![page_name.to_string()];
    for name in main.iter().filter_map(|l| call_name(l)) {
        if !names.contains(&name) { names.push(name); }
    }
    names.into_iter().filter_map(|name| {
        let mut sigs = signatures_of(&name, &main);
        if sigs.is_empty() { sigs = signatures_of(&name, &classic); }
        (!sigs.is_empty()).then_some((name, sigs))
    }).collect()
}

// opcode -> signatures, from pages given as (page name, page); a name keeps the signatures of its first page
pub fn signature_index<'a>(pages: impl Iterator<Item = (&'a str, &'a str)>) -> HashMap<String, Vec<Sig>> {
    let mut index = HashMap::new();
    for (page_name, page) in pages {
        for (name, sigs) in page_signatures(page_name, page) {
            index.entry(name).or_insert(sigs);
        }
    }
    index
}

// `kki[]o` -> k, k, i[], o; `:Complex;[]` -> Complex[]; `(null)` -> nothing
fn type_tokens(types: &str) -> Vec<String> {
    if types == "(null)" { return Vec::new(); }
    let mut tokens: Vec<String> = Vec::new();
    let mut rest = types;
    while let Some(c) = rest.chars().next() {
        if rest.starts_with("[]") {
            if let Some(last) = tokens.last_mut() { last.push_str("[]"); }
            rest = &rest[2..];
        } else if c == ':' {
            let end = rest.find(';').unwrap_or(rest.len());
            tokens.push(rest[1..end].to_string());
            rest = rest.get(end + 1..).unwrap_or("");
        } else {
            tokens.push(c.to_string());
            rest = &rest[c.len_utf8()..];
        }
    }
    tokens
}

// A signature listed by Csound or written in a legacy UDO: `a = oscili(k, k, [j], [o])`.
pub fn typed_signature(name: &str, outputs: &str, inputs: &str) -> Sig {
    let outputs = type_tokens(outputs);
    let mut label = String::new();
    if !outputs.is_empty() {
        label.push_str(&outputs.join(", "));
        label.push_str(" = ");
    }
    label.push_str(name);
    label.push('(');

    let mut params = Vec::new();
    let mut variadic = false;
    for (i, token) in type_tokens(inputs).iter().enumerate() {
        if i > 0 { label.push_str(", "); }
        let shown = match token.chars().next() {
            Some(c) if token.len() == 1 && OPTIONAL_TYPES.contains(c) => format!("[{}]", token),
            Some(c) if token.len() == 1 && VARIADIC_TYPES.contains(c) => {
                variadic = true;
                format!("{}...", token)
            },
            _ => token.clone()
        };
        params.push((label.len(), label.len() + shown.len()));
        label.push_str(&shown);
    }
    label.push(')');

    let output_rate = outputs.first().and_then(|o| rate_of(o));
    Sig { label, params, variadic, output_rate }
}

pub fn typed_signatures(name: &str, listed: &[(String, String)]) -> Vec<Sig> {
    let mut sigs: Vec<Sig> = Vec::new();
    for (outputs, inputs) in listed {
        let sig = typed_signature(name, outputs, inputs);
        if !sigs.iter().any(|s| s.label == sig.label) {
            sigs.push(sig);
        }
    }
    sigs
}

fn strip_parens(s: &str) -> &str {
    let s = s.trim();
    s.strip_prefix('(').and_then(|s| s.strip_suffix(')')).unwrap_or(s).trim()
}

pub fn udo_signature(name: &str, udo: &Udo) -> Sig {
    match udo.udo_type {
        UdoType::Modern => {
            let inputs = strip_parens(&udo.inputs_text);
            let outputs = strip_parens(&udo.outputs_text);
            let label = format!("{}({}):{}", name, inputs, outputs);
            let (params, variadic) = parse_params(inputs, name.len() + 1);
            let output_rate = outputs.split(',').next().and_then(rate_of);
            Sig { label, params, variadic, output_rate }
        },
        UdoType::Legacy => {
            let none = |t: &str| if matches!(t.trim(), "0" | "void") { String::new() } else { t.trim().to_string() };
            typed_signature(name, &none(&udo.outputs_text), &none(&udo.inputs_text))
        },
        _ => Sig { label: udo.signature.clone(), params: Vec::new(), variadic: false, output_rate: None }
    }
}

fn fits(sig: &Sig, active: usize) -> bool {
    sig.variadic || active < sig.params.len() || (active == 0 && sig.params.is_empty())
}

// The overload with the rate of the outputs and enough parameters, else the closest one.
fn choose(sigs: &[Sig], call: &Call) -> usize {
    let same_rate = |s: &Sig| call.output_rate.is_none() || s.output_rate == call.output_rate;
    // signatures without typed outputs (`abs(var:{i,k,a})`) suit any rate
    let any_rate = |s: &Sig| s.output_rate.is_none();
    sigs.iter().position(|s| same_rate(s) && fits(s, call.active))
        .or_else(|| sigs.iter().position(|s| any_rate(s) && fits(s, call.active)))
        .or_else(|| sigs.iter().position(same_rate))
        .or_else(|| sigs.iter().position(|s| fits(s, call.active)))
        .unwrap_or(0)
}

fn active_param(sig: &Sig, active: usize) -> u32 {
    let index = if sig.variadic && !sig.params.is_empty() { active.min(sig.params.len() - 1) } else { active };
    index as u32
}

fn utf16_offset(s: &str, byte: usize) -> u32 {
    s[..byte].encode_utf16().count() as u32
}

pub fn help(call: &Call, sigs: &[Sig], documentation: Option<&str>) -> Option<SignatureHelp> {
    let sigs = &sigs[..sigs.len().min(MAX_SIGNATURES)];
    if sigs.is_empty() { return None; }
    let chosen = choose(sigs, call);

    let signatures = sigs.iter().map(|sig| SignatureInformation {
        label: sig.label.clone(),
        documentation: documentation.map(|d| Documentation::String(d.to_string())),
        parameters: Some(sig.params.iter().map(|(s, e)| ParameterInformation {
            label: ParameterLabel::LabelOffsets([utf16_offset(&sig.label, *s), utf16_offset(&sig.label, *e)]),
            documentation: None
        }).collect()),
        active_parameter: Some(active_param(sig, call.active))
    }).collect();

    Some(SignatureHelp {
        signatures,
        active_signature: Some(chosen as u32),
        active_parameter: Some(active_param(&sigs[chosen], call.active))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPCODES: [&str; 6] = ["oscili", "abs", "outs", "vco2", "pan2", "instr"];

    fn call(before: &str) -> Option<Call> {
        call_at(before, &|n| OPCODES.contains(&n))
    }

    fn named(before: &str) -> Option<(String, usize)> {
        call(before).map(|c| (c.name, c.active))
    }

    fn params(sig: &Sig) -> Vec<&str> {
        sig.params.iter().map(|(s, e)| &sig.label[*s..*e]).collect()
    }

    #[test]
    fn function_call_counts_top_level_commas() {
        assert_eq!(named("aout = oscili(0.5, abs(k1), "), Some(("oscili".into(), 2)));
        assert_eq!(named("aout = oscili("), Some(("oscili".into(), 0)));
    }

    #[test]
    fn innermost_known_call_wins() {
        assert_eq!(named("aout = oscili(abs("), Some(("abs".into(), 0)));
        assert_eq!(named("aout = oscili(abs(k1), unknown(1, "), Some(("oscili".into(), 1)));
        assert_eq!(named("aout = oscili((1 + 2) * 3, "), Some(("oscili".into(), 1)));
    }

    #[test]
    fn classic_form() {
        assert_eq!(named("aout oscili 0.5, "), Some(("oscili".into(), 1)));
        assert_eq!(named("aout oscili "), Some(("oscili".into(), 0)));
        assert_eq!(named("outs a1, "), Some(("outs".into(), 1)));
        assert_eq!(named("aL, aR pan2 asig, "), Some(("pan2".into(), 1)));
        assert_eq!(named("aout oscili kArr[1, 2], (1, "), Some(("oscili".into(), 1)));
    }

    #[test]
    fn no_call() {
        assert_eq!(named("aout oscili"), None); // typing the name
        assert_eq!(named("kx = 1 + "), None);
        assert_eq!(named("instr 1"), None);
        assert_eq!(named("aout foo 1, "), None);
        assert_eq!(named(""), None);
    }

    #[test]
    fn strings_and_comments() {
        assert_eq!(named("aout = oscili(\"a,b\", "), Some(("oscili".into(), 1)));
        assert_eq!(named("aout = oscili(\"a,"), None);
        assert_eq!(named("aout oscili 1, 2 ; comment, "), None);
        assert_eq!(named("aout oscili 1, 2 // comment"), None);
        assert_eq!(named("aout oscili 1, /* a, b */ "), Some(("oscili".into(), 1)));
        assert_eq!(named("aout oscili 1, /* a, b"), None);
        assert_eq!(named("aout = oscili({{a, b}}, "), Some(("oscili".into(), 1)));
    }

    #[test]
    fn lines() {
        assert_eq!(named("aout oscili 1, 2\nkx = 1, "), None);
        assert_eq!(named("kx = 1 ; note\naout oscili 1, "), Some(("oscili".into(), 1)));
        assert_eq!(named("aout oscili 1, \\\n   2, "), Some(("oscili".into(), 2)));
        assert_eq!(named("aout oscili 1, \\  \r\n   2, "), Some(("oscili".into(), 2)));
        assert_eq!(named("aout = oscili(1,\n   2, "), Some(("oscili".into(), 2)));
        assert_eq!(named("aout = oscili(\n   2, "), Some(("oscili".into(), 1)));
        assert_eq!(named("aout = oscili(1, ; note\n   2, "), Some(("oscili".into(), 2)));
        // an unfinished line above does not swallow the next statements
        assert_eq!(named("kx = abs(\naout vco2 1\naout oscili 1, "), Some(("oscili".into(), 1)));
        assert_eq!(named("kx = oscili(0.3, 1\naout = abs("), Some(("abs".into(), 0)));
    }

    #[test]
    fn output_rate() {
        assert_eq!(call("kout oscili ").unwrap().output_rate, Some('k'));
        assert_eq!(call("gaout oscili ").unwrap().output_rate, Some('a'));
        assert_eq!(call("sig:a = oscili(").unwrap().output_rate, Some('a'));
        assert_eq!(call("x = oscili:k(").unwrap().output_rate, Some('k'));
        assert_eq!(call("outs oscili(").unwrap().name, "oscili");
        assert_eq!(call("k1 = abs(oscili(").unwrap().output_rate, None);
    }

    #[test]
    fn window_keeps_last_lines() {
        let text = (0..30).map(|i| format!("l{}", i)).collect::<Vec<_>>().join("\n");
        let window = window_before(&text, text.len());
        assert!(window.starts_with("l9\n"));
        assert!(window.ends_with("l29"));
        assert_eq!(window_before("abc", 2), "ab");
    }

    #[test]
    fn manual_modern_tab() {
        let page = "# oscili\n## Syntax\n=== \"Modern\"\n    \n```csound\n    ares = oscili(xamp, xcps[, ifn, iphs])\n    kres = oscili(kamp, kcps[, ifn, iphs])\n```\n\n=== \"Classic\"\n    \n```csound\n    ares oscili xamp, xcps[, ifn, iphs]\n```\n\n### Initialization\n";
        let pages = page_signatures("oscili", page);
        assert_eq!(pages.len(), 1);
        let sigs = &pages[0].1;
        assert_eq!(sigs.len(), 2);
        assert_eq!(sigs[0].label, "ares = oscili(xamp, xcps[, ifn, iphs])");
        assert_eq!(params(&sigs[0]), vec!["xamp", "xcps", "ifn", "iphs"]);
        assert_eq!(sigs[0].output_rate, Some('a'));
        assert_eq!(sigs[1].output_rate, Some('k'));
    }

    #[test]
    fn manual_classic_with_continuations() {
        let page = "## Syntax\n```csound\nao1, ao2 bformdec isetup, aw [, ar, as \\\n                  [, abk, al]]\n```\n";
        let sigs = &page_signatures("bformdec", page)[0].1;
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].label, "ao1, ao2 bformdec isetup, aw [, ar, as [, abk, al]]");
        assert_eq!(params(&sigs[0]), vec!["isetup", "aw", "ar", "as", "abk", "al"]);
    }

    #[test]
    fn manual_variadic_and_arrays() {
        let sig = parse_syntax_line("loopseg", "ksig loopseg kfreq, ktrig, iphase, kvalue0, ktime0 [, kvalue1] [, ktime1][...]").unwrap();
        assert_eq!(params(&sig), vec!["kfreq", "ktrig", "iphase", "kvalue0", "ktime0", "kvalue1", "ktime1"]);
        assert!(sig.variadic);
        let sig = parse_syntax_line("array", "kSamples[] = array(aSignal, kArr[])").unwrap();
        assert_eq!(params(&sig), vec!["aSignal", "kArr[]"]);
        assert_eq!(sig.output_rate, Some('k'));
    }

    #[test]
    fn plugin_page_typed_name_and_comments() {
        let page = "## Syntax\n\n```csound\nchunks:i[][] = semembed:i(handle:i, text:S)   ; i-rate\npool:k[], changed:k = semembed:k(handle:i, text:S)\n```\n\n## Arguments\n";
        let sigs = &page_signatures("semembed", page)[0].1;
        assert_eq!(sigs.len(), 2);
        assert_eq!(params(&sigs[0]), vec!["handle:i", "text:S"]);
        assert_eq!(sigs[0].output_rate, Some('i'));
        assert_eq!(sigs[1].output_rate, Some('k'));
    }

    #[test]
    fn page_names_differ_from_opcodes() {
        let page = "## Syntax\n=== \"Modern\"\n```csound\nar = atsadd(ktimepnt, kfmod [, igatefn])\n```\n=== \"Classic\"\n```csound\nar ATSadd ktimepnt, kfmod [, igatefn]\n```\n";
        let pages = page_signatures("ATSadd", page);
        let names: Vec<&str> = pages.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["ATSadd", "atsadd"]);
        assert_eq!(pages[0].1[0].label, "ar ATSadd ktimepnt, kfmod [, igatefn]");
        assert_eq!(pages[1].1[0].label, "ar = atsadd(ktimepnt, kfmod [, igatefn])");

        let page = "## Syntax\n```csound\nares = harmon2(asig, koct)\nares = harmon3(asig, koct, kfrq3)\n```\n";
        let index = signature_index([("harmon234", page)].into_iter());
        assert_eq!(index.len(), 2);
        assert_eq!(params(&index["harmon3"][0]), vec!["asig", "koct", "kfrq3"]);
    }

    #[test]
    fn index_keeps_first_page() {
        let manual = "## Syntax\n```csound\nares = foo(kamp)\n```\n";
        let plugin = "## Syntax\n```csound\nares = foo(kother)\n```\n";
        let index = signature_index([("foo", manual), ("foo", plugin)].into_iter());
        assert_eq!(params(&index["foo"][0]), vec!["kamp"]);
    }

    #[test]
    fn reference_prefix_with_braces() {
        let sig = parse_syntax_line("oscili", "oscili({k, x}amp, xcps [, ifn, iphs])").unwrap();
        assert_eq!(params(&sig), vec!["{k, x}amp", "xcps", "ifn", "iphs"]);
    }

    #[test]
    fn other_opcode_lines_are_skipped() {
        assert!(parse_syntax_line("oscil", "ares oscili xamp").is_none());
        assert!(parse_syntax_line("oscil", "oscilx").is_none());
    }

    #[test]
    fn listed_types() {
        let sig = typed_signature("oscili", "a", "kki[]o");
        assert_eq!(sig.label, "a = oscili(k, k, i[], [o])");
        assert_eq!(params(&sig), vec!["k", "k", "i[]", "[o]"]);
        assert_eq!(sig.output_rate, Some('a'));

        let sig = typed_signature("abs", "k[]", ":Complex;[]");
        assert_eq!(sig.label, "k[] = abs(Complex[])");
        let sig = typed_signature("outs", "", "y");
        assert_eq!(sig.label, "outs(y...)");
        assert!(sig.variadic);
        assert_eq!(typed_signature("argv", "S[]", "(null)").label, "S[] = argv()");
    }

    #[test]
    fn listed_duplicates_are_kept_once() {
        let listed = vec![("a".to_string(), "k".to_string()), ("a".to_string(), "k".to_string())];
        assert_eq!(typed_signatures("x", &listed).len(), 1);
    }

    fn udo(udo_type: UdoType, inputs: &str, outputs: &str) -> Udo {
        Udo {
            node_position: Default::default(),
            signature: String::new(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            inputs_text: inputs.to_string(),
            outputs_text: outputs.to_string(),
            udo_type,
            is_valid: true
        }
    }

    #[test]
    fn udo_signatures() {
        let sig = udo_signature("myosc", &udo(UdoType::Modern, "(kamp:k, kfreq:k, iArr:i[])", "(a)"));
        assert_eq!(sig.label, "myosc(kamp:k, kfreq:k, iArr:i[]):a");
        assert_eq!(params(&sig), vec!["kamp:k", "kfreq:k", "iArr:i[]"]);
        assert_eq!(sig.output_rate, Some('a'));

        let sig = udo_signature("old", &udo(UdoType::Legacy, "kk", "a"));
        assert_eq!(sig.label, "a = old(k, k)");
        let sig = udo_signature("old", &udo(UdoType::Legacy, "0", "0"));
        assert_eq!(sig.label, "old()");
    }

    #[test]
    fn help_picks_overload_and_clamps_variadic() {
        let sigs = vec![
            typed_signature("oscili", "a", "kk"),
            typed_signature("oscili", "k", "kkj"),
            typed_signature("outs", "", "ky")
        ];
        let k_call = Call { name: "oscili".into(), active: 1, output_rate: Some('k') };
        let h = help(&k_call, &sigs, Some("doc")).unwrap();
        assert_eq!(h.active_signature, Some(1));
        assert_eq!(h.active_parameter, Some(1));

        // three arguments: only the second fits
        let long = Call { name: "oscili".into(), active: 2, output_rate: None };
        assert_eq!(help(&long, &sigs[..2], None).unwrap().active_signature, Some(1));

        let variadic = Call { name: "outs".into(), active: 5, output_rate: None };
        let h = help(&variadic, &sigs[2..], None).unwrap();
        assert_eq!(h.active_parameter, Some(1));
        assert_eq!(h.signatures[0].parameters.as_ref().unwrap()[1].label, ParameterLabel::LabelOffsets([8, 12]));

        assert!(help(&variadic, &[], None).is_none());

        // an untyped overload comes before one with another output rate
        let generic = vec![
            parse_syntax_line("abs", "abs(var:{i,k,a})").unwrap(),
            parse_syntax_line("abs", "Array:k = abs(CplxArray)").unwrap(),
            parse_syntax_line("abs", "sig:a = abs(CplxArray)").unwrap()
        ];
        let a_call = Call { name: "abs".into(), active: 0, output_rate: Some('a') };
        assert_eq!(help(&a_call, &generic, None).unwrap().active_signature, Some(2));
        let i_call = Call { name: "abs".into(), active: 0, output_rate: Some('i') };
        assert_eq!(help(&i_call, &generic, None).unwrap().active_signature, Some(0));
    }

    #[test]
    fn label_offsets_are_utf16() {
        let sig = Sig { label: "é(a)".into(), params: vec![(3, 4)], variadic: false, output_rate: None };
        let h = help(&Call { name: "é".into(), active: 0, output_rate: None }, &[sig], None).unwrap();
        assert_eq!(h.signatures[0].parameters.as_ref().unwrap()[0].label, ParameterLabel::LabelOffsets([2, 3]));
    }
}
