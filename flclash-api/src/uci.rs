//! Minimal, read-only UCI parser.
//!
//! The transparent-proxy state machine used to call `uci -q get` dozens of
//! times per convergence. Each call forks a process; on a 128 MB router the
//! fork storm was a measurable part of every 20 s sync. /etc/config files are
//! plain text, so the hot path reads them directly and only uses the `uci`
//! CLI for *writes* (commit semantics and validation stay with UCI itself).
//!
//! Supported syntax is the subset OpenWrt itself emits:
//!
//! ```text
//! config flclash 'main'
//! config dnsmasq
//! option enabled '1'
//! list server '223.5.5.5'
//! ```
//!
//! Anonymous sections are addressed as `<type>[<index>]` (e.g.
//! `dhcp.@dnsmasq[0].server`), exactly like the UCI CLI.

use std::collections::BTreeMap;
use std::path::Path;

/// One `config …` block.
#[derive(Debug, Clone, Default)]
pub struct Section {
    pub kind: String,
    pub name: String,
    pub options: BTreeMap<String, Vec<String>>,
}

impl Section {
    pub fn get(&self, option: &str) -> Option<&str> {
        self.options
            .get(option)
            .and_then(|values| values.first())
            .map(String::as_str)
    }

    pub fn list(&self, option: &str) -> Vec<String> {
        self.options.get(option).cloned().unwrap_or_default()
    }

    pub fn bool(&self, option: &str, default: bool) -> bool {
        match self.get(option).map(|v| v.trim().to_ascii_lowercase()) {
            Some(v) if matches!(v.as_str(), "1" | "true" | "on" | "yes" | "enabled") => true,
            Some(v) if matches!(v.as_str(), "0" | "false" | "off" | "no" | "disabled") => false,
            Some(v) if !v.is_empty() => v.parse::<i64>().map(|n| n != 0).unwrap_or(default),
            _ => default,
        }
    }
}

/// Parsed UCI package.
#[derive(Debug, Clone, Default)]
pub struct Uci {
    pub sections: Vec<Section>,
}

impl Uci {
    pub fn parse(text: &str) -> Self {
        let mut sections: Vec<Section> = Vec::new();
        let mut current: Option<Section> = None;

        for raw in text.lines() {
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            let tokens = tokenize(line);
            if tokens.is_empty() {
                continue;
            }
            match tokens[0].as_str() {
                "config" => {
                    if let Some(section) = current.take() {
                        sections.push(section);
                    }
                    let kind = tokens.get(1).cloned().unwrap_or_default();
                    let name = tokens.get(2).cloned().unwrap_or_default();
                    current = Some(Section {
                        kind,
                        name,
                        options: BTreeMap::new(),
                    });
                }
                "option" | "list" => {
                    let Some(section) = current.as_mut() else {
                        continue;
                    };
                    let Some(key) = tokens.get(1) else {
                        continue;
                    };
                    let value = tokens.get(2).cloned().unwrap_or_default();
                    let entry = section.options.entry(key.clone()).or_default();
                    // `option` replaces; `list` appends. UCI files may repeat an
                    // option after a list, so keep the distinction faithfully.
                    if tokens[0] == "option" {
                        entry.clear();
                    }
                    entry.push(value);
                }
                _ => {}
            }
        }
        if let Some(section) = current.take() {
            sections.push(section);
        }
        Self { sections }
    }

    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .map(|text| Self::parse(&text))
            .unwrap_or_default()
    }

    /// `name.option` / `@type[idx].option` lookup.
    pub fn get(&self, section: &str, option: &str) -> Option<String> {
        self.section(section)
            .and_then(|s| s.get(option))
            .map(str::to_string)
    }

    pub fn list(&self, section: &str, option: &str) -> Vec<String> {
        self.section(section)
            .map(|s| s.list(option))
            .unwrap_or_default()
    }

    pub fn bool(&self, section: &str, option: &str, default: bool) -> bool {
        self.section(section)
            .map(|s| s.bool(option, default))
            .unwrap_or(default)
    }

    /// Resolve `main`, `@dnsmasq[0]`, or a bare type name (first occurrence).
    pub fn section(&self, reference: &str) -> Option<&Section> {
        if let Some(rest) = reference.strip_prefix('@') {
            let (kind, index) = match rest.split_once('[') {
                Some((kind, tail)) => {
                    let index = tail.trim_end_matches(']').parse::<usize>().unwrap_or(0);
                    (kind, index)
                }
                None => (rest, 0usize),
            };
            return self
                .sections
                .iter()
                .filter(|section| section.kind == kind)
                .nth(index);
        }
        if let Some(section) = self.sections.iter().find(|section| section.name == reference) {
            return Some(section);
        }
        // Bare type name: first section of that type (UCI CLI behaviour for
        // `uci get dhcp.lan` is name-based, but callers here always pass a name
        // or @type[index]; the fallback keeps ad-hoc reads working).
        self.sections.iter().find(|section| section.kind == reference)
    }

    pub fn sections_of<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a Section> + 'a {
        self.sections.iter().filter(move |section| section.kind == kind)
    }
}

/// `#` starts a comment outside quotes.
fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    for (idx, ch) in line.char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch == '#' => return &line[..idx],
            None => {}
        }
    }
    line
}

/// Splits on whitespace, honours single/double quotes and the UCI `'\''`
/// escape form. Quotes are removed from the returned tokens.
fn tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    let mut has_token = false;

    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else if ch == '\\' && q == '"' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                } else {
                    current.push(ch);
                }
            }
            None => {
                if ch.is_whitespace() {
                    if has_token {
                        out.push(std::mem::take(&mut current));
                        has_token = false;
                    }
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    has_token = true;
                } else if ch == '\\' {
                    // UCI writes an embedded quote as `'\''`; after the quoted
                    // part closes, the backslash escapes the next character.
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                    has_token = true;
                } else {
                    current.push(ch);
                    has_token = true;
                }
            }
        }
    }
    if has_token {
        out.push(current);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
config flclash 'main'
	option enabled '1'
	option core_type 'sing-box'
	list bootstrap '223.5.5.5'
	list bootstrap '119.29.29.29'

config dnsmasq
	option noresolv '1'
	list server '127.0.0.1#1053'
	list server '223.5.5.5'

config dnsmasq 'guest'
	option noresolv '0'
"#;

    #[test]
    fn parses_named_and_anonymous_sections() {
        let uci = Uci::parse(SAMPLE);
        assert_eq!(uci.get("main", "core_type").as_deref(), Some("sing-box"));
        assert_eq!(uci.get("@dnsmasq[0]", "noresolv").as_deref(), Some("1"));
        assert_eq!(uci.get("@dnsmasq[1]", "noresolv").as_deref(), Some("0"));
        assert_eq!(
            uci.list("main", "bootstrap"),
            vec!["223.5.5.5", "119.29.29.29"]
        );
        assert_eq!(
            uci.list("@dnsmasq[0]", "server"),
            vec!["127.0.0.1#1053", "223.5.5.5"]
        );
    }

    #[test]
    fn handles_quotes_and_comments() {
        let uci = Uci::parse(
            "config test 'x'\n\toption text 'a b # not a comment'\n\toption tail value # gone\n\toption escaped 'it'\\''s fine'\n",
        );
        assert_eq!(uci.get("x", "text").as_deref(), Some("a b # not a comment"));
        assert_eq!(uci.get("x", "tail").as_deref(), Some("value"));
        assert_eq!(uci.get("x", "escaped").as_deref(), Some("it's fine"));
    }

    #[test]
    fn option_replaces_and_list_appends() {
        let uci = Uci::parse("config x 'a'\noption v '1'\nlist v '2'\noption v '3'\n");
        assert_eq!(uci.list("a", "v"), vec!["3"]);
    }

    #[test]
    fn bool_accepts_openwrt_spellings() {
        let uci = Uci::parse("config x 'a'\noption on '1'\noption off '0'\noption word 'yes'\n");
        assert!(uci.bool("a", "on", false));
        assert!(!uci.bool("a", "off", true));
        assert!(uci.bool("a", "word", false));
        assert_eq!(uci.bool("a", "missing", true), true);
    }
}
