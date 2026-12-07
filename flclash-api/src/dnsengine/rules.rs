//! The engine's rule store: which names are direct, proxied, blocked or ads.
//!
//! Sources, in priority order when matching (block decisions win over
//! routing decisions):
//!   1. adblock subscriptions (`rule_adblock`),
//!   2. block subscriptions + custom REJECT lines,
//!   3. the bundled CN geosite (`geosite-cn.srs`) + domestic subscriptions,
//!   4. proxy subscriptions (`rule_foreign`).
//! Custom rules (`/etc/flclash/dns-rules.conf`) can override any category with
//! an explicit `DIRECT` / `PROXY` / `REJECT` token.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;

use serde::Serialize;

use super::matcher::{self, Action, DomainMatcher, IpSet, RuleKind};
use super::Settings;

#[derive(Clone, Serialize)]
pub struct SourceStatus {
    pub category: String,
    pub url: String,
    pub file: String,
    pub exists: bool,
    pub bytes: u64,
    pub rules: u64,
    pub updated: i64,
    pub error: String,
}

#[derive(Default)]
pub struct RuleStore {
    pub direct: DomainMatcher,
    pub foreign: DomainMatcher,
    pub block: DomainMatcher,
    pub adblock: DomainMatcher,
    pub cn_ips: IpSet,
    pub sources: Vec<SourceStatus>,
    pub loaded_at: i64,
    pub error: String,
}

impl RuleStore {
    pub fn load(settings: &Settings) -> RuleStore {
        let mut store = RuleStore {
            loaded_at: now_secs(),
            ..RuleStore::default()
        };

        // Names that must never leave the LAN resolver.
        for suffix in [
            "cn",
            "lan",
            "local",
            "localhost",
            "home.arpa",
            "in-addr.arpa",
            "ip6.arpa",
        ] {
            store.direct.insert(RuleKind::Suffix, suffix);
        }

        store.load_custom_rules(&settings.custom_rules);
        store.load_srs(&settings.cn_srs, true);
        store.load_srs(&settings.cn_ips_srs, false);

        for (category, url) in &settings.rule_sources {
            let default = match category.as_str() {
                "foreign" => Action::Foreign,
                "block" => Action::Reject,
                "adblock" => Action::Adblock,
                _ => Action::Domestic,
            };
            let file = settings.rules_dir.join(source_file_name(url));
            let mut status = SourceStatus {
                category: category.clone(),
                url: url.clone(),
                file: file.display().to_string(),
                exists: false,
                bytes: 0,
                rules: 0,
                updated: 0,
                error: String::new(),
            };
            match std::fs::read(&file) {
                Ok(bytes) => {
                    status.exists = true;
                    status.bytes = bytes.len() as u64;
                    status.updated = mtime_secs(&file);
                    match ingest(&mut store, &bytes, default, category) {
                        Ok(count) => status.rules = count,
                        Err(error) => status.error = error,
                    }
                }
                Err(error) => status.error = format!("not downloaded: {error}"),
            }
            store.sources.push(status);
        }
        store
    }

    fn load_custom_rules(&mut self, path: &PathBuf) {
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        for line in text.lines() {
            if let Some((action, kind, value)) = matcher::parse_rule_line(line, Action::Domestic) {
                self.insert(action, kind, &value);
            }
        }
    }

    fn load_srs(&mut self, path: &PathBuf, domains: bool) {
        let Ok(bytes) = std::fs::read(path) else {
            return;
        };
        match matcher::parse_srs(&bytes) {
            Ok(data) => {
                if domains {
                    self.direct.merge(data.domains);
                }
                if !data.ips.is_empty() {
                    self.cn_ips.merge(data.ips);
                }
            }
            Err(error) => {
                if self.error.is_empty() {
                    self.error = format!("{}: {error}", path.display());
                }
            }
        }
    }

    fn insert(&mut self, action: Action, kind: RuleKind, value: &str) {
        let target = match action {
            Action::Domestic => &mut self.direct,
            Action::Foreign => &mut self.foreign,
            Action::Reject => &mut self.block,
            Action::Adblock => &mut self.adblock,
        };
        target.insert(kind, value);
    }

    /// First matching category. `block_ads` gates the adblock subscriptions
    /// so a user can keep them downloaded but off.
    pub fn action_for(&self, name: &str, block_ads: bool) -> Option<(Action, &'static str)> {
        if block_ads && self.adblock.matches(name) {
            return Some((Action::Adblock, "adblock"));
        }
        if self.block.matches(name) {
            return Some((Action::Reject, "blocklist"));
        }
        if self.direct.matches(name) {
            return Some((Action::Domestic, "cn/custom"));
        }
        if self.foreign.matches(name) {
            return Some((Action::Foreign, "proxy-list"));
        }
        None
    }

    pub fn is_cn_ip(&self, ip: std::net::IpAddr) -> bool {
        self.cn_ips.contains(ip)
    }

    pub fn counts(&self) -> serde_json::Value {
        serde_json::json!({
            "domestic": self.direct.len(),
            "foreign": self.foreign.len(),
            "block": self.block.len(),
            "adblock": self.adblock.len(),
            "cn_ips": self.cn_ips.len(),
            "loaded_at": self.loaded_at,
            "error": self.error,
        })
    }
}

fn ingest(
    store: &mut RuleStore,
    bytes: &[u8],
    default: Action,
    category: &str,
) -> Result<u64, String> {
    if bytes.len() >= 4 && &bytes[..3] == b"SRS" {
        let data = matcher::parse_srs(bytes)?;
        let count = data.domains.len() as u64;
        match default {
            Action::Domestic => store.direct.merge(data.domains),
            Action::Foreign => store.foreign.merge(data.domains),
            Action::Reject => store.block.merge(data.domains),
            Action::Adblock => store.adblock.merge(data.domains),
        }
        if category == "domestic" && !data.ips.is_empty() {
            store.cn_ips.merge(data.ips);
        }
        return Ok(count);
    }
    let entries = matcher::parse_list_entries(bytes, default)?;
    let mut count = 0u64;
    for (action, kind, value) in entries {
        store.insert(action, kind, &value);
        count += 1;
    }
    Ok(count)
}

pub fn source_file_name(url: &str) -> String {
    let mut hasher = DefaultHasher::new();
    url.hash(&mut hasher);
    format!("{:016x}.dat", hasher.finish())
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn mtime_secs(path: &PathBuf) -> i64 {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_file_names_are_stable_and_distinct() {
        let a = source_file_name("https://example.com/a.txt");
        let b = source_file_name("https://example.com/a.txt");
        let c = source_file_name("https://example.com/b.txt");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.ends_with(".dat"));
    }

    #[test]
    fn builtin_lan_names_are_direct() {
        let store = RuleStore::load(&Settings::default());
        assert!(store
            .action_for("router.lan", false)
            .is_some_and(|(a, _)| a == Action::Domestic));
        assert!(store.action_for("example.com", false).is_none());
    }
}
