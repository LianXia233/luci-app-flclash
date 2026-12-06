//! Stable node identity.
//!
//! The controller exposes an `id` for mihomo nodes, but sing-box's Clash API
//! does not. A display name alone is not an identity: subscriptions rename,
//! reorder and duplicate names. For that case we build a deterministic FNV-1a
//! fingerprint from the node's protocol facts in the applied config. The hash
//! is opaque; credentials are never serialized into the result.

use std::collections::HashMap;

use serde_json::Value;

pub fn fingerprint(parts: &[&str]) -> String {
    // FNV-1a 64: deterministic, dependency-free, not a security primitive.
    let mut hash: u64 = 0xcbf29ce484222325;
    for part in parts {
        for byte in part.as_bytes() {
            hash ^= *byte as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

/// Fingerprints from the active sing-box document (`outbounds`).
pub fn singbox_fingerprints(path: &std::path::Path) -> HashMap<String, String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return HashMap::new();
    };
    let Ok(doc) = serde_json::from_str::<Value>(&text) else {
        return HashMap::new();
    };
    let Some(items) = doc.get("outbounds").and_then(|v| v.as_array()) else {
        return HashMap::new();
    };
    let mut out = HashMap::new();
    for item in items {
        let Some(name) = item.get("tag").and_then(|v| v.as_str()) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let mut fields = vec![
            "sing-box".to_string(),
            name.to_string(),
            item.get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            item.get("server")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            item.get("server_port")
                .map(|v| v.to_string())
                .unwrap_or_default(),
        ];
        for key in ["uuid", "password", "psk", "auth", "token"] {
            if let Some(value) = item.get(key).and_then(|v| v.as_str()) {
                if !value.is_empty() {
                    fields.push(format!("{key}={value}"));
                }
            }
        }
        let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
        out.insert(name.to_string(), format!("sing-box:{}", fingerprint(&refs)));
    }
    out
}

pub fn fallback_id(kernel: &str, name: &str, node_type: &str) -> String {
    format!("{kernel}:{}", fingerprint(&[kernel, name, node_type]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable_and_context_sensitive() {
        let a = fingerprint(&["mihomo", "node", "ss", "1.2.3.4", "443"]);
        assert_eq!(a, fingerprint(&["mihomo", "node", "ss", "1.2.3.4", "443"]));
        assert_ne!(a, fingerprint(&["mihomo", "node", "ss", "1.2.3.5", "443"]));
        assert_ne!(a, fingerprint(&["mihomo", "node", "ss", "1.2.3.4", "8443"]));
    }
}
