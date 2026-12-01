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

fn scalar(value: Option<&serde_yaml::Value>) -> String {
    match value {
        Some(serde_yaml::Value::String(s)) => s.clone(),
        Some(serde_yaml::Value::Number(n)) => n.to_string(),
        Some(serde_yaml::Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn yaml_name(item: &serde_yaml::Value) -> Option<String> {
    item.get("name")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// Fingerprints from the applied mihomo YAML. The controller `id` wins when
/// present; this map is only the fallback for APIs that omit it.
pub fn mihomo_fingerprints(data_dir: &std::path::Path) -> HashMap<String, String> {
    let path = data_dir.join("config.yaml");
    let Ok(text) = std::fs::read_to_string(path) else {
        return HashMap::new();
    };
    let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(&text) else {
        return HashMap::new();
    };
    let Some(items) = doc.get("proxies").and_then(|v| v.as_sequence()) else {
        return HashMap::new();
    };
    let mut out = HashMap::new();
    for item in items {
        let Some(name) = yaml_name(item) else {
            continue;
        };
        let mut fields = vec![
            "mihomo".to_string(),
            name.clone(),
            scalar(item.get("type")),
            scalar(item.get("server")),
            scalar(item.get("port")),
        ];
        // The credential is part of the protocol identity (two subscriptions
        // can share host/port with different users). It is hashed, never
        // emitted.
        for key in ["uuid", "password", "psk", "auth", "token"] {
            let value = scalar(item.get(key));
            if !value.is_empty() {
                fields.push(format!("{key}={value}"));
            }
        }
        let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
        out.insert(name, format!("mihomo:{}", fingerprint(&refs)));
    }
    out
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
