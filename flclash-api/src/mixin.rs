//! Mixin & config validation (Nikki-style `mixin.yaml` deep merge).
//!
//! Data flow kept explicit:
//!   raw subscription ──convert──► profile yaml ──mixin──► config.yaml ──► core
//!
//! The mixin lives at `<data>/mixin.yaml`. Merge rules:
//!   * mappings merge recursively (unknown keys are preserved);
//!   * `rules`, `rule-providers` prepend the mixin entries so user rules win;
//!   * other sequences replace the base value (mihomo semantics);
//!   * `null` deletes a key.
//!
//! Validation is structural, not a full mihomo schema: required top-level
//! shape, group membership, rule syntax, port ranges and duplicate names.

use std::path::Path;

use serde_json::{json, Value};

pub fn mixin_path(data_dir: &str) -> std::path::PathBuf {
    Path::new(data_dir).join("mixin.yaml")
}

/// Keys that belong to the router, not to the user's desktop config. They are
/// removed before merge so an old/hand-edited mixin cannot open the controller
/// to the LAN, add arbitrary listeners or bypass the mode-owned TUN switch.
pub const DENY_KEYS: [&str; 9] = [
    "external-controller",
    "external_controller",
    "secret",
    "listeners",
    "authentication",
    "bind-address",
    "bind_address",
    "external-ui",
    "external_ui",
];

fn strip_denied(doc: &mut Value) {
    if let Some(map) = doc.as_object_mut() {
        for key in DENY_KEYS {
            map.remove(key);
        }
    }
}

pub fn load_mixin(data_dir: &str) -> Result<Option<Value>, String> {
    let path = mixin_path(data_dir);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(_) => return Ok(None),
    };
    if text.trim().is_empty() {
        return Ok(None);
    }
    let doc: Value = serde_yaml::from_str(&text).map_err(|e| format!("mixin.yaml 解析失败: {}", e))?;
    if !doc.is_object() {
        return Err("mixin.yaml 顶层必须是映射".into());
    }
    Ok(Some(doc))
}

pub fn save_mixin(data_dir: &str, text: &str) -> Result<(), String> {
    if !text.trim().is_empty() {
        let doc: Value = serde_yaml::from_str(text).map_err(|e| format!("YAML 语法错误: {}", e))?;
        if !doc.is_object() {
            return Err("顶层必须是映射（例如 mode: rule）".into());
        }
        for key in DENY_KEYS {
            if doc.get(key).is_some() {
                return Err(format!("mixin 不允许设置 `{key}`（该字段由插件按运行模式管理）"));
            }
        }
    }
    crate::config::write_atomic(&mixin_path(data_dir), text.as_bytes())
}

/// Recursively merges `overlay` into `base`. `rules` / `rule-providers`
/// entries from the overlay come first; other arrays replace.
pub fn deep_merge(base: &mut Value, overlay: &Value) {
    match (base, overlay) {
        (Value::Object(base_map), Value::Object(over_map)) => {
            for (key, value) in over_map {
                if value.is_null() {
                    base_map.shift_remove(key);
                    continue;
                }
                if key == "rules" || key == "rule-providers" {
                    prepend_entries(base_map, key, value);
                    continue;
                }
                match base_map.get_mut(key) {
                    Some(existing) => deep_merge(existing, value),
                    None => {
                        base_map.insert(key.clone(), value.clone());
                    }
                }
            }
        }
        (base_slot, overlay_value) => *base_slot = overlay_value.clone(),
    }
}

fn prepend_entries(base_map: &mut serde_json::Map<String, Value>, key: &str, value: &Value) {
    let existing = base_map.get(key).cloned();
    match (existing, value) {
        (Some(Value::Array(mut base_list)), Value::Array(over_list)) => {
            let mut merged = over_list.clone();
            for item in base_list.drain(..) {
                if !merged.contains(&item) {
                    merged.push(item);
                }
            }
            base_map.insert(key.to_string(), Value::Array(merged));
        }
        (Some(Value::Object(mut base_map2)), Value::Object(over_map)) => {
            for (k, v) in over_map {
                base_map2.insert(k.clone(), v.clone());
            }
            base_map.insert(key.to_string(), Value::Object(base_map2));
        }
        _ => {
            base_map.insert(key.to_string(), value.clone());
        }
    }
}

/// Applies the stored mixin (if any) to a converted profile YAML.
pub fn apply_mixin(data_dir: &str, yaml: &str) -> Result<(String, Vec<String>), String> {
    let Some(mut mixin) = load_mixin(data_dir)? else {
        return Ok((yaml.to_string(), Vec::new()));
    };
    // Silently drop keys owned by the router (old mixins may still carry them).
    strip_denied(&mut mixin);
    let mut doc: Value = serde_yaml::from_str(yaml).map_err(|e| format!("配置解析失败: {}", e))?;
    let mut touched: Vec<String> = mixin
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    touched.sort();
    deep_merge(&mut doc, &mixin);
    let out = serde_yaml::to_string(&doc).map_err(|e| format!("配置序列化失败: {}", e))?;
    Ok((out, touched))
}

/// Applies the stored mixin for switching/applying a subscription, ignoring
/// mixin `rules` whose target group / outbound does not exist in that
/// subscription. `mixin.yaml` itself is left untouched, so switching back to
/// another subscription restores the rules that target its groups.
/// Returns `(merged_yaml, touched_keys, dropped_targets)`.
pub fn apply_mixin_for_switch(
    data_dir: &str,
    yaml: &str,
) -> Result<(String, Vec<String>, Vec<String>), String> {
    let Some(mut mixin) = load_mixin(data_dir)? else {
        return Ok((yaml.to_string(), Vec::new(), Vec::new()));
    };
    strip_denied(&mut mixin);
    let mut doc: Value = serde_yaml::from_str(yaml).map_err(|e| format!("配置解析失败: {}", e))?;
    let mut touched: Vec<String> = mixin
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    touched.sort();
    let mixin_rules: Vec<&str> = mixin
        .get("rules")
        .and_then(|v| v.as_array())
        .map(|list| list.iter().filter_map(|r| r.as_str()).collect())
        .unwrap_or_default();
    deep_merge(&mut doc, &mixin);

    let mut known: Vec<String> = ["DIRECT", "REJECT", "REJECT-DROP", "PASS"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    for key in ["proxies", "proxy-groups"] {
        if let Some(items) = doc.get(key).and_then(|v| v.as_array()) {
            for item in items {
                if let Some(name) = item.get("name").and_then(|n| n.as_str()) {
                    if !known.iter().any(|k| k == name) {
                        known.push(name.to_string());
                    }
                }
            }
        }
    }

    let mut dropped: Vec<String> = Vec::new();
    if let Some(rules) = doc.get_mut("rules").and_then(|v| v.as_array_mut()) {
        rules.retain(|rule| {
            let Some(text) = rule.as_str() else { return true };
            // Only filter mixin entries; subscription rules stay strictly checked.
            if !mixin_rules.contains(&text) {
                return true;
            }
            let mut parts: Vec<&str> = text.split(',').map(|s| s.trim()).collect();
            while parts.len() > 2 && ["no-resolve", "no-ech"].contains(&parts[parts.len() - 1]) {
                parts.pop();
            }
            if parts.len() < 2 {
                return true;
            }
            let target = parts[parts.len() - 1];
            if known.iter().any(|k| k == target) {
                true
            } else {
                if !dropped.iter().any(|d| d == target) {
                    dropped.push(target.to_string());
                }
                false
            }
        });
    }
    dropped.sort();
    let out = serde_yaml::to_string(&doc).map_err(|e| format!("配置序列化失败: {}", e))?;
    Ok((out, touched, dropped))
}

/// Structural validation used by both the editor preview and apply.
/// Returns `(errors, warnings)`; an empty error list means applicable.
pub fn validate(yaml: &str) -> (Vec<String>, Vec<String>) {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut doc: Value = match serde_yaml::from_str(yaml) {
        Ok(doc) => doc,
        Err(err) => {
            errors.push(format!("YAML 语法错误: {}", err));
            return (errors, warnings);
        }
    };
    // YAML 1.1 merge keys (`<<: *anchor`) are not implemented by serde_yaml;
    // expand them before looking for `type` so anchored Clash templates are
    // judged the way mihomo (go-yaml) would judge them.
    crate::convert::expand_json_merges(&mut doc, 0);
    let Some(map) = doc.as_object() else {
        errors.push("顶层必须是映射".into());
        return (errors, warnings);
    };

    for key in ["port", "socks-port", "mixed-port", "redir-port", "tproxy-port"] {
        if let Some(value) = map.get(key) {
            match value.as_i64() {
                // 0 is legal: mihomo treats it as "listener disabled", and
                // the rules engine itself rewrites a duplicate `port:` to 0.
                Some(port) if (0..=65535).contains(&port) => {}
                Some(port) => errors.push(format!("{} 端口超出范围: {}", key, port)),
                None => errors.push(format!("{} 必须是整数", key)),
            }
        }
    }
    if let Some(mode) = map.get("mode").and_then(|v| v.as_str()) {
        if !["rule", "global", "direct"].contains(&mode) {
            errors.push(format!("mode 只能是 rule/global/direct，当前: {}", mode));
        }
    }

    let proxies = map.get("proxies").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if proxies.is_empty() {
        warnings.push("没有 proxies 段：仅作为规则/直连配置可用".into());
    }
    let mut proxy_names: Vec<String> = Vec::new();
    for (index, item) in proxies.iter().enumerate() {
        let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if name.is_empty() {
            errors.push(format!("proxies[{}] 缺少 name", index));
        } else if proxy_names.contains(&name.to_string()) {
            errors.push(format!("节点名重复: {}", name));
        } else {
            proxy_names.push(name.to_string());
        }
        if item.get("type").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
            errors.push(format!("节点「{}」缺少 type", name));
        }
    }

    let groups = map.get("proxy-groups").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut group_names: Vec<String> = Vec::new();
    for (index, item) in groups.iter().enumerate() {
        let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if name.is_empty() {
            errors.push(format!("proxy-groups[{}] 缺少 name", index));
        } else if group_names.contains(&name.to_string()) {
            errors.push(format!("策略组名重复: {}", name));
        } else {
            group_names.push(name.to_string());
        }
        let kind = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if kind.is_empty() {
            errors.push(format!("策略组「{}」缺少 type", name));
        }
        if let Some(members) = item.get("proxies").and_then(|v| v.as_array()) {
            for member in members {
                let Some(member) = member.as_str() else { continue };
                if member == "DIRECT" || member == "REJECT" || member == "REJECT-DROP" || member == "PASS" {
                    continue;
                }
                if !proxy_names.iter().any(|n| n == member) && !group_names.iter().any(|n| n == member) {
                    // Forward references to later groups are legal; only flag
                    // names that exist nowhere in the document.
                    let later = groups.iter().skip(index + 1).any(|g| {
                        g.get("name").and_then(|v| v.as_str()) == Some(member)
                    });
                    if !later {
                        errors.push(format!("策略组「{}」引用了不存在的节点/组: {}", name, member));
                    }
                }
            }
        }
    }

    if let Some(rules) = map.get("rules").and_then(|v| v.as_array()) {
        // IP rules carry trailing flags (`IP-CIDR,net,GROUP,no-resolve`); the
        // target is the last *non-flag* segment. Missing targets are grouped
        // so one bad provider cannot dump 28 identical errors on the user.
        const RULE_FLAGS: [&str; 2] = ["no-resolve", "no-ech"];
        let mut missing: Vec<(String, usize)> = Vec::new();
        for (index, rule) in rules.iter().enumerate() {
            let Some(text) = rule.as_str() else {
                errors.push(format!("rules[{}] 必须是字符串", index));
                continue;
            };
            let mut parts: Vec<&str> = text.split(',').map(|s| s.trim()).collect();
            while parts.len() > 2 && RULE_FLAGS.contains(&parts[parts.len() - 1]) {
                parts.pop();
            }
            if parts.len() < 2 {
                errors.push(format!("规则格式错误: {}", text));
                continue;
            }
            let target = parts[parts.len() - 1];
            let known = ["DIRECT", "REJECT", "REJECT-DROP", "PASS"].contains(&target)
                || proxy_names.iter().any(|n| n == target)
                || group_names.iter().any(|n| n == target);
            if !known {
                match missing.iter_mut().find(|(name, _)| name == target) {
                    Some(entry) => entry.1 += 1,
                    None => missing.push((target.to_string(), 1)),
                }
            }
        }
        if !missing.is_empty() {
            let detail = missing
                .iter()
                .map(|(name, count)| format!("{}×{}", name, count))
                .collect::<Vec<_>>()
                .join("、");
            errors.push(format!("规则指向不存在的出口: {}", detail));
        }
    }
    (errors, warnings)
}

pub fn validate_payload(yaml: &str) -> Value {
    let (errors, warnings) = validate(yaml);
    json!({
        "ok": errors.is_empty(),
        "errors": errors,
        "warnings": warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_router_owned_keys() {
        let dir = std::env::temp_dir().join(format!("flclash-mixin-deny-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.to_string_lossy().to_string();
        assert!(save_mixin(&path, "external-controller: 0.0.0.0:9097\n").is_err());
        assert!(save_mixin(&path, "listeners: []\n").is_err());
        assert!(save_mixin(&path, "secret: ''\n").is_err());
        assert!(save_mixin(&path, "mode: rule\ndns:\n  ipv6: true\n").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merges_maps_and_prepends_rules() {
        let mut base: Value = serde_yaml::from_str(
            "mode: rule\ndns:\n  enable: true\n  nameserver: [1.1.1.1]\nrules:\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        let overlay: Value = serde_yaml::from_str(
            "mode: global\ndns:\n  ipv6: true\nrules:\n  - DOMAIN-SUFFIX,example.com,Proxy\n",
        )
        .unwrap();
        deep_merge(&mut base, &overlay);
        assert_eq!(base["mode"], "global");
        assert_eq!(base["dns"]["enable"], true);
        assert_eq!(base["dns"]["ipv6"], true);
        assert_eq!(base["dns"]["nameserver"][0], "1.1.1.1");
        assert_eq!(base["rules"][0], "DOMAIN-SUFFIX,example.com,Proxy");
        assert_eq!(base["rules"][1], "MATCH,DIRECT");
    }

    #[test]
    fn null_removes_key_and_arrays_replace() {
        let mut base: Value = serde_yaml::from_str("tun:\n  enable: true\n  mtu: 9000\n").unwrap();
        let overlay: Value = serde_yaml::from_str("tun:\n  mtu: null\n  stack: system\n").unwrap();
        deep_merge(&mut base, &overlay);
        assert!(base["tun"].get("mtu").is_none());
        assert_eq!(base["tun"]["stack"], "system");
    }

    #[test]
    fn ip_rule_flags_and_zero_port_pass_validation() {
        let yaml = concat!(
            "port: 0\n",
            "proxies:\n  - name: A\n    type: ss\n",
            "proxy-groups:\n  - name: ONEPIXEL\n    type: select\n    proxies: [A]\n",
            "rules:\n",
            "  - IP-CIDR,1.1.1.1/32,ONEPIXEL,no-resolve\n",
            "  - IP-CIDR6,2001:db8::/32,ONEPIXEL,no-resolve\n",
            "  - IP-CIDR,2.2.2.2/32,MISSING,no-resolve\n",
            "  - IP-CIDR,3.3.3.3/32,MISSING,no-resolve\n"
        );
        let (errors, _) = validate(yaml);
        assert!(
            !errors.iter().any(|e| e.contains("端口超出范围")),
            "{:?}",
            errors
        );
        assert!(!errors.iter().any(|e| e.contains("no-resolve")), "{:?}", errors);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("规则指向不存在的出口: MISSING×2")),
            "{:?}",
            errors
        );
        let ok = concat!(
            "port: 0\n",
            "proxies:\n  - name: A\n    type: ss\n",
            "proxy-groups:\n  - name: G\n    type: select\n    proxies: [A]\n",
            "rules:\n  - IP-CIDR,1.1.1.1/32,G,no-resolve\n"
        );
        assert!(validate(ok).0.is_empty(), "{:?}", validate(ok).0);
    }

    #[test]
    fn validation_catches_bad_members_and_ports() {
        let yaml = "mixed-port: 70000\nmode: weird\nproxies:\n  - name: A\n    type: ss\nproxy-groups:\n  - name: G\n    type: select\n    proxies: [B]\nrules:\n  - MATCH,G\n";
        let (errors, _) = validate(yaml);
        assert!(errors.iter().any(|e| e.contains("端口")));
        assert!(errors.iter().any(|e| e.contains("mode")));
        assert!(errors.iter().any(|e| e.contains("不存在的节点")));
        let ok = "mixed-port: 7892\nproxies:\n  - name: A\n    type: ss\nproxy-groups:\n  - name: G\n    type: select\n    proxies: [A]\nrules:\n  - MATCH,G\n";
        assert!(validate(ok).0.is_empty());
    }

    #[test]
    fn switch_mixin_skips_only_missing_mixin_targets() {
        let dir = std::env::temp_dir().join(format!("flclash-mixin-switch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.to_string_lossy().to_string();
        let mixin_text = concat!(
            "rules:\n",
            "  - DOMAIN-SUFFIX,googlevideo.com,节点选择☁\n",
            "  - DOMAIN,keep.example,DIRECT\n",
            "  - IP-CIDR,1.1.1.1/32,代理,no-resolve\n"
        );
        save_mixin(&path, mixin_text).unwrap();

        let yaml = concat!(
            "proxies:\n  - name: A\n    type: ss\n",
            "proxy-groups:\n  - name: 代理\n    type: select\n    proxies: [A]\n",
            "rules:\n  - DOMAIN-SUFFIX,sub.example,订阅缺失出口\n"
        );
        let (merged, touched, dropped) = apply_mixin_for_switch(&path, yaml).unwrap();
        assert_eq!(touched, vec!["rules".to_string()]);
        assert_eq!(dropped, vec!["节点选择☁".to_string()]);
        assert!(merged.contains("keep.example,DIRECT"), "{merged}");
        assert!(merged.contains("IP-CIDR,1.1.1.1/32,代理,no-resolve"), "{merged}");
        assert!(merged.contains("googlevideo.com") == false, "{merged}");
        // Subscription's own invalid target is left untouched for strict validation.
        assert!(merged.contains("订阅缺失出口"), "{merged}");
        assert!(validate(&merged).0.iter().any(|e| e.contains("订阅缺失出口")));

        // Subscription that actually has the target group keeps the mixin rule.
        let yaml2 = concat!(
            "proxy-groups:\n  - name: 节点选择☁\n    type: select\n  - name: 代理\n    type: select\n",
            "rules:\n  - MATCH,DIRECT\n"
        );
        let (merged2, _, dropped2) = apply_mixin_for_switch(&path, yaml2).unwrap();
        assert!(dropped2.is_empty(), "{dropped2:?}");
        assert!(merged2.contains("googlevideo.com,节点选择☁"), "{merged2}");
        // On-disk mixin file was never rewritten.
        assert_eq!(std::fs::read_to_string(dir.join("mixin.yaml")).unwrap(), mixin_text);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
