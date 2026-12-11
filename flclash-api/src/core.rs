//! Core capability model (sing-box only).
//!
//! Since 2.0 the plugin drives exactly one core: the `sing-box` binary that
//! ships with the OpenWrt/ImmortalWrt feed (`+sing-box`). mihomo support —
//! the second binary, the core switch, the MetaCubeX updater and the
//! mihomo-only rule-provider/mode paths — has been removed. The WebUI still
//! asks for the capability matrix so it can hide features the core genuinely
//! cannot provide instead of probing and guessing.

use serde_json::{json, Value};

/// Whether the proxy core is allowed to start. The API process always runs;
/// only the core is gated by `flclash.main.enabled`. Subscription imports use
/// this to decide whether the local proxy is a usable fetch path.
pub fn proxy_enabled() -> bool {
    crate::config::uci_get_cached("flclash.main.enabled") == "1"
}

/// The only core this build supports. Kept as a function because many call
/// sites read it as "which document do I hand the controller".
pub fn configured_core() -> String {
    "sing-box".into()
}

/// Capability matrix for sing-box.
///
/// `runtimeMode` is false: sing-box has no runtime mode switch, the converter
/// bakes global/direct/rule into the generated route table. `ruleProviders`
/// stays false for the same reason — resources are merged at conversion time.
pub fn capabilities() -> Value {
    json!({
        "core": "sing-box",
        "clashApi": true,
        "proxies": true,
        "proxyProviders": true,
        "ruleProviders": false,
        "rules": true,
        "connections": true,
        "logStream": true,
        "trafficStream": true,
        "runtimeMode": false,
        "runtimeTun": true,
        "dnsQuery": false,
        // Fake-IP is disabled plugin-wide (uci-defaults forces dns.mode=redir-host),
        // so there is no fake-ip pool to flush. Advertise false to keep the
        // capability matrix honest for clients that gate UI actions on it.
        "fakeIpFlush": false,
    })
}

/// `GET /core/capabilities` payload — includes the live controller version
/// when the core answers, so the UI can tell "configured" from "running".
pub async fn payload(st: &crate::state::AppState) -> Value {
    let mut body = capabilities();
    body["configured"] = json!(true);
    let reachable = crate::ctrl::ctrl_req(
        &st.controller,
        st.secret.as_deref(),
        "GET",
        "/version",
        None,
        std::time::Duration::from_secs(2),
    )
    .await
    .map(|reply| reply.status < 500)
    .unwrap_or(false);
    body["running"] = json!(reachable);
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn singbox_does_not_claim_runtime_mode() {
        let caps = capabilities();
        assert_eq!(caps["runtimeMode"], false);
        assert_eq!(caps["ruleProviders"], false);
        // Fake-IP is disabled plugin-wide; no fake-ip pool exists to flush.
        assert_eq!(caps["fakeIpFlush"], false);
        assert_eq!(caps["core"], "sing-box");
    }

    #[test]
    fn configured_core_is_singbox() {
        assert_eq!(configured_core(), "sing-box");
    }
}
