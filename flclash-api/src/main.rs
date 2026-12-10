#![recursion_limit = "256"]
//! flclash-api (Rust/Tokio): the WebUI backend for luci-app-flclash.
//!
//! Drop-in replacement for the Go bridge: same binary name, same CLI flags
//! (-listen / -controller / -ui / -data / -init), same /flclash/api contract,
//! same /flclash/ static origin — so init.d, ACL, LuCI and the WebUI stay
//! byte-for-byte unchanged.
//!
//! Layout (one concern per module):
//!   state.rs    — shared state, /proc helpers, formatting, snapshot cache
//!   events.rs   — event envelope + broadcast bus (single producer model)
//!   tasks.rs    — long-running operation registry (progress on `tasks` topic)
//!   ws.rs       — WebSocket transport: auth, subscriptions, gap recovery
//!   core.rs     — core capability matrix (mihomo vs sing-box)
//!   ctrl.rs     — loopback controller client + curl-backed fetch/stream
//!   convert.rs  — subscription format detection and node parsing
//!   config.rs   — config.yaml view + settings persistence
//!   profiles.rs — profile store, import/update/apply, service control
//!   loops.rs    — background samplers and maintenance loops
//!   ipinfo.rs   — outbound IP profile lookup (CF-first multi-source chain)
//!   api.rs      — HTTP handlers

mod acl;
mod api;
mod backup;
mod config;
mod convert;
mod core;
mod coremgmt;
mod ctrl;
mod diagnostics;
mod dnsengine;
mod events;
mod ipinfo;
mod logring;
mod loops;
mod mixin;
mod preflight;
mod peer;
mod probe;
mod profiles;
mod rules;
mod singbox;
mod state;
mod tasks;
mod timesync;
mod uci;
mod update;
mod ws;

use std::io::Write;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::json;
use state::AppState;

/// Writes a generated config 0600 and fsyncs it before returning. Generated
/// documents carry node credentials and must never be world-readable.
fn write_private(path: &str, bytes: &[u8]) -> Result<(), String> {
    let path = std::path::Path::new(path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| format!("打开失败: {e}"))?;
    file.write_all(bytes).map_err(|e| format!("写入失败: {e}"))?;
    file.sync_all().map_err(|e| format!("同步失败: {e}"))?;
    Ok(())
}

/// Accepts both `-flag value` and `-flag=value` (and `--flag`), matching the
/// flag style the Go bridge accepted from /etc/init.d/flclash-api.
fn flag_value(args: &[String], name: &str, default: &str) -> String {
    let long = format!("-{}", name); // "-listen" -> "--listen"
    for (i, arg) in args.iter().enumerate() {
        if arg == name || arg == &long {
            return args
                .get(i + 1)
                .cloned()
                .unwrap_or_else(|| default.to_string());
        }
        for prefix in [format!("{}=", name), format!("{}=", long)] {
            if let Some(rest) = arg.strip_prefix(&prefix) {
                return rest.to_string();
            }
        }
    }
    default.to_string()
}

/// Length-independent comparison for the shared secret: `==` short-circuits on
/// the first differing byte and leaks prefix length over the network.
pub(crate) fn secret_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Short-lived jump tokens written by the LuCI rpcd object (0600, root only).
/// They let the WebUI open without the raw API secret ever travelling through
/// ubus/URLs; the tokens are revoked on reboot and capped by the writer.
/// Returns false for an empty/missing token file, so a vanished file cannot
/// turn into "any token is valid".
#[allow(dead_code)] // covered by the jump-token unit tests
pub(crate) fn token_in_text(data: &str, provided: &str) -> bool {
    if provided.is_empty() {
        return false;
    }
    data.lines().any(|line| {
        let token = line.trim();
        token.len() == provided.len() && secret_eq(token.as_bytes(), provided.as_bytes())
    })
}

pub(crate) fn jump_token_valid(provided: &str) -> bool {
    if provided.is_empty() {
        return false;
    }
    let Ok(path) = std::env::var("FLCLASH_JUMP_TOKENS") else {
        return false;
    };
    if path.is_empty() {
        return false;
    }
    // Cache the token file by (path, mtime): the auth middleware runs on
    // every request, and a failed authentication used to trigger a blocking
    // file read on a Tokio worker each time.
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Option<(String, u64, Vec<String>)>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(None));
    let mut guard = match cache.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let stamp = std::fs::metadata(&path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let reusable = match guard.as_ref() {
        Some((cached_path, cached_stamp, _)) => cached_path == &path && *cached_stamp == stamp,
        None => false,
    };
    if !reusable {
        let Ok(data) = std::fs::read_to_string(&path) else {
            *guard = None;
            return false;
        };
        let tokens: Vec<String> = data
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect();
        *guard = Some((path.clone(), stamp, tokens));
    }
    let Some((_, _, tokens)) = guard.as_ref() else {
        return false;
    };
    tokens.iter().any(|token| {
        token.len() == provided.len() && secret_eq(token.as_bytes(), provided.as_bytes())
    })
}

fn api_secret() -> Option<String> {
    std::env::var("FLCLASH_API_SECRET")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

pub(crate) fn secret_is_valid(value: &str) -> bool {
    value.len() >= 16 && value.chars().all(|c| c.is_ascii_graphic())
}

/// `require_secret=1` (default) turns an empty/short secret into a hard
/// startup failure: this process can rewrite configs, install cores and drive
/// the firewall, so an unauthenticated listener on 0.0.0.0 is a root console.
fn enforce_secret(secret: &Option<String>) {
    let required = std::env::var("FLCLASH_API_REQUIRE_SECRET")
        .map(|value| value != "0")
        .unwrap_or(true);
    if !required {
        if secret.is_none() {
            eprintln!("WARNING: FLCLASH_API_REQUIRE_SECRET=0 and no API secret; the control plane is unauthenticated");
        }
        return;
    }
    let valid = secret.as_deref().map(secret_is_valid).unwrap_or(false);
    if !valid {
        eprintln!(
            "FATAL: refusing to start: FLCLASH_API_SECRET is missing or shorter than 16 printable chars. \
             Generate one with: head -c 32 /dev/urandom | md5sum | cut -d' ' -f1 > /etc/flclash/api.secret && chmod 600 /etc/flclash/api.secret"
        );
        std::process::exit(1);
    }
}

async fn auth(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    if let Some(secret) = &st.secret {
        let got = req
            .headers()
            .get("x-flclash-secret")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .or_else(|| {
                req.headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim_start_matches("Bearer ").trim().to_string())
            });
        let allowed = got
            .as_deref()
            .map(|value| secret_eq(value.as_bytes(), secret.as_bytes()) || jump_token_valid(value))
            .unwrap_or(false);
        if !allowed {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorized"})),
            )
                .into_response();
        }
    }
    next.run(req).await
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Native runtime helper modes (`flclash-api --rules …`, and the legacy
    // `-init` contract that calls the binary with start/stop/restart).
    // Everything that used to live in proxy-rules.sh / service-core /
    // converge.sh / preflight.sh / runtime-init.sh / stop-all.sh is dispatched
    // here, before the HTTP server starts.
    if args.len() >= 2 {
        match args[1].as_str() {
            "--rules" => std::process::exit(rules::cli(&args[2..])),
            "--geo-update" => {
                // `main` already runs inside the #[tokio::main] runtime: a
                // nested `block_on` (or a second runtime) panics with
                // "Cannot start a runtime from within a runtime". Await the
                // future on the existing runtime instead.
                std::process::exit(update::geo_update(&args[2..]).await);
            }
            "start" | "stop" | "restart" if args.len() == 2 => {
                std::process::exit(rules::service_core_alias(&args[1]));
            }
            _ => {}
        }
    }

    // Offline conversion helper: `flclash-api --singbox-convert <in.yaml> <out.json>`.
    // Used by init.d and core_switch so a subscription is translated to
    // sing-box losslessly (proxies/groups/rules/DNS/TUN) at startup and on
    // every core switch, without requiring a running API process.
    if args.len() >= 4 && (args[1] == "--singbox-convert" || args[1] == "-singbox-convert") {
        match std::fs::read_to_string(&args[2])
            .map_err(|e| format!("读取失败: {}", e))
            .and_then(|yaml| singbox::convert(&yaml))
            .map(|json| singbox::normalize_converted_json(&json))
            .map(|json| peer::apply_cached_peers(&json, std::path::Path::new(&args[2])))
            .and_then(|json| std::fs::write(&args[3], json).map_err(|e| format!("写入失败: {}", e)))
        {
            Ok(()) => {
                eprintln!("singbox convert ok: {} -> {}", args[2], args[3]);
                return;
            }
            Err(e) => {
                eprintln!("singbox convert failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    // Minimal native document for a fresh install without a subscription:
    // `flclash-api --singbox-minimal <out.json> [controller] [mixed_port] [mode]`.
    if args.len() >= 3 && (args[1] == "--singbox-minimal" || args[1] == "-singbox-minimal") {
        let controller = args
            .get(3)
            .cloned()
            .unwrap_or_else(|| "127.0.0.1:9097".to_string());
        let mixed_port = args
            .get(4)
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(7892);
        let mode = args.get(5).map(String::as_str).unwrap_or("rule");
        let document = singbox::minimal_config(&controller, mixed_port, mode);
        match write_private(&args[2], document.as_bytes()) {
            Ok(()) => {
                eprintln!("singbox minimal config written: {}", args[2]);
                return;
            }
            Err(err) => {
                eprintln!("singbox minimal config failed: {err}");
                std::process::exit(1);
            }
        }
    }

    let listen = flag_value(&args, "-listen", "0.0.0.0:9098");
    let controller = flag_value(&args, "-controller", "127.0.0.1:9097")
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .to_string();
    let ui_dir = flag_value(&args, "-ui", "/www/flclash");
    let data_dir = flag_value(&args, "-data", "/etc/flclash");
    let init_script = flag_value(&args, "-init", "/usr/libexec/flclash/service-core");
    let secret = api_secret();
    enforce_secret(&secret);

    // `-ui off` (or an empty value) keeps the REST/WS control plane alive but
    // disables the static WebUI. The LuCI page can toggle this through UCI
    // `flclash.webui.enabled`; the API itself must stay reachable from
    // 127.0.0.1 so LuCI keeps controlling the service.
    let ui_enabled = !matches!(ui_dir.trim(), "" | "off" | "none" | "0");

    let st = AppState::new(controller, ui_dir, data_dir, init_script, secret);
    // Legacy installs (and profiles imported before dual-config storage) may
    // only have config.yaml / p<id>.yaml. Build the sing-box document once at
    // startup so a later core switch can reuse it instead of parsing YAML.
    let _ = profiles::refresh_active_singbox(&st);

    eprintln!(
        "flclash-api listening on {}, controller {}, ui {} (auth: {}, webui: {})",
        listen,
        st.controller,
        st.ui_dir,
        if st.secret.is_some() {
            "secret"
        } else {
            "disabled"
        },
        if ui_enabled { "enabled" } else { "disabled" }
    );

    tokio::spawn(loops::sample_status(st.clone()));
    tokio::spawn(loops::sample_traffic(st.clone()));
    tokio::spawn(loops::sample_logs(st.clone()));
    logring::spawn(st.clone());
    // Keep log dates sane even when sysntpd has not run yet (cold boot).
    timesync::spawn();
    tokio::spawn(loops::sample_dns_log(st.clone()));
    tokio::spawn(loops::sample_proxies(st.clone()));
    tokio::spawn(loops::sample_connections(st.clone()));
    tokio::spawn(loops::sync_proxy(st.clone()));
    tokio::spawn(loops::auto_update(st.clone()));
    tokio::spawn(ipinfo::refresh_outbound(st.clone()));
    // The native DNS engine owns every DNS path of the plugin: dnsmasq points
    // at its listener, it performs the split itself, forwards proxied names to
    // the core and falls back to the native upstreams when the core is down.
    dnsengine::spawn(st.clone());

    let protected = Router::new()
        .route("/status", get(api::status))
        .route("/ipinfo/refresh", post(api::ipinfo_refresh))
        .route("/memory", get(api::memory))
        .route("/rules", get(api::rules))
        .route("/providers/proxies", get(api::providers))
        .route(
            "/providers/proxies/{name}/update",
            post(api::proxy_provider_update),
        )
        .route("/dns/resolve", get(api::dns_resolve))
        .route("/dns/queries", get(api::dns_queries))
        .route("/dns/flush", post(api::dns_flush))
        .route("/dns/engine", get(api::dns_engine_status))
        .route("/dns/engine/queries", get(api::dns_engine_queries))
        .route("/dns/engine/flush", post(api::dns_engine_flush))
        .route("/dns/engine/reload", post(api::dns_engine_reload))
        .route("/dns/engine/config", post(api::dns_engine_config))
        .route("/dns/engine/rules/update", post(api::dns_engine_rules_update))
        .route("/dns/engine/resolve", get(api::dns_engine_resolve))
        .route(
            "/config",
            get(api::config_get)
                .put(api::config_put)
                .patch(api::config_put),
        )
        .route("/proxies", get(api::proxies))
        .route("/proxies/select", post(api::proxies_select))
        .route("/proxies/delay", post(api::proxies_delay))
        .route("/proxies/group-delay", post(api::proxies_group_delay))
        .route("/probe/capabilities", get(api::probe_capabilities))
        .route("/probe/batch", post(api::probe_batch))
        .route("/probe/cancel", post(api::probe_cancel))
        .route("/probe/direct", post(api::probe_direct))
        .route("/connections", get(api::connections))
        .route("/connections/{id}", delete(api::connection_close))
        .route("/logs", get(api::logs))
        .route("/logs/raw", get(api::logs_raw))
        .route("/logs/clear", post(api::logs_clear))
        .route("/tasks", get(api::tasks_list))
        .route("/tasks/{id}", get(api::task_get))
        .route("/core/capabilities", get(api::core_capabilities))
        .route("/ws/stats", get(api::ws_stats))
        .route(
            "/mixin",
            get(api::mixin_get)
                .put(api::mixin_put)
                .patch(api::mixin_put),
        )
        .route("/config/validate", post(api::config_validate))
        .route(
            "/profiles/{id}/raw",
            get(api::profile_raw).put(api::profile_raw_put),
        )
        .route("/backup", get(api::backup_list).post(api::backup_create))
        .route("/backup/download/{name}", get(api::backup_download))
        .route("/backup/restore", post(api::backup_restore_snapshot))
        .route("/backup/upload", post(api::backup_upload))
        .route("/backup/{name}", delete(api::backup_delete))
        .route("/system/proxy", get(api::system_proxy))
        .route("/diagnostics", get(api::diagnostics))
        .route("/profiles", get(api::profiles_get))
        .route("/profiles/import", post(api::profiles_import))
        .route("/profiles/import-local", post(api::profiles_import_local))
        .route("/profiles/update-all", post(api::profiles_update_all))
        .route("/profiles/{id}/apply", post(api::profiles_apply))
        .route("/profiles/{id}/update", post(api::profiles_update))
        .route(
            "/profiles/{id}",
            axum::routing::patch(api::profiles_edit)
                .put(api::profiles_edit)
                .delete(api::profiles_delete),
        )
        .route("/service/{action}", post(api::service_action))
        .route("/proxy", get(api::proxy_status))
        .route("/proxy/mode", axum::routing::put(api::proxy_mode_set))
        .route("/proxy/{action}", post(api::proxy_toggle))
        .route("/proxy/acl", get(api::acl_get).put(api::acl_put))
        .route(
            "/client/allow-insecure",
            get(api::get_allow_insecure).put(api::put_allow_insecure),
        )
        .route("/dns/config", get(api::dns_config))
        .route("/providers/rules", get(api::rule_providers))
        .route(
            "/providers/rules/{name}/update",
            post(api::rule_provider_update),
        )
        .route("/system/geo", get(api::geo_status).post(api::geo_update).put(api::geo_config))
        .route("/core", get(api::core_info))
        .route_layer(middleware::from_fn_with_state(st.clone(), auth));

    // The WebSocket route authenticates itself: browsers cannot set headers on
    // an upgrade request, so auth happens in-band (`auth` message / query /
    // header) together with an Origin check.
    let realtime = Router::new().route("/ws", get(ws::ws_handler));

    // Public metadata: the LuCI page reads the core version with busybox wget
    // (no header support for a quoting-safe secret), and a version string is
    // not sensitive. Everything else stays behind the secret.
    let public = Router::new().route("/version", get(api::version));

    let mut app = Router::new().nest("/flclash/api", public.merge(protected).merge(realtime));
    if ui_enabled {
        app = app
            .route("/", get(api::static_index))
            .route("/flclash", get(api::static_index))
            .route("/flclash/", get(api::static_root))
            .route("/flclash/{*path}", get(api::static_file));
    }
    let app: Router<()> = app
        .layer(axum::extract::DefaultBodyLimit::max(crate::state::MAX_BODY))
        .with_state(st.clone());

    let server = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|err| {
            eprintln!("flclash-api: 绑定 {listen} 失败: {err}");
            std::process::exit(1);
        });
    if let Err(err) = axum::serve(server, app).await {
        // A transient accept error must not kill the control plane with
        // `panic = "abort"` — the router may need this API to recover.
        eprintln!("flclash-api: 服务异常退出: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_policy_rejects_empty_short_and_control_chars() {
        assert!(!secret_is_valid(""));
        assert!(!secret_is_valid("short"));
        assert!(!secret_is_valid("0123456789abcde\n"));
        assert!(secret_is_valid("0123456789abcdef"));
        assert!(secret_is_valid("A_Z-9.~+/=0123456789"));
    }

    #[test]
    fn jump_token_file_matches_exact_lines_only() {
        let file = "aaaa\nbbbb  \ncccc\n";
        assert!(token_in_text(file, "bbbb"));
        assert!(token_in_text(file, "cccc"));
        assert!(!token_in_text(file, ""));
        assert!(!token_in_text(file, "bbbbbbbb"));
        assert!(!token_in_text(file, "dddd"));
    }

    #[test]
    fn constant_time_compare_is_exact() {
        assert!(secret_eq(b"abc", b"abc"));
        assert!(!secret_eq(b"abc", b"abd"));
        assert!(!secret_eq(b"abc", b"ab"));
    }
}
