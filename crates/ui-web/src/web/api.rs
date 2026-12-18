//! The routes of the loopback API. Every `/api` call has to carry the per-run
//! token the tray handed to the browser in the URL fragment, and only a Host
//! header that names the loopback interface is answered at all - a page on
//! another origin that guessed the port gets nothing.

use std::sync::{Arc, Mutex, MutexGuard};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::app::{AccelField, App, GeneralField, SelectionKind};
use crate::shell;
use crate::state;

use super::dto;
use super::http::{Request, Response};

pub struct State {
    pub app: Arc<Mutex<App>>,
    pub token: String,
    pub port: u16,
}

fn lock(state: &State) -> MutexGuard<'_, App> {
    state
        .app
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn json<T: Serialize>(value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(body) => Response::new(200, "application/json; charset=utf-8", body),
        Err(e) => Response::text(500, &format!("serialize: {e}")),
    }
}

fn parse_body<T: DeserializeOwned>(request: &Request) -> Result<T, Response> {
    serde_json::from_slice(&request.body)
        .map_err(|e| Response::text(400, &format!("Bad Request: {e}")))
}

fn query_number(request: &Request, name: &str) -> Option<u64> {
    request.query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        if key == name {
            value.parse().ok()
        } else {
            None
        }
    })
}

/// A browser sends the address it was given; anything else is a page that
/// found the port some other way (DNS rebinding, a probe).
fn host_allowed(state: &State, request: &Request) -> bool {
    let Some(host) = request.header("host") else {
        return false;
    };
    let host = host.trim();
    let port = state.port.to_string();
    host.eq_ignore_ascii_case("127.0.0.1")
        || host.eq_ignore_ascii_case("localhost")
        || host.eq_ignore_ascii_case(&format!("127.0.0.1:{port}"))
        || host.eq_ignore_ascii_case(&format!("localhost:{port}"))
}

fn token_matches(state: &State, request: &Request) -> bool {
    let Some(given) = request.header("x-wtlite-token") else {
        return false;
    };
    let (given, expected) = (given.as_bytes(), state.token.as_bytes());
    if given.len() != expected.len() {
        return false;
    }
    given
        .iter()
        .zip(expected)
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

/// The page itself, its scripts and styles: no token, because these are what
/// carry it to the API.
fn asset(request: &Request) -> Response {
    if request.method != "GET" {
        return Response::text(405, "Method Not Allowed");
    }
    if request.path == "/icon.png" {
        // Written by the loader when it recolours the application icon.
        return match std::fs::read(wtlite_core::paths::cache_dir().join("icon.png")) {
            Ok(body) => Response::new(200, "image/png", body),
            Err(_) => Response::text(404, "Not Found"),
        };
    }
    match super::assets::get(&request.path) {
        Some((mime, body)) => Response::new(200, mime, body.to_vec()),
        None => Response::text(404, "Not Found"),
    }
}

fn cert(state: &State, install: bool) -> Response {
    // The certificate store is slow and may put up a prompt: answer with the
    // lock released.
    let cert = lock(state).cert();
    let result = if install {
        cert.install()
    } else {
        cert.remove()
    };
    let msg = result.unwrap_or_else(|e| format!("失败: {e}"));
    let mut app = lock(state);
    app.note_cert(if install { "install" } else { "remove" }, msg);
    json(&dto::status(&app))
}

fn hosts_reset(state: &State) -> Response {
    let msg = match wtlite_core::hosts::reset_file() {
        Ok(()) => "Hosts 已重置".to_string(),
        Err(e) => format!("重置失败: {e}"),
    };
    let mut app = lock(state);
    app.note_hosts(msg);
    json(&dto::status(&app))
}

#[derive(Serialize)]
struct Opened {
    ok: bool,
}

fn open(target: &str) -> Response {
    let ok = match target {
        "cert-dir" => shell::open_path(&wtlite_core::paths::cert_dir().to_string_lossy()),
        "log-dir" => shell::open_path(&wtlite_core::paths::log_dir().to_string_lossy()),
        "hosts-edit" => {
            shell::open_hosts_editor();
            true
        }
        "hosts-reveal" => {
            shell::reveal_hosts();
            true
        }
        _ => return Response::text(404, "Not Found"),
    };
    json(&Opened { ok })
}

#[derive(Deserialize)]
struct Toggle {
    field: String,
    on: bool,
}

#[derive(Deserialize)]
struct ModePayload {
    mode: i32,
}

#[derive(Deserialize)]
struct SelectionPayload {
    kind: String,
    id: String,
    on: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProxyPayload {
    mode: i32,
    port: String,
    dns: String,
    use_doh: bool,
    doh_address: String,
    before_dns_check: bool,
    enable_http_to_https: bool,
    enable_tls_decryption: bool,
    two_level_enable: bool,
    two_level_type: i32,
    two_level_ip: String,
    two_level_port: String,
    two_level_user: String,
    two_level_password: String,
}

fn general_field(name: &str) -> Option<GeneralField> {
    Some(match name {
        "autoRunOnStartup" => GeneralField::AutoRunOnStartup,
        "minimizeOnStartup" => GeneralField::MinimizeOnStartup,
        "trayIcon" => GeneralField::TrayIcon,
        "gpu" => GeneralField::Gpu,
        _ => return None,
    })
}

fn accel_field(name: &str) -> Option<AccelField> {
    Some(match name {
        "programStartupRunProxy" => AccelField::StartupRun,
        "enableHttpProxyToHttps" => AccelField::HttpToHttps,
        "isEnableScript" => AccelField::Script,
        _ => return None,
    })
}

fn selection_kind(name: &str) -> Option<SelectionKind> {
    Some(match name {
        "group" => SelectionKind::Group,
        "container" => SelectionKind::Container,
        "leaf" => SelectionKind::Leaf,
        _ => return None,
    })
}

pub fn handle(state: &State, request: &Request) -> Response {
    if !host_allowed(state, request) {
        return Response::text(403, "Forbidden");
    }
    let Some(route) = request.path.strip_prefix("/api/") else {
        return asset(request);
    };
    if !token_matches(state, request) {
        return Response::text(401, "Unauthorized");
    }

    let method = request.method.as_str();
    // The calls that wait on the certificate store, the hosts file or another
    // program answer without holding the app lock.
    match (method, route) {
        ("POST", "cert/install") => return cert(state, true),
        ("POST", "cert/remove") => return cert(state, false),
        ("POST", "hosts/reset") => return hosts_reset(state),
        ("POST", _) if route.starts_with("open/") => return open(&route["open/".len()..]),
        _ => {}
    }

    let mut app = lock(state);
    match (method, route) {
        ("GET", "status") => json(&dto::status(&app)),
        ("GET", "tree") => json(&dto::tree(&app)),
        ("GET", "logs") => json(&dto::logs(
            &app,
            query_number(request, "since").unwrap_or(0),
        )),
        ("POST", "logs/clear") => {
            app.clear_logs();
            json(&dto::logs_cleared(&app))
        }
        ("GET", "traffic") => json(&dto::traffic(&mut app)),
        ("GET", "nettest") => json(&dto::nettest(&app)),
        ("POST", "nettest/start") => {
            app.start_nettest();
            json(&dto::nettest(&app))
        }
        ("GET", "settings") => json(&dto::settings(&app)),
        ("POST", "settings/general") => {
            let toggle: Toggle = match parse_body(request) {
                Ok(toggle) => toggle,
                Err(response) => return response,
            };
            let Some(field) = general_field(&toggle.field) else {
                return Response::text(400, "unknown field");
            };
            app.set_general(field, toggle.on);
            json(&dto::settings(&app))
        }
        ("POST", "settings/general/save") => {
            app.save_general();
            json(&dto::status(&app))
        }
        ("POST", "settings/accel") => {
            let toggle: Toggle = match parse_body(request) {
                Ok(toggle) => toggle,
                Err(response) => return response,
            };
            let Some(field) = accel_field(&toggle.field) else {
                return Response::text(400, "unknown field");
            };
            app.set_accel_field(field, toggle.on);
            json(&dto::settings(&app))
        }
        ("POST", "settings/accel/save") => {
            app.save_accel();
            json(&dto::status(&app))
        }
        ("POST", "mode") => {
            let payload: ModePayload = match parse_body(request) {
                Ok(payload) => payload,
                Err(response) => return response,
            };
            app.switch_proxy_mode(state::mode_from_index(payload.mode));
            json(&dto::status(&app))
        }
        ("POST", "selection") => {
            let payload: SelectionPayload = match parse_body(request) {
                Ok(payload) => payload,
                Err(response) => return response,
            };
            let Some(kind) = selection_kind(&payload.kind) else {
                return Response::text(400, "unknown kind");
            };
            if !app.set_selection(kind, &payload.id, payload.on) {
                return Response::text(404, "no such row");
            }
            json(&dto::tree(&app))
        }
        ("GET", "proxy-settings") => json(&dto::proxy_settings(&app)),
        ("POST", "proxy-settings") => {
            let payload: ProxyPayload = match parse_body(request) {
                Ok(payload) => payload,
                Err(response) => return response,
            };
            let current = state::ProxyDialogData::from_settings(&app.settings.proxy);
            let data = state::ProxyDialogData {
                mode: state::mode_from_index(payload.mode),
                port: state::parse_port(&payload.port, current.port),
                dns: payload.dns,
                use_doh: payload.use_doh,
                doh_address: payload.doh_address,
                before_dns_check: payload.before_dns_check,
                enable_http_to_https: payload.enable_http_to_https,
                enable_tls_decryption: payload.enable_tls_decryption,
                two_level_enable: payload.two_level_enable,
                two_level_type: state::external_proxy_from_index(payload.two_level_type),
                two_level_ip: payload.two_level_ip,
                two_level_port: state::parse_port(&payload.two_level_port, current.two_level_port),
                two_level_user: payload.two_level_user,
                two_level_password: payload.two_level_password,
            };
            app.apply_proxy_dialog(data);
            json(&dto::status(&app))
        }
        ("GET", "cert/info") => json(&dto::cert_info(&app)),
        ("GET", "plugins") => json(&dto::plugins()),
        ("POST", "plugins/reload") => {
            let plugins = app.reload_plugins();
            json(&dto::plugins_reloaded(&app, &plugins))
        }
        ("GET", "about") => json(&dto::about()),
        ("POST", _) if route.starts_with("accel/") => {
            match &route["accel/".len()..] {
                "start" => app.start_accel(),
                "stop" => app.stop_accel(),
                "toggle" => app.toggle_accel(),
                _ => return Response::text(404, "Not Found"),
            }
            json(&dto::status(&app))
        }
        _ => Response::text(404, "Not Found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "secret";

    fn state() -> State {
        State {
            app: Arc::new(Mutex::new(App::for_test())),
            token: TOKEN.to_string(),
            port: 1234,
        }
    }

    fn request(method: &str, target: &str, host: &str, token: Option<&str>, body: &str) -> Request {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut headers = vec![("host".to_string(), host.to_string())];
        if let Some(token) = token {
            headers.push(("x-wtlite-token".to_string(), token.to_string()));
        }
        Request {
            method: method.to_string(),
            path: path.to_string(),
            query: query.to_string(),
            headers,
            body: body.as_bytes().to_vec(),
        }
    }

    fn call(state: &State, method: &str, target: &str, body: &str) -> Response {
        handle(
            state,
            &request(method, target, "127.0.0.1:1234", Some(TOKEN), body),
        )
    }

    fn text(response: &Response) -> String {
        String::from_utf8_lossy(&response.body).into_owned()
    }

    #[test]
    fn the_api_needs_the_token_and_a_loopback_host() {
        let state = state();
        assert_eq!(call(&state, "GET", "/api/status", "").status, 200);

        let wrong = request("GET", "/api/status", "127.0.0.1:1234", Some("wrong"), "");
        assert_eq!(handle(&state, &wrong).status, 401);
        let none = request("GET", "/api/status", "127.0.0.1:1234", None, "");
        assert_eq!(handle(&state, &none).status, 401);
        let elsewhere = request("GET", "/api/status", "example.com:1234", Some(TOKEN), "");
        assert_eq!(handle(&state, &elsewhere).status, 403);

        // The document is what carries the token, so it needs none of its own.
        let page = request("GET", "/", "localhost:1234", None, "");
        assert_eq!(handle(&state, &page).status, 200);
        let missing = request("GET", "/assets/nothing.js", "127.0.0.1", None, "");
        assert_eq!(handle(&state, &missing).status, 404);
    }

    #[test]
    fn a_ticked_row_answers_with_the_whole_tree() {
        let state = state();
        let leaf = lock(&state)
            .groups
            .iter()
            .flat_map(|g| g.items.iter())
            .find(|p| p.items.is_empty())
            .expect("the built-in list has a leaf")
            .id
            .clone();

        let body = format!(r#"{{"kind":"leaf","id":"{leaf}","on":true}}"#);
        let response = call(&state, "POST", "/api/selection", &body);
        assert_eq!(response.status, 200);
        let tree: serde_json::Value = serde_json::from_slice(&response.body).expect("a tree");
        assert_eq!(tree["rev"], 1, "the page is told the tree changed");
        assert!(tree["platform"][0]["children"].is_array());

        // A row that is not there, and a kind that does not exist.
        let missing = call(
            &state,
            "POST",
            "/api/selection",
            r#"{"kind":"leaf","id":"no-such-id","on":true}"#,
        );
        assert_eq!(missing.status, 404);
        let unknown = call(
            &state,
            "POST",
            "/api/selection",
            r#"{"kind":"page","id":"x","on":true}"#,
        );
        assert_eq!(unknown.status, 400);
    }

    #[test]
    fn the_log_buffer_is_paged_and_cleared() {
        let state = state();
        lock(&state).push_log("first".into());
        lock(&state).push_log("second".into());

        let all = text(&call(&state, "GET", "/api/logs?since=0", ""));
        assert!(all.contains("\"reset\":false"), "{all}");
        assert!(all.contains("first") && all.contains("second"), "{all}");

        let tail = text(&call(&state, "GET", "/api/logs?since=1", ""));
        assert!(!tail.contains("first") && tail.contains("second"), "{tail}");

        // Clearing keeps the numbering but tells the page to drop its lines.
        let cleared = text(&call(&state, "POST", "/api/logs/clear", ""));
        assert!(cleared.contains("\"reset\":true"), "{cleared}");
        let after = text(&call(&state, "GET", "/api/logs?since=2", ""));
        assert!(after.contains("\"lines\":[]"), "{after}");
    }

    #[test]
    fn a_setting_is_answered_with_the_settings_and_unknown_fields_are_refused() {
        let state = state();
        let response = call(
            &state,
            "POST",
            "/api/settings/general",
            r#"{"field":"minimizeOnStartup","on":true}"#,
        );
        assert_eq!(response.status, 200);
        let settings: serde_json::Value = serde_json::from_slice(&response.body).expect("settings");
        assert_eq!(settings["general"]["minimizeOnStartup"], true);

        let refused = call(
            &state,
            "POST",
            "/api/settings/accel",
            r#"{"field":"gpu","on":true}"#,
        );
        assert_eq!(refused.status, 400);
        let broken = call(&state, "POST", "/api/settings/accel", "not json");
        assert_eq!(broken.status, 400);
        assert_eq!(call(&state, "GET", "/api/nowhere", "").status, 404);
    }

    #[test]
    fn the_plugin_endpoints_answer_with_a_list_and_a_reload() {
        let state = state();
        let list = call(&state, "GET", "/api/plugins", "");
        assert_eq!(list.status, 200);
        let plugins: serde_json::Value =
            serde_json::from_slice(&list.body).expect("a plugins document");
        assert!(plugins["dir"].is_string(), "{plugins}");
        assert!(plugins["plugins"].is_array(), "{plugins}");

        let reloaded = call(&state, "POST", "/api/plugins/reload", "");
        assert_eq!(reloaded.status, 200);
        let body: serde_json::Value =
            serde_json::from_slice(&reloaded.body).expect("a reload document");
        assert!(body["plugins"].is_array(), "{body}");
        assert_eq!(body["status"]["version"], wtlite_core::APP_VERSION);
        assert!(
            body["status"]["toast"].is_object(),
            "the reload reports back"
        );
    }
}
