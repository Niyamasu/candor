//! Static checks of the GUI's offline promise (rule 9: no updater, no network) and of the
//! start-up failure log.
//!
//! - `tauri.conf.json`: no plugins, no updater, no dev server URL, no updater artifacts, and a
//!   CSP whose only host sources are the IPC and asset hosts of Tauri itself.
//! - `Cargo.toml`: no `tauri-plugin-*` crate and no HTTP client.
//! - The start log: the rendered message and its id, written into a sandboxed data folder.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::path::Path;

use candor_gui::error::GuiError;
use candor_gui::text::{GuiText, TEXT_ERROR_ID, TextError};
use candor_gui::{START_LOG_FILE, StartError, WINDOW_ERROR_ID, write_start_log_in};
use candor_os::Message;
use candor_testkit::Sandbox;
use serde_json::Value;

/// The only hosts a CSP source may name.
const ALLOWED_HOSTS: [&str; 2] = ["ipc.localhost", "tauri.localhost"];

/// Scheme or wildcard sources that would admit any remote host.
const OPEN_SOURCES: [&str; 5] = ["*", "http:", "https:", "ws:", "wss:"];

/// Crates that make HTTP requests (none may be a dependency of the GUI).
const HTTP_CLIENTS: [&str; 9] = [
    "reqwest",
    "ureq",
    "hyper",
    "isahc",
    "surf",
    "attohttpc",
    "curl",
    "minreq",
    "http-req",
];

/// A file of the crate as text.
fn crate_text(relative: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);

    std::fs::read_to_string(path).unwrap()
} // End of fn crate_text.

/// `tauri.conf.json`, parsed.
fn tauri_config() -> Value {
    serde_json::from_str(&crate_text("tauri.conf.json")).unwrap()
} // End of fn tauri_config.

/// True when `value` or anything below it has the key `key`.
fn has_key(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(map) => {
            map.contains_key(key) || map.values().any(|child| has_key(child, key))
        }
        Value::Array(items) => items.iter().any(|child| has_key(child, key)),
        _ => false,
    } // End of match value.
} // End of fn has_key.

/// The host of a source like `http://ipc.localhost` (`None` when it names no host).
fn source_host(source: &str) -> Option<&str> {
    let (_, rest) = source.split_once("://")?;

    Some(rest.split(['/', ':']).next().unwrap_or(rest))
} // End of fn source_host.

/// The dependency names of the `[dependencies]` tables of a Cargo manifest.
fn dependency_names(manifest: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut in_dependencies = false;

    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_dependencies = line.contains("dependencies");
            continue;
        } // End of if table header.

        let is_entry = in_dependencies && !line.is_empty() && !line.starts_with('#');

        if is_entry {
            let name: &str = line.split(['=', '.', ' ']).next().unwrap_or(line);

            names.push(name.trim().to_owned());
        } // End of if is_entry.
    } // End of for line.

    names
} // End of fn dependency_names.

#[test]
fn configuration_has_no_plugin_updater_or_dev_server() {
    let config = tauri_config();
    let plugins_are_empty = match config.get("plugins") {
        None => true,
        Some(Value::Object(map)) => map.is_empty(),
        Some(_) => false,
    };

    assert!(plugins_are_empty, "no plugin is configured");
    assert!(!has_key(&config, "updater"), "no updater block");
    assert!(!has_key(&config, "devUrl"), "no dev server URL");
    assert!(!has_key(&config, "devPath"), "no Tauri 1 dev server URL");
    assert_eq!(
        config["bundle"]["createUpdaterArtifacts"],
        Value::Bool(false)
    );
    assert_eq!(config["app"]["withGlobalTauri"], Value::Bool(false));
} // End of fn configuration_has_no_plugin_updater_or_dev_server.

#[test]
fn csp_names_no_remote_host() {
    let config = tauri_config();
    let csp: &str = config["app"]["security"]["csp"].as_str().unwrap();
    let sources: Vec<&str> = csp
        .split(';')
        .flat_map(|directive| directive.split_whitespace().skip(1))
        .collect();
    let hosts: Vec<&str> = sources
        .iter()
        .filter_map(|source| source_host(source))
        .collect();

    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("connect-src ipc: http://ipc.localhost"));
    assert!(
        !sources.iter().any(|source| OPEN_SOURCES.contains(source)),
        "{csp}"
    );
    assert!(
        hosts.iter().all(|host| ALLOWED_HOSTS.contains(host)),
        "{hosts:?}"
    );
    assert_eq!(
        config["app"]["security"]["freezePrototype"],
        Value::Bool(true)
    );
} // End of fn csp_names_no_remote_host.

#[test]
fn csp_check_would_catch_a_remote_host() {
    let remote = source_host("https://updates.example.com/feed");
    let local = source_host("http://ipc.localhost");

    assert_eq!(remote, Some("updates.example.com"));
    assert!(!ALLOWED_HOSTS.contains(&remote.unwrap()));
    assert_eq!(local, Some("ipc.localhost"));
    assert_eq!(source_host("'self'"), None);
} // End of fn csp_check_would_catch_a_remote_host.

#[test]
fn manifest_lists_no_tauri_plugin_and_no_http_client() {
    let names: Vec<String> = dependency_names(&crate_text("Cargo.toml"));

    assert!(
        names.iter().any(|name| name == "tauri"),
        "the parser found {names:?}"
    );
    assert!(
        !names.iter().any(|name| name.starts_with("tauri-plugin")),
        "{names:?}"
    );
    assert!(
        !names
            .iter()
            .any(|name| HTTP_CLIENTS.contains(&name.as_str())),
        "{names:?}"
    );
} // End of fn manifest_lists_no_tauri_plugin_and_no_http_client.

#[test]
fn manifest_check_would_catch_a_plugin_or_client() {
    let manifest = "[dependencies]\ntauri-plugin-updater = \"2\"\nreqwest.workspace = true\n";
    let names: Vec<String> = dependency_names(manifest);

    assert_eq!(names, vec!["tauri-plugin-updater", "reqwest"]);
} // End of fn manifest_check_would_catch_a_plugin_or_client.

#[test]
fn start_log_holds_the_rendered_message_and_its_id() {
    let sandbox = Sandbox::new("gui-start-log").unwrap();
    let text = GuiText::en_us().unwrap();
    let report = GuiError::from_message(&text, &Message::new(WINDOW_ERROR_ID));
    let data_dir = sandbox.path().join("data");
    let path = write_start_log_in(&data_dir, &StartError::Tauri(report.clone())).unwrap();
    let content = std::fs::read_to_string(&path).unwrap();

    assert_eq!(path, data_dir.join(START_LOG_FILE));
    assert!(content.contains(WINDOW_ERROR_ID));
    assert!(content.contains(&report.text));
    assert!(
        !content.contains("the window could not be shown"),
        "no Display text"
    );
} // End of fn start_log_holds_the_rendered_message_and_its_id.

#[test]
fn start_log_keeps_only_the_latest_failure() {
    let sandbox = Sandbox::new("gui-start-log-replace").unwrap();
    let text = GuiText::en_us().unwrap();
    let window = GuiError::from_message(&text, &Message::new(WINDOW_ERROR_ID));
    let data_dir = sandbox.path().join("data");
    let missing_text = StartError::Text(TextError::Missing("x".to_owned()));

    write_start_log_in(&data_dir, &StartError::Tauri(window)).unwrap();

    let path = write_start_log_in(&data_dir, &missing_text).unwrap();
    let content = std::fs::read_to_string(path).unwrap();

    assert!(content.contains(TEXT_ERROR_ID));
    assert!(
        !content.contains(WINDOW_ERROR_ID),
        "the older failure was replaced"
    );
    assert!(
        !content.contains("no message has the id"),
        "no Display text"
    );
    assert_eq!(content.lines().count(), 2);
} // End of fn start_log_keeps_only_the_latest_failure.

/// `text` as UTF-16LE bytes, the encoding of VERSIONINFO strings.
fn utf16_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
} // End of fn utf16_bytes.

/// Whether `haystack` holds `needle` anywhere.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
} // End of fn holds.

#[test]
#[cfg(windows)]
fn the_executable_carries_all_seven_versioninfo_strings() {
    let exe = std::fs::read(env!("CARGO_BIN_EXE_candor-gui")).unwrap();
    let names = [
        "CompanyName",
        "FileDescription",
        "FileVersion",
        "InternalName",
        "OriginalFilename",
        "ProductName",
        "ProductVersion",
    ];
    let missing: Vec<&str> = names
        .into_iter()
        .filter(|name| !holds(&exe, &utf16_bytes(name)))
        .collect();

    assert!(
        missing.is_empty(),
        "missing VERSIONINFO strings: {missing:?}"
    );
    assert!(
        holds(&exe, &utf16_bytes("candor-gui.exe")),
        "OriginalFilename value"
    );
} // End of fn the_executable_carries_all_seven_versioninfo_strings.

#[test]
fn the_versioninfo_check_would_catch_a_missing_string() {
    let resource = utf16_bytes("CompanyName\0Candor\0");

    assert!(holds(&resource, &utf16_bytes("CompanyName")));
    assert!(!holds(&resource, &utf16_bytes("OriginalFilename")));
} // End of fn the_versioninfo_check_would_catch_a_missing_string.
