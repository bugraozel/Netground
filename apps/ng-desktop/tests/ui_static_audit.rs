//! Static security and structural integrity audit for `apps/ng-desktop/ui` and `tauri.conf.json`.
//!
//! Verifies Review Focus #1:
//! - Strict offline WebView CSP with Tauri IPC as the only connection target.
//! - Zero DOM XSS / dynamic code-execution sinks across all HTML, CSS, and JS files.
//! - Zero external `http://`, `https://`, `ws://`, or `wss://` resource URLs (allowing only the W3C SVG XML namespace literal).
//! - Required 4-zone Discord+GitHub shell landmarks, modals, design tokens, and core ES2022 modules.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const SVG_NS_LITERAL: &str = "http://www.w3.org/2000/svg";

fn app_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn ui_root() -> PathBuf {
    app_root().join("ui")
}

fn collect_ui_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries =
        fs::read_dir(dir).unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()));
    for entry in entries {
        let entry =
            entry.unwrap_or_else(|e| panic!("failed to read dir entry in {}: {e}", dir.display()));
        let path = entry.path();
        if path.is_dir() {
            collect_ui_files(&path, out);
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if matches!(
                ext.to_ascii_lowercase().as_str(),
                "html" | "htm" | "css" | "js" | "mjs" | "svg"
            ) {
                out.push(path);
            }
        }
    }
}

fn parse_csp_directives(csp: &str) -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    for raw_directive in csp.split(';') {
        let trimmed = raw_directive.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let Some(name) = parts.next() {
            let values = parts.map(|s| s.to_owned()).collect();
            map.insert(name.to_ascii_lowercase(), values);
        }
    }
    map
}

fn has_inline_event_handler_attr(lower_html: &str) -> Option<String> {
    let bytes = lower_html.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }

        // Skip HTML comments cleanly.
        if lower_html[i..].starts_with("<!--") {
            if let Some(end) = lower_html[i + 4..].find("-->") {
                i = i + 4 + end + 3;
                continue;
            }
            return None;
        }

        i += 1;
        // Skip closing tag marker if present.
        if i < bytes.len() && bytes[i] == b'/' {
            i += 1;
        }

        // Advance past the tag name.
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'/'
            && bytes[i] != b'>'
        {
            i += 1;
        }

        // Parse every attribute in this opening tag, handling boolean attrs and `/` separators.
        while i < bytes.len() {
            while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
                i += 1;
            }
            if i >= bytes.len() {
                return None;
            }
            if bytes[i] == b'>' {
                i += 1;
                break;
            }

            let name_start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && bytes[i] != b'='
                && bytes[i] != b'/'
                && bytes[i] != b'>'
            {
                i += 1;
            }
            let name_end = i;
            if name_end == name_start {
                i += 1;
                continue;
            }

            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'=' {
                let attr = &lower_html[name_start..name_end];
                if attr == "style" || (attr.starts_with("on") && attr.len() > 2) {
                    return Some(attr.to_owned());
                }

                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                    let quote = bytes[i];
                    i += 1;
                    while i < bytes.len() && bytes[i] != quote {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                } else {
                    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                        i += 1;
                    }
                }
            }
        }
    }

    None
}

fn contains_js_function_ctor(source: &str) -> bool {
    let needle = "Function(";
    let mut offset = 0usize;
    while let Some(rel) = source[offset..].find(needle) {
        let start = offset + rel;
        let preceded_by_ident = start > 0 && {
            let prev = source.as_bytes()[start - 1];
            prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'$'
        };
        if !preceded_by_ident {
            return true;
        }
        offset = start + needle.len();
    }
    false
}

fn check_script_tags_external_only(html: &str, rel: &str) {
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(rel_start) = lower[cursor..].find("<script") {
        let start = cursor + rel_start;
        let after_kw = start + "<script".len();
        if let Some(next_ch) = lower[after_kw..].chars().next() {
            if !next_ch.is_ascii_whitespace() && next_ch != '>' {
                cursor = after_kw;
                continue;
            }
        }
        let tag_end = lower[after_kw..]
            .find('>')
            .map(|off| after_kw + off)
            .unwrap_or_else(|| panic!("{rel}: unclosed <script> opening tag"));
        let open_tag = &lower[start..=tag_end];
        assert!(
            open_tag.contains("src="),
            "{rel}: inline <script> without src= is forbidden: {open_tag}"
        );
        let close_start = lower[tag_end + 1..]
            .find("</script")
            .map(|off| tag_end + 1 + off)
            .unwrap_or_else(|| panic!("{rel}: missing </script> closing tag"));
        let body = html[tag_end + 1..close_start].trim();
        assert!(
            body.is_empty(),
            "{rel}: inline <script> body must be empty, found: {body}"
        );
        cursor = close_start + "</script".len();
    }
}

#[cfg(windows)]
#[test]
fn windows_desktop_uses_gui_subsystem_even_in_debug_builds() {
    use std::io::{Read, Seek, SeekFrom};

    let mut exe = fs::File::open(env!("CARGO_BIN_EXE_ng-desktop")).unwrap();
    // e_lfanew points to the PE signature. Subsystem is at offset 68
    // in both PE32 and PE32+ optional headers, after the 20-byte COFF header.
    exe.seek(SeekFrom::Start(0x3c)).unwrap();
    let mut offset = [0; 4];
    exe.read_exact(&mut offset).unwrap();
    let pe = u64::from(u32::from_le_bytes(offset));
    exe.seek(SeekFrom::Start(pe + 4 + 20 + 68)).unwrap();
    let mut subsystem = [0; 2];
    exe.read_exact(&mut subsystem).unwrap();
    assert_eq!(u16::from_le_bytes(subsystem), 2, "expected Windows GUI");
}

#[test]
fn windows_installer_has_no_bootstrapper_dependency() {
    let config: serde_json::Value =
        serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
    assert_eq!(
        config["bundle"]["windows"]["webviewInstallMode"]["type"],
        "offlineInstaller"
    );
    let offline = fs::read_to_string(app_root().join("tauri.offline.conf.json")).unwrap();
    let offline: serde_json::Value = serde_json::from_str(&offline).unwrap();
    let mode = &offline["bundle"]["windows"]["webviewInstallMode"];
    assert_eq!(mode["type"], "fixedRuntime");
    assert_eq!(mode["path"], "gen/WebView2");
    let hook = offline["bundle"]["windows"]["nsis"]["installerHooks"]
        .as_str()
        .expect("offline uninstall must handle WebView2 shutdown");
    let source = fs::read_to_string(app_root().join(hook)).unwrap();
    assert!(source.contains("!macro NSIS_HOOK_PREUNINSTALL"));
}

#[test]
fn tauri_conf_enforces_strict_offline_csp() {
    let conf_path = app_root().join("tauri.conf.json");
    let raw = fs::read_to_string(&conf_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", conf_path.display()));
    let json: serde_json::Value =
        serde_json::from_str(&raw).expect("tauri.conf.json must be valid JSON");

    let csp = json
        .pointer("/app/security/csp")
        .and_then(serde_json::Value::as_str)
        .expect("tauri.conf.json must define app.security.csp string");
    let lower_csp = csp.to_ascii_lowercase();

    assert!(
        !lower_csp.contains("unsafe-inline"),
        "CSP must not permit unsafe-inline: {csp}"
    );
    assert!(
        !lower_csp.contains("unsafe-eval"),
        "CSP must not permit unsafe-eval: {csp}"
    );
    let directives = parse_csp_directives(csp);
    let expected_directives: [(&str, &[&str]); 9] = [
        ("default-src", &["'self'"]),
        ("script-src", &["'self'"]),
        ("style-src", &["'self'"]),
        ("img-src", &["'self'", "data:"]),
        ("font-src", &["'self'", "data:"]),
        ("connect-src", &["ipc:", "http://ipc.localhost"]),
        ("object-src", &["'none'"]),
        ("base-uri", &["'none'"]),
        ("frame-ancestors", &["'none'"]),
    ];
    assert_eq!(
        directives.len(),
        expected_directives.len(),
        "CSP contains unexpected extra directives: {directives:?}"
    );
    for (dir, expected) in expected_directives {
        let vals = directives
            .get(dir)
            .unwrap_or_else(|| panic!("CSP missing required directive {dir}: {csp}"));
        let expected_vec: Vec<String> = expected.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            vals, &expected_vec,
            "CSP directive {dir} must equal {expected_vec:?}, got {vals:?}"
        );
    }

    for (dir, vals) in &directives {
        assert!(
            !vals.iter().any(|v| v == "*"),
            "CSP directive {dir} must not use wildcard '*': {csp}"
        );
    }
}

fn contains_css_property(lower_css: &str, property: &str) -> bool {
    let mut offset = 0usize;
    while let Some(rel) = lower_css[offset..].find(property) {
        let start = offset + rel;
        let preceded_by_ident = start > 0 && {
            let prev = lower_css.as_bytes()[start - 1];
            prev.is_ascii_alphanumeric() || prev == b'-' || prev == b'_'
        };
        if !preceded_by_ident {
            return true;
        }
        offset = start + property.len();
    }
    false
}

#[test]
fn ui_assets_have_zero_xss_sinks_or_external_urls() {
    let root = ui_root();
    assert!(root.is_dir(), "UI directory missing: {}", root.display());

    let mut files = Vec::new();
    collect_ui_files(&root, &mut files);
    files.sort();
    assert!(
        !files.is_empty(),
        "No UI assets found under {}",
        root.display()
    );

    let forbidden_substrings = [
        "innerhtml",
        "outerhtml",
        "insertadjacenthtml",
        "createcontextualfragment",
        "document.write",
        "document.writeln",
        "eval(",
        "new function",
        "domparser",
        "srcdoc",
        "dangerouslysetinnerhtml",
        "javascript:",
        "vbscript:",
    ];

    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let content =
            fs::read_to_string(path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let lower = content.to_ascii_lowercase();

        for sink in forbidden_substrings {
            assert!(
                !lower.contains(sink),
                "{rel}: forbidden XSS/dynamic-exec sink '{sink}' detected"
            );
        }
        assert!(
            !contains_js_function_ctor(&content),
            "{rel}: forbidden bare 'Function(' constructor call detected"
        );

        let sanitized_urls = lower.replace(SVG_NS_LITERAL, "");
        for scheme in ["http://", "https://", "ws://", "wss://"] {
            assert!(
                !sanitized_urls.contains(scheme),
                "{rel}: forbidden external URL scheme '{scheme}' detected"
            );
        }

        for ch in content.chars() {
            let code = ch as u32;
            assert!(
                !(0x1F300..=0x1FAFF).contains(&code) && !(0x2600..=0x27BF).contains(&code),
                "{rel}: emoji/pictograph U+{code:04X} forbidden in UI chrome; use SVG icons instead"
            );
        }

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();

        if ext == "html" || ext == "htm" {
            check_script_tags_external_only(&content, &rel);
            assert!(
                !lower.contains("<style"),
                "{rel}: inline <style> tag is forbidden under strict CSP"
            );
            if let Some(attr) = has_inline_event_handler_attr(&lower) {
                panic!("{rel}: forbidden inline attribute '{attr}=' detected");
            }
        }

        if ext == "css" {
            assert!(
                !lower.contains("expression("),
                "{rel}: forbidden CSS construct 'expression(' detected"
            );
            assert!(
                !contains_css_property(&lower, "behavior:"),
                "{rel}: forbidden CSS construct 'behavior:' detected"
            );
            assert!(
                !lower.contains("@import"),
                "{rel}: CSS @import is forbidden; link stylesheets explicitly in index.html"
            );
        }
    }
}

#[test]
fn ui_shell_has_required_landmarks_tokens_and_core_modules() {
    let root = ui_root();

    let required_files = [
        "index.html",
        "styles/tokens.css",
        "styles/layout.css",
        "styles/components.css",
        "src/icons.js",
        "src/bridge.js",
        "src/state.js",
        "src/syntax.js",
        "src/command_palette.js",
        "src/security_popover.js",
    ];
    for rel in required_files {
        let path = root.join(rel);
        assert!(path.is_file(), "missing required UI file: {rel}");
    }

    let index_html = fs::read_to_string(root.join("index.html")).unwrap();
    for landmark in [
        r#"id="workspace-rail""#,
        r#"id="nav-sidebar""#,
        r#"id="main-workspace""#,
        r#"id="context-inspector""#,
        r#"id="command-palette-modal""#,
        r#"id="approval-modal""#,
    ] {
        assert!(
            index_html.contains(landmark),
            "index.html missing required landmark: {landmark}"
        );
    }

    for asset_ref in [
        "./styles/tokens.css",
        "./styles/layout.css",
        "./styles/components.css",
        "./styles/workspace.css",
        "./src/main.js",
    ] {
        assert!(
            index_html.contains(asset_ref),
            "index.html missing expected asset reference: {asset_ref}"
        );
    }

    let tokens_css = fs::read_to_string(root.join("styles/tokens.css")).unwrap();
    let tokens_upper = tokens_css.to_ascii_uppercase();
    for color in [
        "#090B0E", "#171B23", "#12151C", "#1D2330", "#262C3A", "#22C55E", "#79B4FF", "#F59E0B",
        "#FF8585",
    ] {
        assert!(
            tokens_upper.contains(color),
            "tokens.css missing required palette color {color}"
        );
    }
    assert!(
        tokens_css.contains(":focus-visible"),
        "tokens.css must define :focus-visible styling"
    );
    assert!(
        tokens_css.contains("prefers-reduced-motion"),
        "tokens.css must respect prefers-reduced-motion"
    );

    let bridge_js = fs::read_to_string(root.join("src/bridge.js")).unwrap();
    for command in [
        "get_overview",
        "set_server_url",
        "init_identity",
        "export_invite_bundle",
        "export_recovery_kit",
        "init_repo",
        "clone_repo",
        "list_repo_files",
        "read_repo_file",
        "get_repo_status",
        "get_repo_diff",
        "get_commit_diff",
        "get_commit_history",
        "get_crypto_proof",
        "commit_and_push",
        "fetch_repo",
        "pull_repo",
        "list_channels",
        "read_channel_messages",
        "send_channel_message",
        "set_chat_message_hidden",
        "send_commit_ping",
        "send_review_comment",
        "list_repo_members",
        "save_member_profile_draft",
        "exchange_member_profile",
        "search_palette",
        "list_snapshots",
        "create_snapshot",
        "export_cold_backup",
        "restore_cold_backup",
        "update_repo_policy",
        "invite_member",
        "create_invite_grant",
        "list_invite_grants",
        "revoke_invite_grant",
        "admit_member_with_invite",
        "create_private_channel",
        "update_private_channel_members",
        "list_private_channels",
        "pick_attachment_file_dialog",
        "send_attachment",
        "get_attachment_preview",
        "save_attachment",
        "set_profile_avatar",
        "list_member_avatars",
        "list_member_activity",
        "transfer_admin",
        "leave_request",
        "accept_leave",
        "set_member_role",
        "list_task_labels",
        "update_task_labels",
        "revoke_member",
        "get_mcp_config",
        "list_mcp_grants",
        "set_mcp_grant",
        "revoke_mcp_grant",
        "read_mcp_audit",
        "list_pending_approvals",
        "resolve_approval",
        "ai_build_context_preview",
        "ai_run_assistant",
        "netground://approval-requested",
        "netground://repo-signal",
    ] {
        assert!(
            bridge_js.contains(command),
            "bridge.js missing canonical IPC symbol/event: {command}"
        );
    }
}

#[test]
fn inline_attr_parser_catches_boolean_and_slash_bypass_patterns() {
    for bad in [
        "<div hidden onclick=alert(1)>",
        "<img/onerror=alert(1)>",
        "<div hidden/style=color:red>",
        r#"<a href="x" onclick = "alert(1)">"#,
        "<a href=foo/bar onmouseover=x>",
        r#"<div data-a="1" hidden autofocus style="display:block">"#,
    ] {
        let lower = bad.to_ascii_lowercase();
        assert!(
            has_inline_event_handler_attr(&lower).is_some(),
            "expected inline handler/style detection for: {bad}"
        );
    }

    for clean in [
        "<!doctype html>",
        r#"<div id="app" hidden></div>"#,
        r#"<input type="text" disabled autofocus data-style="ok" />"#,
        r#"<div title="onclick=alert(1)" aria-label="on"></div>"#,
        "<!-- <img/onerror=alert(1)> --><section hidden></section>",
        r#"<link rel="stylesheet" href="./styles/tokens.css" />"#,
    ] {
        let lower = clean.to_ascii_lowercase();
        assert_eq!(
            has_inline_event_handler_attr(&lower),
            None,
            "unexpected false positive for clean HTML: {clean}"
        );
    }
}

#[test]
fn function_ctor_check_flags_bare_calls_without_false_positives() {
    assert!(contains_js_function_ctor(r#"Function("return 1")()"#));
    assert!(contains_js_function_ctor(r#"globalThis.Function("x")"#));
    assert!(contains_js_function_ctor(
        r#"new Function("a", "return a")"#
    ));
    assert!(!contains_js_function_ctor(
        "function helper() { return 1; }"
    ));
    assert!(!contains_js_function_ctor("myFunction(123)"));
    assert!(!contains_js_function_ctor("const fn = () => {};"));
}

#[test]
fn ui_views_and_entrypoint_exist_and_are_wired() {
    let root = ui_root();

    let required_ui_files = [
        "src/views/settings_view.js",
        "src/identity.js",
        "src/views/sidebar.js",
        "src/views/code_view.js",
        "src/views/chat_view.js",
        "src/views/inspector.js",
        "src/views/vault_security_view.js",
        "src/views/mcp_ai_view.js",
        "src/views/p2p_view.js",
        "src/views/time_machine_view.js",
        "src/approval_modal.js",
        "src/main.js",
    ];
    for rel in required_ui_files {
        let path = root.join(rel);
        assert!(path.is_file(), "missing required desktop UI file: {rel}");
    }

    let main_js = fs::read_to_string(root.join("src/main.js")).unwrap();
    for import_ref in [
        "./views/settings_view.js",
        "./identity.js",
        "./views/sidebar.js",
        "./views/code_view.js",
        "./views/chat_view.js",
        "./views/inspector.js",
        "./views/time_machine_view.js",
        "./approval_modal.js",
        "./command_palette.js",
        "./security_popover.js",
        "./bridge.js",
        "./state.js",
        "./icons.js",
    ] {
        assert!(
            main_js.contains(import_ref),
            "main.js must import {import_ref}"
        );
    }

    let settings = include_str!("../ui/src/views/settings_view.js");
    for view in ["vault_security_view", "mcp_ai_view", "p2p_view"] {
        assert!(settings.contains(&format!("./{view}.js")));
    }
    for event_ref in ["APPROVAL_REQUESTED", "REPO_SIGNAL", "listPendingApprovals"] {
        assert!(
            main_js.contains(event_ref),
            "main.js must wire live event/approval hook: {event_ref}"
        );
    }

    let approval_js = fs::read_to_string(root.join("src/approval_modal.js")).unwrap();
    assert!(
        approval_js.contains("resolveApproval"),
        "approval_modal.js must call resolveApproval"
    );

    let mcp_ai_js = fs::read_to_string(root.join("src/views/mcp_ai_view.js")).unwrap();
    assert!(
        mcp_ai_js.contains("aiBuildContextPreview") && mcp_ai_js.contains("aiRunAssistant"),
        "mcp_ai_view.js must enforce pre-send context preview before running AI assistant"
    );

    let p2p_js = fs::read_to_string(root.join("src/views/p2p_view.js")).unwrap();
    assert!(
        p2p_js.contains("getRepoP2pTicket")
            && main_js.contains("getP2pStatus")
            && main_js.contains("listP2pEquivocations"),
        "P2P UI must show live status, pinned tickets, and equivocations"
    );

    let time_machine_js = fs::read_to_string(root.join("src/views/time_machine_view.js")).unwrap();
    assert!(
        time_machine_js.contains("getAiChangeSummary")
            && time_machine_js.contains("restoreTimeMachineCommit"),
        "time_machine_view.js must summarize AI changes and use the explicit restore command"
    );

    // Ensure no JS file applies inline styles dynamically either.
    let mut js_files = Vec::new();
    collect_ui_files(&root.join("src"), &mut js_files);
    for path in js_files {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let content = fs::read_to_string(&path).unwrap();
        assert!(
            !content.contains(".style.")
                && !content.contains("setAttribute(\"style\"")
                && !content.contains("setAttribute('style'"),
            "{rel}: inline style mutation is forbidden under strict CSP; use CSS classes"
        );
        let code_only = strip_js_comments(&content);
        assert!(
            !has_hardcoded_verified_true(&code_only),
            "{rel}: must never hardcode verified=true / verified: true; derive strictly from Rust CryptoProofView"
        );
    }
}

#[test]
fn p2p_repo_creation_validates_name_before_writing_template() {
    let main_js = fs::read_to_string(ui_root().join("src/main.js")).unwrap();
    let create_start = main_js
        .find("async onCreateP2pRepo({ path, name, template })")
        .expect("main.js must define the P2P repo creation action");
    let create_end = main_js[create_start..]
        .find("async onCloneRepoP2p")
        .map(|offset| create_start + offset)
        .expect("P2P repo creation action must be followed by the clone action");
    let create_action = &main_js[create_start..create_end];
    let name_validation = create_action
        .find("const repoName = String(name ?? \"\").trim();")
        .expect("P2P repo creation must normalize the name before writing a template");
    let empty_name_guard = create_action[name_validation..]
        .find("if (!repoName)")
        .map(|offset| name_validation + offset)
        .expect("P2P repo creation must reject an empty normalized name");
    let template_creation = create_action
        .find("await createProjectFromTemplate")
        .expect("P2P repo creation must write the selected template");
    assert!(
        empty_name_guard < template_creation,
        "P2P repo creation must reject an empty name before writing to the destination"
    );
}

#[test]
fn repo_subitem_navigation_loads_p2p_and_time_machine_data() {
    let main_js = fs::read_to_string(ui_root().join("src/main.js")).unwrap();
    let select_start = main_js
        .find("async onSelectRepoSubItem(repoId, mode, codeTab = null)")
        .expect("main.js must define repo subitem navigation");
    let select_end = main_js[select_start..]
        .find("async onNavigateMode(mode, codeTab = null)")
        .map(|offset| select_start + offset)
        .expect("repo subitem navigation must be followed by mode navigation");
    let select_action = &main_js[select_start..select_end];

    assert!(
        select_action.contains("await actions.onSettings(mode)")
            && main_js.contains("await loadP2pHubData(current.activeRepoId)"),
        "selecting a repo's P2P item must load that repo's hub data"
    );
    assert!(
        select_action.contains("await actions.getAiChangeSummary(repoId)"),
        "selecting a repo's Time Machine item must load that repo's change summary"
    );
}

fn has_hardcoded_verified_true(code: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let needle = b"verified";
    let mut i = 0usize;
    while let Some(rel) = lower[i..].find("verified") {
        let start = i + rel;
        let end = start + needle.len();
        let prev_ok = start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric()
                || bytes[start - 1] == b'_'
                || bytes[start - 1] == b'$');
        let mut cursor = end;
        if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
            // Optional closing quote for JSON-like `"verified": true` keys.
            cursor += 1;
        }
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if prev_ok && cursor < bytes.len() && matches!(bytes[cursor], b':' | b'=') {
            let op = bytes[cursor];
            cursor += 1;
            // Skip `==` / `===` comparisons — only flag assignment or property literal `:`.
            if op == b'=' && cursor < bytes.len() && bytes[cursor] == b'=' {
                i = end;
                continue;
            }
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if lower[cursor..].starts_with("true") {
                let after = cursor + 4;
                let next_ok = after == bytes.len()
                    || !(bytes[after].is_ascii_alphanumeric()
                        || bytes[after] == b'_'
                        || bytes[after] == b'$');
                if next_ok {
                    return true;
                }
            }
        }
        i = end;
    }
    false
}

fn prev_token_allows_regex(out: &str) -> bool {
    let trimmed = out.trim_end();
    let Some(last) = trimmed.chars().next_back() else {
        return true;
    };
    if matches!(
        last,
        '(' | '['
            | '{'
            | '}'
            | ','
            | ';'
            | ':'
            | '?'
            | '='
            | '!'
            | '&'
            | '|'
            | '~'
            | '^'
            | '+'
            | '-'
            | '*'
            | '%'
            | '<'
            | '>'
            | '/'
    ) {
        return true;
    }
    if last.is_ascii_alphabetic() || last == '_' || last == '$' {
        let word_start = trimmed
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
            .map(|idx| idx + 1)
            .unwrap_or(0);
        let word = &trimmed[word_start..];
        return matches!(
            word,
            "return"
                | "throw"
                | "case"
                | "delete"
                | "void"
                | "typeof"
                | "yield"
                | "await"
                | "in"
                | "of"
                | "instanceof"
                | "new"
                | "else"
                | "do"
        );
    }
    false
}

fn strip_js_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();
        if b == b'/' && next == Some(b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && next == Some(b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'/' && prev_token_allows_regex(&out) {
            out.push('/');
            i += 1;
            let mut in_class = false;
            while i < bytes.len() {
                let ch = src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\\' && i < bytes.len() {
                    let esc = src[i..].chars().next().unwrap();
                    out.push(esc);
                    i += esc.len_utf8();
                    continue;
                }
                if ch == '[' {
                    in_class = true;
                } else if ch == ']' {
                    in_class = false;
                } else if (ch == '/' && !in_class) || ch == '\n' {
                    break;
                }
            }
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                out.push(bytes[i] as char);
                i += 1;
            }
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            let quote = b;
            out.push(b as char);
            i += 1;
            while i < bytes.len() {
                let ch_start = i;
                let ch = src[ch_start..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\\' && i < bytes.len() {
                    let esc = src[i..].chars().next().unwrap();
                    out.push(esc);
                    i += esc.len_utf8();
                } else if ch as u32 == quote as u32 {
                    break;
                }
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[test]
fn strip_js_comments_handles_regex_with_backticks_and_quotes() {
    let sample = "if (/^\\s*```/.test(line)) { return true; } // verified: true comment\nconst obj = { verified: true };";
    let stripped = strip_js_comments(sample);
    assert!(
        !stripped.contains("comment"),
        "expected line comment stripped, got: {stripped}"
    );
    assert!(
        stripped.contains("const obj = { verified: true };"),
        "expected code after regex with backticks to remain intact, got: {stripped}"
    );
    assert!(has_hardcoded_verified_true(&stripped));
    assert!(has_hardcoded_verified_true(
        r#"const x = { "verified": true };"#
    ));
    assert!(has_hardcoded_verified_true("proof.verified = true;"));
    assert!(!has_hardcoded_verified_true(
        "if (proof.verified === true) {}"
    ));
    assert!(!has_hardcoded_verified_true(
        "if (proof.verified == true) {}"
    ));
}

fn camel_to_snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (idx, ch) in name.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_bridge_commands_and_args(
    bridge_js: &str,
) -> (
    std::collections::BTreeMap<String, String>,
    std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
) {
    use std::collections::{BTreeMap, BTreeSet};

    // 1. Parse `export const COMMANDS = Object.freeze({ KEY: "cmd_name", ... });`
    let marker = "export const COMMANDS = Object.freeze({";
    let start = bridge_js
        .find(marker)
        .expect("bridge.js must define export const COMMANDS = Object.freeze({...})");
    let after = start + marker.len();
    let end = bridge_js[after..]
        .find("});")
        .map(|off| after + off)
        .expect("bridge.js COMMANDS block must close with });");
    let block = &bridge_js[after..end];

    let mut key_to_cmd = BTreeMap::new();
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        let Some((key, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let key = key.trim().to_owned();
        let val = rest
            .trim()
            .trim_end_matches(',')
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .to_owned();
        assert!(
            !key.is_empty() && !val.is_empty(),
            "bad COMMANDS entry: {trimmed}"
        );
        assert!(
            key_to_cmd.insert(key.clone(), val).is_none(),
            "duplicate COMMANDS key: {key}"
        );
    }

    // 2. Parse every `invokeCommand(COMMANDS.<KEY>[, { ... }])` call.
    let mut cmd_args: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let call_marker = "invokeCommand(";
    let mut cursor = 0usize;
    while let Some(rel) = bridge_js[cursor..].find(call_marker) {
        let call_start = cursor + rel + call_marker.len();
        cursor = call_start;
        let rest = bridge_js[call_start..].trim_start();
        // Skip function definition `export async function invokeCommand(command, args = {})`.
        if rest.starts_with("command") {
            continue;
        }
        assert!(
            rest.starts_with("COMMANDS."),
            "bridge.js invokeCommand must use COMMANDS.<KEY>, found: {}",
            rest.lines().next().unwrap_or("")
        );
        let after_prefix = &rest["COMMANDS.".len()..];
        let key_len = after_prefix
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after_prefix.len());
        let key = &after_prefix[..key_len];
        let cmd_name = key_to_cmd
            .get(key)
            .unwrap_or_else(|| panic!("bridge.js references unknown COMMANDS.{key}"))
            .clone();

        let after_key = after_prefix[key_len..].trim_start();
        let mut args = BTreeSet::new();
        if let Some(after_comma) = after_key.strip_prefix(',') {
            let arg_expr = after_comma.trim_start();
            if let Some(after_brace) = arg_expr.strip_prefix('{') {
                let close = after_brace
                    .find('}')
                    .expect("unclosed object literal in invokeCommand");
                for token in after_brace[..close].split(',') {
                    let field = token.trim();
                    if field.is_empty() {
                        continue;
                    }
                    let js_key = field.split(':').next().unwrap().trim();
                    if !js_key.is_empty() {
                        args.insert(camel_to_snake(js_key));
                    }
                }
            }
        }
        cmd_args.insert(cmd_name, args);
    }

    (key_to_cmd, cmd_args)
}

fn parse_tauri_commands(
    src: &str,
) -> std::collections::BTreeMap<String, std::collections::BTreeSet<String>> {
    use std::collections::{BTreeMap, BTreeSet};

    // Strip line comments so doc mentions of `#[tauri::command]` are never mistaken for attributes.
    let stripped: String = src
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let src = stripped.as_str();

    let mut commands = BTreeMap::new();
    let attr = "#[tauri::command]";
    let mut cursor = 0usize;
    while let Some(rel) = src[cursor..].find(attr) {
        let after_attr = cursor + rel + attr.len();
        cursor = after_attr;
        let rest = &src[after_attr..];
        let Some(fn_rel) = rest.find("fn ") else {
            continue;
        };
        let fn_start = after_attr + fn_rel + "fn ".len();
        let name_end = src[fn_start..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map(|off| fn_start + off)
            .expect("unterminated #[tauri::command] fn name");
        let name = src[fn_start..name_end].to_owned();

        let open_paren = src[name_end..]
            .find('(')
            .map(|off| name_end + off)
            .expect("missing '(' in #[tauri::command] fn");
        let mut depth = 0usize;
        let mut close_paren = None;
        for (off, ch) in src[open_paren..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close_paren = Some(open_paren + off);
                        break;
                    }
                }
                _ => {}
            }
        }
        let close_paren = close_paren.expect("unclosed parameter list in #[tauri::command] fn");
        let param_list = &src[open_paren + 1..close_paren];

        let mut params = BTreeSet::new();
        let mut top_level = String::new();
        let mut angle_depth = 0usize;
        for ch in param_list.chars() {
            match ch {
                '<' => angle_depth += 1,
                '>' => angle_depth = angle_depth.saturating_sub(1),
                ',' if angle_depth == 0 => top_level.push('\n'),
                _ if angle_depth == 0 => top_level.push(ch),
                _ => {}
            }
        }
        for raw_param in top_level.lines() {
            let trimmed = raw_param.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((param_name, param_type)) = trimmed.split_once(':') else {
                continue;
            };
            let clean_type = param_type.trim();
            if matches!(
                clean_type,
                "State" | "tauri::State" | "Window" | "tauri::Window"
            ) {
                continue;
            }
            let clean_name = param_name.trim().trim_start_matches("mut ").trim();
            params.insert(clean_name.to_owned());
        }

        assert!(
            commands.insert(name.clone(), params).is_none(),
            "duplicate #[tauri::command] fn {name}"
        );
    }

    commands
}

fn parse_generate_handler_commands(main_rs: &str) -> std::collections::BTreeSet<String> {
    use std::collections::BTreeSet;

    let marker = "tauri::generate_handler![";
    let start = main_rs
        .find(marker)
        .expect("main.rs must register commands via tauri::generate_handler![...]");
    let after = start + marker.len();
    let end = main_rs[after..]
        .find(']')
        .map(|off| after + off)
        .expect("unclosed tauri::generate_handler![");
    let mut set = BTreeSet::new();
    for entry in main_rs[after..end].split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let no_comment = trimmed
            .lines()
            .filter(|l| !l.trim().starts_with("//"))
            .collect::<Vec<_>>()
            .join(" ");
        let clean = no_comment.trim();
        if clean.is_empty() {
            continue;
        }
        let ident = clean.rsplit("::").next().unwrap().trim().to_owned();
        assert!(
            set.insert(ident.clone()),
            "duplicate command in generate_handler!: {ident}"
        );
    }
    set
}

#[test]
fn bridge_commands_match_tauri_commands_and_handler_registration() {
    use std::collections::BTreeSet;

    let root = app_root();
    let bridge_js =
        fs::read_to_string(root.join("ui/src/bridge.js")).expect("bridge.js must exist");
    let tauri_commands_rs = fs::read_to_string(root.join("src/tauri_commands.rs"))
        .expect("src/tauri_commands.rs must exist");
    let main_rs = fs::read_to_string(root.join("src/main.rs")).expect("src/main.rs must exist");

    // Ensure no JS file outside bridge.js touches window.__TAURI__.core.invoke directly.
    let mut js_files = Vec::new();
    collect_ui_files(&root.join("ui/src"), &mut js_files);
    for path in js_files {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "ui/src/bridge.js" {
            continue;
        }
        let content = fs::read_to_string(&path).unwrap();
        assert!(
            !content.contains("__TAURI__"),
            "{rel}: must route all Tauri IPC through ui/src/bridge.js"
        );
    }

    let (key_to_cmd, bridge_args) = parse_bridge_commands_and_args(&bridge_js);
    let bridge_cmds: BTreeSet<String> = key_to_cmd.values().cloned().collect();
    assert_eq!(
        bridge_cmds.len(),
        88,
        "expected 88 canonical bridge commands"
    );

    let invoked_cmds: BTreeSet<String> = bridge_args.keys().cloned().collect();
    assert_eq!(
        bridge_cmds, invoked_cmds,
        "every COMMANDS entry in bridge.js must have a matching invokeCommand wrapper"
    );

    let rust_cmds_map = parse_tauri_commands(&tauri_commands_rs);
    let rust_cmds: BTreeSet<String> = rust_cmds_map.keys().cloned().collect();
    assert_eq!(
        bridge_cmds, rust_cmds,
        "bridge.js COMMANDS and src/tauri_commands.rs #[tauri::command] sets must match 1:1"
    );

    let handler_cmds = parse_generate_handler_commands(&main_rs);
    assert_eq!(
        rust_cmds, handler_cmds,
        "src/tauri_commands.rs #[tauri::command] functions and main.rs tauri::generate_handler! must match 1:1"
    );

    for (cmd, js_arg_names) in &bridge_args {
        let rust_param_names = rust_cmds_map.get(cmd).unwrap();
        assert_eq!(
            js_arg_names, rust_param_names,
            "argument name mismatch for command '{cmd}': bridge={js_arg_names:?}, rust={rust_param_names:?}"
        );
    }
}

#[test]
fn ui_default_server_host_matches_ng_server_default_bind() {
    let root = app_root();
    let workspace_root = root
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let server_main = fs::read_to_string(workspace_root.join("crates/ng-server/src/main.rs"))
        .expect("crates/ng-server/src/main.rs must exist");
    assert!(
        server_main.contains("127.0.0.1:8443"),
        "expected ng-server default bind to be 127.0.0.1:8443"
    );

    let ui_main =
        fs::read_to_string(root.join("ui/src/main.js")).expect("ui/src/main.js must exist");
    assert!(
        ui_main.contains("127.0.0.1:8443"),
        "ui/src/main.js must default to ng-server's bind address 127.0.0.1:8443"
    );
    assert!(
        !ui_main.contains("127.0.0.1:8080"),
        "ui/src/main.js must not reference wrong default port 127.0.0.1:8080"
    );
}

#[test]
fn shell_defaults_to_team_activity_with_an_optional_context_panel() {
    let state = include_str!("../ui/src/state.js");
    let html = include_str!("../ui/index.html");
    assert!(state.contains("activeMode: \"chat\""));
    assert!(state.contains("inspectorOpen: false"));
    assert!(
        html.contains("id=\"context-inspector\"")
            && html.contains("aria-label=\"Proje ayrıntıları\"")
    );
}

#[test]
fn shell_uses_one_vocabulary_independent_of_detail_preference() {
    let sidebar = include_str!("../ui/src/views/sidebar.js");
    let code = include_str!("../ui/src/views/code_view.js");
    assert!(!sidebar.contains("state.uiMode"));
    assert!(code
        .lines()
        .filter(|line| line.contains("state.uiMode"))
        .all(|line| matches!(
            line.trim(),
            "technical.open = state.uiMode === \"expert\";"
                | "details.open = state.uiMode === \"expert\";"
        )));
    for name in [
        "files",
        "changes",
        "history",
        "invite",
        "connectAi",
        "backup",
    ] {
        assert!(
            sidebar.contains(&format!("LABELS.{name}")),
            "missing {name}"
        );
    }
    for name in ["getUpdates", "saveChanges", "shareChanges"] {
        assert!(code.contains(&format!("LABELS.{name}")), "missing {name}");
    }
}

#[test]
fn selected_project_can_be_restored_after_overview_refresh() {
    let main = include_str!("../ui/src/main.js");
    let state = include_str!("../ui/src/state.js");
    assert!(state.contains("netground.active-project"));
    assert!(main.contains("preferredRepoId ?? current.activeRepoId ?? readSelectedProject()"));
}

#[test]
fn first_run_offers_local_setup_and_real_project_paths() {
    let main = include_str!("../ui/src/main.js");
    let p2p = include_str!("../ui/src/views/p2p_view.js");
    assert!(include_str!("../ui/src/identity.js").contains("onboard-profile-name"));
    assert!(main.contains("await actions.onInitIdentityP2p()"));
    assert!(main.contains("buildProjectPicker(state, actions"));
    for label in ["Proje oluştur", "Projeye katıl", "Mevcut projeyi aç"] {
        assert!(p2p.contains(label), "missing project path: {label}");
    }
    assert!(p2p.contains("yönetici") && p2p.contains("erişim vermez"));
}

#[test]
fn member_admission_exposes_verification_step_and_preserves_failed_input() {
    let security = include_str!("../ui/src/views/vault_security_view.js");
    let main = include_str!("../ui/src/main.js");
    assert!(security.contains("invite-identity-confirm"));
    assert!(security.contains("if (await actions.onInviteMember(raw, roleSelect.value))"));
    let admission = main.split("async onInviteMember(").nth(1).unwrap();
    let admission = admission.split("async onRevokeMember(").next().unwrap();
    assert!(admission.contains("return false;"));
    assert!(admission.contains("return true;"));
}

#[test]
fn workspace_groups_and_theme_are_always_available() {
    let nav = include_str!("../ui/src/views/sidebar.js");
    for text in [
        "Sohbet ve ekip",
        "Çalışma alanı",
        "Proje yönetimi",
        "Proje ayarları",
        "Profilimi düzenle",
    ] {
        assert!(nav.contains(text), "missing {text}");
    }
    assert!(include_str!("../ui/src/state.js").contains("netground.theme"));
    assert!(include_str!("../ui/styles/tokens.css").contains("data-theme"));
}

#[test]
fn roster_excludes_verification_material_and_settings_keep_it_available() {
    let inspector = include_str!("../ui/src/views/inspector.js");
    let roster = inspector
        .split("function buildMembersInspector")
        .nth(1)
        .unwrap()
        .split("function buildCryptoProofInspector")
        .next()
        .unwrap();
    for secret in ["safety_number", "buildProfileExchange", "device_id"] {
        assert!(!roster.contains(secret));
    }
    let settings = include_str!("../ui/src/views/settings_view.js");
    for item in [
        "Kullanıcı ayarları",
        "Proje ayarları",
        "Ayarlarda ara",
        "buildProfileExchange",
        "Gelişmiş",
        "Üyeler ve roller",
        "Görev etiketleri",
    ] {
        assert!(settings.contains(item), "{item}");
    }
}
