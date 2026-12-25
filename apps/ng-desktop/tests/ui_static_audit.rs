//! Static security and structural integrity audit for `apps/ng-desktop/ui` and `tauri.conf.json`.
//!
//! Verifies Review Focus #1:
//! - Strict offline WebView CSP (`default-src 'self'`, `connect-src 'none'`, no `unsafe-inline`/`unsafe-eval`).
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
    assert!(
        !lower_csp.contains("http://")
            && !lower_csp.contains("https://")
            && !lower_csp.contains("ws://")
            && !lower_csp.contains("wss://"),
        "CSP must not allow remote origins: {csp}"
    );

    let directives = parse_csp_directives(csp);
    let expected_directives: [(&str, &[&str]); 9] = [
        ("default-src", &["'self'"]),
        ("script-src", &["'self'"]),
        ("style-src", &["'self'"]),
        ("img-src", &["'self'", "data:"]),
        ("font-src", &["'self'", "data:"]),
        ("connect-src", &["'none'"]),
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
        "#090B0E", "#0E1014", "#12151C", "#161920", "#262C3A", "#22C55E", "#3B82F6", "#F59E0B",
        "#EF4444",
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
        "get_commit_history",
        "get_crypto_proof",
        "commit_and_push",
        "fetch_repo",
        "pull_repo",
        "list_channels",
        "read_channel_messages",
        "send_channel_message",
        "send_commit_ping",
        "send_review_comment",
        "list_repo_members",
        "search_palette",
        "list_snapshots",
        "create_snapshot",
        "export_cold_backup",
        "restore_cold_backup",
        "update_repo_policy",
        "invite_member",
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

    let required_task6_files = [
        "src/views/sidebar.js",
        "src/views/code_view.js",
        "src/views/chat_view.js",
        "src/views/inspector.js",
        "src/views/vault_security_view.js",
        "src/views/mcp_ai_view.js",
        "src/approval_modal.js",
        "src/main.js",
    ];
    for rel in required_task6_files {
        let path = root.join(rel);
        assert!(path.is_file(), "missing required Task 6 UI file: {rel}");
    }

    let main_js = fs::read_to_string(root.join("src/main.js")).unwrap();
    for import_ref in [
        "./views/sidebar.js",
        "./views/code_view.js",
        "./views/chat_view.js",
        "./views/inspector.js",
        "./views/vault_security_view.js",
        "./views/mcp_ai_view.js",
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
