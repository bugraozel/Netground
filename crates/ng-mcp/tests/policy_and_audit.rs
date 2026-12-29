use std::collections::HashSet;
use std::sync::Arc;
use std::thread;

use ng_crypto::{DeviceIdentity, ObjectType};
use ng_mcp::{
    derive_audit_key, AgentTier, AuditDecision, AuditEntry, EncryptedAuditLog, McpError,
    McpPolicyStore, RequiredTier,
};
use tempfile::tempdir;
use uuid::Uuid;

fn make_entry(repo_id: Option<Uuid>, action: &str, detail: &str, seq: u64) -> AuditEntry {
    AuditEntry {
        seq,
        timestamp_unix: 1_766_606_954,
        agent_id: "claude".into(),
        repo_id,
        action: action.into(),
        required_tier: "read".into(),
        decision: AuditDecision::Allowed,
        detail: detail.into(),
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn policy_denies_unlisted_repos_and_rejects_admin_escalation() {
    let dir = tempdir().unwrap();
    let store = McpPolicyStore::new(dir.path());
    let repo_a = Uuid::new_v4();
    let repo_b = Uuid::new_v4();

    // Grant Read on repo_a only.
    store.grant_repo("claude", repo_a, AgentTier::Read).unwrap();

    assert_eq!(
        store
            .authorize("claude", repo_a, RequiredTier::Read)
            .unwrap(),
        AgentTier::Read
    );
    assert!(matches!(
        store.authorize("claude", repo_b, RequiredTier::Read),
        Err(McpError::AccessDenied(_))
    ));
    assert!(matches!(
        store.authorize("codex", repo_a, RequiredTier::Read),
        Err(McpError::AccessDenied(_))
    ));
    assert!(matches!(
        store.authorize("claude", repo_a, RequiredTier::Draft),
        Err(McpError::AccessDenied(_))
    ));
    assert!(matches!(
        store.authorize("claude", repo_a, RequiredTier::WriteGuarded),
        Err(McpError::AccessDenied(_))
    ));

    // Upgrade to Draft: allows Read and Draft, denies WriteGuarded and Admin.
    store
        .grant_repo("claude", repo_a, AgentTier::Draft)
        .unwrap();
    assert_eq!(
        store
            .authorize("claude", repo_a, RequiredTier::Read)
            .unwrap(),
        AgentTier::Draft
    );
    assert_eq!(
        store
            .authorize("claude", repo_a, RequiredTier::Draft)
            .unwrap(),
        AgentTier::Draft
    );
    assert!(matches!(
        store.authorize("claude", repo_a, RequiredTier::WriteGuarded),
        Err(McpError::AccessDenied(_))
    ));
    assert!(matches!(
        store.authorize("claude", repo_a, RequiredTier::Admin),
        Err(McpError::AccessDenied(_))
    ));

    // Upgrade to WriteGuarded: still ALWAYS rejects Admin.
    store
        .grant_repo("claude", repo_a, AgentTier::WriteGuarded)
        .unwrap();
    assert_eq!(
        store
            .authorize("claude", repo_a, RequiredTier::WriteGuarded)
            .unwrap(),
        AgentTier::WriteGuarded
    );
    assert!(matches!(
        store.authorize("claude", repo_a, RequiredTier::Admin),
        Err(McpError::AccessDenied(_))
    ));
}

#[test]
fn policy_rejects_hand_edited_admin_tier_and_invalid_structures() {
    let dir = tempdir().unwrap();
    let policy_path = dir.path().join("mcp_policy.json");
    let store = McpPolicyStore::new(dir.path());
    let repo_a = Uuid::new_v4();

    let invalid_payloads = [
        // Hand-edited admin tier.
        format!(
            r#"{{ "version": 1, "agents": [{{ "agent_id": "claude", "grants": [{{ "repo_id": "{repo_a}", "tier": "admin" }}] }}] }}"#
        ),
        // Case variant of admin tier.
        format!(
            r#"{{ "version": 1, "agents": [{{ "agent_id": "claude", "grants": [{{ "repo_id": "{repo_a}", "tier": "Admin" }}] }}] }}"#
        ),
        // Unknown field on root.
        r#"{ "version": 1, "super_admin": true, "agents": [] }"#.to_string(),
        // Unknown field on grant.
        format!(
            r#"{{ "version": 1, "agents": [{{ "agent_id": "claude", "grants": [{{ "repo_id": "{repo_a}", "tier": "read", "bypass": true }}] }}] }}"#
        ),
        // Unsupported schema version.
        r#"{ "version": 99, "agents": [] }"#.to_string(),
        // Duplicate agent_id (after normalization).
        r#"{ "version": 1, "agents": [{ "agent_id": "claude", "grants": [] }, { "agent_id": "Claude", "grants": [] }] }"#.to_string(),
        // Duplicate repo_id grant for same agent.
        format!(
            r#"{{ "version": 1, "agents": [{{ "agent_id": "claude", "grants": [{{ "repo_id": "{repo_a}", "tier": "read" }}, {{ "repo_id": "{repo_a}", "tier": "draft" }}] }}] }}"#
        ),
        // Invalid agent_id characters.
        r#"{ "version": 1, "agents": [{ "agent_id": "../evil", "grants": [] }] }"#.to_string(),
    ];

    for payload in invalid_payloads {
        std::fs::write(&policy_path, &payload).unwrap();
        assert!(
            matches!(store.load(), Err(McpError::InvalidPolicy(_))),
            "expected InvalidPolicy for payload: {payload}"
        );
        assert!(
            matches!(
                store.authorize("claude", repo_a, RequiredTier::Read),
                Err(McpError::InvalidPolicy(_))
            ),
            "expected authorize() InvalidPolicy for payload: {payload}"
        );
        assert!(
            matches!(
                store.grant_repo("claude", repo_a, AgentTier::Read),
                Err(McpError::InvalidPolicy(_))
            ),
            "grant_repo() must refuse to overwrite invalid policy: {payload}"
        );
    }
}

#[test]
fn policy_grant_revoke_list_and_persistence_roundtrip() {
    let dir = tempdir().unwrap();
    let store = McpPolicyStore::new(dir.path());
    let repo_a = Uuid::new_v4();
    let repo_b = Uuid::new_v4();
    let repo_c = Uuid::new_v4();

    assert!(store.load().unwrap().is_empty());
    assert!(store.granted_repo_ids("claude").unwrap().is_empty());

    store.grant_repo("Claude", repo_a, AgentTier::Read).unwrap();
    store
        .grant_repo("  claude  ", repo_b, AgentTier::Draft)
        .unwrap();
    store
        .grant_repo("codex", repo_c, AgentTier::WriteGuarded)
        .unwrap();

    // Reload via a brand new store handle.
    let reloaded = McpPolicyStore::new(dir.path());
    let claude_repos = reloaded.granted_repo_ids("claude").unwrap();
    assert_eq!(claude_repos, HashSet::from([repo_a, repo_b]));

    let only_claude = reloaded.list_grants(Some("CLAUDE")).unwrap();
    assert_eq!(only_claude.len(), 1);
    assert_eq!(only_claude[0].agent_id, "claude");
    assert_eq!(only_claude[0].grants.len(), 2);

    let all_agents = reloaded.list_grants(None).unwrap();
    assert_eq!(all_agents.len(), 2);

    // Revoke repo_a, verify repo_b remains.
    assert!(reloaded.revoke_repo("claude", repo_a).unwrap());
    assert!(!reloaded.revoke_repo("claude", repo_a).unwrap());
    assert!(matches!(
        reloaded.authorize("claude", repo_a, RequiredTier::Read),
        Err(McpError::AccessDenied(_))
    ));
    assert_eq!(
        reloaded.granted_repo_ids("claude").unwrap(),
        HashSet::from([repo_b])
    );

    // Revoke repo_b, verify agent record is cleaned up.
    assert!(reloaded.revoke_repo("claude", repo_b).unwrap());
    assert!(reloaded.list_grants(Some("claude")).unwrap().is_empty());

    // Invalid agent IDs rejected.
    let too_long = "a".repeat(65);
    for bad in ["", "   ", "../evil", "claude admin", "claude:1", &too_long] {
        assert!(
            matches!(
                reloaded.grant_repo(bad, repo_a, AgentTier::Read),
                Err(McpError::InvalidPolicy(_))
            ),
            "expected InvalidPolicy for agent_id {bad:?}"
        );
    }
}

#[test]
fn agent_tier_serde_uses_kebab_case_and_rejects_admin() {
    assert_eq!(serde_json::to_string(&AgentTier::Read).unwrap(), "\"read\"");
    assert_eq!(
        serde_json::to_string(&AgentTier::Draft).unwrap(),
        "\"draft\""
    );
    assert_eq!(
        serde_json::to_string(&AgentTier::WriteGuarded).unwrap(),
        "\"write-guarded\""
    );
    assert!(serde_json::from_str::<AgentTier>("\"admin\"").is_err());
    assert_eq!(
        serde_json::to_string(&AgentTier::ProjectFull).unwrap(),
        "\"project-full\""
    );
    assert!(serde_json::from_str::<AgentTier>("\"write_guarded\"").is_err());
}

#[test]
fn audit_log_encrypts_entries_and_detects_tampering() {
    let dir = tempdir().unwrap();
    let device = DeviceIdentity::generate();
    let key = derive_audit_key(&device);
    let log = EncryptedAuditLog::new(dir.path(), key);
    let repo_id = Uuid::new_v4();

    let e1 = log
        .append(make_entry(
            Some(repo_id),
            "netground_repo_status",
            "SuperGizliProje",
            0,
        ))
        .unwrap();
    let e2 = log
        .append(make_entry(
            Some(repo_id),
            "netground_send_ping",
            "knk auth guncelledim",
            99,
        ))
        .unwrap();
    assert_eq!(e1.seq, 1);
    assert_eq!(e2.seq, 2);

    let log_path = dir.path().join("mcp_audit.log");
    let raw = std::fs::read(&log_path).unwrap();
    for secret in [
        "SuperGizliProje",
        "knk auth guncelledim",
        "netground_repo_status",
        "netground_send_ping",
        "claude",
    ] {
        assert!(
            !contains_subslice(&raw, secret.as_bytes()),
            "plaintext secret {secret:?} leaked into mcp_audit.log"
        );
    }

    let entries = log.read_all().unwrap();
    assert_eq!(entries, vec![e1, e2]);

    // Flip 1 byte in the ciphertext payload and verify integrity failure.
    let mut tampered = raw.clone();
    let flip_idx = tampered.len() - 10;
    tampered[flip_idx] ^= 0x01;
    std::fs::write(&log_path, &tampered).unwrap();
    assert!(matches!(
        log.read_all(),
        Err(McpError::AuditIntegrityFailed(_))
    ));
    // Appending onto a tampered log must fail closed.
    assert!(matches!(
        log.append(make_entry(Some(repo_id), "after_tamper", "x", 0)),
        Err(McpError::AuditIntegrityFailed(_))
    ));
}

#[test]
fn audit_log_detects_truncation_reorder_replay_bad_lengths_and_wrong_key() {
    let dir = tempdir().unwrap();
    let device = DeviceIdentity::generate();
    let other_device = DeviceIdentity::generate();
    let log = EncryptedAuditLog::new(dir.path(), derive_audit_key(&device));
    let other_log = EncryptedAuditLog::new(dir.path(), derive_audit_key(&other_device));
    let log_path = dir.path().join("mcp_audit.log");

    log.append(make_entry(None, "first", "one", 0)).unwrap();
    log.append(make_entry(None, "second", "two", 0)).unwrap();
    let clean = std::fs::read(&log_path).unwrap();

    // Parse the two record slices so we can test reorder and replay attacks.
    let len1 = u32::from_le_bytes(clean[0..4].try_into().unwrap()) as usize;
    let rec1 = &clean[..4 + len1];
    let rec2 = &clean[4 + len1..];

    // Wrong key fails authentication.
    assert!(matches!(
        other_log.read_all(),
        Err(McpError::AuditIntegrityFailed(_))
    ));

    // Truncated payload.
    std::fs::write(&log_path, &clean[..clean.len() - 1]).unwrap();
    assert!(matches!(
        log.read_all(),
        Err(McpError::AuditIntegrityFailed(_))
    ));

    // Truncated length header.
    std::fs::write(&log_path, &clean[..2]).unwrap();
    assert!(matches!(
        log.read_all(),
        Err(McpError::AuditIntegrityFailed(_))
    ));

    // Trailing garbage byte.
    let mut trailing = clean.clone();
    trailing.push(0xAA);
    std::fs::write(&log_path, &trailing).unwrap();
    assert!(matches!(
        log.read_all(),
        Err(McpError::AuditIntegrityFailed(_))
    ));

    // Reorder (rec2 before rec1).
    let mut reordered = Vec::with_capacity(clean.len());
    reordered.extend_from_slice(rec2);
    reordered.extend_from_slice(rec1);
    std::fs::write(&log_path, &reordered).unwrap();
    assert!(matches!(
        log.read_all(),
        Err(McpError::AuditIntegrityFailed(_))
    ));

    // Replay (rec1 twice).
    let mut replayed = Vec::with_capacity(rec1.len() * 2);
    replayed.extend_from_slice(rec1);
    replayed.extend_from_slice(rec1);
    std::fs::write(&log_path, &replayed).unwrap();
    assert!(matches!(
        log.read_all(),
        Err(McpError::AuditIntegrityFailed(_))
    ));

    // Zero record length.
    std::fs::write(&log_path, 0u32.to_le_bytes()).unwrap();
    assert!(matches!(
        log.read_all(),
        Err(McpError::AuditIntegrityFailed(_))
    ));

    // Oversized record length (no OOM/panic).
    std::fs::write(&log_path, u32::MAX.to_le_bytes()).unwrap();
    assert!(matches!(
        log.read_all(),
        Err(McpError::AuditIntegrityFailed(_))
    ));
}

#[test]
fn audit_log_concurrent_appends_are_strictly_monotonic() {
    let dir = tempdir().unwrap();
    let device = DeviceIdentity::generate();
    let log = Arc::new(EncryptedAuditLog::new(
        dir.path(),
        derive_audit_key(&device),
    ));

    let mut handles = Vec::new();
    for worker in 0..4u32 {
        let log = Arc::clone(&log);
        handles.push(thread::spawn(move || {
            for idx in 0..10u32 {
                log.append(make_entry(
                    None,
                    "concurrent_op",
                    &format!("worker-{worker}-item-{idx}"),
                    0,
                ))
                .unwrap();
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let entries = log.read_all().unwrap();
    assert_eq!(entries.len(), 40);
    for (i, entry) in entries.iter().enumerate() {
        assert_eq!(entry.seq, (i as u64) + 1);
    }
}

#[test]
fn audit_log_multi_handle_concurrent_appends_are_strictly_monotonic() {
    let dir = tempdir().unwrap();
    let device = DeviceIdentity::generate();

    let mut handles = Vec::new();
    for worker in 0..4u32 {
        let state_dir = dir.path().to_path_buf();
        let key = derive_audit_key(&device);
        handles.push(thread::spawn(move || {
            // Separate EncryptedAuditLog handle per thread (distinct in-process Mutex).
            let log = EncryptedAuditLog::new(state_dir, key);
            for idx in 0..10u32 {
                log.append(make_entry(
                    None,
                    "multi_handle_op",
                    &format!("worker-{worker}-item-{idx}"),
                    0,
                ))
                .unwrap();
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let verifier = EncryptedAuditLog::from_device(dir.path(), &device);
    let entries = verifier.read_all().unwrap();
    assert_eq!(entries.len(), 40);
    for (i, entry) in entries.iter().enumerate() {
        assert_eq!(entry.seq, (i as u64) + 1);
    }
}

#[test]
fn audit_key_derivation_and_object_type_discriminant() {
    assert_eq!(ObjectType::AuditLog as u8, 6);

    let device = DeviceIdentity::generate();
    let raw = device.to_secret_bytes();
    let restored = DeviceIdentity::from_secret_bytes(raw.as_slice()).unwrap();
    let other = DeviceIdentity::generate();

    let key_a = derive_audit_key(&device);
    let key_b = derive_audit_key(&restored);
    let key_c = derive_audit_key(&other);
    assert_eq!(*key_a, *key_b);
    assert_ne!(*key_a, *key_c);

    // Ensure Debug output on EncryptedAuditLog does not expose key bytes.
    let dir = tempdir().unwrap();
    let log = EncryptedAuditLog::new(dir.path(), key_a);
    let debug = format!("{log:?}");
    assert!(!debug.contains(&format!("{:?}", *derive_audit_key(&device))));
}
