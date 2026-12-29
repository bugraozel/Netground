use ng_core::{AllowAllGate, MemoryVault};
use ng_crypto::{CodeHistoryPolicy, RepoPolicy, SocialHistoryPolicy};
use ng_desktop::{backend::Conversation, DesktopBackend};
use std::sync::Arc;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn draft_is_private_and_scoped_to_identity_project_channel_after_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("local");
    let vault = Arc::new(MemoryVault::new());
    let make = || {
        DesktopBackend::new(data.clone(), vault.clone(), Arc::new(AllowAllGate)).with_p2p_loopback()
    };
    let b = make();
    b.init_identity_p2p().await.unwrap();
    let policy = RepoPolicy {
        social_history: SocialHistoryPolicy::FromJoin,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: false,
    };
    let id = b
        .init_repo_p2p(&tmp.path().join("one"), "Atlas", policy)
        .await
        .unwrap()
        .repo_id;
    let second = b
        .init_repo_p2p(&tmp.path().join("two"), "Second", policy)
        .await
        .unwrap()
        .repo_id;
    b.send_channel_message(id, "genel", "anchor").await.unwrap();
    let anchor = b
        .read_channel_messages(id, Some("genel"))
        .await
        .unwrap()
        .pop()
        .unwrap()
        .message_id;
    let user = b
        .list_repo_members(id)
        .unwrap()
        .into_iter()
        .find(|m| m.is_self)
        .unwrap()
        .user_pubkey_hash;
    assert!(b
        .post_message(id, "genel", "forged", None, &["0".repeat(64)])
        .await
        .is_err());
    b.post_message(
        id,
        "genel",
        "@alice 本文",
        None,
        std::slice::from_ref(&user),
    )
    .await
    .unwrap();
    let chat = b.read_channel_messages(id, None).await.unwrap();
    let tagged = chat.iter().find(|m| m.message.contains("本文")).unwrap();
    assert_eq!(tagged.mentions, vec![user]);
    b.set_chat_message_hidden(id, &tagged.message_id, true)
        .await
        .unwrap();
    assert!(b
        .read_channel_messages(id, None)
        .await
        .unwrap()
        .iter()
        .all(|m| m.mentions.is_empty() && !m.message.contains("本文")));
    let state = Conversation {
        draft: "private-secret-日本".into(),
        oid: "abcdef1".into(),
        reply_to: Some(anchor.clone()),
        last_read: Some(anchor),
        muted: true,
    };
    b.save_conversation(id, "genel", state.clone())
        .await
        .unwrap();
    assert!(b
        .save_conversation(id, "../bad", state.clone())
        .await
        .is_err());
    b.shutdown_p2p().await.unwrap();
    drop(b);
    let b = make();
    let channels = b.list_channels(id).await.unwrap();
    assert_eq!(
        channels.iter().find(|ch| ch.id == "genel").unwrap().resume,
        state
    );
    assert!(channels
        .iter()
        .filter(|ch| ch.id != "genel")
        .all(|ch| ch.resume == Conversation::default()));
    assert!(b
        .list_channels(second)
        .await
        .unwrap()
        .iter()
        .all(|ch| ch.resume == Conversation::default()));
    let wrong = DesktopBackend::new(
        data.clone(),
        Arc::new(MemoryVault::new()),
        Arc::new(AllowAllGate),
    )
    .with_p2p_loopback();
    wrong.init_identity_p2p().await.unwrap();
    assert!(wrong.list_channels(id).await.is_err());
    assert!(wrong.read_channel_messages(id, None).await.is_err());
    assert!(wrong
        .save_conversation(id, "genel", Conversation::default())
        .await
        .is_err());
    let file = std::fs::read_dir(data.join("conversations"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(&file).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("private-secret"));
    b.save_conversation(id, "genel", Conversation::default())
        .await
        .unwrap();
    assert!(b
        .list_channels(id)
        .await
        .unwrap()
        .iter()
        .all(|ch| ch.resume == Conversation::default()));
    b.shutdown_p2p().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn unread_tracks_a_verified_remote_author_across_restart_and_moderation() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path();
    let alice = DesktopBackend::new(
        path.join("a"),
        Arc::new(MemoryVault::new()),
        Arc::new(AllowAllGate),
    )
    .with_p2p_loopback();
    let vault = Arc::new(MemoryVault::new());
    let reader = || {
        DesktopBackend::new(path.join("b"), vault.clone(), Arc::new(AllowAllGate))
            .with_p2p_loopback()
    };
    let bob = reader();
    alice.init_identity_p2p().await.unwrap();
    bob.init_identity_p2p().await.unwrap();
    let policy = RepoPolicy {
        social_history: SocialHistoryPolicy::FromJoin,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: false,
    };
    let id = alice
        .init_repo_p2p(&path.join("alice"), "Atlas", policy)
        .await
        .unwrap()
        .repo_id;
    let bundle = path.join("bob.json");
    bob.export_invite_bundle(Some(&bundle)).unwrap();
    alice
        .invite_member(
            id,
            &std::fs::read_to_string(&bundle).unwrap(),
            ng_crypto::Role::Member,
        )
        .await
        .unwrap();
    let ticket = alice.get_repo_p2p_ticket(id, None).await.unwrap();
    bob.clone_repo_p2p(&ticket, &path.join("bob"))
        .await
        .unwrap();
    let user = bob
        .list_repo_members(id)
        .unwrap()
        .into_iter()
        .find(|m| m.is_self)
        .unwrap()
        .user_pubkey_hash;
    alice
        .post_message(id, "genel", "@bob 日本", None, std::slice::from_ref(&user))
        .await
        .unwrap();
    bob.fetch_repo(id).await.unwrap();
    let first = bob
        .read_channel_messages(id, Some("genel"))
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(first.mentions, vec![user]);
    let general = |channels: Vec<ng_desktop::backend::ChannelInfo>| {
        channels.into_iter().find(|ch| ch.id == "genel").unwrap()
    };
    assert_eq!(general(bob.list_channels(id).await.unwrap()).unread, 1);
    assert_eq!(general(alice.list_channels(id).await.unwrap()).unread, 0);
    bob.save_conversation(
        id,
        "genel",
        Conversation {
            last_read: Some(first.message_id),
            muted: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    bob.shutdown_p2p().await.unwrap();
    drop(bob);
    let bob = reader();
    assert_eq!(general(bob.list_channels(id).await.unwrap()).unread, 0);
    alice
        .send_channel_message(id, "genel", "second")
        .await
        .unwrap();
    bob.fetch_repo(id).await.unwrap();
    let channel = general(bob.list_channels(id).await.unwrap());
    assert!(channel.resume.muted);
    assert_eq!(channel.unread, 1);
    let second = bob
        .read_channel_messages(id, Some("genel"))
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.message == "second")
        .unwrap();
    alice
        .set_chat_message_hidden(id, &second.message_id, true)
        .await
        .unwrap();
    bob.fetch_repo(id).await.unwrap();
    assert_eq!(general(bob.list_channels(id).await.unwrap()).unread, 0);
    alice.shutdown_p2p().await.unwrap();
    bob.shutdown_p2p().await.unwrap();
}
