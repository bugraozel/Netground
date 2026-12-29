//! Fold signed chat actions only after signature checks and history filtering.
//! The legacy ChatNote body stays a harmless status line on older desktops.
//! Never treat a display hint, timestamp or task label as author proof.
use crate::{DecryptedFeedItem, SocialEventKind};
use std::collections::HashMap;

#[derive(Default, Copy, Clone)]
pub struct Revision {
    pub generation: u64,
    pub retracted: bool,
}

fn action(tag: &str) -> bool {
    tag.starts_with("ng:edit:") || tag.starts_with("ng:retract:")
}

pub fn is_control_note(kind: &SocialEventKind) -> bool {
    matches!(kind, SocialEventKind::ChatNote {mentions,..} if mentions.iter().any(|tag|tag.starts_with("ng:project-name:v1:") || tag.starts_with("ng:mark:v1:") || tag.starts_with("ng:work:v1:")))
        || is_revision(kind)
}

pub fn is_revision(kind: &SocialEventKind) -> bool {
    matches!(kind,SocialEventKind::ChatNote{mentions,..} if mentions.iter().any(|s| action(s)))
}

fn channel(message: &str) -> &str {
    message
        .strip_prefix("[#")
        .and_then(|m| m.split_once("] "))
        .map_or("genel", |(name, _)| name)
}

fn parse(tag: &str) -> Option<([u8; 32], u64, Option<&str>)> {
    let (suffix, retract) = if let Some(s) = tag.strip_prefix("ng:edit:v1:") {
        (s, false)
    } else {
        (tag.strip_prefix("ng:retract:v1:")?, true)
    };
    let (id, rest) = suffix.split_once(':')?;
    if id.len() != 64 || !id.is_ascii() {
        return None;
    }
    let mut target = [0; 32];
    for (n, byte) in target.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&id[n * 2..n * 2 + 2], 16).ok()?;
    }
    let (raw, text) = if retract {
        (rest, None)
    } else {
        let (generation, text) = rest.split_once(':')?;
        if text.trim().is_empty() {
            return None;
        }
        (generation, Some(text))
    };
    let generation = raw.parse().ok()?;
    (generation > 0).then_some((target, generation, text))
}

pub fn project(items: &mut Vec<DecryptedFeedItem>) -> HashMap<[u8; 32], Revision> {
    let mut updates = HashMap::new();
    for item in items.iter() {
        let SocialEventKind::ChatNote { message, mentions } = &item.payload.kind else {
            continue;
        };
        let [tag] = mentions.as_slice() else { continue };
        let Some((id, generation, text)) = parse(tag) else {
            continue;
        };
        // Match the signed author and channel before resolving concurrent edits.
        // A retraction is final, even if an offline edit arrives later.
        let key = (id, item.author_pubkey_hash, channel(message).to_owned());
        let rank = (text.is_none(), generation, item.event_hash);
        let current = updates
            .entry(key)
            .or_insert((rank, text.map(str::to_owned)));
        if current.0 < rank {
            *current = (rank, text.map(str::to_owned));
        }
    }
    items.retain(|i| !is_control_note(&i.payload.kind));
    let mut applied = HashMap::new();
    for item in items {
        let SocialEventKind::ChatNote { message, .. } = &mut item.payload.kind else {
            continue;
        };
        let name = channel(message);
        let Some(((retracted, generation, _), text)) =
            updates.remove(&(item.event_hash, item.author_pubkey_hash, name.to_owned()))
        else {
            continue;
        };
        *message = format!(
            "[#{name}] {}",
            text.as_deref().unwrap_or("[message retracted]")
        );
        applied.insert(
            item.event_hash,
            Revision {
                generation,
                retracted,
            },
        );
    }
    applied
}

#[cfg(test)]
mod tests {
    use super::*;
    use ng_social::SocialEventPayload;
    fn note(id: u8, author: u8, text: &str, tag: &str) -> DecryptedFeedItem {
        DecryptedFeedItem {
            seq: id.into(),
            epoch: 1,
            event_hash: [id; 32],
            author_pubkey_hash: [author; 32],
            payload: SocialEventPayload {
                author_display_hint: "same name".into(),
                created_at_unix: 0,
                kind: SocialEventKind::ChatNote {
                    message: format!("[#genel] {text}"),
                    mentions: if tag.is_empty() {
                        vec![]
                    } else {
                        vec![tag.to_owned()]
                    },
                },
            },
        }
    }
    fn body(item: &DecryptedFeedItem) -> &str {
        let SocialEventKind::ChatNote { message, .. } = &item.payload.kind else {
            panic!()
        };
        message
    }

    #[test]
    fn revision_order_is_stable_and_cannot_be_forged() {
        let target = "01".repeat(32);
        let mut edits = vec![
            note(1, 1, "original", ""),
            note(2, 2, "edit", &format!("ng:retract:v1:{target}:5")),
            note(3, 1, "edit", &format!("ng:edit:v1:{target}:1:earlier")),
            note(4, 1, "edit", &format!("ng:edit:v1:{target}:1:winner: 中文")),
            note(5, 1, "edit", &format!("ng:edit:v1:{target}:0:stale")),
            note(6, 1, "edit", &format!("ng:edit:v1:{target}:bad:invalid")),
            note(7, 2, "edit", &format!("ng:edit:v1:{target}:9:forged")),
        ];
        let mut other = note(
            8,
            1,
            "edit",
            &format!("ng:edit:v1:{target}:3:wrong channel"),
        );
        if let SocialEventKind::ChatNote { message, .. } = &mut other.payload.kind {
            *message = "[#other] edit".into();
        }
        edits.push(other);
        for _ in 0..2 {
            edits.reverse();
            let mut feed = edits.clone();
            project(&mut feed);
            assert_eq!(feed.len(), 1);
            assert_eq!(body(&feed[0]), "[#genel] winner: 中文");
        }
        edits.push(note(9, 1, "retract", &format!("ng:retract:v1:{target}:2")));
        edits.push(note(
            10,
            1,
            "edit",
            &format!("ng:edit:v1:{target}:99:resurrect"),
        ));
        let revisions = project(&mut edits);
        assert_eq!(edits.len(), 1);
        assert!(revisions[&[1; 32]].retracted);
        assert!(!body(&edits[0]).contains("original"));
    }

    #[test]
    fn pre_join_source_absent_and_legacy_wire_stays_a_note() {
        let mut feed = vec![note(
            2,
            1,
            "edit",
            &format!("ng:edit:v1:{}:1:private", "01".repeat(32)),
        )];
        let wire = serde_json::to_vec(&feed[0].payload).unwrap();
        let old: SocialEventPayload = serde_json::from_slice(&wire).unwrap();
        assert!(
            matches!(old.kind,SocialEventKind::ChatNote{message,..} if message=="[#genel] edit")
        );
        project(&mut feed);
        assert!(feed.is_empty());
    }
}
