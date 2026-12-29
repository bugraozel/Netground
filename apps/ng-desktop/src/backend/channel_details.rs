use super::{normalize_channel_name, ChannelInfo, DesktopBackendError};
use ng_social::ChatChannelChange;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

const PREFIX: &str = "~ng1:";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelDetails {
    pub topic: String,
    pub category: String,
    pub position: u16,
}

fn clean(text: &str, limit: usize) -> Option<String> {
    let value: String = text.trim().nfc().collect();
    (value.chars().count() <= limit && !value.chars().any(|c|
        c.is_control() || matches!(c, '\u{061c}' | '\u{200b}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')))
        .then_some(value)
}

pub fn display(raw: &str) -> Result<String, DesktopBackendError> {
    let name = raw.trim().strip_prefix('#').unwrap_or(raw.trim());
    clean(name, 48)
        .filter(|s| s.chars().any(char::is_alphanumeric) && !s.contains(['#', '/', '\\']))
        .ok_or_else(|| DesktopBackendError::InvalidArgument("invalid channel name".into()))
}

pub fn route(name: &str) -> String {
    normalize_channel_name(name).unwrap_or_else(|_| {
        let digest = blake3::hash(name.to_lowercase().as_bytes());
        format!("ch-{}", &digest.to_hex()[..24])
    })
}

impl ChannelDetails {
    pub fn normalized(&self) -> Option<Self> {
        Some(Self {
            topic: clean(&self.topic, 160)?,
            category: clean(&self.category, 32)?,
            position: self.position,
        })
    }
}

// Both records are signed in the same moderator-only event. Older clients
// read the ASCII fallback and skip the extension as an invalid legacy name.
pub fn changes(channel: &ChannelInfo) -> Vec<ChatChannelChange> {
    let fallback = normalize_channel_name(&channel.name).unwrap_or_else(|_| channel.id.clone());
    let json = serde_json::to_string(&(&channel.name, &channel.details)).expect("string fields");
    vec![
        ChatChannelChange {
            id: channel.id.clone(),
            name: Some(fallback),
            archived: channel.archived,
        },
        ChatChannelChange {
            id: channel.id.clone(),
            name: Some(format!("{PREFIX}{json}")),
            archived: channel.archived,
        },
    ]
}

pub fn extension(record: &ChatChannelChange) -> Option<(String, ChannelDetails)> {
    let json = record.name.as_deref()?.strip_prefix(PREFIX)?;
    if json.len() > 2048 {
        return None;
    }
    let (name, details): (String, ChannelDetails) = serde_json::from_str(json).ok()?;
    Some((display(&name).ok()?, details.normalized()?))
}
