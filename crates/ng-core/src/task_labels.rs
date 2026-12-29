//! Project task labels projected from the verified team feed.

use std::collections::{BTreeMap, BTreeSet};

use ng_social::{SocialEventKind, TaskLabel, TaskLabelChange};
use uuid::Uuid;

use crate::DecryptedFeedItem;

const MAX_LABELS: usize = 32;
const MAX_LABEL_MEMBERS: usize = 512;

#[derive(Default)]
pub struct TaskLabels {
    labels: BTreeMap<Uuid, TaskLabel>,
    epoch: u64,
    revision: u64,
}

impl TaskLabels {
    pub fn from_feed(items: &[DecryptedFeedItem]) -> Self {
        let mut changes = BTreeMap::new();
        for item in items {
            if let SocialEventKind::TaskLabels { revision, change } = &item.payload.kind {
                changes.insert((item.epoch, *revision, item.event_hash), change);
            }
        }
        let mut state = Self::default();
        let mut initialized = false;
        for ((epoch, revision, _), change) in changes {
            match change {
                TaskLabelChange::Carry { labels } if !initialized && revision == 0 => {
                    initialized = state.load_baseline(labels);
                }
                TaskLabelChange::Carry { .. } => {}
                _ if revision == 0 => {}
                _ => {
                    if state.apply(change).is_ok() {
                        initialized = true;
                        state.epoch = epoch;
                        state.revision = revision;
                    }
                }
            }
        }
        state
    }

    pub fn labels(&self) -> impl Iterator<Item = &TaskLabel> {
        self.labels.values()
    }

    pub fn next_revision(&self, epoch: u64) -> Option<u64> {
        if self.epoch == epoch {
            self.revision.checked_add(1)
        } else {
            Some(1)
        }
    }

    pub fn apply(&mut self, change: &TaskLabelChange) -> Result<bool, &'static str> {
        match change {
            TaskLabelChange::Create { id, name } => {
                if self.labels.len() >= MAX_LABELS {
                    return Err("Projede en fazla 32 görev etiketi olabilir.");
                }
                if id.is_nil() || self.labels.contains_key(id) {
                    return Err("Bu görev etiketi zaten var.");
                }
                let name = self.check_name(*id, name)?;
                self.labels.insert(
                    *id,
                    TaskLabel {
                        id: *id,
                        name,
                        members: BTreeSet::new(),
                    },
                );
                Ok(true)
            }
            TaskLabelChange::Rename { id, name } => {
                let name = self.check_name(*id, name)?;
                let label = self.labels.get_mut(id).ok_or("Görev etiketi bulunamadı.")?;
                if label.name == name {
                    return Ok(false);
                }
                label.name = name;
                Ok(true)
            }
            TaskLabelChange::Delete { id } => Ok(self.labels.remove(id).is_some()),
            TaskLabelChange::Assign {
                id,
                member,
                assigned,
            } => {
                let label = self.labels.get_mut(id).ok_or("Görev etiketi bulunamadı.")?;
                if !assigned {
                    return Ok(label.members.remove(member));
                }
                if label.members.len() >= MAX_LABEL_MEMBERS && !label.members.contains(member) {
                    return Err("Bu görev etiketinin üye sınırı doldu.");
                }
                Ok(label.members.insert(*member))
            }
            TaskLabelChange::Carry { .. } => Err("Görev etiketi güncellemesi geçersiz."),
        }
    }

    fn check_name(&self, id: Uuid, raw: &str) -> Result<String, &'static str> {
        let name = raw.trim();
        if name.is_empty() || name.chars().count() > 40 || name.chars().any(char::is_control) {
            return Err("Görev etiketi 1–40 karakter olmalı.");
        }
        if self
            .labels
            .values()
            .any(|label| label.id != id && label.name.to_lowercase() == name.to_lowercase())
        {
            return Err("Bu görev etiketi zaten var.");
        }
        Ok(name.to_owned())
    }

    fn load_baseline(&mut self, labels: &[TaskLabel]) -> bool {
        if labels.len() > MAX_LABELS {
            return false;
        }
        let mut baseline = Self::default();
        for label in labels {
            if label.members.len() > MAX_LABEL_MEMBERS
                || baseline
                    .apply(&TaskLabelChange::Create {
                        id: label.id,
                        name: label.name.clone(),
                    })
                    .is_err()
            {
                return false;
            }
            if let Some(entry) = baseline.labels.get_mut(&label.id) {
                entry.members.clone_from(&label.members);
            }
        }
        self.labels = baseline.labels;
        true
    }
}
