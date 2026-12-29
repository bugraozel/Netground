//! Display names are projected from verified feed items. Never rewrite the registry,
//! local path, epoch chain or Git manifest to apply a rename.
use super::*;

const TAG: &str = "ng:project-name:v1:";

fn valid(name: &str) -> bool {
    !name.is_empty() && name == name.trim() && name.chars().count() <= 80
        && Uuid::parse_str(name).is_err()
        && !name.chars().any(|ch| ch.is_control() ||
            matches!(ch, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
}

// Use a reserved signed note so legacy peers can still read subsequent messages.
// Only verified authors who held Admin in the signing epoch can set a name.
pub(super) fn projected<'a>(
    state: &LocalRepoState,
    items: &'a [ng_core::DecryptedFeedItem],
) -> Option<(u64, u64, &'a str)> {
    items
        .iter()
        .filter_map(|item| {
            let SocialEventKind::ChatNote { mentions, message } = &item.payload.kind else {
                return None;
            };
            let [tag] = mentions.as_slice() else {
                return None;
            };
            let (epoch, rev) = tag.strip_prefix(TAG)?.split_once(':')?;
            if epoch.parse::<u64>().ok()? != item.epoch {
                return None;
            }
            let revision = rev.parse::<u64>().ok()?;
            let name = message.strip_prefix("[#sistem-olaylari] [project] ")?;
            if !valid(name) {
                return None;
            }
            let signed = state.epochs.iter().find(|e| e.epoch == item.epoch)?;
            if signed.member_role(&item.author_pubkey_hash) != Some(Role::Admin) {
                return None;
            }
            Some(((item.epoch, revision, item.event_hash), name))
        })
        .max_by_key(|entry| entry.0)
        .map(|((epoch, rev, _), name)| (epoch, rev, name))
}

impl DesktopBackend {
    pub async fn rename_project(
        &self,
        id: Uuid,
        expected: &str,
        requested: &str,
    ) -> Result<(), DesktopBackendError> {
        let name = requested.trim();
        if !valid(name) || name == expected {
            return Err(DesktopBackendError::InvalidArgument(
                "project_name_invalid".into(),
            ));
        }
        let _write = self.channel_write.lock().await;
        let path = self.resolve_repo_path(id)?;
        self.fetch_repo(id).await?;
        let state = load_repo_state(&path)?;
        let epoch = state.current_epoch()?;
        let author = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        if epoch.member_role(&author) != Some(Role::Admin) {
            return Err(CoreError::Sync(SyncError::Forbidden).into());
        }
        let feed = self.feed_for_path(&path).await?;
        let current = projected(&state, &feed);
        if current.map_or(state.repo_name.as_str(), |(_, _, name)| name) != expected {
            return Err(DesktopBackendError::InvalidArgument(
                "project_name_changed".into(),
            ));
        }
        let rev = current
            .filter(|(e, _, _)| *e == epoch.epoch)
            .map_or(0, |(_, r, _)| r)
            .checked_add(1)
            .ok_or_else(|| DesktopBackendError::InvalidArgument("project_name_invalid".into()))?;
        self.publish_project_name(&path, epoch.epoch, rev, name)
            .await
    }

    pub(super) async fn publish_project_name(
        &self,
        path: &Path,
        epoch: u64,
        revision: u64,
        name: &str,
    ) -> Result<(), DesktopBackendError> {
        let tag = format!("{TAG}{epoch}:{revision}");
        self.send_tagged(
            path,
            "sistem-olaylari",
            &format!("[project] {name}"),
            vec![tag],
        )
        .await?;
        Ok(())
    }
}
