//! Secret vault abstraction backed by the OS keychain (`keyring`) or in-memory test storage.

use std::sync::RwLock;

use ng_crypto::{DeviceIdentity, UserPublicBundle, UserRootIdentity};
use zeroize::Zeroizing;

use crate::CoreError;

const DEFAULT_KEYRING_SERVICE: &str = "netground-v1";
const ACCOUNT_DEVICE_IDENTITY: &str = "device_identity";
const ACCOUNT_ROOT_IDENTITY: &str = "root_identity";
const ACCOUNT_ROOT_PUBLIC_COUNT: &str = "root_public_count";
/// Stay safely below Windows Credential Manager's 2,560-byte `CRED_MAX_CREDENTIAL_BLOB_SIZE` cap.
const MAX_KEYRING_BLOB_BYTES: usize = 2000;
const MAX_PUBLIC_BUNDLE_CHUNKS: usize = 64;

/// Secure key storage abstraction for device keys, root public identity, and optional root seed.
pub trait SecretVault: Send + Sync {
    fn store_device_identity(&self, identity: &DeviceIdentity) -> Result<(), CoreError>;
    fn load_device_identity(&self) -> Result<Option<DeviceIdentity>, CoreError>;
    fn store_root_public(&self, bundle: &UserPublicBundle) -> Result<(), CoreError>;
    fn load_root_public(&self) -> Result<Option<UserPublicBundle>, CoreError>;

    /// Optionally persist the root identity inside the OS encrypted keychain (never plaintext on disk)
    /// to support cross-invocation CLI operations like `ng repo init` and `ng identity export-recovery`.
    fn store_root_identity(&self, _root: &UserRootIdentity) -> Result<(), CoreError> {
        Err(CoreError::VaultUnsupported(
            "vault does not support storing UserRootIdentity".into(),
        ))
    }

    /// Load a previously stored root identity, if this vault holds one.
    fn load_root_identity(&self) -> Result<Option<UserRootIdentity>, CoreError> {
        Ok(None)
    }

    /// Remove any stored root identity once the user has saved their offline Recovery Kit.
    fn clear_root_identity(&self) -> Result<(), CoreError> {
        Ok(())
    }
}

/// OS keychain implementation using Windows Credential Manager, macOS Keychain, or Linux Secret Service.
///
/// Day-to-day signing uses only [`DeviceIdentity`]. When callers store [`UserRootIdentity`] in
/// this vault, only the 160-byte encrypted OS-keychain seed is persisted (never plaintext on disk),
/// and [`SecretVault::clear_root_identity`] can remove it after exporting an offline Recovery Kit.
#[derive(Clone, Debug)]
pub struct OsKeyringVault {
    service: String,
}

impl Default for OsKeyringVault {
    fn default() -> Self {
        Self::new(DEFAULT_KEYRING_SERVICE)
    }
}

impl OsKeyringVault {
    /// Construct an OS keychain vault scoped under `service`.
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, account: &str) -> Result<keyring::Entry, CoreError> {
        keyring::Entry::new(&self.service, account)
            .map_err(|e| CoreError::Vault(format!("failed to open keyring entry: {e}")))
    }

    fn read_optional_secret(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CoreError> {
        let entry = self.entry(account)?;
        match entry.get_secret() {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(CoreError::Vault(format!(
                "failed to read keyring entry '{account}': {err}"
            ))),
        }
    }

    fn write_secret(&self, account: &str, bytes: &[u8]) -> Result<(), CoreError> {
        let entry = self.entry(account)?;
        entry.set_secret(bytes).map_err(|e| {
            CoreError::Vault(format!("failed to write keyring entry '{account}': {e}"))
        })
    }

    fn delete_if_exists(&self, account: &str) -> Result<(), CoreError> {
        let entry = self.entry(account)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(CoreError::Vault(format!(
                "failed to delete keyring entry '{account}': {err}"
            ))),
        }
    }

    fn read_root_public_chunk_count(&self) -> Result<Option<usize>, CoreError> {
        let Some(bytes) = self.read_optional_secret(ACCOUNT_ROOT_PUBLIC_COUNT)? else {
            return Ok(None);
        };
        let arr: [u8; 4] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::Vault("corrupt root_public_count entry".into()))?;
        let count = u32::from_le_bytes(arr) as usize;
        if count == 0 || count > MAX_PUBLIC_BUNDLE_CHUNKS {
            return Err(CoreError::Vault(format!(
                "invalid root_public_count value: {count}"
            )));
        }
        Ok(Some(count))
    }
}

impl SecretVault for OsKeyringVault {
    fn store_device_identity(&self, identity: &DeviceIdentity) -> Result<(), CoreError> {
        let raw = identity.to_secret_bytes();
        self.write_secret(ACCOUNT_DEVICE_IDENTITY, raw.as_slice())
    }

    fn load_device_identity(&self) -> Result<Option<DeviceIdentity>, CoreError> {
        let Some(raw) = self.read_optional_secret(ACCOUNT_DEVICE_IDENTITY)? else {
            return Ok(None);
        };
        DeviceIdentity::from_secret_bytes(raw.as_slice())
            .map(Some)
            .map_err(CoreError::from)
    }

    fn store_root_public(&self, bundle: &UserPublicBundle) -> Result<(), CoreError> {
        let encoded = postcard::to_stdvec(bundle)
            .map_err(|e| CoreError::Vault(format!("failed to encode root public bundle: {e}")))?;
        let chunks = split_keyring_chunks(&encoded, MAX_KEYRING_BLOB_BYTES)?;
        let prev_count = self.read_root_public_chunk_count()?.unwrap_or(0);

        for (idx, chunk) in chunks.iter().enumerate() {
            self.write_secret(&format!("root_public_{idx}"), chunk)?;
        }
        let count_bytes = u32::try_from(chunks.len())
            .map_err(|_| CoreError::Vault("too many root public bundle chunks".into()))?
            .to_le_bytes();
        self.write_secret(ACCOUNT_ROOT_PUBLIC_COUNT, &count_bytes)?;

        for stale_idx in chunks.len()..prev_count {
            self.delete_if_exists(&format!("root_public_{stale_idx}"))?;
        }
        Ok(())
    }

    fn load_root_public(&self) -> Result<Option<UserPublicBundle>, CoreError> {
        let Some(count) = self.read_root_public_chunk_count()? else {
            return Ok(None);
        };
        let mut chunks = Vec::with_capacity(count);
        for idx in 0..count {
            let chunk = self
                .read_optional_secret(&format!("root_public_{idx}"))?
                .ok_or_else(|| CoreError::Vault(format!("missing root_public_{idx} entry")))?;
            chunks.push(chunk.to_vec());
        }
        let joined = join_keyring_chunks(&chunks);
        let bundle = postcard::from_bytes::<UserPublicBundle>(&joined)
            .map_err(|e| CoreError::Vault(format!("corrupt root public bundle: {e}")))?;
        Ok(Some(bundle))
    }

    fn store_root_identity(&self, root: &UserRootIdentity) -> Result<(), CoreError> {
        let raw = root.to_secret_bytes();
        self.write_secret(ACCOUNT_ROOT_IDENTITY, raw.as_slice())
    }

    fn load_root_identity(&self) -> Result<Option<UserRootIdentity>, CoreError> {
        let Some(raw) = self.read_optional_secret(ACCOUNT_ROOT_IDENTITY)? else {
            return Ok(None);
        };
        UserRootIdentity::from_secret_bytes(raw.as_slice())
            .map(Some)
            .map_err(CoreError::from)
    }

    fn clear_root_identity(&self) -> Result<(), CoreError> {
        self.delete_if_exists(ACCOUNT_ROOT_IDENTITY)
    }
}

#[derive(Default)]
struct MemoryVaultState {
    device_identity: Option<DeviceIdentity>,
    root_public: Option<UserPublicBundle>,
    root_identity: Option<UserRootIdentity>,
}

/// In-memory [`SecretVault`] implementation intended for unit and integration tests.
#[derive(Default)]
pub struct MemoryVault {
    inner: RwLock<MemoryVaultState>,
}

impl MemoryVault {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretVault for MemoryVault {
    fn store_device_identity(&self, identity: &DeviceIdentity) -> Result<(), CoreError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| CoreError::Vault("memory vault lock poisoned".into()))?;
        guard.device_identity = Some(identity.clone());
        Ok(())
    }

    fn load_device_identity(&self) -> Result<Option<DeviceIdentity>, CoreError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| CoreError::Vault("memory vault lock poisoned".into()))?;
        Ok(guard.device_identity.clone())
    }

    fn store_root_public(&self, bundle: &UserPublicBundle) -> Result<(), CoreError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| CoreError::Vault("memory vault lock poisoned".into()))?;
        guard.root_public = Some(bundle.clone());
        Ok(())
    }

    fn load_root_public(&self) -> Result<Option<UserPublicBundle>, CoreError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| CoreError::Vault("memory vault lock poisoned".into()))?;
        Ok(guard.root_public.clone())
    }

    fn store_root_identity(&self, root: &UserRootIdentity) -> Result<(), CoreError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| CoreError::Vault("memory vault lock poisoned".into()))?;
        guard.root_identity = Some(root.clone());
        Ok(())
    }

    fn load_root_identity(&self) -> Result<Option<UserRootIdentity>, CoreError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| CoreError::Vault("memory vault lock poisoned".into()))?;
        Ok(guard.root_identity.clone())
    }

    fn clear_root_identity(&self) -> Result<(), CoreError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| CoreError::Vault("memory vault lock poisoned".into()))?;
        guard.root_identity = None;
        Ok(())
    }
}

fn split_keyring_chunks(bytes: &[u8], max_chunk: usize) -> Result<Vec<&[u8]>, CoreError> {
    if bytes.is_empty() {
        return Err(CoreError::Vault(
            "cannot store empty keyring payload".into(),
        ));
    }
    let chunks: Vec<&[u8]> = bytes.chunks(max_chunk).collect();
    if chunks.len() > MAX_PUBLIC_BUNDLE_CHUNKS {
        return Err(CoreError::Vault("keyring payload exceeds chunk cap".into()));
    }
    Ok(chunks)
}

fn join_keyring_chunks(chunks: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = chunks.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for chunk in chunks {
        out.extend_from_slice(chunk);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_vault_roundtrips_and_clears_root_identity() {
        let vault = MemoryVault::new();
        assert!(vault.load_device_identity().unwrap().is_none());
        assert!(vault.load_root_public().unwrap().is_none());
        assert!(vault.load_root_identity().unwrap().is_none());

        let root = UserRootIdentity::generate();
        let dev = DeviceIdentity::generate();
        vault.store_root_identity(&root).unwrap();
        vault.store_root_public(&root.public_bundle()).unwrap();
        vault.store_device_identity(&dev).unwrap();

        assert_eq!(
            vault.load_root_public().unwrap(),
            Some(root.public_bundle())
        );
        assert_eq!(
            vault.load_device_identity().unwrap().unwrap().device_id,
            dev.device_id
        );
        assert_eq!(
            vault.load_root_identity().unwrap().unwrap().pubkey_hash(),
            root.pubkey_hash()
        );

        vault.clear_root_identity().unwrap();
        assert!(vault.load_root_identity().unwrap().is_none());
    }

    #[test]
    fn keyring_chunking_handles_pqc_public_bundle_under_windows_limit() {
        let root = UserRootIdentity::generate();
        let encoded = postcard::to_stdvec(&root.public_bundle()).unwrap();
        assert!(encoded.len() > MAX_KEYRING_BLOB_BYTES);

        let slices = split_keyring_chunks(&encoded, MAX_KEYRING_BLOB_BYTES).unwrap();
        assert!(slices.len() >= 2);
        assert!(slices.iter().all(|s| s.len() <= MAX_KEYRING_BLOB_BYTES));

        let owned: Vec<Vec<u8>> = slices.into_iter().map(|s| s.to_vec()).collect();
        let joined = join_keyring_chunks(&owned);
        let decoded: UserPublicBundle = postcard::from_bytes(&joined).unwrap();
        assert_eq!(decoded, root.public_bundle());
    }
}
