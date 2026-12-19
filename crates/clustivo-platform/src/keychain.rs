//! Cross-platform OS keychain abstraction with deterministic in-memory mock for tests.

use std::collections::HashMap;
use std::sync::RwLock;

use clustivo_types::AppError;
use zeroize::Zeroize;

/// Service namespace used in macOS Keychain, Windows Credential Manager, and Linux Secret Service.
pub const CLUSTIVO_KEYCHAIN_SERVICE: &str = "dev.clustivo.app";

/// Trait abstracting secret credential storage so tests never touch the host OS keychain.
pub trait KeychainBackend: Send + Sync {
    fn is_available(&self) -> bool;
    fn get_secret(&self, service: &str, account: &str) -> Result<Option<String>, AppError>;
    fn set_secret(&self, service: &str, account: &str, secret: &str) -> Result<(), AppError>;
    fn delete_secret(&self, service: &str, account: &str) -> Result<(), AppError>;
}

/// OS keychain wrapper backed by the `keyring` crate with graceful unavailable-service handling.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsKeychainBackend;

impl KeychainBackend for OsKeychainBackend {
    fn is_available(&self) -> bool {
        keyring::Entry::new(CLUSTIVO_KEYCHAIN_SERVICE, "__probe__").is_ok()
    }

    fn get_secret(&self, service: &str, account: &str) -> Result<Option<String>, AppError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| AppError::keychain(format!("keychain entry init failed: {e}")))?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(keyring::Error::NoStorageAccess(err)) => {
                tracing::warn!(%err, "OS keychain storage unavailable; returning None");
                Ok(None)
            }
            Err(err) => Err(AppError::keychain(format!("keychain read failed: {err}"))),
        }
    }

    fn set_secret(&self, service: &str, account: &str, secret: &str) -> Result<(), AppError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| AppError::keychain(format!("keychain entry init failed: {e}")))?;
        entry
            .set_password(secret)
            .map_err(|e| AppError::keychain(format!("keychain write failed: {e}")))
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), AppError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| AppError::keychain(format!("keychain entry init failed: {e}")))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(AppError::keychain(format!("keychain delete failed: {err}"))),
        }
    }
}

/// Deterministic in-memory [`KeychainBackend`] for unit/integration tests and sandboxes.
#[derive(Debug, Default)]
pub struct MockKeychainBackend {
    available: bool,
    entries: RwLock<HashMap<(String, String), String>>,
}

impl MockKeychainBackend {
    #[must_use]
    pub fn new() -> Self {
        Self {
            available: true,
            entries: RwLock::new(HashMap::new()),
        }
    }

    #[must_use]
    pub fn unavailable() -> Self {
        Self {
            available: false,
            entries: RwLock::new(HashMap::new()),
        }
    }
}

impl Drop for MockKeychainBackend {
    fn drop(&mut self) {
        if let Ok(mut map) = self.entries.write() {
            for value in map.values_mut() {
                value.zeroize();
            }
            map.clear();
        }
    }
}

impl KeychainBackend for MockKeychainBackend {
    fn is_available(&self) -> bool {
        self.available
    }

    fn get_secret(&self, service: &str, account: &str) -> Result<Option<String>, AppError> {
        if !self.available {
            return Err(AppError::keychain("mock keychain unavailable"));
        }
        let guard = self
            .entries
            .read()
            .map_err(|_| AppError::keychain("mock keychain lock poisoned"))?;
        Ok(guard
            .get(&(service.to_owned(), account.to_owned()))
            .cloned())
    }

    fn set_secret(&self, service: &str, account: &str, secret: &str) -> Result<(), AppError> {
        if !self.available {
            return Err(AppError::keychain("mock keychain unavailable"));
        }
        let mut guard = self
            .entries
            .write()
            .map_err(|_| AppError::keychain("mock keychain lock poisoned"))?;
        guard.insert((service.to_owned(), account.to_owned()), secret.to_owned());
        Ok(())
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), AppError> {
        if !self.available {
            return Err(AppError::keychain("mock keychain unavailable"));
        }
        let mut guard = self
            .entries
            .write()
            .map_err(|_| AppError::keychain("mock keychain lock poisoned"))?;
        if let Some(mut removed) = guard.remove(&(service.to_owned(), account.to_owned())) {
            removed.zeroize();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_keychain_crud_works() {
        let kc = MockKeychainBackend::new();
        assert!(kc.is_available());
        assert_eq!(kc.get_secret("svc", "acct").unwrap(), None);

        kc.set_secret("svc", "acct", "super-secret").unwrap();
        assert_eq!(
            kc.get_secret("svc", "acct").unwrap().as_deref(),
            Some("super-secret")
        );

        kc.delete_secret("svc", "acct").unwrap();
        assert_eq!(kc.get_secret("svc", "acct").unwrap(), None);
    }

    #[test]
    fn unavailable_mock_keychain_errors_cleanly() {
        let kc = MockKeychainBackend::unavailable();
        assert!(!kc.is_available());
        assert!(kc.get_secret("svc", "acct").is_err());
        assert!(kc.set_secret("svc", "acct", "x").is_err());
    }
}
