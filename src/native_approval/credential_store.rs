//! The vault credential in Secret Service (GNOME Keyring, KWallet, and others).
//!
//! The daemon and the app read and write it themselves; the approval helper
//! never touches it. Reading never opens an unlock dialog.

use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

use secret_service::{EncryptionType, Error, Item, SecretService};
use zeroize::Zeroizing;

use super::NativeApprovalError;
use crate::proto::SecretString;

const LABEL: &str = "Sloosh vault";
/// Bounds calls that must not wait for a person.
const UNATTENDED_TIMEOUT: Duration = Duration::from_secs(5);
/// Storing may ask the person to unlock the keyring.
const INTERACTIVE_TIMEOUT: Duration = Duration::from_secs(2 * 60);

fn attributes() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("service", "io.github.reisuzunami.sloosh.native-approval"),
        ("account", "vault-master-password-v1"),
    ])
}

/// Secret Service failures reach logs and the UI, so only the error is kept.
fn store_error(error: Error) -> NativeApprovalError {
    match error {
        Error::Locked | Error::Prompt => NativeApprovalError::CredentialStoreLocked,
        error => NativeApprovalError::CredentialStore(error.to_string()),
    }
}

async fn bounded<T>(
    limit: Duration,
    work: impl Future<Output = Result<T, NativeApprovalError>>,
) -> Result<T, NativeApprovalError> {
    tokio::time::timeout(limit, work).await.unwrap_or_else(|_| {
        Err(NativeApprovalError::CredentialStore(
            "Secret Service did not answer".into(),
        ))
    })
}

async fn connect() -> Result<SecretService<'static>, NativeApprovalError> {
    // Only packages with the helper can enroll a credential. Everything else,
    // the CLI archive and tests included, leaves the person's keyring alone.
    if !super::is_available() {
        return Err(NativeApprovalError::Unavailable);
    }
    SecretService::connect(EncryptionType::Dh)
        .await
        .map_err(store_error)
}

/// The stored item, or `NotEnrolled`, or `CredentialStoreLocked`.
async fn find<'a>(service: &'a SecretService<'a>) -> Result<Item<'a>, NativeApprovalError> {
    let mut found = service
        .search_items(attributes())
        .await
        .map_err(store_error)?;
    match found.unlocked.pop() {
        Some(item) => Ok(item),
        None if !found.locked.is_empty() => Err(NativeApprovalError::CredentialStoreLocked),
        None => Err(NativeApprovalError::NotEnrolled),
    }
}

/// Read the credential without any prompt.
pub(super) async fn load() -> Result<SecretString, NativeApprovalError> {
    bounded(UNATTENDED_TIMEOUT, async {
        let service = connect().await?;
        let secret = Zeroizing::new(
            find(&service)
                .await?
                .get_secret()
                .await
                .map_err(store_error)?,
        );
        std::str::from_utf8(&secret)
            .map(SecretString::new)
            .map_err(|_| {
                NativeApprovalError::CredentialStore("stored credential is corrupt".into())
            })
    })
    .await
}

pub(super) async fn is_stored() -> Result<bool, NativeApprovalError> {
    bounded(UNATTENDED_TIMEOUT, async {
        match find(&connect().await?).await {
            Ok(_) => Ok(true),
            Err(NativeApprovalError::NotEnrolled) => Ok(false),
            Err(error) => Err(error),
        }
    })
    .await
}

/// Store or replace the credential. The keyring may ask to be unlocked.
pub(super) async fn store(master_password: &SecretString) -> Result<(), NativeApprovalError> {
    bounded(INTERACTIVE_TIMEOUT, async {
        let service = connect().await?;
        let collection = service
            .get_default_collection()
            .await
            .map_err(store_error)?;
        if collection.is_locked().await.map_err(store_error)? {
            collection.unlock().await.map_err(store_error)?;
        }
        collection
            .create_item(
                LABEL,
                attributes(),
                master_password.expose_secret().as_bytes(),
                true,
                "text/plain",
            )
            .await
            .map_err(store_error)?;
        Ok(())
    })
    .await
}

/// Remove every copy. The keyring may ask to be unlocked.
pub(super) async fn remove() -> Result<(), NativeApprovalError> {
    bounded(INTERACTIVE_TIMEOUT, async {
        let service = connect().await?;
        let found = service
            .search_items(attributes())
            .await
            .map_err(store_error)?;
        for item in &found.locked {
            item.unlock().await.map_err(store_error)?;
        }
        for item in found.unlocked.iter().chain(&found.locked) {
            item.delete().await.map_err(store_error)?;
        }
        Ok(())
    })
    .await
}
