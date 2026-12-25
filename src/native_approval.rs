//! Native human-approval adapter.
//!
//! Rust owns policy and lease activation. The bundled helper owns the UI that
//! takes secrets from a person and returns them only over anonymous pipes
//! inherited from the trusted daemon or desktop process. The macOS helper also
//! owns the Keychain credential; on Linux sloosh reads Secret Service itself.

use crate::daemon::{lease, ssh, vault};
use crate::local_approval::{PinError, PinStatus, PinStore, PinVerify};
use crate::proto::{LeaseActivatedInfo, LeaseRequestSummary, SecretString};
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;
#[cfg(test)]
use std::path::PathBuf;

#[cfg(target_os = "linux")]
mod credential_store;
mod helper;
pub mod protocol;

use helper::{HelperProcess, helper_path, validate_helper};
use protocol::{HelperRequest, HelperResponse};

#[derive(Debug, thiserror::Error)]
pub enum NativeApprovalError {
    #[error("native approval helper is not installed")]
    Unavailable,
    #[error("native approval is not enrolled; run `sloosh init` in a terminal")]
    NotEnrolled,
    #[error("native approval was cancelled")]
    Cancelled,
    #[error("one or more SSH host keys still need terminal confirmation")]
    HostKeyConfirmationRequired,
    #[error("native approval helper failed: {0}")]
    Helper(String),
    #[error("native approval helper I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("native approval helper timed out")]
    TimedOut,
    #[error("native approval helper returned invalid data: {0}")]
    InvalidData(String),
    #[error("credential store is unavailable: {0}")]
    CredentialStore(String),
    #[error("credential store is locked")]
    CredentialStoreLocked,
    #[error(transparent)]
    Vault(#[from] vault::VaultError),
    #[error(transparent)]
    Lease(#[from] lease::LeaseError),
    #[error(transparent)]
    Pin(#[from] PinError),
    #[error(transparent)]
    Ssh(#[from] ssh::SshError),
    #[error("wrong approval PIN ({remaining} attempt(s) remain)")]
    WrongPin { remaining: u32 },
    #[error("approval PIN is locked for {remaining_secs} seconds")]
    PinLocked { remaining_secs: u64 },
    #[error("approval PIN was disabled after too many failed attempts; re-enable it in Sloosh")]
    PinDisabled,
}

fn map_helper_error(code: String, message: String) -> NativeApprovalError {
    match code.as_str() {
        "not_enrolled" => NativeApprovalError::NotEnrolled,
        "cancelled" => NativeApprovalError::Cancelled,
        "timeout" => NativeApprovalError::TimedOut,
        _ => NativeApprovalError::Helper(message),
    }
}

/// Explicit async cleanup state for the vault cache populated by native
/// approval preview. Rust `Drop` cannot await, so the post-preview flow has a
/// single outer error exit that calls this exactly once; success disarms it
/// after the daemon has installed an active lease that owns cache lifetime.
struct NativePreviewCleanup {
    armed: bool,
}

impl NativePreviewCleanup {
    fn armed() -> Self {
        Self { armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn take(&mut self) -> bool {
        std::mem::replace(&mut self.armed, false)
    }

    async fn cleanup(&mut self) {
        if self.take() {
            lease::discard_native_preview().await;
        }
    }
}

/// Run Argon2id work away from the async workers.
async fn derive<T, E>(
    work: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T, NativeApprovalError>
where
    T: Send + 'static,
    E: Send + 'static,
    NativeApprovalError: From<E>,
{
    Ok(tokio::task::spawn_blocking(work)
        .await
        .map_err(std::io::Error::other)??)
}

pub async fn enroll(master_password: &SecretString) -> Result<(), NativeApprovalError> {
    let password = master_password.clone();
    derive(move || vault::unlock(password.expose_secret().as_bytes())).await?;
    let mut helper = HelperProcess::spawn().await?;
    match helper
        .exchange(&HelperRequest::Enroll {
            master_password: master_password.expose_secret().into(),
        })
        .await?
    {
        HelperResponse::Enrolled => helper.finish().await,
        HelperResponse::Error { code, message } => Err(map_helper_error(code, message)),
        _ => Err(NativeApprovalError::InvalidData(
            "unexpected enrollment response".into(),
        )),
    }
}

pub fn is_available() -> bool {
    helper_path()
        .as_deref()
        .is_some_and(|path| validate_helper(path).is_ok())
}

/// Read the existing stored credential without UI or human approval.
/// Only the daemon's explicit Dangerous Bypass Mode uses this path.
#[cfg(target_os = "linux")]
pub(crate) async fn unlock_from_keychain() -> Result<SecretString, NativeApprovalError> {
    credential_store::load().await
}

/// Read the existing Keychain credential without UI or human approval.
/// Only the daemon's explicit Dangerous Bypass Mode uses this path.
#[cfg(not(target_os = "linux"))]
pub(crate) async fn unlock_from_keychain() -> Result<SecretString, NativeApprovalError> {
    let mut helper = HelperProcess::spawn().await?;
    match helper.exchange(&HelperRequest::UnlockFromKeychain).await? {
        HelperResponse::Unlocked { master_password } => {
            helper.finish().await?;
            Ok(master_password)
        }
        HelperResponse::Error { code, message } => Err(map_helper_error(code, message)),
        _ => Err(NativeApprovalError::InvalidData(
            "unexpected Keychain unlock response".into(),
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeApprovalStatus {
    pub touch_id_enrolled: bool,
    pub pin_credential_stored: bool,
}

#[derive(Debug)]
pub enum NativeApprovalOutcome {
    Human(LeaseActivatedInfo),
    SystemAgent(LeaseActivatedInfo),
}

#[cfg(target_os = "linux")]
pub async fn status() -> Result<NativeApprovalStatus, NativeApprovalError> {
    Ok(NativeApprovalStatus {
        touch_id_enrolled: false,
        pin_credential_stored: credential_store::is_stored().await?,
    })
}

#[cfg(not(target_os = "linux"))]
pub async fn status() -> Result<NativeApprovalStatus, NativeApprovalError> {
    let mut helper = HelperProcess::spawn().await?;
    match helper.exchange(&HelperRequest::Status).await? {
        HelperResponse::ApprovalStatus {
            touch_id_enrolled,
            pin_credential_stored,
        } => {
            helper.finish().await?;
            Ok(NativeApprovalStatus {
                touch_id_enrolled,
                pin_credential_stored,
            })
        }
        HelperResponse::Error { code, message } => Err(map_helper_error(code, message)),
        _ => Err(NativeApprovalError::InvalidData(
            "unexpected native approval status response".into(),
        )),
    }
}

pub async fn prompt_master_password(
    purpose: &str,
    confirm: bool,
) -> Result<SecretString, NativeApprovalError> {
    let mut helper = HelperProcess::spawn().await?;
    let response = helper
        .exchange(&HelperRequest::PromptMasterPassword {
            purpose: purpose.into(),
            confirm,
        })
        .await?;
    match response {
        HelperResponse::MasterPasswordEntered { master_password } => {
            helper.finish().await?;
            Ok(master_password)
        }
        HelperResponse::Error { code, message } => Err(map_helper_error(code, message)),
        _ => Err(NativeApprovalError::InvalidData(
            "unexpected master password response".into(),
        )),
    }
}

pub async fn unlock_with_touch_id() -> Result<SecretString, NativeApprovalError> {
    let mut helper = HelperProcess::spawn().await?;
    match helper.exchange(&HelperRequest::UnlockWithTouchId).await? {
        HelperResponse::Unlocked { master_password } => {
            helper.finish().await?;
            Ok(master_password)
        }
        HelperResponse::Error { code, message } => Err(map_helper_error(code, message)),
        _ => Err(NativeApprovalError::InvalidData(
            "unexpected Touch ID unlock response".into(),
        )),
    }
}

#[cfg(target_os = "linux")]
pub async fn unlock_with_pin() -> Result<SecretString, NativeApprovalError> {
    // Without a stored credential a correct PIN unlocks nothing, so find out
    // before asking for one.
    let master_password = credential_store::load().await?;
    let mut helper = HelperProcess::spawn().await?;
    let pin = match helper.exchange(&HelperRequest::BeginPinUnlock).await? {
        HelperResponse::PinEntered { pin } => pin,
        HelperResponse::Error { code, message } => return Err(map_helper_error(code, message)),
        _ => {
            return Err(NativeApprovalError::InvalidData(
                "unexpected PIN input response".into(),
            ));
        }
    };
    helper.finish().await?;
    verify_pin(PinStore::current_user(), pin).await?;
    Ok(master_password)
}

#[cfg(not(target_os = "linux"))]
pub async fn unlock_with_pin() -> Result<SecretString, NativeApprovalError> {
    let mut helper = HelperProcess::spawn().await?;
    let pin = match helper.exchange(&HelperRequest::BeginPinUnlock).await? {
        HelperResponse::PinEntered { pin } => pin,
        HelperResponse::Error { code, message } => return Err(map_helper_error(code, message)),
        _ => {
            return Err(NativeApprovalError::InvalidData(
                "unexpected PIN input response".into(),
            ));
        }
    };
    if let Err(error) = verify_pin(PinStore::current_user(), pin).await {
        let _ = helper
            .exchange(&HelperRequest::CompletePinUnlock { verified: false })
            .await;
        let _ = helper.finish().await;
        return Err(error);
    }
    let master_password = match helper
        .exchange(&HelperRequest::CompletePinUnlock { verified: true })
        .await?
    {
        HelperResponse::Unlocked { master_password } => master_password,
        HelperResponse::Error { code, message } => return Err(map_helper_error(code, message)),
        _ => {
            return Err(NativeApprovalError::InvalidData(
                "unexpected PIN unlock response".into(),
            ));
        }
    };
    helper.finish().await?;
    Ok(master_password)
}

pub async fn prompt_ssh_password(host_label: &str) -> Result<SecretString, NativeApprovalError> {
    let mut helper = HelperProcess::spawn().await?;
    let response = helper
        .exchange(&HelperRequest::PromptSshPassword {
            host_label: host_label.into(),
        })
        .await?;
    match response {
        HelperResponse::SshPasswordEntered { ssh_password } => {
            helper.finish().await?;
            Ok(ssh_password)
        }
        HelperResponse::Error { code, message } => Err(map_helper_error(code, message)),
        _ => Err(NativeApprovalError::InvalidData(
            "unexpected SSH password response".into(),
        )),
    }
}

pub async fn prompt_pin() -> Result<SecretString, NativeApprovalError> {
    let mut helper = HelperProcess::spawn().await?;
    let response = helper.exchange(&HelperRequest::PromptPin).await?;
    match response {
        HelperResponse::PinEntered { pin } => {
            helper.finish().await?;
            Ok(pin)
        }
        HelperResponse::Error { code, message } => Err(map_helper_error(code, message)),
        _ => Err(NativeApprovalError::InvalidData(
            "unexpected approval PIN response".into(),
        )),
    }
}

#[cfg(target_os = "linux")]
pub async fn store_pin_credential(
    master_password: &SecretString,
) -> Result<(), NativeApprovalError> {
    credential_store::store(master_password).await
}

#[cfg(target_os = "linux")]
pub async fn remove_pin_credential() -> Result<(), NativeApprovalError> {
    credential_store::remove().await
}

#[cfg(not(target_os = "linux"))]
pub async fn store_pin_credential(
    master_password: &SecretString,
) -> Result<(), NativeApprovalError> {
    let mut helper = HelperProcess::spawn().await?;
    match helper
        .exchange(&HelperRequest::StorePinCredential {
            master_password: master_password.expose_secret().into(),
        })
        .await?
    {
        HelperResponse::PinCredentialStored => helper.finish().await,
        HelperResponse::Error { code, message } => Err(map_helper_error(code, message)),
        _ => Err(NativeApprovalError::InvalidData(
            "unexpected approval PIN credential response".into(),
        )),
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn remove_pin_credential() -> Result<(), NativeApprovalError> {
    let mut helper = HelperProcess::spawn().await?;
    match helper.exchange(&HelperRequest::RemovePinCredential).await? {
        HelperResponse::PinCredentialRemoved => helper.finish().await,
        HelperResponse::Error { code, message } => Err(map_helper_error(code, message)),
        _ => Err(NativeApprovalError::InvalidData(
            "unexpected approval PIN removal response".into(),
        )),
    }
}

/// The vault credential that opens a request's scope preview.
struct ApprovalStart {
    master_password: SecretString,
    /// The person typed the Master Password for this request just now, in a
    /// window that listed the request's hosts.
    entered_for_request: bool,
    /// The macOS helper stays open from the preview to the confirmation.
    helper: Option<HelperProcess>,
}

async fn begin_approval(info: &LeaseRequestSummary) -> Result<ApprovalStart, NativeApprovalError> {
    // Without a stored credential the vault is still cold, so the person opens
    // it with the Master Password and approves the listed hosts in one step.
    #[cfg(target_os = "linux")]
    match credential_store::load().await {
        Ok(master_password) => {
            return Ok(ApprovalStart {
                master_password,
                entered_for_request: false,
                helper: None,
            });
        }
        Err(error) => {
            tracing::debug!(%error, "no stored credential for the scope preview");
        }
    }

    let mut helper = HelperProcess::spawn().await?;
    let master_password = match helper
        .exchange(&HelperRequest::Begin {
            request_id: info.id.as_str().into(),
            hosts: info.hosts.as_slice().into(),
            anchor_name: info.anchor_name.as_deref().map(Into::into),
            anchor_pid: info.anchor_pid,
        })
        .await?
    {
        HelperResponse::Unlocked { master_password } => master_password,
        HelperResponse::Error { code, message } => return Err(map_helper_error(code, message)),
        _ => {
            return Err(NativeApprovalError::InvalidData(
                "unexpected unlock response".into(),
            ));
        }
    };
    if cfg!(target_os = "linux") {
        helper.finish().await?;
        return Ok(ApprovalStart {
            master_password,
            entered_for_request: true,
            helper: None,
        });
    }
    Ok(ApprovalStart {
        master_password,
        entered_for_request: false,
        helper: Some(helper),
    })
}

pub async fn try_approve(
    info: &LeaseRequestSummary,
    trust_new_host: bool,
) -> Result<NativeApprovalOutcome, NativeApprovalError> {
    lease::ensure_native_approver_independent(&info.id).await?;
    let mut unlocked = begin_approval(info).await?;

    let mut cleanup = NativePreviewCleanup::armed();
    let result = finish_native_approval(&mut unlocked, info, trust_new_host).await;
    match result {
        Ok(outcome) => {
            cleanup.disarm();
            Ok(outcome)
        }
        Err(error) => {
            cleanup.cleanup().await;
            Err(error)
        }
    }
}

async fn finish_native_approval(
    start: &mut ApprovalStart,
    info: &LeaseRequestSummary,
    trust_new_host: bool,
) -> Result<NativeApprovalOutcome, NativeApprovalError> {
    let master_password = &start.master_password;
    let approved_hosts =
        lease::preview_native_approval(&info.id, master_password.expose_secret().as_bytes())
            .await?;
    for host in &approved_hosts {
        let (hostname, port) = ssh::resolve_host_key_endpoint(host).await?;
        if !trust_new_host && !ssh::host_has_known_key(&hostname, port) {
            return Err(NativeApprovalError::HostKeyConfirmationRequired);
        }
    }
    if ssh::scope_uses_system_agent(&approved_hosts).await? {
        if let Some(mut helper) = start.helper.take() {
            match helper.exchange(&HelperRequest::CompleteSystemAgent).await? {
                HelperResponse::SystemAgentReady => helper.finish().await?,
                HelperResponse::Error { code, message } => {
                    return Err(map_helper_error(code, message));
                }
                _ => {
                    return Err(NativeApprovalError::InvalidData(
                        "unexpected system-agent completion response".into(),
                    ));
                }
            }
        }
        return match lease::approve_lease_system_agent(&info.id, Some(&approved_hosts)).await? {
            lease::SystemAgentApprovalOutcome::Activated(activated) => {
                Ok(NativeApprovalOutcome::SystemAgent(activated))
            }
            lease::SystemAgentApprovalOutcome::NotEligible => {
                Err(NativeApprovalError::InvalidData(
                    "system-agent scope changed before lease activation".into(),
                ))
            }
        };
    }
    // Unlocking can reveal jump hosts the first window could not list. Only an
    // unchanged scope counts as already approved.
    if start.entered_for_request && approved_hosts == info.hosts {
        return Ok(NativeApprovalOutcome::Human(
            lease::approve_lease_native(
                &info.id,
                master_password.expose_secret().as_bytes(),
                &approved_hosts,
            )
            .await?,
        ));
    }
    let mut helper = match start.helper.take() {
        Some(helper) => helper,
        None => HelperProcess::spawn().await?,
    };
    let pin_store = PinStore::current_user();
    let allow_pin = matches!(pin_store.status()?, PinStatus::Ready);
    let (entered_pin, entered_master_password) = match helper
        .exchange(&HelperRequest::Confirm {
            hosts: approved_hosts.as_slice().into(),
            allow_pin,
            anchor_name: info.anchor_name.as_deref().map(Into::into),
            anchor_pid: info.anchor_pid,
        })
        .await?
    {
        HelperResponse::Approved => (None, None),
        HelperResponse::PinEntered { pin } => (Some(pin), None),
        HelperResponse::MasterPasswordEntered { master_password } => (None, Some(master_password)),
        HelperResponse::Error { code, message } => return Err(map_helper_error(code, message)),
        _ => {
            return Err(NativeApprovalError::InvalidData(
                "unexpected confirmation response".into(),
            ));
        }
    };
    helper.finish().await?;
    if let Some(pin) = entered_pin {
        verify_pin(pin_store, pin).await?;
    }
    let approval_password = entered_master_password.as_ref().unwrap_or(master_password);
    Ok(NativeApprovalOutcome::Human(
        lease::approve_lease_native(
            &info.id,
            approval_password.expose_secret().as_bytes(),
            &approved_hosts,
        )
        .await?,
    ))
}

async fn verify_pin(store: PinStore, pin: SecretString) -> Result<(), NativeApprovalError> {
    match derive(move || store.verify(&pin)).await? {
        PinVerify::Approved => Ok(()),
        PinVerify::Rejected { remaining_attempts } => Err(NativeApprovalError::WrongPin {
            remaining: remaining_attempts,
        }),
        PinVerify::Locked { remaining_secs } => {
            Err(NativeApprovalError::PinLocked { remaining_secs })
        }
        PinVerify::Disabled => Err(NativeApprovalError::PinDisabled),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temporary_helper_path(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "sloosh-helper-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn helper_error_codes_preserve_fallback_meaning() {
        assert!(matches!(
            map_helper_error("not_enrolled".into(), "ignored".into()),
            NativeApprovalError::NotEnrolled
        ));
        assert!(matches!(
            map_helper_error("cancelled".into(), "ignored".into()),
            NativeApprovalError::Cancelled
        ));
        assert!(matches!(
            map_helper_error("timeout".into(), "ignored".into()),
            NativeApprovalError::TimedOut
        ));
    }

    #[test]
    fn native_preview_cleanup_is_exactly_once_and_disarmable() {
        let mut failure = NativePreviewCleanup::armed();
        assert!(failure.take());
        assert!(!failure.take());

        let mut success = NativePreviewCleanup::armed();
        success.disarm();
        assert!(!success.take());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_helper_is_expected_beside_the_executable() {
        let test_binary = std::env::current_exe().expect("test executable");
        assert_eq!(
            helper_path(),
            Some(test_binary.with_file_name("sloosh-approval"))
        );
        assert!(!is_available());
    }

    #[test]
    fn desktop_unlock_requests_have_stable_helper_names() {
        assert_eq!(
            serde_json::to_value(HelperRequest::UnlockWithTouchId).unwrap(),
            serde_json::json!({ "type": "unlock_with_touch_id" })
        );
        assert_eq!(
            serde_json::to_value(HelperRequest::BeginPinUnlock).unwrap(),
            serde_json::json!({ "type": "begin_pin_unlock" })
        );
        assert_eq!(
            serde_json::to_value(HelperRequest::CompletePinUnlock { verified: true }).unwrap(),
            serde_json::json!({ "type": "complete_pin_unlock", "verified": true })
        );
        assert_eq!(
            serde_json::to_value(HelperRequest::CompleteSystemAgent).unwrap(),
            serde_json::json!({ "type": "complete_system_agent" })
        );
    }

    #[test]
    fn helper_system_agent_response_is_typed() {
        let response: HelperResponse = serde_json::from_value(serde_json::json!({
            "type": "system_agent_ready"
        }))
        .unwrap();
        assert!(matches!(response, HelperResponse::SystemAgentReady));
    }

    #[test]
    fn helper_master_password_response_remains_typed_and_secret() {
        let response: HelperResponse = serde_json::from_value(serde_json::json!({
            "type": "master_password_entered",
            "master_password": "vault-secret"
        }))
        .unwrap();
        let HelperResponse::MasterPasswordEntered { master_password } = response else {
            panic!("expected Master Password response");
        };
        assert_eq!(master_password.expose_secret(), "vault-secret");
        assert_eq!(format!("{master_password:?}"), "SecretString(<redacted>)");
    }

    #[test]
    fn helper_validation_rejects_group_writable_executable() {
        let path = temporary_helper_path("group-writable");
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .expect("create helper");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o775))
            .expect("set helper mode");

        assert!(matches!(
            validate_helper(&path),
            Err(NativeApprovalError::Unavailable)
        ));
        std::fs::remove_file(path).expect("remove temporary helper");
    }

    #[test]
    fn helper_validation_accepts_owner_only_executable() {
        let path = temporary_helper_path("owner-only");
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .expect("create helper");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("set helper mode");

        validate_helper(&path).expect("validate owner-only helper");
        std::fs::remove_file(path).expect("remove temporary helper");
    }
}
