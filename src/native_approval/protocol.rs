//! Messages between sloosh and its native approval helper: one JSON object per
//! line over the helper's private stdin and stdout.
//!
//! The macOS helper decodes the same shapes in
//! `packaging/macos/native-approval.swift`.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use crate::proto::SecretString;

pub const MAX_HELPER_MESSAGE_BYTES: usize = 64 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperRequest<'a> {
    Status,
    UnlockWithTouchId,
    UnlockFromKeychain,
    BeginPinUnlock,
    CompletePinUnlock {
        verified: bool,
    },
    Enroll {
        master_password: Cow<'a, str>,
    },
    /// Read the stored credential for a request's scope preview. The Linux
    /// helper holds no credential: it shows the request and asks for the
    /// Master Password.
    Begin {
        request_id: Cow<'a, str>,
        hosts: Cow<'a, [String]>,
        anchor_name: Option<Cow<'a, str>>,
        anchor_pid: u32,
    },
    Confirm {
        hosts: Cow<'a, [String]>,
        allow_pin: bool,
        anchor_name: Option<Cow<'a, str>>,
        anchor_pid: u32,
    },
    CompleteSystemAgent,
    PromptMasterPassword {
        purpose: Cow<'a, str>,
        confirm: bool,
    },
    PromptSshPassword {
        host_label: Cow<'a, str>,
    },
    StorePinCredential {
        master_password: Cow<'a, str>,
    },
    PromptPin,
    RemovePinCredential,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperResponse {
    Enrolled,
    Unlocked {
        master_password: SecretString,
    },
    Approved,
    SystemAgentReady,
    MasterPasswordEntered {
        master_password: SecretString,
    },
    SshPasswordEntered {
        ssh_password: SecretString,
    },
    PinEntered {
        pin: SecretString,
    },
    PinRejected,
    PinCredentialStored,
    PinCredentialRemoved,
    ApprovalStatus {
        touch_id_enrolled: bool,
        pin_credential_stored: bool,
    },
    Error {
        code: String,
        message: String,
    },
}
