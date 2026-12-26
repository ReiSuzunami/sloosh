//! The app's window. The pilot shows the shared daemon and opens the vault;
//! the release 1 screens replace it.

use std::future::Future;
use std::time::Duration;

use nsh_base::theme;
use nsh_core::{element::desktop::window, prelude::*};
use sloosh::client::DaemonClient;
use sloosh::daemon::vault;
use sloosh::daemon_discovery::daemon_executable;
use sloosh::local_approval::{PinStatus, PinStore};
use sloosh::native_approval::{self, NativeApprovalError};
use sloosh::proto::{Request, Response, SecretString};
use sloosh::transport::unix::resolve_socket_path;

use crate::ui::{Emphasis, action};

const REFRESH: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq)]
enum Service {
    Starting,
    Running { pid: u32, sessions: usize },
    Failed(String),
}

#[derive(Debug, Clone, PartialEq)]
enum Vault {
    Missing,
    Locked,
    Unlocked {
        hosts: usize,
        pin: bool,
        touch_id: bool,
    },
}

/// Whether Touch ID unlocks the vault. Linux has no biometric unlock.
async fn touch_id_enrolled() -> bool {
    cfg!(target_os = "macos")
        && native_approval::status()
            .await
            .is_ok_and(|status| status.touch_id_enrolled)
}

type Outcome<T> = Result<T, String>;

fn client() -> anyhow::Result<DaemonClient> {
    Ok(DaemonClient::new(
        resolve_socket_path(),
        daemon_executable()?,
    ))
}

async fn service() -> Service {
    let status = async { client()?.status().await }.await;
    match status {
        Ok(status) => Service::Running {
            pid: status.pid,
            sessions: status.sessions.len(),
        },
        Err(error) => Service::Failed(format!("{error:#}")),
    }
}

/// Open the vault. Argon2id runs on a blocking thread, never on the window's.
async fn open(password: SecretString) -> Outcome<Vault> {
    let hosts = tokio::task::spawn_blocking(move || {
        vault::list_entries(password.expose_secret().as_bytes())
    })
    .await
    .map_err(|error| error.to_string())?
    .map_err(|error| error.to_string())?;
    let pin = matches!(
        PinStore::current_user().status(),
        Ok(PinStatus::Ready | PinStatus::Locked { .. })
    );
    Ok(Vault::Unlocked {
        hosts: hosts.len(),
        pin,
        touch_id: touch_id_enrolled().await,
    })
}

/// Unlock by Touch ID, then PIN, when they are on. Cancelling Touch ID moves
/// on to PIN. PIN needs the stored credential, so without it the Master
/// Password takes over and the window says why.
async fn unlock() -> Outcome<Vault> {
    if touch_id_enrolled().await {
        match native_approval::unlock_with_touch_id().await {
            Ok(password) => return open(password).await,
            // Helper covers Touch ID failing or changed fingerprints.
            Err(
                NativeApprovalError::Cancelled
                | NativeApprovalError::NotEnrolled
                | NativeApprovalError::Helper(_),
            ) => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    let mut purpose = "Unlock sloosh";
    if matches!(PinStore::current_user().status(), Ok(PinStatus::Ready)) {
        match native_approval::unlock_with_pin().await {
            Ok(password) => return open(password).await,
            Err(NativeApprovalError::CredentialStoreLocked) => purpose = "Keyring is locked",
            Err(NativeApprovalError::CredentialStore(_)) => purpose = "Keyring is unavailable",
            Err(NativeApprovalError::NotEnrolled) => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    let password = native_approval::prompt_master_password(purpose, false)
        .await
        .map_err(|error| error.to_string())?;
    open(password).await
}

async fn create() -> Outcome<Vault> {
    let password = native_approval::prompt_master_password("Create vault", true)
        .await
        .map_err(|error| error.to_string())?;
    let response = async {
        client()?
            .request(&Request::InitVault {
                master_password: password.clone(),
            })
            .await
    }
    .await
    .map_err(|error| format!("{error:#}"))?;
    match response {
        Response::Ok => open(password).await,
        Response::Error { message } => Err(message),
        _ => Err("unexpected reply while creating the vault".into()),
    }
}

async fn turn_on_pin() -> Outcome<Vault> {
    let error = |error: NativeApprovalError| error.to_string();
    let password = native_approval::prompt_master_password("Turn on PIN", false)
        .await
        .map_err(error)?;
    open(password.clone()).await?;
    let pin = native_approval::prompt_pin().await.map_err(error)?;
    native_approval::store_pin_credential(&password)
        .await
        .map_err(error)?;
    let enrolled = tokio::task::spawn_blocking(move || PinStore::current_user().enroll(&pin))
        .await
        .map_err(|error| error.to_string())?;
    if let Err(error) = enrolled {
        let _ = native_approval::remove_pin_credential().await;
        return Err(error.to_string());
    }
    open(password).await
}

async fn turn_on_touch_id() -> Outcome<Vault> {
    let error = |error: NativeApprovalError| error.to_string();
    let password = native_approval::prompt_master_password("Turn on Touch ID", false)
        .await
        .map_err(error)?;
    // Enrolling checks the password against the vault before Touch ID asks.
    native_approval::enroll(&password).await.map_err(error)?;
    open(password).await
}

#[component]
pub fn App() -> impl IntoElement {
    window()
        .id("main")
        .title("sloosh")
        .default_size(size(px(480.0), px(240.0)))
        .content(content)
}

fn content() -> impl IntoElement {
    let running = signal(Service::Starting);
    let opened = signal(if vault::exists() {
        Vault::Locked
    } else {
        Vault::Missing
    });
    let busy = signal(false);
    let problem = signal(None::<String>);

    spawn(async move {
        loop {
            // `background` runs on NSH's own Tokio runtime.
            if let Ok(service) = background(service()).await {
                running.set(service);
            }
            timer(REFRESH).await;
        }
    });

    fn start<F>(busy: Signal<bool>, problem: Signal<Option<String>>, opened: Signal<Vault>, work: F)
    where
        F: Future<Output = Outcome<Vault>> + Send + 'static,
    {
        busy.set(true);
        problem.set(None);
        spawn(async move {
            match background(work).await {
                Ok(Ok(vault)) => opened.set(vault),
                Ok(Err(error)) => problem.set(Some(error)),
                Err(error) => problem.set(Some(error.to_string())),
            }
            busy.set(false);
        });
    }

    let line = |value: Memo<String>, muted: bool| {
        text(move || value.get())
            .w_full()
            .text_size(px(13.0))
            .line_height(px(20.0))
            .text_color(move || {
                if muted {
                    theme().muted_foreground
                } else {
                    theme().foreground
                }
            })
    };
    view()
        .flex_1()
        .w_full()
        .p(px(24.0))
        .gap(px(8.0))
        .bg(move || theme().background)
        .child(line(
            computed(move || match running.get() {
                Service::Starting => "Service starting".into(),
                Service::Running { pid, .. } => format!("Service running ({pid})"),
                Service::Failed(error) => error,
            }),
            false,
        ))
        .child(line(
            computed(move || {
                let sessions = match running.get() {
                    Service::Running { sessions, .. } => format!("{sessions} sessions"),
                    _ => "No sessions".into(),
                };
                let vault = match opened.get() {
                    Vault::Missing => "No vault".into(),
                    Vault::Locked => "Locked".into(),
                    Vault::Unlocked { hosts, .. } => format!("Unlocked, {hosts} hosts"),
                };
                format!("{vault} \u{b7} {sessions}")
            }),
            true,
        ))
        .child(line(
            computed(move || problem.get().unwrap_or_default()),
            true,
        ))
        .child(view().flex_1())
        .child(
            view()
                .w_full()
                .flex_row()
                .gap(px(8.0))
                .justify_end()
                .child(when(
                    move || {
                        cfg!(target_os = "macos")
                            && matches!(
                                opened.get(),
                                Vault::Unlocked {
                                    touch_id: false,
                                    ..
                                }
                            )
                    },
                    move || {
                        action(
                            || "Turn on Touch ID",
                            Emphasis::Outline,
                            move || busy.get(),
                            move || start(busy, problem, opened, turn_on_touch_id()),
                        )
                    },
                ))
                .child(when(
                    move || matches!(opened.get(), Vault::Unlocked { pin: false, .. }),
                    move || {
                        action(
                            || "Turn on PIN",
                            Emphasis::Outline,
                            move || busy.get(),
                            move || start(busy, problem, opened, turn_on_pin()),
                        )
                    },
                ))
                .child(action(
                    move || match opened.get() {
                        Vault::Missing => "Create vault",
                        Vault::Locked => "Unlock",
                        Vault::Unlocked { .. } => "Lock",
                    },
                    Emphasis::Solid,
                    move || busy.get(),
                    move || match opened.get_untracked() {
                        Vault::Missing => start(busy, problem, opened, create()),
                        Vault::Locked => start(busy, problem, opened, unlock()),
                        Vault::Unlocked { .. } => opened.set(Vault::Locked),
                    },
                )),
        )
}
