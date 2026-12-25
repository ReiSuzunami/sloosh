//! The Linux approval helper's window: it takes a secret or an approval from a
//! person and answers the process that started it, once.
//!
//! One process serves one request. Closing stdin cancels it.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use nsh_base::{OtpInput, OtpInputApi, OtpInputCompleteEvent, input, otp_input, theme};
use nsh_core::{
    desktop::{SizeToContent, WindowAttributes, WindowLevel, WindowPosition},
    element::{KeyOptions, desktop::window, on_key_with},
    keymap::When,
    prelude::*,
};
use sloosh::native_approval::protocol::{HelperRequest, HelperResponse, MAX_HELPER_MESSAGE_BYTES};
use sloosh::proto::SecretString;

use crate::ui::{Emphasis, action};

const PIN_LENGTH: u32 = 6;
/// Hosts shown before the list scrolls.
const VISIBLE_HOSTS: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Password,
    Pin,
}

/// What the person approves.
#[derive(Debug, Clone, PartialEq)]
pub struct Scope {
    pub hosts: Vec<String>,
    pub requester: String,
}

/// What one request asks a person for.
#[derive(Debug, Clone, PartialEq)]
pub struct Prompt {
    pub title: String,
    pub detail: Option<String>,
    pub scope: Option<Scope>,
    /// The first is shown; a second one can be switched to.
    pub methods: Vec<Method>,
    /// The secret is new, so it is typed twice.
    pub is_new: bool,
    pub submit: &'static str,
    answer: Answer,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Answer {
    Unlocked,
    Entered,
    SshPassword,
}

impl Prompt {
    /// `None` for a request that needs no person or no Linux helper.
    pub fn of(request: HelperRequest<'_>) -> Option<Self> {
        let prompt = |title: &str, methods: &[Method], submit| Self {
            title: title.into(),
            detail: None,
            scope: None,
            methods: methods.into(),
            is_new: false,
            submit,
            answer: Answer::Entered,
        };
        let scope = |hosts: &[String], name: Option<&str>, pid| {
            Some(Scope {
                hosts: hosts.iter().map(|host| visible(host)).collect(),
                requester: match name {
                    Some(name) => format!("{} ({pid})", visible(name)),
                    None => format!("process {pid}"),
                },
            })
        };
        Some(match request {
            HelperRequest::Begin {
                hosts,
                anchor_name,
                anchor_pid,
                ..
            } if !hosts.is_empty() => Self {
                scope: scope(&hosts, anchor_name.as_deref(), anchor_pid),
                answer: Answer::Unlocked,
                ..prompt("Allow host access", &[Method::Password], "Approve")
            },
            HelperRequest::Confirm {
                hosts,
                allow_pin,
                anchor_name,
                anchor_pid,
            } if !hosts.is_empty() => {
                let methods: &[Method] = if allow_pin {
                    &[Method::Pin, Method::Password]
                } else {
                    &[Method::Password]
                };
                Self {
                    scope: scope(&hosts, anchor_name.as_deref(), anchor_pid),
                    ..prompt("Allow host access", methods, "Approve")
                }
            }
            HelperRequest::BeginPinUnlock => prompt("Unlock sloosh", &[Method::Pin], "Unlock"),
            HelperRequest::PromptPin => Self {
                is_new: true,
                detail: Some(format!("{PIN_LENGTH} digits")),
                ..prompt("New PIN", &[Method::Pin], "Turn on")
            },
            HelperRequest::PromptMasterPassword { confirm: true, .. } => Self {
                is_new: true,
                detail: Some("Can\u{2019}t be recovered".into()),
                ..prompt("Master Password", &[Method::Password], "Create vault")
            },
            HelperRequest::PromptMasterPassword { purpose, .. } => Self {
                detail: Some(visible(&purpose)),
                ..prompt("Master Password", &[Method::Password], "Continue")
            },
            HelperRequest::PromptSshPassword { host_label } => Self {
                answer: Answer::SshPassword,
                ..prompt(
                    &format!("Password for {}", visible(&host_label)),
                    &[Method::Password],
                    "Save",
                )
            },
            _ => return None,
        })
    }

    fn respond(&self, method: Method, secret: String) -> HelperResponse {
        let secret = SecretString::new(secret);
        match (method, self.answer) {
            (Method::Pin, _) => HelperResponse::PinEntered { pin: secret },
            (_, Answer::Unlocked) => HelperResponse::Unlocked {
                master_password: secret,
            },
            (_, Answer::Entered) => HelperResponse::MasterPasswordEntered {
                master_password: secret,
            },
            (_, Answer::SshPassword) => HelperResponse::SshPasswordEntered {
                ssh_password: secret,
            },
        }
    }
}

/// Names come from the requester. Spell out characters that could hide or
/// reorder what the person reads.
fn visible(value: &str) -> String {
    value
        .chars()
        .map(|c| match c {
            '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}' => c.escape_unicode().to_string(),
            c if c.is_control() => c.escape_unicode().to_string(),
            c => c.to_string(),
        })
        .collect()
}

static PROMPT: OnceLock<Prompt> = OnceLock::new();
static ANSWERED: AtomicBool = AtomicBool::new(false);

/// Write the only response and end the process.
fn finish(response: &HelperResponse) -> ! {
    if !ANSWERED.swap(true, Ordering::SeqCst) {
        let mut line = serde_json::to_vec(response).unwrap_or_default();
        line.push(b'\n');
        let mut stdout = std::io::stdout().lock();
        let _ = stdout.write_all(&line);
        let _ = stdout.flush();
        // SAFETY: `_exit` takes no pointers and does not return. It skips exit
        // handlers, which would race the display thread still drawing.
        unsafe { libc::_exit(0) }
    }
    // Another thread is answering; it ends the process.
    loop {
        std::thread::park();
    }
}

fn fail(code: &str, message: &str) -> ! {
    finish(&HelperResponse::Error {
        code: code.into(),
        message: message.into(),
    })
}

fn cancel() -> ! {
    fail("cancelled", "native approval was cancelled")
}

/// Only the app or the daemon in the helper's own directory may start it.
fn is_trusted_parent(helper: &Path, parent: &Path) -> bool {
    helper.parent().is_some_and(|directory| {
        ["Sloosh", "slooshd"]
            .iter()
            .any(|name| parent == directory.join(name))
    })
}

fn started_by_sloosh() -> bool {
    // SAFETY: getppid has no arguments and cannot fail.
    let parent = unsafe { libc::getppid() };
    let (Ok(helper), Ok(parent)) = (
        std::env::current_exe(),
        std::fs::read_link(format!("/proc/{parent}/exe")),
    ) else {
        return false;
    };
    is_trusted_parent(&helper, &parent)
}

/// Serve the request on stdin.
pub fn serve() -> ! {
    // Before any secret arrives: no core dump, and no other process of this
    // user can read this one's memory.
    // SAFETY: PR_SET_DUMPABLE takes one integer and no pointers.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        fail("unavailable", "could not protect the helper's memory");
    }
    if !started_by_sloosh() {
        fail(
            "untrusted_parent",
            "the approval helper must be started by sloosh",
        );
    }

    let mut line = String::new();
    let mut stdin = BufReader::new(std::io::stdin());
    let read = (&mut stdin)
        .take(MAX_HELPER_MESSAGE_BYTES as u64 + 1)
        .read_line(&mut line);
    let prompt = match read {
        Ok(1..=MAX_HELPER_MESSAGE_BYTES) => serde_json::from_str(&line).ok().and_then(Prompt::of),
        _ => None,
    };
    let Some(prompt) = prompt else {
        fail("invalid_request", "missing or unsupported helper request");
    };
    if ["WAYLAND_DISPLAY", "DISPLAY"]
        .iter()
        .all(|name| std::env::var_os(name).is_none_or(|value| value.is_empty()))
    {
        fail("unavailable", "no graphical session");
    }

    PROMPT.set(prompt).expect("one request per process");
    std::thread::spawn(move || {
        // sloosh sends nothing more, so the read ends when it closes the pipe
        // or dies. Anything else is a protocol error and cancels too.
        let _ = stdin.read(&mut [0]);
        cancel()
    });
    nsh_platform_linux::run_app(
        nsh_platform_linux::AppSource::Rust(crate::ui::root::<Approval>()),
        nsh_platform_linux::AppOptions {
            title: "sloosh".into(),
            app_id: "io.github.reisuzunami.sloosh.approval".into(),
            ..Default::default()
        },
    );
    cancel()
}

#[component]
pub fn Approval() -> impl IntoElement {
    let mut attributes = WindowAttributes::default();
    attributes.size_to_content = Some(SizeToContent::Height);
    attributes.resizable = Some(false);
    attributes.minimizable = Some(false);
    attributes.maximizable = Some(false);
    attributes.close_on_escape = Some(true);
    attributes.level = Some(WindowLevel::Floating);
    window()
        .id("approval")
        .title("sloosh")
        .default_size(size(px(360.0), px(280.0)))
        .default_position(WindowPosition::Center)
        .attributes(attributes)
        .on_open_change(|change| {
            if !change.open {
                cancel()
            }
        })
        .content(|| {
            let prompt = PROMPT.get().expect("a prompt before its window").clone();
            let answered = prompt.clone();
            prompt_view(prompt, move |method, secret| {
                finish(&answered.respond(method, secret))
            })
        })
}

/// The prompt itself; `on_submit` gets a secret that passed the checks a
/// window can make.
pub fn prompt_view(
    prompt: Prompt,
    on_submit: impl Fn(Method, String) + Clone + 'static,
) -> impl IntoElement {
    let method = signal(prompt.methods[0]);
    let first = signal(String::new());
    let second = signal(String::new());
    let mismatch = signal(false);
    let is_new = prompt.is_new;
    let approves = prompt.scope.is_some();
    // An approval waits for its button, so the last digit alone never grants
    // access; a new PIN waits for its second entry.
    let submits_on_last_digit = !approves && !is_new;

    let ready = move || {
        let filled = |value: &String| match method.get() {
            Method::Password => !value.is_empty(),
            Method::Pin => value.len() == PIN_LENGTH as usize,
        };
        first.with(filled) && (!is_new || second.with(filled))
    };
    let submit = move || {
        if !ready() {
            return;
        }
        if is_new && first.get_untracked() != second.get_untracked() {
            mismatch.set(true);
            return;
        }
        on_submit(method.get_untracked(), first.get_untracked());
    };
    // Return submits from every field. A focused button keeps its own Return,
    // so Return on Cancel still cancels.
    let from_fields = KeyOptions {
        when: When::Always,
        ..Default::default()
    };
    on_key_with("enter", from_fields, {
        let submit = submit.clone();
        move |_| submit()
    });
    let fields = {
        let submit = submit.clone();
        move || {
            let kind = method.get();
            let names: &[&str] = match (kind, is_new) {
                (Method::Password, false) if approves => &["Master Password"],
                (Method::Password, false) => &["Password"],
                (Method::Password, true) => &["Password", "Type it again"],
                (Method::Pin, false) => &["PIN"],
                (Method::Pin, true) => &["PIN", "Type it again"],
            };
            view().w_full().gap(px(12.0)).children(
                names
                    .iter()
                    .zip([first, second])
                    .enumerate()
                    .map(|(index, (name, value))| {
                        let edit = move |text: &str| {
                            mismatch.set(false);
                            value.set(text.to_owned());
                        };
                        match kind {
                            Method::Password => {
                                password_field(name, index == 0, value, edit).into_element()
                            }
                            Method::Pin => {
                                let submit = submit.clone();
                                pin_field(name, index == 0, index > 0, edit, move || {
                                    if submits_on_last_digit {
                                        submit()
                                    }
                                })
                                .into_element()
                            }
                        }
                    })
                    .collect::<Vec<_>>(),
            )
        }
    };

    let can_switch = prompt.methods.len() > 1;
    let switch = move || {
        first.set(String::new());
        method.update(|method| {
            *method = match method {
                Method::Pin => Method::Password,
                Method::Password => Method::Pin,
            }
        });
    };

    view()
        .w_full()
        .bg(move || theme().background)
        .child(
            view()
                .w_full()
                .p(px(16.0))
                .gap(px(12.0))
                .child(
                    text(prompt.title)
                        .w_full()
                        .text_center()
                        .text_size(px(14.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(move || theme().foreground),
                )
                // A mismatch takes the detail's place, so the window keeps its size.
                .children(prompt.detail.map(|detail| {
                    text(move || {
                        if mismatch.get() {
                            "Doesn\u{2019}t match".to_owned()
                        } else {
                            detail.clone()
                        }
                    })
                    .w_full()
                    .text_center()
                    .text_size(px(12.0))
                    .text_color(move || {
                        if mismatch.get() {
                            theme().destructive
                        } else {
                            theme().muted_foreground
                        }
                    })
                }))
                .children(prompt.scope.map(scope_view))
                .child(dynamic(fields)),
        )
        .child(
            view()
                .w_full()
                .flex_row()
                .items_center()
                .gap(px(8.0))
                .px(px(16.0))
                .py(px(12.0))
                .border_t_1()
                .border_color(move || theme().border)
                .children(can_switch.then(|| {
                    action(
                        move || match method.get() {
                            Method::Pin => "Use password",
                            Method::Password => "Use PIN",
                        },
                        Emphasis::Ghost,
                        || false,
                        switch,
                    )
                }))
                .child(view().flex_1())
                .child(action(
                    || "Cancel",
                    Emphasis::Outline,
                    || false,
                    || cancel(),
                ))
                .child(action(
                    move || prompt.submit,
                    Emphasis::Solid,
                    move || !ready(),
                    submit,
                )),
        )
}

fn scope_view(scope: Scope) -> impl IntoElement {
    let label = |label: &'static str| {
        text(label)
            .w(px(48.0))
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(move || theme().muted_foreground)
    };
    let value = |value: String| {
        text(value)
            .w_full()
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(move || theme().foreground)
    };
    let scrolls = scope.hosts.len() > VISIBLE_HOSTS;
    let count = scope.hosts.len();
    let hosts = view()
        .w_full()
        .gap(px(4.0))
        .children(scope.hosts.into_iter().map(value).collect::<Vec<_>>());
    let hosts = if scrolls {
        scroll()
            .w_full()
            .h(px(VISIBLE_HOSTS as f32 * 20.0))
            .child(hosts)
            .into_element()
    } else {
        hosts.into_element()
    };
    let row = || view().w_full().flex_row().gap(px(12.0));
    view()
        .w_full()
        .gap(px(8.0))
        .child(
            row()
                .child(label(if count > 1 { "Hosts" } else { "Host" }))
                .child(view().flex_1().child(hosts)),
        )
        .children(scrolls.then(|| {
            row().child(label("")).child(
                text(format!("{count} hosts"))
                    .text_size(px(12.0))
                    .text_color(move || theme().muted_foreground),
            )
        }))
        .child(
            row()
                .child(label("For"))
                .child(view().flex_1().child(value(scope.requester))),
        )
}

fn password_field(
    name: &'static str,
    focused: bool,
    value: Signal<String>,
    on_change: impl Fn(&str) + 'static,
) -> impl IntoElement {
    input()
        .masked(true)
        .auto_focus(focused)
        .placeholder(name)
        .label(name)
        .value(move || value.get())
        .on_change(on_change)
        .w_full()
        // As high as the PIN cells, so switching keeps the window's size.
        .h(px(36.0))
        .px(px(12.0))
        .rounded(move || Length::from(theme().radius))
        .bg(move || theme().muted)
        .text_size(px(13.0))
        .text_color(move || theme().foreground)
}

fn pin_field(
    name: &'static str,
    focused: bool,
    labelled: bool,
    on_change: impl Fn(&str) + 'static,
    on_complete: impl Fn() + 'static,
) -> impl IntoElement {
    let handle = component_ref::<OtpInput>();
    if focused {
        spawn(async move {
            next_frame().await;
            if let Some(field) = handle.api::<OtpInputApi>() {
                field.focus();
            }
        });
    }
    let field = otp_input()
        .length(PIN_LENGTH)
        .masked(true)
        .accessibility_label(name)
        .group_class("flex-row gap-2")
        .cell_class(
            "h-9 w-8 items-center justify-center rounded-[7px] bg-muted border border-muted \
             focus:border-foreground text-foreground",
        )
        .caret_class("h-4 w-0.5 bg-foreground")
        .component_ref(&handle)
        .on_change(move |value: &SharedString| on_change(value))
        .on_complete(move |_: &OtpInputCompleteEvent| on_complete());
    view()
        .w_full()
        .items_center()
        .gap(px(4.0))
        .children(labelled.then(|| {
            text(name)
                .text_size(px(12.0))
                .text_color(move || theme().muted_foreground)
        }))
        .child(field)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_helpers_own_app_and_daemon_are_trusted() {
        let helper = Path::new("/usr/lib/sloosh/sloosh-approval");
        for trusted in ["/usr/lib/sloosh/Sloosh", "/usr/lib/sloosh/slooshd"] {
            assert!(is_trusted_parent(helper, Path::new(trusted)));
        }
        for other in [
            "/usr/bin/bash",
            "/usr/lib/sloosh/sloosh",
            "/usr/lib/sloosh/sub/slooshd",
            "/home/me/sloosh/slooshd",
            "/usr/lib/sloosh/slooshd (deleted)",
        ] {
            assert!(!is_trusted_parent(helper, Path::new(other)), "{other}");
        }
    }

    #[test]
    fn requester_text_cannot_hide_or_reorder_what_is_approved() {
        let prompt = Prompt::of(HelperRequest::Begin {
            request_id: "R".into(),
            hosts: vec!["safe\u{202e}dorp\n".to_string()].into(),
            anchor_name: Some("a\u{200b}b".into()),
            anchor_pid: 7,
        })
        .expect("prompt");
        let scope = prompt.scope.expect("scope");
        assert_eq!(scope.hosts, ["safe\\u{202e}dorp\\u{a}"]);
        assert_eq!(scope.requester, "a\\u{200b}b (7)");
    }

    #[test]
    fn approvals_without_hosts_and_macos_requests_are_refused() {
        for request in [
            HelperRequest::Confirm {
                hosts: vec![].into(),
                allow_pin: true,
                anchor_name: None,
                anchor_pid: 1,
            },
            HelperRequest::Status,
            HelperRequest::UnlockFromKeychain,
        ] {
            assert!(Prompt::of(request).is_none());
        }
    }
}
