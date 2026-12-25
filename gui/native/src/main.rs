//! The sloosh desktop app.

#[cfg(target_os = "linux")]
use nsh_platform_linux as platform;
#[cfg(target_os = "macos")]
use nsh_platform_macos as platform;

fn main() -> impl std::process::Termination {
    sloosh::disable_core_dumps();
    platform::run_app(
        platform::AppSource::Rust(sloosh_native::ui::root::<sloosh_native::app::App>()),
        platform::AppOptions {
            title: "sloosh".into(),
            #[cfg(target_os = "linux")]
            app_id: "io.github.reisuzunami.sloosh".into(),
            ..Default::default()
        },
    )
}
