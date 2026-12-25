//! The Native Shell desktop app and, on Linux, its approval helper.

pub mod app;
#[cfg(target_os = "linux")]
pub mod approval;
pub mod ui;
