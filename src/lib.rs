//! sloosh: SSH-in-the-loop for coding agents (docs/internals/architecture.md).
//!
//! Split into a library plus thin `sloosh` and `slooshd` binaries so clients
//! and integration tests share the daemon and transport implementation.

pub mod cli;
pub use cli::client;
pub mod daemon;
pub mod daemon_discovery;
pub(crate) mod diagnostics;
pub mod human_host_key;
pub mod local_approval;
pub mod native_approval;
pub mod procs;
pub mod proto;
pub mod system_hosts;
pub mod transport;
pub mod vault_settings;

/// Stop core dumps, which would write decrypted vault data to disk. The
/// daemon and the desktop app call this first. Unlike making them
/// non-dumpable, it leaves the executable path readable, which peer checks and
/// ancestry walks need.
pub fn disable_core_dumps() {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit for the duration of the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        tracing::warn!("could not disable core dumps");
    }
}
