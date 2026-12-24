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
