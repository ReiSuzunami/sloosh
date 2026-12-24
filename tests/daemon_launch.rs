//! The daemon must not stay a child of a long-lived client. A desktop app that
//! starts it and later asks for a lease would otherwise be an ancestor of the
//! approval helper. One test only: it changes this process's environment.

use std::path::{Path, PathBuf};

use sloosh::client::DaemonClient;
use sloosh::procs::{ProcessTree, ancestry_chain};
use sloosh::proto::{Request, Response};

#[test]
fn daemon_started_by_a_running_client_is_not_its_descendant() {
    use std::os::unix::fs::PermissionsExt;

    let root = PathBuf::from("/tmp").join(format!("sld-launch-{}", std::process::id()));
    std::fs::create_dir(&root).expect("create isolated daemon home");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
        .expect("secure isolated daemon home");
    // SAFETY: this is the only test in the binary and no runtime or other
    // thread that reads the environment has started yet.
    unsafe { std::env::set_var("SLOOSH_HOME", &root) };

    tokio::runtime::Runtime::new()
        .expect("start runtime")
        .block_on(async {
            let missing =
                DaemonClient::new(root.join("none.sock"), Path::new("/no/slooshd").into());
            let error = missing.status().await.expect_err("missing daemon");
            assert!(error.to_string().contains("failed to spawn"), "{error:#}");

            let daemon = PathBuf::from(env!("CARGO_BIN_EXE_slooshd"));
            let client = DaemonClient::new(root.join("s.sock"), daemon);
            let pid = client.status().await.expect("start daemon").pid;
            let chain: Vec<u32> = ancestry_chain::<ProcessTree>(pid)
                .iter()
                .map(|process| process.pid)
                .collect();
            let stopped = client.request(&Request::Shutdown).await.expect("shutdown");

            assert_eq!(chain.first(), Some(&pid), "daemon ancestry was readable");
            assert!(!chain.contains(&std::process::id()), "{chain:?}");
            assert_eq!(stopped, Response::Ok);
        });
    let _ = std::fs::remove_dir_all(root);
}
