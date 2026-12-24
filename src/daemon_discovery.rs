//! Which `slooshd` every client on this computer uses.
//!
//! The CLI and the desktop app share one socket and each refuses a daemon that
//! runs from any executable but the selected one, so both must select alike:
//!
//! 1. An installed app's daemon always wins, whichever copy is asking.
//! 2. Otherwise a client uses the daemon it shipped with.
//!
//! Debug builds skip the first step and keep using their build tree.

use anyhow::Context;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
const INSTALLED_DAEMON: &str = "/Applications/Sloosh.app/Contents/Helpers/slooshd";
#[cfg(not(target_os = "macos"))]
const INSTALLED_DAEMON: &str = "/usr/lib/io.github.reisuzunami.sloosh/slooshd";

/// Resolve the daemon executable used for both spawning and peer-identity
/// verification. Never searches `PATH`.
pub fn daemon_executable() -> anyhow::Result<PathBuf> {
    let current =
        std::env::current_exe().context("failed to resolve the current sloosh executable path")?;
    let installed = (!cfg!(debug_assertions)).then_some(Path::new(INSTALLED_DAEMON));
    select_daemon_executable(&current, installed)
}

fn select_daemon_executable(
    current_executable: &Path,
    installed: Option<&Path>,
) -> anyhow::Result<PathBuf> {
    if let Some(path) = installed {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                return validate_installed_daemon(path).with_context(|| {
                    format!("refusing the installed app daemon at {}", path.display())
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to inspect app daemon at {}", path.display())
                });
            }
        }
    }

    let directory = current_executable.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "could not locate slooshd beside {}",
            current_executable.display()
        )
    })?;
    // A macOS app keeps its executable in Contents/MacOS and its private
    // daemon in Contents/Helpers. Every other package keeps them together.
    if let Some(contents) = directory.parent()
        && directory.ends_with("Contents/MacOS")
    {
        return validate_installed_daemon(&contents.join("Helpers/slooshd"));
    }
    let sibling = directory.join("slooshd");
    if is_executable_file(&sibling) {
        return Ok(sibling);
    }

    anyhow::bail!(
        "could not locate an executable slooshd (expected {}). Install the complete sloosh \
         package, or run `cargo build --bins` for a source checkout",
        sibling.display()
    )
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

/// Validate a daemon inside an installed app and return its canonical path.
///
/// Validation covers every component from the app's own root down to the
/// executable: `*.app` for a macOS bundle, because `/Applications` is normally
/// group-writable, and the private package directory elsewhere. Root and the
/// current user are both accepted as owners.
fn validate_installed_daemon(path: &Path) -> anyhow::Result<PathBuf> {
    let in_bundle = path.ends_with("Contents/Helpers/slooshd");
    let root = path
        .ancestors()
        .nth(if in_bundle { 3 } else { 1 })
        .filter(|root| !in_bundle || root.extension() == Some(std::ffi::OsStr::new("app")))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "expected a daemon at <app>/Contents/Helpers/slooshd, got {}",
                path.display()
            )
        })?;

    // SAFETY: geteuid has no arguments and only reads process credentials.
    let effective_uid = unsafe { libc::geteuid() };
    let mut components: Vec<&Path> = path
        .ancestors()
        .take_while(|component| component.starts_with(root))
        .collect();
    components.reverse();
    for component in components {
        let metadata = std::fs::symlink_metadata(component)
            .with_context(|| format!("failed to inspect {}", component.display()))?;
        if metadata.file_type().is_symlink() {
            anyhow::bail!("app component {} is a symbolic link", component.display());
        }
        if component == path {
            if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
                anyhow::bail!(
                    "app daemon {} is not a regular executable file",
                    component.display()
                );
            }
        } else if !metadata.is_dir() {
            anyhow::bail!("app component {} is not a directory", component.display());
        }
        if metadata.uid() != 0 && metadata.uid() != effective_uid {
            anyhow::bail!(
                "app component {} is owned by unexpected uid {}",
                component.display(),
                metadata.uid()
            );
        }
        if metadata.permissions().mode() & 0o022 != 0 {
            anyhow::bail!(
                "app component {} is group- or other-writable",
                component.display()
            );
        }
    }

    let canonical_root = std::fs::canonicalize(root)
        .with_context(|| format!("failed to canonicalize {}", root.display()))?;
    let canonical_daemon = std::fs::canonicalize(path)
        .with_context(|| format!("failed to canonicalize {}", path.display()))?;
    if !canonical_daemon.starts_with(&canonical_root) {
        anyhow::bail!(
            "app daemon {} resolves outside {}",
            path.display(),
            root.display()
        );
    }
    Ok(canonical_daemon)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_root(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "sloosh-discovery-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    /// Create an executable whose parent directories, below `root`, are 0755.
    fn write_executable(root: &Path, relative: &str) -> PathBuf {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
        std::fs::write(&path, b"test").expect("write executable");
        for component in path.ancestors().take_while(|component| *component != root) {
            std::fs::set_permissions(component, std::fs::Permissions::from_mode(0o755))
                .expect("secure component");
        }
        path
    }

    #[test]
    fn every_copy_selects_the_installed_daemon_then_its_own() {
        let root = temp_root("select");
        let cli = write_executable(&root, "bin/sloosh");
        let cli_daemon = write_executable(&root, "bin/slooshd");
        let app = write_executable(&root, "Downloads/Sloosh.app/Contents/MacOS/Sloosh");
        let app_daemon = write_executable(&root, "Downloads/Sloosh.app/Contents/Helpers/slooshd");

        for installed in [
            "Applications/Sloosh.app/Contents/Helpers/slooshd",
            "usr/lib/io.github.reisuzunami.sloosh/slooshd",
        ] {
            let installed = write_executable(&root, installed);
            let canonical = std::fs::canonicalize(&installed).expect("canonical installed");
            for client in [&cli, &app] {
                assert_eq!(
                    select_daemon_executable(client, Some(&installed)).expect("installed"),
                    canonical
                );
            }

            std::fs::remove_file(&installed).expect("uninstall");
            assert_eq!(
                select_daemon_executable(&cli, Some(&installed)).expect("sibling"),
                cli_daemon
            );
            assert_eq!(
                select_daemon_executable(&app, Some(&installed)).expect("bundled"),
                std::fs::canonicalize(&app_daemon).expect("canonical bundled")
            );

            // An installed daemon that cannot be trusted is an error, never a
            // reason to fall back to another copy.
            std::os::unix::fs::symlink(&cli_daemon, &installed).expect("symlink daemon");
            let error = select_daemon_executable(&cli, Some(&installed))
                .expect_err("symlinked installed daemon");
            assert!(error.to_string().contains("refusing"), "{error:#}");
        }

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn missing_or_non_executable_sibling_is_rejected() {
        let root = temp_root("sibling");
        let cli = write_executable(&root, "bin/sloosh");
        let sibling = write_executable(&root, "bin/slooshd");
        std::fs::set_permissions(&sibling, std::fs::Permissions::from_mode(0o644))
            .expect("make daemon non-executable");

        let error = select_daemon_executable(&cli, None).expect_err("non-executable daemon");
        assert!(error.to_string().contains("slooshd"), "{error:#}");
        assert!(
            error.to_string().contains("cargo build --bins"),
            "{error:#}"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn symlinked_or_writable_components_are_rejected() {
        for (layout, directory) in [
            ("Sloosh.app/Contents/Helpers/slooshd", "Sloosh.app/Contents"),
            ("io.example/slooshd", "io.example"),
        ] {
            let root = temp_root("components");
            let daemon = write_executable(&root, layout);
            validate_installed_daemon(&daemon).expect("secure installed daemon");

            for writable in [daemon.as_path(), daemon.parent().expect("parent")] {
                std::fs::set_permissions(writable, std::fs::Permissions::from_mode(0o775))
                    .expect("make component group-writable");
                let error = validate_installed_daemon(&daemon).expect_err("writable component");
                assert!(error.to_string().contains("group- or other-writable"));
                std::fs::set_permissions(writable, std::fs::Permissions::from_mode(0o755))
                    .expect("restore component");
            }

            let real = root.join("real");
            std::fs::rename(root.join(directory), &real).expect("move directory");
            std::os::unix::fs::symlink(&real, root.join(directory)).expect("symlink directory");
            let error = validate_installed_daemon(&daemon).expect_err("symlinked component");
            assert!(error.to_string().contains("symbolic link"), "{error:#}");

            let _ = std::fs::remove_dir_all(root);
        }
    }
}
