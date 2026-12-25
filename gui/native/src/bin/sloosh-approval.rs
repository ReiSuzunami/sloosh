//! The native approval helper. macOS packages ship the signed Swift helper
//! instead (`packaging/macos/native-approval.swift`).

fn main() {
    #[cfg(target_os = "linux")]
    sloosh_native::approval::serve();
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("error: this helper is for Linux");
        std::process::exit(1);
    }
}
