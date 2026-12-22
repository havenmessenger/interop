//! Records the git commit the hub is built from, for its startup line. A build without `.git`, such as the container
//! image's, is told the commit in `MIMIHUBD_BUILD_COMMIT`; without either the commit is `unknown`.

use std::process::Command;

fn main() {
    let told = std::env::var("MIMIHUBD_BUILD_COMMIT")
        .ok()
        .map(|s| s.trim().chars().take(12).collect::<String>())
        .filter(|s| !s.is_empty());
    let commit = told
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--short=12", "HEAD"])
                .output()
                .ok()
                .filter(|out| out.status.success())
                .and_then(|out| String::from_utf8(out.stdout).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=MIMIHUBD_GIT_COMMIT={commit}");
    println!("cargo:rerun-if-env-changed=MIMIHUBD_BUILD_COMMIT");
    println!("cargo:rerun-if-changed=../.git/HEAD");
    println!("cargo:rerun-if-changed=../.git/refs");
}
