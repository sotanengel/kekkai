//! Helpers shared by the integration tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SAFE: &str = include_str!("../fixtures/safe.yaml");
pub const BROKEN: &str = include_str!("../fixtures/broken.yaml");
pub const MINIMAL: &str = include_str!("../fixtures/minimal.yaml");

/// A fresh directory under the system temp directory, removed on drop.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "kekkai-test-{}-{}-{nanos}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("failed to create a temp dir");
        // Resolve symlinks (macOS /var -> /private/var) so that paths match
        // what a child process reports as its working directory.
        let path = path.canonicalize().expect("failed to resolve the temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes `contents` to `relative`, creating parent directories.
    pub fn write(&self, relative: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("failed to create a directory");
        }
        fs::write(&path, contents).expect("failed to write a file");
        path
    }

    /// Creates the directory `relative` and returns its path.
    pub fn dir(&self, relative: &str) -> PathBuf {
        let path = self.path.join(relative);
        fs::create_dir_all(&path).expect("failed to create a directory");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Restore permissions changed by a test so that removal succeeds.
        #[cfg(unix)]
        restore_permissions(&self.path);
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn restore_permissions(dir: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // Do not follow symlinks. A fixture may point at /etc, and chmod
        // plus recursion would walk the host filesystem.
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
        if meta.is_dir() {
            restore_permissions(&path);
        }
    }
}
