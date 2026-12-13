//! Finding the manifest when `--file` is not given.

use std::path::{Path, PathBuf};

/// Looks for the manifest in `start` and then in each parent directory, and
/// returns the first one found.
///
/// `is_file` decides whether a candidate path is a regular file; passing it
/// in keeps the search free of file system access.
#[must_use]
pub fn find_manifest(start: &Path, is_file: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let _ = (start, is_file);
    None
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};

    use super::find_manifest;

    fn files(paths: &[&str]) -> impl Fn(&Path) -> bool {
        let set: HashSet<PathBuf> = paths.iter().map(PathBuf::from).collect();
        move |path| set.contains(path)
    }

    #[test]
    fn the_start_directory_is_searched_first() {
        let found = find_manifest(
            Path::new("/work/agent"),
            files(&["/work/agent/harness.yaml", "/work/harness.yaml"]),
        );
        assert_eq!(found, Some(PathBuf::from("/work/agent/harness.yaml")));
    }

    #[test]
    fn the_nearest_parent_wins() {
        let found = find_manifest(
            Path::new("/work/agent/src/deep"),
            files(&["/work/agent/harness.yaml", "/harness.yaml"]),
        );
        assert_eq!(found, Some(PathBuf::from("/work/agent/harness.yaml")));
    }

    #[test]
    fn the_root_directory_is_searched_last() {
        let found = find_manifest(Path::new("/work/agent"), files(&["/harness.yaml"]));
        assert_eq!(found, Some(PathBuf::from("/harness.yaml")));
    }

    #[test]
    fn nothing_up_to_the_root_is_not_found() {
        let found = find_manifest(
            Path::new("/work/agent"),
            files(&["/work/other/harness.yaml"]),
        );
        assert_eq!(found, None);
    }

    #[test]
    fn a_candidate_that_is_not_a_file_is_skipped() {
        // `/work/agent/harness.yaml` exists as a directory, so it is not in the set.
        let found = find_manifest(Path::new("/work/agent"), files(&["/work/harness.yaml"]));
        assert_eq!(found, Some(PathBuf::from("/work/harness.yaml")));
    }
}
