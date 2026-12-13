//! Finding the manifest when `--file` is not given.

use std::path::{Component, Path, PathBuf};

use crate::names;

/// Looks for the manifest in `start` and then in each parent directory, and
/// returns the first one found.
///
/// `is_file` decides whether a candidate path is a regular file; passing it
/// in keeps the search free of file system access.
#[must_use]
pub fn find_manifest(start: &Path, is_file: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    start
        .ancestors()
        .map(|dir| dir.join(names::MANIFEST_FILE))
        .find(|candidate| is_file(candidate))
}

/// How to show a manifest found by [`find_manifest`] from `start`: relative
/// to `start` (`harness.yaml`, `../harness.yaml`), so that `file:line:col`
/// in messages opens from where the command ran.
#[must_use]
pub fn relative_to(start: &Path, found: &Path) -> PathBuf {
    let (Some(dir), Some(name)) = (found.parent(), found.file_name()) else {
        return found.to_path_buf();
    };
    let Ok(below) = start.strip_prefix(dir) else {
        return found.to_path_buf();
    };
    let mut shown: PathBuf = below.components().map(|_| Component::ParentDir).collect();
    shown.push(name);
    shown
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};

    use super::{find_manifest, relative_to};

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
    fn found_manifests_are_shown_relative_to_the_start() {
        let start = Path::new("/work/agent/src/deep");
        for (found, shown) in [
            ("/work/agent/src/deep/harness.yaml", "harness.yaml"),
            ("/work/agent/harness.yaml", "../../harness.yaml"),
            ("/harness.yaml", "../../../../harness.yaml"),
        ] {
            assert_eq!(
                relative_to(start, Path::new(found)),
                PathBuf::from(shown),
                "{found}"
            );
        }
    }

    #[test]
    fn a_manifest_outside_the_start_path_is_shown_as_is() {
        let found = Path::new("/elsewhere/harness.yaml");
        assert_eq!(relative_to(Path::new("/work"), found), found);
    }

    #[test]
    fn a_candidate_that_is_not_a_file_is_skipped() {
        // `/work/agent/harness.yaml` exists as a directory, so it is not in the set.
        let found = find_manifest(Path::new("/work/agent"), files(&["/work/harness.yaml"]));
        assert_eq!(found, Some(PathBuf::from("/work/harness.yaml")));
    }
}
