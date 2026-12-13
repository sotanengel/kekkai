//! "Did you mean" suggestions for misspelled keys, values, and names.

/// The candidate closest to `word`, if it is close enough to be a typo.
///
/// Case is ignored. Ties go to the earliest candidate.
#[must_use]
pub fn closest<'c>(word: &str, candidates: &[&'c str]) -> Option<&'c str> {
    let word_lower = word.to_lowercase();
    candidates
        .iter()
        .map(|candidate| {
            (
                edit_distance(&word_lower, &candidate.to_lowercase()),
                *candidate,
            )
        })
        .filter(|(distance, candidate)| {
            *distance <= 2 || *distance <= candidate.chars().count() / 3
        })
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, candidate)| candidate)
}

/// The Levenshtein distance between `a` and `b`, in characters.
fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut current = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let substitution = previous[j] + usize::from(ca != *cb);
            current.push(substitution.min(previous[j + 1] + 1).min(current[j] + 1));
        }
        previous = current;
    }
    previous[b.len()]
}

#[cfg(test)]
mod tests {
    use super::{closest, edit_distance};

    #[test]
    fn distance_counts_single_character_edits() {
        assert_eq!(edit_distance("", ""), 0);
        assert_eq!(edit_distance("abc", "abc"), 0);
        assert_eq!(edit_distance("abc", "abd"), 1);
        assert_eq!(edit_distance("abc", "ab"), 1);
        assert_eq!(edit_distance("kitten", "sitting"), 3);
        assert_eq!(edit_distance("日本", "日本語"), 1);
    }

    #[test]
    fn closest_suggests_only_near_candidates() {
        let candidates = ["anthropic-api-key", "slack-bot-token"];
        assert_eq!(
            closest("anthropic-key", &candidates),
            Some("anthropic-api-key")
        );
        assert_eq!(
            closest("slack-bot-tokn", &candidates),
            Some("slack-bot-token")
        );
        assert_eq!(closest("github-pat", &candidates), None);
        assert_eq!(closest("x", &[]), None);
    }
}
