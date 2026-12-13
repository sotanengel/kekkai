//! Capability pattern matching for boundary allow/deny lists.
//!
//! Patterns use `*` as a wildcard that matches any sequence of characters
//! (including `:`). Matching is exact against the whole capability string.

/// Whether `capability` matches `pattern`.
#[must_use]
pub fn matches(pattern: &str, capability: &str) -> bool {
    glob_match(pattern.as_bytes(), capability.as_bytes())
}

fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let mut pi = 0;
    let mut ti = 0;
    let mut star_p = None;
    let mut star_t = 0;
    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == b'*' || pattern[pi] == text[ti]) {
            if pattern[pi] == b'*' {
                star_p = Some(pi);
                star_t = ti;
                pi += 1;
            } else {
                pi += 1;
                ti += 1;
            }
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn exact_match() {
        assert!(matches("egress:slack.com:443", "egress:slack.com:443"));
        assert!(!matches("egress:slack.com:443", "egress:slack.com:80"));
    }

    #[test]
    fn star_matches_segments() {
        assert!(matches("tool:*:read", "tool:doc-search:read"));
        assert!(!matches("tool:*:read", "tool:doc-search:write"));
        assert!(matches("egress:*:*", "egress:evil.example:443"));
        assert!(matches(
            "credential:*:slack:chat:write:*",
            "credential:slack-bot-token:slack:chat:write:draft-only"
        ));
    }

    #[test]
    fn star_alone_matches_everything() {
        assert!(matches("*", "tool:a:read"));
        assert!(matches("approval-bypass:*", "approval-bypass:slack-send"));
    }
}
