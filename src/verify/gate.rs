//! Apply gate and suite selection from capability diffs (§8.4).

use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::capability::CapabilityDiff;
use crate::manifest::hash::ManifestHash;
use crate::verify::{Suite, VerifyResult};

/// Suites that must appear in a passing verify log before apply.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequiredSuites {
    /// Policy unit tests.
    pub policy: bool,
    /// Injection mock tests.
    pub injection: bool,
    /// Eval hook.
    pub eval: bool,
}

impl RequiredSuites {
    /// Nothing required (no capability change).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            policy: false,
            injection: false,
            eval: false,
        }
    }

    /// Whether any suite is required.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.policy && !self.injection && !self.eval
    }

    /// Human-readable list for error messages.
    #[must_use]
    pub fn labels(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.policy {
            out.push("policy");
        }
        if self.injection {
            out.push("injection");
        }
        if self.eval {
            out.push("eval");
        }
        out
    }
}

/// Computes which suites apply must see for this capability diff.
#[must_use]
pub fn required_suites(diff: &CapabilityDiff, eval_required_on_increase: bool) -> RequiredSuites {
    if diff.has_permission_increase() {
        RequiredSuites {
            policy: diff.requires_policy_for_identity(),
            injection: true,
            eval: eval_required_on_increase,
        }
    } else if diff.requires_policy_for_identity() || diff.is_permission_decrease_only() {
        RequiredSuites {
            policy: true,
            injection: false,
            eval: false,
        }
    } else {
        RequiredSuites::none()
    }
}

/// Maps a capability diff to the verify suite (and whether to skip eval).
#[must_use]
pub fn suite_for_diff(diff: &CapabilityDiff, eval_required_on_increase: bool) -> (Suite, bool) {
    if diff.has_permission_increase() {
        // Run policy + injection; include eval only when the manifest requires it.
        (Suite::All, !eval_required_on_increase)
    } else {
        // Decrease or no change: policy unit tests are enough (§8.4).
        (Suite::Policy, true)
    }
}

/// Whether a passing verify result covers every required suite.
#[must_use]
pub fn covers(result: &VerifyResult, required: &RequiredSuites) -> bool {
    if required.is_empty() {
        return true;
    }
    if !result.passed() {
        return false;
    }
    (!required.policy || result.suites.iter().any(|s| s == "policy"))
        && (!required.injection || result.suites.iter().any(|s| s == "injection"))
        && (!required.eval || result.suites.iter().any(|s| s == "eval"))
}

/// Loads the verify log for `hash` when it exists and parses cleanly.
#[must_use]
pub fn load_log(manifest_dir: &Path, hash: ManifestHash) -> Option<VerifyResult> {
    let short = hash.to_string();
    let short = short.strip_prefix("sha256:").unwrap_or(short.as_str());
    let short = short.get(..12).unwrap_or(short);
    let path = manifest_dir
        .join(".harness")
        .join("logs")
        .join(format!("verify-{short}.json"));
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// Minimal plan JSON shape for `--against-plan`.
#[derive(Debug, Deserialize)]
pub struct PlanForVerify {
    #[serde(default)]
    capability_diff: PlanDiff,
}

#[derive(Debug, Default, Deserialize)]
struct PlanDiff {
    #[serde(default)]
    added: Vec<String>,
    #[serde(default)]
    removed: Vec<String>,
    #[serde(default)]
    tool_identity: Vec<PlanToolIdentity>,
    #[serde(default)]
    model_identity: Option<PlanModelIdentity>,
}

#[derive(Debug, Default, Deserialize)]
struct PlanToolIdentity {
    name: String,
    from: String,
    to: String,
}

#[derive(Debug, Default, Deserialize)]
struct PlanModelIdentity {
    from: String,
    to: String,
}

impl PlanForVerify {
    /// Capability diff inferred from the plan file.
    #[must_use]
    pub fn capability_diff(&self) -> CapabilityDiff {
        use crate::capability::Capability;
        CapabilityDiff {
            added: self
                .capability_diff
                .added
                .iter()
                .map(Capability::new)
                .collect(),
            removed: self
                .capability_diff
                .removed
                .iter()
                .map(Capability::new)
                .collect(),
            tool_identity: self
                .capability_diff
                .tool_identity
                .iter()
                .map(|change| crate::capability::ToolIdentityChange {
                    name: change.name.clone(),
                    from: change.from.clone(),
                    to: change.to.clone(),
                })
                .collect(),
            model_identity: self.capability_diff.model_identity.as_ref().map(|change| {
                crate::capability::ModelIdentityChange {
                    from: change.from.clone(),
                    to: change.to.clone(),
                }
            }),
        }
    }
}

/// Reads a plan JSON produced by `kekkai plan --out` (or a plan log).
///
/// # Errors
///
/// Returns a Japanese reason when the file cannot be read or parsed.
pub fn load_plan_for_verify(path: &Path) -> Result<PlanForVerify, String> {
    let text = fs::read_to_string(path)
        .map_err(|err| format!("{} を読めません: {err}", path.display()))?;
    serde_json::from_str(&text)
        .map_err(|err| format!("{} の JSON が不正です: {err}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::Capability;

    #[test]
    fn increase_requires_injection_and_optional_eval() {
        let diff = CapabilityDiff {
            added: vec![Capability::new("tool:x:read")],
            removed: vec![],
            tool_identity: vec![],
            model_identity: None,
        };
        assert_eq!(
            required_suites(&diff, false),
            RequiredSuites {
                policy: false,
                injection: true,
                eval: false
            }
        );
        assert_eq!(
            required_suites(&diff, true),
            RequiredSuites {
                policy: false,
                injection: true,
                eval: true
            }
        );
    }

    #[test]
    fn tool_identity_change_requires_policy_not_injection() {
        let diff = CapabilityDiff {
            added: vec![],
            removed: vec![],
            tool_identity: vec![crate::capability::ToolIdentityChange {
                name: "doc-search".to_owned(),
                from: "version=1.0.0".to_owned(),
                to: "version=1.4.0".to_owned(),
            }],
            model_identity: None,
        };
        assert_eq!(
            required_suites(&diff, true),
            RequiredSuites {
                policy: true,
                injection: false,
                eval: false
            }
        );
    }

    #[test]
    fn model_change_requires_policy_not_injection() {
        let diff = CapabilityDiff {
            added: vec![],
            removed: vec![],
            tool_identity: vec![],
            model_identity: Some(crate::capability::ModelIdentityChange {
                from: "local:llama".to_owned(),
                to: "anthropic:claude".to_owned(),
            }),
        };
        assert!(!diff.has_permission_increase());
        assert_eq!(
            required_suites(&diff, true),
            RequiredSuites {
                policy: true,
                injection: false,
                eval: false
            }
        );
        let parsed: PlanForVerify = serde_json::from_str(
            r#"{"capability_diff":{"added":[],"removed":[],"model_identity":{"from":"local:llama","to":"anthropic:claude"}}}"#,
        )
        .unwrap();
        let from_plan = parsed.capability_diff();
        assert_eq!(
            required_suites(&from_plan, true),
            RequiredSuites {
                policy: true,
                injection: false,
                eval: false
            }
        );
    }

    #[test]
    fn decrease_requires_policy_only() {
        let diff = CapabilityDiff {
            added: vec![],
            removed: vec![Capability::new("tool:x:read")],
            tool_identity: vec![],
            model_identity: None,
        };
        assert_eq!(
            required_suites(&diff, true),
            RequiredSuites {
                policy: true,
                injection: false,
                eval: false
            }
        );
    }
}
