//! Waiver application (§6.4) and expired-waiver errors (HARNESS-E014).

use crate::diagnostic::{Diagnostic, RuleId};
use crate::manifest::model::{Draft, Manifest};
use crate::manifest::path::FieldPath;
use crate::manifest::values::Date;

/// Rules that must never be waived (§6.4).
pub const NON_WAIVABLE: &[RuleId] = &[
    RuleId::IrreversibleWithoutApproval, // E002
    RuleId::CredentialValueInManifest,   // E010
    RuleId::BoundaryExceeded,            // E013
    RuleId::ModelCredentialOnTool,       // E015
];

/// A finding that a waiver suppressed, still shown in plan output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaivedFinding {
    /// The finding that was waived.
    pub diagnostic: Diagnostic,
    /// Index of the waiver that matched.
    pub waiver_index: usize,
}

/// Result of applying waivers to raw findings.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WaiverOutcome {
    /// Findings that remain after waivers.
    pub active: Vec<Diagnostic>,
    /// Findings suppressed by a valid waiver (must still be displayed).
    pub waived: Vec<WaivedFinding>,
    /// Errors about the waivers themselves (expired, or on a non-waivable rule).
    pub waiver_errors: Vec<Diagnostic>,
}

/// Applies waivers dated relative to `today`.
#[must_use]
pub fn apply(manifest: &Manifest<Draft>, findings: Vec<Diagnostic>, today: Date) -> WaiverOutcome {
    let mut outcome = WaiverOutcome::default();

    for (i, waiver) in manifest.waivers.iter().enumerate() {
        if NON_WAIVABLE.contains(&waiver.rule) {
            outcome.waiver_errors.push(Diagnostic::new(
                waiver.rule,
                FieldPath::root().field("waivers").index(i).field("rule"),
                format!(
                    "{} は waiver できません。宣言を直すか、boundary 自体を変更してください。",
                    waiver.rule
                ),
                "この waiver を削除し、宣言側で問題を解消してください。",
            ));
            continue;
        }
        if waiver.expires < today {
            outcome.waiver_errors.push(Diagnostic::new(
                RuleId::ExpiredWaiver,
                FieldPath::root().field("waivers").index(i).field("expires"),
                format!(
                    "waiver（{} の {}）の期限 {} が切れています（今日は {today}）。",
                    waiver.rule, waiver.path, waiver.expires
                ),
                "期限を更新するか、宣言を直して waiver を削除してください。",
            ));
        }
    }

    for finding in findings {
        if NON_WAIVABLE.contains(&finding.rule) {
            outcome.active.push(finding);
            continue;
        }
        let matched = manifest.waivers.iter().enumerate().find(|(i, w)| {
            !NON_WAIVABLE.contains(&w.rule)
                && w.expires >= today
                && w.rule == finding.rule
                && paths_match(&w.path, &finding.path)
                && !outcome
                    .waiver_errors
                    .iter()
                    .any(|e| e.path == FieldPath::root().field("waivers").index(*i).field("rule"))
        });
        if let Some((index, _)) = matched {
            outcome.waived.push(WaivedFinding {
                diagnostic: finding,
                waiver_index: index,
            });
        } else {
            outcome.active.push(finding);
        }
    }

    outcome
}

fn paths_match(waiver_path: &FieldPath, finding_path: &FieldPath) -> bool {
    // Exact match, or the finding is under the waived path.
    let w = waiver_path.to_string();
    let f = finding_path.to_string();
    f == w || f.starts_with(&(w.clone() + ".")) || f.starts_with(&(w + "["))
}

#[cfg(test)]
mod tests {
    use super::{NON_WAIVABLE, apply};
    use crate::diagnostic::{Diagnostic, RuleId};
    use crate::manifest::parse_manifest;
    use crate::manifest::path::FieldPath;
    use crate::manifest::values::Date;

    const MINIMAL: &str = include_str!("../../tests/fixtures/minimal.yaml");

    #[test]
    fn e002_and_e010_cannot_be_waived() {
        assert!(NON_WAIVABLE.contains(&RuleId::IrreversibleWithoutApproval));
        assert!(NON_WAIVABLE.contains(&RuleId::CredentialValueInManifest));
        assert!(NON_WAIVABLE.contains(&RuleId::BoundaryExceeded));
    }

    #[test]
    fn expired_waiver_is_an_error() {
        let text = MINIMAL.to_owned()
            + "
waivers:
  - rule: HARNESS-E005
    path: runtime.network.egress[0]
    reason: temporary
    expires: 2020-01-01
    approved_by: platform
";
        let parsed = parse_manifest(&text).unwrap();
        let today = Date::parse("2026-12-13").unwrap();
        let finding = Diagnostic::new(
            RuleId::EgressWildcard,
            FieldPath::root()
                .field("runtime")
                .field("network")
                .field("egress")
                .index(0)
                .field("host"),
            "wild",
            "fix",
        );
        let out = apply(&parsed.manifest, vec![finding], today);
        assert!(
            out.waiver_errors
                .iter()
                .any(|d| d.rule == RuleId::ExpiredWaiver)
        );
        assert_eq!(out.active.len(), 1);
        assert!(out.waived.is_empty());
    }

    #[test]
    fn valid_waiver_suppresses_matching_finding() {
        let text = r#"
apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: waiver-ok
model:
  provider: local
  name: m
runtime:
  backend: docker
  image: ghcr.io/example/agent-runtime:1.4.0
  resources:
    timeout: 30m
  network:
    egress:
      - host: "*.example.com"
        purpose: model-api
limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
waivers:
  - rule: HARNESS-E005
    path: runtime.network.egress[0]
    reason: temporary proxy
    expires: 2099-01-01
    approved_by: platform
"#;
        let parsed = parse_manifest(text).unwrap();
        let today = Date::parse("2026-12-13").unwrap();
        let finding = Diagnostic::new(
            RuleId::EgressWildcard,
            FieldPath::root()
                .field("runtime")
                .field("network")
                .field("egress")
                .index(0)
                .field("host"),
            "wild",
            "fix",
        );
        let out = apply(&parsed.manifest, vec![finding], today);
        assert!(out.active.is_empty(), "{:?}", out.active);
        assert_eq!(out.waived.len(), 1);
        assert!(out.waiver_errors.is_empty(), "{:?}", out.waiver_errors);
    }
}
