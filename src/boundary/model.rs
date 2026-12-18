//! Typed `AgentBoundary` (§3.2.7).

use crate::manifest::model::Inject;
use crate::manifest::values::{Duration, Usd};

/// An organisation / team upper bound on agent capabilities.
#[derive(Debug, Clone, PartialEq)]
pub struct Boundary {
    /// Display name.
    pub name: String,
    /// Owner identifier such as `team:platform`.
    pub owner: String,
    /// Patterns that are permitted (forbid-wins with deny).
    pub allow: Vec<String>,
    /// Patterns that are forbidden; take priority over allow.
    pub deny: Vec<String>,
    /// Combination conditions that capability strings alone cannot express.
    pub conditions: Conditions,
    /// Numeric ceilings for the candidate's limits.
    pub limits: BoundaryLimits,
    /// Allowed `observability.traces.format` values. Empty means unrestricted.
    pub traces_allow_formats: Vec<String>,
    /// Highest allowed `context.memory.persistence` (`none`, `session`, or `persistent`).
    pub max_persistence: Option<String>,
}

/// Conditions that constrain combinations of capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conditions {
    /// Irreversible tools must require approval.
    pub irreversible_requires_approval: bool,
    /// Untrusted reader + external sender requires approval on the sender.
    pub untrusted_reader_with_external_sender_requires_approval: bool,
    /// Allowed credential inject methods; empty means unrestricted.
    pub credential_inject: Vec<Inject>,
}

impl Default for Conditions {
    fn default() -> Self {
        Self {
            irreversible_requires_approval: true,
            untrusted_reader_with_external_sender_requires_approval: true,
            credential_inject: vec![Inject::EgressProxy],
        }
    }
}

/// Upper bounds that the candidate's `limits` must not exceed.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BoundaryLimits {
    /// Max `limits.cost.per_task_usd`.
    pub per_task_usd_max: Option<Usd>,
    /// Max `limits.cost.per_day_usd`.
    pub per_day_usd_max: Option<Usd>,
    /// Max `limits.time.per_task`.
    pub per_task_max: Option<Duration>,
    /// Max `limits.tool_calls.per_task`.
    pub tool_calls_per_task_max: Option<u32>,
}

/// One counterexample showing why the candidate exceeds the boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counterexample {
    /// Short label for the violation kind.
    pub kind: String,
    /// Concrete capability or condition that is out of bounds.
    pub detail: String,
    /// Manifest field path when known.
    pub path: String,
    /// How to fix it.
    pub fix: String,
}
