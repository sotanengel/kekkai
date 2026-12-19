//! Deterministic approval records.
//!
//! kekkai does not run a workflow. A runtime that enforces `policy.json`
//! uses this state machine. The default is not executable. Argument values
//! are not stored; the record keeps the SHA-256 of a canonical JSON effect.

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

/// One concrete effect. Approval is bound to this, not to a tool name alone.
#[derive(Debug, Clone, PartialEq)]
pub struct Effect {
    /// Tool name.
    pub tool: String,
    /// Destination, such as `host:port`. Empty when the effect has none.
    pub destination: String,
    /// Arguments. Object key order does not matter; array order does.
    pub args: Value,
}

/// Lower-case hex SHA-256 of the canonical effect JSON.
#[must_use]
pub fn effect_hash(effect: &Effect) -> String {
    let value = serde_json::json!({
        "args": effect.args,
        "destination": effect.destination,
        "tool": effect.tool,
    });
    sha256_hex(canonical_json(&value).as_bytes())
}

/// Canonical JSON: object keys sorted recursively, array order kept.
#[must_use]
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(&mut out, value);
    out
}

/// Lower-case hex SHA-256.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{byte:02x}"));
    }
    hex
}

fn write_canonical(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => push_json_string(out, text),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => write_object(out, map),
    }
}

fn write_object(out: &mut String, map: &Map<String, Value>) {
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    keys.sort_unstable();
    out.push('{');
    for (index, key) in keys.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        push_json_string(out, key);
        out.push(':');
        write_canonical(out, &map[*key]);
    }
    out.push('}');
}

fn push_json_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if other.is_control() => {
                let code = u32::from(other);
                let _ = std::fmt::Write::write_fmt(out, format_args!("\\u{code:04x}"));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// How an approval was decided. Pending is not a grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Nobody has decided. Not executable.
    Pending,
    /// Granted for one execution of the bound effect.
    Approve,
    /// Refused. Stays refused across retry, resume, and restore.
    Reject,
    /// The deadline passed with no earlier approval.
    Expired,
}

/// What happened to the single allowed execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Execution {
    /// No execution has started.
    None,
    /// `begin` consumed the approval. A second begin is refused.
    Started,
    /// The execution finished.
    Completed,
    /// The execution failed. The approval stays visible and is not reusable.
    Failed,
    /// `begin` was refused because the deadline had been reached.
    /// The approval stays visible and cannot be started.
    ExpiredUnstarted,
}

/// Why a transition was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deny {
    /// No record has this id.
    UnknownApproval,
    /// A decision was already recorded.
    AlreadyDecided,
    /// The record is not an unused approval.
    NotApproved,
    /// The effect hash does not match the approval.
    EffectMismatch,
    /// This approval was already used.
    AlreadyConsumed,
    /// Complete or fail was asked before begin.
    NotStarted,
    /// `begin` was at or after the deadline. The record stays unstarted.
    ExecutionDeadline,
}

/// One approval and, when present, the execution it was spent on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Key shared with the execution.
    pub id: String,
    /// [`effect_hash`] of the approved effect.
    pub effect_hash: String,
    /// Who decided. Absent while pending.
    pub approver: Option<String>,
    /// The decision.
    pub decision: Decision,
    /// When the decision was recorded. Absent while pending.
    pub decided_at_ms: Option<i64>,
    /// Instant at which a still-pending approval expires.
    pub deadline_ms: i64,
    /// Execution id, once `begin` succeeds.
    pub execution_id: Option<String>,
    /// Execution outcome.
    pub execution: Execution,
}

impl Record {
    /// Approved, and the execution failed. The record is not deleted.
    #[must_use]
    pub const fn is_approved_incomplete(&self) -> bool {
        matches!(self.decision, Decision::Approve) && matches!(self.execution, Execution::Failed)
    }
}

/// Why `restore` refused a set of records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreError {
    /// Every id whose records do not agree. The machine is not returned.
    pub conflicts: Vec<IdConflict>,
}

/// One approval id whose saved records disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdConflict {
    /// The approval id.
    pub id: String,
    /// Record fields that are not the same across the copies.
    pub fields: Vec<&'static str>,
}

impl std::fmt::Display for RestoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut first = true;
        for conflict in &self.conflicts {
            if !first {
                formatter.write_str("; ")?;
            }
            first = false;
            write!(
                formatter,
                "approval {} conflicts on {}",
                conflict.id,
                conflict.fields.join(", ")
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for RestoreError {}

/// In-memory records. Callers supply time. Nothing here reads the clock.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Machine {
    records: BTreeMap<String, Record>,
}

impl Machine {
    /// An empty machine.
    #[must_use]
    pub fn new() -> Self {
        Self {
            records: BTreeMap::new(),
        }
    }

    /// Restores records as they were saved. A rejected record stays rejected.
    /// An unused approval is not re-granted a second execution.
    ///
    /// Copies of one id that are equal in every field collapse to one record.
    /// Any other disagreement refuses the whole restore. Order does not matter.
    /// Deleting a record, or replacing one with a single consistent forgery,
    /// is not detected.
    ///
    /// # Errors
    ///
    /// Returns [`RestoreError`] naming every conflicting id and the fields
    /// that differ. No machine is produced in that case.
    pub fn restore(records: Vec<Record>) -> Result<Self, RestoreError> {
        let mut grouped: BTreeMap<String, Vec<Record>> = BTreeMap::new();
        for record in records {
            grouped.entry(record.id.clone()).or_default().push(record);
        }
        let mut conflicts = Vec::new();
        let mut kept = BTreeMap::new();
        for (id, mut group) in grouped {
            let Some(first) = group.pop() else {
                continue;
            };
            if group.iter().all(|record| record == &first) {
                kept.insert(id, first);
            } else {
                group.push(first);
                conflicts.push(IdConflict {
                    id,
                    fields: Self::divergent_fields(&group),
                });
            }
        }
        if conflicts.is_empty() {
            Ok(Self { records: kept })
        } else {
            Err(RestoreError { conflicts })
        }
    }

    /// Records in id order.
    #[must_use]
    pub fn records(&self) -> Vec<Record> {
        self.records.values().cloned().collect()
    }

    /// One record.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Record> {
        self.records.get(id)
    }

    /// Opens a pending approval. The effect is hashed and then dropped.
    ///
    /// # Errors
    ///
    /// Returns [`Deny::AlreadyDecided`] when `id` is already present.
    pub fn request(
        &mut self,
        id: impl Into<String>,
        effect: &Effect,
        deadline_ms: i64,
    ) -> Result<(), Deny> {
        let id = id.into();
        if self.records.contains_key(&id) {
            return Err(Deny::AlreadyDecided);
        }
        self.records.insert(
            id.clone(),
            Record {
                id,
                effect_hash: effect_hash(effect),
                approver: None,
                decision: Decision::Pending,
                decided_at_ms: None,
                deadline_ms,
                execution_id: None,
                execution: Execution::None,
            },
        );
        Ok(())
    }

    /// Records a decision. An approval at or after the deadline does not grant
    /// execution: the same instant is a reject, and a later instant is expiry.
    ///
    /// # Errors
    ///
    /// Returns [`Deny::UnknownApproval`] or [`Deny::AlreadyDecided`].
    pub fn decide(
        &mut self,
        id: &str,
        decision: Decision,
        approver: impl Into<String>,
        at_ms: i64,
    ) -> Result<(), Deny> {
        let record = self.records.get_mut(id).ok_or(Deny::UnknownApproval)?;
        if record.decision != Decision::Pending {
            return Err(Deny::AlreadyDecided);
        }
        let resolved = match decision {
            Decision::Approve if at_ms < record.deadline_ms => Decision::Approve,
            Decision::Approve if at_ms == record.deadline_ms => Decision::Reject,
            Decision::Reject => Decision::Reject,
            Decision::Approve | Decision::Pending | Decision::Expired => Decision::Expired,
        };
        record.decision = resolved;
        record.approver = Some(approver.into());
        record.decided_at_ms = Some(at_ms);
        Ok(())
    }

    /// Expires a pending approval whose deadline has been reached.
    ///
    /// # Errors
    ///
    /// Returns [`Deny::UnknownApproval`] when `id` is absent.
    /// A record that is already decided, or not yet due, is left unchanged.
    pub fn close_if_due(&mut self, id: &str, now_ms: i64) -> Result<(), Deny> {
        let record = self.records.get_mut(id).ok_or(Deny::UnknownApproval)?;
        if record.decision == Decision::Pending && now_ms >= record.deadline_ms {
            record.decision = Decision::Expired;
            record.decided_at_ms = Some(now_ms);
        }
        Ok(())
    }

    /// Consumes an approval for one execution of the same effect.
    ///
    /// `now_ms` uses the same absolute instant as `deadline_ms` from
    /// [`Self::request`]. One deadline bounds both the decision and the
    /// start. A begin at or after that instant does not start, and the
    /// approval remains visible as [`Execution::ExpiredUnstarted`].
    /// Completing an execution that already started does not consult the
    /// deadline.
    ///
    /// # Errors
    ///
    /// Refuses unknown ids, non-approvals, hash mismatches, a second begin,
    /// and a begin at or after the deadline.
    pub fn begin(
        &mut self,
        id: &str,
        execution_id: impl Into<String>,
        effect: &Effect,
        now_ms: i64,
    ) -> Result<(), Deny> {
        let record = self.records.get_mut(id).ok_or(Deny::UnknownApproval)?;
        if record.execution == Execution::ExpiredUnstarted {
            return Err(Deny::ExecutionDeadline);
        }
        if effect_hash(effect) != record.effect_hash {
            return Err(Deny::EffectMismatch);
        }
        if record.decision != Decision::Approve {
            return Err(Deny::NotApproved);
        }
        if record.execution != Execution::None {
            return Err(Deny::AlreadyConsumed);
        }
        if now_ms >= record.deadline_ms {
            record.execution = Execution::ExpiredUnstarted;
            return Err(Deny::ExecutionDeadline);
        }
        record.execution_id = Some(execution_id.into());
        record.execution = Execution::Started;
        Ok(())
    }

    /// Marks the started execution complete.
    ///
    /// # Errors
    ///
    /// Returns [`Deny::NotStarted`] unless `begin` succeeded and the id matches.
    pub fn complete(&mut self, id: &str, execution_id: &str) -> Result<(), Deny> {
        self.finish(id, execution_id, Execution::Completed)
    }

    /// Marks the started execution failed. The approval remains, as incomplete.
    ///
    /// # Errors
    ///
    /// Returns [`Deny::NotStarted`] unless `begin` succeeded and the id matches.
    pub fn fail(&mut self, id: &str, execution_id: &str) -> Result<(), Deny> {
        self.finish(id, execution_id, Execution::Failed)
    }

    fn divergent_fields(group: &[Record]) -> Vec<&'static str> {
        let first = &group[0];
        let mut fields = Vec::new();
        if group.iter().any(|record| record.decision != first.decision) {
            fields.push("decision");
        }
        if group
            .iter()
            .any(|record| record.effect_hash != first.effect_hash)
        {
            fields.push("effect_hash");
        }
        if group.iter().any(|record| record.approver != first.approver) {
            fields.push("approver");
        }
        if group
            .iter()
            .any(|record| record.decided_at_ms != first.decided_at_ms)
        {
            fields.push("decided_at_ms");
        }
        if group
            .iter()
            .any(|record| record.deadline_ms != first.deadline_ms)
        {
            fields.push("deadline_ms");
        }
        if group
            .iter()
            .any(|record| record.execution != first.execution)
        {
            fields.push("execution");
        }
        if group
            .iter()
            .any(|record| record.execution_id != first.execution_id)
        {
            fields.push("execution_id");
        }
        fields
    }

    fn finish(&mut self, id: &str, execution_id: &str, execution: Execution) -> Result<(), Deny> {
        let record = self.records.get_mut(id).ok_or(Deny::UnknownApproval)?;
        if record.execution != Execution::Started
            || record.execution_id.as_deref() != Some(execution_id)
        {
            return Err(Deny::NotStarted);
        }
        record.execution = execution;
        Ok(())
    }
}

/// An execution the runtime claims happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionReport {
    /// Execution id.
    pub execution_id: String,
    /// Approval the execution claims.
    pub approval_id: String,
    /// Effect hash the execution claims.
    pub effect_hash: String,
}

/// Executions and approvals that do not point at each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatches {
    /// Execution ids with no matching approval record.
    pub executions_without_approval: Vec<String>,
    /// Approval ids that were granted or used, with no matching execution.
    pub approvals_without_execution: Vec<String>,
}

/// Finds executions and approvals that cannot be paired.
#[must_use]
pub fn mismatches(records: &[Record], executions: &[ExecutionReport]) -> Mismatches {
    let mut executions_without_approval = Vec::new();
    for execution in executions {
        let matched = records.iter().any(|record| {
            record.id == execution.approval_id
                && record.effect_hash == execution.effect_hash
                && record.execution_id.as_deref() == Some(execution.execution_id.as_str())
        });
        if !matched {
            executions_without_approval.push(execution.execution_id.clone());
        }
    }
    let mut approvals_without_execution = Vec::new();
    for record in records {
        let needs_execution = matches!(record.decision, Decision::Approve)
            && matches!(
                record.execution,
                Execution::Started | Execution::Completed | Execution::Failed
            );
        if !needs_execution {
            continue;
        }
        let matched = executions.iter().any(|execution| {
            execution.approval_id == record.id
                && execution.effect_hash == record.effect_hash
                && record.execution_id.as_deref() == Some(execution.execution_id.as_str())
        });
        if !matched {
            approvals_without_execution.push(record.id.clone());
        }
    }
    Mismatches {
        executions_without_approval,
        approvals_without_execution,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Decision, Deny, Effect, Execution, ExecutionReport, Machine, Record, canonical_json,
        effect_hash, mismatches,
    };
    use serde_json::json;

    fn effect(tool: &str, destination: &str, args: serde_json::Value) -> Effect {
        Effect {
            tool: tool.to_owned(),
            destination: destination.to_owned(),
            args,
        }
    }

    fn sample() -> Effect {
        effect(
            "slack-send",
            "slack.com:443",
            json!({"channel": "#g", "text": "hi"}),
        )
    }

    #[test]
    fn object_key_order_does_not_change_the_effect_hash() {
        let left = effect("tool", "host:1", json!({"b": 1, "a": {"d": 1, "c": 2}}));
        let right = effect("tool", "host:1", json!({"a": {"c": 2, "d": 1}, "b": 1}));
        assert_eq!(effect_hash(&left), effect_hash(&right));
        assert_ne!(
            canonical_json(&json!([1, 2])),
            canonical_json(&json!([2, 1]))
        );
    }

    #[test]
    fn reject_stays_rejected_on_retry_resume_and_restore() {
        let mut machine = Machine::new();
        machine.request("a", &sample(), 1_000).unwrap();
        machine.decide("a", Decision::Reject, "sam", 10).unwrap();
        assert_eq!(
            machine.begin("a", "run-1", &sample(), 10),
            Err(Deny::NotApproved)
        );
        machine.close_if_due("a", 5_000).unwrap();
        assert_eq!(
            machine.begin("a", "run-2", &sample(), 10),
            Err(Deny::NotApproved)
        );
        let restored = Machine::restore(machine.records()).expect("one record per id");
        assert_eq!(
            restored.get("a").map(|record| record.decision),
            Some(Decision::Reject)
        );
        let mut restored = restored;
        assert_eq!(
            restored.begin("a", "run-3", &sample(), 10),
            Err(Deny::NotApproved)
        );
    }

    #[test]
    fn pending_timeout_and_expiry_cannot_execute() {
        let mut machine = Machine::new();
        machine.request("pending", &sample(), 1_000).unwrap();
        assert_eq!(
            machine.begin("pending", "run", &sample(), 10),
            Err(Deny::NotApproved)
        );
        machine.request("late", &sample(), 100).unwrap();
        machine.close_if_due("late", 100).unwrap();
        assert_eq!(
            machine.get("late").map(|record| record.decision),
            Some(Decision::Expired)
        );
        assert_eq!(
            machine.begin("late", "run", &sample(), 10),
            Err(Deny::NotApproved)
        );
        machine.request("tie", &sample(), 50).unwrap();
        machine.decide("tie", Decision::Approve, "sam", 50).unwrap();
        assert_eq!(
            machine.get("tie").map(|record| record.decision),
            Some(Decision::Reject)
        );
        machine.request("after", &sample(), 50).unwrap();
        machine
            .decide("after", Decision::Approve, "sam", 51)
            .unwrap();
        assert_eq!(
            machine.get("after").map(|record| record.decision),
            Some(Decision::Expired)
        );
    }

    #[test]
    fn an_approval_executes_once_including_after_restore() {
        let mut machine = Machine::new();
        machine.request("a", &sample(), 1_000).unwrap();
        machine.decide("a", Decision::Approve, "sam", 10).unwrap();
        machine.begin("a", "run-1", &sample(), 10).unwrap();
        machine.complete("a", "run-1").unwrap();
        assert_eq!(
            machine.begin("a", "run-2", &sample(), 10),
            Err(Deny::AlreadyConsumed)
        );
        let mut restored = Machine::restore(machine.records()).expect("one record per id");
        assert_eq!(
            restored.begin("a", "run-3", &sample(), 10),
            Err(Deny::AlreadyConsumed)
        );
    }

    #[test]
    fn a_changed_argument_or_destination_is_rejected() {
        let mut machine = Machine::new();
        machine.request("a", &sample(), 1_000).unwrap();
        machine.decide("a", Decision::Approve, "sam", 10).unwrap();
        let changed_arg = effect(
            "slack-send",
            "slack.com:443",
            json!({"channel": "#other", "text": "hi"}),
        );
        assert_eq!(
            machine.begin("a", "run", &changed_arg, 10),
            Err(Deny::EffectMismatch)
        );
        let changed_dest = effect(
            "slack-send",
            "evil.example:443",
            json!({"channel": "#g", "text": "hi"}),
        );
        assert_eq!(
            machine.begin("a", "run", &changed_dest, 10),
            Err(Deny::EffectMismatch)
        );
        assert_eq!(
            machine.get("a").map(|record| record.execution),
            Some(Execution::None)
        );
    }

    #[test]
    fn parallel_approvals_do_not_change_each_other() {
        let mut machine = Machine::new();
        machine.request("keep", &sample(), 1_000).unwrap();
        machine.request("drop", &sample(), 1_000).unwrap();
        machine
            .decide("keep", Decision::Approve, "sam", 10)
            .unwrap();
        machine.decide("drop", Decision::Reject, "sam", 11).unwrap();
        machine.begin("keep", "run-keep", &sample(), 10).unwrap();
        assert_eq!(
            machine.begin("drop", "run-drop", &sample(), 10),
            Err(Deny::NotApproved)
        );
        assert_eq!(
            machine.get("keep").map(|record| record.execution),
            Some(Execution::Started)
        );
    }

    #[test]
    fn approve_and_timeout_agree_between_the_record_and_execution() {
        let mut machine = Machine::new();
        machine.request("early", &sample(), 100).unwrap();
        machine
            .decide("early", Decision::Approve, "sam", 99)
            .unwrap();
        assert_eq!(machine.begin("early", "run", &sample(), 99), Ok(()));
        machine.request("tie", &sample(), 100).unwrap();
        machine
            .decide("tie", Decision::Approve, "sam", 100)
            .unwrap();
        assert_eq!(
            machine.get("tie").map(|record| record.decision),
            Some(Decision::Reject)
        );
        assert_eq!(
            machine.begin("tie", "run", &sample(), 10),
            Err(Deny::NotApproved)
        );
    }

    #[test]
    fn a_failed_execution_stays_visible_and_mismatches_are_reported() {
        let mut machine = Machine::new();
        machine.request("failed", &sample(), 1_000).unwrap();
        machine
            .decide("failed", Decision::Approve, "sam", 10)
            .unwrap();
        machine
            .begin("failed", "run-failed", &sample(), 10)
            .unwrap();
        machine.fail("failed", "run-failed").unwrap();
        let record = machine.get("failed").unwrap();
        assert!(record.is_approved_incomplete());
        assert_eq!(
            machine.begin("failed", "run-again", &sample(), 10),
            Err(Deny::AlreadyConsumed)
        );
        machine
            .request("orphan-approval", &sample(), 1_000)
            .unwrap();
        machine
            .decide("orphan-approval", Decision::Approve, "sam", 10)
            .unwrap();
        machine
            .begin("orphan-approval", "run-missing", &sample(), 10)
            .unwrap();
        let found = mismatches(
            &machine.records(),
            &[
                ExecutionReport {
                    execution_id: "run-failed".to_owned(),
                    approval_id: "failed".to_owned(),
                    effect_hash: effect_hash(&sample()),
                },
                ExecutionReport {
                    execution_id: "run-stray".to_owned(),
                    approval_id: "missing".to_owned(),
                    effect_hash: effect_hash(&sample()),
                },
            ],
        );
        assert_eq!(
            found.executions_without_approval,
            vec!["run-stray".to_owned()]
        );
        assert_eq!(
            found.approvals_without_execution,
            vec!["orphan-approval".to_owned()]
        );
    }

    #[test]
    fn approved_begin_after_deadline_is_refused_and_stays_visible() {
        let mut machine = Machine::new();
        machine.request("a", &sample(), 1_000).unwrap();
        machine.decide("a", Decision::Approve, "sam", 10).unwrap();
        assert_eq!(
            machine.begin("a", "run-late", &sample(), 1_000),
            Err(Deny::ExecutionDeadline)
        );
        let record = machine.get("a").unwrap();
        assert_eq!(record.decision, Decision::Approve);
        assert_eq!(record.execution, Execution::ExpiredUnstarted);
        assert!(record.execution_id.is_none());
        assert_eq!(
            machine.begin("a", "run-again", &sample(), 1_050),
            Err(Deny::ExecutionDeadline)
        );
        assert_eq!(
            machine.request("a", &sample(), 9_000),
            Err(Deny::AlreadyDecided)
        );
    }

    #[test]
    fn approved_begin_before_deadline_executes_once() {
        let mut machine = Machine::new();
        machine.request("a", &sample(), 1_000).unwrap();
        machine.decide("a", Decision::Approve, "sam", 10).unwrap();
        assert_eq!(machine.begin("a", "run-1", &sample(), 999), Ok(()));
        assert_eq!(
            machine.begin("a", "run-2", &sample(), 999),
            Err(Deny::AlreadyConsumed)
        );
        assert_eq!(
            machine.get("a").map(|record| record.execution),
            Some(Execution::Started)
        );
    }

    #[test]
    fn completion_after_deadline_is_accepted_when_begin_was_in_time() {
        let mut machine = Machine::new();
        machine.request("a", &sample(), 1_000).unwrap();
        machine.decide("a", Decision::Approve, "sam", 10).unwrap();
        machine.begin("a", "run-1", &sample(), 999).unwrap();
        assert_eq!(machine.complete("a", "run-1"), Ok(()));
        let record = machine.get("a").unwrap();
        assert_eq!(record.execution, Execution::Completed);
        assert_eq!(record.execution_id.as_deref(), Some("run-1"));
        assert_eq!(record.decision, Decision::Approve);
    }

    fn decided(id: &str, decision: Decision, approver: &str) -> Record {
        let mut machine = Machine::new();
        machine.request(id, &sample(), 1_000).unwrap();
        machine.decide(id, decision, approver, 10).unwrap();
        machine.get(id).unwrap().clone()
    }

    #[test]
    fn restore_rejects_approve_and_reject_for_the_same_id_in_either_order() {
        let approved = decided("a", Decision::Approve, "sam");
        let rejected = decided("a", Decision::Reject, "sam");
        assert!(Machine::restore(vec![rejected.clone(), approved.clone()]).is_err());
        assert!(Machine::restore(vec![approved, rejected]).is_err());
    }

    #[test]
    fn restore_rejects_different_effect_hashes_for_the_same_id() {
        let approved = decided("a", Decision::Approve, "sam");
        let mut other = approved.clone();
        other.effect_hash = "other-effect".to_owned();
        let err = Machine::restore(vec![approved, other]).unwrap_err();
        assert_eq!(err.conflicts.len(), 1);
        assert_eq!(err.conflicts[0].id, "a");
        assert!(err.conflicts[0].fields.contains(&"effect_hash"));
    }

    #[test]
    fn restore_collapses_identical_duplicates_to_one_execution() {
        let approved = decided("a", Decision::Approve, "sam");
        let mut machine = Machine::restore(vec![approved.clone(), approved]).unwrap();
        assert_eq!(machine.begin("a", "run-1", &sample(), 10), Ok(()));
        assert_eq!(
            machine.begin("a", "run-2", &sample(), 10),
            Err(Deny::AlreadyConsumed)
        );
    }

    #[test]
    fn restore_error_names_every_conflicting_id() {
        let approve_a = decided("a", Decision::Approve, "sam");
        let reject_a = decided("a", Decision::Reject, "sam");
        let approve_b = decided("b", Decision::Approve, "sam");
        let mut other_approver = approve_b.clone();
        other_approver.approver = Some("other".to_owned());
        let err =
            Machine::restore(vec![approve_a, reject_a, approve_b, other_approver]).unwrap_err();
        assert_eq!(err.conflicts.len(), 2);
        assert_eq!(err.conflicts[0].id, "a");
        assert!(err.conflicts[0].fields.contains(&"decision"));
        assert_eq!(err.conflicts[1].id, "b");
        assert!(err.conflicts[1].fields.contains(&"approver"));
        let text = err.to_string();
        assert!(text.contains("approval a conflicts"), "{text}");
        assert!(text.contains("approval b conflicts"), "{text}");
        assert!(text.contains("decision"), "{text}");
        assert!(text.contains("approver"), "{text}");
    }
}
