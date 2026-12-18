//! Parse `boundary.yaml` into [`Boundary`](super::model::Boundary).

use super::model::{Boundary, BoundaryLimits, Conditions};
use crate::manifest::error::{SchemaError, SchemaErrorKind};
use crate::manifest::model::Inject;
use crate::manifest::path::FieldPath;
use crate::manifest::values::{Duration, Usd};
use crate::manifest::yaml::{self, Node, Resolved, Value};

/// Parses boundary file text.
///
/// # Errors
///
/// Returns the first structural schema violation.
pub fn parse(text: &str) -> Result<Boundary, SchemaError> {
    let root = yaml::parse(text)?;
    decode(&root)
}

fn decode(root: &Node) -> Result<Boundary, SchemaError> {
    let path = FieldPath::root();
    let Value::Mapping(entries) = &root.value else {
        return Err(SchemaError::new(
            SchemaErrorKind::TypeMismatch,
            path,
            Some(root.location),
            "boundary はマッピングで書いてください。",
            "apiVersion: harness/v1\nkind: AgentBoundary\n...",
        ));
    };

    require_header(entries)?;

    let metadata = mapping_field(entries, "metadata", &path)?;
    let name = string_field(metadata.1, "name", &metadata.0)?;
    let owner = string_field(metadata.1, "owner", &metadata.0)?;

    let caps = mapping_field(entries, "capabilities", &path)?;
    let allow = string_list(caps.1, "allow", &caps.0)?;
    let deny = optional_string_list(caps.1, "deny", &caps.0)?;

    let conditions = match find(entries, "conditions") {
        Some(node) => decode_conditions(node, &path.field("conditions"))?,
        None => Conditions::default(),
    };
    let limits = match find(entries, "limits") {
        Some(node) => decode_limits(node, &path.field("limits"))?,
        None => BoundaryLimits::default(),
    };
    let traces_allow_formats = match find(entries, "observability") {
        Some(node) => decode_trace_formats(node, &path.field("observability"))?,
        None => Vec::new(),
    };

    Ok(Boundary {
        name,
        owner,
        allow,
        deny,
        conditions,
        limits,
        traces_allow_formats,
        max_persistence: match find(entries, "context") {
            Some(node) => decode_max_persistence(node, &path.field("context"))?,
            None => None,
        },
    })
}

fn decode_max_persistence(node: &Node, path: &FieldPath) -> Result<Option<String>, SchemaError> {
    let Value::Mapping(entries) = &node.value else {
        return Err(SchemaError::new(
            SchemaErrorKind::TypeMismatch,
            path.clone(),
            Some(node.location),
            "context はマッピングで書いてください。",
            "context:\n  memory:\n    max_persistence: session",
        ));
    };
    let Some(memory) = find(entries, "memory") else {
        return Ok(None);
    };
    let Value::Mapping(memory_entries) = &memory.value else {
        return Err(SchemaError::new(
            SchemaErrorKind::TypeMismatch,
            path.field("memory"),
            Some(memory.location),
            "memory はマッピングで書いてください。",
            "memory:\n  max_persistence: session",
        ));
    };
    match find(memory_entries, "max_persistence") {
        Some(value) => Ok(Some(
            scalar_str(value, &path.field("memory").field("max_persistence"))?.to_owned(),
        )),
        None => Ok(None),
    }
}

fn decode_trace_formats(node: &Node, path: &FieldPath) -> Result<Vec<String>, SchemaError> {
    let Value::Mapping(entries) = &node.value else {
        return Err(SchemaError::new(
            SchemaErrorKind::TypeMismatch,
            path.clone(),
            Some(node.location),
            "observability はマッピングで書いてください。",
            "observability:\n  traces:\n    allow_formats: [otel, jsonl]",
        ));
    };
    let (traces_path, traces) = mapping_field(entries, "traces", path)?;
    string_list(traces, "allow_formats", &traces_path)
}

fn require_header(entries: &[crate::manifest::yaml::Entry]) -> Result<(), SchemaError> {
    let api = find(entries, "apiVersion").ok_or_else(|| {
        SchemaError::new(
            SchemaErrorKind::MissingField,
            FieldPath::root().field("apiVersion"),
            None,
            "apiVersion がありません。",
            "apiVersion: harness/v1 を書いてください。",
        )
    })?;
    let api_text = scalar_str(api, &FieldPath::root().field("apiVersion"))?;
    if api_text != "harness/v1" {
        return Err(SchemaError::new(
            SchemaErrorKind::ApiVersion,
            FieldPath::root().field("apiVersion"),
            Some(api.location),
            format!("apiVersion \"{api_text}\" はこの版では扱えません。"),
            "apiVersion: harness/v1 を書いてください。",
        ));
    }
    let kind = find(entries, "kind").ok_or_else(|| {
        SchemaError::new(
            SchemaErrorKind::MissingField,
            FieldPath::root().field("kind"),
            None,
            "kind がありません。",
            "kind: AgentBoundary を書いてください。",
        )
    })?;
    let kind_text = scalar_str(kind, &FieldPath::root().field("kind"))?;
    if kind_text != "AgentBoundary" {
        return Err(SchemaError::new(
            SchemaErrorKind::Kind,
            FieldPath::root().field("kind"),
            Some(kind.location),
            format!("kind \"{kind_text}\" は AgentBoundary ではありません。"),
            "kind: AgentBoundary を書いてください。",
        ));
    }
    Ok(())
}

fn decode_conditions(node: &Node, path: &FieldPath) -> Result<Conditions, SchemaError> {
    let Value::Mapping(entries) = &node.value else {
        return Err(SchemaError::new(
            SchemaErrorKind::TypeMismatch,
            path.clone(),
            Some(node.location),
            "conditions はマッピングで書いてください。",
            "irreversible_requires_approval: true",
        ));
    };
    let mut conditions = Conditions::default();
    if let Some(n) = find(entries, "irreversible_requires_approval") {
        conditions.irreversible_requires_approval =
            bool_field(n, &path.field("irreversible_requires_approval"))?;
    }
    if let Some(n) = find(
        entries,
        "untrusted_reader_with_external_sender_requires_approval",
    ) {
        conditions.untrusted_reader_with_external_sender_requires_approval = bool_field(
            n,
            &path.field("untrusted_reader_with_external_sender_requires_approval"),
        )?;
    }
    if let Some(n) = find(entries, "credential_inject") {
        conditions.credential_inject = inject_list(n, &path.field("credential_inject"))?;
    }
    Ok(conditions)
}

fn decode_limits(node: &Node, path: &FieldPath) -> Result<BoundaryLimits, SchemaError> {
    let Value::Mapping(entries) = &node.value else {
        return Err(SchemaError::new(
            SchemaErrorKind::TypeMismatch,
            path.clone(),
            Some(node.location),
            "limits はマッピングで書いてください。",
            "cost:\n  per_task_usd_max: 5.00",
        ));
    };
    let mut limits = BoundaryLimits::default();
    if let Some(cost) = find(entries, "cost") {
        let cost_path = path.field("cost");
        let Value::Mapping(cost_entries) = &cost.value else {
            return Err(SchemaError::new(
                SchemaErrorKind::TypeMismatch,
                cost_path,
                Some(cost.location),
                "limits.cost はマッピングで書いてください。",
                "per_task_usd_max: 5.00",
            ));
        };
        if let Some(n) = find(cost_entries, "per_task_usd_max") {
            limits.per_task_usd_max = Some(usd_field(n, &cost_path.field("per_task_usd_max"))?);
        }
        if let Some(n) = find(cost_entries, "per_day_usd_max") {
            limits.per_day_usd_max = Some(usd_field(n, &cost_path.field("per_day_usd_max"))?);
        }
    }
    if let Some(time) = find(entries, "time") {
        let time_path = path.field("time");
        let Value::Mapping(time_entries) = &time.value else {
            return Err(SchemaError::new(
                SchemaErrorKind::TypeMismatch,
                time_path,
                Some(time.location),
                "limits.time はマッピングで書いてください。",
                "per_task_max: 1h",
            ));
        };
        if let Some(n) = find(time_entries, "per_task_max") {
            limits.per_task_max = Some(duration_field(n, &time_path.field("per_task_max"))?);
        }
    }
    if let Some(calls) = find(entries, "tool_calls") {
        let calls_path = path.field("tool_calls");
        let Value::Mapping(call_entries) = &calls.value else {
            return Err(SchemaError::new(
                SchemaErrorKind::TypeMismatch,
                calls_path,
                Some(calls.location),
                "limits.tool_calls はマッピングで書いてください。",
                "per_task_max: 500",
            ));
        };
        if let Some(n) = find(call_entries, "per_task_max") {
            limits.tool_calls_per_task_max = Some(u32_field(n, &calls_path.field("per_task_max"))?);
        }
    }
    Ok(limits)
}

fn find<'a>(entries: &'a [crate::manifest::yaml::Entry], key: &str) -> Option<&'a Node> {
    entries.iter().find(|e| e.key == key).map(|e| &e.value)
}

fn mapping_field<'a>(
    entries: &'a [crate::manifest::yaml::Entry],
    key: &str,
    parent: &FieldPath,
) -> Result<(FieldPath, &'a [crate::manifest::yaml::Entry]), SchemaError> {
    let path = parent.field(key);
    let node = find(entries, key).ok_or_else(|| {
        SchemaError::new(
            SchemaErrorKind::MissingField,
            path.clone(),
            None,
            format!("{key} がありません。"),
            format!("{key}: ... を書いてください。"),
        )
    })?;
    let Value::Mapping(inner) = &node.value else {
        return Err(SchemaError::new(
            SchemaErrorKind::TypeMismatch,
            path,
            Some(node.location),
            format!("{key} はマッピングで書いてください。"),
            format!("{key}:\n  ..."),
        ));
    };
    Ok((path, inner))
}

fn string_field(
    entries: &[crate::manifest::yaml::Entry],
    key: &str,
    parent: &FieldPath,
) -> Result<String, SchemaError> {
    let path = parent.field(key);
    let node = find(entries, key).ok_or_else(|| {
        SchemaError::new(
            SchemaErrorKind::MissingField,
            path.clone(),
            None,
            format!("{key} がありません。"),
            format!("{key}: value を書いてください。"),
        )
    })?;
    scalar_str(node, &path).map(str::to_owned)
}

fn string_list(
    entries: &[crate::manifest::yaml::Entry],
    key: &str,
    parent: &FieldPath,
) -> Result<Vec<String>, SchemaError> {
    let path = parent.field(key);
    let node = find(entries, key).ok_or_else(|| {
        SchemaError::new(
            SchemaErrorKind::MissingField,
            path.clone(),
            None,
            format!("{key} がありません。"),
            format!("{key}: [\"tool:*:read\"]"),
        )
    })?;
    sequence_of_strings(node, &path)
}

fn optional_string_list(
    entries: &[crate::manifest::yaml::Entry],
    key: &str,
    parent: &FieldPath,
) -> Result<Vec<String>, SchemaError> {
    match find(entries, key) {
        Some(node) => sequence_of_strings(node, &parent.field(key)),
        None => Ok(Vec::new()),
    }
}

fn sequence_of_strings(node: &Node, path: &FieldPath) -> Result<Vec<String>, SchemaError> {
    let Value::Sequence(items) = &node.value else {
        return Err(SchemaError::new(
            SchemaErrorKind::TypeMismatch,
            path.clone(),
            Some(node.location),
            "文字列の配列で書いてください。",
            "- \"tool:*:read\"",
        ));
    };
    items
        .iter()
        .enumerate()
        .map(|(i, item)| scalar_str(item, &path.index(i)).map(str::to_owned))
        .collect()
}

fn inject_list(node: &Node, path: &FieldPath) -> Result<Vec<Inject>, SchemaError> {
    let strings = sequence_of_strings(node, path)?;
    strings
        .into_iter()
        .enumerate()
        .map(|(i, text)| match text.as_str() {
            "egress-proxy" => Ok(Inject::EgressProxy),
            "env" => Ok(Inject::Env),
            "file" => Ok(Inject::File),
            other => Err(SchemaError::new(
                SchemaErrorKind::InvalidValue,
                path.index(i),
                None,
                format!("credential_inject の値 \"{other}\" は扱えません。"),
                "egress-proxy、env、file のいずれかを書いてください。",
            )),
        })
        .collect()
}

fn scalar_str<'a>(node: &'a Node, path: &FieldPath) -> Result<&'a str, SchemaError> {
    match &node.value {
        Value::Scalar(scalar) => Ok(scalar.text.as_str()),
        _ => Err(SchemaError::new(
            SchemaErrorKind::TypeMismatch,
            path.clone(),
            Some(node.location),
            "文字列で書いてください。",
            "値をクォート付きまたはプレーンな文字列で書いてください。",
        )),
    }
}

fn bool_field(node: &Node, path: &FieldPath) -> Result<bool, SchemaError> {
    let Value::Scalar(scalar) = &node.value else {
        return Err(SchemaError::new(
            SchemaErrorKind::TypeMismatch,
            path.clone(),
            Some(node.location),
            "真偽値で書いてください。",
            "true または false を書いてください。",
        ));
    };
    match scalar.resolve() {
        Resolved::Bool(v) => Ok(v),
        _ => Err(SchemaError::new(
            SchemaErrorKind::InvalidValue,
            path.clone(),
            Some(node.location),
            format!("\"{}\" は真偽値ではありません。", scalar.text),
            "true または false を書いてください。",
        )),
    }
}

fn usd_field(node: &Node, path: &FieldPath) -> Result<Usd, SchemaError> {
    let Value::Scalar(scalar) = &node.value else {
        return Err(SchemaError::new(
            SchemaErrorKind::TypeMismatch,
            path.clone(),
            Some(node.location),
            "金額は数値で書いてください。",
            "5.00 のように書いてください。",
        ));
    };
    let amount = match scalar.resolve() {
        Resolved::Float(v) => v,
        Resolved::Int(Some(n)) => {
            // Manifest money values fit in f64 mantissa for MVP amounts.
            #[allow(clippy::cast_precision_loss)]
            {
                n as f64
            }
        }
        Resolved::Str(text) => text.parse::<f64>().map_err(|_| {
            SchemaError::new(
                SchemaErrorKind::InvalidValue,
                path.clone(),
                Some(node.location),
                format!("\"{text}\" は金額ではありません。"),
                "5.00 のように書いてください。",
            )
        })?,
        _ => {
            return Err(SchemaError::new(
                SchemaErrorKind::InvalidValue,
                path.clone(),
                Some(node.location),
                format!("\"{}\" は金額ではありません。", scalar.text),
                "5.00 のように書いてください。",
            ));
        }
    };
    Usd::new(amount).map_err(|err| {
        SchemaError::new(
            SchemaErrorKind::InvalidValue,
            path.clone(),
            Some(node.location),
            err.reason,
            err.fix,
        )
    })
}

fn duration_field(node: &Node, path: &FieldPath) -> Result<Duration, SchemaError> {
    let text = scalar_str(node, path)?;
    Duration::parse(text).map_err(|err| {
        SchemaError::new(
            SchemaErrorKind::InvalidValue,
            path.clone(),
            Some(node.location),
            err.reason,
            err.fix,
        )
    })
}

fn u32_field(node: &Node, path: &FieldPath) -> Result<u32, SchemaError> {
    let Value::Scalar(scalar) = &node.value else {
        return Err(SchemaError::new(
            SchemaErrorKind::TypeMismatch,
            path.clone(),
            Some(node.location),
            "整数で書いてください。",
            "500 のように書いてください。",
        ));
    };
    match scalar.resolve() {
        Resolved::Int(Some(n)) => u32::try_from(n).map_err(|_| {
            SchemaError::new(
                SchemaErrorKind::InvalidValue,
                path.clone(),
                Some(node.location),
                format!("\"{}\" は正の整数ではありません。", scalar.text),
                "500 のように書いてください。",
            )
        }),
        _ => Err(SchemaError::new(
            SchemaErrorKind::InvalidValue,
            path.clone(),
            Some(node.location),
            format!("\"{}\" は正の整数ではありません。", scalar.text),
            "500 のように書いてください。",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::parse;

    const EXAMPLE: &str = r#"
apiVersion: harness/v1
kind: AgentBoundary
metadata:
  name: platform-default
  owner: team:platform
capabilities:
  allow:
    - "tool:*:read"
    - "egress:api.anthropic.com:443"
  deny:
    - "approval-bypass:*"
conditions:
  irreversible_requires_approval: true
limits:
  cost:
    per_task_usd_max: 5.00
"#;

    #[test]
    fn parses_design_example_shape() {
        let b = parse(EXAMPLE).unwrap();
        assert_eq!(b.name, "platform-default");
        assert_eq!(b.owner, "team:platform");
        assert_eq!(b.allow.len(), 2);
        assert_eq!(b.deny, vec!["approval-bypass:*"]);
        assert!(b.conditions.irreversible_requires_approval);
        assert!((b.limits.per_task_usd_max.unwrap().get() - 5.0).abs() < f64::EPSILON);
    }
}
