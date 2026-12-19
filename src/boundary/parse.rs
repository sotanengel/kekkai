//! Parse `boundary.yaml` into [`Boundary`](super::model::Boundary).

use super::model::{Boundary, BoundaryLimits, Conditions};
use crate::manifest::error::{SchemaError, SchemaErrorKind};
use crate::manifest::fields::{Field, Fields};
use crate::manifest::model::Inject;
use crate::manifest::path::FieldPath;
use crate::manifest::schema_def::boundary as schema;
use crate::manifest::values::{Duration, Usd};
use crate::manifest::yaml::{self, Node, Resolved, Value};

fn root_field(node: &Node) -> Field<'_> {
    Field {
        node,
        path: FieldPath::root(),
        anchor: None,
    }
}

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
    let field = root_field(root);
    let mut f = Fields::of(&field, schema::ROOT.keys)?;
    require_header(&mut f)?;

    let metadata = f.require(
        "metadata",
        "metadata:\n  name: platform-default\n  owner: team:platform",
    )?;
    let mut metadata_fields = Fields::of(&metadata, schema::METADATA.keys)?;
    let name = string_node(
        metadata_fields
            .require("name", "name: platform-default")?
            .node,
        &metadata.path.field("name"),
    )?;
    let owner = string_node(
        metadata_fields
            .require("owner", "owner: team:platform")?
            .node,
        &metadata.path.field("owner"),
    )?;
    metadata_fields.finish()?;

    let caps = f.require(
        "capabilities",
        "capabilities:\n  allow: [\"fs:./workspace:read-write\"]",
    )?;
    let mut cap_fields = Fields::of(&caps, schema::CAPABILITIES.keys)?;
    let allow = sequence_of_strings(
        cap_fields
            .require("allow", "allow: [\"tool:*:read\"]")?
            .node,
        &caps.path.field("allow"),
    )?;
    let deny = match cap_fields.take("deny") {
        Some(node) => sequence_of_strings(node.node, &caps.path.field("deny"))?,
        None => Vec::new(),
    };
    cap_fields.finish()?;

    let conditions = match f.take("conditions") {
        Some(node) => decode_conditions(&node)?,
        None => Conditions::default(),
    };
    let limits = match f.take("limits") {
        Some(node) => decode_limits(&node)?,
        None => BoundaryLimits::default(),
    };
    let traces_allow_formats = match f.take("observability") {
        Some(node) => decode_trace_formats(&node)?,
        None => Vec::new(),
    };
    let max_persistence = match f.take("context") {
        Some(node) => decode_max_persistence(&node)?,
        None => None,
    };
    f.finish()?;

    Ok(Boundary {
        name,
        owner,
        allow,
        deny,
        conditions,
        limits,
        traces_allow_formats,
        max_persistence,
    })
}

fn decode_max_persistence(field: &Field<'_>) -> Result<Option<String>, SchemaError> {
    let mut f = Fields::of(field, schema::CONTEXT.keys)?;
    let Some(memory) = f.take("memory") else {
        f.finish()?;
        return Ok(None);
    };
    let mut memory_fields = Fields::of(&memory, schema::MEMORY.keys)?;
    let value = match memory_fields.take("max_persistence") {
        Some(node) => Some(scalar_str(node.node, &node.path)?.to_owned()),
        None => None,
    };
    memory_fields.finish()?;
    f.finish()?;
    Ok(value)
}

fn decode_trace_formats(field: &Field<'_>) -> Result<Vec<String>, SchemaError> {
    let mut f = Fields::of(field, schema::OBSERVABILITY.keys)?;
    let traces = f.require("traces", "traces:\n    allow_formats: [otel, jsonl]")?;
    let mut traces_fields = Fields::of(&traces, schema::TRACES.keys)?;
    let formats = sequence_of_strings(
        traces_fields
            .require("allow_formats", "allow_formats: [otel, jsonl]")?
            .node,
        &traces.path.field("allow_formats"),
    )?;
    traces_fields.finish()?;
    f.finish()?;
    Ok(formats)
}

fn require_header(fields: &mut Fields<'_>) -> Result<(), SchemaError> {
    let api = fields.require("apiVersion", "apiVersion: harness/v1")?;
    let api_text = scalar_str(api.node, &api.path)?;
    if api_text != "harness/v1" {
        return Err(SchemaError::new(
            SchemaErrorKind::ApiVersion,
            api.path,
            Some(api.node.location),
            format!("apiVersion \"{api_text}\" はこの版では扱えません。"),
            "apiVersion: harness/v1 を書いてください。",
        ));
    }
    let kind = fields.require("kind", "kind: AgentBoundary")?;
    let kind_text = scalar_str(kind.node, &kind.path)?;
    if kind_text != "AgentBoundary" {
        return Err(SchemaError::new(
            SchemaErrorKind::Kind,
            kind.path,
            Some(kind.node.location),
            format!("kind \"{kind_text}\" は AgentBoundary ではありません。"),
            "kind: AgentBoundary を書いてください。",
        ));
    }
    Ok(())
}

fn decode_conditions(field: &Field<'_>) -> Result<Conditions, SchemaError> {
    let mut f = Fields::of(field, schema::CONDITIONS.keys)?;
    let mut conditions = Conditions::default();
    if let Some(n) = f.take("irreversible_requires_approval") {
        conditions.irreversible_requires_approval = bool_field(n.node, &n.path)?;
    }
    if let Some(n) = f.take("untrusted_reader_with_external_sender_requires_approval") {
        conditions.untrusted_reader_with_external_sender_requires_approval =
            bool_field(n.node, &n.path)?;
    }
    if let Some(n) = f.take("credential_inject") {
        conditions.credential_inject = inject_list(n.node, &n.path)?;
    }
    f.finish()?;
    Ok(conditions)
}

fn decode_limits(field: &Field<'_>) -> Result<BoundaryLimits, SchemaError> {
    let mut f = Fields::of(field, schema::LIMITS.keys)?;
    let mut limits = BoundaryLimits::default();
    if let Some(cost) = f.take("cost") {
        let mut cost_fields = Fields::of(&cost, schema::COST_LIMITS.keys)?;
        if let Some(n) = cost_fields.take("per_task_usd_max") {
            limits.per_task_usd_max = Some(usd_field(n.node, &n.path)?);
        }
        if let Some(n) = cost_fields.take("per_day_usd_max") {
            limits.per_day_usd_max = Some(usd_field(n.node, &n.path)?);
        }
        cost_fields.finish()?;
    }
    if let Some(time) = f.take("time") {
        let mut time_fields = Fields::of(&time, schema::TIME_LIMITS.keys)?;
        if let Some(n) = time_fields.take("per_task_max") {
            limits.per_task_max = Some(duration_field(n.node, &n.path)?);
        }
        time_fields.finish()?;
    }
    if let Some(calls) = f.take("tool_calls") {
        let mut call_fields = Fields::of(&calls, schema::TOOL_CALL_LIMITS.keys)?;
        if let Some(n) = call_fields.take("per_task_max") {
            limits.tool_calls_per_task_max = Some(u32_field(n.node, &n.path)?);
        }
        call_fields.finish()?;
    }
    f.finish()?;
    Ok(limits)
}

fn string_node(node: &Node, path: &FieldPath) -> Result<String, SchemaError> {
    scalar_str(node, path).map(str::to_owned)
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

    #[test]
    fn unknown_fields_are_rejected_at_every_level() {
        use crate::manifest::error::SchemaErrorKind;
        for (from, to) in [
            ("kind: AgentBoundary", "kind: AgentBoundary\nextra: true"),
            (
                "  owner: team:platform",
                "  owner: team:platform\n  extra: true",
            ),
            ("  deny:", "  extra: true\n  deny:"),
            (
                "  irreversible_requires_approval: true",
                "  extra: true\n  irreversible_requires_approval: true",
            ),
            ("  cost:", "  extra: true\n  cost:"),
            (
                "    per_task_usd_max: 5.00",
                "    extra: true\n    per_task_usd_max: 5.00",
            ),
        ] {
            let err = parse(&EXAMPLE.replace(from, to)).unwrap_err();
            assert_eq!(err.kind, SchemaErrorKind::UnknownField, "{to}");
        }

        let with_obs = format!(
            "{EXAMPLE}observability:\n  traces:\n    allow_formats: [jsonl]\n    extra: true\n"
        );
        let err = parse(&with_obs).unwrap_err();
        assert_eq!(err.kind, SchemaErrorKind::UnknownField);

        let with_context = format!("{EXAMPLE}context:\n  memory:\n    extra: true\n");
        let err = parse(&with_context).unwrap_err();
        assert_eq!(err.kind, SchemaErrorKind::UnknownField);
    }
}
