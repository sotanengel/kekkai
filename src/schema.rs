//! JSON Schema generation from [`crate::manifest::schema_def`].

use serde_json::{Map, Value, json};

use crate::manifest::schema_def::{
    self, BOUNDARY_SCHEMA_URL, Cond, DefaultValue, HARNESS_SCHEMA_URL, JSON_SCHEMA_DIALECT, Kind,
    Mapping, Prop,
};

/// Pretty-printed harness schema, including a trailing newline.
#[must_use]
pub fn harness_schema_pretty() -> String {
    pretty(&harness_schema())
}

/// Pretty-printed boundary schema, including a trailing newline.
#[must_use]
pub fn boundary_schema_pretty() -> String {
    pretty(&boundary_schema())
}

/// Harness JSON Schema document.
#[must_use]
pub fn harness_schema() -> Value {
    document(
        HARNESS_SCHEMA_URL,
        "kekkai harness.yaml",
        &schema_def::harness::ROOT,
    )
}

/// Boundary JSON Schema document.
#[must_use]
pub fn boundary_schema() -> Value {
    document(
        BOUNDARY_SCHEMA_URL,
        "kekkai boundary.yaml",
        &schema_def::boundary::ROOT,
    )
}

fn pretty(value: &Value) -> String {
    let mut text = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_owned());
    text.push('\n');
    text
}

fn document(id: &str, title: &str, mapping: &Mapping) -> Value {
    let mut schema = mapping_schema(mapping);
    if let Value::Object(map) = &mut schema {
        map.insert("$schema".to_owned(), json!(JSON_SCHEMA_DIALECT));
        map.insert("$id".to_owned(), json!(id));
        map.insert("title".to_owned(), json!(title));
    }
    schema
}

fn mapping_schema(mapping: &Mapping) -> Value {
    let mut properties = Map::new();
    for prop in mapping.properties {
        properties.insert(prop.name.to_owned(), prop_schema(prop));
    }
    let mut schema = Map::new();
    schema.insert("type".to_owned(), json!("object"));
    schema.insert("description".to_owned(), json!(mapping.description));
    schema.insert("additionalProperties".to_owned(), json!(false));
    schema.insert("properties".to_owned(), Value::Object(properties));
    if !mapping.required.is_empty() {
        schema.insert("required".to_owned(), json!(mapping.required));
    }
    if !mapping.all_of.is_empty() {
        schema.insert(
            "allOf".to_owned(),
            Value::Array(mapping.all_of.iter().map(cond_schema).collect()),
        );
    }
    Value::Object(schema)
}

fn prop_schema(prop: &Prop) -> Value {
    let mut schema = kind_schema(prop.kind);
    if let Value::Object(map) = &mut schema {
        map.insert("description".to_owned(), json!(prop.description));
        if let Some(default) = prop.default {
            map.insert("default".to_owned(), default_json(default));
        }
    }
    schema
}

fn default_json(default: DefaultValue) -> Value {
    match default {
        DefaultValue::Str(value) => json!(value),
        DefaultValue::Bool(value) => json!(value),
        DefaultValue::Int(value) => json!(value),
        DefaultValue::EmptyArray => json!([]),
    }
}

fn kind_schema(kind: Kind) -> Value {
    match kind {
        Kind::Const(value) => json!({ "type": "string", "const": value }),
        Kind::String => json!({ "type": "string" }),
        Kind::NonEmptyString | Kind::Preset => json!({ "type": "string", "minLength": 1 }),
        Kind::Bool => json!({ "type": "boolean" }),
        Kind::Integer { minimum, maximum } => {
            let mut schema = Map::new();
            schema.insert("type".to_owned(), json!("integer"));
            if let Some(minimum) = minimum {
                schema.insert("minimum".to_owned(), json!(minimum));
            }
            if let Some(maximum) = maximum {
                schema.insert("maximum".to_owned(), json!(maximum));
            }
            Value::Object(schema)
        }
        Kind::Number => json!({ "type": "number" }),
        Kind::Enum(id) => json!({ "type": "string", "enum": id.values() }),
        Kind::Object(mapping) => mapping_schema(mapping),
        Kind::Array(item) => json!({ "type": "array", "items": kind_schema(*item) }),
        Kind::Command => json!({
            "oneOf": [
                { "type": "string" },
                { "type": "array", "items": { "type": "string" }, "minItems": 1 }
            ]
        }),
        Kind::Argv => json!({
            "type": "array",
            "items": { "type": "string" },
            "minItems": 1
        }),
        Kind::RuleId => json!({ "type": "string", "enum": schema_def::rule_id_values() }),
    }
}

fn cond_schema(cond: &Cond) -> Value {
    let mut if_props = Map::new();
    let matcher = if let Some(equals) = cond.equals {
        json!({ "const": equals })
    } else {
        json!({ "enum": cond.one_of })
    };
    if_props.insert(cond.property.to_owned(), matcher);
    let mut if_schema = Map::new();
    if_schema.insert("properties".to_owned(), Value::Object(if_props));
    if cond.require_property {
        if_schema.insert("required".to_owned(), json!([cond.property]));
    }

    let mut schema = Map::new();
    schema.insert("if".to_owned(), Value::Object(if_schema));
    if let Some(then) = branch(cond.then_required, cond.then_forbidden) {
        schema.insert("then".to_owned(), then);
    }
    if let Some(else_branch) = branch(cond.else_required, cond.else_forbidden) {
        schema.insert("else".to_owned(), else_branch);
    }
    Value::Object(schema)
}

fn branch(required: &[&str], forbidden: &[&str]) -> Option<Value> {
    if required.is_empty() && forbidden.is_empty() {
        return None;
    }
    let mut schema = Map::new();
    if !required.is_empty() {
        schema.insert("required".to_owned(), json!(required));
    }
    if !forbidden.is_empty() {
        let mut properties = Map::new();
        for key in forbidden {
            properties.insert((*key).to_owned(), json!(false));
        }
        schema.insert("properties".to_owned(), Value::Object(properties));
    }
    Some(Value::Object(schema))
}
