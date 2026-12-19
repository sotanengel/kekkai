//! Generated user docs: `docs/manifest.md` and `docs/rules.md`.
//!
//! The tables are produced from `schema_def` and `RuleId`. After an
//! intended change, regenerate with
//! `KEKKAI_UPDATE_DOCS=1 cargo test --test docs committed_docs_match_generator`
//! and review the diff.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use kekkai::diagnostic::RuleId;
use kekkai::docs;
use kekkai::manifest::schema_def::{self, Kind, Mapping};

const MANIFEST_DOC: &str = "docs/manifest.md";
const RULES_DOC: &str = "docs/rules.md";

fn repo_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn read_repo(relative: &str) -> String {
    fs::read_to_string(repo_path(relative))
        .unwrap_or_else(|err| panic!("{relative} must exist: {err}"))
}

fn maybe_update(relative: &str, generated: &str) -> String {
    let path = repo_path(relative);
    if std::env::var_os("KEKKAI_UPDATE_DOCS").is_some() {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, generated).unwrap();
        return generated.to_owned();
    }
    read_repo(relative)
}

fn collect_field_names(mapping: &Mapping, names: &mut Vec<String>) {
    for prop in mapping.properties {
        names.push(prop.name.to_owned());
        match prop.kind {
            Kind::Object(child) => collect_field_names(child, names),
            Kind::Array(Kind::Object(child)) => collect_field_names(child, names),
            _ => {}
        }
    }
}

#[test]
fn committed_docs_match_generator() {
    let manifest = docs::manifest_markdown();
    let rules = docs::rules_markdown();
    let committed_manifest = maybe_update(MANIFEST_DOC, &manifest);
    let committed_rules = maybe_update(RULES_DOC, &rules);
    assert_eq!(
        committed_manifest, manifest,
        "docs/manifest.md drifted; regenerate with KEKKAI_UPDATE_DOCS=1"
    );
    assert_eq!(
        committed_rules, rules,
        "docs/rules.md drifted; regenerate with KEKKAI_UPDATE_DOCS=1"
    );
}

#[test]
fn generated_manifest_lists_every_schema_field() {
    let text = docs::manifest_markdown();
    let mut names = Vec::new();
    for mapping in schema_def::HARNESS_MAPPINGS
        .iter()
        .chain(schema_def::BOUNDARY_MAPPINGS.iter())
        .copied()
    {
        collect_field_names(mapping, &mut names);
        assert!(
            text.contains(mapping.description),
            "manifest docs must include mapping description {:?}",
            mapping.description
        );
    }
    names.sort();
    names.dedup();
    for name in names {
        assert!(
            text.contains(&format!(".{name}`")) || text.contains(&format!("`{name}`")),
            "generated manifest docs must list field `{name}`"
        );
    }
}

#[test]
fn generated_rules_list_every_rule_id() {
    let text = docs::rules_markdown();
    for rule in RuleId::ALL {
        let id = rule.to_string();
        assert!(text.contains(&id), "docs/rules.md must list {id}");
        assert!(
            text.contains(rule.title()),
            "docs/rules.md must include the CLI title for {id}"
        );
        assert!(
            !rule.meaning().is_empty() && !rule.cause().is_empty() && !rule.fix().is_empty(),
            "{id} must carry meaning, cause, and fix text"
        );
        assert!(
            text.contains(rule.meaning()),
            "{id} meaning missing from docs"
        );
        assert!(text.contains(rule.cause()), "{id} cause missing from docs");
        assert!(text.contains(rule.fix()), "{id} fix missing from docs");
    }
    assert!(text.contains("HARNESS-E019"));
    assert!(text.contains("HARNESS-W023"));
}

#[test]
fn design_doc_points_at_generated_tables_and_is_not_user_facing() {
    let design = read_repo("docs/agent-harness-cli-design.md");
    assert!(
        design.contains("利用者向けではない") || design.contains("not for users"),
        "design doc must say it is not user-facing"
    );
    assert!(
        design.contains("docs/manifest.md"),
        "design doc must link to docs/manifest.md"
    );
    assert!(
        design.contains("docs/rules.md"),
        "design doc must link to docs/rules.md"
    );
    assert!(
        !design.contains("| フィールド | 型 |"),
        "design doc must not keep the old field tables"
    );
    assert!(
        !design.contains("| ID | severity |"),
        "design doc must not keep the old rule table"
    );
}

#[test]
fn readme_links_to_generated_docs() {
    let readme = read_repo("README.md");
    assert!(
        readme.contains("docs/manifest.md"),
        "README must link to docs/manifest.md"
    );
    assert!(
        readme.contains("docs/rules.md"),
        "README must link to docs/rules.md"
    );
}
