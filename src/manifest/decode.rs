//! Turns a YAML tree into a [`Manifest<Draft>`], checking the schema.
//!
//! Every mapping is checked for unknown keys first, so a misspelled key is
//! reported as such instead of silently falling back to a default. The
//! first structural problem stops decoding.

use super::error::SchemaError;
use super::model::{Draft, Manifest};
use super::yaml::Node;

/// Decodes and checks a manifest.
///
/// # Errors
///
/// Returns the first structural schema violation.
pub fn decode(root: &Node) -> Result<Manifest<Draft>, SchemaError> {
    let _ = root;
    Err(SchemaError::new(
        super::error::SchemaErrorKind::Internal,
        super::path::FieldPath::root(),
        None,
        "",
        "",
    ))
}

#[cfg(test)]
mod tests {
    use crate::diagnostic::RuleId;
    use crate::manifest::error::{Location, SchemaError, SchemaErrorKind as Kind};
    use crate::manifest::interpolation::Text;
    use crate::manifest::model::{
        Approval, ApprovalDefault, Backend, CommandSpec, CredentialSource, Dns, Draft, FsAccess,
        Inject, InputTrust, Lifetime, Manifest, MountMode, NetworkAccess, Provider, Purpose,
        Reversibility, Scope, ToolSource,
    };
    use crate::manifest::parse_manifest;
    use crate::manifest::path::FieldPath;
    use crate::manifest::values::Name;

    const SAFE: &str = include_str!("../../tests/fixtures/safe.yaml");
    const BROKEN: &str = include_str!("../../tests/fixtures/broken.yaml");
    const MINIMAL: &str = include_str!("../../tests/fixtures/minimal.yaml");

    const SAFE_WAIVERS: &str =
        "waivers: []                  # §6.4。例外許可は理由と期限つきでここに書く";
    const WAIVER: &str = "waivers:
  - rule: HARNESS-E005
    path: runtime.network.egress[1]
    reason: 社内プロキシ配下のサブドメインが不定のため
    expires: 2027-03-31
    approved_by: platform-team";

    /// The safe example with a waiver, so that every object appears once.
    fn full() -> String {
        replace_line(SAFE, SAFE_WAIVERS, WAIVER)
    }

    fn decode(text: &str) -> Manifest<Draft> {
        match parse_manifest(text) {
            Ok(parsed) => parsed.manifest,
            Err(err) => panic!("unexpected schema error: {err:?}"),
        }
    }

    fn error(text: &str) -> SchemaError {
        match parse_manifest(text) {
            Ok(parsed) => panic!("expected a schema error, got {:?}", parsed.manifest),
            Err(err) => err,
        }
    }

    #[track_caller]
    fn assert_error(text: &str, kind: Kind, path: &str) -> SchemaError {
        let err = error(text);
        assert_eq!(
            (err.kind, err.path.to_string().as_str()),
            (kind, path),
            "{err:#?}"
        );
        assert!(!err.reason.is_empty(), "{err:#?}");
        assert!(!err.fix.is_empty(), "{err:#?}");
        err
    }

    #[track_caller]
    fn replace_line(base: &str, old: &str, new: &str) -> String {
        let mut found = false;
        let mut out = String::new();
        for line in base.lines() {
            if !found && line == old {
                found = true;
                if !new.is_empty() {
                    out.push_str(new);
                    out.push('\n');
                }
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
        assert!(found, "line not found: {old:?}");
        out
    }

    #[track_caller]
    fn insert_after(base: &str, anchor: &str, new: &str) -> String {
        replace_line(base, anchor, &format!("{anchor}\n{new}"))
    }

    fn text(raw: &str) -> Text {
        Text::parse(raw).unwrap()
    }

    fn argv(source: &ToolSource<CommandSpec>) -> Vec<String> {
        match source {
            ToolSource::Mcp {
                command: CommandSpec::Argv(argv),
            }
            | ToolSource::Local {
                command: CommandSpec::Argv(argv),
            } => std::iter::once(&argv.program)
                .chain(&argv.args)
                .map(|t| t.as_str().to_owned())
                .collect(),
            other => panic!("expected an argv command, got {other:?}"),
        }
    }

    #[test]
    fn safe_example_metadata_and_model_follow_the_manifest() {
        let m = decode(SAFE);

        assert_eq!(m.metadata.name.as_str(), "doc-summarizer");
        assert_eq!(
            m.metadata.description.as_str(),
            "社内文書検索と要約。外部送信は承認必須。"
        );

        assert_eq!(m.model.provider, Provider::Anthropic);
        assert_eq!(m.model.name.as_str(), "claude-sonnet-4-5");
        assert_eq!(
            m.model.credential.as_ref().map(Name::as_str),
            Some("anthropic-api-key")
        );
        assert_eq!(m.model.endpoint, None);
    }

    #[test]
    fn safe_example_runtime_follows_the_manifest() {
        let m = decode(SAFE);
        let runtime = &m.runtime;
        assert_eq!(runtime.backend, Backend::Docker);
        assert_eq!(
            runtime.image.text().as_str(),
            "ghcr.io/example/agent-runtime:1.4.0"
        );
        assert_eq!(runtime.resources.cpu.millis(), 1000);
        assert_eq!(runtime.resources.memory.bytes(), 2 << 30);
        assert_eq!(runtime.resources.timeout.seconds(), 1800);
        assert_eq!(runtime.filesystem.workspace.path.as_str(), "./workspace");
        assert_eq!(runtime.filesystem.workspace.mode, FsAccess::ReadWrite);
        assert_eq!(runtime.filesystem.mounts.len(), 1);
        assert_eq!(runtime.filesystem.mounts[0].path.as_str(), "./docs");
        assert_eq!(runtime.filesystem.mounts[0].mode, MountMode::ReadOnly);
        assert_eq!(runtime.filesystem.tmp_size.bytes(), 512 << 20);
        let egress = &runtime.network.egress;
        assert_eq!(egress.len(), 2);
        assert_eq!(egress[0].host.text().as_str(), "api.anthropic.com");
        assert_eq!(egress[0].port.get(), 443);
        assert_eq!(egress[0].purpose, Purpose::ModelApi);
        assert_eq!(egress[1].host.text().as_str(), "slack.com");
        assert_eq!(egress[1].purpose.to_string(), "tool:slack-draft");
        assert_eq!(runtime.network.dns, Dns::Restricted);
    }

    #[test]
    fn safe_example_tools_follow_the_manifest() {
        let m = decode(SAFE);
        assert_eq!(m.tools.len(), 2);
        let search = &m.tools[0];
        assert_eq!(search.name.as_str(), "doc-search");
        assert_eq!(argv(&search.source), ["doc-search-mcp", "--readonly"]);
        assert_eq!(search.permissions.filesystem, FsAccess::ReadOnly);
        assert_eq!(search.permissions.network, NetworkAccess::NoNetwork);
        assert_eq!(search.permissions.irreversible, Reversibility::Reversible);
        assert_eq!(search.input_trust, InputTrust::Trusted);
        assert!(search.credentials.is_empty());
        assert_eq!(search.approval, Approval::NotRequired);
        let draft = &m.tools[1];
        assert_eq!(draft.name.as_str(), "slack-draft");
        assert_eq!(argv(&draft.source), ["slack-mcp"]);
        assert_eq!(draft.permissions.filesystem, FsAccess::NoAccess);
        assert_eq!(draft.permissions.network, NetworkAccess::EgressDeclared);
        assert_eq!(draft.permissions.irreversible, Reversibility::Irreversible);
        assert_eq!(
            draft
                .credentials
                .iter()
                .map(Name::as_str)
                .collect::<Vec<_>>(),
            ["slack-bot-token"]
        );
        assert_eq!(draft.approval, Approval::Required);
        assert!(draft.requires_scope.is_empty());
    }

    #[test]
    fn safe_example_credentials_and_approvals_follow_the_manifest() {
        let m = decode(SAFE);
        assert_eq!(m.credentials.len(), 2);
        let key = &m.credentials[0];
        assert_eq!(key.name.as_str(), "anthropic-api-key");
        assert!(
            matches!(&key.source, CredentialSource::Env { var } if var.as_str() == "ANTHROPIC_API_KEY")
        );
        assert_eq!(key.scope, Scope("model-api".into()));
        assert_eq!(key.lifetime, Lifetime::Session);
        assert_eq!(key.inject, Inject::EgressProxy);
        let token = &m.credentials[1];
        assert_eq!(token.scope.0, "slack:chat:write:draft-only");
        assert!(
            matches!(token.lifetime, Lifetime::ShortLived { max_ttl } if max_ttl.seconds() == 3600)
        );

        assert_eq!(
            m.approvals.default,
            ApprovalDefault::RequiredForIrreversible
        );
        assert_eq!(m.approvals.approvers, [text("team:platform")]);
        assert_eq!(m.approvals.timeout.seconds(), 86_400);
    }

    #[test]
    fn safe_example_limits_verification_and_boundary_follow_the_manifest() {
        let m = decode(SAFE);
        let limits = m.limits.as_ref().unwrap();
        assert!((limits.cost.per_task_usd.unwrap().get() - 2.0).abs() < f64::EPSILON);
        assert!((limits.cost.per_day_usd.unwrap().get() - 50.0).abs() < f64::EPSILON);
        assert_eq!(limits.time.per_task.unwrap().seconds(), 1800);
        assert_eq!(limits.tool_calls.per_task, 200);

        assert_eq!(
            m.verification.policy_tests.as_ref().map(Text::as_str),
            Some("./tests/policy/")
        );
        assert_eq!(
            m.verification.injection_tests.as_ref().map(Text::as_str),
            Some("./tests/injection/")
        );
        let eval = m.verification.eval.as_ref().unwrap();
        assert_eq!(eval.command.program.as_str(), "promptfoo");
        assert_eq!(
            eval.command
                .args
                .iter()
                .map(Text::as_str)
                .collect::<Vec<_>>(),
            ["eval", "-c", "eval.yaml"]
        );
        assert!(eval.required_on_permission_increase);

        assert_eq!(
            m.boundary.as_ref().map(|b| b.reference.as_str()),
            Some("./boundary.yaml")
        );
        assert!(m.waivers.is_empty());
    }

    #[test]
    fn waivers_and_optional_tool_fields_are_read() {
        let text = insert_after(
            &full(),
            "    approval: required       # required | none。irreversible=trueなら必須",
            "    requires_scope: [\"slack:chat:write:draft-only\"]\n    description: Slackの下書きを作る",
        );
        let m = decode(&text);
        assert_eq!(
            m.tools[1].requires_scope,
            [Scope("slack:chat:write:draft-only".into())]
        );
        assert_eq!(m.tools[1].description.as_str(), "Slackの下書きを作る");

        let waiver = &m.waivers[0];
        assert_eq!(waiver.rule, RuleId::EgressWildcard);
        assert_eq!(waiver.path.to_string(), "runtime.network.egress[1]");
        assert_eq!(waiver.reason, "社内プロキシ配下のサブドメインが不定のため");
        assert_eq!(waiver.expires.to_string(), "2027-03-31");
        assert_eq!(waiver.approved_by, "platform-team");
    }

    #[test]
    fn minimal_manifest_gets_safe_defaults() {
        let m = decode(MINIMAL);
        assert_eq!(m.metadata.description.as_str(), "");
        assert_eq!(m.model.provider, Provider::Local);
        assert_eq!(m.model.credential, None);
        assert_eq!(m.runtime.resources.cpu.millis(), 1000);
        assert_eq!(m.runtime.resources.memory.bytes(), 2 << 30);
        assert_eq!(m.runtime.filesystem.workspace.path.as_str(), "./workspace");
        assert_eq!(m.runtime.filesystem.workspace.mode, FsAccess::ReadWrite);
        assert!(m.runtime.filesystem.mounts.is_empty());
        assert_eq!(m.runtime.filesystem.tmp_size.bytes(), 512 << 20);
        assert!(m.runtime.network.egress.is_empty());
        assert_eq!(m.runtime.network.dns, Dns::Restricted);
        assert!(m.tools.is_empty());
        assert!(m.credentials.is_empty());
        assert_eq!(
            m.approvals.default,
            ApprovalDefault::RequiredForIrreversible
        );
        assert!(m.approvals.approvers.is_empty());
        assert_eq!(m.approvals.timeout.seconds(), 86_400);
        let limits = m.limits.as_ref().unwrap();
        assert!((limits.cost.per_task_usd.unwrap().get() - 1.0).abs() < f64::EPSILON);
        assert_eq!(limits.cost.per_day_usd, None);
        assert_eq!(limits.tool_calls.per_task, 200);
        assert_eq!(m.verification.policy_tests, None);
        assert_eq!(m.verification.injection_tests, None);
        assert_eq!(m.verification.eval, None);
        assert_eq!(m.boundary, None);
        assert!(m.waivers.is_empty());
    }

    #[test]
    fn omitted_tool_fields_default_to_the_safe_side() {
        let m = decode(&format!(
            "{MINIMAL}tools:\n  - name: fetcher\n    source: local\n    command: [fetch]\n"
        ));
        let tool = &m.tools[0];
        assert_eq!(argv(&tool.source), ["fetch"]);
        assert_eq!(tool.permissions.filesystem, FsAccess::NoAccess);
        assert_eq!(tool.permissions.network, NetworkAccess::NoNetwork);
        assert_eq!(tool.permissions.irreversible, Reversibility::Reversible);
        assert_eq!(tool.input_trust, InputTrust::Untrusted);
        assert!(tool.credentials.is_empty());
        assert_eq!(tool.approval, Approval::NotRequired);
        assert!(tool.requires_scope.is_empty());
        assert_eq!(tool.description.as_str(), "");
    }

    #[test]
    fn omitted_mount_egress_credential_and_eval_fields_get_defaults() {
        let text = insert_after(
            MINIMAL,
            "    timeout: 30m",
            "  filesystem:\n    mounts:\n      - path: ./data\n  network:\n    egress:\n      - host: api.example.com\n        purpose: model-api",
        );
        let text = format!(
            "{text}credentials:\n  - name: key\n    source: env\n    env: KEY\n    scope: model-api\nverification:\n  eval:\n    command: [run-eval]\n"
        );
        let m = decode(&text);
        assert_eq!(m.runtime.filesystem.mounts[0].mode, MountMode::ReadOnly);
        assert_eq!(m.runtime.network.egress[0].port.get(), 443);
        assert_eq!(m.credentials[0].lifetime, Lifetime::Session);
        assert_eq!(m.credentials[0].inject, Inject::EgressProxy);
        assert!(m.verification.eval.unwrap().required_on_permission_increase);
    }

    #[test]
    fn broken_example_is_structurally_valid_and_keeps_its_defects() {
        let m = decode(BROKEN);
        assert_eq!(m.limits, None);
        assert_eq!(
            m.tools[0].source,
            ToolSource::Mcp {
                command: CommandSpec::Shell(text("mail-mcp --all"))
            }
        );
        assert_eq!(argv(&m.tools[1].source), ["slack-mcp", "send"]);
        assert_eq!(m.tools[1].approval, Approval::NotRequired);
        assert_eq!(m.tools[1].input_trust, InputTrust::Untrusted);
        assert_eq!(m.runtime.filesystem.mounts[0].path.as_str(), "~/.ssh");
        assert_eq!(m.runtime.filesystem.mounts[0].mode, MountMode::ReadWrite);
        assert_eq!(
            m.runtime.network.egress[0].host.text().as_str(),
            "*.example.com"
        );
        assert_eq!(m.runtime.network.egress[0].port.get(), 443);
        assert_eq!(m.credentials[1].scope.0, "gmail:full-access");
        assert_eq!(m.credentials[0].inject, Inject::Env);
    }

    #[test]
    fn unknown_fields_are_rejected_at_every_level() {
        let full = full();
        for (anchor, line, path) in [
            ("kind: AgentEnvironment", "extra: 1", "extra"),
            ("  name: doc-summarizer", "  labels: {}", "metadata.labels"),
            ("metadata:", "  <<: {}", "metadata.<<"),
            (
                "  name: claude-sonnet-4-5",
                "  temperature: 0",
                "model.temperature",
            ),
            (
                "  backend: docker",
                "  backend_config: {}",
                "runtime.backend_config",
            ),
            ("    memory: 2Gi", "    gpu: \"1\"", "runtime.resources.gpu"),
            (
                "    tmp_size: 512Mi",
                "    tmpsize: 1Gi",
                "runtime.filesystem.tmpsize",
            ),
            (
                "      path: ./workspace",
                "      readonly: true",
                "runtime.filesystem.workspace.readonly",
            ),
            (
                "      - path: ./docs",
                "        recursive: true",
                "runtime.filesystem.mounts[0].recursive",
            ),
            ("  network:", "    proxy: none", "runtime.network.proxy"),
            (
                "        purpose: tool:slack-draft",
                "        protocol: tcp",
                "runtime.network.egress[1].protocol",
            ),
            (
                "    command: [\"doc-search-mcp\", \"--readonly\"]",
                "    input_trsut: untrusted",
                "tools[0].input_trsut",
            ),
            (
                "      network: egress-declared",
                "      shell: true",
                "tools[1].permissions.shell",
            ),
            (
                "    max_ttl: 1h",
                "    value: xoxb-123",
                "credentials[1].value",
            ),
            (
                "  default: required-for-irreversible",
                "  bypass: true",
                "approvals.bypass",
            ),
            ("limits:", "  memory: 1Gi", "limits.memory"),
            (
                "    per_day_usd: 50.00",
                "    per_month_usd: 100",
                "limits.cost.per_month_usd",
            ),
            ("  time:", "    per_day: 8h", "limits.time.per_day"),
            (
                "  tool_calls:",
                "    per_day: 1000",
                "limits.tool_calls.per_day",
            ),
            ("verification:", "  skip: true", "verification.skip"),
            (
                "    required_on_permission_increase: true",
                "    timeout: 1h",
                "verification.eval.timeout",
            ),
            ("boundary:", "  inline: {}", "boundary.inline"),
            (
                "    approved_by: platform-team",
                "    scope: all",
                "waivers[0].scope",
            ),
        ] {
            assert_error(&insert_after(&full, anchor, line), Kind::UnknownField, path);
        }
    }

    #[test]
    fn unknown_field_points_at_the_key_and_suggests_the_intended_one() {
        let text = insert_after(
            SAFE,
            "    command: [\"doc-search-mcp\", \"--readonly\"]",
            "    input_trsut: untrusted",
        );
        let err = assert_error(&text, Kind::UnknownField, "tools[0].input_trsut");
        assert_eq!(
            err.location,
            Some(Location {
                line: 42,
                column: 5
            })
        );
        assert!(err.reason.contains("input_trsut"), "{}", err.reason);
        assert!(err.fix.contains("input_trust"), "{}", err.fix);
    }

    #[test]
    fn duplicate_keys_are_rejected_through_the_whole_pipeline() {
        let text = insert_after(
            SAFE,
            "    input_trust: trusted     # trusted | untrusted",
            "    input_trust: untrusted",
        );
        assert_error(&text, Kind::DuplicateKey, "tools[0].input_trust");
    }

    #[test]
    fn values_outside_each_enum_are_rejected() {
        for (old, new, path) in [
            (
                "  provider: anthropic        # openai | anthropic | local | custom",
                "  provider: gemini",
                "model.provider",
            ),
            (
                "  backend: docker",
                "  backend: kubernetes",
                "runtime.backend",
            ),
            ("  backend: docker", "  backend: Docker", "runtime.backend"),
            (
                "      mode: read-write       # read-only | read-write | none",
                "      mode: write",
                "runtime.filesystem.workspace.mode",
            ),
            (
                "        mode: read-only",
                "        mode: none",
                "runtime.filesystem.mounts[0].mode",
            ),
            (
                "    dns: restricted          # restricted | open。既定restricted",
                "    dns: closed",
                "runtime.network.dns",
            ),
            (
                "    source: mcp              # mcp | local | http",
                "    source: grpc",
                "tools[0].source",
            ),
            (
                "      filesystem: read-only",
                "      filesystem: rw",
                "tools[0].permissions.filesystem",
            ),
            (
                "      network: none",
                "      network: all",
                "tools[0].permissions.network",
            ),
            (
                "    input_trust: trusted     # trusted | untrusted",
                "    input_trust: semi",
                "tools[0].input_trust",
            ),
            (
                "    approval: required       # required | none。irreversible=trueなら必須",
                "    approval: optional",
                "tools[1].approval",
            ),
            (
                "    source: env              # env | file | vault-ref",
                "    source: keychain",
                "credentials[0].source",
            ),
            (
                "    lifetime: session        # session | short-lived | long-lived",
                "    lifetime: forever",
                "credentials[0].lifetime",
            ),
            (
                "    inject: egress-proxy     # egress-proxy | env | file",
                "    inject: header",
                "credentials[0].inject",
            ),
            (
                "  default: required-for-irreversible",
                "  default: never",
                "approvals.default",
            ),
        ] {
            assert_error(&replace_line(SAFE, old, new), Kind::InvalidEnum, path);
        }
    }

    #[test]
    fn enum_error_lists_the_allowed_values_and_suggests_the_closest() {
        let err = assert_error(
            &replace_line(SAFE, "  backend: docker", "  backend: Docker"),
            Kind::InvalidEnum,
            "runtime.backend",
        );
        assert!(err.reason.contains("Docker"), "{}", err.reason);
        assert!(err.fix.contains("docker"), "{}", err.fix);

        let err = assert_error(
            &replace_line(SAFE, "      network: none", "      network: all"),
            Kind::InvalidEnum,
            "tools[0].permissions.network",
        );
        assert!(err.reason.contains("egress-declared"), "{}", err.reason);
    }

    #[test]
    fn yaml_1_1_booleans_are_not_booleans() {
        let err = assert_error(
            &replace_line(SAFE, "      irreversible: false", "      irreversible: no"),
            Kind::TypeMismatch,
            "tools[0].permissions.irreversible",
        );
        assert!(err.reason.contains("no"), "{}", err.reason);
        assert!(err.fix.contains("false"), "{}", err.fix);

        assert_error(
            &replace_line(
                SAFE,
                "      irreversible: true     # 外部送信に相当する",
                "      irreversible: on",
            ),
            Kind::TypeMismatch,
            "tools[1].permissions.irreversible",
        );

        let m = decode(&replace_line(
            SAFE,
            "  name: claude-sonnet-4-5",
            "  name: on",
        ));
        assert_eq!(m.model.name.as_str(), "on");
        let m = decode(&replace_line(SAFE, "  name: doc-summarizer", "  name: no"));
        assert_eq!(m.metadata.name.as_str(), "no");
    }

    #[test]
    fn values_of_the_wrong_type_are_rejected() {
        for (old, new, path) in [
            (
                "      irreversible: true     # 外部送信に相当する",
                "      irreversible: \"true\"",
                "tools[1].permissions.irreversible",
            ),
            (
                "        port: 443",
                "        port: \"443\"",
                "runtime.network.egress[0].port",
            ),
            (
                "    per_task_usd: 2.00       # 必須",
                "    per_task_usd: \"2.00\"",
                "limits.cost.per_task_usd",
            ),
            ("    cpu: \"1\"", "    cpu: 1", "runtime.resources.cpu"),
            ("  name: claude-sonnet-4-5", "  name: 5", "model.name"),
            (
                "    credentials: []",
                "    credentials: slack-bot-token",
                "tools[0].credentials",
            ),
            (
                "    per_task: 200",
                "    per_task: 2.5",
                "limits.tool_calls.per_task",
            ),
            (
                "  description: 社内文書検索と要約。外部送信は承認必須。",
                "  description:",
                "metadata.description",
            ),
            (
                "  approvers: [\"team:platform\"]",
                "  approvers: team:platform",
                "approvals.approvers",
            ),
            (
                "    command: [\"slack-mcp\"]",
                "    command: {program: slack-mcp}",
                "tools[1].command",
            ),
            (
                "    command: [\"slack-mcp\"]",
                "    command: [slack-mcp, 8080]",
                "tools[1].command[1]",
            ),
        ] {
            assert_error(&replace_line(SAFE, old, new), Kind::TypeMismatch, path);
        }
        assert_error(
            &format!("{MINIMAL}tools: {{}}\n"),
            Kind::TypeMismatch,
            "tools",
        );
        assert_error(
            &format!("{MINIMAL}credentials: none\n"),
            Kind::TypeMismatch,
            "credentials",
        );
        assert_error(
            &MINIMAL.replace(
                "metadata:\n  name: minimal-agent\n",
                "metadata: minimal-agent\n",
            ),
            Kind::TypeMismatch,
            "metadata",
        );
        let without_limits = MINIMAL.split("limits:").next().unwrap();
        assert_error(
            &format!("{without_limits}limits:\n"),
            Kind::TypeMismatch,
            "limits",
        );
        assert_error("- a\n", Kind::TypeMismatch, "");
        assert_error("~\n", Kind::Empty, "");
    }

    #[test]
    fn type_error_on_a_number_suggests_quoting() {
        let err = assert_error(
            &replace_line(SAFE, "    cpu: \"1\"", "    cpu: 1"),
            Kind::TypeMismatch,
            "runtime.resources.cpu",
        );
        assert!(err.reason.contains("整数"), "{}", err.reason);
        assert!(err.fix.contains("\"1\""), "{}", err.fix);
    }

    /// (line, replacement, path) of values with the right type but the wrong form.
    const MALFORMED: &[(&str, &str, &str)] = &[
        (
            "    timeout: 30m             # 1タスクの上限時間。必須",
            "    timeout: 30 minutes",
            "runtime.resources.timeout",
        ),
        (
            "    memory: 2Gi",
            "    memory: 2GB",
            "runtime.resources.memory",
        ),
        (
            "    tmp_size: 512Mi",
            "    tmp_size: 0Mi",
            "runtime.filesystem.tmp_size",
        ),
        ("    cpu: \"1\"", "    cpu: \"0\"", "runtime.resources.cpu"),
        (
            "        port: 443",
            "        port: 0",
            "runtime.network.egress[0].port",
        ),
        (
            "        port: 443",
            "        port: 70000",
            "runtime.network.egress[0].port",
        ),
        (
            "  name: doc-summarizer",
            "  name: Doc_Summarizer",
            "metadata.name",
        ),
        (
            "  - name: doc-search",
            "  - name: Doc Search",
            "tools[0].name",
        ),
        (
            "  - name: anthropic-api-key",
            "  - name: Anthropic",
            "credentials[0].name",
        ),
        (
            "  credential: anthropic-api-key",
            "  credential: Anthropic",
            "model.credential",
        ),
        (
            "    credentials: [slack-bot-token]",
            "    credentials: [Slack]",
            "tools[1].credentials[0]",
        ),
        (
            "        purpose: model-api",
            "        purpose: model",
            "runtime.network.egress[0].purpose",
        ),
        (
            "        purpose: tool:slack-draft",
            "        purpose: tools:slack-draft",
            "runtime.network.egress[1].purpose",
        ),
        (
            "        purpose: tool:slack-draft",
            "        purpose: tool:Slack_Draft",
            "runtime.network.egress[1].purpose",
        ),
        (
            "  image: ghcr.io/example/agent-runtime:1.4.0",
            "  image: ghcr.io/example/agent-runtime",
            "runtime.image",
        ),
        (
            "      - host: api.anthropic.com",
            "      - host: https://api.anthropic.com",
            "runtime.network.egress[0].host",
        ),
        (
            "    env: ANTHROPIC_API_KEY",
            "    env: 1BAD",
            "credentials[0].env",
        ),
        (
            "    max_ttl: 1h",
            "    max_ttl: 1 hour",
            "credentials[1].max_ttl",
        ),
        (
            "    per_task_usd: 2.00       # 必須",
            "    per_task_usd: .inf",
            "limits.cost.per_task_usd",
        ),
        (
            "    per_task: 200",
            "    per_task: -1",
            "limits.tool_calls.per_task",
        ),
        ("  timeout: 24h", "  timeout: forever", "approvals.timeout"),
        (
            "    command: [\"slack-mcp\"]",
            "    command: []",
            "tools[1].command",
        ),
        (
            "    command: [\"slack-mcp\"]",
            "    command: [\"\"]",
            "tools[1].command[0]",
        ),
        (
            "    scope: model-api",
            "    scope: \"\"",
            "credentials[0].scope",
        ),
        (
            "  approvers: [\"team:platform\"]",
            "  approvers: [\"\"]",
            "approvals.approvers[0]",
        ),
        (
            "  ref: ./boundary.yaml       # §3.2.7。組織・チームの上限。planでsubset解析する",
            "  ref: \"\"",
            "boundary.ref",
        ),
        (
            "    expires: 2027-03-31",
            "    expires: 2027-02-30",
            "waivers[0].expires",
        ),
        (
            "  - rule: HARNESS-E005",
            "  - rule: HARNESS-E999",
            "waivers[0].rule",
        ),
        (
            "  - rule: HARNESS-E005",
            "  - rule: E005",
            "waivers[0].rule",
        ),
        (
            "    path: runtime.network.egress[1]",
            "    path: tools[slack-send]",
            "waivers[0].path",
        ),
        (
            "    reason: 社内プロキシ配下のサブドメインが不定のため",
            "    reason: \"\"",
            "waivers[0].reason",
        ),
    ];

    #[test]
    fn malformed_values_are_rejected() {
        let full = full();
        for &(old, new, path) in MALFORMED {
            let base = if path.starts_with("waivers") {
                full.as_str()
            } else {
                SAFE
            };
            assert_error(&replace_line(base, old, new), Kind::InvalidValue, path);
        }
        assert_error(
            &format!("{MINIMAL}tools:\n  - name: api\n    source: http\n    url: example.com\n"),
            Kind::InvalidValue,
            "tools[0].url",
        );
    }

    #[test]
    fn conditionally_required_fields_are_enforced() {
        assert_error(
            &replace_line(MINIMAL, "  provider: local", "  provider: openai"),
            Kind::MissingField,
            "model.credential",
        );
        for (tool, kind, path) in [
            ("    source: mcp\n", Kind::MissingField, "tools[0].command"),
            (
                "    source: local\n",
                Kind::MissingField,
                "tools[0].command",
            ),
            ("    source: http\n", Kind::MissingField, "tools[0].url"),
            (
                "    source: http\n    url: https://x.example\n    command: [x]\n",
                Kind::ForbiddenField,
                "tools[0].command",
            ),
            (
                "    source: mcp\n    command: [x]\n    url: https://x.example\n",
                Kind::ForbiddenField,
                "tools[0].url",
            ),
        ] {
            assert_error(&format!("{MINIMAL}tools:\n  - name: t\n{tool}"), kind, path);
        }
        for (credential, kind, path) in [
            (
                "    source: env\n",
                Kind::MissingField,
                "credentials[0].env",
            ),
            (
                "    source: file\n",
                Kind::MissingField,
                "credentials[0].path",
            ),
            (
                "    source: vault-ref\n",
                Kind::MissingField,
                "credentials[0].ref",
            ),
            (
                "    source: env\n    env: K\n    path: ./k\n",
                Kind::ForbiddenField,
                "credentials[0].path",
            ),
            (
                "    source: file\n    path: ./k\n    env: K\n",
                Kind::ForbiddenField,
                "credentials[0].env",
            ),
            (
                "    source: env\n    env: K\n    lifetime: short-lived\n",
                Kind::MissingField,
                "credentials[0].max_ttl",
            ),
            (
                "    source: env\n    env: K\n    max_ttl: 1h\n",
                Kind::ForbiddenField,
                "credentials[0].max_ttl",
            ),
            (
                "    source: env\n    env: K\n    lifetime: long-lived\n    max_ttl: 1h\n",
                Kind::ForbiddenField,
                "credentials[0].max_ttl",
            ),
        ] {
            assert_error(
                &format!("{MINIMAL}credentials:\n  - name: k\n    scope: s\n{credential}"),
                kind,
                path,
            );
        }
        assert_error(
            &insert_after(
                SAFE,
                "  name: claude-sonnet-4-5",
                "  endpoint: https://proxy.example.com",
            ),
            Kind::ForbiddenField,
            "model.endpoint",
        );
        let custom = insert_after(
            &replace_line(
                SAFE,
                "  provider: anthropic        # openai | anthropic | local | custom",
                "  provider: custom",
            ),
            "  name: claude-sonnet-4-5",
            "  endpoint: https://llm.internal.example/v1",
        );
        let m = decode(&custom);
        assert_eq!(
            m.model.endpoint.as_ref().map(|u| u.text().as_str()),
            Some("https://llm.internal.example/v1")
        );
    }

    #[test]
    fn required_fields_are_enforced() {
        let full = full();
        for (line, path) in [
            (
                "        purpose: model-api",
                "runtime.network.egress[0].purpose",
            ),
            (
                "      - host: api.anthropic.com",
                "runtime.network.egress[0].host",
            ),
            (
                "    timeout: 30m             # 1タスクの上限時間。必須",
                "runtime.resources.timeout",
            ),
            ("  name: doc-summarizer", "metadata.name"),
            (
                "  provider: anthropic        # openai | anthropic | local | custom",
                "model.provider",
            ),
            ("  name: claude-sonnet-4-5", "model.name"),
            (
                "  image: ghcr.io/example/agent-runtime:1.4.0",
                "runtime.image",
            ),
            ("  backend: docker", "runtime.backend"),
            ("    scope: model-api", "credentials[0].scope"),
            (
                "    source: mcp              # mcp | local | http",
                "tools[0].source",
            ),
            (
                "    command: [\"promptfoo\", \"eval\", \"-c\", \"eval.yaml\"]",
                "verification.eval.command",
            ),
            (
                "  ref: ./boundary.yaml       # §3.2.7。組織・チームの上限。planでsubset解析する",
                "boundary.ref",
            ),
            ("  - rule: HARNESS-E005", "waivers[0].rule"),
            ("    path: runtime.network.egress[1]", "waivers[0].path"),
            (
                "    reason: 社内プロキシ配下のサブドメインが不定のため",
                "waivers[0].reason",
            ),
            ("    expires: 2027-03-31", "waivers[0].expires"),
            ("    approved_by: platform-team", "waivers[0].approved_by"),
        ] {
            let text = match line {
                "      - host: api.anthropic.com" => replace_line(&full, line, "      - port: 443")
                    .replace(
                        "      - port: 443\n        port: 443\n",
                        "      - port: 443\n",
                    ),
                "  - rule: HARNESS-E005" => replace_line(&full, line, "  - expires: 2027-03-31")
                    .replace("    expires: 2027-03-31\n", ""),
                _ => replace_line(&full, line, ""),
            };
            assert_error(&text, Kind::MissingField, path);
        }
        assert_error(
            &MINIMAL.replace("  resources:\n    timeout: 30m\n", ""),
            Kind::MissingField,
            "runtime.resources",
        );
        for section in ["metadata", "model", "runtime"] {
            assert_error(
                &remove_section(MINIMAL, section),
                Kind::MissingField,
                section,
            );
        }
    }

    /// Removes a top-level key and its indented block.
    fn remove_section(base: &str, key: &str) -> String {
        let header = format!("{key}:");
        let mut skipping = false;
        let mut out = String::new();
        for line in base.lines() {
            if line == header {
                skipping = true;
                continue;
            }
            if skipping && line.starts_with(' ') {
                continue;
            }
            skipping = false;
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    #[test]
    fn api_version_and_kind_must_match() {
        let err = assert_error(
            &replace_line(SAFE, "apiVersion: harness/v1", "apiVersion: harness/v2"),
            Kind::ApiVersion,
            "apiVersion",
        );
        assert!(err.reason.contains("harness/v2"), "{}", err.reason);
        assert!(err.fix.contains("harness/v1"), "{}", err.fix);
        assert_error(
            &replace_line(SAFE, "apiVersion: harness/v1", ""),
            Kind::MissingField,
            "apiVersion",
        );
        let err = assert_error(
            &replace_line(SAFE, "kind: AgentEnvironment", "kind: AgentBoundary"),
            Kind::Kind,
            "kind",
        );
        assert!(err.fix.contains("AgentEnvironment"), "{}", err.fix);
        assert_error(
            &replace_line(SAFE, "kind: AgentEnvironment", ""),
            Kind::MissingField,
            "kind",
        );
        let v2_with_new_field = insert_after(
            &replace_line(SAFE, "apiVersion: harness/v1", "apiVersion: harness/v2"),
            "kind: AgentEnvironment",
            "sandbox: {}",
        );
        assert_error(&v2_with_new_field, Kind::ApiVersion, "apiVersion");
    }

    #[test]
    fn interpolation_is_checked_and_limited_to_free_text() {
        let m = decode(&replace_line(
            SAFE,
            "  image: ghcr.io/example/agent-runtime:1.4.0",
            "  image: ghcr.io/example/agent-runtime:${env:AGENT_TAG}",
        ));
        assert!(m.runtime.image.text().has_interpolation());
        let m = decode(&replace_line(
            SAFE,
            "    command: [\"doc-search-mcp\", \"--readonly\"]",
            "    command: [\"doc-search-mcp\", \"--token-file=${env:TOKEN_FILE}\"]",
        ));
        assert_eq!(
            argv(&m.tools[0].source)[1],
            "--token-file=${env:TOKEN_FILE}"
        );

        for (old, new, path) in [
            ("  name: claude-sonnet-4-5", "  name: ${HOME}", "model.name"),
            (
                "    command: [\"doc-search-mcp\", \"--readonly\"]",
                "    command: [\"doc-search-mcp\", \"${TOKEN}\"]",
                "tools[0].command[1]",
            ),
            (
                "      path: ./workspace",
                "      path: ./${env:}",
                "runtime.filesystem.workspace.path",
            ),
            (
                "  name: doc-summarizer",
                "  name: ${env:AGENT_NAME}",
                "metadata.name",
            ),
            (
                "    scope: model-api",
                "    scope: ${env:SCOPE}",
                "credentials[0].scope",
            ),
            (
                "        purpose: tool:slack-draft",
                "        purpose: tool:${env:TOOL}",
                "runtime.network.egress[1].purpose",
            ),
            (
                "    dns: restricted          # restricted | open。既定restricted",
                "    dns: ${env:DNS}",
                "runtime.network.dns",
            ),
            (
                "    env: ANTHROPIC_API_KEY",
                "    env: ${env:KEY_VAR}",
                "credentials[0].env",
            ),
            (
                "    credentials: [slack-bot-token]",
                "    credentials: [\"${env:CRED}\"]",
                "tools[1].credentials[0]",
            ),
            (
                "    timeout: 30m             # 1タスクの上限時間。必須",
                "    timeout: ${env:TIMEOUT}",
                "runtime.resources.timeout",
            ),
        ] {
            let err = assert_error(&replace_line(SAFE, old, new), Kind::Interpolation, path);
            assert!(err.reason.contains("${"), "{}", err.reason);
        }
        assert_error(
            &replace_line(
                &full(),
                "    reason: 社内プロキシ配下のサブドメインが不定のため",
                "    reason: ${env:REASON}",
            ),
            Kind::Interpolation,
            "waivers[0].reason",
        );
    }

    #[test]
    fn names_must_be_unique() {
        assert_error(
            &replace_line(SAFE, "  - name: slack-draft", "  - name: doc-search"),
            Kind::DuplicateName,
            "tools[1].name",
        );
        assert_error(
            &replace_line(
                SAFE,
                "  - name: slack-bot-token",
                "  - name: anthropic-api-key",
            ),
            Kind::DuplicateName,
            "credentials[1].name",
        );
    }

    #[test]
    fn complete_form_requires_limits_and_argv_commands() {
        let complete = decode(SAFE).to_complete().unwrap();
        assert!((complete.limits.cost.per_task_usd.get() - 2.0).abs() < f64::EPSILON);
        assert_eq!(complete.limits.time.per_task.seconds(), 1800);
        match &complete.tools[0].source {
            ToolSource::Mcp { command } => assert_eq!(command.program.as_str(), "doc-search-mcp"),
            other => panic!("unexpected source {other:?}"),
        }
        assert_eq!(complete.metadata, decode(SAFE).metadata);

        assert_eq!(decode(BROKEN).to_complete(), None);

        let without_limits = MINIMAL.split("limits:").next().unwrap();
        assert_eq!(
            decode(&format!(
                "{without_limits}limits:\n  cost:\n    per_task_usd: 1\n"
            ))
            .to_complete(),
            None
        );

        let limits = "limits:\n  cost:\n    per_task_usd: 1\n  time:\n    per_task: 30m\n";
        let shell_only = BROKEN.replace("# limits が丸ごと欠落\n", limits);
        assert!(decode(&shell_only).limits.is_some());
        assert_eq!(decode(&shell_only).to_complete(), None);

        let fixed = shell_only.replace(
            "command: \"mail-mcp --all\"",
            "command: [\"mail-mcp\", \"--all\"]",
        );
        assert!(decode(&fixed).to_complete().is_some());
    }

    #[test]
    fn errors_name_the_offending_value() {
        let err = error(&replace_line(SAFE, "    memory: 2Gi", "    memory: 2GB"));
        assert!(err.reason.contains("2GB"), "{}", err.reason);
        assert!(err.fix.contains("2Gi"), "{}", err.fix);
        assert_eq!(
            err.path,
            FieldPath::root()
                .field("runtime")
                .field("resources")
                .field("memory")
        );
        assert_eq!(
            err.location,
            Some(Location {
                line: 18,
                column: 13
            })
        );
    }
}
