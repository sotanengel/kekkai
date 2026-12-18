//! Fixed inject routes for built-in and custom presets.
//!
//! The secret is read through [`InjectionMaterial`]. That is an environment
//! variable today. A later source, such as a token exchanged at the proxy,
//! can be added as another variant without a new manifest field.

use crate::manifest::interpolation::EnvVarName;
use crate::manifest::model::{
    Credential, CredentialSource, Draft, HeaderFormat, Inject, Manifest, PresetName, ProxyPreset,
};

/// Placeholder written into the agent. Not a credential.
pub(crate) const PLACEHOLDER: &str = "kekkai-placeholder";

/// Listener that terminates CONNECT.
pub(crate) const CONNECT_PORT: u16 = 10_000;

/// Listener that injects credentials. Never published on the host.
pub(crate) const INJECT_PORT: u16 = 10_001;

/// Agent-home directory for Codex. Not the project directory.
pub(crate) const CODEX_HOME: &str = "/kekkai/codex";

/// CA bundle inside `envoyproxy/envoy:v1.40.2` (checked in that image).
///
/// Headers removed on every inject route before the declared header is
/// written. `cookie` is included because a session cookie is a credential.
/// A preset whose declared header is `cookie` still injects: removal runs
/// first, then `OVERWRITE_IF_EXISTS_OR_ADD` writes the proxy value. Callers
/// cannot shrink this list.
pub(crate) const CREDENTIAL_HEADERS_TO_REMOVE: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "x-api-token",
    "api-token",
    "x-auth-token",
    "auth-token",
    "proxy-authorization",
    "cookie",
];
pub(crate) const UPSTREAM_CA: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Where the proxy reads the real credential from.
pub(crate) struct InjectionMaterial {
    /// Host environment variable interpolated into the proxy container.
    pub env: EnvVarName,
}

impl InjectionMaterial {
    /// Env-backed credentials only. File and vault references are not injected.
    pub(crate) fn from_credential(credential: &Credential) -> Option<Self> {
        match &credential.source {
            CredentialSource::Env { var } => Some(Self { env: var.clone() }),
            CredentialSource::File { .. } | CredentialSource::VaultRef { .. } => None,
        }
    }
}

/// One reverse-proxy route whose upstream is fixed by the preset.
pub(crate) struct InjectRoute {
    /// `KEKKAI_CRED_*` name on the proxy process.
    pub kekkai_env: String,
    /// Host variable that supplies the real value (`${NAME}` in compose).
    pub source_env: String,
    /// Header name, lower case.
    pub header: String,
    /// Header value with `%ENVIRONMENT(...)%` already substituted for `{value}`.
    pub header_value: String,
    /// Headers removed before the real value is added.
    pub remove_headers: Vec<String>,
    /// Fixed upstream host.
    pub upstream_host: String,
    /// Fixed upstream port.
    pub upstream_port: u16,
    /// Prefix on the inject listener, such as `/anthropic`.
    pub path_prefix: String,
    /// Base URL written to the agent, when the tool reads an environment variable.
    pub base_url: Option<String>,
    /// Environment variable that receives `base_url`.
    pub base_url_env: Option<String>,
    /// Environment variable that receives [`PLACEHOLDER`].
    pub placeholder_env: String,
    /// Codex reads `openai_base_url` from [`CODEX_HOME`], not from an env var.
    pub codex: bool,
}

/// Routes for credentials that can be injected. Gemini and incomplete presets are skipped.
pub(crate) fn inject_routes(manifest: &Manifest<Draft>) -> Vec<InjectRoute> {
    let mut routes = Vec::new();
    for credential in &manifest.credentials {
        if credential.inject != Inject::EgressProxy {
            continue;
        }
        let Some(preset) = &credential.preset else {
            continue;
        };
        let Some(material) = InjectionMaterial::from_credential(credential) else {
            continue;
        };
        let Some(route) = resolve(manifest, credential, preset, &material) else {
            continue;
        };
        routes.push(route);
    }
    routes
}

/// The proxy needs an external network when anything may leave the host.
pub(crate) fn needs_external_network(manifest: &Manifest<Draft>) -> bool {
    !manifest.runtime.network.egress.is_empty() || !inject_routes(manifest).is_empty()
}

/// Codex home file. `None` when no Codex preset is injected.
pub(crate) fn codex_config(routes: &[InjectRoute]) -> Option<String> {
    if routes.iter().any(|route| route.codex) {
        Some("openai_base_url = \"http://egress-proxy:10001/openai/v1\"\n".to_owned())
    } else {
        None
    }
}

fn resolve(
    manifest: &Manifest<Draft>,
    credential: &Credential,
    preset: &PresetName,
    material: &InjectionMaterial,
) -> Option<InjectRoute> {
    let spec = match preset {
        PresetName::ClaudeCode => Spec::claude(),
        PresetName::Codex => Spec::codex(),
        PresetName::GeminiCli => return None,
        PresetName::Custom(name) => {
            let found = manifest
                .proxy_presets
                .iter()
                .find(|item| &item.name == name)?;
            Spec::custom(found)
        }
    };
    let kekkai_env = format!(
        "KEKKAI_CRED_{}",
        credential
            .name
            .as_str()
            .replace('-', "_")
            .to_ascii_uppercase()
    );
    let substitution = format!("%ENVIRONMENT({kekkai_env})%");
    let header_value = format!(
        "{}{substitution}{}",
        spec.format.prefix(),
        spec.format.suffix()
    );
    let mut remove_headers: Vec<String> = CREDENTIAL_HEADERS_TO_REMOVE
        .iter()
        .map(|header| (*header).to_owned())
        .collect();
    if !remove_headers.iter().any(|header| header == &spec.header) {
        remove_headers.push(spec.header.clone());
    }
    Some(InjectRoute {
        kekkai_env,
        source_env: material.env.as_str().to_owned(),
        header: spec.header,
        header_value,
        remove_headers,
        upstream_host: spec.upstream_host,
        upstream_port: spec.upstream_port,
        path_prefix: spec.path_prefix,
        base_url: spec.base_url,
        base_url_env: spec.base_url_env,
        placeholder_env: spec.placeholder_env,
        codex: spec.codex,
    })
}

struct Spec {
    header: String,
    format: HeaderFormat,
    upstream_host: String,
    upstream_port: u16,
    path_prefix: String,
    base_url: Option<String>,
    base_url_env: Option<String>,
    placeholder_env: String,
    codex: bool,
}

impl Spec {
    fn claude() -> Self {
        Self {
            header: "x-api-key".to_owned(),
            format: HeaderFormat::from_parts("", ""),
            upstream_host: "api.anthropic.com".to_owned(),
            upstream_port: 443,
            path_prefix: "/anthropic".to_owned(),
            base_url: Some(format!("http://egress-proxy:{INJECT_PORT}/anthropic")),
            base_url_env: Some("ANTHROPIC_BASE_URL".to_owned()),
            placeholder_env: "ANTHROPIC_API_KEY".to_owned(),
            codex: false,
        }
    }

    fn codex() -> Self {
        Self {
            header: "authorization".to_owned(),
            format: HeaderFormat::from_parts("Bearer ", ""),
            upstream_host: "api.openai.com".to_owned(),
            upstream_port: 443,
            path_prefix: "/openai".to_owned(),
            base_url: None,
            base_url_env: None,
            placeholder_env: "OPENAI_API_KEY".to_owned(),
            codex: true,
        }
    }

    fn custom(preset: &ProxyPreset) -> Self {
        Self {
            header: preset.header.clone(),
            format: preset.format.clone(),
            upstream_host: preset.upstream.text().as_str().to_owned(),
            upstream_port: preset.port.get(),
            path_prefix: preset.path_prefix.clone(),
            base_url: Some(format!(
                "http://egress-proxy:{INJECT_PORT}{}",
                preset.path_prefix
            )),
            base_url_env: Some(preset.base_url_env.as_str().to_owned()),
            placeholder_env: preset.placeholder_env.as_str().to_owned(),
            codex: false,
        }
    }
}
