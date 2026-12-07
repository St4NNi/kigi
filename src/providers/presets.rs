//! Backend presets: defaults for well-known servers and clouds.
//! Owned by the OpenAI-compatible / Ollama providers workstream.

use crate::config::ProviderKind;
use crate::net::NetworkScope;

/// How a backend expects its API key. The key always travels in a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStyle {
    /// `Authorization: Bearer <key>`.
    Bearer,
    /// The key in a named header, for example Azure `api-key`.
    ApiKeyHeader(&'static str),
    /// Never send a key.
    None,
}

/// Wire behaviors that differ between OpenAI-compatible servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialectFlags {
    pub auth_style: AuthStyle,
    /// Accepts `stream_options.include_usage` on streaming requests.
    pub supports_include_usage: bool,
    /// Delta fields that carry reasoning text, in priority order.
    pub reasoning_fields: &'static [&'static str],
    /// Body field for the output token cap (OpenAI reasoning models reject `max_tokens`).
    pub max_tokens_field: &'static str,
    /// Azure `/openai/deployments/{model}/...?api-version=` URLs.
    pub azure_deployment_urls: bool,
    /// Health path below the server root; empty means "list models".
    pub health_path: &'static str,
    /// llama.cpp `/slots`.
    pub supports_slots: bool,
    /// llama.cpp `/props`.
    pub supports_props: bool,
}

/// Defaults for one well-known backend. `network_scope` and `is_local` are
/// the defaults a new backend from this preset starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub kind: ProviderKind,
    pub default_base_url: &'static str,
    pub network_scope: NetworkScope,
    pub is_local: bool,
    pub requires_api_key: bool,
    pub flags: DialectFlags,
}

/// Name kept for callers written against the first preset table.
pub type Preset = PresetSpec;

const REASONING_FIELDS: &[&str] = &["reasoning_content", "reasoning"];

const BASE: DialectFlags = DialectFlags {
    auth_style: AuthStyle::Bearer,
    supports_include_usage: true,
    reasoning_fields: REASONING_FIELDS,
    max_tokens_field: "max_tokens",
    azure_deployment_urls: false,
    health_path: "",
    supports_slots: false,
    supports_props: false,
};

const OPENAI: DialectFlags = DialectFlags {
    max_tokens_field: "max_completion_tokens",
    ..BASE
};

const fn preset(
    id: &'static str,
    display_name: &'static str,
    kind: ProviderKind,
    default_base_url: &'static str,
    network_scope: NetworkScope,
    requires_api_key: bool,
    flags: DialectFlags,
) -> PresetSpec {
    PresetSpec {
        id,
        display_name,
        kind,
        default_base_url,
        network_scope,
        is_local: matches!(
            network_scope,
            NetworkScope::Loopback | NetworkScope::Private
        ),
        requires_api_key,
        flags,
    }
}

use NetworkScope::{Loopback, Public};
use ProviderKind::{Anthropic, Ollama, OpenaiCompat};

const GENERIC: PresetSpec = preset(
    "generic_openai",
    "Generic OpenAI compatible",
    OpenaiCompat,
    "http://127.0.0.1:8000/v1",
    Loopback,
    false,
    BASE,
);

static PRESETS: &[PresetSpec] = &[
    preset(
        "ollama",
        "Ollama",
        Ollama,
        "http://127.0.0.1:11434",
        Loopback,
        false,
        DialectFlags {
            health_path: "/api/version",
            ..BASE
        },
    ),
    preset(
        "llamacpp",
        "llama.cpp server",
        OpenaiCompat,
        "http://127.0.0.1:8080/v1",
        Loopback,
        false,
        DialectFlags {
            health_path: "/health",
            supports_slots: true,
            supports_props: true,
            ..BASE
        },
    ),
    preset(
        "vllm",
        "vLLM",
        OpenaiCompat,
        "http://127.0.0.1:8000/v1",
        Loopback,
        false,
        DialectFlags {
            health_path: "/health",
            ..BASE
        },
    ),
    preset(
        "lmstudio",
        "LM Studio",
        OpenaiCompat,
        "http://127.0.0.1:1234/v1",
        Loopback,
        false,
        BASE,
    ),
    preset(
        "localai",
        "LocalAI",
        OpenaiCompat,
        "http://127.0.0.1:8080/v1",
        Loopback,
        false,
        DialectFlags {
            supports_include_usage: false,
            ..BASE
        },
    ),
    preset(
        "openai",
        "OpenAI",
        OpenaiCompat,
        "https://api.openai.com/v1",
        Public,
        true,
        OPENAI,
    ),
    preset(
        "azure",
        "Azure OpenAI",
        OpenaiCompat,
        "https://example.openai.azure.com",
        Public,
        true,
        DialectFlags {
            auth_style: AuthStyle::ApiKeyHeader("api-key"),
            azure_deployment_urls: true,
            ..OPENAI
        },
    ),
    preset(
        "openrouter",
        "OpenRouter",
        OpenaiCompat,
        "https://openrouter.ai/api/v1",
        Public,
        true,
        DialectFlags {
            reasoning_fields: &["reasoning", "reasoning_content"],
            ..BASE
        },
    ),
    preset(
        "groq",
        "Groq",
        OpenaiCompat,
        "https://api.groq.com/openai/v1",
        Public,
        true,
        BASE,
    ),
    preset(
        "fireworks",
        "Fireworks AI",
        OpenaiCompat,
        "https://api.fireworks.ai/inference/v1",
        Public,
        true,
        BASE,
    ),
    preset(
        "together",
        "Together AI",
        OpenaiCompat,
        "https://api.together.xyz/v1",
        Public,
        true,
        BASE,
    ),
    preset(
        "gemini_openai",
        "Google Gemini (OpenAI compatible)",
        OpenaiCompat,
        "https://generativelanguage.googleapis.com/v1beta/openai",
        Public,
        true,
        BASE,
    ),
    GENERIC,
    preset(
        "anthropic",
        "Anthropic",
        Anthropic,
        "https://api.anthropic.com",
        Public,
        true,
        DialectFlags {
            auth_style: AuthStyle::ApiKeyHeader("x-api-key"),
            ..BASE
        },
    ),
];

pub fn all_presets() -> &'static [PresetSpec] {
    PRESETS
}

pub fn presets() -> &'static [PresetSpec] {
    PRESETS
}

pub fn find(id: &str) -> Option<&'static PresetSpec> {
    PRESETS.iter().find(|preset| preset.id == id)
}

/// The named preset, or `generic_openai` for no name or an unknown name.
pub fn lookup_preset(name: Option<&str>) -> PresetSpec {
    name.and_then(find).copied().unwrap_or(GENERIC)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_ids_are_unique_and_urls_parse() {
        let mut ids: Vec<&str> = presets().iter().map(|p| p.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), presets().len());
        for preset in presets() {
            assert!(
                url::Url::parse(preset.default_base_url).is_ok(),
                "{}",
                preset.id
            );
        }
        assert_eq!(
            find("vllm").map(|p| p.kind),
            Some(ProviderKind::OpenaiCompat)
        );
        assert!(find("ollama").is_some_and(|p| p.is_local));
    }

    #[test]
    fn flags_match_the_servers() {
        let azure = lookup_preset(Some("azure"));
        assert_eq!(azure.flags.auth_style, AuthStyle::ApiKeyHeader("api-key"));
        assert!(azure.flags.azure_deployment_urls);
        assert_eq!(azure.flags.max_tokens_field, "max_completion_tokens");

        let llamacpp = lookup_preset(Some("llamacpp"));
        assert_eq!(llamacpp.flags.health_path, "/health");
        assert!(llamacpp.flags.supports_slots && llamacpp.flags.supports_props);
        assert!(llamacpp.is_local);
        assert_eq!(llamacpp.network_scope, NetworkScope::Loopback);

        assert_eq!(lookup_preset(Some("vllm")).flags.health_path, "/health");
        assert!(lookup_preset(Some("openai")).flags.supports_include_usage);
        assert!(!lookup_preset(Some("openai")).is_local);
        assert_eq!(
            lookup_preset(Some("openrouter")).flags.reasoning_fields[0],
            "reasoning"
        );
        assert_eq!(all_presets().len(), presets().len());
    }

    #[test]
    fn unknown_names_fall_back_to_generic() {
        assert_eq!(lookup_preset(None).id, "generic_openai");
        assert_eq!(lookup_preset(Some("nope")).id, "generic_openai");
        assert_eq!(lookup_preset(Some("groq")).id, "groq");
    }
}
