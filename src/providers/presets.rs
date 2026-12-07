//! Backend presets: defaults for well-known servers and clouds.
//! Owned by the OpenAI-compatible / Ollama providers workstream.

use crate::config::ProviderKind;
use crate::net::NetworkScope;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preset {
    pub id: &'static str,
    pub display_name: &'static str,
    pub kind: ProviderKind,
    pub default_base_url: &'static str,
    pub network_scope: NetworkScope,
    pub is_local: bool,
    pub requires_api_key: bool,
}

const fn preset(
    id: &'static str,
    display_name: &'static str,
    kind: ProviderKind,
    default_base_url: &'static str,
    network_scope: NetworkScope,
    requires_api_key: bool,
) -> Preset {
    Preset {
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
    }
}

use NetworkScope::{Loopback, Public};
use ProviderKind::{Anthropic, Ollama, OpenaiCompat};

static PRESETS: &[Preset] = &[
    preset(
        "ollama",
        "Ollama",
        Ollama,
        "http://127.0.0.1:11434",
        Loopback,
        false,
    ),
    preset(
        "llamacpp",
        "llama.cpp server",
        OpenaiCompat,
        "http://127.0.0.1:8080/v1",
        Loopback,
        false,
    ),
    preset(
        "vllm",
        "vLLM",
        OpenaiCompat,
        "http://127.0.0.1:8000/v1",
        Loopback,
        false,
    ),
    preset(
        "lmstudio",
        "LM Studio",
        OpenaiCompat,
        "http://127.0.0.1:1234/v1",
        Loopback,
        false,
    ),
    preset(
        "localai",
        "LocalAI",
        OpenaiCompat,
        "http://127.0.0.1:8080/v1",
        Loopback,
        false,
    ),
    preset(
        "openai",
        "OpenAI",
        OpenaiCompat,
        "https://api.openai.com/v1",
        Public,
        true,
    ),
    preset(
        "azure",
        "Azure OpenAI",
        OpenaiCompat,
        "https://example.openai.azure.com/openai/v1",
        Public,
        true,
    ),
    preset(
        "openrouter",
        "OpenRouter",
        OpenaiCompat,
        "https://openrouter.ai/api/v1",
        Public,
        true,
    ),
    preset(
        "groq",
        "Groq",
        OpenaiCompat,
        "https://api.groq.com/openai/v1",
        Public,
        true,
    ),
    preset(
        "fireworks",
        "Fireworks AI",
        OpenaiCompat,
        "https://api.fireworks.ai/inference/v1",
        Public,
        true,
    ),
    preset(
        "together",
        "Together AI",
        OpenaiCompat,
        "https://api.together.xyz/v1",
        Public,
        true,
    ),
    preset(
        "gemini_openai",
        "Google Gemini (OpenAI compatible)",
        OpenaiCompat,
        "https://generativelanguage.googleapis.com/v1beta/openai",
        Public,
        true,
    ),
    preset(
        "generic_openai",
        "Generic OpenAI compatible",
        OpenaiCompat,
        "http://127.0.0.1:8000/v1",
        Loopback,
        false,
    ),
    preset(
        "anthropic",
        "Anthropic",
        Anthropic,
        "https://api.anthropic.com",
        Public,
        true,
    ),
];

pub fn presets() -> &'static [Preset] {
    PRESETS
}

pub fn find(id: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|preset| preset.id == id)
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
}
