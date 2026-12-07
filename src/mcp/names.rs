//! `{slug}__{tool}` name mapping (at most 64 characters).
//! Owned by the MCP hub, gateway and web search workstream.
//!
//! Exposed names fit the 64 character function name limit of OpenAI-style
//! APIs. Names are resolved through [`NameTable`], never by splitting on `__`.

use std::collections::HashMap;

use serde_json::Value;

use crate::db::mcp::McpServer;
use crate::error::AppError;
use crate::ids::McpServerId;

/// Longest exposed tool name.
pub const MAX_QUALIFIED_LEN: usize = 64;
/// Longest server slug.
pub const MAX_SLUG_LEN: usize = 24;
/// Separator between slug and tool name.
pub const SEPARATOR: &str = "__";
/// Hex characters of the BLAKE3 suffix added to altered tool names.
const SUFFIX_LEN: usize = 8;

/// Checks a server slug: 1 to 24 characters of `[a-z0-9_-]`, no `__`, and
/// no trailing `_` (which would let `a_` + `__x` collide with `a` + `___x`).
pub fn validate_slug(slug: &str) -> Result<(), AppError> {
    if slug.is_empty() || slug.len() > MAX_SLUG_LEN {
        return Err(AppError::bad_request(format!(
            "slug must have 1 to {MAX_SLUG_LEN} characters"
        )));
    }
    if !slug
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(AppError::bad_request(
            "slug may only contain a-z, 0-9, '_' and '-'",
        ));
    }
    if slug.contains(SEPARATOR) || slug.ends_with('_') {
        return Err(AppError::bad_request(
            "slug must not contain '__' or end with '_'",
        ));
    }
    Ok(())
}

/// Replaces every character outside `[A-Za-z0-9_-]` with `_`.
pub fn sanitize_tool(name: &str) -> String {
    let sanitized: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "tool".to_owned()
    } else {
        sanitized
    }
}

/// The exposed name of `tool` on server `slug`. When sanitizing changed the
/// tool name or the result is too long, the tool part is shortened and gets
/// an 8 character BLAKE3 suffix of the original name, so it stays unique.
pub fn qualified_name(slug: &str, tool: &str) -> String {
    let sanitized = sanitize_tool(tool);
    let plain = format!("{slug}{SEPARATOR}{sanitized}");
    if sanitized == tool && plain.len() <= MAX_QUALIFIED_LEN {
        return plain;
    }
    let hash = blake3::hash(tool.as_bytes()).to_hex();
    let suffix = &hash.as_str()[..SUFFIX_LEN];
    let budget = MAX_QUALIFIED_LEN.saturating_sub(slug.len() + SEPARATOR.len() + 1 + SUFFIX_LEN);
    // Sanitized names are ASCII, so byte slicing is safe.
    let prefix = &sanitized[..sanitized.len().min(budget)];
    format!("{slug}{SEPARATOR}{prefix}_{suffix}")
}

/// Writes `value` as JSON with object keys sorted at every level.
fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                if let Some(item) = map.get(key) {
                    write_canonical(item, out);
                }
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// JSON text with recursively sorted keys and no insignificant whitespace.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

/// Hex BLAKE3 hash over the canonical JSON of a tool definition. Any change
/// to the name, title, description, input schema or annotations changes it.
pub fn definition_hash(
    name: &str,
    title: Option<&str>,
    description: &str,
    input_schema: &Value,
    annotations: &Value,
) -> String {
    let definition = serde_json::json!({
        "name": name,
        "title": title,
        "description": description,
        "input_schema": input_schema,
        "annotations": annotations,
    });
    blake3::hash(canonical_json(&definition).as_bytes())
        .to_hex()
        .to_string()
}

/// The hash chat approvals pin: `definition_hash` bound to the server's
/// endpoint (ID, transport, URL, network scope, config key and headers), so
/// an approval never carries over to a moved server.
pub fn endpoint_bound_hash(definition_hash: &str, server: &McpServer) -> String {
    let endpoint = serde_json::json!([
        server.id.as_str(),
        server.transport.as_str(),
        server.url,
        server.network_scope.as_str(),
        server.config_key,
        server.headers,
        definition_hash,
    ]);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kigi/mcp-pin/v1\0");
    hasher.update(canonical_json(&endpoint).as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Where an exposed name points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolTarget {
    pub server_id: McpServerId,
    pub tool_name: String,
}

/// Lookup from exposed names to upstream tools. Ambiguous names resolve to
/// nothing, so a collision can never route a call to the wrong server.
#[derive(Debug, Default)]
pub struct NameTable {
    entries: HashMap<String, Option<ToolTarget>>,
}

impl NameTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a tool and returns its exposed name.
    pub fn insert(&mut self, slug: &str, server_id: &McpServerId, tool_name: &str) -> String {
        let name = qualified_name(slug, tool_name);
        let target = ToolTarget {
            server_id: server_id.clone(),
            tool_name: tool_name.to_owned(),
        };
        match self.entries.get_mut(&name) {
            Some(existing) if existing.as_ref() != Some(&target) => {
                tracing::warn!(name = %name, "ambiguous MCP tool name disabled");
                *existing = None;
            }
            Some(_) => {}
            None => {
                self.entries.insert(name.clone(), Some(target));
            }
        }
        name
    }

    pub fn resolve(&self, qualified: &str) -> Option<&ToolTarget> {
        self.entries.get(qualified).and_then(Option::as_ref)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn slugs_are_validated() {
        for ok in ["a", "search", "git-hub", "fs_2", "x".repeat(24).as_str()] {
            assert!(validate_slug(ok).is_ok(), "{ok}");
        }
        for bad in ["", "A", "a b", "a.b", "a__b", "a_", "x".repeat(25).as_str()] {
            assert!(validate_slug(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn simple_names_are_kept() {
        assert_eq!(qualified_name("gh", "list_issues"), "gh__list_issues");
        assert_eq!(qualified_name("gh", "get-repo"), "gh__get-repo");
    }

    #[test]
    fn sanitized_names_get_a_hash_suffix() {
        let dotted = qualified_name("gh", "get.repo");
        let plain = qualified_name("gh", "get_repo");
        assert_ne!(dotted, plain);
        assert!(dotted.starts_with("gh__get_repo_"));
        assert_eq!(dotted.len(), "gh__get_repo_".len() + 8);
        assert!(
            dotted
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        );
        assert_eq!(qualified_name("gh", "über"), qualified_name("gh", "über"));
        assert!(qualified_name("gh", "").starts_with("gh__tool_"));
    }

    #[test]
    fn long_names_fit_64_characters_and_stay_unique() {
        let slug = "s".repeat(24);
        let long_a = format!("{}a", "t".repeat(80));
        let long_b = format!("{}b", "t".repeat(80));
        let a = qualified_name(&slug, &long_a);
        let b = qualified_name(&slug, &long_b);
        assert_eq!(a.len(), MAX_QUALIFIED_LEN);
        assert_eq!(b.len(), MAX_QUALIFIED_LEN);
        assert_ne!(a, b);
        let exact = "t".repeat(MAX_QUALIFIED_LEN - 4);
        assert_eq!(qualified_name("ab", &exact).len(), MAX_QUALIFIED_LEN);
        assert_eq!(qualified_name("ab", &exact), format!("ab__{exact}"));
    }

    #[test]
    fn table_resolves_without_splitting_and_drops_collisions() {
        let mut table = NameTable::new();
        let one = McpServerId::from("s1");
        let two = McpServerId::from("s2");
        let name = table.insert("a", &one, "b__c");
        assert_eq!(name, "a__b__c");
        let target = table.resolve("a__b__c").expect("resolves");
        assert_eq!(target.server_id, one);
        assert_eq!(target.tool_name, "b__c");
        // Re-adding the same tool keeps it; a second target makes it ambiguous.
        table.insert("a", &one, "b__c");
        assert!(table.resolve("a__b__c").is_some());
        table.insert("a", &two, "b__c");
        assert!(table.resolve("a__b__c").is_none());
        assert!(table.resolve("unknown").is_none());
    }

    #[test]
    fn pins_bind_the_definition_to_the_endpoint() {
        use crate::db::mcp::{McpSource, McpTransport};
        use crate::net::NetworkScope;

        let server = McpServer {
            id: McpServerId::from("s1"),
            slug: "s1".into(),
            name: "s1".into(),
            transport: McpTransport::Http,
            url: Some("http://127.0.0.1:9/mcp".into()),
            network_scope: NetworkScope::Loopback,
            auth_secret_id: None,
            headers: std::collections::BTreeMap::from([("x-team".into(), "a".into())]),
            config_key: None,
            enabled: true,
            source: McpSource::Admin,
            tool_timeout_ms: 1000,
            status: None,
            last_error: None,
            last_synced_at: None,
            created_at: 0,
            updated_at: 0,
        };
        let base = endpoint_bound_hash("h1", &server);
        assert_eq!(base.len(), 64);
        assert_ne!(base, "h1");
        let mut same = server.clone();
        same.name = "Renamed".into();
        same.enabled = false;
        same.updated_at = 5;
        assert_eq!(endpoint_bound_hash("h1", &same), base);
        assert_ne!(endpoint_bound_hash("h2", &server), base);
        let edits: [fn(&mut McpServer); 6] = [
            |s| s.id = McpServerId::from("s2"),
            |s| s.transport = McpTransport::Stdio,
            |s| s.url = Some("http://127.0.0.1:10/mcp".into()),
            |s| s.network_scope = NetworkScope::Private,
            |s| s.config_key = Some("k".into()),
            |s| {
                s.headers.insert("x-team".into(), "b".into());
            },
        ];
        for edit in edits {
            let mut moved = server.clone();
            edit(&mut moved);
            assert_ne!(endpoint_bound_hash("h1", &moved), base);
        }
    }

    #[test]
    fn hash_ignores_key_order_but_tracks_every_field() {
        let schema_a = json!({"type": "object", "properties": {"q": {"type": "string"}}});
        let schema_b: Value = serde_json::from_str(
            r#"{ "properties": { "q": { "type": "string" } }, "type": "object" }"#,
        )
        .expect("json");
        let base = definition_hash("t", None, "d", &schema_a, &json!({}));
        assert_eq!(base, definition_hash("t", None, "d", &schema_b, &json!({})));
        assert_eq!(base.len(), 64);
        assert_ne!(
            base,
            definition_hash("t", None, "d2", &schema_a, &json!({}))
        );
        assert_ne!(
            base,
            definition_hash("t", Some("T"), "d", &schema_a, &json!({}))
        );
        assert_ne!(
            base,
            definition_hash("t", None, "d", &json!({"type": "object"}), &json!({}))
        );
        assert_ne!(
            base,
            definition_hash("t", None, "d", &schema_a, &json!({"readOnlyHint": true}))
        );
    }
}
