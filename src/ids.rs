//! Strongly typed identifiers.
//!
//! Every ID is a transparent `String` newtype. New IDs are UUIDv7 strings, so
//! they sort by creation time. Fixed slug IDs (for example the seeded
//! `policy_default`) are also valid. All types encode to SQLite `TEXT`.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

macro_rules! define_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, sqlx::Type)]
        #[serde(transparent)]
        #[sqlx(transparent)]
        pub struct $name(String);

        impl $name {
            /// A new time-ordered UUIDv7 identifier.
            pub fn new_v7() -> Self {
                Self(uuid::Uuid::now_v7().to_string())
            }

            /// Wraps an existing identifier string without validation.
            pub fn from_string(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl FromStr for $name {
            type Err = std::convert::Infallible;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Ok(Self(value.to_owned()))
            }
        }
    };
}

define_id!(
    /// A user account.
    UserId
);
define_id!(
    /// An API key (the row ID, never the key itself).
    ApiKeyId
);
define_id!(
    /// An upstream LLM backend.
    BackendId
);
define_id!(
    /// A client-visible model in the catalog.
    ModelId
);
define_id!(
    /// A route from a model to a backend.
    RouteId
);
define_id!(
    /// A usage and access policy.
    PolicyId
);
define_id!(
    /// An encrypted secret row.
    SecretId
);
define_id!(
    /// An MCP server.
    McpServerId
);
define_id!(
    /// A Lite Chat conversation.
    ConversationId
);
define_id!(
    /// A Lite Chat message.
    MessageId
);
define_id!(
    /// One inbound request, used for logs, usage and audit correlation.
    RequestId
);
define_id!(
    /// A distributed trace identifier.
    TraceId
);
define_id!(
    /// A usage event (reservation and settlement record).
    UsageEventId
);
define_id!(
    /// A login session (row ID, never the session token).
    SessionId
);

/// The ID of the default policy seeded by the initial migration.
pub const DEFAULT_POLICY_ID: &str = "policy_default";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v7_ids_are_unique_and_sorted() {
        let first = UserId::new_v7();
        let second = UserId::new_v7();
        assert_ne!(first, second);
        assert!(first <= second);
        assert_eq!(first.as_str().len(), 36);
    }

    #[test]
    fn serde_is_transparent() {
        let id = ModelId::from_string("model-1");
        let json = serde_json::to_string(&id).expect("serialize");
        assert_eq!(json, "\"model-1\"");
        let back: ModelId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, id);
        assert_eq!(format!("{id}"), "model-1");
        assert_eq!(format!("{id:?}"), "ModelId(model-1)");
    }
}
