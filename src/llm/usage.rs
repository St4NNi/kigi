//! Normalized token accounting.

use serde::{Deserialize, Serialize};

/// Token counts with one meaning across dialects:
///
/// - `input_tokens`: prompt tokens that were neither read from nor written to
///   the prompt cache (Anthropic `input_tokens`; OpenAI `prompt_tokens` minus
///   `prompt_tokens_details.cached_tokens`).
/// - `cache_read_input_tokens` / `cache_creation_input_tokens`: cached prompt
///   tokens read / written.
/// - `output_tokens`: all generated tokens, including reasoning.
/// - `reasoning_tokens`: the reasoning share of `output_tokens` (informational).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Usage {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub cache_read_input_tokens: u64,
    #[serde(default)]
    pub cache_creation_input_tokens: u64,
    #[serde(default)]
    pub reasoning_tokens: u64,
}

impl Usage {
    /// All prompt tokens (uncached + cache read + cache write).
    pub fn total_input_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.cache_read_input_tokens)
            .saturating_add(self.cache_creation_input_tokens)
    }

    pub fn total_tokens(&self) -> u64 {
        self.total_input_tokens().saturating_add(self.output_tokens)
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Merges a cumulative update (streams report running totals, sometimes
    /// split across events): each counter keeps the larger value.
    pub fn merge_cumulative(&mut self, update: &Usage) {
        self.input_tokens = self.input_tokens.max(update.input_tokens);
        self.output_tokens = self.output_tokens.max(update.output_tokens);
        self.cache_read_input_tokens = self
            .cache_read_input_tokens
            .max(update.cache_read_input_tokens);
        self.cache_creation_input_tokens = self
            .cache_creation_input_tokens
            .max(update.cache_creation_input_tokens);
        self.reasoning_tokens = self.reasoning_tokens.max(update.reasoning_tokens);
    }

    /// Adds independent usage (for example several tool loop iterations).
    pub fn add(&mut self, other: &Usage) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_read_input_tokens = self
            .cache_read_input_tokens
            .saturating_add(other.cache_read_input_tokens);
        self.cache_creation_input_tokens = self
            .cache_creation_input_tokens
            .saturating_add(other.cache_creation_input_tokens);
        self.reasoning_tokens = self.reasoning_tokens.saturating_add(other.reasoning_tokens);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cumulative_merge_keeps_maxima() {
        let mut usage = Usage {
            input_tokens: 100,
            cache_read_input_tokens: 20,
            ..Usage::default()
        };
        usage.merge_cumulative(&Usage {
            output_tokens: 7,
            ..Usage::default()
        });
        usage.merge_cumulative(&Usage {
            output_tokens: 42,
            ..Usage::default()
        });
        assert_eq!(usage.input_tokens, 100);
        assert_eq!(usage.output_tokens, 42);
        assert_eq!(usage.total_input_tokens(), 120);
        assert_eq!(usage.total_tokens(), 162);
    }

    #[test]
    fn add_sums() {
        let mut a = Usage {
            input_tokens: 1,
            output_tokens: 2,
            ..Usage::default()
        };
        a.add(&a.clone());
        assert_eq!((a.input_tokens, a.output_tokens), (2, 4));
        assert!(Usage::default().is_empty());
    }
}
