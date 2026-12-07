//! Tiered micro-USD/1M token prices -> nano-USD cost (ceil, i128).
//! Owned by the quota, pricing and usage workstream.
//!
//! A price of `p` micro-USD per one million tokens costs `p / 1000` nano-USD
//! per token, so `tokens` cost `ceil(tokens * p / 1000)` nano-USD.

use crate::llm::Usage;
use crate::state::{ModelPricing, PriceTier};

/// Nano-USD per US dollar.
pub const NUSD_PER_USD: i64 = 1_000_000_000;

/// `ceil(tokens * price / 1000)` in nano-USD. Negative prices count as zero.
fn component_nusd(tokens: u64, micro_usd_per_mtok: i64) -> i128 {
    let price = i128::from(micro_usd_per_mtok.max(0));
    let product = i128::from(tokens).saturating_mul(price);
    // Both factors are non-negative, so this is a ceiling division.
    product.saturating_add(999) / 1000
}

fn clamp_nusd(value: i128) -> i64 {
    i64::try_from(value.max(0)).unwrap_or(i64::MAX)
}

/// The cost of reported usage. `input_tokens` excludes cached tokens and
/// `output_tokens` includes reasoning, so each token is billed exactly once.
pub fn usage_cost_nusd(usage: &Usage, pricing: &ModelPricing) -> i64 {
    let Some(tier) = pricing.tier_for(usage.total_input_tokens()) else {
        return 0;
    };
    let total = component_nusd(usage.input_tokens, tier.input_micro_usd_per_mtok)
        .saturating_add(component_nusd(
            usage.output_tokens,
            tier.output_micro_usd_per_mtok,
        ))
        .saturating_add(component_nusd(
            usage.cache_read_input_tokens,
            tier.cache_read_micro_usd_per_mtok,
        ))
        .saturating_add(component_nusd(
            usage.cache_creation_input_tokens,
            tier.cache_write_micro_usd_per_mtok,
        ));
    clamp_nusd(total)
}

/// The most expensive way a prompt token can be billed in `tier`.
fn worst_input_price(tier: &PriceTier) -> i64 {
    tier.input_micro_usd_per_mtok
        .max(tier.cache_read_micro_usd_per_mtok)
        .max(tier.cache_write_micro_usd_per_mtok)
}

/// Settlement rounds input, cache read and cache write up separately, which
/// adds at most two nano-USD over one rounded prompt charge.
const PROMPT_ROUNDING_NUSD: i128 = 2;

/// Worst-case cost to reserve before a request runs: every estimated prompt
/// token at the highest prompt price, plus the full output cap at the highest
/// output price, of every tier a prompt of up to twice the estimate reaches.
/// A prompt that crosses into a long-context tier is then never under-reserved.
/// With an upper bound of the prompt tokens, settlement never exceeds it.
pub fn reservation_nusd(
    estimated_input_tokens: u64,
    max_output_tokens: u64,
    pricing: &ModelPricing,
) -> i64 {
    let reach = estimated_input_tokens.saturating_mul(2);
    let rates = pricing
        .tiers
        .iter()
        .filter(|tier| tier.min_input_tokens <= reach)
        .map(|tier| (worst_input_price(tier), tier.output_micro_usd_per_mtok))
        .reduce(|(input, output), (next_input, next_output)| {
            (input.max(next_input), output.max(next_output))
        });
    let Some((input, output)) = rates else {
        return 0;
    };
    let rounding = if input > 0 { PROMPT_ROUNDING_NUSD } else { 0 };
    let total = component_nusd(estimated_input_tokens, input)
        .saturating_add(component_nusd(max_output_tokens, output))
        .saturating_add(rounding);
    clamp_nusd(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiered() -> ModelPricing {
        ModelPricing {
            tiers: vec![
                PriceTier {
                    min_input_tokens: 0,
                    input_micro_usd_per_mtok: 3_000_000,
                    output_micro_usd_per_mtok: 15_000_000,
                    cache_read_micro_usd_per_mtok: 300_000,
                    cache_write_micro_usd_per_mtok: 3_750_000,
                },
                PriceTier {
                    min_input_tokens: 200_000,
                    input_micro_usd_per_mtok: 6_000_000,
                    output_micro_usd_per_mtok: 22_500_000,
                    cache_read_micro_usd_per_mtok: 600_000,
                    cache_write_micro_usd_per_mtok: 7_500_000,
                },
            ],
        }
    }

    #[test]
    fn cost_rounds_up_per_component() {
        // 1 token at $3/M = 3000 nUSD exactly; 1 token at $0.0001/M rounds up to 1.
        assert_eq!(component_nusd(1, 3_000_000), 3_000);
        assert_eq!(component_nusd(1, 100), 1);
        assert_eq!(component_nusd(0, 3_000_000), 0);
        assert_eq!(component_nusd(10, -5), 0);
        assert_eq!(clamp_nusd(component_nusd(u64::MAX, i64::MAX)), i64::MAX);
    }

    #[test]
    fn cached_and_reasoning_tokens_are_billed_once() {
        let usage = Usage {
            input_tokens: 1_000,
            output_tokens: 500,
            cache_read_input_tokens: 10_000,
            cache_creation_input_tokens: 2_000,
            reasoning_tokens: 400,
        };
        // 1000*3 + 500*15 + 10000*0.3 + 2000*3.75 (all in nUSD per token * 1000).
        let expected = 3_000_000 + 7_500_000 + 3_000_000 + 7_500_000;
        assert_eq!(usage_cost_nusd(&usage, &tiered()), expected);
    }

    #[test]
    fn tier_follows_total_prompt_including_cache() {
        // 150k uncached + 60k cache reads = 210k prompt tokens: long-context tier.
        let usage = Usage {
            input_tokens: 150_000,
            cache_read_input_tokens: 60_000,
            output_tokens: 1_000,
            ..Usage::default()
        };
        let expected = 150_000 * 6_000 + 60_000 * 600 + 1_000 * 22_500;
        assert_eq!(usage_cost_nusd(&usage, &tiered()), expected);
        let short = Usage {
            input_tokens: 150_000,
            output_tokens: 1_000,
            ..Usage::default()
        };
        assert_eq!(
            usage_cost_nusd(&short, &tiered()),
            150_000 * 3_000 + 1_000 * 15_000
        );
    }

    #[test]
    fn reservation_is_worst_case() {
        // Cache writes cost more than plain input in this tier.
        assert_eq!(
            reservation_nusd(1_000, 2_000, &tiered()),
            1_000 * 3_750 + 2_000 * 15_000 + 2
        );
        assert_eq!(reservation_nusd(1_000, 2_000, &ModelPricing::free()), 0);
        let actual = usage_cost_nusd(
            &Usage {
                input_tokens: 1_000,
                output_tokens: 2_000,
                ..Usage::default()
            },
            &tiered(),
        );
        assert!(actual <= reservation_nusd(1_000, 2_000, &tiered()));
    }

    #[test]
    fn reservation_covers_per_component_rounding() {
        let cheap = ModelPricing {
            tiers: vec![PriceTier {
                input_micro_usd_per_mtok: 1,
                cache_read_micro_usd_per_mtok: 1,
                cache_write_micro_usd_per_mtok: 1,
                ..PriceTier::default()
            }],
        };
        let usage = Usage {
            input_tokens: 1,
            cache_read_input_tokens: 1,
            cache_creation_input_tokens: 1,
            ..Usage::default()
        };
        assert_eq!(usage_cost_nusd(&usage, &cheap), 3);
        assert_eq!(reservation_nusd(3, 0, &cheap), 3);
    }

    #[test]
    fn reservation_covers_a_long_context_tier_within_reach() {
        // The estimate sits below the 200k tier; the actual prompt crosses it.
        let reserved = reservation_nusd(190_000, 1_000, &tiered());
        assert_eq!(reserved, 190_000 * 7_500 + 1_000 * 22_500 + 2);
        let actual = usage_cost_nusd(
            &Usage {
                input_tokens: 190_000,
                cache_creation_input_tokens: 15_000,
                output_tokens: 1_000,
                ..Usage::default()
            },
            &tiered(),
        );
        assert!(actual <= reserved, "{actual} > {reserved}");
        // Small prompts cannot reach the long-context tier.
        assert_eq!(reservation_nusd(50_000, 0, &tiered()), 50_000 * 3_750 + 2);
    }
}
