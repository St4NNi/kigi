//! Route selection: priority tiers, loaded-model preference, weights, in-flight.

use rand::{Rng, RngExt};

/// A route that passed the hard filters (enabled, breaker, retries, capacity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// Lower is preferred.
    pub priority: i64,
    pub weight: u32,
    /// Calls currently running on the route's backend.
    pub in_flight: u32,
    /// The upstream model is loaded in backend memory.
    pub loaded: bool,
}

/// Picks a candidate index: the best (lowest) priority tier, then routes
/// whose model is loaded, then weighted random by `weight / (in_flight + 1)`.
pub fn select<R: Rng + ?Sized>(candidates: &[Candidate], rng: &mut R) -> Option<usize> {
    let best = candidates.iter().map(|c| c.priority).min()?;
    let tier: Vec<usize> = (0..candidates.len())
        .filter(|&i| candidates[i].priority == best)
        .collect();
    let pool: Vec<usize> = if tier.iter().any(|&i| candidates[i].loaded) {
        tier.into_iter().filter(|&i| candidates[i].loaded).collect()
    } else {
        tier
    };
    let scores: Vec<f64> = pool
        .iter()
        .map(|&i| f64::from(candidates[i].weight) / (f64::from(candidates[i].in_flight) + 1.0))
        .collect();
    let total: f64 = scores.iter().sum();
    if total <= 0.0 {
        // Only zero-weight routes are left: the least busy one serves.
        return pool.into_iter().min_by_key(|&i| candidates[i].in_flight);
    }
    let mut point = rng.random::<f64>() * total;
    for (&index, &score) in pool.iter().zip(&scores) {
        if score > 0.0 && point < score {
            return Some(index);
        }
        point -= score;
    }
    pool.iter()
        .zip(&scores)
        .rev()
        .find(|(_, score)| **score > 0.0)
        .map(|(&index, _)| index)
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;

    fn candidate(priority: i64, weight: u32, in_flight: u32, loaded: bool) -> Candidate {
        Candidate {
            priority,
            weight,
            in_flight,
            loaded,
        }
    }

    fn counts(candidates: &[Candidate], draws: usize) -> Vec<usize> {
        let mut rng = StdRng::seed_from_u64(7);
        let mut counts = vec![0; candidates.len()];
        for _ in 0..draws {
            counts[select(candidates, &mut rng).expect("pick")] += 1;
        }
        counts
    }

    #[test]
    fn lowest_priority_tier_wins() {
        let candidates = [
            candidate(100, 50, 0, true),
            candidate(0, 1, 9, false),
            candidate(0, 1, 9, false),
        ];
        let counts = counts(&candidates, 1_000);
        assert_eq!(counts[0], 0);
        assert_eq!(counts[1] + counts[2], 1_000);
    }

    #[test]
    fn loaded_models_are_preferred_within_a_tier() {
        let candidates = [
            candidate(0, 10, 0, false),
            candidate(0, 1, 4, true),
            candidate(100, 1, 0, true),
        ];
        assert_eq!(counts(&candidates, 1_000), vec![0, 1_000, 0]);
    }

    #[test]
    fn busy_backends_shed_load_to_idle_peers() {
        // Scores 1/(0+1) = 1 and 1/(3+1) = 0.25: the idle peer gets ~80%.
        let candidates = [candidate(0, 1, 0, false), candidate(0, 1, 3, false)];
        let counts = counts(&candidates, 10_000);
        assert!((7_500..8_500).contains(&counts[0]), "{counts:?}");
    }

    #[test]
    fn weights_split_traffic_proportionally() {
        let candidates = [candidate(0, 3, 0, true), candidate(0, 1, 0, true)];
        let counts = counts(&candidates, 10_000);
        assert!((7_000..8_000).contains(&counts[0]), "{counts:?}");
    }

    #[test]
    fn empty_and_zero_weight_inputs() {
        let mut rng = StdRng::seed_from_u64(1);
        assert_eq!(select(&[], &mut rng), None);
        let zero = [candidate(0, 0, 2, false), candidate(0, 0, 1, false)];
        assert_eq!(select(&zero, &mut rng), Some(1));
        let mixed = [candidate(0, 0, 0, false), candidate(0, 2, 5, false)];
        assert_eq!(counts(&mixed, 100), vec![0, 100]);
    }
}
