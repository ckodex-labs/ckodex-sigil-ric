//! Bounded replay cache for agent envelope nonces.

use crate::delegation::types::DelegationError;
use std::collections::{BTreeMap, VecDeque};

/// Default maximum number of nonces retained in [`ReplayCache`].
pub const DEFAULT_REPLAY_CACHE_CAPACITY: usize = 4096;

/// Bounded, deterministic in-memory replay cache tracking seen `envelope_nonce`
/// values and their expiration timestamps.
///
/// Evicts expired entries first (`expires_at < now`), then evicts the oldest
/// inserted entry when capacity is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayCache {
    capacity: usize,
    entries: BTreeMap<String, u64>,
    order: VecDeque<String>,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_CACHE_CAPACITY)
    }
}

impl ReplayCache {
    /// Creates a new replay cache with the given capacity (clamped to at least 1).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Maximum number of entries retained before oldest eviction triggers.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of currently tracked nonces.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no nonces are currently cached.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes all entries whose `expires_at < now`, returning the count removed.
    pub fn evict_expired(&mut self, now: u64) -> usize {
        let mut removed = 0usize;
        let mut retained = VecDeque::with_capacity(self.order.len());
        while let Some(nonce) = self.order.pop_front() {
            match self.entries.get(&nonce).copied() {
                Some(exp) if exp < now => {
                    self.entries.remove(&nonce);
                    removed += 1;
                }
                Some(_) => retained.push_back(nonce),
                None => {}
            }
        }
        self.order = retained;
        removed
    }

    /// Returns `true` if `nonce` is currently cached and has not expired at `now`.
    pub fn contains(&self, nonce: &str, now: u64) -> bool {
        self.entries.get(nonce).is_some_and(|&exp| exp >= now)
    }

    /// Rejects duplicate unexpired `nonce` values with [`DelegationError::EnvelopeReplayed`],
    /// otherwise records `(nonce, expires_at)` while enforcing cache bounds.
    pub fn check_and_record(
        &mut self,
        nonce: &str,
        expires_at: u64,
        now: u64,
    ) -> Result<(), DelegationError> {
        if let Some(&existing_exp) = self.entries.get(nonce) {
            if existing_exp >= now {
                return Err(DelegationError::EnvelopeReplayed {
                    nonce: nonce.to_string(),
                });
            }
            self.entries.remove(nonce);
        }

        if self.entries.len() >= self.capacity {
            self.evict_expired(now);
        }
        while self.entries.len() >= self.capacity {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }

        self.entries.insert(nonce.to_string(), expires_at);
        self.order.push_back(nonce.to_string());
        Ok(())
    }
}
