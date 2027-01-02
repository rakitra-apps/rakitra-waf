// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const FREE: u32 = 5;
const FIRST_WAIT: Duration = Duration::from_secs(60);
const LONGEST_WAIT: Duration = Duration::from_secs(15 * 60);
const FORGET: Duration = Duration::from_secs(60 * 60);
const MAX_UNKNOWN: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Key {
    User(i64),
    /// Renewing a link.
    Share(String),
    /// Behaves the same, so that nobody can find out which addresses exist.
    Unknown(String),
}

/// Slows down guessing. Attempts count before they are checked, so sending many at the same time
/// does not help.
#[derive(Default)]
pub(super) struct Throttle {
    attempts: Mutex<HashMap<Key, (u32, Instant)>>,
}

impl Throttle {
    /// Counts an attempt, or returns how long to wait.
    pub fn attempt(&self, key: &Key, now: Instant) -> Result<(), Duration> {
        let mut attempts = self.attempts.lock().unwrap_or_else(PoisonError::into_inner);
        if attempts.len() >= MAX_UNKNOWN && !attempts.contains_key(key) {
            attempts.retain(|_, (_, last)| now.duration_since(*last) < FORGET);
            // Those of real users are kept.
            let oldest = attempts
                .iter()
                .filter(|(key, _)| matches!(key, Key::Unknown(_)))
                .min_by_key(|(_, (_, last))| *last)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest.filter(|_| attempts.len() >= MAX_UNKNOWN) {
                attempts.remove(&oldest);
            }
        }
        let (count, last) = attempts.entry(key.clone()).or_insert((0, now));
        let passed = now.duration_since(*last);
        if passed >= FORGET {
            *count = 0;
        }
        if *count >= FREE {
            let wait = FIRST_WAIT
                .saturating_mul(1 << (*count - FREE).min(10))
                .min(LONGEST_WAIT);
            if passed < wait {
                return Err(wait - passed);
            }
        }
        *count = count.saturating_add(1);
        *last = now;
        Ok(())
    }

    pub fn succeeded(&self, key: &Key) {
        self.attempts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_longer_after_each_failure() {
        let throttle = Throttle::default();
        let key = Key::User(1);
        let start = Instant::now();
        for _ in 0..FREE {
            assert_eq!(throttle.attempt(&key, start), Ok(()));
        }
        assert_eq!(throttle.attempt(&key, start), Err(FIRST_WAIT));
        // Asking again does not make it longer.
        assert_eq!(throttle.attempt(&key, start), Err(FIRST_WAIT));
        let later = start + FIRST_WAIT;
        assert_eq!(throttle.attempt(&key, later), Ok(()));
        assert_eq!(throttle.attempt(&key, later), Err(FIRST_WAIT * 2));
        assert_eq!(throttle.attempt(&Key::User(2), later), Ok(()));
        throttle.succeeded(&key);
        assert_eq!(throttle.attempt(&key, later), Ok(()));
    }

    #[test]
    fn unknown_addresses_do_not_push_out_users() {
        let throttle = Throttle::default();
        let start = Instant::now();
        for _ in 0..FREE {
            let _ = throttle.attempt(&Key::User(1), start);
        }
        for number in 0..MAX_UNKNOWN + 50 {
            let _ = throttle.attempt(&Key::Unknown(number.to_string()), start);
        }
        assert!(throttle.attempt(&Key::User(1), start).is_err());
        assert!(throttle.attempts.lock().unwrap().len() <= MAX_UNKNOWN);
    }
}
