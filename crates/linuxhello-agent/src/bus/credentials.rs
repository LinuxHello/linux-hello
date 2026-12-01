//! Cache of caller credentials by unique bus name, so that a connection's uid and process id are
//! asked of the bus once, not on every call (review finding R-20, #362).
//!
//! It is safe because the bus daemon never gives a unique name to a second connection while it
//! runs, and a connection's uid and process id do not change while it is open. The Agent drops an
//! entry when its connection leaves the bus (`NameOwnerChanged`); an entry whose departure came
//! before the lookup that stored it is harmless (its name can never call again) and goes when the
//! cache is full. A failed lookup is not stored: the next call asks the bus again.
//!
//! Collaborators: `crate::bus` (`caller_of`, `caller_and_process`, `watch_departures`).

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

/// The most connections the cache holds. When it is full it is emptied, which costs only lookups;
/// it bounds what connections that leave without the Agent hearing of it can take.
pub const MAX_CALLERS: usize = 1024;

/// What the bus said about one connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Credentials {
    /// The uid of the connection's process.
    pub uid: u32,
    /// Its process id, when the bus gave one.
    pub pid: Option<u32>,
}

/// Credentials by unique bus name, shared by the interface and the thread that hears departures.
#[derive(Clone, Debug, Default)]
pub struct CallerCache {
    /// The mapping from unique bus names to their credentials.
    entries: Arc<Mutex<HashMap<String, Credentials>>>,
}

impl CallerCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// The credentials of `name`: from the cache, or from `lookup`, whose answer is kept when it
    /// has a uid. The lock is never held while `lookup` runs.
    pub async fn resolve<F, Fut>(&self, name: &str, lookup: F) -> Option<Credentials>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Option<Credentials>>,
    {
        if let Some(found) = self.get(name) {
            return Some(found);
        }
        let found = lookup().await?;
        self.insert(name, found);
        Some(found)
    }

    /// The credentials stored for `name`, or `None` when there is no entry.
    pub fn get(&self, name: &str) -> Option<Credentials> {
        self.lock().get(name).copied()
    }

    /// Stores `credentials` for `name`, emptying the cache first when it is full.
    pub fn insert(&self, name: &str, credentials: Credentials) {
        let mut entries = self.lock();
        if entries.len() >= MAX_CALLERS && !entries.contains_key(name) {
            entries.clear();
        }
        entries.insert(name.to_string(), credentials);
    }

    /// Drops the entry of `name`, whose connection left the bus; nothing happens when there is none.
    pub fn evict(&self, name: &str) {
        self.lock().remove(name);
    }

    /// How many connections are cached.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether no connection is cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The map; a panic elsewhere while it was held left nothing half-written, so it is used as is.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Credentials>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// The credentials of an ordinary user's process.
    const USER: Credentials = Credentials {
        uid: 1000,
        pid: Some(42),
    };

    /// Resolves `name` through `cache` with a lookup that counts its calls and answers `answer`.
    fn through(
        cache: &CallerCache,
        name: &str,
        lookups: &Cell<u32>,
        answer: Option<Credentials>,
    ) -> Option<Credentials> {
        futures_lite::future::block_on(cache.resolve(name, || async {
            lookups.set(lookups.get() + 1);
            answer
        }))
    }

    #[test]
    fn credentials_are_looked_up_once_per_connection() {
        let cache = CallerCache::new();
        let lookups = Cell::new(0);
        for _ in 0..3 {
            assert_eq!(through(&cache, ":1.3", &lookups, Some(USER)), Some(USER));
        }
        assert_eq!(
            lookups.get(),
            1,
            "three calls of one connection, one lookup"
        );
        let other = Credentials {
            uid: 1001,
            pid: None,
        };
        assert_eq!(through(&cache, ":1.4", &lookups, Some(other)), Some(other));
        assert_eq!(lookups.get(), 2, "another connection is looked up");
        // The cache answers with what was stored for that name, never another's.
        assert_eq!(through(&cache, ":1.3", &lookups, Some(other)), Some(USER));
    }

    #[test]
    fn a_failed_lookup_is_not_kept() {
        let cache = CallerCache::new();
        let lookups = Cell::new(0);
        assert_eq!(through(&cache, ":1.3", &lookups, None), None);
        assert!(cache.is_empty(), "no uid, nothing stored");
        // The bus answers the next time: that answer is used and kept.
        assert_eq!(through(&cache, ":1.3", &lookups, Some(USER)), Some(USER));
        assert_eq!(lookups.get(), 2);
        assert_eq!(cache.get(":1.3"), Some(USER));
    }

    #[test]
    fn cached_credentials_are_dropped_when_the_peer_leaves() {
        let cache = CallerCache::new();
        let lookups = Cell::new(0);
        through(&cache, ":1.3", &lookups, Some(USER));
        through(&cache, ":1.4", &lookups, Some(USER));
        cache.evict(":1.3");
        assert_eq!(cache.get(":1.3"), None);
        assert_eq!(cache.get(":1.4"), Some(USER), "only the one that left goes");
        through(&cache, ":1.3", &lookups, Some(USER));
        assert_eq!(lookups.get(), 3, "a name with no entry is asked again");
        cache.evict(":1.4");
        cache.evict(":1.4");
    }

    #[test]
    fn the_cache_never_holds_more_than_its_limit() {
        let cache = CallerCache::new();
        for n in 0..(MAX_CALLERS * 3) {
            cache.insert(&format!(":1.{n}"), USER);
            assert!(cache.len() <= MAX_CALLERS);
        }
        // The newest entry is always there after an insert.
        assert_eq!(
            cache.get(&format!(":1.{}", MAX_CALLERS * 3 - 1)),
            Some(USER)
        );
    }

    #[test]
    fn a_clone_shares_the_entries() {
        let cache = CallerCache::new();
        let watcher = cache.clone();
        cache.insert(":1.7", USER);
        watcher.evict(":1.7");
        assert_eq!(
            cache.get(":1.7"),
            None,
            "the departure thread's eviction is seen"
        );
    }
}
