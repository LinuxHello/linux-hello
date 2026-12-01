//! A cache of each user's effective policy, so that a decision during sign-in parses no file when
//! nothing changed (#151).
//!
//! Without it, every query of a user's policy lists the admin directory, opens, checks and parses
//! every admin file and the user's file, and merges them. With it, [`load`](crate::policy::load::load)
//! runs once per user and again only when something it read may have changed:
//!
//! - **The admin layers** are watched with inotify, the kernel's notice of changes to a directory:
//!   the admin directory (a file written, created, renamed in or out, deleted, or its owner or
//!   mode changed) and its parent (the admin directory replaced, or its own owner or mode
//!   changed). Any notice drops every entry. The notices are read, without blocking, at the start
//!   of each query, and the kernel queues a notice before the change it reports returns to the
//!   program that made it, so a change made before a query is always seen by that query; no
//!   thread is needed and there is no moment when a stale answer is given.
//! - **The user's layer** is checked with one `lstat` of the file per query: an entry is used only
//!   while the file's device, inode, size, mode, owner and change and modification times are what
//!   they were before it was read, or the file is still absent. The Agent writes a layer by
//!   renaming a new file into place, which gives it a new inode; `linuxhello-ctl policy reset`
//!   removes it. The store also drops the user's entry after every write.
//!
//! The property: a cached answer is always the answer `load` would give now. Anything the cache
//! cannot vouch for is read again: a notice that watches were lost (the queue overflowed, a
//! watched directory was removed, moved or unmounted) turns the cache off until the Agent
//! restarts, and so does a watch that cannot be set up (the admin directory does not exist, the
//! limit of watches is reached), so every query then reads the files as before. The cache never
//! makes a policy looser than `load`: it only ever returns what `load` returned
//! (`policy_query_parses_no_file_when_nothing_changed`,
//! `changed_admin_file_takes_effect_without_restart`, `new_and_removed_admin_files_take_effect`,
//! `an_admin_file_whose_owner_or_mode_changes_is_read_again`,
//! `failed_reload_never_loosens_the_policy_in_force`,
//! `a_user_layer_set_through_the_store_takes_effect_at_once`,
//! `a_user_layer_removed_offline_takes_effect`, `without_a_watcher_every_query_reads_the_files`,
//! `a_lost_watch_turns_the_cache_off`).
//!
//! No lock is held while `load` runs: a query takes the lock to read the notices and to clone or
//! store an entry. An answer loaded while a notice arrived is returned but not kept.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::io::Errno;

use crate::policy::load::Policy;

/// What a user's layer looked like on disk: the values one `lstat` gives that change when the file
/// is replaced, rewritten, or has its owner or mode changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    /// The device and inode: a file renamed into place has a new inode.
    file: (u64, u64),
    /// The size in bytes.
    size: u64,
    /// The mode bits, file type included.
    mode: u32,
    /// The owner and group.
    owner: (u32, u32),
    /// The modification time, seconds and nanoseconds.
    modified: (i64, i64),
    /// The change time (contents or attributes), seconds and nanoseconds.
    changed: (i64, i64),
}

/// The stamp of the file at `path` without following a link, `None` when nothing is there.
///
/// # Errors
///
/// `Err(())` when the path cannot be examined for any other reason: the cache then does not vouch
/// for the user's layer.
fn stamp_of(path: &Path) -> Result<Option<Stamp>, ()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(Stamp {
            file: (m.dev(), m.ino()),
            size: m.size(),
            mode: m.mode(),
            owner: (m.uid(), m.gid()),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
        })),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

/// One user's cached answer.
struct Entry {
    /// The user's layer as it was before the answer was loaded; `None` when it was absent.
    stamp: Option<Stamp>,
    /// The answer of `load`.
    policy: Arc<Policy>,
}

/// What the lock guards.
struct State {
    /// False once a watch was lost: every query then loads.
    on: bool,
    /// Counts the admin notices read, so a load that overlapped one is not kept.
    generation: u64,
    /// The cached answers by uid, all of the current generation.
    entries: HashMap<u32, Entry>,
}

/// The cache of effective policies for one admin directory, shared by every clone of the store.
pub struct PolicyCache {
    /// The inotify descriptor, non-blocking, watching the admin directory and its parent.
    watch: OwnedFd,
    /// The entries and whether the cache is on.
    state: Mutex<State>,
}

impl std::fmt::Debug for PolicyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyCache").finish_non_exhaustive()
    }
}

/// The changes of a watched directory that may change what `load` reads.
const CHANGES: WatchFlags = WatchFlags::MODIFY
    .union(WatchFlags::ATTRIB)
    .union(WatchFlags::CLOSE_WRITE)
    .union(WatchFlags::CREATE)
    .union(WatchFlags::DELETE)
    .union(WatchFlags::MOVED_FROM)
    .union(WatchFlags::MOVED_TO)
    .union(WatchFlags::DELETE_SELF)
    .union(WatchFlags::MOVE_SELF)
    .union(WatchFlags::ONLYDIR);

/// The notices after which the watches no longer cover what `load` reads.
const LOST: ReadFlags = ReadFlags::QUEUE_OVERFLOW
    .union(ReadFlags::IGNORED)
    .union(ReadFlags::DELETE_SELF)
    .union(ReadFlags::MOVE_SELF)
    .union(ReadFlags::UNMOUNT);

impl PolicyCache {
    /// A cache watching `admin_dir` and its parent, or `None` when either watch cannot be set up
    /// (`without_a_watcher_every_query_reads_the_files`): the caller then loads on every query.
    pub fn watching(admin_dir: &Path) -> Option<Self> {
        let watch = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).ok()?;
        inotify::add_watch(&watch, admin_dir, CHANGES).ok()?;
        if let Some(parent) = admin_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            inotify::add_watch(&watch, parent, CHANGES).ok()?;
        }
        Some(Self {
            watch,
            state: Mutex::new(State {
                on: true,
                generation: 0,
                entries: HashMap::new(),
            }),
        })
    }

    /// The effective policy of `uid`, whose layer is `user_file`: the cached answer when the cache
    /// can vouch for it, otherwise the answer of `load_now`, kept when no admin notice arrived
    /// while it ran.
    pub fn get(&self, uid: u32, user_file: &Path, load_now: impl FnOnce() -> Policy) -> Policy {
        let Ok(stamp) = stamp_of(user_file) else {
            self.forget(uid);
            return load_now();
        };
        let generation = {
            let mut state = self.lock();
            self.read_notices(&mut state);
            if !state.on {
                drop(state);
                return load_now();
            }
            if let Some(entry) = state.entries.get(&uid).filter(|e| e.stamp == stamp) {
                let policy = Arc::clone(&entry.policy);
                drop(state);
                return Policy::clone(&policy);
            }
            state.generation
        };
        let policy = load_now();
        let mut state = self.lock();
        self.read_notices(&mut state);
        if state.on && state.generation == generation {
            let entry = Entry {
                stamp,
                policy: Arc::new(policy.clone()),
            };
            state.entries.insert(uid, entry);
        }
        policy
    }

    /// Drops the entry of `uid`, after the store changed that user's layer.
    pub fn forget(&self, uid: u32) {
        self.lock().entries.remove(&uid);
    }

    /// The state, also after a panic of another holder: every change of it is a single insert,
    /// removal or clear, so it is never half-made.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads every pending notice: any notice drops every entry; a lost watch, or a descriptor
    /// that cannot be read, turns the cache off.
    fn read_notices(&self, state: &mut State) {
        let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
        let mut reader = inotify::Reader::new(&self.watch, &mut buffer);
        loop {
            match reader.next() {
                Ok(event) => {
                    state.generation = state.generation.wrapping_add(1);
                    state.entries.clear();
                    if event.events().intersects(LOST) {
                        state.on = false;
                    }
                }
                Err(Errno::AGAIN) => return,
                Err(Errno::INTR) => {}
                Err(_) => {
                    state.on = false;
                    state.entries.clear();
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::policy::{load, Policy, UserPolicyStore};
    use crate::private_tempdir;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    /// A layer that asks for PINs of at least eight characters.
    const EIGHT: &str = "[pin]
min_length = 8
";

    /// A layer that asks for PINs of at least ten characters.
    const TEN: &str = "[pin]
min_length = 10
";

    /// A root with `policy.d` holding `10-site.toml` with `admin`, owned by the test's user, and a
    /// store over it. Returns the root's guard, the admin directory and the store.
    fn setup(admin: &str) -> (tempfile::TempDir, PathBuf, UserPolicyStore) {
        let root = private_tempdir();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let admin_dir = root.path().join("policy.d");
        fs::create_dir(&admin_dir).unwrap();
        fs::set_permissions(&admin_dir, fs::Permissions::from_mode(0o755)).unwrap();
        write_admin(&admin_dir, "10-site.toml", admin);
        let owner = fs::metadata(&admin_dir).unwrap().uid();
        let store =
            UserPolicyStore::new(root.path().join("users")).with_admin_layer(&admin_dir, owner);
        (root, admin_dir, store)
    }

    /// Writes an admin file with mode 0644 by renaming a new file into place.
    fn write_admin(dir: &Path, name: &str, text: &str) {
        let staging = dir.join(format!(".{name}.new"));
        fs::write(&staging, text).unwrap();
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o644)).unwrap();
        fs::rename(&staging, dir.join(name)).unwrap();
    }

    /// The answer `load` gives now for `uid` in the store's directories.
    fn fresh(store: &UserPolicyStore, admin_dir: &Path, uid: u32) -> Policy {
        let owner = fs::metadata(admin_dir).unwrap().uid();
        load(admin_dir, &store.path(uid), owner)
    }

    /// The shortest PIN `policy` allows: 6 by default, 8 under `EIGHT`, 10 under
    /// `TEN`.
    fn min_length(policy: &Policy) -> u32 {
        policy.pin_rules().min_length
    }

    #[test]
    fn policy_query_parses_no_file_when_nothing_changed() {
        let (_root, _admin, store) = setup(EIGHT);
        let first = store.policy_of(1000);
        let second = store.policy_of(1000);
        assert_eq!(first, second);
        assert_eq!(store.loads(), 1);
        store.policy_of(1001);
        assert_eq!(store.loads(), 2, "each uid has its own entry");
    }

    #[test]
    fn changed_admin_file_takes_effect_without_restart() {
        let (_root, admin, store) = setup(EIGHT);
        assert_eq!(min_length(&store.policy_of(1000)), 8);
        write_admin(&admin, "10-site.toml", TEN);
        let now = store.policy_of(1000);
        assert_eq!(min_length(&now), 10);
        assert_eq!(now, fresh(&store, &admin, 1000));

        // Rewritten in place, not renamed.
        fs::write(admin.join("10-site.toml"), EIGHT).unwrap();
        assert_eq!(min_length(&store.policy_of(1000)), 8);
    }

    #[test]
    fn new_and_removed_admin_files_take_effect() {
        let (_root, admin, store) = setup("");
        assert_eq!(min_length(&store.policy_of(1000)), 6);
        write_admin(&admin, "20-new.toml", EIGHT);
        assert_eq!(min_length(&store.policy_of(1000)), 8, "renamed into place");
        fs::remove_file(admin.join("20-new.toml")).unwrap();
        assert_eq!(min_length(&store.policy_of(1000)), 6, "deleted");
        fs::write(admin.join("30-created.toml"), TEN).unwrap();
        assert_eq!(min_length(&store.policy_of(1000)), 10, "created");
        assert_eq!(store.policy_of(1000), fresh(&store, &admin, 1000));
    }

    #[test]
    fn an_admin_file_whose_owner_or_mode_changes_is_read_again() {
        let (_root, admin, store) = setup(EIGHT);
        assert!(matches!(store.policy_of(1000), Policy::Effective(_)));
        let file = admin.join("10-site.toml");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o646)).unwrap();
        let now = store.policy_of(1000);
        assert!(matches!(now, Policy::PinOnly(_)), "{now:?}");
        assert_eq!(now, fresh(&store, &admin, 1000));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(store.policy_of(1000), Policy::Effective(_)));

        // The admin directory's own mode, and its parent's.
        fs::set_permissions(&admin, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(store.policy_of(1000), Policy::PinOnly(_)));
        fs::set_permissions(&admin, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(store.policy_of(1000), Policy::Effective(_)));
        let parent = admin.parent().unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o777)).unwrap();
        let now = store.policy_of(1000);
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(now, Policy::PinOnly(_)), "{now:?}");
    }

    #[test]
    fn failed_reload_never_loosens_the_policy_in_force() {
        let (_root, admin, store) = setup(EIGHT);
        assert_eq!(min_length(&store.policy_of(1000)), 8);
        write_admin(&admin, "10-site.toml", "not = a policy\n");
        let now = store.policy_of(1000);
        assert!(matches!(now, Policy::PinOnly(_)), "{now:?}");
        assert_eq!(now, fresh(&store, &admin, 1000));
        assert_eq!(store.policy_of(1000), now, "and it stays so");
    }

    #[test]
    fn a_user_layer_set_through_the_store_takes_effect_at_once() {
        let (_root, admin, store) = setup("");
        assert_eq!(min_length(&store.policy_of(1000)), 6);
        store.set(1000, EIGHT).unwrap();
        assert_eq!(min_length(&store.policy_of(1000)), 8);
        store.set(1000, "").unwrap();
        assert_eq!(min_length(&store.policy_of(1000)), 6);
        assert_eq!(store.policy_of(1000), fresh(&store, &admin, 1000));
    }

    #[test]
    fn a_user_layer_removed_offline_takes_effect() {
        let (_root, admin, store) = setup("");
        store.set(1000, EIGHT).unwrap();
        assert_eq!(min_length(&store.policy_of(1000)), 8);
        let loads = store.loads();
        // What `linuxhello-ctl policy reset` does, behind the store's back.
        fs::remove_file(store.path(1000)).unwrap();
        assert_eq!(min_length(&store.policy_of(1000)), 6);
        assert_eq!(store.loads(), loads + 1);
        // And a layer written behind its back, in place.
        fs::write(store.path(1000), TEN).unwrap();
        assert_eq!(min_length(&store.policy_of(1000)), 10);
        assert_eq!(store.policy_of(1000), fresh(&store, &admin, 1000));
    }

    #[test]
    fn without_a_watcher_every_query_reads_the_files() {
        let root = private_tempdir();
        let store = UserPolicyStore::new(root.path().join("users"))
            .with_admin_layer(root.path().join("absent"), 0);
        store.policy_of(1000);
        store.policy_of(1000);
        assert_eq!(store.loads(), 2);
        let store = UserPolicyStore::new(root.path().join("users"));
        store.policy_of(1000);
        store.policy_of(1000);
        assert_eq!(store.loads(), 2, "no admin layer, no cache");
    }

    #[test]
    fn a_lost_watch_turns_the_cache_off() {
        for lose in ["remove", "move"] {
            let (root, admin, store) = setup(EIGHT);
            store.policy_of(1000);
            store.policy_of(1000);
            assert_eq!(store.loads(), 1, "{lose}");
            if lose == "remove" {
                fs::remove_dir_all(&admin).unwrap();
            } else {
                fs::rename(&admin, root.path().join("elsewhere")).unwrap();
            }
            fs::create_dir(&admin).unwrap();
            fs::set_permissions(&admin, fs::Permissions::from_mode(0o755)).unwrap();
            write_admin(&admin, "10-site.toml", TEN);
            for n in 2..5 {
                assert_eq!(min_length(&store.policy_of(1000)), 10, "{lose}");
                assert_eq!(store.loads(), n, "{lose}: the cache stays off");
            }
        }
    }
}
