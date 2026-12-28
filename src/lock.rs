//! A mutex that survives `fork`.
//!
//! After a fork the child has only the forking thread. A mutex that another
//! thread held at that moment would stay locked forever in the child, around
//! data that may be half changed. So `before_fork` waits until no thread holds
//! one, and keeps threads from taking one until `after_fork`.

use std::cell::Cell;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

static FORKING: AtomicBool = AtomicBool::new(false);
/// Threads that hold a lock or are about to.
static USERS: AtomicUsize = AtomicUsize::new(0);
const PAUSE: Duration = Duration::from_micros(50);

thread_local! {
    /// Locks this thread holds.
    static HELD: Cell<usize> = const { Cell::new(0) };
}

/// Keeps `before_fork` waiting while it exists.
struct User;

impl User {
    fn new() -> Self {
        // A thread that holds a lock must be able to take another one, or
        // `before_fork` would wait for it forever.
        if HELD.get() == 0 {
            loop {
                USERS.fetch_add(1, SeqCst);
                if !FORKING.load(SeqCst) {
                    break;
                }
                USERS.fetch_sub(1, SeqCst);
                std::thread::sleep(PAUSE);
            }
        }
        HELD.set(HELD.get() + 1);
        User
    }
}

impl Drop for User {
    fn drop(&mut self) {
        HELD.set(HELD.get() - 1);
        if HELD.get() == 0 {
            USERS.fetch_sub(1, SeqCst);
        }
    }
}

/// Must whoever wants a lock wait for a fork now?
pub fn forking() -> bool {
    FORKING.load(SeqCst)
}

/// Call right before `fork`, on the thread that forks.
pub fn before_fork() {
    FORKING.store(true, SeqCst);
    while USERS.load(SeqCst) > 0 {
        std::thread::sleep(PAUSE);
    }
}

/// Call right after `fork`, in the parent and in the child.
pub fn after_fork(child: bool) {
    if child {
        // Threads that were just being turned away do not exist here.
        USERS.store(0, SeqCst);
    }
    FORKING.store(false, SeqCst);
}

#[derive(Default)]
pub struct Lock<T>(Mutex<T>);

/// The mutex is released before `User` is dropped: fields drop in order.
pub struct Guard<'a, T>(MutexGuard<'a, T>, #[allow(dead_code)] User);

impl<T> Lock<T> {
    pub fn new(value: T) -> Self {
        Lock(Mutex::new(value))
    }

    /// Ignores poisoning: panics are contained, and all that is kept behind
    /// these locks stays usable after one.
    pub fn lock(&self) -> Guard<'_, T> {
        let user = User::new();
        Guard(self.0.lock().unwrap_or_else(|e| e.into_inner()), user)
    }
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}
