//! Helpers for Galène's ported tests.

use parking_lot::{Mutex, MutexGuard};

/// Locks a mutex, as Galène's tests do (`e.mu.Lock()` in Go).
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock()
}
