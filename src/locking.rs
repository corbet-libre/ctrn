//! One recovery rule for interrupted runtime critical sections.
//! Callers preserve their existing lock order and validate lifecycle state.
use std::sync::{Mutex, MutexGuard};
pub(crate) fn recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
