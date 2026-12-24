//! What a piece of work leaves in memory it has given back. The allocator here keeps a copy of
//! every block as it is freed, so a test can look for a secret in them: a secret that was wiped
//! before its memory was given back is in none.
//!
//! It sees the heap: every `String`, `Vec`, `Box` and map, of this crate and of its
//! dependencies, and each block a growing buffer leaves behind. It does not see the stack or
//! the processor's registers. A test looks at a value that lives on the stack by boxing it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

/// The most bytes one piece of work may free while it is watched.
const ROOM: usize = 32 << 20;

static LOG: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static USED: AtomicUsize = AtomicUsize::new(0);
/// One piece of work is watched at a time: they share the log.
static TURN: Mutex<()> = Mutex::new(());

thread_local! {
    static WATCHED: Cell<bool> = const { Cell::new(false) };
}

pub struct Freed;

/// Copies a block about to be freed, where the thread that frees it is watched.
///
/// # Safety
/// `at` points to `size` bytes that are still allocated.
unsafe fn note(at: *const u8, size: usize) {
    if !WATCHED.try_with(Cell::get).unwrap_or(false) {
        return;
    }
    // A block of zeros, as a wiped one is, holds nothing to look for.
    if std::slice::from_raw_parts(at, size).iter().all(|b| *b == 0) {
        return;
    }
    let start = USED.fetch_add(size, Ordering::SeqCst);
    let log = LOG.load(Ordering::SeqCst);
    if !log.is_null() && start + size <= ROOM {
        std::ptr::copy_nonoverlapping(at, log.add(start), size);
    }
}

// Every block starts as zeros, so what is found in one was written there by the work watched,
// and is not left from another use of the memory.
unsafe impl GlobalAlloc for Freed {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        note(at, layout.size());
        System.dealloc(at, layout);
    }
    // A buffer that grows always moves here, as it may anywhere: the block it leaves is noted.
    unsafe fn realloc(&self, at: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let next = Layout::from_size_align_unchecked(size, layout.align());
        let moved = System.alloc_zeroed(next);
        if !moved.is_null() {
            std::ptr::copy_nonoverlapping(at, moved, layout.size().min(size));
            self.dealloc(at, layout);
        }
        moved
    }
}

/// Every byte `work` freed on this thread, one block after another.
pub fn freed_by<T>(work: impl FnOnce() -> T) -> (T, Vec<u8>) {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    if LOG.load(Ordering::SeqCst).is_null() {
        let room = Layout::from_size_align(ROOM, 16).unwrap();
        LOG.store(unsafe { System.alloc_zeroed(room) }, Ordering::SeqCst);
    }
    USED.store(0, Ordering::SeqCst);
    WATCHED.with(|w| w.set(true));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
    WATCHED.with(|w| w.set(false));
    let used = USED.load(Ordering::SeqCst);
    assert!(used <= ROOM, "the work freed {used} bytes, over the log's");
    let log = LOG.load(Ordering::SeqCst);
    assert!(!log.is_null(), "the log was not allocated");
    let held = unsafe { std::slice::from_raw_parts(log, used) }.to_vec();
    match result {
        Ok(result) => (result, held),
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// How many bytes in a row of a secret count as a copy of it: a part is found too, such as the
/// one a buffer leaves when it grows before the whole is written.
const PART: usize = 12;

/// Whether `held` has a part of `secret` in it: as it is, with its bytes in the other order (as
/// a curve's scalar is held), or in Base64 at any of the three places it can start.
pub fn holds(held: &[u8], secret: &[u8]) -> bool {
    assert!(secret.len() >= PART, "too short to look for");
    let backwards: Vec<u8> = secret.iter().rev().copied().collect();
    let mut forms = vec![secret.to_vec(), backwards];
    for lead in 0..3 {
        let mut shifted = vec![0u8; lead];
        shifted.extend_from_slice(secret);
        // The characters at the ends also carry bits of what is beside the secret.
        let text = openkeri::cesr::b64_encode(&shifted).into_bytes();
        forms.push(text[2..text.len() - 2].to_vec());
    }
    let mut parts: Vec<&[u8]> = forms.iter().flat_map(|f| f.windows(PART)).collect();
    parts.sort_unstable();
    held.windows(PART).any(|w| {
        // A block of one repeated byte is no secret, and there are many of zeros.
        w[0] | w[1] | w[2] | w[3] != 0 && parts.binary_search(&w).is_ok()
    })
}
