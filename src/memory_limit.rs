//! Global allocator that can refuse memory above a limit.
//!
//! Without a limit (the normal case) it only counts. The feed parser process sets one: a
//! refused allocation ends that process, and only the feed it was parsing fails.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// What the system allocator (glibc, 64 bit) really takes for a small block: a header, then
/// rounded up, with a minimum. Millions of tiny blocks take a multiple of their size.
const HEADER_BYTES: usize = 8;
const STEP_BYTES: usize = 16;
const MIN_BYTES: usize = 32;

/// Memory taken by a block of `size` bytes.
fn footprint(size: usize) -> usize {
    let bytes = size.saturating_add(HEADER_BYTES + STEP_BYTES - 1) / STEP_BYTES * STEP_BYTES;
    bytes.max(MIN_BYTES)
}

pub struct LimitedAllocator {
    used: AtomicUsize,
    limit: AtomicUsize,
}

impl LimitedAllocator {
    pub const fn new() -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit: AtomicUsize::new(usize::MAX),
        }
    }

    /// Refuse allocations that would bring the memory in use above `bytes`.
    pub fn set_limit(&self, bytes: usize) {
        self.limit.store(bytes, Relaxed);
    }

    /// Count `bytes` as used; false (and not counted) when that would exceed the limit.
    fn reserve(&self, bytes: usize) -> bool {
        let before = self.used.fetch_add(bytes, Relaxed);
        let fits = before.saturating_add(bytes) <= self.limit.load(Relaxed);
        if !fits {
            self.release(bytes);
        }
        fits
    }

    fn release(&self, bytes: usize) {
        self.used.fetch_sub(bytes, Relaxed);
    }

    /// Run `allocate` if `bytes` more fit; a null result means the memory was not given.
    fn reserved(&self, bytes: usize, allocate: impl FnOnce() -> *mut u8) -> *mut u8 {
        if !self.reserve(bytes) {
            return std::ptr::null_mut();
        }
        let ptr = allocate();
        if ptr.is_null() {
            self.release(bytes);
        }
        ptr
    }
}

// SAFETY: every call is passed on to `System` unchanged, or answered with null, which the
// `GlobalAlloc` contract defines as "no memory".
unsafe impl GlobalAlloc for LimitedAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.reserved(footprint(layout.size()), || unsafe { System.alloc(layout) })
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.reserved(footprint(layout.size()), || unsafe {
            System.alloc_zeroed(layout)
        })
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        self.release(footprint(layout.size()));
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let (old_bytes, new_bytes) = (footprint(layout.size()), footprint(new_size));
        let grow = new_bytes.saturating_sub(old_bytes);
        let new = self.reserved(grow, || unsafe { System.realloc(ptr, layout, new_size) });
        if !new.is_null() {
            self.release(old_bytes.saturating_sub(new_bytes));
        }
        new
    }
}

#[cfg(test)]
mod tests;
