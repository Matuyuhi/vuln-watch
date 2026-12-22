use super::*;

/// Exactly one block of `BLOCK` bytes.
const LIMIT: usize = 1008;
const BLOCK: usize = 1000;

fn layout(size: usize) -> Layout {
    Layout::from_size_align(size, 8).unwrap()
}

#[test]
fn refuses_what_does_not_fit_and_gives_it_after_a_free() {
    let a = LimitedAllocator::new();
    a.set_limit(LIMIT);
    unsafe {
        let p = a.alloc(layout(600));
        assert!(!p.is_null());
        assert!(a.alloc(layout(600)).is_null());
        a.dealloc(p, layout(600));
        let p = a.alloc_zeroed(layout(BLOCK));
        assert!(!p.is_null());
        a.dealloc(p, layout(BLOCK));
    }
    assert_eq!(a.used.load(Relaxed), 0);
}

#[test]
fn realloc_counts_only_the_difference() {
    let a = LimitedAllocator::new();
    a.set_limit(LIMIT);
    unsafe {
        let p = a.alloc(layout(600));
        // The old block stays valid when growing is refused.
        assert!(a.realloc(p, layout(600), BLOCK + 1).is_null());
        assert_eq!(a.used.load(Relaxed), footprint(600));
        let p = a.realloc(p, layout(600), BLOCK);
        assert!(!p.is_null());
        let p = a.realloc(p, layout(BLOCK), 100);
        assert_eq!(a.used.load(Relaxed), footprint(100));
        a.dealloc(p, layout(100));
    }
    assert_eq!(a.used.load(Relaxed), 0);
}

#[test]
fn tiny_blocks_count_with_their_overhead() {
    assert_eq!(footprint(1), 32);
    assert_eq!(footprint(24), 32);
    assert_eq!(footprint(25), 48);
    assert_eq!(footprint(1000), 1008);
}

#[test]
fn no_limit_by_default() {
    let a = LimitedAllocator::new();
    unsafe {
        let p = a.alloc(layout(LIMIT * LIMIT));
        assert!(!p.is_null());
        a.dealloc(p, layout(LIMIT * LIMIT));
    }
}
