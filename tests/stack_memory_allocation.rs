//! The stack memory limit stops `OP_NUM2BIN` before it allocates (#298).
//!
//! The node checks the padding against the limit before it resizes the item.
//! Failing after the allocation would give the same result, so only the
//! allocations show the difference: this binary records the largest one.

use chain_gang::script::{op_codes::*, Script, TransactionlessChecker, NO_FLAGS};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Largest;

static LARGEST: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LARGEST.fetch_max(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's guarantees for `layout` pass straight on
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System.alloc` with this layout
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        LARGEST.fetch_max(layout.size(), Ordering::Relaxed);
        // SAFETY: as `alloc`
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LARGEST.fetch_max(new_size, Ordering::Relaxed);
        // SAFETY: as `dealloc`, and the caller's guarantees for `new_size`
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Largest = Largest;

#[test]
fn num2bin_over_the_limit_does_not_allocate() {
    // OP_0 i32::MAX OP_NUM2BIN asks for 2 GB, over the 100 MB policy default
    let mut script = Script::new();
    script.append(OP_0);
    script.append(OP_PUSH + 4);
    script.append_slice(&i32::MAX.to_le_bytes());
    script.append(OP_NUM2BIN);
    let result = script.eval(&mut TransactionlessChecker {}, NO_FLAGS);
    assert!(
        result
            .as_ref()
            .is_err_and(|e| e.to_string().contains("Stack memory usage")),
        "{result:?}"
    );
    let largest = LARGEST.load(Ordering::Relaxed);
    assert!(largest < 1 << 20, "allocated {largest} bytes");
}
