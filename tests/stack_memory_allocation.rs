//! Allocations made by stack memory tracking (#298).
//!
//! The node checks `OP_NUM2BIN`'s padding against the limit before it
//! resizes the item. Failing after the allocation would give the same
//! result, so only the allocations show the difference: this binary records
//! the largest one, and the total. Its one test runs the checks in turn, so
//! no other test's allocations get counted.

use chain_gang::script::{op_codes::*, Script, TransactionlessChecker, NO_FLAGS};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Largest;

static LARGEST: AtomicUsize = AtomicUsize::new(0);
static TOTAL: AtomicUsize = AtomicUsize::new(0);

fn record(size: usize) {
    LARGEST.fetch_max(size, Ordering::Relaxed);
    TOTAL.fetch_add(size, Ordering::Relaxed);
}

unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: the caller's guarantees for `layout` pass straight on
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System.alloc` with this layout
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: as `alloc`
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(new_size);
        // SAFETY: as `dealloc`, and the caller's guarantees for `new_size`
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Largest = Largest;

#[test]
fn tracking_makes_no_large_allocations() {
    num2bin_over_the_limit_does_not_allocate();
    roll_does_not_copy_a_long_operand();
}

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

/// Bytes allocated while `script` runs in policy mode
fn allocated_by(script: &Script) -> usize {
    let before = TOTAL.load(Ordering::Relaxed);
    let _ = script.eval(&mut TransactionlessChecker {}, NO_FLAGS);
    TOTAL.load(Ordering::Relaxed) - before
}

fn roll_does_not_copy_a_long_operand() {
    // An OP_ROLL whose operand is 50 MB fails, as too long to be a number.
    // Reading its depth for the memory count must not copy it first.
    let size = 50_000_000u32;
    let make = |last: u8| {
        let mut script = Script::new();
        script.append(OP_1);
        script.append(OP_PUSH + 4);
        script.append_slice(&size.to_le_bytes());
        script.0.extend([OP_NUM2BIN, last]);
        script
    };
    let dropped = allocated_by(&make(OP_DROP));
    let rolled = allocated_by(&make(OP_ROLL));
    assert!(
        rolled < dropped + size as usize / 2,
        "OP_ROLL allocated {rolled} bytes, OP_DROP {dropped}"
    );
}
