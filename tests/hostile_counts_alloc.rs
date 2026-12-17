//! A count the sender declares must not size an allocation, measured with a
//! counting allocator rather than left to abort the process: a large
//! reservation that is never touched can succeed on a system that
//! overcommits memory, so a test that waits for an abort may pass.
//!
//! `hdrsen` and `dsdetected` arrive unasked, and an entry parses into
//! hundreds of bytes, so their counts are the ones checked here.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use chain_gang::messages::{Dsdetected, HdrsEn, DSDETECTED_VERSION};
use chain_gang::util::Serializable;

/// The largest single allocation since the last reset
static LARGEST: AtomicUsize = AtomicUsize::new(0);

struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LARGEST.fetch_max(layout.size(), Ordering::SeqCst);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LARGEST.fetch_max(new_size, Ordering::SeqCst);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The tests share the counter, so they run one at a time
static SERIAL: Mutex<()> = Mutex::new(());

/// The largest single allocation `f` makes
fn largest_allocation(f: impl FnOnce()) -> usize {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    LARGEST.store(0, Ordering::SeqCst);
    f();
    LARGEST.load(Ordering::SeqCst)
}

/// A count of `u32::MAX` in its canonical form, the largest the readers take
fn u32_max_count() -> Vec<u8> {
    let mut v = vec![0xfe];
    v.extend_from_slice(&u32::MAX.to_le_bytes());
    v
}

const LIMIT: usize = 1 << 20;

#[test]
fn hdrsen_does_not_allocate_for_its_header_count() {
    let bytes = u32_max_count();
    let largest = largest_allocation(|| {
        assert!(HdrsEn::read(&mut Cursor::new(&bytes)).is_err());
    });
    assert!(largest < LIMIT, "allocated {largest} bytes");
}

#[test]
fn dsdetected_does_not_allocate_for_its_block_count() {
    let mut bytes = DSDETECTED_VERSION.to_le_bytes().to_vec();
    bytes.extend_from_slice(&u32_max_count());
    let largest = largest_allocation(|| {
        assert!(Dsdetected::read(&mut Cursor::new(&bytes)).is_err());
    });
    assert!(largest < LIMIT, "allocated {largest} bytes");
}

#[test]
fn dsdetected_does_not_allocate_for_a_header_count() {
    let mut bytes = DSDETECTED_VERSION.to_le_bytes().to_vec();
    bytes.push(2);
    bytes.extend_from_slice(&u32_max_count());
    let largest = largest_allocation(|| {
        assert!(Dsdetected::read(&mut Cursor::new(&bytes)).is_err());
    });
    assert!(largest < LIMIT, "allocated {largest} bytes");
}
