//! `fixpoint::components` sets up its worklist once, not once per SCC: the bytes it allocates grow
//! linearly in the node count over singleton components (doc/adr-fixpoint.md, "Components").

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use r2ssa::dense::{Csr, Node};
use r2ssa::fixpoint::components;

struct Counting;

thread_local! {
    static BYTES: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: every call forwards to `System`; the counter is a thread-local `Cell` that never allocates.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        _ = BYTES.try_with(|bytes| bytes.set(bytes.get() + layout.size()));
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        _ = BYTES.try_with(|bytes| bytes.set(bytes.get() + size));
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The bytes one run over a call chain `0 → 1 → … → n-1` allocates: `n` singleton components.
fn bytes_for(count: usize) -> usize {
    let callees = Csr::from_pairs(
        count,
        (1..count).map(|to| (Node(to as u32 - 1), Node(to as u32))),
    );
    let before = BYTES.with(Cell::get);
    let run = components("cost", &callees, &mut (), |_, _| 1, |_, _| false);
    let spent = BYTES.with(Cell::get) - before;
    assert_eq!((run.components, run.evaluations), (count, count as u64));
    spent
}

/// Four times the components cost at most about four times the bytes; a membership set zeroed afresh
/// for each component costs sixteen.
#[test]
fn setup_cost_grows_linearly_with_the_component_count() {
    let small = bytes_for(4096);
    let large = bytes_for(4 * 4096);
    assert!(
        large <= 5 * small,
        "4096 components: {small} bytes; 16384: {large} bytes"
    );
}
