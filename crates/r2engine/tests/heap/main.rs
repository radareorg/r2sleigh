//! What a request holds live on the pool against one thread, counted by this binary's allocator:
//! its own binary, so no other test's allocations count (D588, D759).

#[path = "../engine/common/mod.rs"]
mod common;

use common::{BASE, Literal};
use r2engine::allocation;
use r2engine::pool::Apart;
use r2engine::program::OpenProgram;

/// The system allocator, feeding the engine's live and peak counters.
struct Counting;

// SAFETY: each method hands its layout to the system allocator unchanged.
unsafe impl std::alloc::GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        allocation::allocated(layout.size());
        unsafe { std::alloc::System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        allocation::freed(layout.size());
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: std::alloc::Layout, size: usize) -> *mut u8 {
        let moved = unsafe { std::alloc::System.realloc(ptr, layout, size) };
        if !moved.is_null() {
            allocation::freed(layout.size());
            allocation::allocated(size);
        }
        moved
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// `bodies` functions of `instructions` adds each, then `ret`.
fn adds(bodies: u64, instructions: usize) -> Literal {
    let size = (3 * instructions + 1) as u64;
    let mut code = Vec::new();
    let mut functions = Vec::new();
    for at in 0..bodies {
        for _ in 0..instructions {
            code.extend([0x83, 0xc0, 0x01]); // add eax, 1
        }
        code.push(0xc3);
        functions.push((format!("f{at}"), BASE + at * size, size));
    }
    let functions = (functions.iter())
        .map(|(name, entry, size)| (name.as_str(), *entry, *size))
        .collect::<Vec<_>>();
    Literal::of_code(Box::leak(code.into_boxed_slice()), &functions)
}

/// The bytes the reference index's request holds at its peak above what was live before it, at
/// W = `width` less at W = 1: what the pool adds, for `bodies` functions of 64 adds each.
fn pooled(bodies: u64, width: usize) -> usize {
    let held = |width| {
        let mut program = OpenProgram::of(adds(bodies, 64));
        program.set_threads(width).expect("the pool starts");
        program.set_apart(Apart::Everywhere);
        program.functions().expect("it surveys");
        allocation::reset_peak();
        let before = allocation::live_bytes().expect("this binary counts");
        program.references().expect("it indexes");
        allocation::peak_bytes().expect("this binary counts") - before
    };
    held(width).saturating_sub(held(1))
}

/// An index listed on workers holds what it keeps of each body, not its lines until the batch
/// ends: what the pool adds grows with the width, not the body count (D588 at any W, D759).
#[test]
fn an_index_listed_on_workers_holds_its_claims_not_every_bodys_lines() {
    let few = pooled(64, 4);
    let many = pooled(1024, 4);
    // Sixteen times the bodies: every body's lines held add about sixteen times as much.
    assert!(
        many < 4 * few,
        "W = 4 adds {many} bytes over 1024 bodies, {few} over 64"
    );
}
