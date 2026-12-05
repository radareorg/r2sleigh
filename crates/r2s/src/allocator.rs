//! The shell's and the radare2 plugin's allocator (D754), an allocation count for the timing gate
//! (PF4), and a heap profile (`dhat-heap`, which takes the allocator where both are asked for).

#[cfg(not(feature = "dhat-heap"))]
#[global_allocator]
static ALLOCATOR: Purging = Purging;

#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// mimalloc, returning freed pages after every [`PURGE_EVERY`] bytes freed, and in the
/// `alloc-count` build counting each allocation and the live bytes in the engine's counters.
#[cfg(not(feature = "dhat-heap"))]
struct Purging;

/// Bytes freed between two forced collects: the most a free waits to be returned (D338,
/// doc/adr-memory-model.md "Deterministic memory").
#[cfg(not(feature = "dhat-heap"))]
const PURGE_EVERY: usize = 64 << 20;

#[cfg(not(feature = "dhat-heap"))]
thread_local! {
    /// Bytes this thread freed since its last collect: each thread frees into its own heap, so one
    /// shared count would be one contended line under the preparation pool (D695).
    static FREED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Count `size` bytes freed; collect this thread's heap once [`PURGE_EVERY`] have been, a function
/// of the thread's allocation sequence alone.
#[cfg(not(feature = "dhat-heap"))]
fn freed(size: usize) {
    let freed = FREED.with(|freed| {
        let total = freed.get() + size;
        freed.set(if total < PURGE_EVERY { total } else { 0 });
        total
    });
    if freed >= PURGE_EVERY {
        collect();
    }
}

/// Collect this thread's heap, its freed count started again, and purge every arena (a forced
/// collect is process-wide); run too as a pool worker's task ends: others' frees count none (D759).
#[cfg(not(feature = "dhat-heap"))]
fn collect() {
    FREED.with(|freed| freed.set(0));
    // SAFETY: mimalloc's collect takes no pointer and may run between any two calls.
    unsafe { libmimalloc_sys::mi_collect(true) }
}

// SAFETY: each method hands the layout's size and alignment to mimalloc's aligned entry points.
#[cfg(not(feature = "dhat-heap"))]
unsafe impl std::alloc::GlobalAlloc for Purging {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        #[cfg(feature = "alloc-count")]
        r2engine::allocation::allocated(layout.size());
        unsafe { libmimalloc_sys::mi_malloc_aligned(layout.size(), layout.align()).cast() }
    }

    unsafe fn alloc_zeroed(&self, layout: std::alloc::Layout) -> *mut u8 {
        #[cfg(feature = "alloc-count")]
        r2engine::allocation::allocated(layout.size());
        unsafe { libmimalloc_sys::mi_zalloc_aligned(layout.size(), layout.align()).cast() }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: std::alloc::Layout, size: usize) -> *mut u8 {
        let moved: *mut u8 =
            unsafe { libmimalloc_sys::mi_realloc_aligned(ptr.cast(), size, layout.align()).cast() };
        // A failed realloc leaves the old block allocated, so it counts nothing.
        if !moved.is_null() {
            #[cfg(feature = "alloc-count")]
            {
                r2engine::allocation::freed(layout.size());
                r2engine::allocation::allocated(size);
            }
            freed(layout.size());
        }
        moved
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        #[cfg(feature = "alloc-count")]
        r2engine::allocation::freed(layout.size());
        unsafe { libmimalloc_sys::mi_free(ptr.cast()) };
        freed(layout.size());
    }
}

/// mimalloc v3's `mi_option_purge_delay` (`include/mimalloc.h`); libmimalloc-sys names none.
const PURGE_DELAY: libmimalloc_sys::mi_option_t = 15;

/// Purge on the freed-bytes count and a pool worker's task end, never on mimalloc's clock (D338,
/// D759). Before any phase runs; a second call, as a second radare2 core's, does nothing.
pub fn install() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    // About eleven days: no run reaches it, so only a forced collect purges.
    const NEVER: std::ffi::c_long = 1_000_000_000;
    INSTALLED.call_once(|| {
        // SAFETY: mimalloc reads its options on every purge decision; no request runs yet.
        unsafe { libmimalloc_sys::mi_option_set(PURGE_DELAY, NEVER) };
        #[cfg(not(feature = "dhat-heap"))]
        r2engine::allocation::on_task_end(collect);
    });
}

/// The shell's pool of `width` workers: W = 1 keeps glibc's arenas, and the plugin never calls it,
/// as `mallopt` would set radare2's (D26, D696, D754); the pad waits on D26's ruling (D719).
pub fn workers(width: usize) {
    if width > 1 {
        arenas_grow_in_large_steps();
    }
}

/// glibc's `M_TOP_PAD` (`malloc.h`).
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const M_TOP_PAD: std::ffi::c_int = -2;

/// A thread arena grows by `M_TOP_PAD` per `mprotect` under the address-space lock: 64 workers'
/// Sleigh loads took 1.7 s each at 128 KiB, 0.34 s at 64 MiB (D696; D719 measures it without).
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn arenas_grow_in_large_steps() {
    unsafe extern "C" {
        fn mallopt(param: std::ffi::c_int, value: std::ffi::c_int) -> std::ffi::c_int;
    }
    // SAFETY: glibc's `mallopt` is thread-safe and takes no pointer; arenas read it as they grow.
    unsafe { mallopt(M_TOP_PAD, 64 << 20) };
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn arenas_grow_in_large_steps() {}

/// The heap profile of one run, where the build takes one and `R2S_HEAP_PROFILE` asks; written to
/// `dhat-heap.json` when it drops.
pub struct Profile {
    #[cfg(feature = "dhat-heap")]
    _heap: Option<dhat::Profiler>,
}

/// Start profiling the heap where the build can and the run asks, so an `--all-features` test run
/// prints nothing extra.
pub fn profile() -> Profile {
    Profile {
        #[cfg(feature = "dhat-heap")]
        _heap: std::env::var_os("R2S_HEAP_PROFILE").map(|_| dhat::Profiler::new_heap()),
    }
}

/// The allocation count and heap peak on stderr where this build counts them and
/// `R2S_ALLOCATIONS` asks (`census.py time` reads them), and the heap profile written, before a
/// script exits.
pub fn report(_profile: Profile) {
    #[cfg(all(feature = "alloc-count", not(feature = "dhat-heap")))]
    if std::env::var_os("R2S_ALLOCATIONS").is_some() {
        use r2engine::allocation::{Evidence, allocation_count, peak_bytes};
        eprintln!("r2s: allocations: {}", Evidence(allocation_count()));
        eprintln!("r2s: heap peak: {}", Evidence(peak_bytes()));
    }
}
