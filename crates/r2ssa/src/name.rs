//! Interned names, stored once and never freed; `Hash` and `Ord` read the text alone (D692). A
//! grown shard frees its old probe table once no reader can hold it (D775, adr-cold-closure.md).

use once_cell::race::OnceRef;
use std::mem::MaybeUninit;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering, fence};
use std::sync::{Mutex, OnceLock};

use crate::var::SSAVarNameKind;

/// One spelling, stored once for the life of the process.
///
/// Everything a spelling decides on its own -- which kind of location it
/// names -- is settled here rather than re-parsed at each of the hundreds of thousands of places
/// that ask.
pub struct InternedName {
    hash: u64,
    text: &'static str,
    kind: SSAVarNameKind,
}

impl InternedName {
    /// The spelling itself.
    pub const fn text(&self) -> &'static str {
        self.text
    }

    /// `text_hash` of the spelling: equal spellings hash equal, two spellings may collide.
    pub const fn text_hash(&self) -> u64 {
        self.hash
    }

    /// Which prefix this spelling carries, for display.
    pub(crate) const fn kind(&self) -> SSAVarNameKind {
        self.kind
    }

    /// A register spelling that never enters the table, for a proof whose
    /// subject is not the name: Kani cannot compile the table's locks.
    #[cfg(kani)]
    pub(crate) const fn unregistered(text: &'static str) -> Self {
        Self {
            hash: text_hash(text),
            text,
            kind: SSAVarNameKind::RegisterAlias,
        }
    }
}

impl PartialEq for InternedName {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for InternedName {}

impl std::hash::Hash for InternedName {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.hash.hash(state);
    }
}

impl std::fmt::Debug for InternedName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.text, f)
    }
}

/// A fixed 64-bit hash of `text`, the same in every process, build and host; not an identity,
/// since every reader compares the text or the entry, so a collision costs a probe.
pub const fn text_hash(text: &str) -> u64 {
    const SEED: u64 = 0x243f_6a88_85a3_08d3;
    const MULTIPLIER: u64 = 0x9e37_79b9_7f4a_7c15;
    const FINAL: u64 = 0xc2b2_ae3d_27d4_eb4f;
    const fn fold(left: u64, right: u64) -> u64 {
        let product = (left as u128) * (right as u128);
        (product as u64) ^ ((product >> 64) as u64)
    }
    let mut rest = text.as_bytes();
    let mut state = fold(SEED ^ rest.len() as u64, FINAL);
    while let Some((word, tail)) = rest.split_first_chunk::<8>() {
        state = fold(state ^ u64::from_le_bytes(*word), MULTIPLIER);
        rest = tail;
    }
    if !rest.is_empty() {
        let mut word = 0u64;
        let mut at = 0;
        while at < rest.len() {
            word |= (rest[at] as u64) << (8 * at);
            at += 1;
        }
        state = fold(state ^ word, MULTIPLIER);
    }
    fold(state, FINAL)
}

/// Shards are chosen by the hash's high bits, a slot by its low bits.
const SHARD_BITS: u32 = 6;
/// A shard's first probe table; each later one is twice the last.
const FIRST_TABLE_LEN: usize = 1 << 6;
/// Entries a shard allocates at once; at most one chunk per shard is partly filled.
const CHUNK: usize = 256;

/// An open-addressed probe table of entries, each slot one atomic pointer set once.
struct Table {
    slots: Box<[OnceRef<'static, InternedName>]>,
}

impl Table {
    fn empty(len: usize) -> Box<Self> {
        #[cfg(test)]
        TABLE_BYTES.fetch_add(Self::bytes(len), Ordering::Relaxed);
        Box::new(Self {
            slots: (0..len).map(|_| OnceRef::new()).collect(),
        })
    }

    /// The entry for `text`, if this table holds it.
    fn find(&self, hash: u64, text: &str) -> Option<&'static InternedName> {
        let mask = self.slots.len() - 1;
        let mut at = hash as usize & mask;
        loop {
            let entry = self.slots[at].get()?;
            if entry.hash == hash && entry.text == text {
                return Some(entry);
            }
            at = (at + 1) & mask;
        }
    }

    /// Set `entry` in the first empty slot of its probe sequence; a set slot refuses, so this is
    /// exact even without the shard's lock, which every caller holds.
    fn place(&self, entry: &'static InternedName) {
        let mask = self.slots.len() - 1;
        let mut at = entry.hash as usize & mask;
        while self.slots[at].set(entry).is_err() {
            at = (at + 1) & mask;
        }
    }

    #[cfg(test)]
    const fn bytes(len: usize) -> usize {
        len * size_of::<OnceRef<'static, InternedName>>()
    }
}

#[cfg(test)]
impl Drop for Table {
    fn drop(&mut self) {
        TABLE_BYTES.fetch_sub(Self::bytes(self.slots.len()), Ordering::Relaxed);
        FREED_TABLES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(std::ptr::from_ref(self) as usize);
    }
}

/// What only the shard's lock holder touches: the entry count and the unfilled rest of a chunk.
struct Inserts {
    len: usize,
    spare: &'static mut [MaybeUninit<InternedName>],
}

/// Invariant: `table` holds every entry, at most half full, so a probe ends; a miss is retried
/// under `insert`. Aligned so the lock shares no line with a reader's.
#[repr(C, align(128))]
struct Shard {
    /// The live table, from `Box::into_raw`, null until the first insert; only `insert` swaps it.
    table: AtomicPtr<Table>,
    insert: Mutex<Inserts>,
}

/// What keeps a loaded table alive: this thread's read section, or the shard's lock.
trait Holds {}
impl Holds for Section {}
impl Holds for std::sync::MutexGuard<'_, Inserts> {}

impl Shard {
    const fn new() -> Self {
        Self {
            table: AtomicPtr::new(std::ptr::null_mut()),
            insert: Mutex::new(Inserts {
                len: 0,
                spare: &mut [],
            }),
        }
    }

    /// The live table as seen under `held`, borrowed no longer than `held` lasts.
    fn table<'h>(&self, _held: &'h impl Holds) -> Option<&'h Table> {
        // SeqCst pairs with `Retired::free`'s fence, so a section that loads the old table is seen.
        let table = self.table.load(Ordering::SeqCst);
        // SAFETY: a table is freed only by `Retired::free`, after `insert` unlinked it under the
        // lock and every section open at that moment closed; `held` is the lock or a later section.
        unsafe { table.as_ref() }
    }

    /// The entry for `text` in the live table, without a lock.
    fn find(&self, section: &Section, hash: u64, text: &str) -> Option<&'static InternedName> {
        self.table(section)?.find(hash, text)
    }

    /// The single entry for `text`: found again under the lock, or created.
    fn insert(&self, hash: u64, text: &str) -> &'static InternedName {
        let (name, retired) = self.insert_locked(hash, text);
        if let Some(retired) = retired {
            retired.free();
        }
        name
    }

    /// The entry, and the table a growth unlinked, freed once the lock is released.
    fn insert_locked(&self, hash: u64, text: &str) -> (&'static InternedName, Option<Retired>) {
        let mut inserts = self
            .insert
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        #[cfg(test)]
        LOCKED_INTERNS.set(LOCKED_INTERNS.get() + 1);
        // Every insert holds this lock, so the live table is complete here.
        let live = self.table(&inserts);
        if let Some(found) = live.and_then(|table| table.find(hash, text)) {
            return (found, None);
        }
        let len = live.map_or(0, |table| table.slots.len());
        let mut retired = None;
        if (inserts.len + 1) * 2 > len {
            let grown = Table::empty((len * 2).max(FIRST_TABLE_LEN));
            live.into_iter()
                .flat_map(|table| table.slots.iter().filter_map(OnceRef::get))
                .for_each(|entry| grown.place(entry));
            let old = self.table.swap(Box::into_raw(grown), Ordering::SeqCst);
            retired = NonNull::new(old).map(Retired);
        }
        if inserts.spare.is_empty() {
            inserts.spare = Box::leak(Box::new_uninit_slice(CHUNK));
        }
        let (slot, spare) = std::mem::take(&mut inserts.spare)
            .split_first_mut()
            .expect("a refilled chunk is not empty");
        inserts.spare = spare;
        let text: &'static str = Box::leak(text.to_owned().into_boxed_str());
        let name: &'static InternedName = slot.write(InternedName {
            hash,
            text,
            kind: SSAVarNameKind::classify(text),
        });
        self.table(&inserts)
            .expect("the shard has a table once it grew")
            .place(name);
        inserts.len += 1;
        (name, retired)
    }
}

/// A table `insert` unlinked: no section opened after the unlinking can load it.
struct Retired(NonNull<Table>);

impl Retired {
    /// Free the table once every section open when it was unlinked has closed.
    fn free(self) {
        // Pairs with `Section::enter` and `Shard::table`: a section that loaded the old table
        // reads odd here (doc/adr-cold-closure.md §4, D775).
        fence(Ordering::SeqCst);
        for reader in READERS
            .iter()
            .map_while(OnceLock::get)
            .flat_map(|chunk| chunk.iter())
        {
            reader.wait_out();
        }
        // SAFETY: `self.0` came from `Box::into_raw` and was unlinked once, by the `insert` that
        // made this `Retired`; every section that could have loaded it has closed.
        drop(unsafe { Box::from_raw(self.0.as_ptr()) });
    }
}

/// One thread's read state: `seq` is odd while the thread is inside a section.
#[repr(align(128))]
struct Reader {
    seq: AtomicU64,
    leased: AtomicBool,
}

impl Reader {
    const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            leased: AtomicBool::new(false),
        }
    }

    /// Return once the section this reader is in, if any, has closed. It ends: a section is one
    /// probe of a half-full table and waits on nothing.
    fn wait_out(&self) {
        let seq = self.seq.load(Ordering::Acquire);
        if seq.is_multiple_of(2) {
            return;
        }
        let mut spins = 0u32;
        while self.seq.load(Ordering::Acquire) == seq {
            spins = spins.saturating_add(1);
            if spins < 64 {
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
    }
}

/// Chunk `i` holds `2^i` readers, so the chunks never run out; a reader is never freed.
static READERS: [OnceLock<Box<[Reader]>>; 32] = [const { OnceLock::new() }; 32];

/// This thread's reader, returned for reuse when the thread exits.
struct Lease(&'static Reader);

impl Lease {
    fn take() -> Self {
        let reader = (0..READERS.len())
            .flat_map(|chunk| {
                READERS[chunk]
                    .get_or_init(|| (0..1usize << chunk).map(|_| Reader::new()).collect())
                    .iter()
            })
            .find(|reader| {
                reader
                    .leased
                    .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            })
            .expect("2^32 - 1 readers outnumber threads");
        // Orders a grower that missed this reader's chunk before the reader's first section.
        fence(Ordering::SeqCst);
        Self(reader)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.leased.store(false, Ordering::Release);
    }
}

/// A read section: while it lasts, no table this thread loads is freed.
struct Section {
    reader: &'static Reader,
    entered: u64,
}

impl Section {
    fn enter(reader: &'static Reader) -> Self {
        let entered = reader.seq.fetch_add(1, Ordering::SeqCst);
        debug_assert!(entered.is_multiple_of(2), "sections do not nest");
        Self { reader, entered }
    }
}

impl Drop for Section {
    fn drop(&mut self) {
        self.reader.seq.store(self.entered + 2, Ordering::Release);
    }
}

thread_local! {
    static LEASE: Lease = Lease::take();
}

static SHARDS: [Shard; 1 << SHARD_BITS] = [const { Shard::new() }; 1 << SHARD_BITS];

#[cfg(test)]
thread_local! {
    /// How many interns on this thread took a shard's lock.
    static LOCKED_INTERNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Bytes of every probe table not yet freed, live or retired.
#[cfg(test)]
static TABLE_BYTES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The address of every probe table freed so far.
#[cfg(test)]
static FREED_TABLES: Mutex<Vec<usize>> = Mutex::new(Vec::new());

/// The single entry for a spelling, creating it the first time it is seen.
pub fn intern(text: &str) -> &'static InternedName {
    let hash = text_hash(text);
    let shard = &SHARDS[(hash >> (u64::BITS - SHARD_BITS)) as usize];
    // A thread whose lease is gone, during its exit, reads under the lock.
    LEASE
        .try_with(|lease| shard.find(&Section::enter(lease.0), hash, text))
        .ok()
        .flatten()
        .unwrap_or_else(|| shard.insert(hash, text))
}

/// A spelling written into the stack, so a name the table already holds
/// costs no allocation at all.
///
/// Sixty-four bytes covers every spelling the lifter builds -- the longest is
/// a space number and a sixteen-digit offset -- and a longer one falls back to
/// the heap rather than truncating, because a truncated name would silently
/// merge two locations.
struct StackSpelling {
    buffer: [u8; 64],
    len: usize,
    spilled: Option<String>,
}

impl StackSpelling {
    const fn new() -> Self {
        Self {
            buffer: [0; 64],
            len: 0,
            spilled: None,
        }
    }

    fn push_lowercased(&mut self, text: &str) {
        if self.spilled.is_none() && self.len + text.len() <= self.buffer.len() {
            for (slot, byte) in self.buffer[self.len..].iter_mut().zip(text.bytes()) {
                *slot = byte.to_ascii_lowercase();
            }
            self.len += text.len();
            return;
        }
        let mut spilled = String::from(self.as_str());
        spilled.push_str(&text.to_ascii_lowercase());
        self.spilled = Some(spilled);
    }

    fn as_str(&self) -> &str {
        match self.spilled.as_deref() {
            Some(spilled) => spilled,
            // Every write is a `&str`, so the bytes are valid UTF-8.
            None => std::str::from_utf8(&self.buffer[..self.len]).unwrap_or_default(),
        }
    }
}

impl std::fmt::Write for StackSpelling {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        if let Some(spilled) = self.spilled.as_mut() {
            spilled.push_str(text);
            return Ok(());
        }
        if self.len + text.len() <= self.buffer.len() {
            self.buffer[self.len..self.len + text.len()].copy_from_slice(text.as_bytes());
            self.len += text.len();
            return Ok(());
        }
        let mut spilled = String::with_capacity(self.len + text.len());
        spilled.push_str(self.as_str());
        spilled.push_str(text);
        self.spilled = Some(spilled);
        Ok(())
    }
}

/// The entry for a spelling given as a format, written without allocating one.
pub fn intern_fmt(spelling: std::fmt::Arguments<'_>) -> &'static InternedName {
    use std::fmt::Write;
    let mut written = StackSpelling::new();
    let _ = written.write_fmt(spelling);
    intern(written.as_str())
}

/// The entry for a spelling lowercased on the way in.
///
/// Lowercasing a byte at a time is exact here because only `A`-`Z` change and
/// those bytes never appear inside a multi-byte sequence; a name carrying
/// anything but ASCII takes the Unicode path instead.
pub fn intern_ascii_lowercase(text: &str) -> &'static InternedName {
    if !text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return intern(text);
    }
    if !text.is_ascii() {
        return intern(&text.to_lowercase());
    }
    let mut written = StackSpelling::new();
    written.push_lowercased(text);
    intern(written.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::{BuildHasher, BuildHasherDefault};
    use std::sync::{Arc, Barrier};

    fn fresh(prefix: &str, count: usize) -> Vec<String> {
        (0..count).map(|at| format!("{prefix}-{at:x}")).collect()
    }

    #[test]
    fn one_spelling_is_stored_once() {
        let first = intern("interning-test-rax");
        let second = intern(&String::from("interning-test-rax"));
        assert!(std::ptr::eq(first, second));
        assert_eq!(first.text(), "interning-test-rax");
        assert_eq!(first.text_hash(), second.text_hash());
    }

    #[test]
    fn different_spellings_are_different_entries() {
        let first = intern("interning-test-a");
        let second = intern("interning-test-b");
        assert!(!std::ptr::eq(first, second));
        assert_ne!(first, second);
    }

    #[test]
    fn the_text_hash_is_fixed() {
        const RAX: u64 = text_hash("rax");
        assert_eq!(RAX, text_hash(&String::from("rax")));
        // Computed apart from this code, by a Python transcription of `text_hash`.
        assert_eq!(text_hash(""), 0x8a32_c964_3e69_4153);
        assert_eq!(RAX, 0xf735_28aa_8b62_4e80);
        assert_eq!(text_hash("tmp:401334:8"), 0x364b_6377_b7c1_f2f2);
        assert_eq!(text_hash("const:ffffffffffffffff"), 0x7ff2_a743_fbee_9aa3);
    }

    /// Two threads intern the same spellings in opposite orders, racing: one
    /// entry per spelling, and Hash and Ord read only its text.
    #[test]
    fn opposite_orders_on_two_threads_agree() {
        let texts = Arc::new(fresh("interning-order", 20_000));
        let start = Arc::new(Barrier::new(2));
        let run = |reverse: bool| {
            let (texts, start) = (Arc::clone(&texts), Arc::clone(&start));
            std::thread::spawn(move || intern_in_order(&texts, reverse, &start))
        };
        let (forward, backward) = (run(false), run(true));
        let (forward, backward) = (forward.join().unwrap(), backward.join().unwrap());
        let hasher = BuildHasherDefault::<rustc_hash::FxHasher>::default();
        let vars = |names: &[&'static InternedName]| -> Vec<crate::SSAVar> {
            names
                .iter()
                .map(|name| crate::SSAVar::from_interned(name, 1, 8))
                .collect()
        };
        let (mut left, mut right) = (vars(&forward), vars(&backward));
        for ((text, a), (b, (x, y))) in texts
            .iter()
            .zip(&forward)
            .zip(backward.iter().zip(left.iter().zip(&right)))
        {
            assert!(std::ptr::eq(*a, *b), "{text}");
            assert_eq!(a.text_hash(), text_hash(text));
            assert_eq!(hasher.hash_one(x), hasher.hash_one(y));
            assert_eq!(x.index_hash(), y.index_hash());
        }
        left.reverse();
        left.sort();
        right.sort();
        assert_eq!(left, right);
    }

    /// `texts` interned once `start` opens, in order or `reverse`d, each name at its text's index.
    fn intern_in_order(
        texts: &[String],
        reverse: bool,
        start: &Barrier,
    ) -> Vec<&'static InternedName> {
        let mut order: Vec<usize> = (0..texts.len()).collect();
        if reverse {
            order.reverse();
        }
        start.wait();
        let mut names = vec![None; texts.len()];
        for at in order {
            names[at] = Some(intern(&texts[at]));
        }
        names.into_iter().map(Option::unwrap).collect::<Vec<_>>()
    }

    /// Once a spelling is held, no thread takes a lock to find it through any entry point, even
    /// while another thread inserts and grows the tables.
    #[test]
    fn held_spellings_are_found_without_a_lock() {
        let mut held = fresh("interning-held", 4_096);
        held.extend(fresh(
            &"interning-held-past-the-stack-buffer-".repeat(2),
            16,
        ));
        let texts = Arc::new(held);
        for text in texts.iter() {
            intern(text);
        }
        let start = Arc::new(Barrier::new(9));
        let readers: Vec<_> = (0..8)
            .map(|_| {
                let (texts, start) = (Arc::clone(&texts), Arc::clone(&start));
                std::thread::spawn(move || find_held(&texts, &start))
            })
            .collect();
        let writer = {
            let start = Arc::clone(&start);
            std::thread::spawn(move || grow_tables(&start))
        };
        writer.join().unwrap();
        for reader in readers {
            assert_eq!(reader.join().unwrap(), 0);
        }
    }

    /// The locks taken finding each of `texts` 16 times by every entry point once `start` opens.
    fn find_held(texts: &[String], start: &Barrier) -> usize {
        let upper: Vec<String> = texts.iter().map(|text| text.to_ascii_uppercase()).collect();
        start.wait();
        let before = LOCKED_INTERNS.get();
        for _ in 0..16 {
            for (text, upper) in texts.iter().zip(&upper) {
                let name = intern(text);
                assert!(std::ptr::eq(name, intern_fmt(format_args!("{text}"))));
                assert!(std::ptr::eq(name, intern_ascii_lowercase(upper)));
            }
        }
        LOCKED_INTERNS.get() - before
    }

    /// Fresh spellings inserted once `start` opens, growing the tables while readers find theirs.
    fn grow_tables(start: &Barrier) {
        start.wait();
        for text in fresh("interning-growing", 50_000) {
            intern(&text);
        }
    }

    fn shard_of(text: &str) -> usize {
        (text_hash(text) >> (u64::BITS - SHARD_BITS)) as usize
    }

    fn freed_tables() -> Vec<usize> {
        FREED_TABLES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// A table a growth unlinks stays allocated while a section that loaded it is open, and is
    /// freed by that growth once the section closes (D775).
    #[test]
    fn a_retired_table_outlives_every_section_that_holds_it() {
        let shard = shard_of("interning-grace");
        intern("interning-grace");
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (close_tx, close_rx) = std::sync::mpsc::channel::<()>();
        let reader = std::thread::spawn(move || {
            LEASE.with(|lease| {
                let section = Section::enter(lease.0);
                let table = SHARDS[shard].table(&section).unwrap();
                let entries = table.slots.iter().filter_map(OnceRef::get).count();
                held_tx
                    .send((std::ptr::from_ref(table) as usize, freed_tables().len()))
                    .unwrap();
                close_rx.recv().unwrap();
                // Still allocated: every entry it held is still read through it.
                let again = table.slots.iter().filter_map(OnceRef::get).count();
                assert!(again >= entries);
            })
        });
        let (held, freed_before) = held_rx.recv().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let grower = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || grow_shard(shard, &stop))
        };
        let begin = std::time::Instant::now();
        while SHARDS[shard].table.load(Ordering::SeqCst) as usize == held {
            assert!(begin.elapsed().as_secs() < 120, "the shard never grew");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!freed_tables()[freed_before..].contains(&held));
        stop.store(true, Ordering::Relaxed);
        close_tx.send(()).unwrap();
        reader.join().unwrap();
        grower.join().unwrap();
        assert!(freed_tables()[freed_before..].contains(&held));
    }

    /// Fresh spellings of `shard` interned until `stop` is set.
    fn grow_shard(shard: usize, stop: &AtomicBool) {
        let texts = (0..).map(|at| format!("interning-grace-{at:x}"));
        for text in texts.filter(|text| shard_of(text) == shard) {
            intern(&text);
            if stop.load(Ordering::Relaxed) {
                return;
            }
        }
    }

    /// Readers racing two growing writers, small enough for Miri, which reports any read of a
    /// freed table (`cargo +nightly miri test -p r2ssa --lib name::tests::readers_racing`).
    #[test]
    fn readers_racing_growth_read_no_freed_table() {
        let held = Arc::new(fresh("interning-racing-held", 32));
        held.iter().for_each(|text| _ = intern(text));
        let start = Arc::new(Barrier::new(4));
        let threads: Vec<_> = (0..4)
            .map(|thread| {
                let (held, start) = (Arc::clone(&held), Arc::clone(&start));
                std::thread::spawn(move || race(thread, &held, &start))
            })
            .collect();
        for thread in threads {
            assert_eq!(thread.join().unwrap(), 0);
        }
    }

    /// One thread of the race: the first two write fresh spellings, the rest find `held`.
    fn race(thread: usize, held: &[String], start: &Barrier) -> usize {
        if thread >= 2 {
            return find_held(held, start);
        }
        let texts = fresh(&format!("interning-racing-{thread}"), 3_000);
        intern_in_order(&texts, false, start);
        0
    }

    const STRESS_CHILD: &str = "R2SSA_NAME_STRESS_CHILD";

    /// Writers racing in pairs while readers find held spellings without a lock: one entry each,
    /// then only the live tables' bytes. Its own process, so no other test is growing a table.
    #[test]
    fn retired_tables_are_freed_under_concurrent_growth() {
        if std::env::var(STRESS_CHILD).is_err() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "name::tests::retired_tables_are_freed_under_concurrent_growth",
                ])
                .args(["--nocapture", "--test-threads=1"])
                .env(STRESS_CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }
        let held = Arc::new(fresh("interning-stress-held", 2_048));
        held.iter().for_each(|text| _ = intern(text));
        let start = Arc::new(Barrier::new(12));
        let writers: Vec<_> = (0..8)
            .map(|writer| {
                let texts = Arc::new(fresh(&format!("interning-stress-{}", writer / 2), 40_000));
                let start = Arc::clone(&start);
                std::thread::spawn(move || intern_in_order(&texts, writer % 2 == 1, &start))
            })
            .collect();
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let (held, start) = (Arc::clone(&held), Arc::clone(&start));
                std::thread::spawn(move || find_held(&held, &start))
            })
            .collect();
        let written: Vec<_> = writers.into_iter().map(|w| w.join().unwrap()).collect();
        for pair in written.chunks(2) {
            assert!(
                pair[0]
                    .iter()
                    .zip(&pair[1])
                    .all(|(a, b)| std::ptr::eq(*a, *b))
            );
        }
        for reader in readers {
            assert_eq!(reader.join().unwrap(), 0);
        }
        let live: usize = SHARDS
            .iter()
            .map(|shard| {
                let inserts = shard.insert.lock().unwrap();
                shard
                    .table(&inserts)
                    .map_or(0, |table| Table::bytes(table.slots.len()))
            })
            .sum();
        assert_eq!(TABLE_BYTES.load(Ordering::Relaxed), live);
    }

    /// `rax`'s variable hashes to values computed apart (Python transcriptions of `text_hash`,
    /// `index_hash` and rustc-hash 2.1.3's `FxHasher`); a first-seen id had no fixed value.
    #[test]
    fn a_variables_hashes_are_fixed() {
        let rax = crate::SSAVar::from_interned(intern("rax"), 1, 8);
        assert_eq!(rax.index_hash(), 0xa039_c9c6_7e3f_74da);
        // A rustc-hash bump moves this and every FxHashMap order: re-derive it, never re-bless.
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            BuildHasherDefault::<rustc_hash::FxHasher>::default().hash_one(&rax),
            0xe863_70fb_f71a_68d3
        );
    }

    const CHILD: &str = "R2SSA_NAME_HASH_CHILD";
    const LINE: &str = "name-hash ";

    fn hash_lines(texts: &[String]) -> Vec<String> {
        let hasher = BuildHasherDefault::<rustc_hash::FxHasher>::default();
        texts
            .iter()
            .map(|text| {
                let var = crate::SSAVar::from_interned(intern(text), 1, 8);
                format!("{text} {:x} {:x}", hasher.hash_one(&var), var.index_hash())
            })
            .collect()
    }

    /// A fresh process interning thousands of other spellings first, then these in reverse,
    /// hashes every variable as this one does.
    #[test]
    fn another_process_and_order_hash_alike() {
        let mut texts: Vec<String> = ["rax", "RSP", "tmp:401334:8", "const:ffffffffffffffff"]
            .map(String::from)
            .into();
        texts.extend(fresh("interning-process", 64));
        if let Ok(prelude) = std::env::var(CHILD) {
            for text in fresh("interning-prelude", prelude.parse().unwrap()) {
                intern(&text);
            }
            texts.iter().rev().for_each(|text| _ = intern(text));
            for line in hash_lines(&texts) {
                println!("{LINE}{line}");
            }
            return;
        }
        let expected = hash_lines(&texts);
        for prelude in [0, 5_000] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "name::tests::another_process_and_order_hash_alike",
                ])
                .args(["--nocapture", "--test-threads=1"])
                .env(CHILD, prelude.to_string())
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let lines: Vec<String> = String::from_utf8_lossy(&output.stdout)
                .lines()
                // libtest's own `test ... ` may precede the first line on its row.
                .filter_map(|line| Some(line.split_once(LINE)?.1.to_owned()))
                .collect();
            assert_eq!(lines, expected, "after {prelude} other spellings");
        }
    }

    /// Each of `texts` interned `rounds` times over.
    fn intern_rounds(texts: &[String], rounds: usize) {
        for _ in 0..rounds {
            for text in texts {
                std::hint::black_box(intern(text));
            }
        }
    }

    /// The scaling measurement: held spellings on 1 and 8 threads. Run with
    /// `cargo test --release -p r2ssa name::tests::scaling -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, not a gate"]
    fn scaling() {
        let texts = Arc::new(fresh("tmp:scaling", 1 << 16));
        for text in texts.iter() {
            intern(text);
        }
        let rounds = 64;
        for threads in [1, 8] {
            let begin = std::time::Instant::now();
            let workers: Vec<_> = (0..threads)
                .map(|_| {
                    let texts = Arc::clone(&texts);
                    std::thread::spawn(move || intern_rounds(&texts, rounds))
                })
                .collect();
            for worker in workers {
                worker.join().unwrap();
            }
            let elapsed = begin.elapsed();
            let interns = threads * rounds * texts.len();
            println!(
                "{threads} threads: {interns} interns in {elapsed:?}, {:.1} ns each per thread",
                elapsed.as_nanos() as f64 * threads as f64 / interns as f64
            );
        }
        let fresh_texts: Vec<Vec<String>> = (0..8)
            .map(|thread| fresh(&format!("tmp:scaling-new-{thread}"), 1 << 15))
            .collect();
        let begin = std::time::Instant::now();
        std::thread::scope(|scope| {
            for texts in &fresh_texts {
                scope.spawn(move || texts.iter().for_each(|text| _ = intern(text)));
            }
        });
        println!(
            "8 threads: {} new spellings in {:?}",
            8 << 15,
            begin.elapsed()
        );
    }
}
