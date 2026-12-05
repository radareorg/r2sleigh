//! Interned variable names, stored once and never freed: `Hash` is a function of the text alone
//! and `Ord` the text, whatever the thread or order (D692, doc/adr-cold-closure.md §4).

use once_cell::race::OnceRef;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicUsize, Ordering};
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
const FIRST_TABLE_BITS: u32 = 6;
/// Entries a shard allocates at once; at most one chunk per shard is partly filled.
const CHUNK: usize = 256;
/// A table per doubling up to `usize`'s width; allocation fails long before the last.
const GENERATIONS: usize = (usize::BITS - FIRST_TABLE_BITS) as usize;

/// An open-addressed probe table of entries, each slot one atomic pointer set once.
type Table = Box<[OnceRef<'static, InternedName>]>;

/// What only the shard's lock holder touches: the entry count and the unfilled rest of a chunk.
struct Inserts {
    len: usize,
    spare: &'static mut [MaybeUninit<InternedName>],
}

/// Invariant: `tables[current]` holds every entry, at most half full, so a probe ends; a miss in
/// an older table is retried under `insert`. Aligned so the lock shares no line with a reader's.
#[repr(C, align(128))]
struct Shard {
    current: AtomicUsize,
    tables: [OnceLock<Table>; GENERATIONS],
    insert: Mutex<Inserts>,
}

impl Shard {
    const fn new() -> Self {
        Self {
            current: AtomicUsize::new(0),
            tables: [const { OnceLock::new() }; GENERATIONS],
            insert: Mutex::new(Inserts {
                len: 0,
                spare: &mut [],
            }),
        }
    }

    /// The entry for `text` in the newest table this thread sees, without a lock.
    fn find(&self, hash: u64, text: &str) -> Option<&'static InternedName> {
        let table = self.tables[self.current.load(Ordering::Acquire)].get()?;
        let mask = table.len() - 1;
        let mut at = hash as usize & mask;
        loop {
            let entry = table[at].get()?;
            if entry.hash == hash && entry.text == text {
                return Some(entry);
            }
            at = (at + 1) & mask;
        }
    }

    /// The single entry for `text`: found again under the lock, or created.
    fn insert(&self, hash: u64, text: &str) -> &'static InternedName {
        let mut inserts = self
            .insert
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        #[cfg(test)]
        LOCKED_INTERNS.set(LOCKED_INTERNS.get() + 1);
        // Every insert holds this lock, so the current table is complete here.
        if let Some(found) = self.find(hash, text) {
            return found;
        }
        let generation = self.current.load(Ordering::Relaxed);
        let mut table = self.tables[generation].get_or_init(|| empty_table(generation));
        if (inserts.len + 1) * 2 > table.len() {
            table = self.grow(generation, table);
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
        place(table, name);
        inserts.len += 1;
        name
    }

    /// Copy every entry into a table twice the size and make it current.
    fn grow(&self, generation: usize, old: &Table) -> &Table {
        let next = generation + 1;
        let table = self.tables[next].get_or_init(|| {
            let table = empty_table(next);
            old.iter()
                .filter_map(OnceRef::get)
                .for_each(|entry| place(&table, entry));
            table
        });
        self.current.store(next, Ordering::Release);
        table
    }
}

fn empty_table(generation: usize) -> Table {
    (0..1usize << (FIRST_TABLE_BITS as usize + generation))
        .map(|_| OnceRef::new())
        .collect()
}

/// Set `entry` in the first empty slot of its probe sequence; a set slot refuses, so this is
/// exact even without the shard's lock, which every caller holds.
fn place(table: &Table, entry: &'static InternedName) {
    let mask = table.len() - 1;
    let mut at = entry.hash as usize & mask;
    while table[at].set(entry).is_err() {
        at = (at + 1) & mask;
    }
}

static SHARDS: [Shard; 1 << SHARD_BITS] = [const { Shard::new() }; 1 << SHARD_BITS];

#[cfg(test)]
thread_local! {
    /// How many interns on this thread took a shard's lock.
    static LOCKED_INTERNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The single entry for a spelling, creating it the first time it is seen.
pub fn intern(text: &str) -> &'static InternedName {
    let hash = text_hash(text);
    let shard = &SHARDS[(hash >> (u64::BITS - SHARD_BITS)) as usize];
    shard
        .find(hash, text)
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
