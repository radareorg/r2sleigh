//! Decompiler adapter for the radare2 core plugin.

mod engine;
mod ffi;

use crate::opened::Opened;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use r2engine::program::{Container, Containing, FunctionGraph, GraphBlock, OpenProgram};
use r2engine::{
    CReference, CRole, EngineCancellationToken, EngineRendering, RenderRefusalJson, Stopped,
    VerdictJson,
};
use r2image::{Arch, Endian, Image, ImageError, Permissions};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

/// The most bytes the host copies out of radare2: the file, or a raw map (doc/adr-radare2-host.md).
const CAPTURE_BUDGET: u64 = 1 << 30;
/// The most bytes radare2 may have written over them: the patch layer holds each as an entry.
const WRITTEN_BUDGET: usize = 4 << 20;
/// The most bytes one pass (a load, a refresh) compares through radare2's maps: as many as it copies.
const SCAN_BUDGET: u64 = CAPTURE_BUDGET;
/// The most bytes one comparison with radare2's view reads at once; its break is read between.
const CHUNK: u64 = 1 << 20;
/// How often the watcher reads radare2's break while the engine works.
const BREAK_POLL: Duration = Duration::from_millis(20);
/// radare2's console drops what a broken command prints, so a break is said as an error.
const STOPPED: &str = "stopped by radare2's break";
const HELP: &str = "Usage: r2s pdc[?aojc*l] @ address
       pd:s[?aojc*l] @ address
 pdc    decompile the selected function
 pdcj   annotated JSON
 pdcjb  annotated JSON with origins confined to one block
 pdco   show instruction offsets
 pdca   show assembly alongside C
 pdcc   show the standalone C translation unit
 pdc*   emit CCu comment commands
 pdcl   decompile successive functions (default 3, at most 32)
";

#[derive(Clone, Debug, PartialEq, Eq)]
struct Descriptor {
    id: String,
    /// radare2's descriptor the file is read from.
    fd: i64,
    size: u64,
    arch: String,
    bits: u32,
    big_endian: bool,
    base: u64,
    virtual_io: bool,
    raw_map: Option<RawMap>,
    relocation_cache: bool,
    /// What makes radare2's I/O view more than static bytes at byte addresses.
    unstatic: Option<Unstatic>,
}

/// A radare2 I/O view the engine refuses to read as a program's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unstatic {
    Debugging,
    Masked,
    WordAddressed,
}

impl Unstatic {
    const fn reason(self) -> &'static str {
        match self {
            Self::Debugging => "r2s needs a static I/O view, and radare2 is debugging (cfg.debug)",
            Self::Masked => "r2s needs an unmasked I/O view, and radare2 masks addresses (io.mask)",
            Self::WordAddressed => {
                "r2s needs a byte-addressed I/O view, and radare2's addresses span several bytes"
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RawMap {
    start: u64,
    size: u64,
    permissions: u32,
}

struct Request {
    target: Descriptor,
    seek: u64,
    entry: Option<u64>,
    mode: String,
    count: Option<usize>,
    /// The workers alone reads run on: `r2s.threads` (D695).
    threads: usize,
    /// The radare2 addresses its I/O cache holds written bytes at.
    cached: Vec<Range<u64>>,
}

/// Why a request has no answer: radare2's break, or a reason the request states.
#[derive(Debug)]
enum Refusal {
    Stopped,
    Said(String),
}

impl From<String> for Refusal {
    fn from(reason: String) -> Self {
        Self::Said(reason)
    }
}

impl From<&str> for Refusal {
    fn from(reason: &str) -> Self {
        Self::Said(reason.to_owned())
    }
}

/// The engine's typed refusal, spelled: its stop stays the break it is (D777).
impl From<r2engine::Refusal> for Refusal {
    fn from(refusal: r2engine::Refusal) -> Self {
        match refusal {
            r2engine::Refusal::Stopped => Self::Stopped,
            refusal => Self::Said(crate::refused::spelled(refusal)),
        }
    }
}

/// What a host read reads: the descriptor's own bytes, or radare2's maps with its cache over them
/// and its relocation overlay beneath none of them.
#[derive(Clone, Copy)]
enum Space {
    File,
    Mapped,
}

/// `size` bytes at radare2's address `at`, and the descriptor offset backing them; none where
/// radare2 maps nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Piece {
    at: u64,
    size: u64,
    backing: Option<Backing>,
    /// Which map: radare2 stamps each it makes, so a reopen's are others.
    map: u64,
    /// radare2's zero fill (null://): it reads as zeros and drops every write.
    zero: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Backing {
    fd: i64,
    offset: u64,
}

impl Piece {
    fn end(&self) -> u64 {
        self.at + self.size
    }
}

/// radare2, called only from the thread radare2 called r2s on, but for its break; the engine
/// thread holds a proxy whose calls that thread answers (`engine::Remote`).
trait Host {
    fn read(&mut self, space: Space, address: u64, size: usize) -> Result<Vec<u8>, String>;

    /// radare2's maps over `size` bytes at `address`, in address order, gaps included.
    fn pieces(&mut self, address: u64, size: u64) -> Result<Vec<Piece>, String>;

    /// Whether radare2's break (^C, iaito's cancel) is set on the calling console: a flag
    /// radare2 itself writes from other threads, so any thread may read it.
    fn breaking(&self) -> impl Fn() -> bool + Send + Sync + use<Self>;
}

/// radare2's view as the engine reads it: one program across writes, which reach it as patches.
struct Loaded {
    descriptor: Descriptor,
    /// radare2's maps under every mapped segment when the view was read: other maps are another view.
    pieces: Vec<Piece>,
    /// Where radare2 maps nothing under an executable segment, in address order: its `pd` shows
    /// fill there while the view holds the file's bytes, so every document says so.
    gaps: Vec<Range<u64>>,
    /// What radare2's cache held when the view last read it.
    cached: Vec<Range<u64>>,
    program: OpenProgram<Opened>,
}

#[derive(Default)]
struct Session {
    loaded: Option<Loaded>,
    /// What this request's placement said beside its answer: radare2's start, where the engine's
    /// differs or the engine lists none there (D749).
    placed: Option<String>,
    /// Descriptor offsets radare2 wrote at that the loaded view has not read again.
    written: Vec<Range<u64>>,
}

impl Session {
    /// Drop the loaded view and return its pages, so the next view starts at the allocator's
    /// quantum, not wherever the views before left it (doc/adr-radare2-host.md, D795).
    fn forget(&mut self) {
        if self.loaded.take().is_some() {
            crate::allocator::collect();
        }
    }

    /// radare2 wrote at these descriptor offsets: the next request reads them again.
    fn wrote(&mut self, offsets: impl IntoIterator<Item = Range<u64>>) {
        self.written.extend(offsets);
    }

    fn run(&mut self, request: Request, host: &mut impl Host) -> Result<Body, Refusal> {
        self.placed = None;
        if request.mode.ends_with('?') {
            return Ok(Body::Text(HELP.to_owned()));
        }
        let mode = Mode::parse(&request.mode)?;
        self.load(request.target, request.cached, host)?;
        let loaded = self.loaded.as_mut().expect("an accepted host view");
        loaded.program.set_threads(request.threads)?;
        let (seek, hint) = (request.seek, request.entry);
        let count = request.count.unwrap_or(3);
        let stop = Arc::new(AtomicBool::new(false));
        loaded
            .program
            .stop_on(EngineCancellationToken::sharing(Arc::clone(&stop)));
        let placed = &mut self.placed;
        let answer = watched(host.breaking(), &stop, || {
            // A reader outside any request (`functions`) unwinds where it was stopped too.
            Stopped::caught(|| {
                let entry = loaded.placed(seek, hint, placed)?;
                match mode {
                    Mode::Linear => loaded.linear(entry, count).map(Body::Text),
                    mode => loaded.render(entry, mode),
                }
            })
        });
        let stopped = loaded.program.stopped();
        loaded.program.stop_on(EngineCancellationToken::default());
        match answer {
            Ok(answer) if !stopped => Ok(answer?),
            _ => Err(Refusal::Stopped),
        }
    }

    /// What every answer of this session says beside it: the request's placement, then the
    /// session's; [`said`] alone spells them.
    fn notes(&self) -> Vec<String> {
        let session = self.loaded.as_ref().map(Loaded::notes).unwrap_or_default();
        self.placed.iter().cloned().chain(session).collect()
    }

    /// The loaded view brought up to radare2's, or a new one where radare2 maps another.
    fn load(
        &mut self,
        descriptor: Descriptor,
        cached: Vec<Range<u64>>,
        host: &mut impl Host,
    ) -> Result<(), Refusal> {
        if let Some(unstatic) = descriptor.unstatic {
            return Err(unstatic.reason().into());
        }
        if descriptor.relocation_cache && descriptor.raw_map.is_none() {
            return Err("radare2 bin.cache can mix relocation bytes with user writes. Reopen with bin.cache=false".into());
        }
        if let Some(loaded) = self.loaded.as_mut()
            && loaded.descriptor == descriptor
            && pieces(loaded.program.source().image.container(), host)? == loaded.pieces
        {
            let written = std::mem::take(&mut self.written);
            let refreshed = loaded.refresh(&written, cached, host);
            if refreshed.is_err() {
                self.forget();
            }
            return refreshed;
        }
        // The old view goes before the new one is read; what radare2 wrote is in the new one.
        self.forget();
        self.written.clear();
        self.loaded = Some(Loaded::read(descriptor, cached, host)?);
        Ok(())
    }
}

impl Loaded {
    /// radare2's view read whole: the file's bytes as the container places them, and through radare2's
    /// maps whatever they do not back (zero fill, other maps) and whatever its cache holds.
    fn read(
        descriptor: Descriptor,
        cached: Vec<Range<u64>>,
        host: &mut impl Host,
    ) -> Result<Self, Refusal> {
        let mut image = image_of(&descriptor, host)?;
        let pieces = pieces(image.container(), host)?;
        // A raw map's bytes are radare2's own, read through its maps.
        let unread: Vec<Reread> = (pieces.iter())
            .filter(|_| descriptor.raw_map.is_none())
            .filter_map(|piece| unbacked(&image, descriptor.fd, piece))
            .map(Reread::mapped)
            .collect();
        refreshed(&mut image, unread, host)?;
        let gaps = merged(
            (pieces.iter())
                .filter(|piece| piece.backing.is_none())
                .filter(|piece| {
                    let segment = image.segment_at(piece.at);
                    segment.is_some_and(|segment| segment.permissions.execute)
                })
                .map(|piece| piece.at..piece.end())
                .collect(),
        );
        let mut loaded = Self {
            descriptor,
            pieces,
            gaps,
            cached: Vec::new(),
            program: OpenProgram::of(Opened::of(image)),
        };
        loaded.refresh(&[], cached, host)?;
        Ok(loaded)
    }

    /// Read again what radare2's write events name, under every map of those offsets, and what its
    /// cache holds or held (doc/adr-radare2-host.md); `O((W + C) * P)` plus the bytes read.
    fn refresh(
        &mut self,
        written: &[Range<u64>],
        cached: Vec<Range<u64>>,
        host: &mut impl Host,
    ) -> Result<(), Refusal> {
        let written = merged(written.to_vec());
        let mut dirty: Vec<Range<u64>> = std::mem::take(&mut self.cached);
        dirty.extend(cached.iter().cloned());
        // radare2 drops what is written to its zero fill.
        let kept = |piece: &&Piece| !piece.zero;
        for (piece, backing) in (self.pieces.iter().filter(kept))
            .filter_map(|piece| piece.backing.map(|backing| (piece, backing)))
        {
            let mapped = backing.offset..backing.offset.saturating_add(piece.size);
            dirty.extend(written.iter().filter_map(|range| {
                let (start, end) = (range.start.max(mapped.start), range.end.min(mapped.end));
                (start < end)
                    .then(|| piece.at + (start - mapped.start)..piece.at + (end - mapped.start))
            }));
        }
        // Where radare2 maps nothing the view holds the descriptor's bytes: read them there again.
        let image = &mut self.program.source_mut().image;
        let mut rereads = Vec::new();
        for piece in self.pieces.iter().filter(|piece| piece.backing.is_none()) {
            let Some((offset, filed)) = filed(image, piece) else {
                continue;
            };
            rereads.extend(written.iter().filter_map(|range| {
                let (start, end) = (range.start.max(offset), range.end.min(offset + filed));
                (start < end).then(|| Reread {
                    space: Space::File,
                    from: start,
                    at: piece.at + (start - offset),
                    len: end - start,
                })
            }));
        }
        self.cached = cached;
        for range in merged(dirty) {
            let first = self
                .pieces
                .partition_point(|piece| piece.end() <= range.start);
            let held = (self.pieces[first..].iter()).take_while(|piece| piece.at < range.end);
            let clipped = |piece: &Piece| range.start.max(piece.at)..range.end.min(piece.end());
            // Only the cache writes where radare2 maps nothing, and no space reads it there.
            if let Some(unmapped) = held.clone().find(|piece| piece.backing.is_none()) {
                let (start, end) = (clipped(unmapped).start, clipped(unmapped).end);
                return Err(Refusal::Said(format!(
                    "radare2's cache holds a write at {start:#x}..{end:#x}, where it maps nothing; drop it (wc- {start:#x} {end:#x}) to decompile"
                )));
            }
            rereads.extend(held.map(|piece| Reread::mapped(clipped(piece))));
        }
        refreshed(image, rereads, host)
    }
}

/// radare2's maps under each segment the container maps, in radare2's addresses, gaps included:
/// where it maps nothing it holds no byte, and the view holds the descriptor's (D750 invariant 2).
fn pieces(container: &Container, host: &mut impl Host) -> Result<Vec<Piece>, String> {
    let mut pieces = Vec::new();
    for segment in container
        .segments
        .iter()
        .filter(|seg| seg.permissions.mapped())
    {
        let at = segment.vaddr;
        if at.checked_add(segment.vsize).is_none() {
            return Err(format!(
                "radare2's mapping at {at:#x} wraps the address space"
            ));
        }
        pieces.extend(host.pieces(at, segment.vsize)?);
    }
    Ok(pieces)
}

/// What of `piece` may differ from the image: all but the file where the container places it, or,
/// under radare2's zero fill, all but the segment's own zero fill; nothing where radare2 maps nothing.
fn unbacked(image: &Image, fd: i64, piece: &Piece) -> Option<Range<u64>> {
    piece.backing?;
    let Some((offset, filed)) = filed(image, piece) else {
        return Some(piece.at..piece.end());
    };
    let (from, to) = match piece.backing == Some(Backing { fd, offset }) {
        true => (filed, piece.size),
        false if piece.zero => (0, filed),
        false => (0, piece.size),
    };
    (from < to).then(|| piece.at + from..piece.at + to)
}

/// The descriptor offset the container places at `piece.at` and how many of the piece's bytes the
/// file fills from there; none where no segment holds it.
fn filed(image: &Image, piece: &Piece) -> Option<(u64, u64)> {
    let vaddr = piece.at;
    let segment = image.segment_at(vaddr)?;
    let into = vaddr - segment.vaddr;
    let offset = image.file_base() + segment.file_offset + into;
    Some((
        offset,
        segment.file_size.saturating_sub(into).min(piece.size),
    ))
}

/// `len` bytes read again from `from` in `space` and patched at radare2's address `at`.
struct Reread {
    space: Space,
    from: u64,
    at: u64,
    len: u64,
}

impl Reread {
    fn mapped(range: Range<u64>) -> Self {
        Self {
            space: Space::Mapped,
            from: range.start,
            at: range.start,
            len: range.end.saturating_sub(range.start),
        }
    }
}

/// `rereads` brought to what radare2 shows, each differing byte a patch; past the scan budget
/// refused unread, and stopped between chunks by radare2's break.
fn refreshed(image: &mut Image, rereads: Vec<Reread>, host: &mut impl Host) -> Result<(), Refusal> {
    let total = (rereads.iter()).fold(0u64, |total, reread| total.saturating_add(reread.len));
    if total > SCAN_BUDGET {
        return Err(Refusal::Said(format!(
            "radare2's view needs {total} bytes read through its maps or from its descriptor, more than the {} MiB r2s compares in a pass",
            SCAN_BUDGET >> 20
        )));
    }
    let breaking = host.breaking();
    for reread in rereads {
        compared(image, reread, host, &breaking)?;
    }
    Ok(())
}

/// `reread` read through radare2 a chunk at a time and its differing bytes patched.
fn compared(
    image: &mut Image,
    reread: Reread,
    host: &mut impl Host,
    breaking: &impl Fn() -> bool,
) -> Result<(), Refusal> {
    let mut done = 0;
    while done < reread.len {
        if breaking() {
            return Err(Refusal::Stopped);
        }
        let size = (reread.len - done).min(CHUNK) as usize;
        let from = reread.from + done;
        let theirs = host.read(reread.space, from, size)?;
        if theirs.len() != size {
            return Err(format!("radare2 could not read {size} bytes at {from:#x}").into());
        }
        let vaddr = reread.at + done;
        let ours = image
            .read(vaddr, size)
            .ok_or_else(|| format!("nothing mapped at {vaddr:#x}"))?;
        let runs = differing(&ours, &theirs);
        for run in runs {
            if !within_budget(image, vaddr + run.start as u64, run.len(), WRITTEN_BUDGET) {
                return Err(Refusal::Said(format!(
                    "radare2 has written more than the {} MiB r2s holds as patches",
                    WRITTEN_BUDGET >> 20
                )));
            }
            image
                .write(vaddr + run.start as u64, &theirs[run])
                .map_err(|error| error.to_string())?;
        }
        done += size as u64;
    }
    Ok(())
}

/// Whether `len` bytes written at `vaddr` keep the patch layer within `budget` entries: a byte
/// already patched is replaced in place and adds none. `O(len log patches)`.
fn within_budget(image: &Image, vaddr: u64, len: usize, budget: usize) -> bool {
    let added = (vaddr..vaddr + len as u64)
        .filter(|&at| !image.patched(at))
        .count();
    image.patched_bytes() + added <= budget
}

/// The runs where `ours` and `theirs` differ, in order.
fn differing(ours: &[u8], theirs: &[u8]) -> Vec<Range<usize>> {
    let mut runs: Vec<Range<usize>> = Vec::new();
    for at in (0..ours.len()).filter(|&at| ours[at] != theirs[at]) {
        match runs.last_mut() {
            Some(run) if run.end == at => run.end += 1,
            _ => runs.push(at..at + 1),
        }
    }
    runs
}

/// Sorted, with overlapping and touching ranges made one.
fn merged(mut ranges: Vec<Range<u64>>) -> Vec<Range<u64>> {
    ranges.retain(|range| range.start < range.end);
    ranges.sort_by_key(|range| range.start);
    let mut out: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match out.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => out.push(range),
        }
    }
    out
}

/// Run `work` here, on the engine's thread, while a watcher polls radare2's break into `stop`;
/// the watcher calls nothing but the break's reader (D748, doc/adr-radare2-host.md "Threads").
fn watched<T>(
    breaked: impl Fn() -> bool + Send + Sync,
    stop: &AtomicBool,
    work: impl FnOnce() -> T,
) -> T {
    stop.fetch_or(breaked(), Ordering::SeqCst);
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        let watcher = thread::Builder::new()
            .name("r2s-break".into())
            .spawn_scoped(scope, || {
                while !done.load(Ordering::SeqCst) {
                    stop.fetch_or(breaked(), Ordering::SeqCst);
                    thread::park_timeout(BREAK_POLL);
                }
            });
        // Ends the watcher however `work` returns, unwinding included; with no thread to spare
        // only the entry check above sees a break.
        let _finish = Finish {
            done: &done,
            watcher: watcher
                .as_ref()
                .ok()
                .map(|watcher| watcher.thread().clone()),
        };
        work()
    })
}

struct Finish<'a> {
    done: &'a AtomicBool,
    watcher: Option<thread::Thread>,
}

impl Drop for Finish<'_> {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        if let Some(watcher) = &self.watcher {
            watcher.unpark();
        }
    }
}

/// `size` bytes as a copy the host may hold.
fn captured(size: u64) -> Result<usize, String> {
    usize::try_from(size)
        .ok()
        .filter(|_| size <= CAPTURE_BUDGET)
        .ok_or_else(|| {
            format!(
                "radare2's view holds {size} bytes, more than the {} MiB r2s copies",
                CAPTURE_BUDGET >> 20
            )
        })
}

fn machine(descriptor: &Descriptor) -> Result<&'static str, String> {
    match (descriptor.arch.as_str(), descriptor.bits) {
        ("x86", 64) => Ok("x86-64"),
        ("x86", 32) => Ok("x86"),
        ("arm", 64) => Ok("AArch64"),
        ("arm", 32) => Ok("ARM"),
        ("riscv", 64) => Ok("riscv64"),
        _ => Err(format!(
            "unsupported target {}-{}",
            descriptor.arch, descriptor.bits
        )),
    }
}

/// The image radare2's view starts from, in radare2's addresses: a raw map's bytes, or the
/// descriptor's file as its loader places it at radare2's base (doc/adr-radare2-host.md, "Placement").
fn image_of(descriptor: &Descriptor, host: &mut impl Host) -> Result<Image, String> {
    let name = machine(descriptor)?;
    let endian = if descriptor.big_endian {
        Endian::Big
    } else {
        Endian::Little
    };
    if let Some(RawMap {
        start,
        size,
        permissions,
    }) = descriptor.raw_map
    {
        let arch = Arch {
            name: name.into(),
            bits: descriptor.bits,
            endian,
            instructions: None,
        };
        let permissions = Permissions {
            read: permissions & 4 != 0,
            write: permissions & 2 != 0,
            execute: permissions & 1 != 0,
        };
        if size > 0 && start.checked_add(size - 1).is_none() {
            return Err("raw mapping wraps the address space".into());
        }
        let bytes = host.read(Space::Mapped, start, captured(size)?)?;
        if bytes.len() as u64 != size {
            return Err(format!("short read of the mapped range at {start:#x}"));
        }
        return Image::raw(bytes, arch, start, permissions).map_err(|e| e.to_string());
    }
    if !descriptor.virtual_io {
        return Err("container decompilation requires virtual addressing (io.va=true)".into());
    }
    let size = captured(descriptor.size)?;
    let file = host.read(Space::File, 0, size)?;
    if file.len() != size {
        return Err("short read of the selected descriptor".into());
    }
    let image = Image::parse(file).map_err(|error| error.to_string())?;
    let container = image.container();
    if container.arch.name != name || container.arch.endian != endian {
        return Err("radare2 and the container select different machine settings".into());
    }
    if container.relocatable {
        return Err("radare2 placement of relocatable objects is unsupported".into());
    }
    let base = descriptor.base;
    image.placed(base).map_err(|error| match error {
        ImageError::Unplaced { why, .. } => {
            format!("radare2 places the program at {base:#x} (bin.baddr), but {why}")
        }
        error => error.to_string(),
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Plain,
    Json,
    Blocks,
    Offsets,
    Assembly,
    Helpers,
    Comment,
    Linear,
    Lift,
}

impl Mode {
    fn parse(mode: &str) -> Result<Self, String> {
        match mode {
            "" => Ok(Self::Plain),
            "j" => Ok(Self::Json),
            "jb" => Ok(Self::Blocks),
            "o" => Ok(Self::Offsets),
            "a" | "=" => Ok(Self::Assembly),
            "c" => Ok(Self::Helpers),
            "*" => Ok(Self::Comment),
            "l" => Ok(Self::Linear),
            "il" => Ok(Self::Lift),
            _ => Err(format!("unknown r2s decompiler mode {mode:?} (see r2s?)")),
        }
    }

    /// Whether the mode answers radare2's `{code, annotations, errors}` document.
    const fn documented(self) -> bool {
        matches!(self, Self::Json | Self::Blocks)
    }
}

#[derive(Debug, Serialize)]
struct Annotation {
    start: usize,
    end: usize,
    #[serde(flatten)]
    kind: AnnotationKind,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum AnnotationKind {
    Offset {
        offset: u64,
    },
    SyntaxHighlight {
        syntax_highlight: &'static str,
    },
    /// A call's callee where the engine states its entry: a click goes there (D751).
    FunctionName {
        offset: u64,
        name: String,
    },
    /// A program-scope object the engine states at its address.
    GlobalVariable {
        offset: u64,
    },
}

#[derive(Serialize)]
struct CodeMeta<'a> {
    code: &'a str,
    annotations: Vec<Annotation>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    errors: &'a [String],
    /// The interface verdict `pddj` carries (D724, D752); absent where nothing was rendered.
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<Box<VerdictJson>>,
}

/// What a request answers before radare2's channels are chosen.
#[derive(Debug)]
enum Body {
    Text(String),
    /// radare2's `{code, annotations, errors}` document with the engine's `verdict`, its `errors`
    /// still to be said.
    Document {
        code: String,
        annotations: Vec<Annotation>,
        verdict: Option<Box<VerdictJson>>,
    },
}

/// A request's answer in radare2's channels: its status, what it prints (or logs as its error)
/// and the notes radare2 logs beside it.
#[derive(Debug, PartialEq, Eq)]
struct Said {
    status: i32,
    output: String,
    aside: Vec<String>,
}

/// The one place notes are spelled: a document's `errors` hold them, even refused (iaito reads
/// only stdout); any other answer, refusal or break logs them aside. A mode no request ran says none.
fn said(mode: &str, result: Result<Body, Refusal>, notes: Vec<String>) -> Said {
    let mode = Mode::parse(mode).ok();
    let notes = if mode.is_some() { notes } else { Vec::new() };
    let documented = |code: &str, annotations, verdict, errors: Vec<String>| match document(
        code,
        annotations,
        verdict,
        &errors,
    ) {
        Ok(output) => Said {
            status: 0,
            output,
            aside: Vec::new(),
        },
        // No document holds them, so what it would have said is logged aside.
        Err(error) => Said {
            status: 1,
            output: error,
            aside: errors,
        },
    };
    let (status, output) = match result {
        Ok(Body::Document {
            code,
            annotations,
            verdict,
        }) => return documented(&code, annotations, verdict, notes),
        Err(Refusal::Said(reason)) if mode.is_some_and(Mode::documented) => {
            let errors = [reason].into_iter().chain(notes).collect();
            return documented("", Vec::new(), None, errors);
        }
        Ok(Body::Text(text)) => (0, text),
        Err(Refusal::Said(reason)) => (1, reason),
        Err(Refusal::Stopped) => (1, STOPPED.to_owned()),
    };
    Said {
        status,
        output,
        aside: notes,
    }
}

impl Loaded {
    /// The engine's function holding `seek`, radare2's start only a hint; where the engine's entry
    /// differs from it, `placed` says so in radare2's addresses (D749). Agreement says nothing.
    fn placed(
        &mut self,
        seek: u64,
        hint: Option<u64>,
        placed: &mut Option<String>,
    ) -> Result<u64, Refusal> {
        let containing = self.program.function_at(seek, hint)?;
        let said = match (&containing, hint) {
            (Containing::Listed(entry), Some(hint)) if *entry != hint => Some(format!(
                "radare2's function at {hint:#x} is not r2s's: r2s reads the one beginning at {seek:#x}"
            )),
            (Containing::Held(entry), Some(hint)) if *entry != hint => Some(format!(
                "radare2's function at {hint:#x} is not r2s's: r2s reads the one at {entry:#x} holding {seek:#x}"
            )),
            _ => None,
        };
        *placed = said;
        Ok(containing
            .entry()
            .map_err(|uncontained| uncontained.to_string())?)
    }

    fn render(&mut self, entry: u64, mode: Mode) -> Result<Body, Refusal> {
        if mode == Mode::Lift {
            return Ok(self.program.lifted(entry).map(Body::Text)?);
        }
        let rendering = self.program.rendered(entry)?;
        let text = rendering.response.output.text();
        let EngineRendering::Function(function) = &rendering.response.output else {
            // A document says the typed reason in `errors`, never a refusal comment as `code`.
            return match RenderRefusalJson::of(&rendering) {
                Some(refused) if mode.documented() => Err(Refusal::Said(refused.reason)),
                _ => Ok(Body::Text(text.to_owned())),
            };
        };
        if mode == Mode::Plain {
            return Ok(Body::Text(text.to_owned()));
        }
        let emission = function.emission();
        let definition = Definition {
            text,
            origins: emission.definition_addresses(),
            entry,
        };
        let spans = (emission.roles(), emission.references());
        let documented = |annotations| Body::Document {
            code: text.to_owned(),
            annotations,
            verdict: rendering.response.output.verdict().map(Box::new),
        };
        match mode {
            Mode::Helpers => Ok(Body::Text(emission.unit().to_owned())),
            Mode::Json => Ok(documented(definition.annotated(spans, None))),
            Mode::Blocks => {
                let graph = self.program.function_graph(entry)?;
                Ok(documented(definition.annotated(spans, Some(&graph))))
            }
            Mode::Assembly => {
                let graph = self.program.function_graph(entry)?;
                Ok(Body::Text(definition.assembly(&graph)))
            }
            Mode::Offsets => Ok(Body::Text(definition.offsets())),
            Mode::Comment => Ok(Body::Text(definition.comments())),
            Mode::Plain | Mode::Linear | Mode::Lift => unreachable!(),
        }
    }

    /// The function's C as `pdc` prints it, or the engine's refusal comment.
    fn plain(&mut self, entry: u64) -> Result<String, Refusal> {
        match self.render(entry, Mode::Plain)? {
            Body::Text(text) => Ok(text),
            Body::Document { .. } => unreachable!("`pdc` answers text"),
        }
    }

    /// What a document says beside its code: where radare2 maps no code the view holds, then a
    /// width the system refused its workers (D695).
    fn notes(&self) -> Vec<String> {
        let refused = self.program.threads_refused();
        let width = self.program.threads();
        let gaps = self.gaps.iter().map(|gap| {
            format!(
                "radare2 maps nothing at {:#x}..{:#x}; the file's bytes stand there as the container places them",
                gap.start, gap.end
            )
        });
        gaps.chain(refused.map(|why| crate::threads::refused("r2s.threads", width, why)))
            .collect()
    }

    fn linear(&mut self, entry: u64, count: usize) -> Result<String, Refusal> {
        if !(1..=32).contains(&count) {
            return Err("linear decompilation requires a count from 1 through 32".into());
        }
        let functions = self.program.functions()?;
        let mut out = self.plain(entry)?;
        for function in functions
            .iter()
            .filter(|f| f.address > entry)
            .take(count - 1)
        {
            out.push('\n');
            out.push_str(&self.plain(function.address)?);
        }
        Ok(out)
    }
}

/// What each span of a definition is, and what each refers to.
type Spans<'a> = (
    &'a [(Range<usize>, CRole)],
    &'a [(Range<usize>, CReference)],
);

struct Definition<'a> {
    text: &'a str,
    origins: Vec<Vec<u64>>,
    /// The function rendered.
    entry: u64,
}

impl Definition<'_> {
    fn lines(&self) -> impl Iterator<Item = (&str, &[u64])> {
        self.text
            .split_inclusive('\n')
            .zip(self.origins.iter().map(Vec::as_slice))
    }

    fn annotated(
        &self,
        (roles, references): Spans<'_>,
        graph: Option<&FunctionGraph>,
    ) -> Vec<Annotation> {
        let mut annotations = Vec::new();
        let mut start = 0;
        for (line, origins) in self.lines() {
            let begin = start + line.len() - line.trim_start().len();
            let end = begin + line.trim().len();
            start += line.len();
            if begin == end || graph.is_some_and(|graph| !one_block(graph, origins)) {
                continue;
            }
            for &origin in origins {
                annotations.push(Annotation {
                    start: begin,
                    end,
                    kind: AnnotationKind::Offset { offset: origin },
                });
            }
        }
        annotations.extend(roles.iter().filter_map(syntax_annotation));
        for (span, reference) in references {
            annotations.push(Annotation {
                start: span.start,
                end: span.end,
                kind: self.reference(span, *reference),
            });
        }
        annotations
    }

    /// What a click on `span` reaches, in radare2's addresses.
    fn reference(&self, span: &Range<usize>, reference: CReference) -> AnnotationKind {
        let name = || self.text[span.clone()].to_owned();
        match reference {
            CReference::Function(offset) => AnnotationKind::FunctionName {
                offset,
                name: name(),
            },
            CReference::Itself => AnnotationKind::FunctionName {
                offset: self.entry,
                name: name(),
            },
            CReference::Object(offset) => AnnotationKind::GlobalVariable { offset },
            // Where radare2 flags `reloc.<name>` and points the call's CALL xref (D751).
            CReference::Import { slot } => AnnotationKind::FunctionName {
                offset: slot,
                name: name(),
            },
        }
    }

    fn offsets(&self) -> String {
        let mut out = String::new();
        for (line, origins) in self.lines() {
            if let Some(&at) = origins.first() {
                let _ = write!(out, "{at:#018x} | ");
            } else {
                out.push_str("                   | ");
            }
            out.push_str(line);
        }
        out
    }

    fn comments(&self) -> String {
        let mut comments = BTreeMap::new();
        for (line, origins) in self.lines() {
            if let Some(&origin) = origins.first().filter(|_| !line.trim().is_empty()) {
                comments.entry(origin).or_insert(line.trim());
            }
        }
        let mut out = String::new();
        for (address, line) in comments {
            let encoded = STANDARD.encode(line);
            let _ = writeln!(out, "'@{address:#x}'CCu base64:{encoded}");
        }
        out
    }

    fn assembly(&self, graph: &FunctionGraph) -> String {
        let mut out = String::new();
        for (line, origins) in self.lines() {
            let mut source = line;
            for (origin, instruction) in origins.iter().filter_map(|&origin| {
                instruction_at(graph, origin).map(|instruction| (origin, instruction))
            }) {
                let asm = instruction
                    .syntax
                    .as_ref()
                    .map_or_else(|| "?".into(), |syntax| syntax.text());
                let _ = writeln!(
                    out,
                    "{origin:#018x}  {asm:<36} | {}",
                    source.trim_end_matches('\n')
                );
                source = "";
            }
            if !source.is_empty() {
                let _ = write!(out, "{:56} | {source}", "");
            }
        }
        out
    }
}

fn syntax_annotation((span, role): &(Range<usize>, CRole)) -> Option<Annotation> {
    let syntax_highlight = match role {
        CRole::Keyword => "keyword",
        CRole::Type => "datatype",
        CRole::Comment => "comment",
        CRole::Function => "function_name",
        _ => return None,
    };
    Some(Annotation {
        start: span.start,
        end: span.end,
        kind: AnnotationKind::SyntaxHighlight { syntax_highlight },
    })
}

fn block_at(graph: &FunctionGraph, addr: u64) -> Option<&GraphBlock> {
    let before = graph
        .blocks
        .partition_point(|block| block.block.address <= addr);
    let block = graph.blocks.get(before.checked_sub(1)?)?;
    (addr - block.block.address < block.block.size).then_some(block)
}

fn one_block(graph: &FunctionGraph, origins: &[u64]) -> bool {
    let Some(block) = origins.first().and_then(|&first| block_at(graph, first)) else {
        return false;
    };
    origins
        .iter()
        .all(|&at| at.saturating_sub(block.block.address) < block.block.size)
}

fn instruction_at(graph: &FunctionGraph, origin: u64) -> Option<&r2engine::query::Line> {
    let block = block_at(graph, origin)?;
    let index = block
        .lines
        .binary_search_by_key(&origin, |line| line.address)
        .ok()?;
    block.lines.get(index)
}

fn document(
    code: &str,
    annotations: Vec<Annotation>,
    verdict: Option<Box<VerdictJson>>,
    errors: &[String],
) -> Result<String, String> {
    let meta = CodeMeta {
        code,
        annotations,
        errors,
        verdict,
    };
    let mut result = serde_json::to_string(&meta).map_err(|e| e.to_string())?;
    result.push('\n');
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::engine::Engine;
    use super::*;

    /// The file's descriptor, as radare2 numbers its first.
    const FILE: i64 = 3;

    /// radare2's I/O as the plugin reads it: descriptors, maps over them (the last on top) and the
    /// cache's writes over those, in order.
    struct Memory {
        fds: BTreeMap<i64, Vec<u8>>,
        /// Descriptors that read as zeros and drop writes, as radare2's null:// zero fill.
        null: Vec<i64>,
        maps: Vec<(u64, u64, i64, u64)>,
        cache: Vec<(u64, Vec<u8>)>,
        /// How many times the maps were made anew, as a reopen makes them.
        reopened: u64,
        /// The bytes read through the maps, and from the descriptor.
        mapped: u64,
        filed: u64,
        breaked: Arc<AtomicBool>,
    }

    impl Memory {
        /// `bytes` as `o malloc://` maps them at `start`.
        fn at(start: u64, bytes: Vec<u8>) -> Self {
            let size = bytes.len() as u64;
            Self {
                fds: BTreeMap::from([(FILE, bytes)]),
                null: Vec::new(),
                maps: vec![(start, size, FILE, 0)],
                cache: Vec::new(),
                reopened: 0,
                mapped: 0,
                filed: 0,
                breaked: Arc::default(),
            }
        }

        /// The topmost map's stamp, descriptor and offset at `address`.
        fn backing(&self, address: u64) -> Option<(u64, i64, u64)> {
            let (index, map) = (self.maps.iter().enumerate().rev())
                .find(|(_, (at, size, _, _))| *at <= address && address - at < *size)?;
            let stamp = self.reopened * self.maps.len() as u64 + index as u64 + 1;
            Some((stamp, map.2, map.3 + (address - map.0)))
        }

        /// The descriptor bytes at `offset` of `fd`, as radare2's `wx` without the cache writes them;
        /// the event's range, which a null descriptor raises too.
        fn write(&mut self, fd: i64, offset: u64, bytes: &[u8]) -> Range<u64> {
            let at = offset as usize;
            if !self.null.contains(&fd) {
                self.fds.get_mut(&fd).expect("a descriptor")[at..at + bytes.len()]
                    .copy_from_slice(bytes);
            }
            offset..offset + bytes.len() as u64
        }

        /// The byte at `at` as a piece of its own.
        fn piece(&self, at: u64) -> Piece {
            let (map, backing) = self.backing(at).map_or((0, None), |(map, fd, offset)| {
                (map, Some(Backing { fd, offset }))
            });
            Piece {
                at,
                size: 1,
                backing,
                map,
                zero: backing.is_some_and(|backing| self.null.contains(&backing.fd)),
            }
        }

        fn byte(&self, address: u64) -> Option<u8> {
            let (_, fd, offset) = self.backing(address)?;
            let byte = *self.fds.get(&fd)?.get(usize::try_from(offset).ok()?)?;
            let cached = (self.cache.iter().rev()).find_map(|(at, bytes)| {
                bytes.get(usize::try_from(address.checked_sub(*at)?).ok()?)
            });
            Some(cached.copied().unwrap_or(byte))
        }
    }

    /// Whether `next` carries on where `last` ends: the same map, on at the next offset.
    fn continues(last: &Piece, next: &Piece) -> bool {
        let then = last.backing.map(|b| (b.fd, b.offset + last.size));
        last.map == next.map
            && last.zero == next.zero
            && then == next.backing.map(|b| (b.fd, b.offset))
    }

    impl Host for Memory {
        fn read(&mut self, space: Space, address: u64, size: usize) -> Result<Vec<u8>, String> {
            let unread = || format!("unmapped {address:#x}");
            match space {
                Space::File => {
                    self.filed += size as u64;
                    let file = self.fds.get(&FILE).ok_or_else(unread)?;
                    let at = usize::try_from(address).map_err(|e| e.to_string())?;
                    file.get(at..at + size)
                        .map(<[u8]>::to_vec)
                        .ok_or_else(unread)
                }
                Space::Mapped => {
                    self.mapped += size as u64;
                    (address..address + size as u64)
                        .map(|at| self.byte(at).ok_or_else(unread))
                        .collect()
                }
            }
        }

        fn pieces(&mut self, address: u64, size: u64) -> Result<Vec<Piece>, String> {
            let mut pieces: Vec<Piece> = Vec::new();
            for piece in (address..address + size).map(|at| self.piece(at)) {
                match pieces.last_mut() {
                    Some(last) if continues(last, &piece) => last.size += 1,
                    _ => pieces.push(piece),
                }
            }
            Ok(pieces)
        }

        fn breaking(&self) -> impl Fn() -> bool + Send + Sync + use<> {
            let breaked = Arc::clone(&self.breaked);
            move || breaked.load(Ordering::SeqCst)
        }
    }

    fn request(arch: &str, mode: &str) -> Request {
        Request {
            target: Descriptor {
                id: "3:-1:0:malloc://64".into(),
                fd: FILE,
                size: 64,
                arch: arch.into(),
                bits: 64,
                big_endian: false,
                base: 0,
                virtual_io: true,
                raw_map: Some(RawMap {
                    start: 0,
                    size: 64,
                    permissions: 5,
                }),
                relocation_cache: false,
                unstatic: None,
            },
            seek: 0,
            entry: Some(0),
            mode: mode.into(),
            count: None,
            threads: 1,
            cached: Vec::new(),
        }
    }

    fn memory() -> Memory {
        let mut bytes = vec![0; 64];
        bytes[..6].copy_from_slice(&[0xb8, 0x01, 0, 0, 0, 0xc3]);
        Memory::at(0, bytes)
    }

    fn asked(
        session: &mut Session,
        host: &mut Memory,
        arch: &str,
        mode: &str,
    ) -> Result<String, String> {
        let result = session.run(request(arch, mode), host);
        answered(mode, result, session.notes())
    }

    /// The loaded program's identity and byte revision.
    fn state(session: &Session) -> (u64, u64) {
        let image = &session
            .loaded
            .as_ref()
            .expect("a loaded view")
            .program
            .source()
            .image;
        (image.identity(), image.byte_revision())
    }

    /// A descriptor write radare2's event names reaches the next answer as a patch of the one
    /// program; a cache write too, and its byte reads as the descriptor's again once the cache drops it.
    #[test]
    fn a_write_or_a_cache_write_reaches_the_next_answer_in_the_same_program() {
        let (mut session, mut host) = (Session::default(), memory());
        let code = |session: &mut Session, host: &mut Memory, cached: &[Range<u64>]| {
            let ask = Request {
                cached: cached.to_vec(),
                ..request("x86", "j")
            };
            let result = session.run(ask, host);
            let text = answered("j", result, session.notes()).expect("a document");
            let document: serde_json::Value = serde_json::from_str(&text).expect("JSON");
            document["code"].as_str().expect("code").to_owned()
        };
        assert!(code(&mut session, &mut host, &[]).contains("carrier_u32(1);"));
        let (identity, revision) = state(&session);
        let written = host.write(FILE, 1, &[2]);
        session.wrote([written]);
        assert!(code(&mut session, &mut host, &[]).contains("carrier_u32(2);"));
        assert_eq!(state(&session).0, identity);
        assert!(state(&session).1 > revision);
        // A cache write is a patch; the same cache asked again patches nothing.
        host.cache.push((1, vec![3]));
        let cached: Vec<Range<u64>> = std::iter::once(1..2).collect();
        assert!(code(&mut session, &mut host, &cached).contains("carrier_u32(3);"));
        let revision = state(&session).1;
        assert!(code(&mut session, &mut host, &cached).contains("carrier_u32(3);"));
        assert_eq!(
            state(&session).1,
            revision,
            "an unchanged cache wrote nothing"
        );
        host.cache.clear();
        assert!(code(&mut session, &mut host, &[]).contains("carrier_u32(2);"));
        assert_eq!(state(&session).0, identity);
    }

    /// `rv_O0g` as radare2 opens it at its link address, and `pd:sj` at `sum_array`'s last byte.
    fn rv_o0g() -> (Memory, Request) {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/rv_O0g");
        let host = elf(std::fs::read(path).expect("the fixture"), 0);
        let ask = Request {
            seek: 0x1209,
            entry: None,
            ..file_request(&host, 0)
        };
        (host, ask)
    }

    /// `ask` once more.
    fn again(ask: &Request) -> Request {
        Request {
            target: ask.target.clone(),
            cached: ask.cached.clone(),
            mode: ask.mode.clone(),
            ..*ask
        }
    }

    fn image(session: &Session) -> Image {
        let loaded = session.loaded.as_ref().expect("a loaded view");
        loaded.program.source().image.clone()
    }

    /// radare2's zero fill is never read: it reads as zeros and drops a write, whose event reads
    /// only the file's byte at that offset again; a cache write over it is a patch.
    #[test]
    fn the_zero_fill_is_never_read_and_only_a_cache_write_patches_it() {
        let (mut host, ask) = rv_o0g();
        let mut session = Session::default();
        asked_with_session(&mut session, again(&ask), &mut host);
        let (bss, fill) = (0x4020, FILE + 1 + 1);
        assert_eq!((host.mapped, image(&session).patched_bytes()), (0, 0));
        assert_eq!(image(&session).read(bss, 2).as_deref(), Some(&[0, 0][..]));
        let identity = state(&session).0;
        let written = host.write(fill, 0, &[0x41]);
        session.wrote([written]);
        asked_with_session(&mut session, again(&ask), &mut host);
        assert_eq!((host.mapped, image(&session).patched_bytes()), (1, 0));
        host.cache.push((bss, vec![0x41]));
        let cached = Request {
            cached: std::iter::once(bss..bss + 1).collect(),
            ..again(&ask)
        };
        asked_with_session(&mut session, cached, &mut host);
        let patched = image(&session);
        assert_eq!(state(&session).0, identity);
        assert_eq!(patched.read(bss, 2).as_deref(), Some(&[0x41, 0][..]));
        assert_eq!((patched.patched(bss), patched.patched(0)), (true, false));
        assert_eq!(patched.patched_bytes(), 1);
    }

    /// A byte already patched is rewritten in place, so it counts nothing against the budget;
    /// a new byte past it is refused.
    #[test]
    fn rewriting_a_patched_byte_stays_within_the_patch_budget() {
        let (mut host, ask) = rv_o0g();
        let mut session = Session::default();
        asked_with_session(&mut session, again(&ask), &mut host);
        let mut patched = image(&session);
        let bss = 0x4010;
        patched.write(bss, &[0x41]).expect("bss is mapped");
        assert_eq!(patched.patched_bytes(), 1);
        assert!(within_budget(&patched, bss, 1, 1));
        assert!(!within_budget(&patched, bss, 2, 1));
        assert!(!within_budget(&patched, bss + 1, 1, 1));
    }

    /// The engine's refusal reaches the host as its variant: a stop stays the break radare2 sees,
    /// any other is its record spelled once, at this boundary (D777).
    #[test]
    fn an_engine_refusal_reaches_the_host_as_its_variant() {
        let stopped = Refusal::from(r2engine::Refusal::Stopped);
        assert!(matches!(stopped, Refusal::Stopped), "{stopped:?}");
        let machine = r2engine::Refusal::NoSpecification;
        let spelled = machine.to_string();
        let said = Refusal::from(machine);
        assert!(
            matches!(&said, Refusal::Said(text) if *text == spelled),
            "{said:?}"
        );
    }

    /// A map that is not the zero fill is read through at load, and radare2's break stops that
    /// read before its first chunk; more than the scan budget is refused before any read.
    #[test]
    fn a_read_through_radare2_stops_on_its_break_and_past_its_budget() {
        let (mut host, ask) = rv_o0g();
        let (bss, size) = (0x4010_u64, 0x20_u64);
        host.fds.insert(9, vec![0x41; size as usize]);
        host.maps.push((bss, size, 9, 0));
        host.breaked.store(true, Ordering::SeqCst);
        let mut session = Session::default();
        let stopped = session.run(again(&ask), &mut host);
        assert!(matches!(stopped, Err(Refusal::Stopped)), "{stopped:?}");
        assert_eq!(host.mapped, 0);
        host.breaked.store(false, Ordering::SeqCst);
        asked_with_session(&mut session, again(&ask), &mut host);
        assert_eq!(host.mapped, size);
        assert_eq!(image(&session).read(bss, 1).as_deref(), Some(&[0x41][..]));
        let mut unread = image(&session);
        let over = refreshed(
            &mut unread,
            vec![Reread::mapped(0..SCAN_BUDGET + 1)],
            &mut host,
        );
        let said = format!(
            "radare2's view needs {} bytes read through its maps or from its descriptor, more than the 1024 MiB r2s compares in a pass",
            SCAN_BUDGET + 1
        );
        assert!(matches!(over, Err(Refusal::Said(reason)) if reason == said));
        assert_eq!(host.mapped, size);
    }

    /// A write elsewhere keeps what the engine derived from `sum_array`'s bytes (its arity); its
    /// own bytes written derive it again. The rendering is computed again either way (D790).
    #[test]
    fn a_write_elsewhere_keeps_what_the_engine_derived_from_the_answers_bytes() {
        let (mut host, ask) = rv_o0g();
        let ask = Request {
            seek: 0x11c1,
            entry: Some(0x11c1),
            ..ask
        };
        let mut session = Session::default();
        let first = asked_with_session(&mut session, again(&ask), &mut host);
        let arity = |session: &Session| {
            let loaded = session.loaded.as_ref().expect("a loaded view");
            loaded.program.analysis_stats().arity
        };
        let before = arity(&session);
        // `main`'s first byte, which `sum_array` neither reads nor calls.
        let main = 0x1549;
        let written = host.write(FILE, main, &[0xcc]);
        session.wrote([written]);
        assert_eq!(
            asked_with_session(&mut session, again(&ask), &mut host),
            first
        );
        let kept = arity(&session);
        assert!(image(&session).patched(main));
        assert_eq!(kept.recomputed, before.recomputed, "{before:?} {kept:?}");
        assert!(kept.reused > before.reused, "{before:?} {kept:?}");
        let written = host.write(FILE, 0x11c1 + 4, &[0xb8, 7, 0, 0, 0, 0xc3]);
        session.wrote([written]);
        let changed = asked_with_session(&mut session, again(&ask), &mut host);
        assert!(changed.contains("return 7;"), "{changed}");
        assert!(arity(&session).recomputed > kept.recomputed);
    }

    /// A map radare2 adds over the program is another view: read again, its bytes the ones shown.
    #[test]
    fn a_map_over_the_program_is_another_view_read_through_it() {
        let (mut session, mut host) = (Session::default(), memory());
        asked_with_session(&mut session, request("x86", "j"), &mut host);
        let identity = state(&session).0;
        host.fds.insert(9, vec![0xb8, 0x07, 0, 0, 0, 0xc3]);
        host.maps.push((0, 6, 9, 0));
        let code = asked_with_session(&mut session, request("x86", "j"), &mut host);
        assert!(code.contains("carrier_u32(7);"), "{code}");
        assert_ne!(state(&session).0, identity);
    }

    /// A reopen makes radare2's maps anew, over the file as it now is: another view, read whole.
    #[test]
    fn a_reopen_is_another_view_even_of_the_same_layout() {
        let (mut session, mut host) = (Session::default(), memory());
        asked_with_session(&mut session, request("x86", "j"), &mut host);
        let identity = state(&session).0;
        host.fds.get_mut(&FILE).expect("the file")[1] = 9;
        host.reopened += 1;
        let code = asked_with_session(&mut session, request("x86", "j"), &mut host);
        assert!(code.contains("carrier_u32(9);"), "{code}");
        assert_ne!(state(&session).0, identity);
    }

    /// More than the capture budget is refused before anything is read.
    #[test]
    fn a_view_over_the_capture_budget_is_refused_unread() {
        let mut host = memory();
        (host.fds, host.maps) = (BTreeMap::new(), Vec::new());
        let mut ask = file_request(&memory(), 0);
        ask.target.size = CAPTURE_BUDGET + 1;
        let refused = asked_with(ask, &mut host).expect("a document");
        let reason = format!(
            "radare2's view holds {} bytes, more than the 1024 MiB r2s copies",
            CAPTURE_BUDGET + 1
        );
        assert!(refused.contains(&reason), "{refused}");
    }

    /// `pe_imports_x64.dll` as radare2 maps it: `elf`'s maps but none under the headers, as
    /// radare2 maps only the section table; and `pd:sj` at `start_here`.
    fn pe() -> (Memory, Request) {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/pe_imports_x64.dll"
        );
        let file = std::fs::read(path).expect("the fixture");
        let image = Image::parse(file.clone()).expect("a PE");
        let base = image.container().base_address;
        let headers = base..base + image.segment_at(base).expect("the headers").vsize;
        let mut host = elf(file, base);
        host.maps.retain(|(at, ..)| !headers.contains(at));
        let ask = Request {
            seek: base + 0x1000,
            entry: None,
            ..file_request(&host, base)
        };
        (host, ask)
    }

    /// `text`'s document, which must answer code.
    fn code_of(text: &str) -> String {
        let document: serde_json::Value = serde_json::from_str(text).expect("JSON");
        assert_eq!(document.get("errors"), None, "{document}");
        document["code"].as_str().expect("code").to_owned()
    }

    /// radare2 maps no PE headers (read-only, so unsaid): the view holds the file's bytes there,
    /// unread through any map, and answers the C `r2s` renders from the file alone.
    #[test]
    fn a_pe_answers_though_radare2_maps_no_headers() {
        let (mut host, ask) = pe();
        let entry = ask.seek;
        let mut session = Session::default();
        let code = code_of(&asked_with_session(&mut session, ask, &mut host));
        assert!(code.contains("start_here"), "{code}");
        assert_eq!((host.mapped, image(&session).patched_bytes()), (0, 0));
        let file = Image::parse(host.fds[&FILE].clone()).expect("a PE");
        let mut alone = OpenProgram::of(Opened::of(file));
        let rendering = alone.rendered(entry).expect("a rendering");
        assert_eq!(code, rendering.response.output.text());
    }

    /// The gap is part of radare2's layout: a map placed there later is another view.
    #[test]
    fn a_map_over_the_pe_headers_is_another_view() {
        let (mut host, ask) = pe();
        let mut session = Session::default();
        code_of(&asked_with_session(&mut session, again(&ask), &mut host));
        let identity = state(&session).0;
        host.fds.insert(9, vec![0; 0x200]);
        host.maps.push((0x1_4000_0000, 0x200, 9, 0));
        code_of(&asked_with_session(&mut session, ask, &mut host));
        assert_ne!(state(&session).0, identity);
    }

    /// Descriptor writes inside the headers, where radare2 maps nothing, are read again from the
    /// descriptor once, merged, and patched where the container places them.
    #[test]
    fn a_descriptor_write_inside_the_pe_headers_is_read_again() {
        let (mut host, ask) = pe();
        let mut session = Session::default();
        code_of(&asked_with_session(&mut session, again(&ask), &mut host));
        let (identity, revision) = state(&session);
        let header = 0x1_4000_0000 + 0x3c;
        assert_ne!(
            image(&session).read(header, 1).as_deref(),
            Some(&[0x99][..])
        );
        let (written, filed) = (host.write(FILE, 0x3c, &[0x99]), host.filed);
        session.wrote([written.clone(), written, 0x3c..0x3e]);
        code_of(&asked_with_session(&mut session, ask, &mut host));
        assert_eq!(host.filed - filed, 2, "each written byte read once");
        assert_eq!(state(&session).0, identity);
        assert!(state(&session).1 > revision);
        assert_eq!(
            image(&session).read(header, 1).as_deref(),
            Some(&[0x99][..])
        );
        assert_eq!(host.mapped, 0, "the descriptor, not a map, was read");
    }

    /// Only radare2's cache writes where it maps nothing, and no space reads it there: refused
    /// with the way out, and the next request without it answers.
    #[test]
    fn a_cache_write_where_radare2_maps_nothing_is_refused() {
        let (mut host, ask) = pe();
        let at = 0x1_4000_0000;
        host.cache.push((at, vec![0x90]));
        let cached = |mode: &str| Request {
            cached: std::iter::once(at..at + 1).collect(),
            mode: mode.into(),
            ..again(&ask)
        };
        let reason = "radare2's cache holds a write at 0x140000000..0x140000001, where it maps nothing; drop it (wc- 0x140000000 0x140000001) to decompile";
        assert_refused(
            cached("j"),
            cached(""),
            &mut host,
            reason,
            Err(reason.into()),
        );
        let mut session = Session::default();
        let refused = asked_with_session(&mut session, cached("j"), &mut host);
        assert!(refused.contains(reason), "{refused}");
        host.cache.clear();
        code_of(&asked_with_session(&mut session, ask, &mut host));
    }

    /// A code map radare2 drops (`om-`) leaves the container's layout: the function answers from
    /// the file's bytes, and every document says radare2 shows none there.
    #[test]
    fn a_code_map_radare2_drops_is_read_from_the_file_and_said() {
        let (mut host, ask) = rv_o0g();
        let before = asked_with_session(&mut Session::default(), again(&ask), &mut host);
        let dropped = *(host.maps.iter())
            .find(|(at, size, ..)| (*at..*at + *size).contains(&ask.seek))
            .expect("the code map");
        host.maps.retain(|map| *map != dropped);
        let mut session = Session::default();
        let after = asked_with_session(&mut session, ask, &mut host);
        let document: serde_json::Value = serde_json::from_str(&after).expect("JSON");
        let (start, end) = (dropped.0, dropped.0 + dropped.1);
        let note = format!(
            "radare2 maps nothing at {start:#x}..{end:#x}; the file's bytes stand there as the container places them"
        );
        assert_eq!(document["errors"], serde_json::json!([note]), "{document}");
        assert_eq!(document["code"].as_str(), Some(code_of(&before).as_str()));
        assert_eq!(host.mapped, 0);
    }

    /// A raw map's bytes are radare2's alone: where it maps nothing under one, it is refused.
    #[test]
    fn a_raw_map_with_a_gap_is_refused() {
        let mut host = memory();
        host.maps = vec![(0, 32, FILE, 0)];
        let refused = asked_with(request("x86", "j"), &mut host).expect("a document");
        let document: serde_json::Value = serde_json::from_str(&refused).expect("JSON");
        assert_eq!(document["code"], "", "{document}");
        assert_eq!(document["errors"], serde_json::json!(["unmapped 0x0"]));
    }

    /// `ask`'s answer from `session`, an error said as its text.
    fn asked_with_session(session: &mut Session, ask: Request, host: &mut Memory) -> String {
        let mode = ask.mode.clone();
        let result = session.run(ask, host);
        answered(&mode, result, session.notes()).unwrap_or_else(|error| error)
    }

    /// The watcher alone sees a break raised after entry: `work` runs until `stop` is set.
    #[test]
    fn the_watcher_raises_a_break_that_arrives_after_entry() {
        let reads = std::sync::atomic::AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let raised = watched(
            || reads.fetch_add(1, Ordering::SeqCst) > 0,
            &stop,
            || {
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while !stop.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                    thread::sleep(BREAK_POLL);
                }
                stop.load(Ordering::SeqCst)
            },
        );
        assert!(raised, "no poll after entry set the stop");
    }

    /// `o malloc://256` holding a body that calls three leaves 0x40 apart, each `edi + esi`.
    fn calls() -> Memory {
        let mut bytes = vec![0xcc; 0x100];
        for (at, leaf) in [0x40_usize, 0x80, 0xc0].into_iter().enumerate() {
            let site = at * 5;
            let rel = ((leaf - site - 5) as u32).to_le_bytes();
            bytes[site..site + 5].copy_from_slice(&[0xe8, rel[0], rel[1], rel[2], rel[3]]);
            bytes[leaf..leaf + 5].copy_from_slice(&[0x89, 0xf8, 0x01, 0xf0, 0xc3]);
        }
        bytes[15] = 0xc3;
        Memory::at(0, bytes)
    }

    /// A fresh session's JSON answer over [`calls`] at `threads` workers, and the work it counted.
    fn read_on(threads: usize) -> (Result<String, String>, String) {
        let mut ask = request("x86", "j");
        ask.target.size = 0x100;
        ask.target.raw_map = ask.target.raw_map.map(|map| RawMap { size: 0x100, ..map });
        ask.threads = threads;
        let mut session = Session::default();
        let result = session.run(ask, &mut calls());
        let answer = answered("j", result, session.notes());
        let program = &session.loaded.as_ref().expect("a loaded view").program;
        assert_eq!(program.threads(), threads);
        let reads = program.analysis_stats().callee_reads;
        assert!(reads.computed >= 3, "W = {threads}: {reads:?}");
        (answer, format!("{:?}", program.analysis_stats()))
    }

    /// `r2s.threads` reaches the pool, whose workers read the three callees alone at W >= 2, and
    /// the answer and work counts are W = 1's (D695).
    #[test]
    fn r2s_threads_reads_callees_on_its_workers_and_moves_no_answer() {
        let one = read_on(1);
        let code = one.0.as_deref().expect("an answer");
        for callee in ["fcn_40", "fcn_80", "fcn_c0"] {
            let call = format!("{callee}((uint32_t)arg0, (uint32_t)arg1);");
            assert!(code.contains(&call), "{code}");
        }
        for threads in [2, 4] {
            assert_eq!(read_on(threads), one, "W = {threads}");
        }
    }

    /// A refused JSON request's `errors` hold its reason, then what the session notes; a refused
    /// or stopped text request logs its reason and the notes aside.
    #[test]
    fn a_refused_answer_carries_the_session_notes_after_its_reason() {
        let refused = || Err(Refusal::from("why"));
        let note = || vec!["r2s.threads=8: the workers did not start (no); one thread read".into()];
        let text = answered("j", refused(), note()).expect("a document");
        let document: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        assert_eq!(document["errors"], serde_json::json!(["why", note()[0]]));
        let aside = |output: &str| Said {
            status: 1,
            output: output.into(),
            aside: note(),
        };
        assert_eq!(said("", refused(), note()), aside("why"));
        for mode in ["", "j"] {
            assert_eq!(said(mode, Err(Refusal::Stopped), note()), aside(STOPPED));
        }
    }

    /// `said`'s output as a test reads an answer: printed, or the error radare2 logs.
    fn answered(
        mode: &str,
        result: Result<Body, Refusal>,
        notes: Vec<String>,
    ) -> Result<String, String> {
        let said = said(mode, result, notes);
        match said.status {
            0 => Ok(said.output),
            _ => Err(said.output),
        }
    }

    fn answer(arch: &str, mode: &str) -> Result<serde_json::Value, String> {
        let text = asked(&mut Session::default(), &mut memory(), arch, mode)?;
        Ok(serde_json::from_str(&text).expect("one JSON document"))
    }

    /// `mode` asked of `engine`'s thread over `host`, as `r2s_host_run` asks it.
    fn engine_asked(
        engine: &mut Engine,
        host: &mut (impl Host + 'static),
        mode: &str,
    ) -> Result<String, String> {
        let answer = engine.run(request("x86", mode), host);
        answered(mode, answer.result, answer.notes)
    }

    #[test]
    fn a_break_stops_the_request_and_the_next_answers_whole() {
        let mut engine = Engine::default();
        let mut host = memory();
        let whole = asked(&mut Session::default(), &mut memory(), "x86", "j");
        host.breaked.store(true, Ordering::SeqCst);
        // radare2's console drops a broken command's output, so even JSON says it on stderr.
        assert_eq!(
            engine_asked(&mut engine, &mut host, "j"),
            Err(STOPPED.into())
        );
        assert_eq!(
            engine_asked(&mut engine, &mut host, ""),
            Err(STOPPED.into())
        );
        host.breaked.store(false, Ordering::SeqCst);
        assert_eq!(engine_asked(&mut engine, &mut host, "j"), whole);
    }

    /// radare2 calls from a new thread per task: each request, one thread's after another's has
    /// exited, answers on the engine's own thread from the one program the first one loaded.
    #[test]
    fn requests_from_two_exited_radare2_threads_answer_from_one_program() {
        let whole = asked(&mut Session::default(), &mut memory(), "x86", "j");
        assert!(
            whole
                .as_deref()
                .is_ok_and(|code| code.contains("carrier_u32(1);"))
        );
        let on_another_thread = |mut engine: Engine| {
            thread::spawn(move || {
                let mut host = memory();
                let answer = engine_asked(&mut engine, &mut host, "j");
                (engine, answer, host.mapped)
            })
            .join()
            .expect("radare2's thread answered")
        };
        let (engine, first, loaded) = on_another_thread(Engine::default());
        let (_, second, refreshed) = on_another_thread(engine);
        assert_eq!((first, second), (whole.clone(), whole));
        // The second request found the first's program: nothing changed, nothing read again.
        assert_eq!((loaded, refreshed), (64, 0));
    }

    /// [`memory`], its break's reader panicking: a panic on the engine thread.
    struct Panicking(Memory);

    impl Host for Panicking {
        fn read(&mut self, space: Space, address: u64, size: usize) -> Result<Vec<u8>, String> {
            self.0.read(space, address, size)
        }

        fn pieces(&mut self, address: u64, size: u64) -> Result<Vec<Piece>, String> {
            self.0.pieces(address, size)
        }

        fn breaking(&self) -> impl Fn() -> bool + Send + Sync + use<> {
            || panic!("a break reader panicked")
        }
    }

    /// A panic on the engine thread is a refusal; the thread answers on, its view read whole again.
    #[test]
    fn an_engine_panic_refuses_and_the_next_request_reads_the_view_whole() {
        let mut engine = Engine::default();
        let whole = engine_asked(&mut engine, &mut memory(), "j");
        let panicked = engine_asked(&mut engine, &mut Panicking(memory()), "j");
        let document: serde_json::Value =
            serde_json::from_str(&panicked.expect("a document")).expect("JSON");
        assert_eq!(document["errors"], serde_json::json!([engine::PANICKED]));
        let mut host = memory();
        assert_eq!(engine_asked(&mut engine, &mut host, "j"), whole);
        assert_eq!(host.mapped, 64);
    }

    #[test]
    fn a_json_answer_carries_code_and_the_return_offset() {
        let document = answer("x86", "j").expect("an answer");
        let code = document["code"].as_str().expect("code");
        assert!(code.contains("return r2sleigh_carrier_u32(1);"), "{code}");
        let annotations = document["annotations"].as_array().expect("annotations");
        assert!(annotations.iter().any(|a| a["offset"] == 5), "{document}");
        assert!(document.get("errors").is_none(), "{document}");
    }

    /// Each `function_name` and `global_variable` annotation of the function at `seek`: its type,
    /// the span it covers and its offset.
    fn click_targets(seek: u64, base: u64, host: &mut Memory) -> Vec<String> {
        let ask = Request {
            seek,
            entry: Some(seek),
            ..file_request(host, base)
        };
        let text = asked_with(ask, host).expect("a document");
        let document: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        let code = document["code"].as_str().expect("code").to_owned();
        let annotations = document["annotations"].as_array().expect("annotations");
        (annotations.iter())
            .filter(|a| ["function_name", "global_variable"].contains(&a["type"].as_str().unwrap()))
            .map(|a| {
                let span = &code
                    [a["start"].as_u64().unwrap() as usize..a["end"].as_u64().unwrap() as usize];
                assert!(a["name"].is_null() || a["name"] == span, "{a}");
                format!(
                    "{} {span} {:#x}",
                    a["type"].as_str().unwrap(),
                    a["offset"].as_u64().unwrap()
                )
            })
            .collect()
    }

    /// `rv_O0g` rebased to 0x10000000: each callee's entry and `g_msg` as `afl`/`is` place them
    /// there, `fact` calling itself at its own entry; each span is the name it targets (D751).
    #[test]
    fn click_targets_are_the_callee_entries_and_objects_in_radare2s_addresses() {
        const BASE: u64 = 0x1000_0000;
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/rv_O0g");
        let mut host = elf(std::fs::read(path).expect("the fixture"), BASE);
        let targets = |seek, host: &mut Memory| click_targets(seek, BASE, host);
        let main = targets(BASE + 0x1549, &mut host);
        let golden = [
            "function_name add 0x100011a9",
            "function_name sum_array 0x100011c1",
            "function_name classify 0x1000120a",
            "function_name list_len 0x10001277",
            "function_name mul_div 0x100012a8",
            "function_name avg 0x100012ef",
            "function_name fact 0x10001362",
            "function_name fill 0x10001391",
            "global_variable g_msg 0x10004018",
            "function_name copy_name 0x100013e3",
            "function_name sext 0x1000144c",
            "function_name rotl 0x1000146d",
            "function_name bit_count 0x10001489",
            "function_name find 0x100014b5",
            "function_name dispatch 0x10001521",
            "function_name printf 0x100010a0",
            "function_name __stack_chk_fail 0x10001090",
        ];
        assert_eq!(main, golden);
        let fact = targets(BASE + 0x1362, &mut host);
        assert_eq!(fact, ["function_name fact 0x10001362"]);
    }

    /// `name`'s `pd:sj` at `seek` with radare2's start `entry`, as radare2 opens it at `base`.
    fn rebased(
        name: &str,
        arch: &str,
        base: u64,
        seek: u64,
        entry: Option<u64>,
    ) -> serde_json::Value {
        let path = format!("{}/../../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let mut host = elf(std::fs::read(path).expect("the fixture"), base);
        let mut ask = file_request(&host, base);
        (ask.target.arch, ask.seek, ask.entry) = (arch.into(), seek, entry);
        let text = asked_with(ask, &mut host).expect("a document");
        serde_json::from_str(&text).expect("JSON")
    }

    /// A stripped PIE rebased: the engine runs where radare2 places it, so each `fcn_` name and a
    /// PC-relative literal (`g_msg`, 0x4018 linked) spell radare2's addresses, as offsets do.
    #[test]
    fn a_rebased_view_spells_every_address_where_radare2_places_it() {
        const BASE: u64 = 0x1000_0000;
        let main = rebased("rv_O0g_stripped", "x86", BASE, BASE + 0x1549, None);
        let code = main["code"].as_str().expect("code");
        let named = (main["annotations"].as_array().expect("annotations").iter())
            .filter(|a| a["type"] == "function_name")
            .filter_map(|a| {
                Some((
                    a["name"].as_str()?.strip_prefix("fcn_")?,
                    a["offset"].as_u64()?,
                ))
            })
            .map(|(hex, offset)| (u64::from_str_radix(hex, 16).expect("hex"), offset))
            .collect::<Vec<_>>();
        assert!(named.len() > 3, "{main}");
        assert!(
            named.iter().all(|(named, offset)| named == offset),
            "{named:x?}"
        );
        assert!(
            code.contains("0x10004018") && !code.contains("0x4018"),
            "{code}"
        );
    }

    /// A refusal the engine words spells radare2's address under a rebase, as its start note does.
    #[test]
    fn a_rebased_refusal_and_start_note_spell_radare2s_addresses() {
        const BASE: u64 = 0x1000_0000;
        let rodata = rebased("rv_O0g_stripped", "x86", BASE, BASE + 0x2004, None);
        let unheld = "no function holds 0x10002004: no body the program lists reaches it";
        assert_eq!(rodata["errors"], serde_json::json!([unheld]), "{rodata}");
        let partial = "float_partial_clang_aarch64_O2";
        let link = Image::parse(
            std::fs::read(format!(
                "{}/../../tests/fixtures/{partial}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the fixture"),
        )
        .expect("an ELF")
        .container()
        .base_address;
        let dcmp = rebased("rv_O0g", "x86", BASE, BASE + 0x154d, Some(BASE + 0x154d));
        let said = "radare2's function at 0x1000154d is not r2s's: r2s reads the one at 0x10001549 holding 0x1000154d";
        assert_eq!(dcmp["errors"], serde_json::json!([said]), "{dcmp}");
        // An image whose header states it runs only where it is linked is refused elsewhere.
        let moved = link + BASE;
        let fixed = rebased(
            partial,
            "arm",
            moved,
            moved + 0x10188,
            Some(moved + 0x10188),
        );
        let refused = format!(
            "radare2 places the program at {moved:#x} (bin.baddr), but its header states it runs only where it is linked, at {link:#x}"
        );
        assert_eq!(
            fixed,
            serde_json::json!({"code": "", "annotations": [], "errors": [refused]})
        );
    }

    /// `got_calls_gcc_x64_O0` rebased: a `-fno-plt` main calls each import through its sealed GOT
    /// slot, and each name targets that slot, where radare2 flags `reloc.<name>` (D751).
    #[test]
    fn an_import_called_through_its_sealed_slot_targets_the_slot() {
        const BASE: u64 = 0x1000_0000;
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/got_calls_gcc_x64_O0"
        );
        let mut host = elf(std::fs::read(path).expect("the fixture"), BASE);
        let main = click_targets(BASE + 0x1129, BASE, &mut host);
        let golden = [
            "function_name strdup 0x10003ff0",
            "function_name puts 0x10003fd0",
            "function_name strlen 0x10003fd8",
            "function_name free 0x10003fb8",
        ];
        assert_eq!(main, golden);
    }

    /// A seek inside radare2's `af` body reads that body, the engine's walk from the hint holding
    /// it, and agreeing says nothing; with no hint the engine refuses rather than invent one (D749).
    #[test]
    fn a_seek_inside_a_hinted_body_reads_it_and_without_the_hint_is_refused() {
        let at = |seek, entry, mode: &str| Request {
            seek,
            entry,
            ..request("x86", mode)
        };
        let whole = asked_with(at(0, Some(0), ""), &mut memory()).expect("radare2's af body");
        let inside = asked_with(at(5, Some(0), "j"), &mut memory()).expect("a document");
        let inside: serde_json::Value = serde_json::from_str(&inside).expect("JSON");
        assert_eq!(inside["code"], whole.as_str(), "{inside}");
        assert!(inside.get("errors").is_none(), "{inside}");
        let unheld = "no function holds 0x5: no body the program lists reaches it";
        assert_refused(
            at(5, None, "j"),
            at(5, None, ""),
            &mut memory(),
            unheld,
            Err(unheld.into()),
        );
    }

    /// radare2's I/O over an ELF it loaded at `base`: the file under each segment's file bytes,
    /// and a null descriptor of its own under each zero fill, as radare2's `mmap.` maps.
    fn elf(file: Vec<u8>, base: u64) -> Memory {
        let image = Image::parse(file.clone()).expect("an ELF");
        let bias = base.wrapping_sub(image.container().base_address);
        let mut io = Memory::at(0, file);
        io.maps.clear();
        for segment in image
            .segments()
            .iter()
            .filter(|seg| seg.permissions.mapped())
        {
            let at = segment.vaddr.wrapping_add(bias);
            let backed = segment.file_size.min(segment.vsize);
            io.maps.push((at, backed, FILE, segment.file_offset));
            if backed < segment.vsize {
                let fd = FILE + 1 + io.fds.len() as i64;
                io.fds
                    .insert(fd, vec![0; (segment.vsize - backed) as usize]);
                io.null.push(fd);
                io.maps.push((at + backed, segment.vsize - backed, fd, 0));
            }
        }
        io
    }

    /// A request for `pd:sj` over `host`'s file at radare2's `base`.
    fn file_request(host: &Memory, base: u64) -> Request {
        let mut ask = request("x86", "j");
        ask.target.size = host.fds[&FILE].len() as u64;
        ask.target.raw_map = None;
        ask.target.base = base;
        ask
    }

    /// `rv_O0g` as radare2 opens it, its `pd:sj` at `seek` with radare2's start `entry`.
    fn fixture_asked(seek: u64, entry: Option<u64>) -> serde_json::Value {
        fixture_document("rv_O0g", "x86", seek, entry)
    }

    /// The fixture `name` as radare2 opens it for `arch`, its `pd:sj` at `seek` with radare2's
    /// start `entry`.
    fn fixture_document(
        name: &str,
        arch: &str,
        seek: u64,
        entry: Option<u64>,
    ) -> serde_json::Value {
        let path = format!("{}/../../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let file = std::fs::read(path).expect("the fixture");
        let base = Image::parse(file.clone())
            .expect("an ELF")
            .container()
            .base_address;
        let mut host = elf(file, base);
        let mut ask = file_request(&host, base);
        ask.target.arch = arch.into();
        ask.seek = seek;
        ask.entry = entry;
        let text = asked_with(ask, &mut host).expect("a document");
        serde_json::from_str(&text).expect("JSON")
    }

    /// D358's `alone` is no listed body's: radare2's start there walks it, and its cold prototype
    /// names the float lanes. `dcmp` is entry0's tail, so radare2's start at it is reported (D749).
    #[test]
    fn d358s_unlisted_float_bodies_read_as_the_engine_places_them() {
        let asked = |name, seek, entry| fixture_document(name, "arm", seek, entry);
        let partial = "float_partial_clang_aarch64_O2";
        let alone = asked(partial, 0x210188, Some(0x210188));
        let code = alone["code"].as_str().expect("code");
        let prototype = "fcn_210188(r2sleigh_unproven_u32 arg0, double arg1, double arg2)";
        assert!(code.contains(prototype), "{alone}");
        let unheld = "no function holds 0x210188: no body the program lists reaches it";
        let refused = asked(partial, 0x210188, None);
        assert_eq!(refused["errors"], serde_json::json!([unheld]), "{refused}");
        let dcmp = asked("float_params_clang_aarch64_O2", 0x21016c, Some(0x21016c));
        let code = dcmp["code"].as_str().expect("code");
        assert!(code.contains(" entry0("), "{code}");
        let said = "radare2's function at 0x21016c is not r2s's: r2s reads the one at 0x210178 holding 0x21016c";
        assert_eq!(dcmp["errors"], serde_json::json!([said]));
    }

    /// Every mode says radare2's differing start once: a document in `errors`, any other mode
    /// aside, never in what it prints (D748, D749).
    #[test]
    fn every_mode_says_the_notes_once() {
        let path = format!("{}/../../tests/fixtures/rv_O0g", env!("CARGO_MANIFEST_DIR"));
        let file = std::fs::read(path).expect("the fixture");
        let base = Image::parse(file.clone()).expect("an ELF");
        let base = base.container().base_address;
        let mut host = elf(file, base);
        let note =
            "radare2's function at 0x1200 is not r2s's: r2s reads the one at 0x120a holding 0x121b";
        let mut session = Session::default();
        // A mode left out of `asked` fails here: each has its own slot.
        let slot = |mode| match mode {
            Mode::Plain => 0,
            Mode::Json => 1,
            Mode::Blocks => 2,
            Mode::Offsets => 3,
            Mode::Assembly => 4,
            Mode::Helpers => 5,
            Mode::Comment => 6,
            Mode::Linear => 7,
            Mode::Lift => 8,
        };
        let asked = ["", "j", "jb", "o", "a", "c", "*", "l", "il"];
        let mut seen = [false; 9];
        for spelled in asked {
            let mode = Mode::parse(spelled).expect("a mode");
            seen[slot(mode)] = true;
            let mut ask = file_request(&host, base);
            (ask.seek, ask.entry, ask.mode) = (0x121b, Some(0x1200), spelled.into());
            let result = session.run(ask, &mut host);
            let said = said(spelled, result, session.notes());
            assert_eq!(said.status, 0, "{spelled}: {said:?}");
            assert_eq!(
                said.output.matches(note).count(),
                mode.documented() as usize,
                "{spelled}"
            );
            if mode.documented() {
                let document: serde_json::Value = serde_json::from_str(&said.output).expect("JSON");
                assert_eq!(document["errors"], serde_json::json!([note]), "{spelled}");
                assert!(said.aside.is_empty(), "{spelled}: {said:?}");
            } else {
                assert_eq!(said.aside, [note], "{spelled}");
            }
        }
        assert_eq!(seen, [true; 9]);
        // Help and an unknown mode ran no request, so they say none of the session's notes.
        for (spelled, status) in [("?", 0), ("x", 1)] {
            let mut ask = file_request(&host, base);
            (ask.seek, ask.entry, ask.mode) = (0x121b, Some(0x1200), spelled.into());
            let result = session.run(ask, &mut host);
            let said = said(spelled, result, vec![note.into()]);
            assert_eq!((said.status, said.aside), (status, Vec::<String>::new()));
        }
    }

    /// `pd:sj` carries the verdict `pddj` prints (D752): `__do_global_dtors_aux`'s floor, its
    /// unproven result, its refused objects and a read owed to a call gap; a refusal carries none.
    #[test]
    fn the_document_carries_the_engines_typed_verdict() {
        let document = fixture_asked(0x1189, None);
        let verdict = serde_json::json!({
            "marked": 4,
            "unproven_types": {"result": false, "parameters": [], "locals": 3, "members": 0},
            "arity": {
                "parameters": 0,
                "floor": {"at_least": 0, "causes": [{"HandedOn": {"Floor": 0x10f0}}]},
                "unclassed": null,
            },
            "result": {
                "state": "unproven",
                "cause": "Written",
                "grade": "unknown",
                "second_open": false,
                "integer_lane_unread": false,
            },
            "refused_types": ["__dso_handle", "__TMC_END__"],
            "unassigned": [{"cause": "never-assigned", "name": "RAX_2", "owed": "call-gap"}],
            "source_local_count_unknown": true,
            "loop_count_incomplete": false,
        });
        assert_eq!(document["verdict"], verdict, "{document}");
        let said = said("j", Err(Refusal::Said("no".into())), Vec::new());
        let refused: serde_json::Value = serde_json::from_str(&said.output).expect("JSON");
        assert!(refused.get("verdict").is_none(), "{refused}");
    }

    /// `classify` (0x120a) holds 0x121b: radare2's start agreeing says nothing, and one that
    /// differs is reported in `errors` while the engine's function is the one read (D749).
    #[test]
    fn radare2s_start_is_a_hint_and_a_disagreement_is_reported_not_followed() {
        let agreed = fixture_asked(0x121b, Some(0x120a));
        let code = agreed["code"].as_str().expect("code");
        assert!(code.contains("classify("), "{code}");
        assert!(agreed.get("errors").is_none(), "{agreed}");
        assert_eq!(fixture_asked(0x121b, None), agreed);
        let differs = fixture_asked(0x121b, Some(0x1200));
        assert_eq!(differs["code"], agreed["code"]);
        let said =
            "radare2's function at 0x1200 is not r2s's: r2s reads the one at 0x120a holding 0x121b";
        assert_eq!(differs["errors"], serde_json::json!([said]));
        let listed = fixture_asked(0x120a, Some(0x1200));
        assert_eq!(listed["code"], agreed["code"]);
        let said =
            "radare2's function at 0x1200 is not r2s's: r2s reads the one beginning at 0x120a";
        assert_eq!(listed["errors"], serde_json::json!([said]));
    }

    /// Each refusal class answers a JSON request with its reason alone in `errors`, and a text
    /// request with an error; a view radare2 cannot hand over is refused before any read.
    #[test]
    fn every_refusal_class_answers_the_document_in_json_and_an_error_in_text() {
        let unread =
            "no instruction can run at 0x0: the program maps it without execute permission";
        let views = [
            (Unstatic::Debugging, "cfg.debug"),
            (Unstatic::Masked, "io.mask"),
            (Unstatic::WordAddressed, "several bytes"),
        ];
        for (unstatic, names) in views {
            assert!(unstatic.reason().contains(names), "{unstatic:?}");
            let ask = |mode: &str| {
                let mut ask = request("x86", mode);
                ask.target.unstatic = Some(unstatic);
                ask
            };
            let mut host = memory();
            (host.fds, host.maps) = (BTreeMap::new(), Vec::new());
            let reason = unstatic.reason().to_owned();
            assert_refused(ask("j"), ask(""), &mut host, &reason, Err(reason.clone()));
        }
        let data = |mode: &str| {
            let mut ask = request("x86", mode);
            ask.target.raw_map = ask.target.raw_map.map(|map| RawMap {
                permissions: 4,
                ..map
            });
            ask
        };
        // radare2's start is walked only as a hint, and here no instruction can run there.
        let unwalked = format!(
            "no function holds 0x0: no body the program lists reaches it, and none is walked from 0x0: {unread}"
        );
        let refused = Err(unwalked.clone());
        assert_refused(data("j"), data(""), &mut memory(), &unwalked, refused);
        let outside = |mode: &str| Request {
            seek: 0x1000,
            entry: Some(0x1000),
            ..request("x86", mode)
        };
        let unmapped = "nothing mapped at 0x1000";
        assert_refused(
            outside("jb"),
            outside(""),
            &mut memory(),
            unmapped,
            Err(unmapped.into()),
        );
        let usage = asked(&mut Session::default(), &mut memory(), "x86", "jx");
        assert_eq!(
            usage,
            Err("unknown r2s decompiler mode \"jx\" (see r2s?)".into())
        );
    }

    /// A listing with no analysis record (here the effect ledger refused) answers the reason the
    /// engine gave it, never its comment read back.
    #[test]
    fn a_listing_without_a_record_answers_the_reason_it_was_given() {
        // r2engine's UNBALANCED_RETURN: cbz w0; stp; cbz w1; mov x1, #5; ldp; nop; ret.
        let words: [u32; 7] = [
            0x3400_00c0,
            0xa9bf_7bfd,
            0x3400_0041,
            0xd280_00a1,
            0xa940_7bfd,
            0xd503_201f,
            0xd65f_03c0,
        ];
        let mut host = memory();
        let file = host.fds.get_mut(&FILE).expect("the file");
        file.fill(0);
        for (at, word) in words.iter().enumerate() {
            file[at * 4..at * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        let text = asked(&mut Session::default(), &mut host, "arm", "").expect("a listing");
        let document = asked(&mut Session::default(), &mut host, "arm", "j").expect("JSON");
        let document: serde_json::Value = serde_json::from_str(&document).expect("JSON");
        let reason = document["errors"][0].as_str().expect("a reason");
        assert!(
            reason.starts_with("native effect obligations refused"),
            "{document}"
        );
        assert_eq!(
            document["errors"].as_array().map(Vec::len),
            Some(1),
            "{document}"
        );
        let comment = r2engine::artifact_guard_fallback_comment("fcn.00000000", reason);
        assert_eq!(text, comment);
    }

    fn asked_with(ask: Request, host: &mut impl Host) -> Result<String, String> {
        let mode = ask.mode.clone();
        let mut session = Session::default();
        let result = session.run(ask, host);
        answered(&mode, result, session.notes())
    }

    /// `json` answers `{code: "", annotations: [], errors: [reason]}`; `text` answers `plain`.
    fn assert_refused(
        json: Request,
        text: Request,
        host: &mut Memory,
        reason: &str,
        plain: Result<String, String>,
    ) {
        let document = asked_with(json, host).expect("a refusal is still a document");
        let document: serde_json::Value = serde_json::from_str(&document).expect("JSON");
        let refused = serde_json::json!({"code": "", "annotations": [], "errors": [reason]});
        assert_eq!(document, refused);
        assert_eq!(asked_with(text, host), plain);
    }

    #[test]
    fn a_refused_json_request_answers_its_reason_in_errors() {
        let document = answer("mips", "j").expect("a refusal is still an answer");
        assert_eq!(document["code"], "");
        assert_eq!(document["annotations"], serde_json::json!([]));
        assert_eq!(
            document["errors"],
            serde_json::json!(["unsupported target mips-64"])
        );
        let plain = answer("mips", "");
        assert_eq!(plain, Err("unsupported target mips-64".into()));
    }
}
