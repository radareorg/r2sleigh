//! Decompiler adapter for the radare2 core plugin.

mod ffi;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use r2engine::program::{Container, Containing, FunctionGraph, GraphBlock, OpenProgram, Source};
use r2engine::{CRole, EngineCancellationToken, EngineRendering, RenderRefusalJson, Stopped};
use r2image::{Arch, Endian, Image, Permissions, Segment};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

const BYTE_BUDGET: usize = 64 * 1024 * 1024;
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

#[derive(Clone, Copy)]
enum Space {
    File,
    Mapped,
    LoaderInput,
}

/// radare2, called only from the thread radare2 called r2s on, but for its break.
trait Host {
    fn read(&mut self, space: Space, address: u64, size: usize) -> Result<Vec<u8>, String>;

    /// Whether radare2's break (^C, iaito's cancel) is set on the calling console: a flag
    /// radare2 itself writes from other threads, so any thread may read it.
    fn breaking(&self) -> impl Fn() -> bool + Send + Sync + use<Self>;
}

#[derive(PartialEq, Eq)]
struct Mapped {
    start: u64,
    bytes: Vec<u8>,
}

struct ByteView {
    container: Arc<Container>,
    mapped: Vec<Mapped>,
    id: u64,
}

impl Source for ByteView {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let before = self.mapped.partition_point(|region| region.start <= vaddr);
        let index = before.checked_sub(1)?;
        let offset = usize::try_from(vaddr - self.mapped[index].start).ok()?;
        if offset >= self.mapped[index].bytes.len() {
            return None;
        }
        let mut read = Vec::new();
        let mut end = vaddr;
        for region in &self.mapped[index..] {
            if end < region.start || read.len() == max {
                break;
            }
            let offset = (end - region.start) as usize;
            let take = (region.bytes.len() - offset).min(max - read.len());
            read.extend_from_slice(&region.bytes[offset..offset + take]);
            end += take as u64;
        }
        Some(read)
    }

    fn container(&self) -> &Container {
        &self.container
    }

    fn identity(&self) -> u64 {
        self.id
    }

    fn byte_revision(&self) -> u64 {
        0
    }

    fn written_since(&self, _revision: u64, _range: &Range<u64>) -> bool {
        false
    }
}

struct Loaded {
    descriptor: Descriptor,
    file: Vec<u8>,
    slide: i128,
    program: OpenProgram<ByteView>,
}

#[derive(Default)]
struct Session {
    loaded: Option<Loaded>,
    /// What this request's placement said beside its answer: radare2's start, where the engine's
    /// differs or the engine lists none there (D749).
    placed: Option<String>,
}

impl Session {
    fn run(&mut self, request: Request, host: &mut impl Host) -> Result<String, Refusal> {
        if request.mode.ends_with('?') {
            return Ok(HELP.to_owned());
        }
        let mode = Mode::parse(&request.mode)?;
        self.placed = None;
        self.load(request.target, host)?;
        let loaded = self.loaded.as_mut().expect("an accepted host view");
        loaded.program.set_threads(request.threads)?;
        let seek = translate(request.seek, -loaded.slide)?;
        let hint = (request.entry)
            .map(|entry| translate(entry, -loaded.slide))
            .transpose()?;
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
                let notes = placed.iter().cloned().chain(loaded.notes()).collect();
                match mode {
                    Mode::Linear => loaded.linear(entry, count),
                    mode => loaded.render(entry, mode, notes),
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

    /// What every document of this session says beside its answer: the request's placement, then
    /// the session's.
    fn notes(&self) -> Vec<String> {
        let session = self.loaded.as_ref().map(Loaded::notes).unwrap_or_default();
        self.placed.iter().cloned().chain(session).collect()
    }

    fn load(&mut self, descriptor: Descriptor, host: &mut impl Host) -> Result<(), String> {
        if let Some(unstatic) = descriptor.unstatic {
            return Err(unstatic.reason().into());
        }
        if descriptor.relocation_cache && descriptor.raw_map.is_none() {
            return Err("radare2 bin.cache can mix relocation bytes with user writes. Reopen with bin.cache=false".into());
        }
        let space = if descriptor.raw_map.is_some() {
            Space::Mapped
        } else {
            Space::LoaderInput
        };
        let file = if descriptor.raw_map.is_some() {
            Vec::new()
        } else {
            let size = bounded(descriptor.size)?;
            let bytes = host.read(Space::File, 0, size)?;
            if bytes.len() != size {
                return Err("short read of the selected descriptor".into());
            }
            bytes
        };
        let matching = self
            .loaded
            .as_ref()
            .filter(|loaded| loaded.descriptor == descriptor && loaded.file == file);
        let (container, slide) = match matching {
            Some(loaded) => (Arc::clone(&loaded.program.source().container), loaded.slide),
            None => describe(&descriptor, &file)?,
        };
        let mut mapped = Vec::new();
        let mut remaining = BYTE_BUDGET;
        for segment in container
            .segments
            .iter()
            .filter(|seg| seg.permissions.mapped())
        {
            let count = bounded(segment.vsize)?;
            remaining = remaining
                .checked_sub(count)
                .ok_or("mapped byte budget exceeded")?;
            if count == 0 {
                continue;
            }
            let at = translate(segment.vaddr, slide)?;
            let bytes = host.read(space, at, count)?;
            if bytes.len() != count {
                return Err(format!("short read of the mapped range at {at:#x}"));
            }
            mapped.push(Mapped {
                start: segment.vaddr,
                bytes,
            });
        }
        if mapped.is_empty() {
            return Err("no readable program mapping".into());
        }
        if matching.is_some_and(|loaded| loaded.program.source().mapped == mapped) {
            return Ok(());
        }
        static NEXT: AtomicU64 = AtomicU64::new(1);
        // Every engine instance sees immutable bytes, including during its lazy queries.
        let source = ByteView {
            container,
            mapped,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
        };
        self.loaded = Some(Loaded {
            descriptor,
            file,
            slide,
            program: OpenProgram::of(source),
        });
        Ok(())
    }
}

/// Run `work` here, on radare2's thread, while a watcher polls radare2's break into `stop`:
/// the engine is never called from, and never calls into radare2 on, another thread (D748).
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

fn bounded(size: u64) -> Result<usize, String> {
    usize::try_from(size)
        .ok()
        .filter(|&size| size <= BYTE_BUDGET)
        .ok_or_else(|| {
            format!(
                "target exceeds the {} MiB capture budget",
                BYTE_BUDGET >> 20
            )
        })
}

fn translate(address: u64, slide: i128) -> Result<u64, String> {
    u64::try_from(i128::from(address) + slide)
        .map_err(|_| format!("address {address:#x} falls outside the translated mapping"))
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

fn describe(descriptor: &Descriptor, file: &[u8]) -> Result<(Arc<Container>, i128), String> {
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
        if start.checked_add(size).is_none() {
            return Err("raw mapping wraps the address space".into());
        }
        let container = Container {
            arch: Arch {
                name: name.into(),
                bits: descriptor.bits,
                endian,
                instructions: None,
            },
            segments: vec![Segment {
                vaddr: start,
                vsize: size,
                file_size: size,
                permissions: Permissions {
                    read: permissions & 4 != 0,
                    write: permissions & 2 != 0,
                    execute: permissions & 1 != 0,
                },
                ..Segment::default()
            }],
            ..Container::default()
        };
        return Ok((Arc::new(container), 0));
    }
    if !descriptor.virtual_io {
        return Err("container decompilation requires virtual addressing (io.va=true)".into());
    }
    let image = Image::parse(file.to_vec()).map_err(|error| error.to_string())?;
    let container = image.container();
    if container.arch.name != name || container.arch.endian != endian {
        return Err("radare2 and the container select different machine settings".into());
    }
    if container.relocatable {
        return Err("radare2 placement of relocatable objects is unsupported".into());
    }
    let slide = i128::from(descriptor.base) - i128::from(container.base_address);
    Ok((Arc::new(container.clone()), slide))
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

#[derive(Serialize)]
struct Annotation {
    start: usize,
    end: usize,
    #[serde(flatten)]
    kind: AnnotationKind,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum AnnotationKind {
    Offset { offset: u64 },
    SyntaxHighlight { syntax_highlight: &'static str },
}

#[derive(Serialize)]
struct CodeMeta<'a> {
    code: &'a str,
    annotations: Vec<Annotation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<String>,
}

/// A refused JSON request still answers radare2's document, its reason then the session's `notes`
/// in `errors` (iaito reads only stdout); other modes, and a break in any mode, report an error.
fn answered(
    mode: &str,
    result: Result<String, Refusal>,
    notes: Vec<String>,
) -> Result<String, String> {
    match result {
        Ok(answer) => Ok(answer),
        Err(Refusal::Stopped) => Err(STOPPED.to_owned()),
        Err(Refusal::Said(reason)) if Mode::parse(mode).is_ok_and(Mode::documented) => {
            document("", Vec::new(), [reason].into_iter().chain(notes).collect())
        }
        Err(Refusal::Said(reason)) => Err(reason),
    }
}

impl Loaded {
    /// The engine's function holding `seek`, radare2's start only a hint; where it is not the
    /// engine's own, `placed` says so in radare2's addresses (D749).
    fn placed(
        &mut self,
        seek: u64,
        hint: Option<u64>,
        placed: &mut Option<String>,
    ) -> Result<u64, String> {
        let at = |address| translate(address, self.slide);
        let containing = self.program.function_at(seek, hint)?;
        let said = match (&containing, hint) {
            (Containing::Hinted(entry), _) => Some(format!(
                "r2s lists no function holding {:#x}; it reads radare2's from {:#x}",
                at(seek)?,
                at(*entry)?
            )),
            (Containing::Listed(entry), Some(hint)) if *entry != hint => Some(format!(
                "radare2's function at {:#x} is not r2s's: r2s reads the one beginning at {:#x}",
                at(hint)?,
                at(seek)?
            )),
            (Containing::Held(entry), Some(hint)) if *entry != hint => Some(format!(
                "radare2's function at {:#x} is not r2s's: r2s reads the one at {:#x} holding {:#x}",
                at(hint)?,
                at(*entry)?,
                at(seek)?
            )),
            _ => None,
        };
        *placed = said;
        containing
            .entry()
            .map_err(|uncontained| uncontained.to_string())
    }

    fn render(&mut self, entry: u64, mode: Mode, notes: Vec<String>) -> Result<String, String> {
        if mode == Mode::Lift {
            return self.program.lifted(entry);
        }
        let rendering = self.program.rendered(entry)?;
        let text = rendering.response.output.text();
        let EngineRendering::Function(function) = &rendering.response.output else {
            // A document says the typed reason in `errors`, never a refusal comment as `code`.
            return match RenderRefusalJson::of(&rendering) {
                Some(refused) if mode.documented() => Err(refused.reason),
                _ => Ok(text.to_owned()),
            };
        };
        let emission = function.emission();
        let definition = Definition {
            text,
            origins: emission.definition_addresses(),
            slide: self.slide,
        };
        match mode {
            Mode::Plain => Ok(text.to_owned()),
            Mode::Helpers => Ok(emission.unit().to_owned()),
            Mode::Json => document(text, definition.annotated(emission.roles(), None)?, notes),
            Mode::Blocks => {
                let graph = self.program.function_graph(entry)?;
                let annotations = definition.annotated(emission.roles(), Some(&graph))?;
                document(text, annotations, notes)
            }
            Mode::Assembly => definition.assembly(&self.program.function_graph(entry)?),
            Mode::Offsets => definition.offsets(),
            Mode::Comment => definition.comments(),
            Mode::Linear | Mode::Lift => unreachable!(),
        }
    }

    /// What a document says beside its code: a width the system refused its workers (D695).
    fn notes(&self) -> Vec<String> {
        let refused = self.program.threads_refused();
        let width = self.program.threads();
        refused
            .map(|why| crate::threads::refused("r2s.threads", width, why))
            .into_iter()
            .collect()
    }

    fn linear(&mut self, entry: u64, count: usize) -> Result<String, String> {
        if !(1..=32).contains(&count) {
            return Err("linear decompilation requires a count from 1 through 32".into());
        }
        let functions = self.program.functions()?;
        let mut out = self.render(entry, Mode::Plain, Vec::new())?;
        for function in functions
            .iter()
            .filter(|f| f.address > entry)
            .take(count - 1)
        {
            out.push('\n');
            out.push_str(&self.render(function.address, Mode::Plain, Vec::new())?);
        }
        Ok(out)
    }
}

struct Definition<'a> {
    text: &'a str,
    origins: Vec<Vec<u64>>,
    slide: i128,
}

impl Definition<'_> {
    fn lines(&self) -> impl Iterator<Item = (&str, &[u64])> {
        self.text
            .split_inclusive('\n')
            .zip(self.origins.iter().map(Vec::as_slice))
    }

    fn annotated(
        &self,
        roles: &[(Range<usize>, CRole)],
        graph: Option<&FunctionGraph>,
    ) -> Result<Vec<Annotation>, String> {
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
                    kind: AnnotationKind::Offset {
                        offset: translate(origin, self.slide)?,
                    },
                });
            }
        }
        annotations.extend(roles.iter().filter_map(syntax_annotation));
        Ok(annotations)
    }

    fn offsets(&self) -> Result<String, String> {
        let mut out = String::new();
        for (line, origins) in self.lines() {
            if let Some(&at) = origins.first() {
                let at = translate(at, self.slide)?;
                let _ = write!(out, "{at:#018x} | ");
            } else {
                out.push_str("                   | ");
            }
            out.push_str(line);
        }
        Ok(out)
    }

    fn comments(&self) -> Result<String, String> {
        let mut comments = BTreeMap::new();
        for (line, origins) in self.lines() {
            if let Some(&origin) = origins.first().filter(|_| !line.trim().is_empty()) {
                comments
                    .entry(translate(origin, self.slide)?)
                    .or_insert(line.trim());
            }
        }
        let mut out = String::new();
        for (address, line) in comments {
            let encoded = STANDARD.encode(line);
            let _ = writeln!(out, "'@{address:#x}'CCu base64:{encoded}");
        }
        Ok(out)
    }

    fn assembly(&self, graph: &FunctionGraph) -> Result<String, String> {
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
                let at = translate(origin, self.slide)?;
                let _ = writeln!(
                    out,
                    "{at:#018x}  {asm:<36} | {}",
                    source.trim_end_matches('\n')
                );
                source = "";
            }
            if !source.is_empty() {
                let _ = write!(out, "{:56} | {source}", "");
            }
        }
        Ok(out)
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
    errors: Vec<String>,
) -> Result<String, String> {
    let meta = CodeMeta {
        code,
        annotations,
        errors,
    };
    let mut result = serde_json::to_string(&meta).map_err(|e| e.to_string())?;
    result.push('\n');
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// radare2's I/O over one mapped range at `start`, as `o malloc://` with `wx` leaves it.
    struct Memory {
        start: u64,
        bytes: Vec<u8>,
        breaked: Arc<AtomicBool>,
    }

    impl Host for Memory {
        fn read(&mut self, _space: Space, address: u64, size: usize) -> Result<Vec<u8>, String> {
            let offset = usize::try_from(address - self.start).map_err(|e| e.to_string())?;
            Ok(self.bytes[offset..offset + size].to_vec())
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
        }
    }

    fn memory() -> Memory {
        let mut bytes = vec![0; 64];
        bytes[..6].copy_from_slice(&[0xb8, 0x01, 0, 0, 0, 0xc3]);
        Memory {
            start: 0,
            bytes,
            breaked: Arc::default(),
        }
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
        Memory {
            start: 0,
            bytes,
            breaked: Arc::default(),
        }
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

    /// A refused JSON request's `errors` hold its reason, then what the session notes.
    #[test]
    fn a_refused_document_carries_the_session_notes_after_its_reason() {
        let refused = || Err(Refusal::from("why"));
        let note = || vec!["r2s.threads=8: the workers did not start (no); one thread read".into()];
        let text = answered("j", refused(), note()).expect("a document");
        let document: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        assert_eq!(document["errors"], serde_json::json!(["why", note()[0]]));
        assert_eq!(answered("", refused(), note()), Err("why".into()));
    }

    fn answer(arch: &str, mode: &str) -> Result<serde_json::Value, String> {
        let text = asked(&mut Session::default(), &mut memory(), arch, mode)?;
        Ok(serde_json::from_str(&text).expect("one JSON document"))
    }

    #[test]
    fn a_break_stops_the_request_and_the_next_answers_whole() {
        let mut session = Session::default();
        let mut host = memory();
        let whole = asked(&mut Session::default(), &mut memory(), "x86", "j");
        host.breaked.store(true, Ordering::SeqCst);
        // radare2's console drops a broken command's output, so even JSON says it on stderr.
        assert_eq!(
            asked(&mut session, &mut host, "x86", "j"),
            Err(STOPPED.into())
        );
        assert_eq!(
            asked(&mut session, &mut host, "x86", ""),
            Err(STOPPED.into())
        );
        host.breaked.store(false, Ordering::SeqCst);
        assert_eq!(asked(&mut session, &mut host, "x86", "j"), whole);
    }

    #[test]
    fn a_json_answer_carries_code_and_the_return_offset() {
        let document = answer("x86", "j").expect("an answer");
        let code = document["code"].as_str().expect("code");
        assert!(code.contains("return r2sleigh_carrier_u32(1);"), "{code}");
        let annotations = document["annotations"].as_array().expect("annotations");
        assert!(annotations.iter().any(|a| a["offset"] == 5), "{document}");
        assert_eq!(
            document["errors"],
            serde_json::json!([HINTED_0]),
            "{document}"
        );
    }

    /// What a document says where the engine reads radare2's start at 0 for an address it lists
    /// no function holding.
    const HINTED_0: &str = "r2s lists no function holding 0x0; it reads radare2's from 0x0";

    /// A seek inside radare2's `af` body reads that body, the engine's walk from the hint holding
    /// it; with no hint the engine has no function there, and refuses rather than invent one (D749).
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
        let said = "r2s lists no function holding 0x5; it reads radare2's from 0x0";
        assert_eq!(inside["errors"], serde_json::json!([said]));
        let unheld = "no function holds 0x5: no body the program lists reaches it";
        assert_refused(
            at(5, None, "j"),
            at(5, None, ""),
            &mut memory(),
            unheld,
            Err(unheld.into()),
        );
    }

    /// radare2's I/O over an ELF it loaded at the container's own base: the file and its maps.
    struct Elf {
        file: Vec<u8>,
        image: Image,
    }

    impl Host for Elf {
        fn read(&mut self, space: Space, address: u64, size: usize) -> Result<Vec<u8>, String> {
            let bytes = match space {
                Space::File => usize::try_from(address)
                    .ok()
                    .and_then(|start| self.file.get(start..start.checked_add(size)?))
                    .map(<[u8]>::to_vec),
                Space::Mapped | Space::LoaderInput => self
                    .image
                    .read(address, size)
                    .map(|bytes| bytes.into_owned()),
            };
            bytes.ok_or_else(|| format!("unmapped {address:#x}"))
        }

        fn breaking(&self) -> impl Fn() -> bool + Send + Sync + use<> {
            || false
        }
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
        let image = Image::parse(file.clone()).expect("an ELF");
        let base = image.container().base_address;
        let mut host = Elf { file, image };
        let mut ask = request(arch, "j");
        ask.target.size = host.file.len() as u64;
        ask.target.raw_map = None;
        ask.target.base = base;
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
        let prototype = "fcn_210188(r2sleigh_word_u32 arg0, double arg1, double arg2)";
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
            host.bytes.clear();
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
        host.bytes.fill(0);
        for (at, word) in words.iter().enumerate() {
            host.bytes[at * 4..at * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        let text = asked(&mut Session::default(), &mut host, "arm", "").expect("a listing");
        let document = asked(&mut Session::default(), &mut host, "arm", "j").expect("JSON");
        let document: serde_json::Value = serde_json::from_str(&document).expect("JSON");
        let reason = document["errors"][0].as_str().expect("a reason");
        assert!(
            reason.starts_with("native effect obligations refused"),
            "{document}"
        );
        assert_eq!(document["errors"][1], HINTED_0, "{document}");
        assert_eq!(
            document["errors"].as_array().map(Vec::len),
            Some(2),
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
