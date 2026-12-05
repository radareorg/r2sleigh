//! Shared decompiler adapter for the native core plugin and the r2pipe worker.

mod ffi;
#[cfg(unix)]
pub mod pipe;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use r2engine::program::{Container, FunctionGraph, GraphBlock, OpenProgram, Source};
use r2engine::{CRole, EngineRendering};
use r2image::{Arch, Endian, Image, Permissions, Segment};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const BYTE_BUDGET: usize = 64 * 1024 * 1024;
const HELP: &str = "Usage: r2s pdc[?aojc*lt] @ address
       pd:s[?aojc*lt] @ address
 pdc    decompile the selected function
 pdcj   annotated JSON
 pdcjb  annotated JSON with origins confined to one block
 pdco   show instruction offsets
 pdca   show assembly alongside C
 pdcc   show the standalone C translation unit
 pdc*   emit CCu comment commands
 pdcl   decompile successive functions (default 3, at most 32)
 pdct   show the structuring tree
";

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct RawMap {
    start: u64,
    size: u64,
    permissions: u32,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Request {
    target: Descriptor,
    seek: u64,
    entry: Option<u64>,
    mode: String,
    count: Option<usize>,
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
enum Space {
    File,
    Mapped,
    LoaderInput,
}

trait ReadHost {
    fn read(&mut self, space: Space, address: u64, size: usize) -> Result<Vec<u8>, String>;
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
    reused: bool,
}

impl Session {
    fn run(&mut self, request: Request, host: &mut impl ReadHost) -> Result<String, String> {
        if request.mode.ends_with('?') {
            return Ok(HELP.to_owned());
        }
        let mode = Mode::parse(&request.mode)?;
        self.load(request.target, host)?;
        let loaded = self.loaded.as_mut().expect("an accepted host view");
        let entry = translate(request.entry.unwrap_or(request.seek), -loaded.slide)?;
        if mode == Mode::Linear {
            return loaded.linear(entry, request.count.unwrap_or(3));
        }
        loaded.render(entry, mode)
    }

    fn load(&mut self, descriptor: Descriptor, host: &mut impl ReadHost) -> Result<(), String> {
        self.reused = false;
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
        let mut ranges: Vec<Range<u64>> = Vec::new();
        for segment in container
            .segments
            .iter()
            .filter(|seg| seg.permissions.mapped())
        {
            if segment.vsize == 0 {
                continue;
            }
            let end = segment
                .vaddr
                .checked_add(segment.vsize)
                .ok_or("mapped range wraps the address space")?;
            ranges.push(segment.vaddr..end);
        }
        ranges.sort_unstable_by_key(|range| range.start);
        let mut disjoint: Vec<Range<u64>> = Vec::new();
        for range in ranges {
            if let Some(last) = disjoint.last_mut()
                && range.start < last.end
            {
                last.end = last.end.max(range.end);
            } else {
                disjoint.push(range);
            }
        }
        let mut mapped = Vec::new();
        let mut remaining = BYTE_BUDGET;
        for range in disjoint {
            let count = bounded(range.end - range.start)?;
            remaining = remaining
                .checked_sub(count)
                .ok_or("mapped byte budget exceeded")?;
            let at = translate(range.start, slide)?;
            let bytes = host.read(space, at, count)?;
            if bytes.len() != count {
                return Err(format!("short read of the mapped range at {at:#x}"));
            }
            mapped.push(Mapped {
                start: range.start,
                bytes,
            });
        }
        if mapped.is_empty() {
            return Err("no readable program mapping".into());
        }
        if matching.is_some_and(|loaded| loaded.program.source().mapped == mapped) {
            self.reused = true;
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
    Tree,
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
            "t" => Ok(Self::Tree),
            "il" => Ok(Self::Lift),
            _ => Err(format!("unknown r2s decompiler mode {mode:?} (see r2s?)")),
        }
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
}

impl Loaded {
    fn render(&mut self, entry: u64, mode: Mode) -> Result<String, String> {
        if mode == Mode::Lift {
            return self.program.lifted(entry);
        }
        let rendering = self.program.rendered(entry)?;
        let text = rendering.response.output.text();
        let EngineRendering::Function(function) = &rendering.response.output else {
            return if matches!(mode, Mode::Json | Mode::Blocks) {
                json(text, Vec::new())
            } else {
                Ok(text.to_owned())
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
            Mode::Tree => Ok(format!("{:#?}\n", function.function())),
            Mode::Json => definition.annotated(emission.roles(), None),
            Mode::Blocks => {
                let graph = self.program.function_graph(entry)?;
                definition.annotated(emission.roles(), Some(&graph))
            }
            Mode::Assembly => definition.assembly(&self.program.function_graph(entry)?),
            Mode::Offsets => definition.offsets(),
            Mode::Comment => definition.comments(),
            Mode::Linear | Mode::Lift => unreachable!(),
        }
    }

    fn linear(&mut self, entry: u64, count: usize) -> Result<String, String> {
        if !(1..=32).contains(&count) {
            return Err("linear decompilation requires a count from 1 through 32".into());
        }
        let functions = self.program.functions()?;
        let mut out = self.render(entry, Mode::Plain)?;
        for function in functions
            .iter()
            .filter(|f| f.address > entry)
            .take(count - 1)
        {
            out.push('\n');
            out.push_str(&self.render(function.address, Mode::Plain)?);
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
    ) -> Result<String, String> {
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
        json(self.text, annotations)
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
    let block = &block.block;
    origins
        .iter()
        .all(|&at| at.saturating_sub(block.address) < block.size)
}

fn instruction_at(graph: &FunctionGraph, origin: u64) -> Option<&r2engine::query::Line> {
    let block = block_at(graph, origin)?;
    let index = block
        .lines
        .binary_search_by_key(&origin, |line| line.address)
        .ok()?;
    block.lines.get(index)
}

fn json(code: &str, annotations: Vec<Annotation>) -> Result<String, String> {
    let mut result =
        serde_json::to_string(&CodeMeta { code, annotations }).map_err(|e| e.to_string())?;
    result.push('\n');
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Host {
        file: Vec<u8>,
        reads: Vec<(u64, usize)>,
    }

    impl ReadHost for Host {
        fn read(&mut self, space: Space, address: u64, size: usize) -> Result<Vec<u8>, String> {
            if matches!(space, Space::File) {
                return Ok(self.file.clone());
            }
            self.reads.push((address, size));
            Ok((0..size)
                .map(|offset| (address as usize + offset) as u8)
                .collect())
        }
    }

    #[test]
    fn overlapping_segments_are_captured_once_and_remain_readable() {
        let mut file = vec![0; 0x300];
        file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        file[16..18].copy_from_slice(&2u16.to_le_bytes());
        file[18..20].copy_from_slice(&62u16.to_le_bytes());
        file[20..24].copy_from_slice(&1u32.to_le_bytes());
        file[32..40].copy_from_slice(&64u64.to_le_bytes());
        file[52..54].copy_from_slice(&64u16.to_le_bytes());
        file[54..56].copy_from_slice(&56u16.to_le_bytes());
        file[56..58].copy_from_slice(&2u16.to_le_bytes());
        for (index, address, size) in [(0, 0x400000u64, 0x300u64), (1, 0x400100, 0x10)] {
            let header = 64 + index * 56;
            file[header..header + 4].copy_from_slice(&1u32.to_le_bytes());
            file[header + 4..header + 8].copy_from_slice(&5u32.to_le_bytes());
            file[header + 16..header + 24].copy_from_slice(&address.to_le_bytes());
            file[header + 32..header + 40].copy_from_slice(&size.to_le_bytes());
            file[header + 40..header + 48].copy_from_slice(&size.to_le_bytes());
        }
        let target = Descriptor {
            id: "overlap".into(),
            size: file.len() as u64,
            arch: "x86".into(),
            bits: 64,
            big_endian: false,
            base: 0x400000,
            virtual_io: true,
            raw_map: None,
            relocation_cache: false,
        };
        let mut host = Host {
            file,
            reads: vec![],
        };
        let mut session = Session::default();
        session.load(target, &mut host).unwrap();
        assert_eq!(host.reads, [(0x400000, 0x300)]);
        let source = session.loaded.unwrap().program;
        assert_eq!(
            source.source().read(0x4000f8, 0x20),
            Some((0xf8u8..=0xff).chain(0..0x18).collect())
        );
        assert_eq!(
            source.source().read(0x400120, 4),
            Some(vec![0x20, 0x21, 0x22, 0x23])
        );
    }
}
