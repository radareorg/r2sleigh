//! The command surface, spelled the way radare2 spells it.
//!
//! Output follows radare2's layout so the two can be diffed against each other
//! over a corpus. Columns radare2 fills from analysis this engine does not have
//! yet are left out rather than filled with zeroes, so a diff reports a missing
//! column rather than a wrong value.

use crate::grep::Suffix;
use crate::line::{Command, Statement};
use crate::session::Session;
use r2engine::query::Role;
use r2s::refused::spelled;

/// Run one statement: its command, where it asks, then its grep. The answer
/// is the text to print, as radare2 prints it: every line ends in a newline,
/// so an empty line is printed and no line is nothing.
///
/// The statement arrives cut and its grep parsed, so a grep that cannot be
/// honoured was refused before this runs anything. Only a line of the output
/// that radare2's grep would print broken is refused after the command ran;
/// every command that changes anything prints ASCII, so none reaches it.
pub(crate) fn run(session: &mut Session, statement: &Statement) -> Result<String, String> {
    let grep = match &statement.grep {
        Some(Suffix::Help) => return Ok(format!("{}\n", crate::grep::help())),
        Some(Suffix::Filter(grep)) => Some(grep),
        None => None,
    };
    // A grep reads a pipe's plain text, unless `scr.color.grep` keeps the terminal's.
    session.grepped = grep.is_some() && !session.color_grep;
    let output = match &statement.at {
        Some(address) => elsewhere(session, address, &statement.command),
        None => dispatch(session, &statement.command),
    };
    session.grepped = false;
    let output = output.map_err(|error| cut_seek(statement, error))?;
    Ok(match grep {
        Some(grep) => grep.apply(&output, session.color_grep)?,
        None => output,
    })
}

/// A seek the line cut at an operator that then named nothing: the call line reads it whole.
fn cut_seek(statement: &Statement, error: String) -> String {
    match &statement.command {
        Command::Plain { verb, .. } if verb == "s" && statement.cut => format!(
            "{error}; the line cut the name at `;`, `~` or `@`: {}",
            crate::line::CALL_FORM
        ),
        _ => error,
    }
}

/// `@`: run a command somewhere else and leave the cursor where it was.
fn elsewhere(session: &mut Session, address: &str, command: &Command) -> Result<String, String> {
    let address = parse_number(session, address)?;
    let was = session.addr;
    session.addr = address;
    let answer = dispatch(session, command);
    session.addr = was;
    answer
}

/// What a command prints. `?e` prints its line even when it is empty, as
/// radare2's does; every other command's text is its lines, and an empty text
/// is no line.
fn dispatch(session: &mut Session, command: &Command) -> Result<String, String> {
    let text = match command {
        Command::Echo(line) => return Ok(format!("{line}\n")),
        Command::Write(bytes) => write_text(session, bytes)?,
        Command::Plain { verb, argument } => plain(session, verb, argument)?,
    };
    Ok(if text.is_empty() {
        text
    } else {
        format!("{text}\n")
    })
}

/// Who a verb is for. Maintainer verbs print the engine's tiers and are
/// listed apart, as AGENTS.md's command surface says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tier {
    Public,
    Maintainer,
}

/// What a verb is given past its name: help spells it, and a completer will
/// offer it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arguments {
    None,
    /// An address or a name `f` lists, the seek when absent.
    Address,
    /// How many, from the seek.
    Count,
    /// Text the line reads with its quotes and escapes (`?e`, `w`).
    Text,
    /// Hex bytes.
    Bytes,
    /// A configuration key, and the value to set it to.
    Key,
    /// A file's path.
    File,
}

impl Arguments {
    const fn spelled(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Address => "[addr]",
            Self::Count => "[n]",
            Self::Text => "<text>",
            Self::Bytes => "<hex>",
            Self::Key => "[key[=value]]",
            Self::File => "<file>",
        }
    }
}

type Handler = fn(&mut Session, &str) -> Result<String, String>;

/// One verb of the command surface: every name it answers to, what it takes,
/// what it does, and the function that does it.
///
/// The table below is the surface. Dispatch reads it, `?` and `verb?` print
/// it, and a completer offers it, so none of the three can name a verb the
/// others do not know. `?e` and `w` read their argument as the line does and
/// are parsed there; they are here so help lists them, with no handler.
pub(crate) struct Verb {
    pub names: &'static [&'static str],
    pub arguments: Arguments,
    pub summary: &'static str,
    pub tier: Tier,
    run: Option<Handler>,
}

impl Verb {
    pub(crate) fn name(&self) -> &'static str {
        self.names[0]
    }

    fn usage(&self) -> String {
        let arguments = self.arguments.spelled();
        if arguments.is_empty() {
            self.name().to_owned()
        } else {
            format!("{} {arguments}", self.name())
        }
    }
}

macro_rules! verb {
    ([$($name:literal),+], $arguments:ident, $tier:ident, $summary:literal, $run:expr) => {
        Verb {
            names: &[$($name),+],
            arguments: Arguments::$arguments,
            summary: $summary,
            tier: Tier::$tier,
            run: $run,
        }
    };
}

/// Every verb, in the order help lists them.
pub(crate) const VERBS: &[Verb] = &[
    verb!(
        ["q", "quit", "exit"],
        None,
        Public,
        "quit",
        Some(|_, _| Err("quit".to_owned()))
    ),
    verb!(["?e"], Text, Public, "print the text", None),
    verb!(
        ["s"],
        Address,
        Public,
        "seek to an address, or print the seek",
        Some(seek)
    ),
    verb!(
        ["s-"],
        Count,
        Public,
        "undo a seek, or seek n bytes backward",
        Some(|session, argument| stepped(session, argument, false))
    ),
    verb!(
        ["s+"],
        Count,
        Public,
        "redo a seek, or seek n bytes forward",
        Some(|session, argument| stepped(session, argument, true))
    ),
    verb!(
        ["e"],
        Key,
        Public,
        "read or set a configuration key",
        Some(crate::config::run)
    ),
    verb!(
        ["i"],
        None,
        Public,
        "what the binary is",
        Some(|session, _| info(session))
    ),
    verb!(
        ["ij"],
        None,
        Public,
        "what the binary is, as JSON",
        Some(|session, _| info_json(session))
    ),
    verb!(
        ["idl"],
        None,
        Public,
        "show debuglink file",
        Some(|session, _| Ok(debug_link(session)))
    ),
    verb!(
        ["il"],
        None,
        Public,
        "libraries the program needs",
        Some(|session, _| libraries(session))
    ),
    verb!(
        ["ie"],
        None,
        Public,
        "entry points",
        Some(|session, _| entries(session, false))
    ),
    verb!(
        ["iee"],
        None,
        Public,
        "entry points and initialisers",
        Some(|session, _| entries(session, true))
    ),
    verb!(
        ["iS"],
        None,
        Public,
        "sections",
        Some(|session, _| Ok(sections(session).spelled()))
    ),
    verb!(
        ["is"],
        None,
        Public,
        "symbols",
        Some(|session, _| symbols(session).map(|table| table.spelled()))
    ),
    verb!(
        ["ir"],
        None,
        Public,
        "relocations",
        Some(|session, _| Ok(relocations(session).spelled()))
    ),
    verb!(
        ["iz"],
        None,
        Public,
        "strings in data sections",
        Some(|session, _| strings(session).map(|table| table.spelled()))
    ),
    verb!(
        ["izj"],
        None,
        Public,
        "strings in data sections, as JSON",
        Some(|session, _| strings_json(session))
    ),
    verb!(
        ["izz"],
        None,
        Public,
        "strings anywhere in the file",
        Some(|session, _| every_string(session))
    ),
    verb!(
        ["px"],
        Count,
        Public,
        "hexdump",
        Some(|session, argument| hexdump(session, argument))
    ),
    verb!(
        ["pd"],
        Count,
        Public,
        "disassemble",
        Some(crate::listing::disassemble)
    ),
    verb!(
        ["pdf"],
        Address,
        Public,
        "disassemble a function",
        Some(crate::listing::disassemble_function)
    ),
    verb!(
        ["pdfj"],
        Address,
        Public,
        "a function's listing as JSON, each line with its notes",
        Some(crate::opcodes::function_json)
    ),
    verb!(
        ["pdd"],
        Address,
        Public,
        "decompile a function",
        Some(decompile)
    ),
    verb!(
        ["pddj"],
        Address,
        Public,
        "decompile a function as JSON",
        Some(decompile_json)
    ),
    verb!(
        ["ao"],
        Count,
        Public,
        "instructions as their lift states them: registers read and written, the IL",
        Some(crate::opcodes::text)
    ),
    verb!(
        ["aoj"],
        Count,
        Public,
        "instructions as their lift states them, as JSON",
        Some(crate::opcodes::json)
    ),
    verb!(
        ["aa"],
        None,
        Public,
        "survey the program once: later answers are faster, never different",
        Some(analyse)
    ),
    verb!(
        ["aaa"],
        None,
        Public,
        "as aa: r2s's aa already states everything it can",
        Some(analyse)
    ),
    verb!(
        ["afl"],
        None,
        Public,
        "list functions",
        Some(|session, _| discovered(session).map(|table| table.spelled()))
    ),
    verb!(
        ["aflj"],
        None,
        Public,
        "list functions as JSON",
        Some(|session, _| discovered_json(session))
    ),
    verb!(
        ["afi"],
        Address,
        Public,
        "what a function is",
        Some(crate::function::info)
    ),
    verb!(
        ["afb"],
        Address,
        Public,
        "a function's basic blocks",
        Some(crate::function::blocks)
    ),
    verb!(
        ["afv"],
        Address,
        Public,
        "a function's arguments and variables",
        Some(crate::function::variables)
    ),
    verb!(
        ["agf"],
        Address,
        Public,
        "a function's control-flow graph",
        Some(crate::visual::agf)
    ),
    verb!(
        ["f"],
        None,
        Public,
        "flags",
        Some(|session, _| flags(session))
    ),
    verb!(
        ["ax"],
        None,
        Public,
        "list references",
        Some(cross_references)
    ),
    verb!(
        ["axt"],
        Address,
        Public,
        "references to an address",
        Some(references_to)
    ),
    verb!(
        ["/as"],
        None,
        Public,
        "system calls",
        Some(|session, _| syscalls(session))
    ),
    verb!(["w"], Text, Public, "write text at the seek", None),
    verb!(
        ["wx"],
        Bytes,
        Public,
        "write hex bytes at the seek",
        Some(write_hex)
    ),
    verb!(
        ["wc"],
        None,
        Public,
        "list the writes",
        Some(|session, _| patches(session))
    ),
    verb!(
        ["wcr"],
        None,
        Public,
        "revert every write",
        Some(|session, _| revert(session))
    ),
    verb!(
        ["V"],
        None,
        Public,
        "visual mode",
        Some(|session, _| crate::visual::open(session))
    ),
    verb!(
        ["pdil"],
        Address,
        Maintainer,
        "the low IL tier",
        Some(low_tier)
    ),
    verb!(
        ["pddo"],
        Address,
        Maintainer,
        "a function's source obligations",
        Some(obligations)
    ),
    verb!(
        ["pdie"],
        File,
        Maintainer,
        "the lift run on a recorded entry state",
        Some(replayed)
    ),
];

/// The verb a name names.
pub(crate) fn find(name: &str) -> Option<&'static Verb> {
    VERBS.iter().find(|verb| verb.names.contains(&name))
}

/// `?`: every verb, public ones first, as radare2 lays out its help.
fn help() -> String {
    let width = VERBS
        .iter()
        .map(|verb| verb.usage().len())
        .max()
        .unwrap_or(0);
    let mut out = String::from("Usage: [cmd][~grep][@addr]  append ? to a command for its usage");
    for (tier, heading) in [(Tier::Public, ""), (Tier::Maintainer, "\nMaintainer:")] {
        out.push_str(heading);
        for verb in VERBS.iter().filter(|verb| verb.tier == tier) {
            out.push_str(&format!("\n| {:width$}  {}", verb.usage(), verb.summary));
        }
    }
    out
}

/// `verb?`: one verb's usage, and the other names it answers to; `pd?` ends with the mark legend,
/// each cell in the proof role a listing paints it in.
fn usage(verb: &Verb, paints: Option<r2s_tui::theme::Depth>) -> String {
    let mut out = format!("Usage: {}  {}", verb.usage(), verb.summary);
    if verb.names.len() > 1 {
        out.push_str(&format!("\naliases: {}", verb.names[1..].join(" ")));
    }
    if verb.names[0] == "pd" {
        out.push_str("\nmarks after ';':");
        for mark in r2engine::query::Mark::ALL.into_iter().rev() {
            let cell = match mark.cell() {
                ' ' => "(space)".to_owned(),
                cell => cell.to_string(),
            };
            let roles = r2s_tui::theme::Role::marked(mark.cell()).map(|role| (0..cell.len(), role));
            let cell = match paints {
                Some(depth) => r2s_tui::theme::ansi(&cell, &Vec::from_iter(roles), depth),
                None => cell,
            };
            out.push_str(&format!("\n{cell}  {}", mark.reads_as()));
        }
    }
    out
}

/// A command whose argument is plain text: `?e` and `w` read theirs as the
/// line does, so they never reach here.
fn plain(session: &mut Session, verb: &str, argument: &str) -> Result<String, String> {
    if verb.is_empty() {
        return Ok(String::new());
    }
    if verb == "?" {
        return Ok(help());
    }
    if let Some(prefix) = verb.strip_suffix('?') {
        // A letter more than one verb starts with is its group's help, as radare2's `a?` and `s?` are.
        if prefix.len() == 1
            && let Some(group) = group_help(prefix)
        {
            return Ok(group);
        }
        if let Some(named) = find(prefix) {
            return Ok(usage(named, session.paints()));
        }
    }
    match find(verb).and_then(|verb| verb.run) {
        Some(run) => run(session, argument),
        None => Err(unknown(verb)),
    }
}

/// `x?`: every verb whose name starts with `prefix`, in table order; none for fewer than two.
fn group_help(prefix: &str) -> Option<String> {
    let group = (VERBS.iter())
        .filter(|verb| verb.name().starts_with(prefix))
        .collect::<Vec<_>>();
    if group.len() < 2 {
        return None;
    }
    let width = group.iter().map(|verb| verb.usage().len()).max()?;
    let mut out = format!("Usage: {prefix}[...]  the {prefix} commands");
    for verb in group {
        out.push_str(&format!("\n| {:width$}  {}", verb.usage(), verb.summary));
    }
    Some(out)
}

/// An unknown verb's error, naming the nearest verb at most two edits away that keeps one of its
/// characters; a tie goes to the table's order.
fn unknown(verb: &str) -> String {
    let nearest = (VERBS.iter().filter(|known| known.run.is_some()))
        .flat_map(|known| known.names.iter())
        .map(|name| (edits(verb, name), *name))
        .filter(|(distance, _)| *distance <= 2 && *distance < verb.chars().count())
        .min_by_key(|(distance, _)| *distance);
    match nearest {
        Some((_, name)) => format!("unknown command '{verb}'; did you mean {name}"),
        None => format!("unknown command '{verb}'"),
    }
}

/// Levenshtein distance over characters, one row at a time: `O(|a| x |b|)`.
fn edits(a: &str, b: &str) -> usize {
    let b = b.chars().collect::<Vec<_>>();
    let mut row = (0..=b.len()).collect::<Vec<_>>();
    for (i, x) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let replaced = diagonal + usize::from(x != *y);
            diagonal = row[j + 1];
            row[j + 1] = replaced.min(row[j] + 1).min(row[j + 1] + 1);
        }
    }
    row[b.len()]
}

/// `/as`: every instruction that enters the kernel, and the call it makes,
/// one per line as radare2 writes them: `0x00401016 write`. A number the
/// kernel's table does not name is written as the number, and one the body
/// does not prove as `?`, rather than as a guess.
fn syscalls(session: &mut Session) -> Result<String, String> {
    Ok(session
        .program
        .syscalls()
        .map_err(spelled)?
        .into_iter()
        .map(|call| {
            let what = match (call.name, call.number) {
                (Some(name), _) => name,
                (None, Some(number)) => number.to_string(),
                (None, None) => "?".to_owned(),
            };
            format!("{:#010x} {what}", call.address)
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

/// An address as radare2 reads one: hex, decimal, or a name `f` lists.
pub(crate) fn parse_number(session: &mut Session, text: &str) -> Result<u64, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(session.addr);
    }
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).map_err(|_| format!("bad address '{}'", text));
    }
    if let Ok(number) = text.parse::<u64>() {
        return Ok(number);
    }
    session
        .program
        .address_spelled(text)
        .map_err(spelled)?
        .ok_or_else(|| format!("unknown address or flag '{}'", text))
}

pub(crate) fn parse_count(argument: &str, default: usize) -> Result<usize, String> {
    if argument.is_empty() {
        return Ok(default);
    }
    argument
        .parse::<usize>()
        .map_err(|_| format!("bad count '{}'", argument))
}

fn seek(session: &mut Session, argument: &str) -> Result<String, String> {
    if argument.is_empty() {
        return Ok(format!("{:#x}", session.addr));
    }
    let to = parse_number(session, argument)?;
    session.seek(to);
    Ok(String::new())
}

/// `s-` and `s+`: undo or redo a seek; with `n`, seek `n` bytes back or forward, which radare2
/// pushes on its history (cmd_seek.inc.c:878-941).
fn stepped(session: &mut Session, argument: &str, forward: bool) -> Result<String, String> {
    if argument.is_empty() {
        if let Some(to) = session.seeks.step(session.addr, forward) {
            session.addr = to;
        }
        return Ok(String::new());
    }
    let delta = parse_number(session, argument)?;
    let to = match forward {
        true => session.addr.wrapping_add(delta),
        false => session.addr.wrapping_sub(delta),
    };
    session.seek(to);
    Ok(String::new())
}

/// `aa` and `aaa`: one survey of the program.
fn analyse(session: &mut Session, _: &str) -> Result<String, String> {
    (session.program.analyse_program())
        .map(|()| String::new())
        .map_err(spelled)
}

/// A container format as radare2's `i` spells it: `elf64`, `mach064`, `pe`.
pub(crate) fn format_name(format: r2image::Format, bits: u32) -> String {
    let (name, wide) = match format {
        r2image::Format::Elf => ("elf", "elf64"),
        r2image::Format::MachO => ("mach0", "mach064"),
        r2image::Format::Pe => ("pe", "pe64"),
        r2image::Format::Coff => ("coff", "coff"),
        r2image::Format::Wasm => ("wasm", "wasm"),
        r2image::Format::Xcoff => ("xcoff", "xcoff64"),
        r2image::Format::Other => ("any", "any"),
    };
    (if bits == 64 { wide } else { name }).to_owned()
}

/// What `i` and `ij` say the binary is: one reading of the container. A posture key the
/// format does not state is `None`, and neither verb prints it.
fn stated_info(session: &Session) -> r2engine::InfoJson {
    let image = session.image();
    let arch = image.arch();
    let container = image.container();
    let posture = &container.posture;
    let elf = container.format == r2image::Format::Elf;
    r2engine::InfoJson {
        core: r2engine::InfoCoreJson {
            file: session.path.clone(),
            format: format_name(image.format(), arch.bits),
        },
        bin: r2engine::InfoBinJson {
            arch: arch.name.clone(),
            baddr: image.base_address(),
            bits: arch.bits,
            dbg_file: (session.debug.used.as_ref()).map(|(path, _)| path.display().to_string()),
            endian: match arch.endian {
                r2image::Endian::Little => "little",
                r2image::Endian::Big => "big",
            },
            intrp: posture.interpreter.clone().filter(|path| !path.is_empty()),
            lang: container.languages.program.spelled().to_owned(),
            nx: posture.nx,
            pic: elf.then_some(posture.load == r2image::LoadBase::Slid),
            relro: posture.relro.map(|relro| relro.spelled()),
            statically_linked: posture.statically_linked,
        },
    }
}

fn info(session: &Session) -> Result<String, String> {
    let r2engine::InfoJson { core, bin } = stated_info(session);
    let mut out = String::new();
    let mut row = |key: &str, value: String| out.push_str(&format!("{key:<9}{value}\n"));
    row("file", core.file);
    row("format", core.format);
    row("arch", bin.arch);
    row("bits", bin.bits.to_string());
    row("endian", bin.endian.to_owned());
    row("baddr", format!("{:#010x}", bin.baddr));
    row("lang", bin.lang);
    let posture = [
        ("intrp", bin.intrp),
        ("nx", bin.nx.map(|nx| nx.to_string())),
        ("pic", bin.pic.map(|pic| pic.to_string())),
        ("relro", bin.relro.map(str::to_owned)),
        ("static", bin.statically_linked.map(|stat| stat.to_string())),
    ];
    for (key, value) in posture {
        if let Some(value) = value {
            row(key, value);
        }
    }
    // The debug file and what proves it, then each one refused (D940).
    if let Some((path, taken)) = &session.debug.used {
        row(
            "dbg_file",
            format!("{} ({})", path.display(), taken.proof.spelled()),
        );
    }
    for (file, why) in &session.debug.refused {
        out.push_str(&format!("debug file refused: {file}: {why}\n"));
    }
    let image = session.image();
    // A section that does not read, so the DWARF states no type (D941).
    for (section, why) in image.debug_refused() {
        out.push_str(&format!("debug section refused: {section}: {why}\n"));
    }
    // A `.gnu_debugdata` section refused whole: no symbol of it is listed (D572).
    if let Some(refused) = image.minidebug_refusal() {
        out.push_str(&format!("minidebug refused: {refused}\n"));
    }
    // A section table refused whole: the image states segments and the dynamic table (D577).
    if let Some(refused) = image.sections_refused() {
        out.push_str(&format!("sections refused: {refused}\n"));
    }
    let main = (image.entry_points().iter()).find(|entry| entry.kind == r2image::EntryKind::Main);
    match (main, image.unbacked_entry()) {
        (Some(entry), _) => out.push_str(&format!("entry    {:#010x}", entry.vaddr)),
        (None, Some(entry)) => out.push_str(&format!("entry    {:#010x} (no code)", entry.vaddr)),
        (None, None) => out.push_str("entry    none"),
    }
    Ok(out)
}

/// `idl`: the file `.gnu_debuglink` names, as radare2 prints it; then the debug file read and what
/// proves it, and each file refused.
fn debug_link(session: &Session) -> String {
    let debug = &session.debug;
    let used = (debug.used.iter())
        .map(|(path, taken)| format!("used {} ({})", path.display(), taken.proof.spelled()));
    let refused = (debug.refused.iter()).map(|(file, why)| format!("refused {file}: {why}"));
    let lines = (debug.link.iter())
        .map(|link| link.name.clone())
        .chain(used)
        .chain(refused);
    lines.collect::<Vec<_>>().join("\n")
}

/// `ij`: `i`'s facts under radare2's keys.
fn info_json(session: &Session) -> Result<String, String> {
    serde_json::to_string(&stated_info(session)).map_err(|error| error.to_string())
}

/// `il`: the libraries the program needs, one per line, in the order it states them.
fn libraries(session: &Session) -> Result<String, String> {
    Ok(session.image().container().libraries.join("\n"))
}

/// `ie` and `iee`: where the loader starts the program, or what it runs
/// before and after it, as radare2 lays them out.
///
/// radare2 splits them: `ie` is the program's entry, `iee` the functions an
/// initialiser or terminator array names. `phaddr` and `vhaddr` are where the
/// container states each: the header field, or the array slot.
fn entries(session: &Session, initialisers: bool) -> Result<String, String> {
    let mut out = String::from("paddr      vaddr      phaddr     vhaddr     type\n");
    out.push_str(&"-".repeat(48));
    let spelled = |value: Option<u64>| {
        value.map_or_else(|| "----------".to_owned(), |value| format!("{value:#010x}"))
    };
    // The header's entry is listed where no code backs it too, as the header states it (D577).
    let image = session.image();
    for entry in image.entry_points().iter().chain(image.unbacked_entry()) {
        let kind = match entry.kind {
            r2image::EntryKind::Main if !initialisers => "program",
            r2image::EntryKind::Init if initialisers => "init",
            r2image::EntryKind::Fini if initialisers => "fini",
            r2image::EntryKind::Preinit if initialisers => "preinit",
            _ => continue,
        };
        out.push_str(&format!(
            "\n{} {:#010x} {} {} {kind}",
            spelled(file_offset_of(session, entry.vaddr)),
            entry.vaddr,
            spelled(
                entry
                    .stated_at
                    .map(|at| session.image().file_base() + at.offset)
            ),
            spelled(entry.stated_at.and_then(|at| at.vaddr)),
        ));
    }
    Ok(out)
}

/// Every function the program has, with how far each answer can be trusted.
///
/// The list was the symbol table, so a stripped binary had none -- while its
/// entry point, its initialiser array and a linkage stub per import were
/// already parsed and only the program entry was read. Discovery starts from
/// all of them and closes over what the bodies call.
pub(crate) fn discovered(session: &mut Session) -> Result<Table, String> {
    // radare2's layout, with no header: `addr nbbs size name`, so the two
    // diff line for line. How sure discovery is moved to `aflj`.
    let mut table = Table::default();
    let demangle = session.demangle;
    for row in listed_functions(session, demangle)? {
        table.row(
            Some(row.address),
            format!(
                "{:#010x} {:>4} {:>6} {}",
                row.address, row.blocks, row.size, row.name
            ),
        );
    }
    Ok(table)
}

/// `aflj`: the same rows as JSON objects, with radare2's keys and the reason
/// discovery believes each one.
fn discovered_json(session: &mut Session) -> Result<String, String> {
    // JSON keeps the flag spelling (`asm.demangle` shows names; it does not rename them).
    let rows = listed_functions(session, false)?
        .into_iter()
        .map(|row| {
            serde_json::json!({
                "addr": row.address,
                "name": row.name,
                "size": row.size,
                "nbbs": row.blocks,
                "confidence": row.confidence,
            })
        })
        .collect::<Vec<_>>();
    serde_json::to_string(&rows).map_err(|error| error.to_string())
}

/// One row of `afl`.
struct ListedFunction {
    address: u64,
    blocks: usize,
    size: u64,
    name: String,
    confidence: String,
}

/// Every function discovery found, with the blocks and span its walk traced, named as `demangle` shows.
fn listed_functions(session: &mut Session, demangle: bool) -> Result<Vec<ListedFunction>, String> {
    let found = session.program.functions().map_err(spelled)?;
    let extents = session.program.function_extents().map_err(spelled)?;
    let names = session.program.names();
    Ok(found
        .iter()
        .map(|one| {
            let extent = extents.get(&one.address);
            ListedFunction {
                address: one.address,
                blocks: extent.map_or(0, |extent| extent.blocks),
                size: extent.map_or(0, |extent| extent.bytes),
                // Shown as a listing shows it, which is how radare2 writes it.
                name: names.function(one.address, demangle),
                confidence: one.confidence.to_string(),
            }
        })
        .collect())
}

/// Write text at the cursor, as `w` read it. radare2 writes nothing, and says
/// nothing, when the text is empty (cmd_write.inc.c:1673-1678).
fn write_text(session: &mut Session, bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Ok(String::new());
    }
    patch(session, bytes)
}

/// Write bytes spelled in hex at the cursor.
fn write_hex(session: &mut Session, argument: &str) -> Result<String, String> {
    let bytes = hex_bytes(&argument.replace(' ', ""))?;
    patch(session, &bytes)
}

/// Bytes spelled two hex digits each.
fn hex_bytes(digits: &str) -> Result<Vec<u8>, String> {
    if !digits.len().is_multiple_of(2) {
        return Err("a byte is two hex digits".to_owned());
    }
    digits
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).map_err(|_| "not hex".to_owned())?;
            u8::from_str_radix(text, 16).map_err(|_| format!("'{text}' is not hex"))
        })
        .collect()
}

/// Put bytes in the patch layer at the cursor.
///
/// Nothing reaches the file. The analysis of a patched program is the analysis
/// of the program as patched, because the engine keys a prepared function by
/// the bytes it captured and patched bytes are a different key.
fn patch(session: &mut Session, bytes: &[u8]) -> Result<String, String> {
    let addr = session.addr;
    session
        .image_mut()
        .write(addr, bytes)
        .map_err(|error| error.to_string())?;
    Ok(format!("{} bytes at {addr:#x}", bytes.len()))
}

/// Every byte written over the file's own.
fn patches(session: &Session) -> Result<String, String> {
    let mut out = String::from("vaddr      byte\n");
    out.push_str(&"-".repeat(16));
    let mut count = 0usize;
    for (vaddr, byte) in session.image().patches() {
        count += 1;
        out.push_str(&format!("\n{vaddr:#010x} {byte:02x}"));
    }
    out.push_str(&format!("\n\n{count} patched bytes"));
    Ok(out)
}

/// Drop every patch, so the image reads as the file does.
fn revert(session: &mut Session) -> Result<String, String> {
    let count = session.image().patches().count();
    session.image_mut().revert();
    Ok(format!("{count} patched bytes reverted"))
}

/// Where each address is named from, how, and on what evidence.
fn cross_references(session: &mut Session, argument: &str) -> Result<String, String> {
    if !argument.trim().is_empty() {
        return Err("ax takes no argument; use axt <address>".to_owned());
    }
    let index = session.program.references().map_err(spelled)?.value;
    let mut out = String::from("from       to         role     size support\n");
    out.push_str(&"-".repeat(46));
    for fact in index.facts() {
        let size = match fact.role {
            Role::Read { width } | Role::Write { width } => width.to_string(),
            Role::Call | Role::Jump | Role::Value => "-".to_owned(),
        };
        out.push_str(&format!(
            "\n{:#010x} {:#010x} {} {size:>4} {}",
            fact.from,
            fact.to,
            role(fact.role),
            crate::listing::rung(fact.support)
        ));
    }
    out.push_str(&format!("\n\n{} references", index.len()));
    for (entry, why) in &index.coverage.unread {
        let why = match why {
            r2engine::query::Unread::Refused(refusal) => refusal.to_string(),
            r2engine::query::Unread::NoSsa(why) => format!("its SSA did not build: {why}"),
        };
        out.push_str(&format!("\n; {entry:#x} unread: {why}"));
    }
    out.push_str(&coverage(&index.coverage));
    Ok(out)
}

/// A role as radare2 spells a reference's type and permissions.
fn role(role: Role) -> &'static str {
    match role {
        Role::Call => "CALL:--x",
        Role::Jump => "JUMP:--x",
        Role::Read { .. } => "DATA:r--",
        Role::Write { .. } => "DATA:-w-",
        Role::Value => "DATA:---",
    }
}

/// Every place one address is named from, one line per function holding it, as radare2 lays `axt` out.
fn references_to(session: &mut Session, argument: &str) -> Result<String, String> {
    let wanted = parse_number(session, argument)?;
    Ok(references_table(session, wanted)?.spelled())
}

/// Every reference to `wanted`, a row per referring function, each about the
/// address the reference is made from.
pub(crate) fn references_table(session: &mut Session, wanted: u64) -> Result<Table, String> {
    let answer = session.program.references_to(wanted).map_err(spelled)?;
    let names = session.program.names();
    let mut table = Table::default();
    let count = answer.referring.len();
    for referring in &answer.referring {
        let fact = referring.fact;
        let text = match &referring.line {
            Some(line) => crate::listing::spelled(line, &names, session.demangle),
            // A word in data, which the loader fills with the address: spelled as radare2 spells a pointer-sized datum.
            None => format!("{} {wanted:#010x}", datum(session)),
        };
        // A source in no function is radare2's `(nofunc)`.
        let owners = match referring.owners.is_empty() {
            true => vec!["(nofunc)".to_owned()],
            false => referring
                .owners
                .iter()
                .map(|owner| names.function(*owner, session.demangle))
                .collect(),
        };
        for owner in owners {
            table.row(
                Some(fact.from),
                format!("{owner} {:#x} [{}] {text}", fact.from, role(fact.role)),
            );
        }
    }
    // A blank line between the rows and the count, where there are rows.
    if !table.rows.is_empty() {
        table.foot.push('\n');
    }
    table
        .foot
        .push_str(&format!("\n{count} references to {wanted:#x}"));
    if count == 0 {
        table.foot.push_str(&format!(
            "\n; none within the functions read, which is not proof {wanted:#x} is unreferenced"
        ));
    }
    table.foot.push_str(&coverage(&answer.index.coverage));
    Ok(table)
}

/// A listing as a command prints it: header lines, then a row per thing
/// listed with the address the row is about, where it is about one, then
/// whatever follows the rows. The visual mode lists the same rows and seeks
/// to their addresses, so it reads no address back out of the text.
#[derive(Debug, Default)]
pub(crate) struct Table {
    head: Vec<String>,
    pub(crate) rows: Vec<(Option<u64>, String)>,
    foot: String,
}

impl Table {
    fn headed(head: impl IntoIterator<Item = String>) -> Self {
        Self {
            head: head.into_iter().collect(),
            ..Self::default()
        }
    }

    fn row(&mut self, address: Option<u64>, text: String) {
        self.rows.push((address, text));
    }

    /// The text the command prints.
    pub(crate) fn spelled(&self) -> String {
        let mut lines = self.head.iter().map(String::as_str).collect::<Vec<_>>();
        lines.extend(self.rows.iter().map(|(_, text)| text.as_str()));
        let mut out = lines.join("\n");
        out.push_str(&self.foot);
        out
    }
}

/// How radare2 spells a pointer-sized datum: `.qword` or `.dword` by the program's width.
fn datum(session: &Session) -> &'static str {
    match session.image().arch().bits {
        64 => ".qword",
        _ => ".dword",
    }
}

/// What a reference index was read over, as a trailing comment.
fn coverage(coverage: &r2engine::query::Coverage) -> String {
    let read = coverage.read.len();
    if coverage.is_closed() {
        return format!("\n; covers {read} functions, every body walked to its end");
    }
    // An unwalked body states no count; its own clause below says it is unread.
    let indirect = coverage.indirect_count().unwrap_or(0);
    let other = coverage.unreadable_count();
    let gaps = [
        (
            indirect,
            "unresolved indirect transfer",
            "unresolved indirect transfers",
        ),
        (
            other,
            "unreadable transfer target",
            "unreadable transfer targets",
        ),
        (coverage.unread.len(), "body unread", "bodies unread"),
    ];
    let gaps = gaps
        .iter()
        .filter(|(count, ..)| *count > 0)
        .map(|&(count, one, many)| format!("{count} {}", if count == 1 { one } else { many }))
        .collect::<Vec<_>>()
        .join(", ");
    format!("\n; covers {read} functions; {gaps}; absence is not proof")
}

/// Every string the data sections hold.
/// `iz`: every string the program's own data holds, as radare2 lays them out.
///
/// The strings the name table holds, which it reads only out of sections the
/// container states hold the program's data, and only where the loader
/// leaves the bytes alone. Spelled with escapes, one per line.
pub(crate) fn strings(session: &Session) -> Result<Table, String> {
    Ok(string_table(&stated_strings(session)?))
}

/// `izj`: `iz`'s strings under radare2's keys.
fn strings_json(session: &Session) -> Result<String, String> {
    serde_json::to_string(&stated_strings(session)?).map_err(|error| error.to_string())
}

/// The strings `iz` and `izj` list, in address order, each with where it sits.
fn stated_strings(session: &Session) -> Result<Vec<r2engine::StringJson>, String> {
    // The strings are read out of the image, so a patched image has other ones.
    session.program.loaded().map_err(spelled)?;
    let names = session.program.names();
    let found = (names.iter())
        .filter(|(_, name)| name.namespace == r2engine::names::Namespace::String)
        .enumerate()
        .map(|(ordinal, (vaddr, name))| {
            let text = name.text.to_string();
            r2engine::StringJson {
                vaddr,
                paddr: file_offset_of(session, vaddr),
                ordinal,
                size: text.len() + 1,
                length: text.chars().count(),
                section: section_of(session, vaddr, false),
                kind: text_type(&text),
                string: text,
            }
        });
    Ok(found.collect())
}

/// `izz`: every run of text in every section's bytes, whatever the section holds.
///
/// A list of candidates, not of strings the program has: the interpreter's
/// path, the loader's names and a run of the unwind tables all read as text.
/// It spells radare2's `izz`, whose runs are at least four characters long.
fn every_string(session: &Session) -> Result<String, String> {
    const RADARE2_IZZ_MINIMUM: usize = 4;
    let image = session.image();
    let mut found = Vec::new();
    for section in image
        .sections()
        .iter()
        .filter(|section| section.file_size > 0)
    {
        let Some(bytes) = image.file_bytes(section.file_offset, section.file_size) else {
            continue;
        };
        let mut at = 0usize;
        while let Some(end) = bytes[at..].iter().position(|byte| *byte == 0) {
            if let Some((offset, text)) = r2engine::names::first_text_in(&bytes[at..at + end])
                && text.chars().count() >= RADARE2_IZZ_MINIMUM
            {
                let place = (at + offset) as u64;
                let vaddr = match section.loaded {
                    true => section.vaddr + place,
                    false => 0,
                };
                found.push((section.file_offset + place, vaddr, text.to_owned()));
            }
            at += end + 1;
        }
    }
    let mut out = String::from("nth paddr      vaddr      len size section         type  string\n");
    out.push_str(&"-".repeat(66));
    for (nth, (paddr, vaddr, text)) in found.iter().enumerate() {
        out.push_str(&format!(
            "\n{nth:<3} {:#010x} {vaddr:#010x} {:<3} {:<4} {:<15} {:<5} {}",
            image.file_base() + paddr,
            text.chars().count(),
            text.len() + 1,
            section_of(session, *paddr, true),
            text_type(text),
            r2engine::names::escaped(text)
        ));
    }
    Ok(out)
}

/// The rows of a string listing, as radare2's `iz` lays them out.
fn string_table(found: &[r2engine::StringJson]) -> Table {
    let mut table = Table::headed([
        "nth paddr      vaddr      len size section type  string".to_owned(),
        "-".repeat(55),
    ]);
    for one in found {
        let paddr = one.paddr.map_or_else(
            || "----------".to_owned(),
            |offset| format!("{offset:#010x}"),
        );
        table.row(
            Some(one.vaddr),
            format!(
                "{:<3} {paddr} {:#010x} {:<3} {:<4} {} {:<5} {}",
                one.ordinal,
                one.vaddr,
                one.length,
                one.size,
                one.section,
                one.kind,
                r2engine::names::escaped(&one.string)
            ),
        );
    }
    table
}

/// The name of the section holding an address, or a file offset where `file` is set.
fn section_of(session: &Session, at: u64, file: bool) -> String {
    let holds = |section: &&r2image::Section| match file {
        true => at >= section.file_offset && at - section.file_offset < section.file_size,
        false => section.loaded && at >= section.vaddr && at - section.vaddr < section.vsize,
    };
    session
        .image()
        .sections()
        .iter()
        .find(holds)
        .map_or_else(String::new, |section| section.name.clone())
}

/// What radare2 calls a string's encoding: `ascii`, or `utf8` where it is not.
fn text_type(text: &str) -> &'static str {
    match text.is_ascii() {
        true => "ascii",
        false => "utf8",
    }
}

/// Every address this binary has a name for, spelled as radare2 spells it.
fn flags(session: &Session) -> Result<String, String> {
    // The linkage stubs are named once there is a decoder to read them with,
    // so asking for the machine first is what makes the listing complete.
    session.program.loaded().map_err(spelled)?;
    let mut out = String::from("vaddr       size name\n");
    out.push_str(&"-".repeat(46));
    for (vaddr, name) in session.program.names().iter() {
        out.push_str(&format!(
            "\n{:#010x} {:>6} {}",
            vaddr,
            name.size,
            name.spelled()
        ));
    }
    out.push_str(&format!("\n\n{} flags", session.program.names().len()));
    Ok(out)
}

/// `iS`: every section the container states, with its own permissions, flags and type, as radare2 lays them out.
///
/// radare2 numbers ELF sections by their header index and Mach-O ones from
/// zero; a Mach-O section is named with its segment, which is half its
/// identity. An unloaded section permits nothing, whatever its address says.
pub(crate) fn sections(session: &Session) -> Table {
    let mut table = Table::headed([
        "nth paddr        size vaddr       vsize perm flags type        name".to_owned(),
        "-".repeat(67),
    ]);
    for section in session.image().sections() {
        let permissions = section.permissions;
        let (nth, flags, kind, name) = match section.stated {
            r2image::SectionStatement::Elf { sh_type, sh_flags } => (
                section.index,
                sh_flags,
                elf_section_type(sh_type),
                section.name.clone(),
            ),
            r2image::SectionStatement::MachO { flags } => (
                section.index.saturating_sub(1),
                u64::from(flags & !0xff),
                macho_section_type(flags & 0xff),
                match &section.segment {
                    Some(segment) => format!("{segment}.{}", section.name),
                    None => section.name.clone(),
                },
            ),
            r2image::SectionStatement::Coff { characteristics } => (
                section.index,
                u64::from(characteristics),
                String::new(),
                section.name.clone(),
            ),
            r2image::SectionStatement::Unstated => {
                (section.index, 0, String::new(), section.name.clone())
            }
        };
        // A section the loader does not map is at no address to seek to.
        table.row(
            section.loaded.then_some(section.vaddr),
            format!(
                "{nth:<3} {:#010x} {:>6} {:#010x} {:>6} -{}{}{} {:<5} {kind:<11} {name}",
                session.image().file_base() + section.file_offset,
                format!("{:#x}", section.file_size),
                section.vaddr,
                format!("{:#x}", section.vsize),
                if permissions.read { 'r' } else { '-' },
                if permissions.write { 'w' } else { '-' },
                if permissions.execute { 'x' } else { '-' },
                format!("{flags:#x}"),
            ),
        );
    }
    table
}

/// An ELF section type, as radare2 spells it.
fn elf_section_type(sh_type: u32) -> String {
    match sh_type {
        0 => "NULL",
        1 => "PROGBITS",
        2 => "SYMTAB",
        3 => "STRTAB",
        4 => "RELA",
        5 => "HASH",
        6 => "DYNAMIC",
        7 => "NOTE",
        8 => "NOBITS",
        9 => "REL",
        10 => "SHLIB",
        11 => "DYNSYM",
        14 => "INIT_ARRAY",
        15 => "FINI_ARRAY",
        16 => "PREINIT_ARRAY",
        17 => "GROUP",
        18 => "SYMTAB_SHNDX",
        19 => "RELR",
        0x6fff_fff5 => "GNU_ATTRIBUTES",
        0x6fff_fff6 => "GNU_HASH",
        0x6fff_fff7 => "GNU_LIBLIST",
        0x6fff_fffd => "GNU_VERDEF",
        0x6fff_fffe => "GNU_VERNEED",
        0x6fff_ffff => "GNU_VERSYM",
        other => return format!("{other:#x}"),
    }
    .to_owned()
}

/// A Mach-O section type, as radare2 spells it.
fn macho_section_type(kind: u32) -> String {
    const NAMES: [&str; 23] = [
        "REGULAR",
        "ZEROFILL",
        "CSTRINGS",
        "4BYTE_LITERALS",
        "8BYTE_LITERALS",
        "LITERAL_POINTERS",
        "NONLAZY_POINTERS",
        "LAZY_POINTERS",
        "SYMBOL_STUBS",
        "MOD_INIT_FUNC_POINTERS",
        "MOD_TERM_FUNC_POINTERS",
        "COALESCED",
        "GB_ZEROFILL",
        "INTERPOSING",
        "16BYTE_LITERALS",
        "DTRACE_DOF",
        "LAZY_DYLIB_SYMBOL_POINTERS",
        "THREAD_LOCAL_REGULAR",
        "THREAD_LOCAL_ZEROFILL",
        "THREAD_LOCAL_VARIABLES",
        "THREAD_LOCAL_VARIABLE_POINTERS",
        "THREAD_LOCAL_INIT_FUNCTION_POINTERS",
        "INIT_FUNC_OFFSETS",
    ];
    NAMES
        .get(kind as usize)
        .map_or_else(|| format!("{kind:#x}"), |name| (*name).to_owned())
}

/// `is`: every symbol the container states, then every import, as radare2 lays them out.
///
/// Each with the binding and type its table states and its index there. An
/// import is listed at the stub that stands for it, where one does, which
/// is the address a call to it names; the dynamic table states the imports
/// where there is one, since the static table repeats them under versioned
/// names.
pub(crate) fn symbols(session: &Session) -> Result<Table, String> {
    // The stubs are read out of the code, so there must be a decoder first.
    session.program.loaded().map_err(spelled)?;
    let mut table = Table::headed([
        "nth paddr      vaddr      bind   type   size lib name".to_owned(),
        "-".repeat(60),
    ]);
    let spelled = |value: Option<u64>| {
        value.map_or_else(|| "----------".to_owned(), |value| format!("{value:#010x}"))
    };
    let mut stated: Vec<&r2image::Symbol> = session
        .image()
        .symbols()
        .iter()
        .filter(|symbol| !symbol.import)
        .collect();
    // Numbered as the static table numbers them, where it states them; a MiniDebugInfo symbol by
    // the inner `.symtab`'s number, as radare2 numbers it.
    let nth = |symbol: &r2image::Symbol| {
        let origin = &symbol.origin;
        let other = origin.dynamic.or(origin.directory).or(origin.minidebug);
        origin
            .table
            .map_or((true, other), |index| (false, Some(index)))
    };
    stated.sort_by_key(|symbol| nth(symbol));
    for symbol in stated {
        let mapped = symbol.defined.then_some(symbol.vaddr);
        table.row(
            mapped,
            format!(
                "{:<3} {} {} {:<6} {:<6} {:<4} {} {}",
                nth(symbol).1.unwrap_or_default(),
                spelled(mapped.and_then(|vaddr| file_offset_of(session, vaddr))),
                spelled(Some(symbol.vaddr)),
                binding(symbol.binding),
                symbol_type(symbol),
                symbol.size,
                pe_library(symbol),
                symbol.name
            ),
        );
    }
    import_rows(session, &mut table);
    Ok(table)
}

/// `is`'s import rows, after the symbols.
fn import_rows(session: &Session, table: &mut Table) {
    let spelled = |value: Option<u64>| {
        value.map_or_else(|| "----------".to_owned(), |value| format!("{value:#010x}"))
    };
    let dynamic = session
        .image()
        .symbols()
        .iter()
        .any(|symbol| symbol.import && symbol.origin.dynamic.is_some());
    let index = |symbol: &r2image::Symbol| match (symbol.origin.directory, dynamic) {
        (Some(nth), _) => Some(nth),
        (None, true) => symbol.origin.dynamic,
        (None, false) => symbol.origin.table,
    };
    let mut imports: Vec<&r2image::Symbol> = session
        .image()
        .symbols()
        .iter()
        .filter(|symbol| symbol.import && index(symbol).is_some())
        .collect();
    // A PE import is listed in its directory's order, which is its slot's.
    imports.sort_by_key(|symbol| (symbol.origin.directory.map(|_| symbol.vaddr), index(symbol)));
    let linkage = session.program.imports();
    // The first stub naming each import, as the stubs are ordered.
    let mut stubs = std::collections::BTreeMap::new();
    for (at, stub) in &linkage.stubs {
        stubs.entry(&*stub.symbol).or_insert((at, stub));
    }
    for symbol in imports {
        let stub = stubs.get(&*symbol.name).copied();
        // A PE import is its slot, which a call reads; no stub stands for it.
        let at = match symbol.origin.directory {
            Some(_) => Some(symbol.vaddr),
            None => stub.map(|(at, _)| *at),
        };
        table.row(
            at,
            format!(
                "{:<3} {} {} {:<6} {:<6} {:<4} {} imp.{}",
                index(symbol).unwrap_or_default(),
                spelled(at.and_then(|at| file_offset_of(session, at))),
                spelled(at),
                binding(symbol.binding),
                symbol_type(symbol),
                // An import's size is the stub's, which is what a call to it reaches.
                stub.map_or(symbol.size, |(_, stub)| stub.size),
                pe_library(symbol),
                symbol.name
            ),
        );
    }
}

/// The DLL a PE directory names beside a symbol; radare2 prints no Mach-O dylib there.
fn pe_library(symbol: &r2image::Symbol) -> &str {
    let named = symbol.origin.directory.and(symbol.library.as_deref());
    named.unwrap_or("   ")
}

/// A symbol's binding, as radare2 spells it.
fn binding(binding: r2image::Binding) -> String {
    match binding {
        r2image::Binding::Local => "LOCAL".to_owned(),
        r2image::Binding::Global => "GLOBAL".to_owned(),
        r2image::Binding::Weak => "WEAK".to_owned(),
        r2image::Binding::Unique => "UNIQUE".to_owned(),
        r2image::Binding::Other(other) => format!("{other}"),
        r2image::Binding::Unstated => "NONE".to_owned(),
    }
}

/// A symbol's type, as radare2 spells it: every PE directory entry a function, though the
/// directory states no type.
fn symbol_type(symbol: &r2image::Symbol) -> &'static str {
    if symbol.origin.directory.is_some() {
        return "FUNC";
    }
    match symbol.kind {
        r2image::SymbolKind::Function => "FUNC",
        r2image::SymbolKind::Data => "OBJ",
        r2image::SymbolKind::Section => "SECT",
        r2image::SymbolKind::File => "FILE",
        r2image::SymbolKind::Tls => "TLS",
        r2image::SymbolKind::Other | r2image::SymbolKind::Mapping(_) => "NOTYPE",
    }
}

fn hexdump(session: &Session, argument: &str) -> Result<String, String> {
    let count = parse_count(argument, 64)?;
    let addr = session.addr;
    let bytes = session
        .image()
        .read_upto(addr, count)
        .ok_or_else(|| format!("nothing mapped at {:#x}", addr))?;

    // The header counts columns from the address's own low byte, two hex
    // digits wide, and the legend starts at its low nibble rather than at zero.
    // It is padded to the widest row's address, as radare2 pads it past ten digits.
    let low = addr as u8;
    let last = addr + (bytes.len().saturating_sub(1) / 16 * 16) as u64;
    let width = format!("{last:#010x}").len();
    let mut out = format!("- offset -{}", " ".repeat(width - 8));
    for column in 0..8u8 {
        out.push_str(&format!(
            "{:2X}{:2X} ",
            low.wrapping_add(column * 2),
            low.wrapping_add(column * 2 + 1)
        ));
    }
    out.push(' ');
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    for index in 0..16usize {
        out.push(DIGITS[(index + (addr as usize & 0xf)) % 16] as char);
    }

    for (row, chunk) in bytes.chunks(16).enumerate() {
        let row_addr = addr + (row * 16) as u64;
        out.push_str(&format!("\n{:#010x}  ", row_addr));
        for pair in 0..8 {
            match (chunk.get(pair * 2), chunk.get(pair * 2 + 1)) {
                (Some(high), Some(low)) => out.push_str(&format!("{:02x}{:02x} ", high, low)),
                (Some(high), None) => out.push_str(&format!("{:02x}   ", high)),
                _ => out.push_str("     "),
            }
        }
        out.push(' ');
        for byte in chunk {
            out.push(if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                '.'
            });
        }
    }
    Ok(out)
}

/// `ir`: every relocation record the loader applies, as radare2 lays them out.
///
/// `type` is radare2's: how many bits the record writes, `ADD_` where the
/// loader adds a stated addend and `SET_` where it sets the word outright;
/// `ntype` is the format's own number. A record naming no symbol is spelled
/// by its addend, which for a relative relocation is the address it writes.
pub(crate) fn relocations(session: &Session) -> Table {
    let mut table = Table::headed([
        "vaddr      paddr      type   ntype name".to_owned(),
        "-".repeat(40),
    ]);
    // In address order, as radare2 lists them; the container keeps the order they are applied in.
    let mut records: Vec<&r2image::Relocation> = session.image().relocations().iter().collect();
    records.sort_by_key(|relocation| (relocation.vaddr, relocation.record));
    for relocation in records {
        let paddr = file_offset_of(session, relocation.vaddr).map_or_else(
            || "----------".to_owned(),
            |offset| format!("{offset:#010x}"),
        );
        let additive = relocation.addend.is_some()
            && relocation.ntype != 0
            && !matches!(
                relocation.applies,
                r2image::Applies::Symbol | r2image::Applies::Resolver
            );
        let kind = format!(
            "{}_{}",
            if additive { "ADD" } else { "SET" },
            relocation.width * 8
        );
        let mut name = relocation
            .symbol
            .as_ref()
            .map(|symbol| symbol.name.to_string())
            .unwrap_or_default();
        // A field holding the target less its place is spelled as radare2 spells it: less the place, net of the addend.
        let from_place = relocation.encoding == r2image::Encoding::FromPlace;
        match relocation.addend {
            _ if from_place => {
                let less = relocation
                    .vaddr
                    .wrapping_sub(relocation.addend.unwrap_or(0) as u64);
                name.push_str(&format!(" - {less:#010x}"));
            }
            Some(addend) if addend < 0 => name.push_str(&format!(" - {:#010x}", -addend)),
            Some(addend) if addend > 0 && !name.is_empty() => {
                name.push_str(&format!(" + {addend:#010x}"));
            }
            Some(addend) if addend > 0 => name.push_str(&format!(" {addend:#010x}")),
            _ => {}
        }
        table.row(
            Some(relocation.vaddr),
            format!(
                "{:#010x} {paddr} {kind:<6} {:<5} {name}",
                relocation.vaddr, relocation.ntype
            ),
        );
    }
    table
}

/// The lift tier: the operations Sleigh produced, before any analysis.
fn low_tier(session: &mut Session, argument: &str) -> Result<String, String> {
    let address = parse_number(session, argument)?;
    let entry = session.containing(address)?;
    session.program.lifted(entry).map_err(spelled)
}

/// `pdie <recording>`: the lift of a recorded function run by `r2il::eval` from the recording's
/// entry state, as JSON; `scripts/run_refuter.py` sets it beside the machine's run (ROADMAP D467).
fn replayed(session: &mut Session, argument: &str) -> Result<String, String> {
    let path = argument.trim();
    if path.is_empty() {
        return Err("pdie: name a recording".to_owned());
    }
    let request = recorded_request(path)?;
    let response = r2engine::query::replay::replay(&session.program, &request)
        .map_err(|refusal| refused_replay(&refusal))?;
    let hex = |value: u128| format!("{value:#x}");
    let stop = replay_stop(response.stop);
    let results = (response.results.iter())
        .map(|(name, value)| (name.clone(), serde_json::Value::String(hex(*value))))
        .collect::<serde_json::Map<_, _>>();
    let writes = (response.writes.iter())
        .map(|write| {
            let bytes = write
                .bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            serde_json::json!({"address": hex(write.address.into()), "bytes": bytes})
        })
        .collect::<Vec<_>>();
    let answer = serde_json::json!({
        "entry": hex(request.entry.into()),
        "stop": stop,
        "instructions": response.instructions,
        "results": results,
        "writes": writes,
    });
    serde_json::to_string(&answer).map_err(|error| error.to_string())
}

/// The typed request a `pdie` recording states: entry, bias, registers, memory cells, results.
fn recorded_request(path: &str) -> Result<r2engine::query::replay::ReplayRequest, String> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("pdie: {path}: {error}"))?;
    let recording: serde_json::Value =
        serde_json::from_str(&text).map_err(|error| format!("pdie: {path}: {error}"))?;
    let number = |value: &serde_json::Value, what: &str| -> Result<u128, String> {
        let text = value.as_str().ok_or(format!("pdie: {what} is no string"))?;
        let digits = text
            .strip_prefix("0x")
            .ok_or(format!("pdie: {what} is no 0x number"))?;
        u128::from_str_radix(digits, 16).map_err(|error| format!("pdie: {what}: {error}"))
    };
    let field = |name: &str| recording.get(name).ok_or(format!("pdie: no `{name}`"));
    let address = |value: &serde_json::Value, what: &str| {
        u64::try_from(number(value, what)?).map_err(|_| format!("pdie: {what} is past 64 bits"))
    };
    let mut request = r2engine::query::replay::ReplayRequest {
        entry: address(field("entry")?, "entry")?,
        bias: address(field("bias")?, "bias")?,
        ..r2engine::query::replay::ReplayRequest::default()
    };
    let object = |name: &str| {
        field(name)?
            .as_object()
            .ok_or(format!("pdie: `{name}` is no object"))
    };
    for (name, value) in object("registers")? {
        request.registers.insert(name.clone(), number(value, name)?);
    }
    for (at, bytes) in object("cells")? {
        let start = address(&serde_json::Value::String(at.clone()), at)?;
        let bytes = bytes
            .as_str()
            .ok_or(format!("pdie: cell {at} is no string"))?;
        let bytes = hex_bytes(bytes).map_err(|error| format!("pdie: cell {at}: {error}"))?;
        request.cells.extend((start..).zip(bytes));
    }
    let results = field("results")?
        .as_array()
        .ok_or("pdie: `results` is no list")?;
    request.results = (results.iter())
        .map(|name| {
            name.as_str()
                .map(str::to_owned)
                .ok_or("pdie: a result is no name".to_owned())
        })
        .collect::<Result<_, _>>()?;
    Ok(request)
}

/// Why `pdie` refused, as one line.
fn refused_replay(refusal: &r2engine::query::replay::ReplayRefusal) -> String {
    use r2engine::query::replay::ReplayRefusal;
    match refusal {
        ReplayRefusal::Unloaded(why) => format!("pdie: {why}"),
        ReplayRefusal::NoDecoder { entry } => format!("pdie: no decoder holds {entry:#x}"),
        ReplayRefusal::UnnamedRegister(name) => format!("pdie: the specification names no {name}"),
        ReplayRefusal::Unheld { register, value } => {
            format!("pdie: {register} cannot hold {value:#x}")
        }
        ReplayRefusal::Body(error) => format!("pdie: {error}"),
        ReplayRefusal::Unordered => {
            "pdie: the program states no byte order the evaluator reads".to_owned()
        }
    }
}

/// Why the replay ended, as the JSON `pdie` prints.
fn replay_stop(stop: r2engine::query::replay::ReplayStop) -> serde_json::Value {
    use r2engine::query::replay::ReplayStop;
    let hex = |value: u128| format!("{value:#x}");
    match stop {
        ReplayStop::Returned { to } => {
            serde_json::json!({"kind": "returned", "to": hex(to.into())})
        }
        ReplayStop::LeftBody { at, to } => {
            serde_json::json!({"kind": "left-body", "at": hex(at.into()), "to": hex(to.into())})
        }
        ReplayStop::Unrecorded { address } => {
            serde_json::json!({"kind": "unrecorded", "address": hex(address.into())})
        }
        ReplayStop::Unstated { at, offset } => {
            serde_json::json!({"kind": "unstated", "at": hex(at.into()), "register": hex(offset.into())})
        }
        ReplayStop::Unmodelled { at } => {
            serde_json::json!({"kind": "unmodelled", "at": hex(at.into())})
        }
        ReplayStop::Undefined { at } => {
            serde_json::json!({"kind": "undefined", "at": hex(at.into())})
        }
        ReplayStop::Exhausted => serde_json::json!({"kind": "exhausted"}),
    }
}

/// `pdd`: decompile the function at the cursor, with no radare2 anywhere.
fn decompile(session: &mut Session, argument: &str) -> Result<String, String> {
    let address = parse_number(session, argument)?;
    let addr = session.containing(address)?;
    let rendering = session.program.rendered(addr).map_err(spelled)?;
    let laid = match &rendering.response.output {
        r2engine::EngineRendering::Function(rendered) if session.railed() || session.pdd_addr => {
            let emission = rendered.emission();
            let breaks = rendered.break_points();
            let residuals = emission.residuals().len();
            let notes = crate::rails::notes(session, addr, &rendering.response, residuals);
            let stated = crate::rails::Stated {
                text: emission.definition(),
                indent: emission.indent(),
                roles: crate::listing::c_roles(emission.roles()),
                depths: emission.depths(),
                proof: emission.proof_line(),
                lowest: emission.lowest_addresses(),
                breaks: &breaks,
            };
            Some(crate::rails::laid(session, &stated, &notes))
        }
        r2engine::EngineRendering::Function(rendered) => {
            let roles = crate::listing::c_roles(rendered.emission().roles());
            Some((rendered.emission().definition().to_owned(), roles))
        }
        r2engine::EngineRendering::Listing { .. } => None,
    };
    let text = rendering.response.output.into_text();
    // Plain `pdd` is the definition's bytes; the layout is only where a key asks for it (D568).
    let mut out = match (laid, session.paints()) {
        (Some((text, roles)), Some(depth)) => r2s_tui::theme::ansi(&text, &roles, depth),
        (Some((laid, _)), None) if session.railed() || session.pdd_addr => laid,
        _ => text,
    };
    // A callee whose analysis panicked is a defect in the engine, not a fact
    // about the program, so it is printed with the rendering it degraded
    // rather than only in the ledger `pddo` prints.
    let panicked = rendering.unread.iter().filter(|callee| callee.panicked());
    for callee in panicked {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("/* callee not read: {callee} */\n"));
    }
    Ok(out)
}

/// `pddj`: the rendering `pdd` prints, as one object a tool reads.
///
/// The code is a translation unit that compiles on its own, with where each
/// line came from, what each name is, where each outside name resolves in the
/// program, and what became of every obligation. It is the same rendering, so
/// the two cannot disagree.
fn decompile_json(session: &mut Session, argument: &str) -> Result<String, String> {
    let address = parse_number(session, argument)?;
    let addr = session.containing(address)?;
    let rendering = session.program.rendered(addr).map_err(spelled)?;
    let name = session.program.names().function(addr, false);
    serde_json::to_string(&rendering.answer(&name, addr)).map_err(|error| error.to_string())
}

/// `pddo`: what became of every obligation the function's source imposes.
///
/// `pdd` says what the C is; this says what the C owes and whether it paid.
/// What the analysis could not read is part of what the rendering owes: a
/// call to a callee nothing proved renders from the call site alone.
fn obligations(session: &mut Session, argument: &str) -> Result<String, String> {
    let address = parse_number(session, argument)?;
    let addr = session.containing(address)?;
    let rendering = session.program.rendered(addr).map_err(spelled)?;
    let Some(ledger) = rendering.response.obligation_ledger.as_ref() else {
        let why = rendering.refused().map_or_else(
            || "the function did not reach native rendering".to_owned(),
            ToString::to_string,
        );
        return Ok(format!("no obligation ledger: {why}"));
    };
    let mut out = format!("{}\n", ledger.report());
    if !rendering.response.undecided.is_empty() {
        out.push_str("\nrefused or unaccounted\n");
    }
    for obligation in &rendering.response.undecided {
        out.push_str(&format!("  {obligation}\n"));
    }
    if !rendering.unread.is_empty() {
        out.push_str("\ncallees not read\n");
    }
    for callee in &rendering.unread {
        out.push_str(&format!("  {callee}\n"));
    }
    Ok(out)
}

/// The offset in the file of what `vaddr` holds: in a fat Mach-O, past the slice's own start.
fn file_offset_of(session: &Session, vaddr: u64) -> Option<u64> {
    let image = session.image();
    let Some(segment) = image.segment_at(vaddr) else {
        // An object's unloaded sections have the place this reader gave them; a linked image's none.
        let section = image.sections().iter().find(|section| {
            image.relocatable()
                && !section.loaded
                && section.vaddr != 0
                && (section.vaddr..section.vaddr + section.vsize).contains(&vaddr)
        })?;
        let into = vaddr - section.vaddr;
        return (into < section.file_size).then(|| image.file_base() + section.file_offset + into);
    };
    let offset_in_segment = vaddr - segment.vaddr;
    (offset_in_segment < segment.file_size)
        .then(|| image.file_base() + segment.file_offset + offset_in_segment)
}

#[cfg(test)]
mod tests {
    use crate::session::Session;

    /// A survey the request's stop reached answers the stop, never an empty survey (D777).
    #[test]
    fn a_stopped_survey_is_refused() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/rv_O0g");
        let mut session =
            Session::open(path, crate::debugfile::Search::default()).expect("the fixture opens");
        let stop = r2engine::EngineCancellationToken::default();
        stop.cancel();
        session.program.stop_on(stop);
        let stopped = super::analyse(&mut session, "");
        assert_eq!(stopped, Err(r2engine::Refusal::Stopped.to_string()));
    }
}
