//! `afi` and `afv`: one function, as radare2 lays it out.
//!
//! Every field is one the engine proved; radare2's fields with nothing behind
//! them here are left out, so a diff reports a missing line, not a wrong one.

use r2engine::program::info::{Argument, ArgumentHome, FunctionInfo, Local};
use r2engine::query::Mark;

use crate::commands::parse_number;
use crate::session::Session;
use r2s::refused::spelled;

/// `afi`: what the function is.
pub(crate) fn info(session: &mut Session, argument: &str) -> Result<String, String> {
    // An address inside a function describes that function, as radare2's `afi @` does (D576).
    let address = parse_number(session, argument)?;
    let entry = session.containing(address)?;
    let info = session.program.function_info(entry).map_err(spelled)?;
    let names = session.program.names();
    let named = names.of(entry);
    let name = named.map(r2engine::names::Name::spelled);
    let mut out = vec!["#".to_owned(), format!("addr: {entry:#010x}")];
    let shown = named.map(|named| named.shown(session.demangle));
    out.extend(shown.map(|shown| format!("name: {shown}")));
    // A refused analysis keeps what the walk shows; what the convention decides is unknown.
    if let Some(refused) = &info.refused {
        out.extend(walked(&info));
        out.push(format!("refused: {refused}"));
        return Ok(out.join("\n"));
    }
    out.extend([
        format!("size: {}", info.max_addr() - info.min_addr()),
        format!("realsz: {}", info.real_size()),
    ]);
    out.extend((info.convention).map(|id| format!("callconv: {}", id.radare2_name())));
    out.extend([
        format!("cyclomatic-complexity: {}", info.complexity()),
        format!("num-bbs: {}", info.blocks.len()),
        format!("num-instrs: {}", info.instructions()),
        format!("edges: {}", info.edges()),
    ]);
    out.extend(signature(&info, name.as_deref()));
    // An unproven result names where a caller reads it and why it is not proven (D201).
    out.extend(
        result(session, &info).map(|said| row(session, "result: unproven", Mark::Refused, &said)),
    );
    out.extend(premised(&info).map(|said| row(session, "result: proven", Mark::Premise, &said)));
    out.extend([
        format!("minaddr: {:#010x}", info.min_addr()),
        format!("maxaddr: {:#010x}", info.max_addr()),
        format!("is-lineal: {}", info.is_lineal()),
        format!("end-bbs: {}", info.exits()),
    ]);
    // Only a proof is printed, with what it takes for granted: unproven, a function may still never return.
    out.extend(noreturn(info.noreturn.as_ref()));
    out.extend([
        format!("recursive: {}", info.is_recursive()),
        format!("out-degree: {}", info.direct_calls()),
        format!("locals: {}", info.locals().len()),
    ]);
    let arguments = format!("args: {}", info.arguments.len());
    out.push(match floor(&info) {
        Some(said) => row(session, &arguments, Mark::Bound, &said),
        None => arguments,
    });
    Ok(out.join("\n"))
}

/// An `afi` row with its note: `key: value ; M words`, painted where the shell paints.
fn row(session: &Session, value: &str, mark: Mark, said: &str) -> String {
    let mut text = format!("{value} ; ");
    let mut roles = r2s_tui::theme::Roles::new();
    crate::listing::noted(&mut text, &mut roles, mark, said, None);
    match session.paints() {
        Some(depth) => r2s_tui::theme::ansi(&text, &roles, depth),
        None => text,
    }
}

/// The unproven result's words: the register a caller reads it from and why (D201).
fn result(session: &Session, info: &FunctionInfo) -> Option<String> {
    let unproven = info.unproven.as_ref()?;
    let carrier = (unproven.carrier)
        .and_then(|storage| session.program.spell_storage(info.entry, storage))
        .unwrap_or_else(|| "?".to_owned());
    Some(format!("{carrier}, {}", unproven.cause_name()))
}

/// What a proven result rests on, where its closed decision takes a premise (D566, D592).
fn premised(info: &FunctionInfo) -> Option<String> {
    let premises = info.result_premises.iter().map(|premise| premise.spelled());
    let premises = premises.collect::<Vec<_>>();
    (!premises.is_empty()).then(|| format!("rests on {}", premises.join(", ")))
}

/// The arity floor's words, where the interface states only a floor (D37).
fn floor(info: &FunctionInfo) -> Option<String> {
    info.floor.as_ref()?;
    Some(format!("at least {} args", info.arguments.len()))
}

/// What `pdf`'s header notes of a function, in `afi`'s words: one speller, so the two views
/// cannot disagree (D566). The floor first, then the result.
pub(crate) fn notes(session: &Session, info: &FunctionInfo) -> Vec<(Mark, String)> {
    let floor = floor(info).map(|said| (Mark::Bound, said));
    let result =
        result(session, info).map(|said| (Mark::Refused, format!("result unproven: {said}")));
    floor.into_iter().chain(result).collect()
}

/// The header's notes: [`notes`], then a proven result's premise as `afi`'s `result:` row says it
/// (D566); `pdd`'s proof line states the premises itself, so it reads [`notes`] alone.
pub(crate) fn header_notes(session: &Session, info: &FunctionInfo) -> Vec<(Mark, String)> {
    let premised = premised(info).map(|said| (Mark::Premise, format!("result {said}")));
    notes(session, info).into_iter().chain(premised).collect()
}

/// The header's argument list: the proven parameters by name, then `?` where the engine states a
/// floor; `?` alone where no analysis states any.
pub(crate) fn arguments(info: Option<&FunctionInfo>) -> String {
    let Some(info) = info else {
        return "?".to_owned();
    };
    let names = info.arguments.iter().map(|argument| argument.name.as_str());
    let floor = info.floor.as_ref().map(|_| "?");
    names.chain(floor).collect::<Vec<_>>().join(", ")
}

/// What `afi` prints of a function the plain walk listed: its extent and shape, and its noreturn proof.
fn walked(info: &r2engine::program::info::FunctionInfo) -> Vec<String> {
    if info.blocks.is_empty() {
        return Vec::new();
    }
    let mut out = vec![
        format!("size: {}", info.max_addr() - info.min_addr()),
        format!("realsz: {}", info.real_size()),
        format!("cyclomatic-complexity: {}", info.complexity()),
        format!("num-bbs: {}", info.blocks.len()),
        format!("num-instrs: {}", info.instructions()),
        format!("edges: {}", info.edges()),
        format!("minaddr: {:#010x}", info.min_addr()),
        format!("maxaddr: {:#010x}", info.max_addr()),
        format!("is-lineal: {}", info.is_lineal()),
        format!("end-bbs: {}", info.exits()),
    ];
    out.extend(noreturn(info.noreturn.as_ref()));
    out
}

/// `noreturn: true` where a statement or a composition proves it, with what it takes for granted;
/// a bound is spelled as one, never as `true` (D380).
fn noreturn(never: Option<&r2engine::discovery::Never>) -> Option<String> {
    never.map(|never| {
        let spelled = |premises: &std::collections::BTreeSet<r2engine::discovery::Premise>| {
            let assuming = premises.iter().map(|premise| premise.spelled());
            assuming.collect::<Vec<_>>().join(", ")
        };
        match never.proves().map(spelled) {
            Some(assuming) if assuming.is_empty() => "noreturn: true".to_owned(),
            Some(assuming) => format!("noreturn: true (assuming {assuming})"),
            None => format!("noreturn: unproven ({})", never.proof().spelled()),
        }
    })
}

/// `signature: <ret> <name> (<type> <arg>, ...);`, as radare2's `afcf` spells one, where it is authorized.
fn signature(info: &r2engine::program::info::FunctionInfo, name: Option<&str>) -> Option<String> {
    // A return the convention alone states is the carrier the rendered header declares, marked as
    // the unproven value it is; with no carrier, the mark alone keeps the arity showing.
    let returns = info.returns.as_ref()?;
    let assumed = returns.grade() == r2engine::discovery::Grade::Assumed;
    // An unproven result is spelled as `pdd`'s header spells it: the carrier typedef (D201).
    let carrier = info
        .unproven
        .as_ref()
        .and_then(|unproven| unproven.header.as_ref());
    let returns = match (&returns.value, assumed) {
        (Some(_), true) if let Some(header) = carrier => header.to_string(),
        (Some(returns), false) => returns.to_string(),
        (Some(carrier), true) => format!("/* unproven */ {carrier}"),
        (None, true) => "/* unproven */".to_owned(),
        (None, false) => return None,
    };
    let mut parameters = info
        .arguments
        .iter()
        .map(|argument| argument.declared_as(&argument.name))
        .collect::<Vec<_>>();
    // A tail with no named parameter has no C spelling: the list stays unspecified, as `pdd`'s.
    if info.variadic && !parameters.is_empty() {
        parameters.push("...".to_owned());
    }
    Some(format!(
        "signature: {returns} {} ({});",
        name?,
        parameters.join(", ")
    ))
}

/// `afv`: the function's arguments, then its locals.
pub(crate) fn variables(session: &mut Session, argument: &str) -> Result<String, String> {
    let address = parse_number(session, argument)?;
    let entry = session.containing(address)?;
    let info = session.program.function_info(entry).map_err(spelled)?;
    if let Some(refused) = &info.refused {
        return Ok(format!("refused: {refused}"));
    }
    let arguments = info
        .arguments
        .iter()
        .map(|argument| spell_argument(session, entry, argument));
    // The array sorts among the slots by its byte 0, as each slot sorts by its own.
    let array = info.frame.as_ref().and_then(|frame| frame.array);
    let array = array.map(|frame| {
        let at = spell_offset(frame.offset);
        let line = format!(
            "var r2sleigh_unproven_u8 frame[{}] @ entry.sp{at}",
            frame.bytes
        );
        (frame.offset, line)
    });
    let locals =
        (info.locals().iter()).map(|local| (local.offset, spell_local(session, entry, local)));
    let mut locals = locals.chain(array).collect::<Vec<_>>();
    locals.sort_by_key(|(offset, _)| *offset);
    let lines = arguments
        .chain(locals.into_iter().map(|(_, line)| line))
        .collect::<Vec<_>>();
    Ok(lines.join("\n"))
}

/// A signed entry-stack offset: `-0xc`, `+0x10`.
fn spell_offset(offset: i64) -> String {
    let sign = if offset < 0 { '-' } else { '+' };
    format!("{sign}{:#x}", offset.unsigned_abs())
}

/// `arg <type> <name> @ <register>`, or `@ entry.sp+<offset>` for a stack formal (D507).
fn spell_argument(session: &Session, entry: u64, argument: &Argument) -> String {
    let at = match argument.home {
        ArgumentHome::Register(lane) => session.program.spell_storage(entry, lane),
        ArgumentHome::Frame { offset } => Some(format!("entry.sp{}", spell_offset(offset))),
    };
    let at = at.map(|place| format!(" @ {place}")).unwrap_or_default();
    format!("arg {} {}{at}", argument.ty.value, argument.name)
}

/// `var <type> <name> @ <base><offset>`, named as the decompiler names it, then ` ; <fate>` where
/// the frame model proves one (D633): radare2's line stays whole before it.
fn spell_local(session: &Session, entry: u64, local: &Local) -> String {
    use r2engine::program::info::Fate;
    let ty = &local.ty;
    let at = spell_offset(local.offset);
    // Offsets are from the base at entry, not from the stack pointer where the body runs.
    let base = match local.base {
        r2engine::program::info::StackBase::StackPointer => "entry.sp",
        r2engine::program::info::StackBase::FramePointer => "fp",
        r2engine::program::info::StackBase::Realigned => "realigned.sp",
    };
    let fate = match &local.fate {
        None => String::new(),
        Some(Fate::Promoted { reads: None }) => " ; promoted".to_owned(),
        Some(Fate::Promoted { reads: Some(name) }) => format!(" ; promoted, pdd reads {name}"),
        Some(Fate::Save { storage }) => match session.program.spell_storage(entry, *storage) {
            Some(register) => format!(" ; save of {register}"),
            None => " ; save".to_owned(),
        },
        Some(Fate::Home {
            parameter,
            at: None,
        }) => format!(" ; home of {parameter}"),
        Some(Fate::Home {
            parameter,
            at: Some(at),
        }) => format!(" ; home of {parameter}, in frame at +{at:#x}"),
        Some(Fate::InFrame { at }) => format!(" ; in frame at +{at:#x}"),
    };
    let line = format!("var {ty} {} @ {base}{at}", local.name);
    // The fate is painted as a comment, so plain mode stays ANSI-free.
    match session.paints().filter(|_| !fate.is_empty()) {
        Some(depth) => {
            let roles = vec![(
                line.len()..line.len() + fate.len(),
                r2s_tui::theme::Role::Comment,
            )];
            r2s_tui::theme::ansi(&(line + &fate), &roles, depth)
        }
        None => line + &fate,
    }
}

/// `afb`: radare2's block listing of the function holding the address (D749), from its walk alone
/// (OR7): start, end, size and each tagged edge; radare2's trace column has nothing behind it.
pub(crate) fn blocks(session: &mut Session, argument: &str) -> Result<String, String> {
    use r2engine::program::EdgeKind;
    let address = parse_number(session, argument)?;
    let entry = session.containing(address)?;
    let graph = match session.program.function_blocks(entry).map_err(spelled)? {
        Ok(graph) => graph,
        Err(refused) => return Ok(format!("refused: {refused}")),
    };
    if graph.blocks.is_empty() {
        return Err(format!("no blocks at {entry:#x}"));
    }
    let mut out = String::new();
    for block in &graph.blocks {
        out.push_str(&format!(
            "{:#010x} {:#010x} {}",
            block.address,
            block.address + block.size,
            block.size
        ));
        // radare2 writes the jump before the fall-through, whatever order the walk found them in.
        let mut edges = block.edges.clone();
        edges.sort_by_key(|edge| matches!(edge.kind, EdgeKind::NotTaken));
        for edge in edges {
            let tag = match edge.kind {
                EdgeKind::Jump | EdgeKind::Fall | EdgeKind::Taken => 'j',
                EdgeKind::NotTaken => 'f',
                EdgeKind::Case | EdgeKind::Default => 's',
                // radare2 reads no LSDA and has no tag for it (D570).
                EdgeKind::Unwind => 'u',
            };
            out.push_str(&format!(" {tag} {:#010x}", edge.target));
        }
        out.push('\n');
    }
    Ok(out.trim_end().to_owned())
}

#[cfg(test)]
mod tests {
    use r2engine::discovery::{Citation, Never};

    fn spelled(never: &Never) -> Option<String> {
        super::noreturn(Some(never))
    }

    /// `afi` says `noreturn: true` only for a proof; a bound is spelled as one (D380). A cited
    /// row's `noreturn: true` is read through `afi` in `tests/signatures.rs`.
    #[test]
    fn a_bound_is_never_spelled_noreturn_true() {
        let go = Never::cited(Citation::runtime("runtime.gopanic").expect("the model names it"));
        assert_eq!(
            spelled(&Never::composed([&go]).expect("a proving end")).as_deref(),
            Some("noreturn: true (assuming go-runtime)")
        );
        assert_eq!(
            spelled(&Never::unreached()).as_deref(),
            Some("noreturn: unproven (no return reached)")
        );
    }
}
