//! `ao` and `aoj`: radare2's field names where the fact is the same, then the lift's own
//! `reads`, `writes` and `il`; no `type`, `esil` or `cycles`, which the engine does not state.

use crate::commands::{parse_count, parse_number};
use crate::session::Session;
use r2engine::NoteJson;
use r2engine::query::{Completion, Instruction, Line, Listing, Register, Stop};

/// `ao [n]`: each instruction's facts, one `key: value` line each.
pub(crate) fn text(session: &mut Session, argument: &str) -> Result<String, String> {
    let mut out = String::new();
    for one in read(session, argument, Grade::Function)? {
        out.push_str(&format!("address: {:#x}\n", one.address));
        out.push_str(&format!("opcode: {}\n", one.opcode));
        out.push_str(&format!("disasm: {}\n", one.disasm));
        out.push_str(&format!("mnemonic: {}\n", one.mnemonic));
        out.push_str(&format!("bytes: {}\n", one.bytes));
        out.push_str(&format!("size: {}\n", one.size));
        match &one.registers {
            Ok((reads, writes, unlisted)) => {
                out.push_str(&listed("reads", reads));
                out.push_str(&listed("writes", writes));
                if !unlisted.is_empty() {
                    out.push_str(&format!("unlisted: {}\n", unlisted.join(" ")));
                }
            }
            Err(refused) => out.push_str(&format!("refused: {refused}\n")),
        }
        if let Some(il) = &one.il {
            out.push_str("il:\n");
            for (index, operation) in il.iter().enumerate() {
                out.push_str(&format!("  {index:3}: {operation}\n"));
            }
        }
        if !one.notes.is_empty() {
            out.push_str("notes:\n");
            out.extend(one.notes.iter().map(|(head, note)| explained(head, note)));
        }
    }
    Ok(out.trim_end().to_owned())
}

/// One note in full: the line `pdf` prints, painted as `pdf` paints it, then its basis, grade and
/// premises, or its refusal.
fn explained(head: &str, note: &NoteJson) -> String {
    let mut out = format!("  {head}\n");
    match (&note.refusal, note.basis, note.grade) {
        (Some(refusal), ..) => out.push_str(&format!("    refused: {}\n", refusal.reason)),
        (None, Some(basis), Some(grade)) => {
            let premises = match note.premises.is_empty() {
                true => "none".to_owned(),
                false => note.premises.join(" "),
            };
            out.push_str(&format!("    basis: {basis}\n    grade: {grade}\n"));
            out.push_str(&format!("    premises: {premises}\n"));
        }
        (None, ..) => {}
    }
    if let Some(citation) = &note.citation {
        out.push_str(&format!("    citation: {citation}\n"));
    }
    out
}

/// One `key: a b c` line, with no space after the key when the list is empty.
fn listed(key: &str, names: &[String]) -> String {
    match names.is_empty() {
        true => format!("{key}:\n"),
        false => format!("{key}: {}\n", names.join(" ")),
    }
}

/// `aoj [n]`: the same facts, one object per instruction, with the notes `pd` prints on its line.
pub(crate) fn json(session: &mut Session, argument: &str) -> Result<String, String> {
    let rows = read(session, argument, Grade::Instruction)?
        .into_iter()
        .map(|one| {
            let mut row = serde_json::json!({
                "addr": one.address,
                "opcode": one.opcode,
                "disasm": one.disasm,
                "mnemonic": one.mnemonic,
                "bytes": one.bytes,
                "size": one.size,
            });
            match one.registers {
                Ok((reads, writes, unlisted)) => {
                    row["reads"] = reads.into();
                    row["writes"] = writes.into();
                    if !unlisted.is_empty() {
                        row["unlisted"] = unlisted.into();
                    }
                }
                Err(refused) => row["refused"] = refused.into(),
            }
            if let Some(il) = one.il {
                row["il"] = il.into();
            }
            let notes = one.notes.into_iter().map(|(_, note)| note);
            row["notes"] = serde_json::to_value(notes.collect::<Vec<_>>()).unwrap_or_default();
            row
        })
        .collect::<Vec<_>>();
    serde_json::to_string(&rows).map_err(|error| error.to_string())
}

/// `pdfj`: the function `pdf` lists, one object: each line's address, bytes, text and notes.
pub(crate) fn function_json(session: &mut Session, argument: &str) -> Result<String, String> {
    let address = parse_number(session, argument)?;
    let addr = session.containing(address)?;
    let listing = session
        .program
        .function_listing(addr)
        .map_err(r2s::refused::spelled)?;
    let lines = &listing.lines.value;
    if lines.is_empty() {
        return Err(format!("no blocks at {addr:#x}"));
    }
    let names = session.program.names();
    let name = names.of(addr).map(|name| name.spelled());
    let next = crate::listing::next_calls(lines);
    let rows = (lines.iter().zip(next))
        .map(|(line, next)| {
            serde_json::json!({
                "addr": line.address,
                "bytes": hex(&line.bytes),
                // JSON keeps the flag spelling, as `aflj` and `ao` do (D574).
                "disasm": crate::listing::spelled(line, &names, false),
                "notes": noted(session, line, next),
            })
        })
        .collect::<Vec<_>>();
    let function = serde_json::json!({ "addr": addr, "name": name, "lines": rows });
    serde_json::to_string(&function).map_err(|error| error.to_string())
}

/// The line's notes as `pdf` spells them, each with its standing as typed fields.
fn noted(session: &Session, line: &Line, next_call: Option<u64>) -> Vec<NoteJson> {
    let notes = crate::listing::notes(session, line, next_call).into_iter();
    notes.map(typed).collect()
}

fn typed(note: crate::listing::Note<'_>) -> NoteJson {
    match note.annotation {
        Some(annotation) => NoteJson::of(annotation, note.text),
        None => NoteJson::fact("noreturn", note.confidence, note.text),
    }
}

/// `ao`'s notes: each one's `M text` as `pdf` writes and paints it, with its typed fields.
fn explained_notes(
    session: &Session,
    line: &Line,
    next_call: Option<u64>,
) -> Vec<(String, NoteJson)> {
    let notes = crate::listing::notes(session, line, next_call).into_iter();
    notes
        .map(|note| {
            let (mut head, mut roles) = (String::new(), r2s_tui::theme::Roles::new());
            crate::listing::noted(&mut head, &mut roles, note.mark, &note.text, note.words());
            let head = match session.paints() {
                Some(depth) => r2s_tui::theme::ansi(&head, &roles, depth),
                None => head,
            };
            (head, typed(note))
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One instruction, spelled.
struct Spelled {
    address: u64,
    opcode: String,
    disasm: String,
    mnemonic: String,
    bytes: String,
    size: usize,
    /// The registers it reads and writes and the sides an operation leaves unlisted, or why none is stated.
    registers: Result<Accesses, String>,
    /// Its operations as `pdil` prints them, absent where it did not lift.
    il: Option<Vec<String>>,
    /// The line's notes at the verb's grade: each one's painted `M text` and its typed fields.
    notes: Vec<(String, NoteJson)>,
}

/// The registers read, those written, and the sides (`reads`, `writes`) whose list may miss one.
type Accesses = (Vec<String>, Vec<String>, Vec<String>);

/// Where a verb reads an instruction's notes (doc/adr-display.md, "Round 16 as built").
#[derive(Clone, Copy, PartialEq, Eq)]
enum Grade {
    /// The line's own annotations, as `pd` prints them: no function is read (`aoj`).
    Instruction,
    /// The holder's `pdf` listing of the line (`ao`).
    Function,
}

/// `n` instructions from the seek, radare2's default of one, each with its notes at `grade`.
fn read(session: &mut Session, argument: &str, grade: Grade) -> Result<Vec<Spelled>, String> {
    let count = parse_count(argument, 1)?;
    let answer = session
        .program
        .instructions(Listing {
            start: session.addr,
            stop: Stop::After(count),
        })
        .map_err(r2s::refused::spelled)?;
    if let Completion::Unmapped { at } = answer.completion
        && answer.value.is_empty()
    {
        return Err(format!("nothing mapped at {at:#x}"));
    }
    let names = session.program.names();
    let held = match grade {
        Grade::Function => holder_lines(session, session.addr),
        Grade::Instruction => Vec::new(),
    };
    let next = crate::listing::next_calls(&held);
    // The run's own next calls, as `pd n` reads them for a line no holder lists.
    let run = answer
        .value
        .iter()
        .map(|one| one.line.clone())
        .collect::<Vec<_>>();
    let run_next = crate::listing::next_calls(&run);
    let mut spelled_all = Vec::new();
    for (one, run_next) in answer.value.iter().zip(run_next) {
        let at = held.binary_search_by_key(&one.line.address, |line| line.address);
        let (line, next_call) = match at {
            Ok(at) => (&held[at], next[at]),
            Err(_) => (&one.line, run_next),
        };
        spelled_all.push(Spelled {
            notes: explained_notes(session, line, next_call),
            ..spelled(one, &names)
        });
    }
    Ok(spelled_all)
}

/// The lines `pdf` lists for the function holding `address`, sorted: where `ao` reads its notes.
/// None outside every function, or where its listing refuses.
fn holder_lines(session: &mut Session, address: u64) -> Vec<Line> {
    let Ok(entry) = session.containing(address) else {
        return Vec::new();
    };
    let listing = session.program.function_listing(entry);
    let mut lines = listing
        .map(|listing| listing.lines.value)
        .unwrap_or_default();
    lines.sort_by_key(|line| line.address);
    lines
}

fn spelled(one: &Instruction, names: &r2engine::names::NameDb) -> Spelled {
    let line = &one.line;
    let (opcode, mnemonic) = match &line.syntax {
        Some(syntax) if syntax.body.is_empty() => {
            (syntax.mnemonic.clone(), syntax.mnemonic.clone())
        }
        Some(syntax) => (
            format!("{} {}", syntax.mnemonic, syntax.body),
            syntax.mnemonic.clone(),
        ),
        None => ("invalid".to_owned(), "invalid".to_owned()),
    };
    let disasm = match line.decoded() {
        true => crate::listing::spelled(line, names, false),
        false => opcode.clone(),
    };
    let named = |registers: &[Register]| registers.iter().map(register).collect();
    let (registers, il) = match &one.semantics {
        Ok(semantics) => (
            semantics
                .registers
                .as_ref()
                .map(|registers| {
                    let unlisted = registers.unlisted().map(str::to_owned).collect();
                    (named(&registers.reads), named(&registers.writes), unlisted)
                })
                .map_err(ToString::to_string),
            Some(semantics.operations.clone()),
        ),
        Err(unlifted) => (Err(unlifted.to_string()), None),
    };
    Spelled {
        address: line.address,
        opcode,
        disasm,
        mnemonic,
        bytes: hex(&line.bytes),
        size: line.bytes.len(),
        registers,
        il,
        notes: Vec::new(),
    }
}

/// A register by the listing's name, or by its storage as the low tier spells one the specification does not name.
fn register(register: &Register) -> String {
    register.name.clone().unwrap_or_else(|| {
        format!(
            "reg:{:#x}[{}]",
            register.storage.offset, register.storage.size
        )
    })
}
