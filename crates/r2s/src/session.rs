//! The shell's state: the open binary and the seek cursor.
//!
//! The shell is what opens the file. It parses the container once, hands the
//! engine the bytes and what the container states through `Source`, and keeps
//! the cursor. Everything derived from those -- names, import stubs, what is
//! defined where -- is the engine's.

use crate::debugfile::{self, Search};
use r2engine::program::OpenProgram;
use r2image::Image;
use r2s::opened::Opened;
use r2s::refused::spelled;

pub(crate) struct Session {
    pub program: OpenProgram<Opened>,
    pub path: String,
    /// Where `pd`, `px` and the rest read from when no address is given.
    pub addr: u64,
    /// The seeks `s-` and `s+` step through.
    pub seeks: Seeks,
    /// How listings are painted, `scr.color`: 0 none, 1 sixteen colours, 2 256, 3 truecolor;
    /// 1 for a terminal unless `NO_COLOR` says otherwise.
    pub color: u8,
    /// Whether a grep reads the output of the statement running as a pipe's plain text. Set for
    /// one statement, never a setting.
    pub grepped: bool,
    /// Whether a grep keeps the terminal's layout and colour: `scr.color.grep`, false as in
    /// radare2.
    pub color_grep: bool,
    /// Whether a listing shows each instruction's bytes: `asm.bytes`.
    pub bytes: bool,
    /// Whether a C++ name is shown demangled: `asm.demangle`.
    pub demangle: bool,
    /// Whether each note names its basis and each setter its call: `asm.proof` (r2s only).
    pub proof: bool,
    /// Whether `pdf` draws flow lanes: `asm.lines`.
    pub lines: bool,
    /// The cells the lanes and arrows take, `asm.lines.width`; by the terminal's width where unset.
    pub lines_width: Option<usize>,
    /// The cell each line's first `;` stands at: `asm.cmt.col`.
    pub cmt_col: usize,
    /// Box glyphs, or radare2's ASCII: `scr.utf8`.
    pub utf8: bool,
    /// The terminal's width, where stdout is one: lines are cut to it. A pipe is never cut.
    pub columns: Option<usize>,
    /// Whether `pdd` draws a rail per nesting level: `asm.rails` (r2s only), on for a terminal.
    pub rails: bool,
    /// Whether `pdd` writes each line's lowest instruction before it: `asm.pdd.addr` (r2s only).
    pub pdd_addr: bool,
    /// Whether the workers' refusal to start was said: once, on stderr (D695).
    pub threads_refusal_said: bool,
    /// Where the program's debug file was looked for: `bin.dbginfo` and `dir.debuglink`.
    pub search: Search,
    /// The debug file taken, and each one refused.
    pub debug: debugfile::Found,
}

impl Session {
    /// The binary at `path`, with its separate debug file where `search` finds one.
    pub(crate) fn open(path: &str, search: Search) -> Result<Self, String> {
        let mut opening = r2image::Opening::open(path).map_err(|error| error.to_string())?;
        let debug = debugfile::attach(&mut opening, std::path::Path::new(path), &search);
        Self::opened(path, opening, search, debug)
    }

    /// `opening` read with the debug file the search took, or without it where it changed since.
    fn opened(
        path: &str,
        opening: r2image::Opening,
        search: Search,
        mut debug: debugfile::Found,
    ) -> Result<Self, String> {
        let (image, changed) = opening.image().map_err(|error| error.to_string())?;
        if let Some(why) = changed {
            debug.drop_used(why);
        }
        let mut session = Self::of(path, image)?;
        (session.search, session.debug) = (search, debug);
        Ok(session)
    }

    /// `-a`/`-b`: the file as raw code of `arch`, at address 0 (D577).
    pub(crate) fn open_raw(path: &str, arch: r2image::Arch) -> Result<Self, String> {
        Self::of(
            path,
            Image::open_raw(path, arch).map_err(|error| error.to_string())?,
        )
    }

    fn of(path: &str, image: Image) -> Result<Self, String> {
        let mut program = OpenProgram::of(Opened::of(image));
        let width = r2s::threads::default()?;
        r2s::allocator::workers(width);
        program.set_threads(width).map_err(spelled)?;
        Ok(Self {
            color: 0,
            grepped: false,
            color_grep: false,
            bytes: true,
            demangle: true,
            proof: false,
            lines: true,
            lines_width: None,
            cmt_col: 71,
            utf8: true,
            columns: None,
            rails: false,
            pdd_addr: false,
            threads_refusal_said: false,
            search: Search::default(),
            debug: debugfile::Found::default(),
            addr: program.start().unwrap_or(0),
            seeks: Seeks::default(),
            program,
            path: path.to_owned(),
        })
    }

    /// Seek to `to`, as `s` does: the history `s-` undoes records it.
    pub(crate) fn seek(&mut self, to: u64) {
        self.seeks.push(self.addr, to);
        self.addr = to;
    }

    /// The depth what the running statement prints is painted at, where it is painted.
    pub(crate) const fn paints(&self) -> Option<r2s_tui::theme::Depth> {
        match self.grepped {
            true => None,
            false => r2s_tui::theme::Depth::of(self.color),
        }
    }

    /// The width the running statement's lines are cut to: the terminal's, unless a grep reads
    /// them, which then reads the plain grid as a pipe would.
    pub(crate) const fn width(&self) -> Option<usize> {
        match self.grepped {
            true => None,
            false => self.columns,
        }
    }

    /// Whether `pdd` draws rails for the running statement: `asm.rails`, unless a grep reads it.
    pub(crate) const fn railed(&self) -> bool {
        self.rails && !self.grepped
    }

    /// How `pdf`'s gutter is drawn: 10 cells of lanes in plain mode and from 160 columns, 6 under.
    pub(crate) fn gutter(&self) -> crate::flow::Gutter {
        let narrow = self.width().is_some_and(|columns| columns < 160);
        crate::flow::Gutter {
            width: (self.lines_width).unwrap_or(if narrow { 6 } else { 10 }),
            utf8: self.utf8,
            lanes: self.lines,
        }
    }

    /// The entry of the function holding `address`, the engine's answer; none is the refusal (D749).
    pub(crate) fn containing(&mut self, address: u64) -> Result<u64, String> {
        let containing = self.program.function_at(address, None).map_err(spelled)?;
        containing
            .entry()
            .map_err(|uncontained| uncontained.to_string())
    }

    /// The binary as the container states it.
    pub(crate) fn image(&self) -> &Image {
        &self.program.source().image
    }

    /// The binary, to be written to.
    pub(crate) fn image_mut(&mut self) -> &mut Image {
        &mut self.program.source_mut().image
    }
}

#[cfg(test)]
mod tests {
    use super::Session;
    use crate::debugfile::{Search, attach};
    use crate::line::Reader;
    use std::fs::File;
    use std::io::{Seek as _, SeekFrom, Write as _};
    use std::path::Path;

    /// A grep reads the plain grid on a terminal too: no cut, no rails, no colour (D565, D568).
    #[test]
    fn a_grepped_statement_is_laid_out_as_a_pipe_is() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/rv_O0g");
        let mut session =
            Session::open(path, crate::debugfile::Search::default()).expect("the fixture opens");
        (session.color, session.columns, session.rails) = (1, Some(80), true);
        assert_eq!(session.width(), Some(80));
        assert!(session.railed() && session.paints().is_some());
        assert_eq!(session.gutter().width, 6);
        session.grepped = true;
        assert_eq!(session.width(), None);
        assert!(!session.railed() && session.paints().is_none());
        assert_eq!(session.gutter().width, 10);
    }

    /// What `i` says of the debug file and how many symbols `is` lists of it, where `change` is
    /// made to the file between its proof and the image.
    fn said(name: &str, debug: &str, change: impl FnOnce(&Path)) -> (String, usize) {
        let fixtures = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/debug_files"
        );
        let own = format!("r2s_{}_{name}_{debug}", std::process::id());
        let directory = std::env::temp_dir().join(own);
        std::fs::create_dir_all(&directory).expect("made");
        let (program, file) = (directory.join("q"), directory.join("q.debug"));
        let from = Path::new(fixtures);
        std::fs::copy(from.join("struct_pointers_x64"), &program).expect("copied");
        std::fs::copy(from.join(debug), &file).expect("copied");
        let search = Search {
            roots: String::new(),
            ..Search::default()
        };
        let mut opening = r2image::Opening::open(&program).expect("it maps");
        let found = attach(&mut opening, &program, &search);
        assert!(found.used.is_some(), "{found:?}");
        // The file system's clock moves in steps of a few milliseconds.
        std::thread::sleep(std::time::Duration::from_millis(50));
        change(&file);
        let path = program.to_str().expect("a name");
        let mut session = Session::opened(path, opening, search, found).expect("it opens");
        let mut out = String::new();
        let script = "i~debug file,dbg_file; is~free_pool";
        for statement in Reader::default().script(script).into_iter().flatten() {
            let statement = statement.expect("a statement");
            out.push_str(&crate::commands::run(&mut session, &statement).expect("it runs"));
        }
        std::fs::remove_dir_all(&directory).expect("removed");
        let (symbols, said): (Vec<_>, Vec<_>) =
            (out.lines()).partition(|line| line.ends_with(" free_pool"));
        let shown = file.display().to_string();
        (said.join("\n").replace(&shown, "FILE"), symbols.len())
    }

    /// A debug file with DWARF, and one with symbols alone: changed after its proof, it is named
    /// with the reason, and the program opens without it.
    #[test]
    fn a_debug_file_that_changed_after_its_proof_is_refused_by_name() {
        let write = |file: &Path, at: u64, bytes: &[u8]| {
            let mut file = File::options().write(true).open(file).expect("opened");
            file.seek(SeekFrom::Start(at)).expect("sought");
            file.write_all(bytes).expect("written");
        };
        let refused = "debug file refused: FILE: it changed while the program was opened";
        for debug in ["struct_pointers_x64.debug", "struct_pointers_x64_g"] {
            let (kept, symbols) = said("kept", debug, |_| ());
            assert!(kept.starts_with("dbg_file"), "{kept}");
            assert_eq!(symbols, 1);
            let over = said("over", debug, |file| {
                let other = file.with_extension("new");
                std::fs::copy(file, &other).expect("copied");
                std::fs::rename(&other, file).expect("renamed");
            });
            assert_eq!(over, (refused.to_owned(), 0), "{debug} renamed over");
            let gone = said("gone", debug, |file| {
                std::fs::remove_file(file).expect("removed");
            });
            assert_eq!(gone, (refused.to_owned(), 0), "{debug} deleted");
            let grown = said("grown", debug, |file| {
                let end = std::fs::metadata(file).expect("there").len();
                write(file, end, b"more");
            });
            assert_eq!(grown, (refused.to_owned(), 0), "{debug} grown");
            // The size stays, and `touch -r` could put the modification time back.
            let written = said("written", debug, |file| write(file, 0, b"\x7fELF"));
            assert_eq!(written, (refused.to_owned(), 0), "{debug} changed in place");
        }
    }
}

/// The seek history: every address `s` went to, and the one the cursor stands on. A cursor
/// moved by other means (`@`, the visual mode) joins it at the next step. `O(1)` amortised.
#[derive(Debug, Default)]
pub(crate) struct Seeks {
    visited: Vec<u64>,
    at: usize,
}

impl Seeks {
    /// Leaving `from` for `to`: the redo past the cursor is dropped, as `r_io_sundo_push` drops it.
    fn push(&mut self, from: u64, to: u64) {
        self.joined(from);
        self.visited.truncate(self.at + 1);
        self.visited.push(to);
        self.at = self.visited.len() - 1;
    }

    /// The address one step back or forward from `current`, which becomes the cursor; none at an end.
    pub(crate) fn step(&mut self, current: u64, forward: bool) -> Option<u64> {
        self.joined(current);
        let to = match forward {
            true => self
                .at
                .checked_add(1)
                .filter(|&to| to < self.visited.len())?,
            false => self.at.checked_sub(1)?,
        };
        self.at = to;
        Some(self.visited[to])
    }

    /// `current` as the cursor's entry: a cursor that moved without `s` is recorded where it stands.
    fn joined(&mut self, current: u64) {
        if self.visited.get(self.at) != Some(&current) {
            self.visited
                .truncate(self.at.saturating_add(1).min(self.visited.len()));
            self.visited.push(current);
            self.at = self.visited.len() - 1;
        }
    }
}
