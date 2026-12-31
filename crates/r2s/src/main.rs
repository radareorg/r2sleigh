//! r2s: a radare2-compatible shell over the r2sleigh engine.
#![cfg_attr(dylint_lib = "r2sleigh_lints", deny(entity_keyed_map))]

mod commands;
mod complete;
mod config;
mod debugfile;
mod flow;
mod function;
mod grep;
mod interrupt;
mod line;
mod listing;
mod opcodes;
mod prompt;
mod rails;
mod session;
mod visual;

use clap::Parser;
use r2s::allocator;
use std::io::{BufRead, IsTerminal, Write};

#[derive(Parser)]
#[command(
    name = "r2s",
    about = "Engine shell with a radare2-compatible command surface"
)]
struct Cli {
    /// Binary to open
    file: String,

    /// Run these commands, separated by `;` or by lines, then exit
    #[arg(short = 'c', long)]
    command: Option<String>,

    /// Print no banner and no prompt
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Open the visual mode, as radare2's `V`
    #[arg(short = 'V', long)]
    visual: bool,

    /// Set a configuration key before anything runs, as `e key=value` would
    #[arg(short = 'e', value_name = "key=value")]
    config: Vec<String>,

    /// Open the file as raw code of this architecture at address 0 (`x86`, `arm`, `riscv`)
    #[arg(short = 'a', value_name = "arch", requires = "bits")]
    arch: Option<String>,

    /// The raw code's word size with `-a`: 32 or 64
    #[arg(short = 'b', value_name = "bits", requires = "arch")]
    bits: Option<u32>,
}

/// radare2's `-a <arch> -b <bits>` spelled as the lifter names the language; little-endian.
fn raw_arch(arch: &str, bits: u32) -> Result<r2image::Arch, String> {
    let name = match (arch, bits) {
        ("x86", 64) => "x86-64",
        ("x86", 32) => "x86",
        ("arm", 64) => "AArch64",
        ("arm", 32) => "ARM",
        ("riscv", 64) => "riscv64",
        _ => {
            return Err(format!(
                "this build decodes no raw {arch} code at {bits} bits"
            ));
        }
    };
    Ok(r2image::Arch {
        name: name.to_owned(),
        bits,
        endian: r2image::Endian::Little,
        instructions: None,
    })
}

/// The engine's work counts on stderr, one `r2s: stats: <name> <count>` line each, for the census
/// ratchet (ROADMAP D403).
fn report_stats(stats: r2engine::query::AnalysisStats) {
    let queries = [
        ("survey", stats.survey),
        ("analysed", stats.analysed),
        ("sealed", stats.sealed),
        ("callee_reads", stats.callee_reads),
        ("resolved", stats.resolved),
        ("arity", stats.arity),
        ("rendered", stats.rendered),
        ("references", stats.references),
        ("call_boundaries", stats.call_boundaries),
        ("direct_sites", stats.direct_sites),
        ("walked", stats.walked),
    ];
    for (name, query) in queries {
        eprintln!("r2s: stats: {name}.computed {}", query.computed);
        eprintln!("r2s: stats: {name}.reused {}", query.reused);
        eprintln!("r2s: stats: {name}.recomputed {}", query.recomputed);
    }
    eprintln!("r2s: stats: defects {}", stats.defects);
    eprintln!("r2s: stats: rebuilt {}", stats.rebuilt);
    eprintln!("r2s: stats: frames_built {}", stats.frames_built);
    eprintln!("r2s: stats: table_seals {}", stats.table_seals);
    eprintln!("r2s: stats: relifted {}", stats.relifted);
    eprintln!("r2s: stats: unwalked {}", stats.unwalked);
    eprintln!(
        "r2s: stats: site_fates_in_direct_sites {}",
        stats.site_fates_in_direct_sites
    );
    eprintln!(
        "r2s: stats: site_fates_never_joined {}",
        stats.site_fates_never_joined
    );
    eprintln!(
        "r2s: stats: site_fates_relifted {}",
        stats.site_fates_relifted
    );
    eprintln!("r2s: stats: arity_unwitnessed {}", stats.arity_unwitnessed);
    // A build that runs no A1 witness prints none of its counts, so no gate reads a vacuous 0 (D743).
    let witness = [
        ("arity_contained", stats.arity_contained),
        ("arity_uncontained", stats.arity_uncontained),
        ("arity_vacuous", stats.arity_vacuous),
        ("arity_unchecked", stats.arity_unchecked),
    ];
    for (name, count) in witness {
        if let Some(count) = count {
            eprintln!("r2s: stats: {name} {count}");
        }
    }
    if let Some(meter) = r2engine::query::call_reads_built() {
        eprintln!(
            "r2s: stats: call_reads_built {} of {} rows, {} reloaded of {}",
            meter.built, meter.rows, meter.reloaded, meter.reload_bound
        );
    }
    if let Some(scans) = r2engine::query::scans() {
        eprintln!("r2s: stats: scans {scans}");
        for (site, count) in r2engine::query::scan_sites() {
            eprintln!("r2s: scans at {site} {count}");
        }
    }
}

/// The session over `cli.file`: a raw blob where `-a` and `-b` name its machine. Exits on a refusal.
fn opened(cli: &Cli, search: debugfile::Search) -> session::Session {
    let opened = match (&cli.arch, cli.bits) {
        (Some(arch), Some(bits)) => {
            raw_arch(arch, bits).and_then(|arch| session::Session::open_raw(&cli.file, arch))
        }
        _ => session::Session::open(&cli.file, search),
    };
    opened.unwrap_or_else(|message| refuse(&message))
}

/// The `-e` settings that say how the program opens, read before it does; then the others.
fn opening_settings(cli: &Cli) -> (debugfile::Search, Vec<&String>) {
    let mut search = debugfile::Search::default();
    let others = (cli.config.iter())
        .filter(|setting| !search.take(setting).unwrap_or_else(|why| refuse(&why)))
        .collect();
    (search, others)
}

/// Say why r2s does not start, and end it.
fn refuse(message: &str) -> ! {
    eprintln!("r2s: {message}");
    std::process::exit(1)
}

fn main() {
    allocator::install();
    let profile = allocator::profile();
    let cli = Cli::parse();
    interrupt::install();
    let (search, settings) = opening_settings(&cli);
    let mut session = opened(&cli, search);
    // Colour is for a person: a terminal, and nobody who asked for none
    // (https://no-color.org). Anything a program reads gets plain text.
    let terminal = std::io::stdout().is_terminal();
    let painted = terminal && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty());
    session.color = u8::from(painted);
    // A terminal's width decides the lanes and the cut; a pipe is the plain grid, never cut.
    session.columns = terminal.then(r2s_tui::theme::columns).flatten();
    // `pdd`'s rails are for a person, as colour is: census and certification read a pipe's bytes.
    session.rails = terminal;
    for setting in settings {
        if let Err(message) = config::run(&mut session, setting) {
            refuse(&message);
        }
    }

    let mut reader = line::Reader::default();
    if cli.visual {
        if let Err(message) = visual::open(&mut session) {
            eprintln!("r2s: {message}");
            std::process::exit(1);
        }
        std::process::exit(0);
    }
    if let Some(script) = cli.command {
        // A quit is how a script ends, not a failure of it.
        let run = run_script(&mut session, &mut reader, &script);
        if std::env::var_os("R2S_STATS").is_some() {
            report_stats(session.program.analysis_stats());
        }
        allocator::report(profile);
        std::process::exit(match (run.stopped, run.failed) {
            (true, _) => interrupt::INTERRUPTED,
            (false, true) => 1,
            (false, false) => 0,
        });
    }

    if !cli.quiet {
        let arch = session.image().arch();
        emit(format_args!(
            "r2s: {} {} {} {}-bit, entry {:#x}\n",
            cli.file,
            commands::format_name(session.image().format(), arch.bits),
            arch.name,
            arch.bits,
            session.addr
        ));
    }

    let stdin = std::io::stdin();
    // A person at a terminal gets line editing and history; anything else
    // reads lines as they come.
    if !cli.quiet
        && stdin.is_terminal()
        && std::io::stdout().is_terminal()
        && matches!(
            prompt::interactive(&mut session, &mut reader),
            prompt::Ended::Left
        )
    {
        return;
    }
    let mut line = String::new();
    loop {
        if !cli.quiet {
            emit(format_args!("[{:#010x}]> ", session.addr));
            said(std::io::stdout().flush());
        }
        line.clear();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                eprintln!("r2s: {}", error);
                break;
            }
        }
        // Whichever spelling quit, and wherever on the line it stood.
        if run_script(&mut session, &mut reader, &line).quit {
            break;
        }
    }
    // A session read from a pipe counts its work as a `-c` script does: one too long for an argument.
    if std::env::var_os("R2S_STATS").is_some() {
        report_stats(session.program.analysis_stats());
    }
}

/// Run a script line by line, reporting whether any statement failed and
/// whether one quit.
///
/// Every line is cut and every statement's grep parsed before the first one
/// runs; a statement that was refused runs nothing, and the rest still run. A
/// quit ends its line: radare2 goes on with the next (cmd.c:6997-7003). After
/// a line that failed or quit, the first statement that fails ends the script
/// ([`line::UNSETTLED`]).
fn run_script(session: &mut session::Session, reader: &mut line::Reader, script: &str) -> Run {
    let lines = reader.script(script);
    let total = lines.len();
    let mut run = Run::default();
    interrupt::running(session, |session| {
        for (index, statements) in lines.into_iter().enumerate() {
            let goes_on = run.line(session, statements, index + 1 == total);
            refused_threads(session);
            if !goes_on {
                break;
            }
        }
    });
    run
}

/// Say once that the system refused `anal.threads` its workers, so one thread read: W moves no
/// answer, but a width asked and not run is no width to report silently (D695).
fn refused_threads(session: &mut session::Session) {
    if session.threads_refusal_said {
        return;
    }
    if let Some(why) = session.program.threads_refused() {
        let width = session.program.threads();
        eprintln!("r2s: {}", r2s::threads::refused("anal.threads", width, why));
        session.threads_refusal_said = true;
    }
}

/// What running a script has come to so far.
#[derive(Default)]
struct Run {
    failed: bool,
    quit: bool,
    /// A line failed or quit, after which radare2 may run the rest of the
    /// script as one command.
    unsettled: bool,
    /// `^C` stopped a statement or its printing: the rest of the script does not run.
    stopped: bool,
}

impl Run {
    /// Run one line's statements, and say whether the script goes on.
    fn line(&mut self, session: &mut session::Session, statements: line::Line, last: bool) -> bool {
        let unsettled = self.unsettled;
        let count = statements.len();
        for (at, statement) in statements.into_iter().enumerate() {
            let ran = interrupt::statement(session, |session| {
                statement.and_then(|statement| commands::run(session, &statement))
            });
            // A stopped statement prints nothing, a stopped print stops, and either ends the
            // script; the prompt goes on.
            let message = match ran {
                Some(Ok(output)) if print(&output) => continue,
                Some(Ok(_)) | None => return self.interrupted(),
                Some(Err(message)) => message,
            };
            self.unsettled = true;
            if message == "quit" {
                self.quit = true;
                return true;
            }
            eprintln!("r2s: {}", message);
            self.failed = true;
            if unsettled && !(last && at + 1 == count) {
                eprintln!("r2s: {}", line::UNSETTLED);
                return false;
            }
        }
        true
    }

    /// `^C` landed: the script ends here.
    fn interrupted(&mut self) -> bool {
        eprintln!("r2s: interrupted");
        self.stopped = true;
        self.failed = true;
        false
    }
}

/// Write a statement's output, stopping between chunks where `^C` has landed; whether all of it
/// was written. Its first chunk is always written, so a short answer is never cut.
fn print(output: &str) -> bool {
    const CHUNK: usize = 1 << 16;
    let mut out = std::io::stdout().lock();
    let mut rest = output.as_bytes();
    let mut first = true;
    while !rest.is_empty() {
        if !first && interrupt::pending() {
            return false;
        }
        first = false;
        let cut = match rest.len() <= CHUNK {
            true => rest.len(),
            false => {
                (rest[..CHUNK].iter().rposition(|byte| *byte == b'\n')).map_or(CHUNK, |at| at + 1)
            }
        };
        said(out.write_all(&rest[..cut]));
        rest = &rest[cut..];
    }
    true
}

/// The status a shell reports for a process SIGPIPE ended: radare2's and coreutils' when the reader
/// goes. Rust ignores SIGPIPE, so the write fails instead and this ends the process the same way.
const READER_GONE: i32 = 128 + 13;

/// Write to standard output.
fn emit(text: std::fmt::Arguments<'_>) {
    said(std::io::stdout().lock().write_fmt(text));
}

/// A write or flush of standard output; once its reader has gone nothing more can be said, so the
/// process ends.
fn said(written: std::io::Result<()>) {
    if let Err(error) = written {
        if error.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(READER_GONE);
        }
        eprintln!("r2s: {error}");
        std::process::exit(1);
    }
}
