//! `^C` stops the line running and the session goes on; at an idle prompt it ends the shell
//! (D689). The vim case reads radare2's test bins, so it is run by name.

#![cfg(all(feature = "sleigh", unix))]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

const HASHES: &str = "tests/coverage/pinned/hashes_gcc_x64_O2";
/// `fnv1a32`.
const FNV1A32: u64 = 0x401330;
/// A cold `pdd` here takes minutes: a stop always lands inside it.
const VIM_SLOW: u64 = 0x1d52a0;

fn fixture(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

/// radare2's vim: under `R2S_TESTBINS` (radare2-testbins, as CI fetches it), else under
/// `../radare2/test/bins` beside this tree.
fn vim() -> PathBuf {
    let bins = std::env::var_os("R2S_TESTBINS")
        .map_or_else(|| fixture("../radare2/test/bins"), PathBuf::from);
    bins.join("elf/vim")
}

fn spawn(binary: &PathBuf, args: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_r2s"))
        .args(args)
        .arg(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the shell runs")
}

fn interrupt(child: &Child) {
    let sent = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(sent.success());
}

/// Read stdout until a line equal to `marker`.
fn until(stdout: &mut BufReader<ChildStdout>, marker: &str) {
    let mut line = String::new();
    loop {
        line.clear();
        let read = stdout.read_line(&mut line).expect("stdout reads");
        assert!(read > 0, "the shell ended before {marker}");
        if line.trim_end() == marker {
            return;
        }
    }
}

fn fresh(binary: &PathBuf, script: &str) -> String {
    let done = Command::new(env!("CARGO_BIN_EXE_r2s"))
        .args(["-q", "-c", script])
        .arg(binary)
        .output()
        .expect("the shell runs");
    assert!(done.status.success(), "{done:?}");
    String::from_utf8_lossy(&done.stdout).into_owned()
}

/// `^C` anywhere in a running line ends that line, never the session, and the session's next
/// answer is a fresh session's. Where the stop lands in `pdd` is the engine's to test (control.rs).
#[test]
fn after_a_stop_the_session_answers_as_a_fresh_one() {
    let binary = fixture(HASHES);
    let asked = format!("pdd @ {FNV1A32:#x}");
    let mut shell = spawn(&binary, &["-q"]);
    let mut stdin = shell.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(shell.stdout.take().expect("stdout"));
    // `go` is printed inside the line, so the signal lands in `pdd`, after it, or before `never`.
    writeln!(stdin, "?e go; {asked}; ?e never").expect("the shell reads");
    until(&mut stdout, "go");
    interrupt(&shell);
    writeln!(stdin, "?e after\n{asked}\nq").expect("the shell reads");
    let mut said = String::new();
    stdout.read_to_string(&mut said).expect("stdout reads");
    let mut errors = String::new();
    let mut stderr = shell.stderr.take().expect("stderr");
    stderr.read_to_string(&mut errors).expect("stderr reads");
    assert!(shell.wait().expect("it ends").success(), "{errors}");
    assert_eq!(errors, "r2s: interrupted\n");
    let answer = fresh(&binary, &asked);
    // Stopped in `pdd`, it printed nothing; stopped after it, its whole answer, which is fresh.
    let first = match said.starts_with("after\n") {
        true => String::new(),
        false => answer.clone(),
    };
    assert_eq!(said, format!("{first}after\n{answer}"));
}

/// A stop lands within a bound of `^C` and the session goes on; `-qc` ends there, with SIGINT's status.
#[test]
#[ignore = "reads radare2's vim (R2S_TESTBINS); run by name (D689's gate)"]
fn a_stop_mid_request_returns_promptly_and_qc_exits_as_sigint() {
    let binary = vim();
    assert!(binary.exists(), "{} is absent", binary.display());
    let asked = format!("pdd @ {VIM_SLOW:#x}");
    let mut shell = spawn(&binary, &["-q"]);
    let mut stdin = shell.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(shell.stdout.take().expect("stdout"));
    writeln!(stdin, "?e go; {asked}").expect("the shell reads");
    until(&mut stdout, "go");
    let sent = Instant::now();
    interrupt(&shell);
    let mut stderr = BufReader::new(shell.stderr.take().expect("stderr"));
    let mut line = String::new();
    stderr.read_line(&mut line).expect("stderr reads");
    let took = sent.elapsed();
    assert_eq!(line.trim_end(), "r2s: interrupted");
    // The release gate is 0.5 s (ROADMAP D689); an unoptimised build gets room.
    assert!(took < Duration::from_secs(5), "{took:?}");
    writeln!(stdin, "?e after\nq").expect("the session goes on");
    let mut said = String::new();
    stdout.read_to_string(&mut said).expect("stdout reads");
    assert_eq!(said, "after\n");
    assert!(shell.wait().expect("it ends").success());

    let mut batch = spawn(&binary, &["-q", "-c", &format!("?e go; {asked}; ?e never")]);
    let mut stdout = BufReader::new(batch.stdout.take().expect("stdout"));
    until(&mut stdout, "go");
    interrupt(&batch);
    let mut said = String::new();
    stdout.read_to_string(&mut said).expect("stdout reads");
    assert_eq!(said, "", "the rest of the script ran");
    assert_eq!(batch.wait().expect("it ends").code(), Some(130));
}

/// Between statements `^C` ends the shell, as before.
#[test]
fn sigint_at_an_idle_prompt_ends_the_shell() {
    let mut shell = spawn(&fixture(HASHES), &["-q"]);
    let mut stdin = shell.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(shell.stdout.take().expect("stdout"));
    writeln!(stdin, "?e go").expect("the shell reads");
    until(&mut stdout, "go");
    // "go" prints while the line still runs; a SIGINT landing then stops only that line.
    let deadline = Instant::now() + Duration::from_secs(10);
    let ended = loop {
        interrupt(&shell);
        std::thread::sleep(Duration::from_millis(100));
        if let Some(status) = shell.try_wait().expect("the shell is waited on") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "SIGINT at the idle prompt never ended the shell"
        );
    };
    assert_eq!(ended.code(), Some(130));
}
