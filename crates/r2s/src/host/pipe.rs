//! A short-lived r2pipe client borrows the core; a local worker owns the engine.

use super::{BYTE_BUDGET, Descriptor, HELP, RawMap, ReadHost, Request, Session, Space, json};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::ops::Range;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const FRAME_BUDGET: usize = BYTE_BUDGET + 1024 * 1024;
const CHUNK: usize = 0x4000;
const TIMEOUT: Duration = Duration::from_secs(300);
const WORKER_SOCKET: &str = "worker-v2";
type Answer<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Serialize, Deserialize)]
enum CommandFrame {
    Decompile(Box<Request>),
    Stop,
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Read(Space, u64, usize),
    Done(Result<String, String>, bool, u64),
}

pub fn dispatch() -> bool {
    let mut args = std::env::args_os().skip(1);
    let Some(command) = args.next() else {
        return false;
    };
    let result = match command.to_str() {
        Some("--r2-setup") => setup(),
        Some("--r2-worker") => with_path(args.next().as_deref(), worker),
        Some("--r2-pipe") => {
            let path = args.next();
            let mode = args.next();
            with_path(path.as_deref(), |dir| {
                publish(
                    dir,
                    mode.as_deref()
                        .and_then(std::ffi::OsStr::to_str)
                        .unwrap_or(""),
                )
            })
        }
        _ => return false,
    };
    if let Err(error) = result {
        eprintln!("r2s: {error}");
        std::process::exit(1);
    }
    true
}

fn with_path(path: Option<&std::ffi::OsStr>, run: impl FnOnce(&Path) -> Answer<()>) -> Answer<()> {
    run(Path::new(path.ok_or("missing worker directory")?))
}

fn script_path(path: &Path) -> Answer<&str> {
    path.to_str()
        .filter(|value| {
            value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        })
        .ok_or_else(|| format!("unsupported shell path {}", path.display()).into())
}

fn setup() -> Answer<()> {
    let executable = std::env::current_exe()?;
    let executable = script_path(&executable)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    // A short absolute path fits the Unix socket limit even when TMPDIR does not.
    let directory = Path::new("/tmp").join(format!("r2s-{}-{now:x}", std::process::id()));
    let dir = script_path(&directory)?;
    DirBuilder::new().mode(0o700).create(&directory)?;
    for mode in ["", "j", "jb", "o", "a", "c", "*", "l", "t"] {
        let wire_mode = if mode == "*" {
            "comment"
        } else if mode.is_empty() {
            "plain"
        } else {
            mode
        };
        println!(
            "$r2sdc{mode}='#!pipe -e {executable} --r2-pipe {dir} {wire_mode}; cat {dir}/result; rm {dir}/result'"
        );
    }
    println!("$r2sdchelp=base64:{}", STANDARD.encode(HELP));
    println!("$r2sdcstop='#!pipe -e {executable} --r2-pipe {dir} stop'");
    println!("e cmd.pdc=$r2sdc");
    Ok(())
}

fn write_frame<T: Serialize>(stream: &mut UnixStream, message: &T) -> Answer<()> {
    let bytes = postcard::to_stdvec(message)?;
    if bytes.len() > FRAME_BUDGET {
        return Err("message exceeds the worker frame budget".into());
    }
    stream.write_all(&(bytes.len() as u32).to_le_bytes())?;
    stream.write_all(&bytes)?;
    Ok(())
}

fn read_frame<T: DeserializeOwned>(stream: &mut UnixStream) -> Answer<T> {
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix)?;
    let len = u32::from_le_bytes(prefix) as usize;
    if len > FRAME_BUDGET {
        return Err("message exceeds the worker frame budget".into());
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    Ok(postcard::from_bytes(&bytes)?)
}

fn worker(dir: &Path) -> Answer<()> {
    let socket = dir.join(WORKER_SOCKET);
    let listener = UnixListener::bind(&socket)?;
    let _socket = SocketCleanup(socket);
    let mut session = Session::default();
    loop {
        let mut fd = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        match unsafe { libc::poll(&mut fd, 1, TIMEOUT.as_millis() as i32) } {
            0 => break,
            -1 => {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error.into());
            }
            _ => {}
        }
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        match serve(&mut stream, &mut session) {
            Ok(true) => break,
            Ok(false) => {}
            Err(error) => eprintln!("r2s worker: {error}"),
        }
    }
    Ok(())
}

struct SocketCleanup(std::path::PathBuf);

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn serve(stream: &mut UnixStream, session: &mut Session) -> Answer<bool> {
    let command = read_frame(stream)?;
    let CommandFrame::Decompile(request) = command else {
        write_frame(stream, &Reply::Done(Ok(String::new()), false, 0))?;
        return Ok(true);
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        session.run(*request, &mut RemoteRead(stream))
    }))
    .unwrap_or_else(|_| {
        *session = Session::default();
        Err("r2s engine panicked while answering radare2".into())
    });
    let built = session.loaded.as_ref().map_or(0, |loaded| {
        loaded.program.analysis_stats().rendered.computed
    });
    write_frame(stream, &Reply::Done(result, session.reused, built))?;
    Ok(false)
}

struct RemoteRead<'a>(&'a mut UnixStream);

impl ReadHost for RemoteRead<'_> {
    fn read(&mut self, space: Space, address: u64, count: usize) -> Result<Vec<u8>, String> {
        write_frame(self.0, &Reply::Read(space, address, count))
            .map_err(|error| error.to_string())?;
        read_frame(self.0).map_err(|error| error.to_string())?
    }
}

fn lock_worker(dir: &Path) -> Answer<File> {
    let directory = File::open(dir)?;
    // The directory inode survives until every waiter has released its lock.
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(directory)
}

fn remove_stale_socket(socket: &Path) -> Answer<()> {
    match fs::symlink_metadata(socket) {
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(socket)?,
        Ok(_) => return Err("worker socket path is not a socket".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn connect(dir: &Path) -> Answer<UnixStream> {
    let _lock = lock_worker(dir)?;
    let socket = dir.join(WORKER_SOCKET);
    let stream = match UnixStream::connect(&socket) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            if error.kind() == std::io::ErrorKind::ConnectionRefused {
                remove_stale_socket(&socket)?;
            }
            let log = OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("worker.log"))?;
            let mut child = Command::new(std::env::current_exe()?)
                .arg("--r2-worker")
                .arg(dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(log)
                .env_remove("R2PIPE_IN")
                .env_remove("R2PIPE_OUT")
                .spawn()?;
            let start = Instant::now();
            loop {
                if let Ok(stream) = UnixStream::connect(&socket) {
                    break stream;
                }
                if let Some(status) = child.try_wait()? {
                    return Err(
                        format!("worker exited before accepting a request ({status})").into(),
                    );
                }
                if start.elapsed() > Duration::from_secs(2) {
                    child.kill()?;
                    let _ = child.wait();
                    return Err("worker startup timed out".into());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        Err(error) => return Err(error.into()),
    };
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    Ok(stream)
}

fn publish(dir: &Path, mode: &str) -> Answer<()> {
    let mut pipe = Pipe::attach()?;
    let owner = number(&pipe.command("?v $p")?)?;
    claim(dir, owner)?;
    let path = dir.join("result");
    if mode == "stop" {
        let _lock = lock_worker(dir)?;
        let socket = dir.join(WORKER_SOCKET);
        match UnixStream::connect(&socket) {
            Ok(mut stream) => {
                write_frame(&mut stream, &CommandFrame::Stop)?;
                let _: Reply = read_frame(&mut stream)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                remove_stale_socket(&socket)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(dir.join("worker.log"));
        let _ = fs::remove_file(dir.join("owner"));
        // The worker removes the socket when its listener closes.
        for _ in 0..50 {
            match fs::remove_dir(dir) {
                Ok(()) => break,
                Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error.into()),
            }
        }
        return Ok(());
    }
    let mode = match mode {
        "comment" => "*",
        "plain" => "",
        mode => mode,
    };
    let mut file = File::create(path)?;
    match request(dir, mode, &mut pipe) {
        Ok(output) => file.write_all(output.as_bytes())?,
        Err(error) => {
            let log = fs::read_to_string(dir.join("worker.log")).unwrap_or_default();
            let message = if log.trim().is_empty() {
                format!("r2s: {error}")
            } else {
                format!("r2s: {error}. {}", log.trim())
            };
            eprintln!("{message}");
            if matches!(mode, "j" | "jb") {
                file.write_all(json(&message, Vec::new())?.as_bytes())?;
            } else {
                writeln!(file, "{message}")?;
            }
        }
    }
    Ok(())
}

fn claim(dir: &Path, owner: u64) -> Answer<()> {
    let marker = dir.join("owner");
    match OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&marker)
    {
        Ok(mut file) => write!(file, "{owner}")?,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if fs::read_to_string(marker)? != owner.to_string() {
                return Err("this worker setup belongs to another radare2 process".into());
            }
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn request(dir: &Path, mode: &str, pipe: &mut Pipe) -> Answer<String> {
    let request = pipe
        .context(mode)
        .map_err(|e| format!("reading radare2 context: {e}"))?;
    let mut stream = connect(dir)?;
    write_frame(&mut stream, &CommandFrame::Decompile(Box::new(request)))
        .map_err(|e| format!("sending request to worker: {e}"))?;
    loop {
        match read_frame(&mut stream).map_err(|e| format!("receiving worker reply: {e}"))? {
            Reply::Read(space, address, count) => {
                let bytes = pipe
                    .read(space, address, count)
                    .map_err(|error| error.to_string());
                write_frame(&mut stream, &bytes)?;
            }
            Reply::Done(result, reused, built) => {
                if std::env::var_os("R2S_HOST_STATS").is_some() {
                    eprintln!(
                        "r2s worker: query state {}, render queries computed {built}",
                        if reused { "reused" } else { "new" }
                    );
                }
                return Ok(result?);
            }
        }
    }
}

struct Pipe {
    input: BufReader<File>,
    output: File,
    mapped: Vec<Range<u64>>,
    size: u64,
    va: bool,
}

#[derive(Deserialize)]
struct DescriptorInfo {
    raised: bool,
    fd: i32,
    uri: String,
    size: u64,
}

#[derive(Deserialize)]
struct BinInfo {
    #[serde(default)]
    bintype: String,
}

#[derive(Deserialize)]
struct IoMap {
    from: u64,
    to: u64,
    perm: String,
}

#[derive(Deserialize)]
struct FunctionInfo {
    addr: u64,
}

fn readable_ranges(maps: &[IoMap]) -> Vec<Range<u64>> {
    let mut ranges: Vec<Range<u64>> = Vec::new();
    for map in maps {
        let end = map.to.saturating_add(1);
        if let Some(last) = ranges.last_mut()
            && map.from <= last.end
        {
            last.end = last.end.max(end);
        } else {
            ranges.push(map.from..end);
        }
    }
    ranges
}

fn raw_mapping(maps: &[IoMap], seek: u64) -> Answer<RawMap> {
    let mut candidates = maps.iter().filter(|map| map.from <= seek && seek <= map.to);
    let map = candidates
        .next()
        .ok_or("no mapped bytes at the current seek")?;
    if candidates.next().is_some() {
        return Err("overlapping maps at the raw seek".into());
    }
    let size = map
        .to
        .checked_sub(map.from)
        .and_then(|len| len.checked_add(1))
        .ok_or("invalid map bounds")?;
    Ok(RawMap {
        start: map.from,
        size,
        permissions: (u32::from(map.perm.contains('r')) << 2)
            | (u32::from(map.perm.contains('w')) << 1)
            | u32::from(map.perm.contains('x')),
    })
}

impl Pipe {
    fn attach() -> Answer<Self> {
        fn fd(name: &str) -> Answer<i32> {
            let fd = std::env::var(name)?.parse()?;
            if fd < 3 {
                return Err(format!("invalid {name} descriptor").into());
            }
            // A resident worker must not keep the calling core's pipes open.
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(fd)
        }
        let input = fd("R2PIPE_IN")?;
        let output = fd("R2PIPE_OUT")?;
        if input == output {
            return Err("r2pipe input and output share a descriptor".into());
        }
        // The pipe launcher gives this process these descriptors.
        let input = BufReader::new(unsafe { File::from_raw_fd(input) });
        let output = unsafe { File::from_raw_fd(output) };
        Ok(Self {
            input,
            output,
            mapped: Vec::new(),
            size: 0,
            va: false,
        })
    }

    fn command(&mut self, command: &str) -> Answer<String> {
        self.output.write_all(format!("{command}\0").as_bytes())?;
        let mut bytes = Vec::new();
        (&mut self.input)
            .take(FRAME_BUDGET as u64)
            .read_until(0, &mut bytes)?;
        if bytes.pop() != Some(0) {
            return Err("incomplete r2pipe reply".into());
        }
        Ok(String::from_utf8(bytes)?.trim().to_owned())
    }

    fn context(&mut self, mode: &str) -> Answer<Request> {
        let seek = number(&self.command("s")?)?;
        let files: Vec<DescriptorInfo> = serde_json::from_str(&self.command("oj")?)?;
        let selected = files
            .into_iter()
            .find(|desc| desc.raised)
            .ok_or("no current RIO descriptor")?;
        self.size = selected.size;
        self.va = self.command("e io.va")? == "true";
        let info: BinInfo = serde_json::from_str(&self.command("iIj")?)?;
        if self.command("e cfg.debug")? == "true" {
            return Err("r2s needs a static, byte-addressed I/O view".into());
        }
        let raw_map = if self.va {
            let mut maps: Vec<IoMap> = serde_json::from_str(&self.command("omj")?)?;
            maps.sort_by_key(|map| map.from);
            self.mapped = readable_ranges(&maps);
            info.bintype
                .is_empty()
                .then(|| raw_mapping(&maps, seek))
                .transpose()?
        } else {
            info.bintype.is_empty().then_some(RawMap {
                start: 0,
                size: self.size,
                permissions: 5,
            })
        };
        let functions: Vec<FunctionInfo> =
            serde_json::from_str(&self.command("afij")?).unwrap_or_default();
        let target = Descriptor {
            id: format!("{}:{}", selected.fd, selected.uri),
            size: selected.size,
            arch: self.command("e asm.arch")?,
            bits: self.command("e asm.bits")?.parse()?,
            big_endian: self.command("e cfg.bigendian")? == "true",
            base: number(&self.command("e bin.baddr")?)?,
            virtual_io: self.va,
            raw_map,
            relocation_cache: self.command("e bin.cache")? == "true",
        };
        Ok(Request {
            target,
            seek,
            entry: functions.first().map(|f| f.addr),
            mode: mode.into(),
            count: None,
        })
    }

    fn read(&mut self, space: Space, address: u64, size: usize) -> Answer<Vec<u8>> {
        let end = address
            .checked_add(size as u64)
            .ok_or("read overflows the address space")?;
        let physical = matches!(space, Space::File) || !self.va;
        if size > BYTE_BUDGET || (physical && end > self.size) {
            return Err("read exceeds the selected descriptor".into());
        }
        let before = self.mapped.partition_point(|range| range.start <= address);
        if !physical && (before == 0 || self.mapped[before - 1].end < end) {
            return Err(format!("incomplete mapped range at {address:#x}").into());
        }
        let view = if physical {
            " @e:io.va=false"
        } else if matches!(space, Space::LoaderInput) {
            " @e:io.overlay=false"
        } else {
            ""
        };
        let mut bytes = Vec::with_capacity(size);
        for offset in (0..size).step_by(CHUNK) {
            let count = CHUNK.min(size - offset);
            let at = address + offset as u64;
            let answer = self.command(&format!("p8 {count} @ {at:#x}{view}"))?;
            if answer.len() != count * 2 {
                return Err(format!("short read at {at:#x}").into());
            }
            bytes.extend(hex::decode(answer)?);
        }
        Ok(bytes)
    }
}

fn number(value: &str) -> Answer<u64> {
    if let Some(hex) = value.strip_prefix("0x") {
        Ok(u64::from_str_radix(hex, 16)?)
    } else {
        Ok(value.parse()?)
    }
}
