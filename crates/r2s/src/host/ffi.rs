use super::engine::{Engine, PANICKED};
use super::{
    Backing, Body, Descriptor, HELP, Host, Piece, RawMap, Refusal, Request, Space, Unstatic,
};
use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

#[repr(C)]
struct Call {
    size: u64,
    seek: u64,
    entry: u64,
    base: u64,
    map_start: u64,
    map_size: u64,
    written_count: u64,
    cached_count: u64,
    fd: i64,
    /// `[offset, size]` pairs radare2's descriptors were written at since the last call.
    written: *const u64,
    /// `[address, size]` pairs radare2's I/O cache holds.
    cached: *const u64,
    opaque: *mut c_void,
    read: unsafe extern "C" fn(*mut c_void, u32, u64, *mut u8, usize) -> isize,
    pieces: unsafe extern "C" fn(*mut c_void, u64, u64, *mut RawPiece, usize) -> isize,
    breaking: *const c_void,
    breaked: unsafe extern "C" fn(*const c_void) -> bool,
    identity: *const c_char,
    arch: *const c_char,
    mode: *const c_char,
    bits: u32,
    flags: u32,
    count: u32,
    threads: u32,
}

// core.c asserts the same layout: nine 64-bit integers, ten pointers and four u32, padded only at
// the end.
const THREADS: usize = 9 * 8 + 10 * size_of::<usize>() + 3 * 4;
const _: () = assert!(std::mem::offset_of!(Call, threads) == THREADS);
const _: () = assert!(size_of::<Call>() == (THREADS + 4).next_multiple_of(align_of::<Call>()));

/// One of radare2's maps over a range, as core.c's `R2sPiece` states it: `fd` -1 where none.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawPiece {
    at: u64,
    size: u64,
    offset: u64,
    fd: i64,
    map: u64,
    /// 1 over radare2's null:// zero fill.
    zero: u64,
}

const _: () = assert!(size_of::<RawPiece>() == 48);

/// `Call.flags`'s bits, owned here: core.c ORs these exports and reads no literal of its own.
#[unsafe(no_mangle)]
static R2S_CALL_BIG_ENDIAN: u32 = 1;
#[unsafe(no_mangle)]
static R2S_CALL_VIRTUAL_IO: u32 = 2;
#[unsafe(no_mangle)]
static R2S_CALL_RAW_MAP: u32 = 4;
/// The raw map's `R_PERM_RWX` bits sit at this shift.
#[unsafe(no_mangle)]
static R2S_CALL_PERMISSIONS_SHIFT: u32 = 3;
#[unsafe(no_mangle)]
static R2S_CALL_BIN_CACHE: u32 = 64;
#[unsafe(no_mangle)]
static R2S_CALL_DEBUGGING: u32 = 128;
#[unsafe(no_mangle)]
static R2S_CALL_MASKED: u32 = 256;
#[unsafe(no_mangle)]
static R2S_CALL_WORD_ADDRESSED: u32 = 512;
/// The permission field, three bits wide.
const PERMISSIONS: u32 = 0b111;

impl Host for Call {
    fn read(&mut self, space: Space, address: u64, size: usize) -> Result<Vec<u8>, String> {
        let mut bytes = vec![0; size];
        let kind = match space {
            Space::File => 0,
            Space::Mapped => 1,
        };
        // The caller owns opaque for the duration of this synchronous call.
        let result = unsafe { (self.read)(self.opaque, kind, address, bytes.as_mut_ptr(), size) };
        let count = usize::try_from(result)
            .ok()
            .filter(|&count| count <= size)
            .ok_or_else(|| format!("radare2 could not read {address:#x}"))?;
        bytes.truncate(count);
        Ok(bytes)
    }

    fn pieces(&mut self, address: u64, size: u64) -> Result<Vec<Piece>, String> {
        let mut raw = vec![RawPiece::default(); 8];
        loop {
            // As `read`: the caller owns opaque, and `raw` holds `raw.len()` pieces.
            let count =
                unsafe { (self.pieces)(self.opaque, address, size, raw.as_mut_ptr(), raw.len()) };
            let count = usize::try_from(count)
                .map_err(|_| format!("radare2 could not list its maps at {address:#x}"))?;
            if count <= raw.len() {
                raw.truncate(count);
                break;
            }
            raw.resize(count, RawPiece::default());
        }
        Ok(raw
            .into_iter()
            .map(|piece| Piece {
                at: piece.at,
                size: piece.size,
                backing: (piece.fd >= 0).then_some(Backing {
                    fd: piece.fd,
                    offset: piece.offset,
                }),
                map: piece.map,
                zero: piece.zero != 0,
            })
            .collect())
    }

    fn breaking(&self) -> impl Fn() -> bool + Send + Sync + use<> {
        let flag = Break {
            context: self.breaking,
            read: self.breaked,
        };
        move || flag.read()
    }
}

/// The calling console's break flag and its reader, which calls nothing in radare2.
struct Break {
    context: *const c_void,
    read: unsafe extern "C" fn(*const c_void) -> bool,
}

// radare2's ^C handler and iaito's cancel write the flag from other threads; the console
// outlives the call, and the engine thread drops every reader before the call returns.
unsafe impl Send for Break {}
unsafe impl Sync for Break {}

impl Break {
    fn read(&self) -> bool {
        unsafe { (self.read)(self.context) }
    }
}

impl Call {
    /// The request radare2's call states, its flags decoded by the bits exported above.
    fn request(&self, mode: String) -> Result<Request, String> {
        let set = |bit: u32| self.flags & bit != 0;
        let unstatic = [
            (R2S_CALL_DEBUGGING, Unstatic::Debugging),
            (R2S_CALL_MASKED, Unstatic::Masked),
            (R2S_CALL_WORD_ADDRESSED, Unstatic::WordAddressed),
        ];
        Ok(Request {
            target: Descriptor {
                id: string(self.identity)?,
                fd: self.fd,
                size: self.size,
                arch: string(self.arch)?,
                bits: self.bits,
                big_endian: set(R2S_CALL_BIG_ENDIAN),
                virtual_io: set(R2S_CALL_VIRTUAL_IO),
                base: self.base,
                raw_map: set(R2S_CALL_RAW_MAP).then_some(RawMap {
                    start: self.map_start,
                    size: self.map_size,
                    permissions: (self.flags >> R2S_CALL_PERMISSIONS_SHIFT) & PERMISSIONS,
                }),
                relocation_cache: set(R2S_CALL_BIN_CACHE),
                unstatic: (unstatic.into_iter())
                    .find_map(|(bit, unstatic)| set(bit).then_some(unstatic)),
            },
            seek: self.seek,
            entry: (self.entry != u64::MAX).then_some(self.entry),
            mode,
            count: (self.count != 0).then_some(self.count as usize),
            threads: self.threads as usize,
            cached: ranges(self.cached, self.cached_count)?,
        })
    }

    /// The descriptor offsets radare2 wrote at since the last call.
    fn written(&self) -> Result<Vec<std::ops::Range<u64>>, String> {
        ranges(self.written, self.written_count)
    }
}

/// `count` `[start, size]` pairs lent by core.c, as ranges; a range past the address space ends there.
fn ranges(pairs: *const u64, count: u64) -> Result<Vec<std::ops::Range<u64>>, String> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let count = usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(2))
        .filter(|_| !pairs.is_null())
        .ok_or("missing radare2 write ranges")?;
    // core.c lends `count` pairs for the duration of this call.
    let pairs = unsafe { std::slice::from_raw_parts(pairs, count) };
    Ok((pairs.as_chunks::<2>().0.iter())
        .map(|&[start, size]| start..start.saturating_add(size))
        .collect())
}

fn string(value: *const c_char) -> Result<String, String> {
    if value.is_null() {
        return Err("missing radare2 request field".into());
    }
    // Call fields are NUL-terminated strings lent by the C adapter.
    unsafe { CStr::from_ptr(value) }
        .to_str()
        .map(str::to_owned)
        .map_err(|error| error.to_string())
}

const VERSION: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

/// The plugin's version for radare2's listing, from Cargo, NUL-terminated.
#[unsafe(no_mangle)]
static R2S_HOST_VERSION: [u8; VERSION.len()] = match VERSION.first_chunk() {
    Some(version) => *version,
    None => unreachable!(),
};

/// The most workers `r2s.threads` takes, for core.c's validation.
#[unsafe(no_mangle)]
static R2S_HOST_THREADS_MOST: u32 = {
    assert!(crate::threads::MOST <= u32::MAX as usize);
    crate::threads::MOST as u32
};

/// `r2s.threads`'s default, r2s's own; null with `width` set, else why there is none.
#[unsafe(no_mangle)]
unsafe extern "C" fn r2s_host_default_threads(width: *mut u32) -> *mut c_char {
    let default = crate::threads::default().and_then(|default| {
        u32::try_from(default).map_err(|_| format!("{default} workers exceed r2s.threads"))
    });
    match (default, unsafe { width.as_mut() }) {
        (Ok(default), Some(width)) => {
            *width = default;
            ptr::null_mut()
        }
        (Err(error), _) => owned(error),
        (Ok(_), None) => owned("missing r2s.threads width".into()),
    }
}

fn owned(text: String) -> *mut c_char {
    CString::new(text)
        .unwrap_or_else(|_| c"r2s response contains NUL".to_owned())
        .into_raw()
}

#[unsafe(no_mangle)]
extern "C" fn r2s_host_new() -> *mut Engine {
    crate::allocator::install();
    Box::into_raw(Box::new(Engine::default()))
}

/// Joins the engine thread, which drops the program there.
#[unsafe(no_mangle)]
unsafe extern "C" fn r2s_host_free(session: *mut Engine) {
    if !session.is_null() {
        drop(unsafe { Box::from_raw(session) });
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn r2s_host_str_free(text: *mut c_char) {
    if !text.is_null() {
        drop(unsafe { CString::from_raw(text) });
    }
}

/// Writes the answer, or the error radare2 logs, to `output`, and the notes radare2 logs beside it
/// to `aside` (one per line, null where none); each is freed with `r2s_host_str_free`.
#[unsafe(no_mangle)]
unsafe extern "C" fn r2s_host_run(
    session: *mut Engine,
    input: *mut Call,
    output: *mut *mut c_char,
    aside: *mut *mut c_char,
) -> i32 {
    if output.is_null() || aside.is_null() {
        return 1;
    }
    unsafe { output.write(ptr::null_mut()) };
    unsafe { aside.write(ptr::null_mut()) };
    let mut requested = String::new();
    let mut notes = Vec::new();
    let result = catch_unwind(AssertUnwindSafe(|| {
        let engine = unsafe { session.as_mut() }.ok_or("missing engine session")?;
        let call = unsafe { input.as_mut() }.ok_or("missing radare2 request")?;
        // Every call hands its writes over, whatever it answers.
        engine.wrote(call.written()?);
        let mode = string(call.mode)?;
        requested.clone_from(&mode);
        if mode.ends_with('?') {
            return Ok(Body::Text(HELP.to_owned()));
        }
        let request = call.request(mode)?;
        let answered = engine.run(request, call);
        notes = answered.notes;
        answered.result
    }))
    .unwrap_or_else(|_| Err(Refusal::from(PANICKED)));
    let said = super::said(&requested, result, notes);
    unsafe { output.write(owned(said.output)) };
    if !said.aside.is_empty() {
        debug_assert!(
            !said.aside.iter().any(|note| note.contains('\n')),
            "{:?}",
            said.aside
        );
        unsafe { aside.write(owned(said.aside.join("\n"))) };
    }
    said.status
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn unread(_: *mut c_void, _: u32, _: u64, _: *mut u8, _: usize) -> isize {
        -1
    }

    unsafe extern "C" fn unbroken(_: *const c_void) -> bool {
        false
    }

    unsafe extern "C" fn unlisted(
        _: *mut c_void,
        _: u64,
        _: u64,
        _: *mut RawPiece,
        _: usize,
    ) -> isize {
        -1
    }

    fn call(flags: u32) -> Call {
        Call {
            size: 64,
            seek: 0,
            entry: u64::MAX,
            base: 0,
            map_start: 0x1000,
            map_size: 64,
            written_count: 0,
            cached_count: 0,
            fd: 3,
            written: ptr::null(),
            cached: ptr::null(),
            opaque: ptr::null_mut(),
            read: unread,
            pieces: unlisted,
            breaking: ptr::null(),
            breaked: unbroken,
            identity: c"3:-1:0:malloc://64".as_ptr(),
            arch: c"x86".as_ptr(),
            mode: c"j".as_ptr(),
            bits: 64,
            flags,
            count: 0,
            threads: 1,
        }
    }

    /// Each exported bit decodes to its own field alone, and no two bits or the permission
    /// field overlap.
    #[test]
    fn each_call_flag_decodes_to_its_own_field() {
        let target = |flags| call(flags).request("j".into()).expect("a request").target;
        let plain = target(0);
        assert_eq!((plain.unstatic, plain.raw_map.as_ref()), (None, None));
        for (bit, unstatic) in [
            (R2S_CALL_DEBUGGING, Unstatic::Debugging),
            (R2S_CALL_MASKED, Unstatic::Masked),
            (R2S_CALL_WORD_ADDRESSED, Unstatic::WordAddressed),
        ] {
            let decoded = target(bit);
            assert_eq!(decoded.unstatic, Some(unstatic), "{bit}");
            assert_eq!(
                Descriptor {
                    unstatic: None,
                    ..decoded
                },
                plain,
                "{bit}"
            );
        }
        let fields = [
            (
                R2S_CALL_BIG_ENDIAN,
                Descriptor {
                    big_endian: true,
                    ..plain.clone()
                },
            ),
            (
                R2S_CALL_VIRTUAL_IO,
                Descriptor {
                    virtual_io: true,
                    ..plain.clone()
                },
            ),
            (
                R2S_CALL_BIN_CACHE,
                Descriptor {
                    relocation_cache: true,
                    ..plain.clone()
                },
            ),
        ];
        for (bit, expected) in fields {
            assert_eq!(target(bit), expected, "{bit}");
        }
        let raw = target(R2S_CALL_RAW_MAP | 5 << R2S_CALL_PERMISSIONS_SHIFT);
        let map = RawMap {
            start: 0x1000,
            size: 64,
            permissions: 5,
        };
        assert_eq!(
            raw,
            Descriptor {
                raw_map: Some(map),
                ..plain
            }
        );
        let field = PERMISSIONS << R2S_CALL_PERMISSIONS_SHIFT;
        let bits = [
            R2S_CALL_BIG_ENDIAN,
            R2S_CALL_VIRTUAL_IO,
            R2S_CALL_RAW_MAP,
            field,
            R2S_CALL_BIN_CACHE,
            R2S_CALL_DEBUGGING,
            R2S_CALL_MASKED,
            R2S_CALL_WORD_ADDRESSED,
        ];
        let union = bits.iter().fold(0, |union, bit| union | bit);
        assert_eq!(
            union.count_ones(),
            bits.iter().map(|bit| bit.count_ones()).sum::<u32>()
        );
    }
}
