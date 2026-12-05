use super::{Descriptor, HELP, Host, RawMap, Refusal, Request, Session, Space, Unstatic};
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
    opaque: *mut c_void,
    read: unsafe extern "C" fn(*mut c_void, u32, u64, *mut u8, usize) -> isize,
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

// core.c asserts the same layout: six u64, seven pointers and four u32, padded only at the end.
const THREADS: usize = 6 * 8 + 7 * size_of::<usize>() + 3 * 4;
const _: () = assert!(std::mem::offset_of!(Call, threads) == THREADS);
const _: () = assert!(size_of::<Call>() == (THREADS + 4).next_multiple_of(align_of::<Call>()));

impl Host for Call {
    fn read(&mut self, space: Space, address: u64, size: usize) -> Result<Vec<u8>, String> {
        let mut bytes = vec![0; size];
        let kind = match space {
            Space::File => 0,
            Space::Mapped => 1,
            Space::LoaderInput => 2,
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
// outlives the call, which joins every reader before it returns.
unsafe impl Send for Break {}
unsafe impl Sync for Break {}

impl Break {
    fn read(&self) -> bool {
        unsafe { (self.read)(self.context) }
    }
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
extern "C" fn r2s_host_new() -> *mut Session {
    Box::into_raw(Box::new(Session::default()))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn r2s_host_free(session: *mut Session) {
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

#[unsafe(no_mangle)]
unsafe extern "C" fn r2s_host_run(
    session: *mut Session,
    input: *mut Call,
    output: *mut *mut c_char,
) -> i32 {
    if output.is_null() {
        return 1;
    }
    unsafe { output.write(ptr::null_mut()) };
    let mut requested = String::new();
    let result = catch_unwind(AssertUnwindSafe(|| {
        let session = unsafe { session.as_mut() }.ok_or("missing engine session")?;
        let call = unsafe { input.as_mut() }.ok_or("missing radare2 request")?;
        let mode = string(call.mode)?;
        requested.clone_from(&mode);
        if mode.ends_with('?') {
            return Ok(HELP.to_owned());
        }
        let request = Request {
            target: Descriptor {
                id: string(call.identity)?,
                size: call.size,
                arch: string(call.arch)?,
                bits: call.bits,
                big_endian: call.flags & 1 != 0,
                virtual_io: call.flags & 2 != 0,
                base: call.base,
                raw_map: (call.flags & 4 != 0).then_some(RawMap {
                    start: call.map_start,
                    size: call.map_size,
                    permissions: (call.flags >> 3) & 7,
                }),
                relocation_cache: call.flags & 64 != 0,
                unstatic: [
                    (128, Unstatic::Debugging),
                    (256, Unstatic::Masked),
                    (512, Unstatic::WordAddressed),
                ]
                .into_iter()
                .find_map(|(bit, unstatic)| (call.flags & bit != 0).then_some(unstatic)),
            },
            seek: call.seek,
            entry: (call.entry != u64::MAX).then_some(call.entry),
            mode,
            count: (call.count != 0).then_some(call.count as usize),
            threads: call.threads as usize,
        };
        session.run(request, call)
    }))
    .unwrap_or_else(|_| Err(Refusal::from("r2s engine panicked while answering radare2")));
    let notes = unsafe { session.as_ref() }.map(Session::notes);
    let result = super::answered(&requested, result, notes.unwrap_or_default());
    let (status, text) = match result {
        Ok(text) => (0, text),
        Err(error) => (1, error),
    };
    unsafe { output.write(owned(text)) };
    status
}
