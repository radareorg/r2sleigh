//! The target's C data model: `long`, pointers, plain `char`'s sign, `wchar_t`'s sign and width.
//! One cited row per architecture and [`CLibrary`] (doc/adr-call-boundary.md, "The C data model").

use crate::CLibrary;
use crate::types::{ScalarKind, Width};

/// What one target makes of the widths and signs a C spelling leaves open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CDataModel {
    /// The machine's address width: a pointer's storage.
    pub pointer_bits: u32,
    /// `long`'s bits; `None` where no row states them.
    pub long_bits: Option<u32>,
    /// `size_t`'s and `intptr_t`'s bits; `None` where no row states them.
    pub address_integer_bits: Option<u32>,
    /// The storage a `long double` occupies, where this model states it.
    pub long_double_bits: Option<u32>,
    /// `Signed` or `Unsigned`; `None` where no row states it.
    pub plain_char: Option<ScalarKind>,
    /// `wchar_t`'s sign and bits; `None` where no row states them.
    pub wide_char: Option<(ScalarKind, u32)>,
    /// The bits of the Linux kernel's `__kernel_mode_t` here ([`KERNEL_MODE_CITATION`]); `None` where no row states it.
    pub kernel_mode_bits: Option<u32>,
    /// The documents that state this row; empty for a model no row states.
    pub citation: &'static str,
}

impl CDataModel {
    /// The machine's address width alone, for a target no row lists: no `long`, `size_t`,
    /// sign or `long double` is stated, so a type spelled with one has no width (D832).
    pub const fn unstated(pointer_bits: u32) -> Self {
        Self {
            pointer_bits,
            long_bits: None,
            address_integer_bits: None,
            long_double_bits: None,
            plain_char: None,
            wide_char: None,
            kernel_mode_bits: None,
            citation: "",
        }
    }

    /// The cited row for an architecture, its address width and its C library.
    pub fn of(arch: &str, bits: u32, library: CLibrary) -> Option<&'static CDataModel> {
        use CLibrary::{Bionic, Glibc, LibSystem, Musl, Ucrt, Unknown};
        match (crate::family(arch), bits, library) {
            (Some("x86"), 64, Glibc | Bionic | Musl | LibSystem) => Some(&SYSV_X86_64),
            (Some("x86" | "arm"), 64, Ucrt) => Some(&MICROSOFT_LLP64),
            (Some("x86" | "arm"), 32, Ucrt) => Some(&MICROSOFT_ILP32),
            (Some("x86"), 32, Glibc | Bionic | Musl) => Some(&SYSV_I386),
            (Some("arm"), 64, Glibc | Bionic | Musl) => Some(&AAPCS64),
            (Some("arm"), 64, LibSystem) => Some(&APPLE_ARM64),
            (Some("arm"), 32, Glibc | Bionic | Musl) => Some(&AAPCS32),
            (Some("riscv"), 64, Glibc | Musl) => Some(&RISCV_LP64),
            (_, _, Glibc | Bionic | Musl | LibSystem | Ucrt | Unknown) => None,
        }
    }

    pub fn bits(&self, width: Width) -> Option<u32> {
        match width {
            Width::Bits(bits) => Some(bits),
            Width::Long => self.long_bits,
            Width::Pointer => self.address_integer_bits,
            Width::LongDouble => self.long_double_bits,
            Width::WideChar => self.wide_char.map(|(_, bits)| bits),
            Width::KernelMode => self.kernel_mode_bits,
            Width::Configured => self.long_bits.filter(|bits| *bits == 64),
        }
    }

    /// What a scalar's bits mean here: the kind itself, or the sign this model
    /// states for plain `char` and `wchar_t`.
    pub fn kind(&self, kind: ScalarKind) -> Option<ScalarKind> {
        match kind {
            ScalarKind::PlainChar => self.plain_char,
            ScalarKind::WideChar => self.wide_char.map(|(sign, _)| sign),
            stated => Some(stated),
        }
    }
}

const fn row(
    bits: (u32, u32),
    plain_char: ScalarKind,
    wide_char: (ScalarKind, u32),
    citation: &'static str,
) -> CDataModel {
    CDataModel {
        pointer_bits: bits.0,
        long_bits: Some(bits.1),
        address_integer_bits: Some(bits.0),
        long_double_bits: None,
        plain_char: Some(plain_char),
        wide_char: Some(wide_char),
        kernel_mode_bits: None,
        citation,
    }
}

use ScalarKind::{Signed, Unsigned};

/// Where each row's `kernel_mode_bits` is read from.
pub const KERNEL_MODE_CITATION: &str = "Linux include/uapi/asm-generic/posix_types.h: `typedef \
    unsigned int __kernel_mode_t`, overridden to `unsigned short` by \
    arch/x86/include/uapi/asm/posix_types_32.h and arch/arm/include/uapi/asm/posix_types.h; \
    bionic libc/include/sys/types.h: `typedef __kernel_mode_t __mode_t; typedef __mode_t mode_t`";

const SYSV_X86_64: CDataModel = CDataModel {
    kernel_mode_bits: Some(32),
    ..row(
        (64, 64),
        Signed,
        (Signed, 32),
        "System V AMD64 psABI 1.0, section 3.1.2, Figure 3.1 \"Scalar Types\": char is a signed \
         byte, long and pointers 8 bytes; wchar_t is int, the __WCHAR_TYPE__ of every \
         x86-64 Linux, Android and Darwin compiler (musl arch/x86_64/bits/alltypes.h.in at v1.2.4: \
         `TYPEDEF int wchar_t`)",
    )
};

const MICROSOFT_LLP64: CDataModel = row(
    (64, 32),
    Signed,
    (Unsigned, 16),
    "Microsoft, \"Data Type Ranges\" (the 32- and 64-bit compilers): char is signed by default \
     (/J makes it unsigned), long is 4 bytes, wchar_t is unsigned short (2 bytes); x64 and ARM64 \
     pointers are 8 bytes (\"Overview of ARM64 ABI conventions\": Windows ARM64 is LLP64)",
);

const MICROSOFT_ILP32: CDataModel = row(
    (32, 32),
    Signed,
    (Unsigned, 16),
    "Microsoft, \"Data Type Ranges\" (the 32- and 64-bit compilers): char is signed by default \
     (/J makes it unsigned), long is 4 bytes, wchar_t is unsigned short (2 bytes); x86 and ARM32 \
     pointers are 4 bytes",
);

const SYSV_I386: CDataModel = CDataModel {
    kernel_mode_bits: Some(16),
    ..row(
        (32, 32),
        Signed,
        (Signed, 32),
        "System V i386 psABI 1.1, \"Fundamental Types\": char is a signed byte, long and \
         pointers 4 bytes; wchar_t is a 32-bit signed integer, the __WCHAR_TYPE__ of every \
         i386 Linux and Android compiler (musl arch/i386/bits/alltypes.h.in at v1.2.4 types it \
         `__WCHAR_TYPE__`)",
    )
};

const AAPCS64: CDataModel = CDataModel {
    kernel_mode_bits: Some(32),
    ..row(
        (64, 64),
        Unsigned,
        (Unsigned, 32),
        "AAPCS64, \"Arm C and C++ language mappings\": char is an unsigned byte and wchar_t \
         an unsigned int; LP64 makes long and pointers 8 bytes (musl \
         arch/aarch64/bits/alltypes.h.in at v1.2.4: `TYPEDEF unsigned wchar_t`)",
    )
};

const APPLE_ARM64: CDataModel = row(
    (64, 64),
    Signed,
    (Signed, 32),
    "Apple, \"Writing ARM64 code for Apple platforms\": char and wchar_t are signed \
     types, where AAPCS64 makes them unsigned; wchar_t is 4 bytes, long and pointers 8",
);

const AAPCS32: CDataModel = CDataModel {
    kernel_mode_bits: Some(16),
    ..row(
        (32, 32),
        Unsigned,
        (Unsigned, 32),
        "AAPCS32, \"Arm C and C++ language mappings\": char is an unsigned byte and wchar_t \
         an unsigned int on Linux; long and pointers 4 bytes (musl \
         arch/arm/bits/alltypes.h.in at v1.2.4: `TYPEDEF unsigned wchar_t`)",
    )
};

const RISCV_LP64: CDataModel = CDataModel {
    kernel_mode_bits: Some(32),
    ..row(
        (64, 64),
        Unsigned,
        (Signed, 32),
        "RISC-V ELF psABI, \"C/C++ type details\": char is unsigned and wchar_t a signed \
         32-bit integer; LP64 makes long and pointers 8 bytes (musl \
         arch/riscv64/bits/alltypes.h.in at v1.2.4: `TYPEDEF int wchar_t`)",
    )
};
