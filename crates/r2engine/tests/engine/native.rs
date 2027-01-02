//! Decompiling from bytes and an address, with no radare2 in the process.

use crate::common;

use std::collections::{BTreeMap, BTreeSet};

use common::{NESTED_SWITCH, TABLE_SWITCH};

use r2abi::{CLibrary, ConventionId, Kernel, LibraryRows};
use r2engine::imports::{Imports, Linkage};

/// A test program's kernel and C library, as one container states both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Platform {
    Linux,
    Darwin,
    Windows,
    Unknown,
}

impl Platform {
    pub(crate) fn kernel(self) -> Kernel {
        match self {
            Self::Linux => Kernel::Linux,
            Self::Darwin => Kernel::Darwin,
            Self::Windows => Kernel::Windows,
            Self::Unknown => Kernel::Unknown,
        }
    }

    pub(crate) fn library(self) -> CLibrary {
        match self {
            Self::Linux => CLibrary::Glibc,
            Self::Darwin => CLibrary::LibSystem,
            Self::Windows => CLibrary::Ucrt,
            Self::Unknown => CLibrary::Unknown,
        }
    }
}
use r2engine::machine::Machine as Embedded;
use r2engine::native::{AloneProgram, NativeTarget, Program, convention_model, decompile};
use r2sleigh_lift::profile::{LanguageProfile, SpecStorage};
use r2source::{CanonicalStorageId, CanonicalStorageSpace, ConventionModel};
use r2ssa::{InstPayload, SSAOp};

const BASE: u64 = 0x1000;

/// mov eax, edi; add eax, esi; ret
const ADD_TWO: &[u8] = &[0x89, 0xf8, 0x01, 0xf0, 0xc3];

/// call 0x100a; ret -- with `add_two` at 0x100a.
const CALLER: &[u8] = &[
    0xe8, 0x05, 0x00, 0x00, 0x00, // 0x1000 call 0x100a
    0xc3, // 0x1005 ret
    0x00, 0x00, 0x00, 0x00, // padding to 0x100a
    0x89, 0xf8, 0x01, 0xf0, 0xc3, // 0x100a add_two
];

/// A thunk that hands back the address the call pushed, and a caller that
/// forms an address from it: `call 0x100b; lea rax, [rsi + 0x10]; ret` over
/// `mov rsi, [rsp]; ret`.
const PC_THUNK: &[u8] = &[
    0xe8, 0x06, 0x00, 0x00, 0x00, // 0x1000 call 0x100b
    0x48, 0x8d, 0x46, 0x10, // 0x1005 lea rax, [rsi + 0x10]
    0xc3, // 0x1009 ret
    0x90, // 0x100a padding
    0x48, 0x8b, 0x34, 0x24, // 0x100b mov rsi, [rsp]
    0xc3, // 0x100f ret
];

/// Every return sits behind the dispatch; before it the body keeps a local whose address escapes.
const SPILLED_SWITCH: &[u8] = &[
    0x48, 0x83, 0xec, 0x08, // 1000 sub rsp, 8
    0xc7, 0x04, 0x24, 0x07, 0x00, 0x00, 0x00, // 1004 mov dword [rsp], 7
    0x48, 0x89, 0xe0, // 100b mov rax, rsp
    0x48, 0x89, 0x04, 0x25, 0x00, 0x20, 0x00, 0x00, // 100e mov [0x2000], rax
    0x83, 0xe7, 0x03, // 1016 and edi, 3
    0xff, 0x24, 0xfd, 0x48, 0x10, 0x00, 0x00, // 1019 jmp [rdi*8 + 0x1048]
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x08, 0xc3, // 1020 case 0
    0xb8, 0x14, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x08, 0xc3, // 102a case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x08, 0xc3, // 1034 case 2
    0x8b, 0x04, 0x24, 0x48, 0x83, 0xc4, 0x08, 0xc3, // 103e case 3: return the local
    0x00, 0x00, // 1046 padding
    0x20, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1048 -> 0x1020
    0x2a, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1050 -> 0x102a
    0x34, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1058 -> 0x1034
    0x3e, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1060 -> 0x103e
];

/// One embedded machine with what the engine reads beside it.
struct Machine {
    embedded: Embedded,
    /// The name of the convention the platform defaults to.
    default: &'static str,
    /// Each convention the machine is tried under, by radare2's name for it:
    /// the default, and Microsoft x64 under the Windows toolchain's
    /// specification where the language has one and it differs.
    conventions: BTreeMap<&'static str, Under>,
    imports: Imports,
    declarations: r2abi::Declarations,
    /// The architecture family and address width the data model is read for.
    family: (String, u32),
    /// The platform's cited C data model, as the engine reads it (`CDataModel::of`).
    data_model: Option<&'static r2abi::CDataModel>,
}

/// One convention's model and the specification it reads.
struct Under {
    convention: std::sync::Arc<ConventionModel>,
    compiler: LanguageProfile,
}

impl Machine {
    fn new(sleigh: &str, family: &str, bits: u32) -> Self {
        Self::on(sleigh, family, bits, Platform::Unknown)
    }

    /// The machine as a platform's ABI describes it, beyond its conventions.
    fn on(sleigh: &str, family: &str, bits: u32, platform: Platform) -> Self {
        let embedded =
            Embedded::new(r2sleigh_lift::embedded_machine(sleigh).expect("embedded machine"));
        // A platform r2abi states no convention for (Windows on arm64, D832) has no model.
        let under = |platform: Platform, specification: &str| {
            let compiler = LanguageProfile::parse(specification).expect("parses");
            let id = ConventionId::default_for(family, bits, platform.kernel())?;
            let (kernel, library) = (platform.kernel(), platform.library());
            let model = convention_model(
                &embedded.arch,
                bits,
                (kernel, library, Default::default()),
                &compiler,
                id.row(),
            );
            Some(Under {
                convention: std::sync::Arc::new(model.expect("the convention's model")),
                compiler,
            })
        };
        // A Mach-O runs under the language's Apple compiler where it names one, as the engine picks it.
        let toolchain = match platform {
            Platform::Darwin => embedded
                .compiler_spec_of("apple")
                .unwrap_or(embedded.compiler_spec),
            _ => embedded.compiler_spec,
        };
        let default = under(platform, toolchain).expect("a convention");
        let name = default.convention.id.radare2_name();
        let mut conventions = BTreeMap::from([(name, default)]);
        let windows = embedded.compiler_spec_of("windows");
        let ms = windows.and_then(|windows| under(Platform::Windows, windows));
        if let Some(ms) = ms.filter(|ms| ms.convention.id.radare2_name() != name) {
            conventions.insert(ms.convention.id.radare2_name(), ms);
        }
        Self {
            embedded,
            default: name,
            conventions,
            imports: Imports::new(
                LibraryRows::embedded(platform.library()),
                platform.library(),
                Linkage::one_c_library(),
            ),
            declarations: r2abi::Declarations::default(),
            family: (family.to_owned(), bits),
            data_model: r2abi::CDataModel::of(family, bits, platform.library()),
        }
    }

    /// The machine reading glibc's rows, `extra` mangled names among them, under glibc's data model.
    fn glibc<const N: usize>(&mut self, extra: [&str; N]) {
        let mut rows = LibraryRows::embedded(CLibrary::Glibc);
        rows.read_mangled(extra);
        self.imports = Imports::new(rows, CLibrary::Glibc, Linkage::one_c_library());
        let (family, bits) = &self.family;
        self.data_model = r2abi::CDataModel::of(family, *bits, CLibrary::Glibc);
    }

    /// The machine under its default convention.
    fn target(&self) -> NativeTarget<'_> {
        self.under(self.default)
    }

    /// The machine under one named convention.
    fn under(&self, name: &str) -> NativeTarget<'_> {
        let under = &self.conventions[name];
        NativeTarget {
            arch: self.embedded.tables(),
            decoder: Some(&self.embedded.disasm),
            program_counter: self.embedded.disasm.program_counter(),
            cpu: self.embedded.cpu,
            convention: std::sync::Arc::clone(&under.convention),
            call: std::sync::Arc::clone(&under.convention),
            compiler: &under.compiler,
            program: None,
            dwarf: &self.embedded.dwarf,
            imports: &self.imports,
            declarations: &self.declarations,
            data_model: self.data_model,
            premises: r2engine::native::accepted_premises(),
        }
    }

    /// The compiler specification of the default convention.
    fn compiler(&self) -> &LanguageProfile {
        &self.conventions[self.default].compiler
    }
}

/// `len` bytes of code mapped at `BASE`, as one region an instruction can run in.
fn code_region(len: usize, vaddr: u64) -> Option<r2engine::body::Region> {
    let end = BASE + len as u64;
    (BASE..end)
        .contains(&vaddr)
        .then_some(r2engine::body::Region {
            start: BASE,
            end,
            file_end: end,
            execute: true,
            write: false,
        })
}

/// One run of bytes mapped at `BASE`, under one name.
///
/// Owned, so a test can generate the program it decompiles rather than only
/// spell it out.
struct Fixture {
    bytes: Vec<u8>,
    name: &'static str,
}

impl r2engine::body::Bytes for Fixture {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let offset = usize::try_from(vaddr.checked_sub(BASE)?).ok()?;
        let slice = self.bytes.get(offset..)?;
        (!slice.is_empty()).then(|| slice[..slice.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        code_region(self.bytes.len(), vaddr)
    }
}

impl r2engine::body::Program for Fixture {
    fn is_entry(&self, vaddr: u64) -> bool {
        vaddr == BASE
    }
}

impl AloneProgram for Fixture {
    fn holds_static_data(&self, _vaddr: u64) -> bool {
        // The fixture maps one run of instruction bytes and declares no
        // sections, so nothing in it is a place a string could live.
        false
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == BASE).then(|| r2abi::SymbolName::new(self.name))
    }

    fn import_at(&self, _vaddr: u64) -> Option<r2abi::SymbolName> {
        None
    }
}

impl Program for Fixture {}

/// A fixture whose program states that one function never returns.
struct Halting {
    fixture: Fixture,
    halts: u64,
}

impl r2engine::body::Bytes for Halting {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        self.fixture.read(vaddr, max)
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        self.fixture.region(vaddr)
    }
}

impl r2engine::body::Program for Halting {
    fn is_entry(&self, vaddr: u64) -> bool {
        self.fixture.is_entry(vaddr)
    }

    fn returns(&self, callee: u64, _foreign: bool) -> bool {
        callee != self.halts
    }
}

impl AloneProgram for Halting {
    fn holds_static_data(&self, vaddr: u64) -> bool {
        self.fixture.holds_static_data(vaddr)
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        self.fixture.extents()
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.fixture.name_at(vaddr)
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.fixture.import_at(vaddr)
    }
}

impl Program for Halting {}

#[test]
fn a_function_is_decompiled_from_bytes_alone() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    assert_eq!(machine.compiler().stack_pointer.as_deref(), Some("RSP"));

    let target = machine.target();
    let program = Fixture {
        bytes: ADD_TWO.to_vec(),
        name: "add_two",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");

    assert!(response.output.function().is_some(), "{}", response.output);
    // Both arguments arrive in the convention's registers and the sum comes
    // back, which is the whole claim this function makes.
    assert!(
        response.output.text().contains("add_two("),
        "{}",
        response.output
    );
    // EDI and ESI: the first two argument slots, at 32 bits, both read by the return.
    let text = response.output.text();
    let parameters = common::parameters(text);
    let types = parameters
        .iter()
        .map(|(ty, _)| ty.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        types,
        ["r2sleigh_unproven_u32", "r2sleigh_unproven_u32"],
        "{text}"
    );
    let returned = text
        .lines()
        .find(|line| line.trim_start().starts_with("return"))
        .unwrap_or_else(|| panic!("no return: {text}"));
    for (_, name) in &parameters {
        assert!(
            returned.contains(name.as_str()),
            "{name} is not returned: {text}"
        );
    }
}

#[test]
fn an_address_the_program_does_not_map_refuses() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: ADD_TWO.to_vec(),
        name: "add_two",
    };
    let refusal = decompile(&target, &program, 0x9000).expect_err("unmapped");
    assert_eq!(refusal.to_string(), "nothing mapped at 0x9000");
}

#[test]
fn a_call_is_rendered_from_the_callee_body() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: CALLER.to_vec(),
        name: "caller",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");

    // The callee's own body is what says what the call takes and returns, and
    // it is walked for exactly that.
    assert!(
        response
            .output
            .text()
            .contains("r2sleigh_result_u32 fcn_100a(r2sleigh_unproven_u32, r2sleigh_unproven_u32)"),
        "{}",
        response.output
    );
    assert!(
        response.output.text().contains("fcn_100a("),
        "{}",
        response.output
    );
}

/// `CALLER`, whose callee's bytes cannot be read without the program panicking:
/// a defect reached only by reading the callee.
struct PanickingCallee;

impl r2engine::body::Bytes for PanickingCallee {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        assert!(vaddr < 0x100a, "a defect reading the callee at {vaddr:#x}");
        let offset = usize::try_from(vaddr.checked_sub(BASE)?).ok()?;
        let slice = CALLER.get(offset..)?;
        (!slice.is_empty()).then(|| slice[..slice.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        code_region(CALLER.len(), vaddr)
    }
}

impl r2engine::body::Program for PanickingCallee {
    fn is_entry(&self, vaddr: u64) -> bool {
        matches!(vaddr, BASE | 0x100a)
    }
}

impl AloneProgram for PanickingCallee {
    fn holds_static_data(&self, _vaddr: u64) -> bool {
        false
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == BASE).then(|| r2abi::SymbolName::new("caller"))
    }

    fn import_at(&self, _vaddr: u64) -> Option<r2abi::SymbolName> {
        None
    }
}

impl Program for PanickingCallee {}

#[test]
fn a_callee_whose_analysis_panics_is_unread_with_where_and_its_caller_renders() {
    // A panic reading one callee used to unwind through the caller and end
    // the session. It is a defect, so it is named -- where it was raised and
    // what it said -- and it stays with the callee.
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let prepared =
        r2engine::native::analysed(&target, &PanickingCallee, BASE).expect("the caller prepares");
    let [unread] = prepared.unread() else {
        panic!("one callee unread: {:?}", prepared.unread());
    };
    assert_eq!(unread.address, 0x100a);
    let r2engine::native::Unreadable::Panicked(panicked) = &unread.reason else {
        panic!("the callee panicked: {unread}");
    };
    assert_eq!(panicked.message, "a defect reading the callee at 0x100a");
    let location = panicked.location.as_ref().expect("the hook saw where");
    assert!(location.file.ends_with("native.rs"), "{location}");
    assert!(
        unread.to_string().starts_with(&format!(
            "0x100a: its analysis panicked at {location}: a defect reading"
        )),
        "{unread}"
    );
    // Nothing states what the unread callee takes, so its call is a residual, never the caller's
    // registers spelled as its arguments (audit D3).
    let response = decompile(&target, &PanickingCallee, BASE).expect("the caller renders");
    let text = response.output.text();
    assert!(response.output.function().is_some(), "{text}");
    assert!(!text.contains("fcn_100a("), "{text}");
    assert!(text.contains("r2sleigh_residual"), "{text}");
}

/// The emission a response carries: the unit, its lines, its names.
fn emission(response: &r2engine::EngineDecompileResponse) -> &r2dec::Emission {
    match &response.output {
        r2engine::EngineRendering::Function(rendered) => rendered.emission(),
        r2engine::EngineRendering::Listing { text, .. } => panic!("nothing rendered: {text}"),
    }
}

/// The instructions one line of a unit names, by the text on it.
fn named_by(emission: &r2dec::Emission, needle: &str) -> Vec<u64> {
    let line = emission
        .unit()
        .lines()
        .position(|line| line.contains(needle))
        .map(|index| index + 1)
        .unwrap_or_else(|| panic!("no line holds {needle}:\n{}", emission.unit()));
    emission
        .lines()
        .iter()
        .find(|entry| entry.line == line)
        .map(|entry| entry.addrs.clone())
        .unwrap_or_default()
}

/// Each line of the unit names the instructions it accounts for, only
/// instructions the function has, and every name outside the function is
/// linked to where it resolves.
///
/// `call 0x100a; ret`: the call statement is the call instruction's line and
/// the return is the `ret`'s. The callee is a function of the program at
/// 0x100a, and that address travels with its name.
#[test]
fn each_line_names_its_instructions_and_each_outside_name_its_address() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: CALLER.to_vec(),
        name: "caller",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let emission = emission(&response);
    let unit = emission.unit();

    assert!(named_by(emission, "rax_1 = ").contains(&0x1000), "{unit}");
    assert!(
        named_by(emission, "return r2sleigh_carrier").contains(&0x1005),
        "{unit}"
    );
    let lines = unit.lines().count();
    for line in emission.lines() {
        assert!((1..=lines).contains(&line.line), "{line:?}\n{unit}");
        assert!(
            line.addrs
                .iter()
                .all(|addr| [0x1000, 0x1005].contains(addr)),
            "{line:?} names an instruction the caller does not have:\n{unit}"
        );
    }

    let links = emission.links();
    assert_eq!(links.len(), 1, "{links:?}");
    assert_eq!(links[0].ident, "fcn_100a");
    assert_eq!(links[0].kind, r2dec::report::LinkKind::Function);
    assert_eq!(links[0].addr, Some(0x100a));

    let signature = emission.signature().expect("the unit defines the caller");
    assert!(signature.contains("caller("), "{signature}");
    assert!(unit.contains(signature), "{signature}\n{unit}");
    for variable in emission.variables() {
        assert!(unit.contains(&variable.name), "{variable:?}\n{unit}");
    }
}

#[test]
fn a_callee_that_returns_the_pushed_address_gives_its_caller_a_constant() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: PC_THUNK.to_vec(),
        name: "pc_caller",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");

    // The pushed address is the one after the call: 0x1005 + 0x10.
    assert!(
        response.output.text().contains("0x1015"),
        "the address the thunk's result names is not spelled: {}",
        response.output
    );
    // Spelled at its use, the call's own result binding has no reader left.
    assert!(
        !response.output.text().contains("RSI"),
        "the result binding outlived its readers: {}",
        response.output
    );
}

/// The slot a call pushes the return address into is not a local: nothing in
/// the program assigns it, and a rendering that declares one and then reads it
/// claims something the program does not.
#[test]
fn the_slot_the_caller_pushed_the_return_address_into_is_spelled() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: PC_THUNK.to_vec(),
        name: "pc_thunk",
    };
    // The thunk itself: `mov rsi, [rsp]; ret`, which reads what the call left.
    let response = decompile(&target, &program, BASE + 0x0b).expect("decompile");

    assert!(response.output.function().is_some(), "{}", response.output);
    assert!(
        response
            .output
            .text()
            .contains("__builtin_return_address(0"),
        "the return address slot is not spelled: {}",
        response.output
    );
}

/// `push rbp; mov rbp, rsp; pop rbp; ret`, an empty `void` function with a frame pointer.
const EMPTY_FRAME: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3];

/// `stp x29, x30, [sp, #-16]!; mov x29, sp; ldp x29, x30, [sp], #16; ret`: the same on AArch64.
const A64_EMPTY_FRAME: &[u8] = &[
    0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xfd, 0x7b, 0xc1, 0xa8, 0xc0, 0x03, 0x5f, 0xd6,
];

/// The body writes RBP only to restore the caller's, so it is no result: rendered as one, the
/// function returned the caller's frame pointer, which its source never does.
#[test]
fn a_frame_pointer_the_body_restores_is_no_result() {
    // RAX defines nothing; XMM0 still holds its entry byte, an input, so the result is unproven (D208).
    let text = rendered(EMPTY_FRAME, "empty_frame");
    assert!(
        text.contains("r2sleigh_result_u64 empty_frame(void)"),
        "{text}"
    );
    assert!(
        text.contains("the result is unproven (EntryInput)"),
        "{text}"
    );
    assert!(!text.to_lowercase().contains("rbp_"), "{text}");
    // AArch64's untouched x0 may be an argument handed back, so the result is unproven, not x29.
    let a64 = Machine::new("aarch64", "aarch64", 64);
    let text = rendered_on(&a64, A64_EMPTY_FRAME, "empty_frame");
    assert!(text.contains("return r2sleigh_residual_u64("), "{text}");
    assert!(!text.to_lowercase().contains("x29_"), "{text}");
}

/// A program where the called address is a library function by name, as an
/// import stub is: no body worth reading, and a declared prototype instead.
struct Importing;

impl r2engine::body::Bytes for Importing {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let offset = usize::try_from(vaddr.checked_sub(BASE)?).ok()?;
        let slice = CALLER.get(offset..)?;
        (!slice.is_empty()).then(|| slice[..slice.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        code_region(CALLER.len(), vaddr)
    }
}

impl r2engine::body::Program for Importing {
    fn is_entry(&self, vaddr: u64) -> bool {
        matches!(vaddr, BASE | 0x100a)
    }
}

impl AloneProgram for Importing {
    fn holds_static_data(&self, _vaddr: u64) -> bool {
        false
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.import_at(vaddr)
            .or_else(|| (vaddr == BASE).then(|| r2abi::SymbolName::new("caller")))
    }

    /// The binary says this address is an import's stub, which is what makes
    /// the declaration apply to it.
    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == 0x100a).then(|| r2abi::SymbolName::new("strlen"))
    }
}

impl Program for Importing {}

/// Staged declares a carried callee at its carriers' widths (`add_two` reads EDI and ESI, writes
/// EAX); the caller returns the call's four bytes, so it is `uint32_t` and reads none above (D161).
#[test]
fn a_staged_call_to_a_carried_callee_is_declared_at_its_carriers_widths() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: CALLER.to_vec(),
        name: "caller",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(
        text.contains(
            "r2sleigh_result_u32 fcn_100a(r2sleigh_unproven_u32, r2sleigh_unproven_u32);"
        ),
        "{text}"
    );
    assert!(text.contains("r2sleigh_result_u32 caller("), "{text}");
    assert!(
        text.contains("= (uint64_t)fcn_100a((uint32_t)arg0, (uint32_t)arg1);"),
        "{text}"
    );
    assert!(!text.contains("r2sleigh_residual"), "{text}");
    // Widths only: the body states no sign, so no `int32_t` is read into the declaration.
    assert!(
        !text
            .lines()
            .any(|line| line.trim_start().starts_with("int32_t fcn_100a")),
        "{text}"
    );
}

/// `call 0x100a; ret` is one block: staged's return line names the `ret`, the call's line the call.
#[test]
fn a_staged_return_line_names_the_return_instruction() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: CALLER.to_vec(),
        name: "caller",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let emission = emission(&response);
    let unit = emission.unit();
    assert_eq!(
        named_by(emission, "return r2sleigh_carrier"),
        vec![0x1005],
        "{unit}"
    );
    assert!(named_by(emission, "rax_1 = ").contains(&0x1000), "{unit}");
}

/// Staged declares the import as its prototype states; the parameter handed on states only its
/// width, so the argument is cast to the declared slot (D262, D884).
#[test]
fn a_staged_call_passes_a_declared_import_its_declared_types() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let target = machine.target();
    let response = decompile(&target, &Importing, BASE).expect("decompile");
    let text = response.output.text();
    assert!(text.contains("strlen(const char*);"), "{text}");
    assert!(text.contains("(r2sleigh_unproven_u64 arg0)"), "{text}");
    assert!(text.contains("strlen((const char*)arg0)"), "{text}");
}

/// `strlen(0x2000); strlen(0x2010)`, with `strlen` an import's stub at 0x1018.
const STRLEN_TWICE: &[u8] = &[
    0xbf, 0x00, 0x20, 0x00, 0x00, // 0x1000 mov edi, 0x2000
    0xe8, 0x0e, 0x00, 0x00, 0x00, // 0x1005 call 0x1018
    0xbf, 0x10, 0x20, 0x00, 0x00, // 0x100a mov edi, 0x2010
    0xe8, 0x04, 0x00, 0x00, 0x00, // 0x100f call 0x1018
    0xc3, // 0x1014 ret
    0x00, 0x00, 0x00, // padding to 0x1018
    0xc3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, // 0x1018 strlen's stub
];
const TEXTS: u64 = 0x2000;
/// "hi" at 0x2000, which the program states is static data, and "no" at 0x2010, which it does not.
const TEXT_BYTES: [u8; 32] = [
    b'h', b'i', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'n', b'o', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0,
];

/// `STRLEN_TWICE` as code and `TEXT_BYTES` as read-only data at `TEXTS`.
struct Texts;

impl r2engine::body::Bytes for Texts {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let region = self.region(vaddr)?;
        let bytes: &[u8] = match region.execute {
            true => STRLEN_TWICE,
            false => &TEXT_BYTES,
        };
        let rest = bytes.get(usize::try_from(vaddr - region.start).ok()?..)?;
        Some(rest[..rest.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        let end = TEXTS + TEXT_BYTES.len() as u64;
        code_region(STRLEN_TWICE.len(), vaddr).or_else(|| {
            (TEXTS..end)
                .contains(&vaddr)
                .then_some(r2engine::body::Region {
                    start: TEXTS,
                    end,
                    file_end: end,
                    execute: false,
                    write: false,
                })
        })
    }
}

impl r2engine::body::Program for Texts {
    fn is_entry(&self, vaddr: u64) -> bool {
        matches!(vaddr, BASE | 0x1018)
    }
}

impl AloneProgram for Texts {
    fn holds_static_data(&self, vaddr: u64) -> bool {
        (TEXTS..TEXTS + 0x10).contains(&vaddr)
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.import_at(vaddr)
            .or_else(|| (vaddr == BASE).then(|| r2abi::SymbolName::new("caller")))
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == 0x1018).then(|| r2abi::SymbolName::new("strlen"))
    }
}

impl Program for Texts {}

/// Staged passes the address of text the program states as a string literal, and the address of
/// bytes it does not state as text as the number it is.
#[test]
fn a_staged_call_passes_a_proven_string_as_a_literal() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let target = machine.target();
    let response = decompile(&target, &Texts, BASE).expect("decompile");
    let text = response.output.text();
    assert!(text.contains("strlen(\"hi\");"), "{text}");
    assert!(!text.contains("\"no\""), "{text}");
    assert!(text.contains("0x2010"), "{text}");
}

/// `strlen(0x2008)` on AArch64, the address formed from a page and an offset; `strlen` at 0x1018.
const STRLEN_PAGED: &[u8] = &[
    0xfd, 0x7b, 0xbf, 0xa9, // 0x1000 stp x29, x30, [sp, -16]!
    0x00, 0x00, 0x00, 0xb0, // 0x1004 adrp x0, 0x2000
    0x00, 0x20, 0x00, 0x91, // 0x1008 add x0, x0, 8
    0x03, 0x00, 0x00, 0x94, // 0x100c bl 0x1018
    0xfd, 0x7b, 0xc1, 0xa8, // 0x1010 ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 0x1014 ret
    0xc0, 0x03, 0x5f, 0xd6, // 0x1018 strlen: ret
];
/// "ok" at 0x2008, in static data.
const PAGED_TEXT: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, b'o', b'k', 0, 0, 0, 0, 0, 0];

/// `STRLEN_PAGED` as code and `PAGED_TEXT` as read-only static data at `TEXTS`.
struct PagedText;

impl r2engine::body::Bytes for PagedText {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let region = self.region(vaddr)?;
        let bytes: &[u8] = match region.execute {
            true => STRLEN_PAGED,
            false => &PAGED_TEXT,
        };
        let rest = bytes.get(usize::try_from(vaddr - region.start).ok()?..)?;
        Some(rest[..rest.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        let end = TEXTS + PAGED_TEXT.len() as u64;
        code_region(STRLEN_PAGED.len(), vaddr).or_else(|| {
            (TEXTS..end)
                .contains(&vaddr)
                .then_some(r2engine::body::Region {
                    start: TEXTS,
                    end,
                    file_end: end,
                    execute: false,
                    write: false,
                })
        })
    }
}

impl r2engine::body::Program for PagedText {
    fn is_entry(&self, vaddr: u64) -> bool {
        matches!(vaddr, BASE | 0x1018)
    }
}

impl AloneProgram for PagedText {
    fn holds_static_data(&self, vaddr: u64) -> bool {
        (TEXTS..TEXTS + PAGED_TEXT.len() as u64).contains(&vaddr)
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.import_at(vaddr)
            .or_else(|| (vaddr == BASE).then(|| r2abi::SymbolName::new("caller")))
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == 0x1018).then(|| r2abi::SymbolName::new("strlen"))
    }
}

impl Program for PagedText {}

/// Text an AArch64 body points at only once its page and offset fold is captured on a second
/// preparation, the first sealed and never collected: the call still passes it as a literal.
#[test]
fn an_aarch64_page_and_offset_pass_the_text_they_fold_to() {
    let machine = Machine::on("aarch64", "aarch64", 64, Platform::Linux);
    let target = machine.target();
    let response = decompile(&target, &PagedText, BASE).expect("decompile");
    let text = response.output.text();
    assert!(text.contains("strlen(\"ok\")"), "{text}");
    assert!(!text.contains("0x2008"), "{text}");
}

/// `half(0x2000)`, `half` a local body reading the 16-bit word at `[rdi + 2]`; at 0x2000 the
/// words 9, 8, which also read as the text "\t".
const HALF_AT_TEXT: &[u8] = &[
    0xbf, 0x00, 0x20, 0x00, 0x00, // 0x1000 mov edi, 0x2000
    0xe8, 0x0e, 0x00, 0x00, 0x00, // 0x1005 call 0x1018
    0xc3, // 0x100a ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // to 0x1018
    0x0f, 0xb7, 0x47, 0x02, // 0x1018 movzx eax, word [rdi + 2]
    0xc3, // 0x101c ret
];
const HALF_WORDS: [u8; 4] = [0x09, 0x00, 0x08, 0x00];

/// `HALF_AT_TEXT` as code and `HALF_WORDS` as read-only static data at `TEXTS`.
struct HalfWords;

impl r2engine::body::Bytes for HalfWords {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let region = self.region(vaddr)?;
        let bytes: &[u8] = match region.execute {
            true => HALF_AT_TEXT,
            false => &HALF_WORDS,
        };
        let rest = bytes.get(usize::try_from(vaddr - region.start).ok()?..)?;
        Some(rest[..rest.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        let end = TEXTS + HALF_WORDS.len() as u64;
        code_region(HALF_AT_TEXT.len(), vaddr).or_else(|| {
            (TEXTS..end)
                .contains(&vaddr)
                .then_some(r2engine::body::Region {
                    start: TEXTS,
                    end,
                    file_end: end,
                    execute: false,
                    write: false,
                })
        })
    }
}

impl r2engine::body::Program for HalfWords {
    fn is_entry(&self, vaddr: u64) -> bool {
        matches!(vaddr, BASE | 0x1018)
    }
}

impl AloneProgram for HalfWords {
    fn holds_static_data(&self, vaddr: u64) -> bool {
        (TEXTS..TEXTS + HALF_WORDS.len() as u64).contains(&vaddr)
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == BASE).then(|| r2abi::SymbolName::new("caller"))
    }

    fn import_at(&self, _vaddr: u64) -> Option<r2abi::SymbolName> {
        None
    }
}

impl Program for HalfWords {}

/// Text is no literal where no declaration takes characters: `half` reads past the NUL a literal
/// ends at (branchy `hv`, aarch64 clang), so the address passes with the text beside it (D884).
#[test]
fn text_bytes_passed_where_no_declaration_takes_characters_stay_an_address() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let response = decompile(&target, &HalfWords, BASE).expect("decompile");
    let text = response.output.text();
    assert!(
        text.contains("fcn_1018((r2sleigh_unproven_u8*)(uint64_t)0x2000U /* \"\\t\" */)"),
        "{text}"
    );
}

#[test]
fn a_declared_prototype_gives_an_import_its_arguments() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let target = machine.target();
    let response = decompile(&target, &Importing, BASE).expect("decompile");

    // strlen takes one argument, the convention says it arrives in rdi, and
    // the declaration says what it is.
    assert!(
        response.output.text().contains("strlen(const char*)"),
        "{}",
        response.output
    );
    // `strlen` takes RDI as the prototype's `const char*`; that slot states nothing of
    // the parameter, so it is cast (D262, D884).
    let text = response.output.text();
    let parameters = common::parameters(text);
    assert_eq!(parameters.len(), 1, "{text}");
    assert_eq!(parameters[0].0, "r2sleigh_unproven_u64", "{text}");
    let arguments = common::call_arguments(text, "strlen").expect("a call to strlen");
    let cast = format!("(const char*){}", parameters[0].1);
    assert_eq!(arguments, [cast], "{text}");
    // The same marker the plugin's route prints when radare2 supplies one.
    assert!(
        response
            .output
            .text()
            .contains("1 callee prototype supplied by the source"),
        "{}",
        response.output
    );
}

/// `Importing`, with the import a mangled C++ member template: `std::ostream::_M_insert<unsigned long>`.
struct MangledImporting;

impl r2engine::body::Bytes for MangledImporting {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        Importing.read(vaddr, max)
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        Importing.region(vaddr)
    }
}

impl r2engine::body::Program for MangledImporting {
    fn is_entry(&self, vaddr: u64) -> bool {
        Importing.is_entry(vaddr)
    }
}

impl AloneProgram for MangledImporting {
    fn holds_static_data(&self, _vaddr: u64) -> bool {
        false
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.import_at(vaddr)
            .or_else(|| (vaddr == BASE).then(|| r2abi::SymbolName::new("caller")))
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == 0x100a).then(|| r2abi::SymbolName::new("_ZNSo9_M_insertImEERSoT_"))
    }
}

impl Program for MangledImporting {}

/// A mangled import's row comes from its name and libstdc++'s `<ostream>`: `this` and an
/// `unsigned long`, two arguments; its encoded result is a reference (doc/adr-call-boundary.md, S13).
#[test]
fn a_mangled_import_takes_the_parameters_its_name_states() {
    let mut machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let base = decompile(&target, &MangledImporting, BASE).expect("decompile");
    let base = base.output.text().to_owned();
    assert!(base.contains("the import has no declaration"), "{base}");
    machine.glibc(["_ZNSo9_M_insertImEERSoT_"]);
    let target = machine.target();
    let response = decompile(&target, &MangledImporting, BASE).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("the import has no declaration"), "{text}");
    let insert = "_ZNSo9_M_insertImEERSoT_";
    let arguments = common::call_arguments(text, insert).expect("a call to _M_insert");
    assert_eq!(arguments.len(), 2, "{text}");
}

/// A mangled name states parameters only, never whether the function comes back: a call to an
/// import only its mangled name's row binds is kept with the "may not return" marker (D831, D797).
#[test]
fn a_call_to_a_mangled_only_import_may_not_return() {
    use r2engine::program::{Libc, OpenProgram, PlatformEvidence};
    let insert = "_ZNSo9_M_insertImEERSoT_";
    let glibc = PlatformEvidence::Interpreter(Libc::Glibc);
    let literal = common::Literal::plt_passing(insert).naming_import(insert);
    let open = OpenProgram::of(literal.running_on(&[glibc]));
    let target = open.target_at(common::PLT_CALLER).expect("a machine");
    let response = decompile(&target, &open, common::PLT_CALLER).expect("it decompiles");
    let text = response.output.text();
    assert!(
        common::call_arguments(text, insert).is_some(),
        "its row binds: {text}"
    );
    let marker = format!("/* {insert} may not return: no library row states it */");
    let (_, after) = text.split_once(&marker).expect(text);
    assert!(
        after.contains("return"),
        "the code after the call stays: {text}"
    );
}

/// `sub rsp, 0x28; mov rdi, rsp; mov esi, 7; call 0x1020; add rsp, 0x28; ret`: what GCC emits
/// for `Big foo(int)`, the hidden result pointer in RDI and the `int` in ESI.
const HIDDEN_RESULT_CALL: &[u8] = &[
    0x48, 0x83, 0xec, 0x28, // 0x1000 sub rsp, 0x28
    0x48, 0x89, 0xe7, // 0x1004 mov rdi, rsp
    0xbe, 0x07, 0x00, 0x00, 0x00, // 0x1007 mov esi, 7
    0xe8, 0x0f, 0x00, 0x00, 0x00, // 0x100c call 0x1020
    0x48, 0x83, 0xc4, 0x28, // 0x1011 add rsp, 0x28
    0xc3, // 0x1015 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 0x1016 padding
    0xc3, // 0x1020 the import's stub
];

/// `sub rsp, 0x28; mov rdi, rsp; mov esi, 0x2000; mov edx, 7; call 0x1020; ...`: GCC's call of
/// `B::B(int)`'s base-object variant for `B : virtual A`, `this`, the VTT, then the `int`.
const VTT_CALL: &[u8] = &[
    0x48, 0x83, 0xec, 0x28, // 0x1000 sub rsp, 0x28
    0x48, 0x89, 0xe7, // 0x1004 mov rdi, rsp
    0xbe, 0x00, 0x20, 0x00, 0x00, // 0x1007 mov esi, 0x2000
    0xba, 0x07, 0x00, 0x00, 0x00, // 0x100c mov edx, 7
    0xe8, 0x0a, 0x00, 0x00, 0x00, // 0x1011 call 0x1020
    0x48, 0x83, 0xc4, 0x28, // 0x1016 add rsp, 0x28
    0xc3, // 0x101a ret
    0x90, 0x90, 0x90, 0x90, 0x90, // 0x101b padding
    0xc3, // 0x1020 the import's stub
];

/// A caller whose call at 0x1020 is the import `name`.
struct CallsImport {
    bytes: &'static [u8],
    name: &'static str,
}

impl r2engine::body::Bytes for CallsImport {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let offset = usize::try_from(vaddr.checked_sub(BASE)?).ok()?;
        let slice = self.bytes.get(offset..)?;
        (!slice.is_empty()).then(|| slice[..slice.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        code_region(self.bytes.len(), vaddr)
    }
}

impl r2engine::body::Program for CallsImport {
    fn is_entry(&self, vaddr: u64) -> bool {
        matches!(vaddr, BASE | 0x1020)
    }
}

impl AloneProgram for CallsImport {
    fn holds_static_data(&self, _vaddr: u64) -> bool {
        false
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.import_at(vaddr)
            .or_else(|| (vaddr == BASE).then(|| r2abi::SymbolName::new("caller")))
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == 0x1020).then(|| r2abi::SymbolName::new(self.name))
    }
}

impl Program for CallsImport {}

/// The rendered caller of `name` under rows read from its mangled name.
fn rendered_calling(bytes: &'static [u8], name: &'static str) -> String {
    let mut machine = Machine::new("x86-64", "x86-64", 64);
    machine.glibc([name]);
    let target = machine.target();
    let program = CallsImport { bytes, name };
    let response = decompile(&target, &program, BASE).expect("decompile");
    response.output.text().to_owned()
}

/// `_Z3fooi` may be `Big foo(int)`: its name states no result, so a SysV call may pass a hidden
/// result pointer in RDI first, and no argument is placed (PR #349 review, Itanium C++ ABI 3.1.3).
#[test]
fn a_mangled_import_whose_result_is_unstated_places_no_argument() {
    let text = rendered_calling(HIDDEN_RESULT_CALL, "_Z3fooi");
    assert_eq!(common::call_arguments(&text, "_Z3fooi"), None, "{text}");
    assert!(text.contains("does not place"), "{text}");
    // A complete-object constructor returns nothing and takes no VTT: `this`, then the `int`.
    let text = rendered_calling(HIDDEN_RESULT_CALL, "_ZN1BC1Ei");
    let arguments = common::call_arguments(&text, "_ZN1BC1Ei").expect("a call to B::B");
    assert_eq!(arguments.len(), 2, "{text}");
}

/// `this` points to a class no C tag declares: the extern spells it `void*`, keeping the pointer,
/// where it spelled the register's class (D332).
#[test]
fn a_mangled_rows_this_keeps_a_pointer_type() {
    let text = rendered_calling(HIDDEN_RESULT_CALL, "_ZN1BC1Ei");
    let declares = text
        .lines()
        .find(|line| line.contains("_ZN1BC1Ei(") && line.ends_with(");"));
    assert!(
        declares.is_some_and(|line| line.contains("_ZN1BC1Ei(void*, ")),
        "{text}"
    );
}

/// `mov esi, 7; call f; mov rdi, rax; mov rsi, -1; call f; xor eax, eax; ret`: two calls of one
/// import, the first's result read, the second's not, the second argument at two widths.
const TWO_CALLS_OF_ONE_IMPORT: &[u8] = &[
    0xbe, 0x07, 0x00, 0x00, 0x00, // 0x1000 mov esi, 7
    0xe8, 0x16, 0x00, 0x00, 0x00, // 0x1005 call 0x1020
    0x48, 0x89, 0xc7, // 0x100a mov rdi, rax
    0x48, 0xc7, 0xc6, 0xff, 0xff, 0xff, 0xff, // 0x100d mov rsi, -1
    0xe8, 0x07, 0x00, 0x00, 0x00, // 0x1014 call 0x1020
    0x31, 0xc0, // 0x1019 xor eax, eax
    0xc3, // 0x101b ret
    0x90, 0x90, 0x90, 0x90, // 0x101c padding
    0xc3, // 0x1020 the import's stub
];

/// `std::ostream::_M_insert<unsigned long>` is `Passing::Stated`, its row two parameters and no
/// result: one carrier extern, and both calls render against it, read or unread (D330).
#[test]
fn a_mangled_import_with_no_stated_result_keeps_its_parameters_in_one_carrier_extern() {
    let insert = "_ZNSo9_M_insertImEERSoT_";
    let text = rendered_calling(TWO_CALLS_OF_ONE_IMPORT, insert);
    assert!(!text.contains("disagrees with its declaration"), "{text}");
    // A declaration has its result type before the name; a call statement has nothing or `x =`.
    let externs = (text.lines())
        .filter(|line| {
            let before = line.find(insert).map(|at| line[..at].trim());
            before.is_some_and(|before| !before.is_empty() && !before.contains('='))
        })
        .collect::<Vec<_>>();
    // `this` keeps its pointer, the class it points to unspelled (D332).
    let expected = format!("r2sleigh_result_u64 {insert}(void*, uint64_t);");
    assert_eq!(
        externs.iter().map(|line| line.trim()).collect::<Vec<_>>(),
        [expected],
        "{text}"
    );
    // Both calls render, and the first's result is the second's `this`.
    let first = common::call_arguments(&text, insert).expect("the first call");
    assert_eq!(first.len(), 2, "{text}");
    assert_eq!(text.matches(&format!("{insert}(")).count(), 3, "{text}");
    assert!(text.contains(&format!("= {insert}(")), "{text}");
}

/// `mov edi, 1; call 0x1020; ret`: the caller returns whatever the import leaves.
const FORWARDS_AN_IMPORT: &[u8] = &[
    0xbf, 0x01, 0x00, 0x00, 0x00, // 0x1000 mov edi, 1
    0xe8, 0x16, 0x00, 0x00, 0x00, // 0x1005 call 0x1020
    0xc3, // 0x100a ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 0x100b padding
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 0x1016 padding
    0xc3, // 0x1020 the import's stub
];

/// A call to an import with no row, a row that places nothing, or one stating parameters only
/// leaves every killed lane unproven: its caller and its extern are never `void` (S36, D330).
#[test]
fn a_call_to_an_import_with_no_stated_result_is_never_void() {
    for name in ["frobnicate", "_Z3fooi", "_ZN1BC1Ei"] {
        let text = rendered_calling(FORWARDS_AN_IMPORT, name);
        let header = text.lines().find(|line| line.contains(" caller("));
        let header = header.unwrap_or_else(|| panic!("{name}: {text}"));
        assert!(!header.starts_with("void "), "{name}: {text}");
        assert!(text.contains("the result is unproven"), "{name}: {text}");
        assert!(!text.contains(&format!("void {name}(")), "{name}: {text}");
    }
}

/// `stp x29, x30, [sp, -16]!; mov w0, 7; bl 0x1020; ldp x29, x30, [sp], 16; ret`.
const AARCH64_CALLS_AN_IMPORT: &[u8] = &[
    0xfd, 0x7b, 0xbf, 0xa9, // 0x1000 stp x29, x30, [sp, -16]!
    0xe0, 0x00, 0x80, 0x52, // 0x1004 mov w0, 7
    0x06, 0x00, 0x00, 0x94, // 0x1008 bl 0x1020
    0xfd, 0x7b, 0xc1, 0xa8, // 0x100c ldp x29, x30, [sp], 16
    0xc0, 0x03, 0x5f, 0xd6, // 0x1010 ret
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, // 0x1014 nop x3
    0xc0, 0x03, 0x5f, 0xd6, // 0x1020 the import's stub
];

/// AAPCS64 passes a hidden result pointer in x8, no argument register, so `_Z3fooi` places its
/// `int` in w0: one carrier extern, and the caller that returns past it is never `void` (D330).
#[test]
fn an_aarch64_mangled_import_places_its_parameters_and_declares_the_carrier() {
    let mut machine = Machine::on("aarch64", "aarch64", 64, Platform::Linux);
    machine.glibc(["_Z3fooi"]);
    let program = CallsImport {
        bytes: AARCH64_CALLS_AN_IMPORT,
        name: "_Z3fooi",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(
        text.contains("r2sleigh_result_u64 _Z3fooi(int32_t);"),
        "{text}"
    );
    let arguments = common::call_arguments(text, "_Z3fooi").expect("a call to foo");
    assert_eq!(arguments, ["7"], "{text}");
    let header = text.lines().find(|line| line.contains(" caller("));
    assert!(
        header.is_some_and(|header| !header.starts_with("void ")),
        "{text}"
    );
}

/// `_ZN1BC2Ei` takes a VTT after `this` where `B` has a virtual base, so the `int` is in EDX, not
/// ESI: the base-object variant places nothing (PR #349 review, Itanium C++ ABI 2.6.2).
#[test]
fn a_base_object_constructor_places_no_argument() {
    let text = rendered_calling(VTT_CALL, "_ZN1BC2Ei");
    assert_eq!(common::call_arguments(&text, "_ZN1BC2Ei"), None, "{text}");
    assert!(text.contains("does not place"), "{text}");
}

/// `total = counter + *(uint32_t*)0x2008`, each a 32-bit access at a literal address.
const SUM_GLOBALS: &[u8] = &[
    0x8b, 0x04, 0x25, 0x00, 0x20, 0x00, 0x00, // 0x1000 mov eax, [0x2000]
    0x03, 0x04, 0x25, 0x08, 0x20, 0x00, 0x00, // 0x1007 add eax, [0x2008]
    0x89, 0x04, 0x25, 0x10, 0x20, 0x00, 0x00, // 0x100e mov [0x2010], eax
    0xc3, // 0x1015 ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const GLOBALS: u64 = 0x2000;

/// `SUM_GLOBALS` as code and 24 writable bytes at `GLOBALS`, naming `counter` at 0x2000 and
/// `total` at 0x2010; 0x2008 has no name.
struct Globals;

impl r2engine::body::Bytes for Globals {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let region = self.region(vaddr)?;
        let bytes: &[u8] = match region.execute {
            true => SUM_GLOBALS,
            false => &[0; 24],
        };
        let rest = bytes.get(usize::try_from(vaddr - region.start).ok()?..)?;
        Some(rest[..rest.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        let end = GLOBALS + 24;
        code_region(SUM_GLOBALS.len(), vaddr).or_else(|| {
            (GLOBALS..end)
                .contains(&vaddr)
                .then_some(r2engine::body::Region {
                    start: GLOBALS,
                    end,
                    file_end: end,
                    execute: false,
                    write: true,
                })
        })
    }
}

impl r2engine::body::Program for Globals {
    fn is_entry(&self, vaddr: u64) -> bool {
        vaddr == BASE
    }
}

impl AloneProgram for Globals {
    fn holds_static_data(&self, vaddr: u64) -> bool {
        (GLOBALS..GLOBALS + 24).contains(&vaddr)
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        match vaddr {
            BASE => Some(r2abi::SymbolName::new("sum")),
            0x2000 => Some(r2abi::SymbolName::new("counter")),
            0x2010 => Some(r2abi::SymbolName::new("total")),
            _ => None,
        }
    }

    fn import_at(&self, _vaddr: u64) -> Option<r2abi::SymbolName> {
        None
    }
}

impl Program for Globals {}

/// Staged spells an access at the address of an object the program names by that name, at the
/// type its debug information declares (`int counter`) or through its bytes where none is
/// declared (`char total[]`); an address no symbol names stays the number it is.
#[test]
fn a_staged_access_to_a_named_global_spells_its_name() {
    use r2abi::{DataObject, Scalar, ScalarKind, Type, TypeGraph, Width};
    let mut graph = TypeGraph::new();
    let int = graph.add(Type::Scalar(Scalar {
        kind: ScalarKind::Signed,
        width: Width::Bits(32),
        name: Some("int".to_owned()),
    }));
    let mut declarations = r2abi::Declarations::new(graph);
    declarations.declare_object(
        0x2000,
        DataObject {
            name: "counter".to_owned(),
            ty: int,
            size_bytes: Some(4),
        },
    );
    let mut machine = Machine::new("x86-64", "x86-64", 64);
    machine.declarations = declarations;
    let target = machine.target();
    let response = decompile(&target, &Globals, BASE).expect("decompile");
    let text = response.output.text();
    assert!(text.contains("extern int32_t counter;"), "{text}");
    assert!(text.contains("= (uint32_t)counter;"), "{text}");
    assert!(text.contains("extern char total[];"), "{text}");
    assert!(text.contains("&total"), "{text}");
    assert!(!text.contains("0x2000"), "{text}");
    assert!(!text.contains("0x2010"), "{text}");
    assert!(text.contains("0x2008"), "{text}");
}

/// add x0, x0, 1; ret
const AARCH64_ADD_ONE: &[u8] = &[
    0x00, 0x04, 0x00, 0x91, // 0x1000 add x0, x0, 1
    0xc0, 0x03, 0x5f, 0xd6, // 0x1004 ret
];

/// The same route on the other machine it claims.
#[test]
fn a_function_is_decompiled_on_aarch64_too() {
    let machine = Machine::new("aarch64", "aarch64", 64);
    // The stack pointer is the specification's to name on every machine.
    assert_eq!(machine.compiler().stack_pointer.as_deref(), Some("sp"));

    let target = machine.target();
    let program = Fixture {
        bytes: AARCH64_ADD_ONE.to_vec(),
        name: "add_one",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");

    assert!(response.output.function().is_some(), "{}", response.output);
    assert!(
        response.output.text().contains("add_one("),
        "{}",
        response.output
    );
    // X0: the first argument slot, at 64 bits, read by the return.
    let text = response.output.text();
    let parameters = common::parameters(text);
    assert_eq!(parameters.len(), 1, "{text}");
    assert_eq!(parameters[0].0, "r2sleigh_unproven_u64", "{text}");
    let returned = text
        .lines()
        .find(|line| line.trim_start().starts_with("return"))
        .unwrap_or_else(|| panic!("no return: {text}"));
    assert!(returned.contains(parameters[0].1.as_str()), "{text}");
}

/// An AArch64 `blr` records no `CallRestore`: the pointer entering it is read from the function's
/// solve of `sp` across a merge, so the slot stored at `[sp]` is the call's ninth argument. Nothing
/// states what `x9` takes, so the nine are shown and never proven (audit D3).
#[test]
fn an_aarch64_call_past_a_merge_reads_its_stack_argument_from_the_reaching_stack_pointer() {
    const NINE_ARGUMENTS: &[u8] = &[
        0xff, 0x83, 0x00, 0xd1, // 0x1000 sub sp, sp, 0x20
        0xfd, 0x7b, 0x01, 0xa9, // 0x1004 stp x29, x30, [sp, 0x10]
        0xe9, 0x03, 0x01, 0xaa, // 0x1008 mov x9, x1
        0x08, 0x00, 0x80, 0xd2, // 0x100c mov x8, 0
        0x40, 0x00, 0x00, 0xb4, // 0x1010 cbz x0, 0x1018
        0xa8, 0x00, 0x80, 0xd2, // 0x1014 mov x8, 5
        0x20, 0x00, 0x80, 0xd2, // 0x1018 mov x0, 1
        0x41, 0x00, 0x80, 0xd2, // 0x101c mov x1, 2
        0x62, 0x00, 0x80, 0xd2, // 0x1020 mov x2, 3
        0x83, 0x00, 0x80, 0xd2, // 0x1024 mov x3, 4
        0xa4, 0x00, 0x80, 0xd2, // 0x1028 mov x4, 5
        0xc5, 0x00, 0x80, 0xd2, // 0x102c mov x5, 6
        0xe6, 0x00, 0x80, 0xd2, // 0x1030 mov x6, 7
        0x07, 0x01, 0x80, 0xd2, // 0x1034 mov x7, 8
        0xe8, 0x03, 0x00, 0xf9, // 0x1038 str x8, [sp]
        0x20, 0x01, 0x3f, 0xd6, // 0x103c blr x9
        0xfd, 0x7b, 0x41, 0xa9, // 0x1040 ldp x29, x30, [sp, 0x10]
        0xff, 0x83, 0x00, 0x91, // 0x1044 add sp, sp, 0x20
        0xc0, 0x03, 0x5f, 0xd6, // 0x1048 ret
    ];
    let machine = Machine::new("aarch64", "aarch64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: NINE_ARGUMENTS.to_vec(),
        name: "nine",
    };
    let prepared = r2engine::native::analysed(&target, &program, BASE).expect("it prepares");
    let artifact = prepared.artifact().shared_artifact();
    let calls = &artifact.facts().boundaries.calls;
    let [call] = calls.values().collect::<Vec<_>>()[..] else {
        panic!("one call: {calls:?}");
    };
    assert_eq!(call.arguments.len(), 9, "{call:?}");
    let ninth = &call.arguments[8];
    assert!(
        matches!(ninth.slot, r2ssa::CallBoundarySlot::Stack(_)),
        "{call:?}"
    );
    assert!(!call.arguments_proven, "{call:?}");
}

/// A lane written into a vector register whose other bytes nobody reads.
///
/// `dup` fills all of v2, `mov v2.s[1], w1` inserts one lane into it, and the
/// `and` keeps the vector a 256-bit carrier; only the inserted lane reaches the
/// return, so `r2ssa::demand` releases the inserts'
/// bases to one shared zero constant wider than any C integer. The rendering
/// spells that zero where each insert reads it, and that is its occurrence:
/// spelling a fresh zero in its place instead left the constant read and
/// never rendered, and the seal refused the function as
/// `RenderedValueRequired`.
#[test]
fn a_released_wide_insert_base_is_rendered_where_it_is_read() {
    const LANE_INSERT: &[u8] = &[
        0x02, 0x0c, 0x04, 0x4e, // dup v2.4s, w0
        0x22, 0x1c, 0x0c, 0x4e, // mov v2.s[1], w1
        0x42, 0x1c, 0x23, 0x4e, // and v2.16b, v2.16b, v3.16b
        0x40, 0x3c, 0x0c, 0x0e, // umov w0, v2.s[1]
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let machine = Machine::new("aarch64", "aarch64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: LANE_INSERT.to_vec(),
        name: "lane",
    };
    // The 256-bit Z registers are written through the bitvector helpers.
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(response.output.function().is_some(), "{output}");
    assert!(output.contains("r2sleigh_bits_insert_"), "{output}");
    assert!(output.contains("return"), "{output}");
    assert!(!output.contains("ValueHasNoCType"), "{output}");
}

/// ldr r0, [pc, 4]; mov r0, 0; bx lr; .word -- the load's value is overwritten.
const ARM_DEAD_LOAD: &[u8] = &[
    0x00, 0x00, 0x91, 0xe5, // 0x1000 ldr r0, [r1]: an address only the run knows
    0x00, 0x00, 0xa0, 0xe3, // 0x1004 mov r0, 0
    0x1e, 0xff, 0x2f, 0xe1, // 0x1008 bx lr
    0x78, 0x56, 0x34, 0x12, // 0x100c the word it loads
];

/// A read the program performs is rendered even when nothing uses it.
///
/// `mov r0, 0` overwrites what the load produced, so the value is dead; the
/// read still happened, so the statement stands and discards its result
/// rather than disappearing.
#[test]
fn a_load_nothing_reads_still_reads() {
    let machine = Machine::new("arm", "arm", 32);
    let target = machine.target();
    let program = Fixture {
        bytes: ARM_DEAD_LOAD.to_vec(),
        name: "dead_load",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");

    assert!(response.output.function().is_some(), "{}", response.output);
    assert!(
        discards_a_read(response.output.text()),
        "the discarded read is missing:\n{}",
        response.output
    );
}

/// Whether a statement performs a read and discards its value: `(void)` on the read, however the
/// pipeline spells the read (`*p` or the load helper).
fn discards_a_read(text: &str) -> bool {
    text.lines().any(|line| {
        line.trim_start()
            .strip_prefix("(void)")
            .is_some_and(|read| read.starts_with('*') || read.starts_with("r2sleigh_load_"))
    })
}

/// The analysis tier can be asked for on its own, without asking for C.
///
/// A defect in the output is either already visible here or belongs to the
/// lowering below it, which is the whole reason the tier is printable.
#[test]
fn the_medium_tier_is_readable_without_rendering() {
    let machine = Machine::new("arm", "arm", 32);
    let target = machine.target();
    let program = Fixture {
        bytes: ARM_DEAD_LOAD.to_vec(),
        name: "dead_load",
    };
    let artifact = r2engine::native::prepared(&target, &program, BASE).expect("prepared");
    let dump = artifact.artifact().dump();

    // The load is in the tier whether or not anything renders it, and the
    // operations are spelled by `SSAOp`'s own Display rather than by Debug.
    assert!(dump.contains("Block 0x1000:"), "{dump}");
    assert!(dump.contains("LOAD [ram]"), "{dump}");
    assert!(!dump.contains("SSAVar {"), "derived Debug leaked:\n{dump}");
}

/// A32 `swp_rt` (`ldrex; str`) and `xd_rt` (`ldrexd; strd`) store back a listed load-exclusive,
/// so neither is a round trip (D842), where a plain `ldr; str` is one.
#[test]
fn an_a32_store_back_of_a_load_exclusive_is_no_round_trip() {
    let machine = Machine::new("arm", "arm", 32);
    let target = machine.target();
    let round_trips = |words: &[u32]| {
        let program = Fixture {
            bytes: words.iter().flat_map(|word| word.to_le_bytes()).collect(),
            name: "rt",
        };
        let artifact = r2engine::native::prepared(&target, &program, BASE).expect("prepared");
        let ssa = artifact.artifact();
        ssa.certificates().memory_round_trips.certificates().len()
    };
    assert_eq!(
        round_trips(&[0xe590_1000, 0xe580_1000, 0xe12f_ff1e]),
        1,
        "ldr; str"
    );
    assert_eq!(
        round_trips(&[0xe190_1f9f, 0xe580_1000, 0xe12f_ff1e]),
        0,
        "swp_rt"
    );
    assert_eq!(
        round_trips(&[0xe1b0_2f9f, 0xe1c0_20f0, 0xe12f_ff1e]),
        0,
        "xd_rt"
    );
}

/// A load nothing reads is still a read, on ARM too.
#[test]
fn a_load_nothing_reads_still_reads_on_arm() {
    let machine = Machine::new("arm", "arm", 32);
    let target = machine.target();
    let program = Fixture {
        bytes: ARM_DEAD_LOAD.to_vec(),
        name: "dead_load",
    };
    let c = decompile(&target, &program, BASE)
        .expect("decompile")
        .output
        .into_text();

    assert!(discards_a_read(&c), "{c}");
}

/// The C tier hands back the tree it rendered, not only the text.
///
/// A consumer that wants to know what the function declares should walk it
/// rather than parse the C back, and the tree it walks has to be the one the
/// text was written from or the two can say different things.
#[test]
fn the_c_tier_hands_back_the_tree_the_text_came_from() {
    let machine = Machine::new("arm", "arm", 32);
    let target = machine.target();
    let program = Fixture {
        bytes: ARM_DEAD_LOAD.to_vec(),
        name: "dead_load",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let function = response
        .output
        .function()
        .expect("the C tier renders a function");
    assert_eq!(function.name, "dead_load");
    assert!(!function.body.is_empty(), "{:?}", function.body);
    // The text is what the emitter wrote from this tree, so the tree's name is
    // in it and nothing had a chance to substitute a different function.
    assert!(
        response.output.text().contains("dead_load"),
        "{}",
        response.output.text()
    );
}

#[test]
fn a_jump_table_is_read_out_of_the_program_and_rendered_as_a_switch() {
    // Nothing hands the engine this table: the guard bounds the index, the
    // value analysis says the dispatch reads four entries from 0x1030, and
    // the engine goes and reads them. Without that the walk stops at the
    // branch and the arms are never seen at all.
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: TABLE_SWITCH.to_vec(),
        name: "pick",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    assert!(response.output.function().is_some(), "{}", response.output);
    let output = response.output.text();
    assert!(output.contains("switch ("), "{output}");
    // The `switch` is what the dispatch is: scaling the index, addressing the
    // table, reading the entry and branching through it are the statement, not
    // operations beside it that a marker has to stand in for.
    assert!(!output.contains("r2dec gap"), "{output}");
    assert!(!output.contains("residual"), "{output}");
    // Every arm, with the value the source case returned, in order.
    for (case, returns) in [(0, "10"), (1, "20"), (2, "30"), (3, "40")] {
        assert!(output.contains(&format!("case {case}:")), "{output}");
        let carried = format!("return r2sleigh_carrier_u32({returns});");
        assert!(output.contains(&carried), "{output}");
    }
    let labels = output
        .match_indices("case ")
        .map(|(at, _)| at)
        .collect::<Vec<_>>();
    assert!(
        labels.windows(2).all(|pair| pair[0] < pair[1]),
        "the arms are written in label order: {output}"
    );
}

#[test]
fn a_dispatch_in_an_arm_is_read_in_the_next_round() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: NESTED_SWITCH.to_vec(),
        name: "nested",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(response.output.function().is_some(), "{output}");
    assert_eq!(output.matches("switch (").count(), 2, "{output}");
    assert!(!output.contains("r2dec gap"), "{output}");
    for returns in ["10", "20", "30"] {
        let carried = format!("return r2sleigh_carrier_u32({returns});");
        assert!(output.contains(&carried), "{output}");
    }
}

/// `NESTED_SWITCH` where the outer's second arm is a third switch whose arm 0 enters the inner
/// dispatch past its guard: only the third round adds that edge, so the inner bound is no bound.
const BYPASSED_SWITCH: &[u8] = &[
    0x83, 0xff, 0x01, // 1000 cmp edi, 1
    0x77, 0x4b, // 1003 ja 0x1050
    0x89, 0xff, // 1005 mov edi, edi
    0xff, 0x24, 0xfd, 0x60, 0x10, 0x00, 0x00, // 1007 jmp [rdi*8 + 0x1060]
    0x83, 0xfe, 0x01, // 100e cmp esi, 1
    0x77, 0x3d, // 1011 ja 0x1050
    0x89, 0xf6, // 1013 mov esi, esi
    0xff, 0x24, 0xf5, 0x70, 0x10, 0x00, 0x00, // 1015 jmp [rsi*8 + 0x1070]
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3, // 101c inner case 0
    0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3, // 1022 inner case 1
    0x83, 0xfa, 0x01, // 1028 cmp edx, 1
    0x77, 0x23, // 102b ja 0x1050
    0x89, 0xd2, // 102d mov edx, edx
    0xff, 0x24, 0xd5, 0x80, 0x10, 0x00, 0x00, // 102f jmp [rdx*8 + 0x1080]
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3, // 1036 third case 1
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 103c padding
    0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3, // 1050 default
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 1056 padding
    0x0e, 0x10, 0, 0, 0, 0, 0, 0, // 1060 -> 0x100e
    0x28, 0x10, 0, 0, 0, 0, 0, 0, // 1068 -> 0x1028
    0x1c, 0x10, 0, 0, 0, 0, 0, 0, // 1070 -> 0x101c
    0x22, 0x10, 0, 0, 0, 0, 0, 0, // 1078 -> 0x1022
    0x13, 0x10, 0, 0, 0, 0, 0, 0, // 1080 -> 0x1013, past the inner guard
    0x36, 0x10, 0, 0, 0, 0, 0, 0, // 1088 -> 0x1036
];

/// [`NESTED_SWITCH`] whose inner case 1 is `mov edi, 5; jmp 0x1005`: past the outer guard, so the
/// first round's bound is no bound once the second round's arms are walked.
const REENTERED_SWITCH: &[u8] = &[
    0x83, 0xff, 0x01, // 1000 cmp edi, 1
    0x77, 0x2a, // 1003 ja 0x102f
    0x89, 0xff, // 1005 mov edi, edi
    0xff, 0x24, 0xfd, 0x40, 0x10, 0x00, 0x00, // 1007 jmp [rdi*8 + 0x1040]
    0x83, 0xfe, 0x01, // 100e cmp esi, 1
    0x77, 0x1c, // 1011 ja 0x102f
    0x89, 0xf6, // 1013 mov esi, esi
    0xff, 0x24, 0xf5, 0x50, 0x10, 0x00, 0x00, // 1015 jmp [rsi*8 + 0x1050]
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3, // 101c inner case 0
    0xbf, 0x05, 0x00, 0x00, 0x00, 0xeb, 0xdc, // 1022 inner case 1: mov edi, 5; jmp 0x1005
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3, // 1029 outer case 1
    0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3, // 102f default
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 1035 padding
    0x0e, 0x10, 0, 0, 0, 0, 0, 0, // 1040 -> 0x100e
    0x29, 0x10, 0, 0, 0, 0, 0, 0, // 1048 -> 0x1029
    0x1c, 0x10, 0, 0, 0, 0, 0, 0, // 1050 -> 0x101c
    0x22, 0x10, 0, 0, 0, 0, 0, 0, // 1058 -> 0x1022
];

#[test]
fn a_later_round_reentering_the_first_rounds_guarded_dispatch_drops_the_rounds() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: REENTERED_SWITCH.to_vec(),
        name: "reentered",
    };
    let output = match decompile(&target, &program, BASE) {
        Ok(response) => response.output.text().to_string(),
        Err(refused) => format!("{refused:?}"),
    };
    assert!(!output.contains("r2sleigh_carrier_u32(10)"), "{output}");
}

#[test]
fn a_later_round_entering_an_earlier_rounds_guarded_arm_drops_the_rounds() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: BYPASSED_SWITCH.to_vec(),
        name: "bypassed",
    };
    let output = match decompile(&target, &program, BASE) {
        Ok(response) => response.output.text().to_string(),
        Err(refused) => format!("{refused:?}"),
    };
    // The inner table's two entries are no bound on `esi` once the third switch's arm 0 runs.
    assert!(!output.contains("r2sleigh_carrier_u32(10)"), "{output}");
    assert!(!output.contains("r2sleigh_carrier_u32(20)"), "{output}");
}

/// [`NESTED_SWITCH`]'s shape whose outer case 1 runs `filler` diamonds on `edx`, on no path to a
/// dispatch; where `nested` is false the outer case 0 returns, so no later round runs.
fn arm_switch(nested: bool, filler: usize) -> Vec<u8> {
    arm_switch_ending(nested, filler, false)
}

/// [`arm_switch`] whose outer case 1 jumps back to the entry where `looped`: a switch in a loop.
fn arm_switch_ending(nested: bool, filler: usize, looped: bool) -> Vec<u8> {
    let rel32 = |code: &mut Vec<u8>, at: usize, value: u64| {
        let value = u32::try_from(value).expect("fits").to_le_bytes();
        code[at..at + 4].copy_from_slice(&value);
    };
    // cmp edi, 1; ja default; mov edi, edi; jmp [rdi*8 + outer]
    let mut code = vec![
        0x83, 0xff, 0x01, 0x0f, 0x87, 0, 0, 0, 0, 0x89, 0xff, 0xff, 0x24, 0xfd,
    ];
    code.extend([0; 4]);
    let case0 = code.len();
    if nested {
        // cmp esi, 1; ja default; mov esi, esi; jmp [rsi*8 + inner]
        code.extend([
            0x83, 0xfe, 0x01, 0x0f, 0x87, 0, 0, 0, 0, 0x89, 0xf6, 0xff, 0x24, 0xf5,
        ]);
        code.extend([0; 4]);
    }
    let inner = [code.len(), code.len() + 6];
    code.extend([0xb8, 10, 0, 0, 0, 0xc3, 0xb8, 20, 0, 0, 0, 0xc3]);
    let case1 = code.len();
    code.extend([0xb8, 30, 0, 0, 0]);
    for _ in 0..filler {
        code.extend([0x85, 0xd2, 0x74, 0x02, 0xff, 0xc0]); // test edx, edx; jz +2; inc eax
    }
    match looped {
        // jmp 0 (rel32 back to the entry)
        true => code.extend(
            [0xe9]
                .into_iter()
                .chain((-(code.len() as i32 + 5)).to_le_bytes()),
        ),
        false => code.push(0xc3),
    }
    let default = code.len();
    code.extend([0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3]);
    code.resize(code.len().next_multiple_of(8), 0);
    let tables = code.len();
    for arm in [case0, case1, inner[0], inner[1]] {
        code.extend((BASE + arm as u64).to_le_bytes());
    }
    rel32(&mut code, 5, (default - 9) as u64);
    rel32(&mut code, 14, BASE + tables as u64);
    if nested {
        rel32(&mut code, case0 + 5, (default - case0 - 9) as u64);
        rel32(&mut code, case0 + 14, BASE + tables as u64 + 16);
    }
    code
}

/// A fixture whose execution control is one held meter, so a test reads the work its requests spent.
struct Metered {
    fixture: Fixture,
    control: r2engine::EngineExecutionControl,
}

impl r2engine::body::Bytes for Metered {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        self.fixture.read(vaddr, max)
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        self.fixture.region(vaddr)
    }
}

impl r2engine::body::Program for Metered {
    fn is_entry(&self, vaddr: u64) -> bool {
        self.fixture.is_entry(vaddr)
    }
}

impl AloneProgram for Metered {
    fn holds_static_data(&self, vaddr: u64) -> bool {
        self.fixture.holds_static_data(vaddr)
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        self.fixture.extents()
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.fixture.name_at(vaddr)
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.fixture.import_at(vaddr)
    }

    fn control(&self) -> r2engine::EngineExecutionControl {
        self.control.clone()
    }
}

impl Program for Metered {}

/// The meters of a decompile of `bytes`, and how many switches it renders.
fn decompile_metered(bytes: Vec<u8>) -> (r2engine::EngineExecutionControl, usize) {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Metered {
        fixture: Fixture {
            bytes,
            name: "arms",
        },
        control: r2engine::EngineExecutionControl::default(),
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let switches = response.output.text().matches("switch (").count();
    (program.control, switches)
}

/// An AMX encoding only AppleSilicon (the walk's decoder) admits: the capture is lifted with v8A,
/// so it is decoded again on the database thread and refused, as the base refuses it (D716).
#[test]
fn an_encoding_only_the_walk_s_decoder_admits_is_refused_as_the_capture_s_lift_refuses_it() {
    const AMX: &[u8] = &[
        0x01, 0x10, 0x20, 0x00, // 0x1000 AMX ldx x1, AppleSilicon's alone
        0xc0, 0x03, 0x5f, 0xd6, // 0x1004 ret
    ];
    let machine = Machine::new("aarch64", "aarch64", 64);
    let target = machine.target();
    let program = Metered {
        fixture: Fixture {
            bytes: AMX.to_vec(),
            name: "amx",
        },
        control: r2engine::EngineExecutionControl::default(),
    };
    let refused = decompile(&target, &program, BASE).expect_err("the capture's lift refuses");
    let refused = format!("{refused:?}");
    assert!(
        refused.contains("Unable to resolve constructor"),
        "{refused}"
    );
    let control = &program.control;
    assert!(control.relifts() > 0, "decoded again");
    assert_eq!(control.unwalked(), 0, "no walk claimed the capture");
}

/// The SSA work a decompile of `bytes` spends, and how many switches it renders.
fn decompile_work(bytes: Vec<u8>) -> (u64, usize) {
    let (control, switches) = decompile_metered(bytes);
    (control.work_spent(), switches)
}

/// A later round copies only its region's lifts out of its walk, never the body (D367): the outer
/// case 1's `filler` diamonds reach no new dispatch, so they add no copied lift.
#[test]
fn a_later_round_copies_only_its_regions_lifts() {
    let copied = |filler| {
        let (control, switches) = decompile_metered(arm_switch(true, filler));
        assert_eq!(switches, 2);
        control.round_lifts()
    };
    let (short, long) = (copied(0), copied(40));
    // Two instructions each: the outer dispatch's block, the case 0 guard, the inner dispatch's.
    assert_eq!((short, long), (6, 6), "copied {short} and {long} lifts");
}

/// In a loop (the outer case 1 jumps back to the entry) the diamonds lie on a path to the inner
/// dispatch, so the round's region holds them: copied once, `|region|`, never once per round.
#[test]
fn a_later_round_in_a_loop_copies_its_region_once() {
    let copied = |filler| {
        let (control, _) = decompile_metered(arm_switch_ending(true, filler, true));
        control.round_lifts()
    };
    let (short, long) = (copied(0), copied(40));
    // Three lifts per diamond: `test`, `jz`, `inc`.
    assert_eq!(long - short, 3 * 40, "copied {short} and {long} lifts");
}

#[test]
fn the_later_rounds_check_seals_no_block_on_no_path_to_a_dispatch() {
    let arm = |nested: bool, switches: usize| {
        let (short, long) = (arm_switch(nested, 0), arm_switch(nested, 40));
        let ((short, short_switches), (long, long_switches)) =
            (decompile_work(short), decompile_work(long));
        assert_eq!((short_switches, long_switches), (switches, switches));
        long - short
    };
    // The decompile seals the arm once either way; a check sealing the whole body seals it again (D367).
    let (once, checked) = (arm(false, 1), arm(true, 2));
    assert!(
        checked * 4 < once * 5,
        "the arm cost {checked} with a later round, {once} without"
    );
}

/// clang -O2's `switch (op) { case 1: .. case 5: }` (sw3.c `base1`): `dec edi` biases the selector and
/// zero-extends it in the guard's block, and only the dispatch reads that widening.
const BIASED_TABLE_SWITCH: &[u8] = &[
    0x55, 0x48, 0x89, 0xe5, // 1000 push rbp; mov rbp, rsp
    0xff, 0xcf, // 1004 dec edi
    0x83, 0xff, 0x04, // 1006 cmp edi, 4
    0x77, 0x29, // 1009 ja 0x1034
    0x48, 0x8d, 0x05, 0x2e, 0x00, 0x00, 0x00, // 100b lea rax, [0x1040]
    0x48, 0x63, 0x0c, 0xb8, // 1012 movsxd rcx, dword [rax + rdi*4]
    0x48, 0x01, 0xc1, // 1016 add rcx, rax
    0xff, 0xe1, // 1019 jmp rcx
    0x01, 0xf2, 0xeb, 0x1a, // 101b case 1: add edx, esi
    0x21, 0xf2, 0xeb, 0x16, // 101f case 5: and edx, esi
    0x0f, 0xaf, 0xd6, 0xeb, 0x11, // 1023 case 3: imul edx, esi
    0x31, 0xf2, 0xeb, 0x0d, // 1028 case 4: xor edx, esi
    0x89, 0xf0, 0x29, 0xd0, 0x89, 0xc2, 0xeb, 0x05, // 102c case 2: edx = esi - edx
    0xba, 0x07, 0x00, 0x00, 0x00, // 1034 default: mov edx, 7
    0x8d, 0x04, 0x52, 0x01, 0xf0, 0x5d, 0xc3, // 1039 return edx * 3 + esi
    0xdb, 0xff, 0xff, 0xff, 0xec, 0xff, 0xff, 0xff, // 1040 table, relative to itself
    0xe3, 0xff, 0xff, 0xff, 0xe8, 0xff, 0xff, 0xff, 0xdf, 0xff, 0xff, 0xff,
];

/// The guard block's widening of a biased selector (`BIASED_TABLE_SWITCH`) is part of the dispatch:
/// the `switch` stands for it, so it neither refuses the function nor renders beside it.
#[test]
fn a_selector_widened_before_the_guard_is_part_of_the_dispatch() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: BIASED_TABLE_SWITCH.to_vec(),
        name: "base1",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    assert!(response.output.function().is_some(), "{}", response.output);
    let output = response.output.text();
    assert!(output.contains("switch ("), "{output}");
    assert!(!output.contains("r2dec gap"), "{output}");
    assert!(!output.contains("residual"), "{output}");
    for spelled in ["+", "-", "*", "^", "&", "= 7"] {
        assert!(output.contains(spelled), "{spelled}: {output}");
    }
}

/// gcc -O2's dispatch (diffutils `0xed00`): the target `add rax, rdx` leaves in RAX, which the arms'
/// calls do not read, since their callee takes no argument.
const TABLE_SWITCH_INTO_CALLS: &[u8] = &[
    0x53, 0x89, 0xfb, // 1000 push rbx; mov ebx, edi
    0x83, 0xff, 0x03, 0x77, 0x3d, // 1003 cmp edi, 3; ja 0x1045
    0x48, 0x8d, 0x15, 0x3d, 0x00, 0x00, 0x00, // 1008 lea rdx, [0x104c]
    0x89, 0xf8, // 100f mov eax, edi
    0x48, 0x63, 0x04, 0x82, // 1011 movsxd rax, dword [rdx + rax*4]
    0x48, 0x01, 0xd0, 0xff, 0xe0, // 1015 add rax, rdx; jmp rax
    0xe8, 0x3d, 0x00, 0x00, 0x00, 0xb8, 0x0a, 0x00, 0x00, 0x00, 0x5b, 0xc3, // 101a case 0
    0xe8, 0x31, 0x00, 0x00, 0x00, 0xb8, 0x14, 0x00, 0x00, 0x00, 0x5b, 0xc3, // 1026 case 1
    0xe8, 0x25, 0x00, 0x00, 0x00, 0xb8, 0x1e, 0x00, 0x00, 0x00, 0x5b, 0xc3, // 1032 case 2
    0xb8, 0x28, 0x00, 0x00, 0x00, 0x5b, 0xc3, // 103e case 3
    0x31, 0xc0, 0x5b, 0xc3, // 1045 default
    0x0f, 0x1f, 0x00, // 1049 padding
    0xce, 0xff, 0xff, 0xff, 0xda, 0xff, 0xff, 0xff, // 104c table, relative to itself
    0xe6, 0xff, 0xff, 0xff, 0xf2, 0xff, 0xff, 0xff, 0xc7, 0x05, 0x00, 0x10, 0x00, 0x00, 0x01, 0x00,
    0x00, 0x00, 0xc3, // 105c leaf: a store; ret
];

/// A carrier a complete call boundary does not read is no reader of the dispatch target it holds.
#[test]
fn a_dispatch_target_left_in_a_register_a_call_does_not_read_is_part_of_the_dispatch() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: TABLE_SWITCH_INTO_CALLS.to_vec(),
        name: "pick",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    assert!(response.output.function().is_some(), "{}", response.output);
    let output = response.output.text();
    assert!(output.contains("switch ("), "{output}");
    assert!(!output.contains("r2dec gap"), "{output}");
    for (case, returns) in [(0, "10"), (1, "20"), (2, "30"), (3, "40")] {
        assert!(output.contains(&format!("case {case}:")), "{output}");
        assert!(returns_constant(output, returns), "{output}");
    }
}

/// clang's AArch64 byte-table dispatch (toybox `0x49bb4`): the guard's block zero-extends the
/// selector (`eor w9`), and only the dispatch's `ldrb` reads the widened x9.
const A64_BYTE_TABLE_SWITCH: &[u8] = &[
    0x09, 0x3c, 0x0c, 0x53, // 1000 ubfx w9, w0, #12, #4
    0x29, 0x01, 0x1d, 0x52, // 1004 eor w9, w9, #8
    0x3f, 0x0d, 0x00, 0x71, // 1008 cmp w9, #3
    0xc8, 0x01, 0x00, 0x54, // 100c b.hi 0x1044
    0xea, 0x01, 0x00, 0x10, // 1010 adr x10, 0x104c
    0x8b, 0x00, 0x00, 0x10, // 1014 adr x11, 0x1024
    0x4c, 0x69, 0x69, 0x38, // 1018 ldrb w12, [x10, x9]
    0x6b, 0x09, 0x0c, 0x8b, // 101c add x11, x11, x12, lsl #2
    0x60, 0x01, 0x1f, 0xd6, // 1020 br x11
    0x40, 0x01, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6, // 1024 case 0: return 10
    0x80, 0x02, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6, // 102c case 1: return 20
    0xc0, 0x03, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6, // 1034 case 2: return 30
    0x00, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6, // 103c case 3: return 40
    0x00, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6, // 1044 default: return 0
    0x00, 0x02, 0x04, 0x06, // 104c byte offsets, in words from 0x1024
];

/// `A64_BYTE_TABLE_SWITCH`: the widening in the guard's block belongs to the dispatch on AArch64 too.
#[test]
fn an_aarch64_selector_widened_before_the_guard_is_part_of_the_dispatch() {
    let machine = Machine::new("aarch64", "aarch64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: A64_BYTE_TABLE_SWITCH.to_vec(),
        name: "pick",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    assert!(response.output.function().is_some(), "{}", response.output);
    let output = response.output.text();
    assert!(output.contains("switch ("), "{output}");
    assert!(!output.contains("r2dec gap"), "{output}");
    assert!(!output.contains("residual"), "{output}");
    for returns in ["10", "20", "30", "40"] {
        assert!(returns_constant(output, returns), "{output}");
    }
}

/// `A64_BYTE_TABLE_SWITCH` with one more operation in the dispatch's block, the table's row 1 at word
/// `row` of the arms, and a default that returns by `result`; word 8 is the default, word 10 its copy.
fn holed_table_switch(dispatched: u32, row: u8, result: u32) -> Vec<u8> {
    let words = [
        0x530c_3c09, // 1000 ubfx w9, w0, #12, #4
        0x521d_0129, // 1004 eor w9, w9, #8
        0x7100_0d3f, // 1008 cmp w9, #3
        0x5400_01e8, // 100c b.hi 0x1048
        dispatched,  // 1010
        0x1000_022a, // 1014 adr x10, 0x1058
        0x1000_008b, // 1018 adr x11, 0x1028
        0x3869_694c, // 101c ldrb w12, [x10, x9]
        0x8b0c_096b, // 1020 add x11, x11, x12, lsl #2
        0xd61f_0160, // 1024 br x11
        0x5280_0140, // 1028 case 0: return 10
        0xd65f_03c0,
        0x5280_0280, // 1030 return 20
        0xd65f_03c0,
        0x5280_03c0, // 1038 case 2: return 30
        0xd65f_03c0,
        0x5280_0500, // 1040 case 3: return 40
        0xd65f_03c0,
        result, // 1048 default
        0xd65f_03c0,
        result, // 1050 the default's copy
        0xd65f_03c0,
        u32::from_le_bytes([0, row, 4, 6]), // 1058 byte offsets, in words from 0x1028
    ];
    words.iter().copied().flat_map(u32::to_le_bytes).collect()
}

const A64_NOP: u32 = 0xd503_201f;
const A64_RETURN_ZERO: u32 = 0x5280_0000; // mov w0, #0

/// What the certificate of `holed_table_switch`'s dispatch states as its default, and the C.
fn holed_switch(dispatched: u32, row: u8, result: u32) -> (Option<u64>, String) {
    let machine = Machine::new("aarch64", "aarch64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: holed_table_switch(dispatched, row, result),
        name: "pick",
    };
    let prepared = r2engine::native::analysed(&target, &program, BASE).expect("analysed");
    let artifact = prepared.artifact().shared_artifact();
    let mut switches = artifact.certificates().switches.values();
    let switch = switches.next().expect("a switch");
    assert_eq!(switch.cases.len(), 4, "the rows are the table's");
    assert_eq!(switch.guard.expect("a guard").default, BASE + 0x48);
    let response = decompile(&target, &program, BASE).expect("decompile");
    assert!(response.output.function().is_some(), "{}", response.output);
    let output = response.output.text().to_owned();
    assert!(output.contains("switch ("), "{output}");
    assert!(!output.contains("r2dec gap"), "{output}");
    for case in ["case 0:", "case 2:", "case 3:"] {
        assert!(output.contains(case), "{output}");
    }
    (switch.default, output)
}

/// A row that enters the guard's default as the guard does is a hole of the table and no case (D901).
#[test]
fn a_table_row_that_reaches_the_guards_default_is_no_case() {
    let (default, output) = holed_switch(A64_NOP, 8, A64_RETURN_ZERO);
    assert!(!output.contains("case 1:"), "{output}");
    assert!(output.contains("default:"), "{output}");
    assert_eq!(default, Some(BASE + 0x48));
}

/// A row stays a case where it reaches a block of its own, though its bytes are the default's, and
/// where the dispatch's block leaves the default another register or another memory than the guard.
#[test]
fn a_table_row_that_enters_the_default_otherwise_stays_a_case() {
    for (dispatched, row, result) in [
        (A64_NOP, 2, A64_RETURN_ZERO),
        (A64_NOP, 10, A64_RETURN_ZERO),
        (0x5280_00e1, 8, 0x2a01_03e0), // mov w1, #7; the default is mov w0, w1
        (0xb900_003f, 8, A64_RETURN_ZERO), // str wzr, [x1]
    ] {
        let (default, output) = holed_switch(dispatched, row, result);
        assert_eq!(default, None, "{output}");
        assert!(output.contains("case 1:"), "{output}");
        assert!(!output.contains("default:"), "{output}");
    }
}

/// `TABLE_SWITCH_INTO_CALLS` where case 0 passes the dispatch target to `sink` (`mov rdi, rax`).
const TABLE_SWITCH_TARGET_AS_ARGUMENT: &[u8] = &[
    0x53, 0x83, 0xff, 0x03, 0x77, 0x36, // 1000 push rbx; cmp edi, 3; ja 0x103c
    0x48, 0x8d, 0x15, 0x33, 0x00, 0x00, 0x00, // 1006 lea rdx, [0x1040]
    0x89, 0xf8, 0x48, 0x63, 0x04, 0x82, // 100d mov eax, edi; movsxd rax, dword [rdx + rax*4]
    0x48, 0x01, 0xd0, 0xff, 0xe0, // 1013 add rax, rdx; jmp rax
    0x48, 0x89, 0xc7, 0xe8, 0x30, 0x00, 0x00, 0x00, // 1018 case 0: mov rdi, rax; call 0x1050
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0x5b, 0xc3, // 1020 return 10
    0xb8, 0x14, 0x00, 0x00, 0x00, 0x5b, 0xc3, // 1027 case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0x5b, 0xc3, // 102e case 2
    0xb8, 0x28, 0x00, 0x00, 0x00, 0x5b, 0xc3, // 1035 case 3
    0x31, 0xc0, 0x5b, 0xc3, // 103c default
    0xd8, 0xff, 0xff, 0xff, 0xe7, 0xff, 0xff, 0xff, // 1040 table, relative to itself
    0xee, 0xff, 0xff, 0xff, 0xf5, 0xff, 0xff, 0xff, 0x48, 0x89, 0x3d, 0x00, 0x10, 0x00, 0x00,
    0xc3, // 1050 sink: mov [rip + 0x1000], rdi; ret
];

/// `BIASED_TABLE_SWITCH`'s shape where case 1 returns the widened index (`mov rax, rdi`).
const BIASED_INDEX_RETURNED: &[u8] = &[
    0xff, 0xcf, 0x83, 0xff, 0x03, 0x77, 0x26, // 1000 dec edi; cmp edi, 3; ja 0x102d
    0x48, 0x8d, 0x05, 0x22, 0x00, 0x00, 0x00, // 1007 lea rax, [0x1030]
    0x48, 0x63, 0x0c, 0xb8, 0x48, 0x01, 0xc1, 0xff,
    0xe1, // 100e movsxd rcx, ...; add rcx, rax; jmp rcx
    0x48, 0x89, 0xf8, 0xc3, // 1017 case 0: return rdi
    0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3, // 101b case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3, // 1021 case 2
    0xb8, 0x28, 0x00, 0x00, 0x00, 0xc3, // 1027 case 3
    0x31, 0xc0, 0xc3, // 102d default
    0xe7, 0xff, 0xff, 0xff, 0xeb, 0xff, 0xff, 0xff, // 1030 table, relative to itself
    0xf1, 0xff, 0xff, 0xff, 0xf7, 0xff, 0xff, 0xff,
];

/// No operation a switch's dispatch owns defines a value an obligation outside the dispatch reads.
/// Each dispatch's size, and how many of its operations sit before its block.
fn dispatch_hides_no_read(machine: &Machine, program: &dyn Program) -> Vec<(usize, usize)> {
    let target = machine.target();
    let prepared = r2engine::native::analysed(&target, program, BASE).expect("analysed");
    let artifact = prepared.artifact().shared_artifact();
    let (graph, inventory) = (artifact.graph(), artifact.obligations());
    let mut shapes = Vec::new();
    for switch in artifact.certificates().switches.values() {
        let dispatch = &switch.dispatch;
        for obligation in inventory.obligations().values() {
            let at = obligation.source.graph_inst();
            if at.is_some_and(|at| dispatch.contains(&at)) {
                continue;
            }
            for input in &obligation.inputs {
                let definition = graph.def_inst(*input);
                assert!(
                    definition.is_none_or(|definition| !dispatch.contains(&definition)),
                    "{:?} reads {input:?}, which the dispatch {dispatch:?} owns",
                    obligation.id
                );
            }
        }
        let before = (dispatch.iter())
            .filter(|inst| graph.block_addr_of(**inst) != Some(switch.block_addr))
            .count();
        shapes.push((dispatch.len(), before));
    }
    shapes
}

/// A dispatch target a call takes as its argument, and a widened index a case returns, are read
/// outside the dispatch, so the dispatch owns neither; the three that render own what only they read.
#[test]
fn a_value_read_outside_the_dispatch_is_never_part_of_it() {
    let x86 = Machine::new("x86-64", "x86-64", 64);
    let arm = Machine::new("aarch64", "aarch64", 64);
    for (machine, bytes, shape) in [
        (&x86, TABLE_SWITCH_TARGET_AS_ARGUMENT, (1, 0)),
        (&x86, BIASED_INDEX_RETURNED, (7, 0)),
        (&x86, BIASED_TABLE_SWITCH, (8, 1)),
        (&x86, TABLE_SWITCH_INTO_CALLS, (8, 0)),
        (&arm, A64_BYTE_TABLE_SWITCH, (9, 1)),
        (&x86, TABLE_ENTRY_RETURNED, (2, 0)),
        (&x86, BIASED_INDEX_CALLED_THROUGH_MEMORY, (1, 0)),
    ] {
        let program = Fixture {
            bytes: bytes.to_vec(),
            name: "pick",
        };
        let shapes = dispatch_hides_no_read(machine, &program);
        assert_eq!(shapes, [shape], "{bytes:02x?}");
    }
    for (machine, bytes, shape) in [
        (&x86, BIASED_INDEX_TAIL_CALLED, (7, 0)),
        (&x86, BIASED_INDEX_CALLED, (7, 0)),
        (&arm, A64_BIASED_INDEX_TAIL_CALLED, (8, 0)),
    ] {
        let program = WithSink { bytes, sink: SINK };
        let shapes = dispatch_hides_no_read(machine, &program);
        assert_eq!(shapes, [shape], "{bytes:02x?}");
    }
}

/// gcc's dispatch with the table entry left in RAX, which case 0 returns (`ret`): the return reads
/// it with no graph use site.
const TABLE_ENTRY_RETURNED: &[u8] = &[
    0x83, 0xff, 0x03, 0x77, 0x26, // 1000 cmp edi, 3; ja 0x102b
    0x48, 0x8d, 0x15, 0x24, 0x00, 0x00, 0x00, // 1005 lea rdx, [0x1030]
    0x89, 0xf8, 0x48, 0x63, 0x04, 0x82, // 100c mov eax, edi; movsxd rax, [rdx + rax*4]
    0x48, 0x8d, 0x0c, 0x10, 0xff, 0xe1, // 1012 lea rcx, [rax + rdx]; jmp rcx
    0xc3, // 1018 case 0: return the entry
    0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3, // 1019 case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3, // 101f case 2
    0xb8, 0x28, 0x00, 0x00, 0x00, 0xc3, // 1025 case 3
    0x31, 0xc0, 0xc3, 0x90, 0x90, // 102b default
    0xe8, 0xff, 0xff, 0xff, 0xe9, 0xff, 0xff, 0xff, // 1030 table, relative to itself
    0xef, 0xff, 0xff, 0xff, 0xf5, 0xff, 0xff, 0xff,
];

/// `BIASED_INDEX_CALLED` through a pointer in memory with EDX set and ESI not: the arguments are
/// unproven, so the call may read every carrier, the target in RCX among them.
const BIASED_INDEX_CALLED_THROUGH_MEMORY: &[u8] = &[
    0xff, 0xcf, 0x83, 0xff, 0x03, 0x77, 0x33, // 1000 dec edi; cmp edi, 3; ja 0x103a
    0x48, 0x8d, 0x05, 0x32, 0x00, 0x00, 0x00, // 1007 lea rax, [0x1040]
    0x48, 0x63, 0x0c, 0xb8, 0x48, 0x01, 0xc1, 0xff,
    0xe1, // 100e movsxd rcx; add rcx, rax; jmp rcx
    0xba, 0x05, 0x00, 0x00, 0x00, // 1017 case 0: mov edx, 5
    0xff, 0x15, 0x00, 0x10, 0x00, 0x00, // 101c call [rip + 0x1000]
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3, // 1022 return 10
    0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3, // 1028 case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3, // 102e case 2
    0xb8, 0x28, 0x00, 0x00, 0x00, 0xc3, // 1034 case 3
    0x31, 0xc0, 0xc3, 0x0f, 0x1f, 0x00, // 103a default
    0xd7, 0xff, 0xff, 0xff, 0xe8, 0xff, 0xff, 0xff, // 1040 table, relative to itself
    0xee, 0xff, 0xff, 0xff, 0xf4, 0xff, 0xff, 0xff,
];

/// The function each `WithSink` fixture's case 0 calls or tail-calls: it stores its first argument.
const SINK: u64 = 0x1048;

/// `BIASED_TABLE_SWITCH`'s widening where case 0 tail-calls `sink` with it (`jmp sink`, RDI live).
const BIASED_INDEX_TAIL_CALLED: &[u8] = &[
    0xff, 0xcf, 0x83, 0xff, 0x03, 0x77, 0x2e, // 1000 dec edi; cmp edi, 3; ja 0x1035
    0x48, 0x8d, 0x05, 0x2a, 0x00, 0x00, 0x00, // 1007 lea rax, [0x1038]
    0x48, 0x63, 0x0c, 0xb8, 0x48, 0x01, 0xc1, 0xff,
    0xe1, // 100e movsxd rcx; add rcx, rax; jmp rcx
    0xe9, 0x2c, 0x00, 0x00, 0x00, // 1017 case 0: jmp 0x1048 (sink)
    0x31, 0xff, 0xe8, 0x25, 0x00, 0x00, 0x00, 0xb8, 0x14, 0x00, 0x00, 0x00,
    0xc3, // 101c case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3, // 1029 case 2
    0xb8, 0x28, 0x00, 0x00, 0x00, 0xc3, // 102f case 3
    0x31, 0xc0, 0xc3, // 1035 default
    0xdf, 0xff, 0xff, 0xff, 0xe4, 0xff, 0xff, 0xff, // 1038 table, relative to itself
    0xf1, 0xff, 0xff, 0xff, 0xf7, 0xff, 0xff, 0xff, 0x48, 0x89, 0x3d, 0x00, 0x10, 0x00, 0x00,
    0xc3, // 1048 sink: mov [rip + 0x1000], rdi; ret
];

/// `BIASED_INDEX_TAIL_CALLED` where case 0 calls `sink` and returns 10: its `CallUse` of RDI is a
/// read the complete boundary owes.
const BIASED_INDEX_CALLED: &[u8] = &[
    0xff, 0xcf, 0x83, 0xff, 0x03, 0x77, 0x2d, // 1000 dec edi; cmp edi, 3; ja 0x1034
    0x48, 0x8d, 0x05, 0x2a, 0x00, 0x00, 0x00, // 1007 lea rax, [0x1038]
    0x48, 0x63, 0x0c, 0xb8, 0x48, 0x01, 0xc1, 0xff,
    0xe1, // 100e movsxd rcx; add rcx, rax; jmp rcx
    0xe8, 0x2c, 0x00, 0x00, 0x00, 0xb8, 0x0a, 0x00, 0x00, 0x00,
    0xc3, // 1017 case 0: call sink
    0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3, // 1022 case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3, // 1028 case 2
    0xb8, 0x28, 0x00, 0x00, 0x00, 0xc3, // 102e case 3
    0x31, 0xc0, 0xc3, 0x90, // 1034 default
    0xdf, 0xff, 0xff, 0xff, 0xea, 0xff, 0xff, 0xff, // 1038 table, relative to itself
    0xf0, 0xff, 0xff, 0xff, 0xf6, 0xff, 0xff, 0xff, 0x48, 0x89, 0x3d, 0xf9, 0x0f, 0x00, 0x00,
    0xc3, // 1048 sink: mov [rip + 0xff9], rdi; ret
];

/// `A64_BYTE_TABLE_SWITCH`'s shape where `sub w0` widens the selector into x0 and case 0 tail-calls
/// `sink` with it (`b sink`).
const A64_BIASED_INDEX_TAIL_CALLED: &[u8] = &[
    0x00, 0x04, 0x00, 0x51, // 1000 sub w0, w0, #1
    0x1f, 0x0c, 0x00, 0x71, // 1004 cmp w0, #3
    0xa8, 0x01, 0x00, 0x54, // 1008 b.hi 0x103c
    0xca, 0x01, 0x00, 0x10, // 100c adr x10, 0x1044
    0x8b, 0x00, 0x00, 0x10, // 1010 adr x11, 0x1020
    0x4c, 0x69, 0x60, 0x38, // 1014 ldrb w12, [x10, x0]
    0x6b, 0x09, 0x0c, 0x8b, // 1018 add x11, x11, x12, lsl #2
    0x60, 0x01, 0x1f, 0xd6, // 101c br x11
    0x0a, 0x00, 0x00, 0x14, // 1020 case 0: b 0x1048 (sink)
    0x80, 0x02, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6, // 1024 case 1: return 20
    0xc0, 0x03, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6, // 102c case 2: return 30
    0x00, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6, // 1034 case 3: return 40
    0x00, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6, // 103c default: return 0
    0x00, 0x01, 0x03, 0x05, // 1044 byte offsets, in words from 0x1020
    0x01, 0x80, 0x00, 0x10, 0x20, 0x00, 0x00, 0xf9, // 1048 sink: adr x1, 0x2048; str x0, [x1]
    0xc0, 0x03, 0x5f, 0xd6, // 1050 ret
];

/// A fixture whose `sink` is a function entry, so a jump to it is a tail call.
struct WithSink {
    bytes: &'static [u8],
    sink: u64,
}

impl r2engine::body::Bytes for WithSink {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let offset = usize::try_from(vaddr.checked_sub(BASE)?).ok()?;
        let slice = self.bytes.get(offset..)?;
        (!slice.is_empty()).then(|| slice[..slice.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        code_region(self.bytes.len(), vaddr)
    }
}

impl r2engine::body::Program for WithSink {
    fn is_entry(&self, vaddr: u64) -> bool {
        vaddr == BASE || vaddr == self.sink
    }
}

impl AloneProgram for WithSink {
    fn holds_static_data(&self, _vaddr: u64) -> bool {
        false
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == BASE)
            .then(|| r2abi::SymbolName::new("pick"))
            .or_else(|| (vaddr == self.sink).then(|| r2abi::SymbolName::new("sink")))
    }

    fn import_at(&self, _vaddr: u64) -> Option<r2abi::SymbolName> {
        None
    }
}

impl Program for WithSink {}

/// A call's or tail call's argument is a boundary read, so the widened index stays out of the
/// dispatch; a tail call from an unproven result is a gap naming `sink` (r2dec `tail_call`).
#[test]
fn a_widened_index_a_call_passes_is_not_part_of_the_dispatch() {
    for (aarch64, bytes, called, gaps) in [
        (false, BIASED_INDEX_TAIL_CALLED, "call to sink", true),
        (false, BIASED_INDEX_CALLED, "sink(", false),
        (true, A64_BIASED_INDEX_TAIL_CALLED, "call to sink", true),
    ] {
        // Through the program, so what `sink` keeps is its register effect's (D320).
        let size = bytes.len() as u64;
        let functions = [
            ("pick", BASE, SINK - BASE),
            ("sink", SINK, BASE + size - SINK),
        ];
        let literal = common::Literal::of_code(bytes, &functions);
        let literal = if aarch64 {
            literal.in_aarch64()
        } else {
            literal
        };
        let mut open = r2engine::program::OpenProgram::of(literal);
        let rendered = open.rendered(BASE).expect("it renders");
        let output = rendered.response.output.into_text();
        let output = output.as_str();
        assert!(output.contains("switch ("), "{output}");
        assert!(output.contains(called), "{output}");
        assert!(gaps || !output.contains("residual"), "{output}");
        assert!(!output.contains("never assigned"), "{output}");
    }
}

/// `thousands_sep`'s shape (0pack `0x6e17a0`, D333): RBX is `lea rbx, [rsp + 8]` on both arms, and
/// two calls to `sink` read the merge.
const FRAME_ADDRESS_MERGE: &[u8] = &[
    0x53, 0x48, 0x83, 0xec, 0x10, // 1000 push rbx; sub rsp, 0x10
    0x85, 0xff, 0x74, 0x07, // 1005 test edi, edi; je 0x1010
    0x48, 0x8d, 0x5c, 0x24, 0x08, 0xeb, 0x05, // 1009 lea rbx, [rsp + 8]; jmp 0x1015
    0x48, 0x8d, 0x5c, 0x24, 0x08, // 1010 lea rbx, [rsp + 8]
    0x48, 0x89, 0xdf, 0xe8, 0x23, 0x00, 0x00, 0x00, // 1015 mov rdi, rbx; call sink
    0x48, 0x89, 0xdf, 0xe8, 0x1b, 0x00, 0x00, 0x00, // 101d mov rdi, rbx; call sink
    0x48, 0x83, 0xc4, 0x10, 0x5b, 0xc3, // 1025 add rsp, 0x10; pop rbx; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 102b padding
    0x48, 0x89, 0x3d, 0x00, 0x10, 0x00, 0x00, 0xc3, // 1040 sink: mov [rip + 0x1000], rdi; ret
];

/// D254: the merge is one frame object's address on both arms, so each call spells it `&object`
/// and the merge owes nothing more.
#[test]
fn a_merge_of_one_frame_address_read_by_two_calls_renders() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = WithSink {
        bytes: FRAME_ADDRESS_MERGE,
        sink: 0x1040,
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(response.output.function().is_some(), "{output}");
    assert_eq!(
        output.matches("sink((uint64_t)(frame + ").count(),
        2,
        "{output}"
    );
    let ledger = response.obligation_ledger.expect("ledger");
    let framed = (ledger.entries()).filter(|(_, outcome)| {
        *outcome == r2dec::ledger::Outcome::Elided(r2dec::ledger::ElisionReason::FrameAddress)
    });
    assert_eq!(framed.count(), 1, "{output}");
}

/// `FRAME_ADDRESS_MERGE` with one arm at `rsp + 0`: the merge holds two objects' addresses.
const TWO_FRAME_ADDRESSES: &[u8] = &[
    0x53, 0x48, 0x83, 0xec, 0x10, // 1000 push rbx; sub rsp, 0x10
    0x85, 0xff, 0x74, 0x07, // 1005 test edi, edi; je 0x1010
    0x48, 0x8d, 0x5c, 0x24, 0x08, 0xeb, 0x05, // 1009 lea rbx, [rsp + 8]; jmp 0x1015
    0x48, 0x8d, 0x5c, 0x24, 0x00, // 1010 lea rbx, [rsp + 0]
    0x48, 0x89, 0xdf, 0xe8, 0x23, 0x00, 0x00, 0x00, // 1015 mov rdi, rbx; call sink
    0x48, 0x89, 0xdf, 0xe8, 0x1b, 0x00, 0x00, 0x00, // 101d mov rdi, rbx; call sink
    0x48, 0x83, 0xc4, 0x10, 0x5b, 0xc3, // 1025 add rsp, 0x10; pop rbx; ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 102b padding
    0x48, 0x89, 0x3d, 0x00, 0x10, 0x00, 0x00, 0xc3, // 1040 sink: mov [rip + 0x1000], rdi; ret
];

/// A merge of two objects' addresses is no frame address: it is a variable holding either (D254).
#[test]
fn a_merge_of_two_frame_addresses_is_a_variable() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = WithSink {
        bytes: TWO_FRAME_ADDRESSES,
        sink: 0x1040,
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(response.output.function().is_some(), "{output}");
    assert!(output.contains("? (uint64_t)(frame + 16U) : "), "{output}");
    let ledger = response.obligation_ledger.expect("ledger");
    let framed = (ledger.entries()).filter(|(_, outcome)| {
        *outcome == r2dec::ledger::Outcome::Elided(r2dec::ledger::ElisionReason::FrameAddress)
    });
    assert_eq!(framed.count(), 0, "{output}");
}

/// A shrink-wrapped AArch64 return (ls-toybox `0x58a30`): `cbz` reaches the `ret` before the
/// prologue, and the epilogue unwinds the frame, so both ways in hold the entry stack pointer.
const SHRINK_WRAPPED_RETURN: &[u8] = &[
    0xc0, 0x00, 0x00, 0x34, // 1000 cbz w0, 0x1018
    0xfd, 0x7b, 0xbf, 0xa9, // 1004 stp x29, x30, [sp, #-16]!
    0x41, 0x00, 0x00, 0x34, // 1008 cbz w1, 0x1010
    0xa1, 0x00, 0x80, 0xd2, // 100c mov x1, #5
    0xfd, 0x7b, 0xc1, 0xa8, // 1010 ldp x29, x30, [sp], #16
    0x1f, 0x20, 0x03, 0xd5, // 1014 nop
    0xc0, 0x03, 0x5f, 0xd6, // 1018 ret
];

/// `SHRINK_WRAPPED_RETURN` whose epilogue leaves the frame (`ldp x29, x30, [sp]`): the two ways
/// into the `ret` hold different stack pointers, so no exit stack pointer is proven.
const UNBALANCED_RETURN: &[u8] = &[
    0xc0, 0x00, 0x00, 0x34, // 1000 cbz w0, 0x1018
    0xfd, 0x7b, 0xbf, 0xa9, // 1004 stp x29, x30, [sp, #-16]!
    0x41, 0x00, 0x00, 0x34, // 1008 cbz w1, 0x1010
    0xa1, 0x00, 0x80, 0xd2, // 100c mov x1, #5
    0xfd, 0x7b, 0x40, 0xa9, // 1010 ldp x29, x30, [sp]
    0x1f, 0x20, 0x03, 0xd5, // 1014 nop
    0xc0, 0x03, 0x5f, 0xd6, // 1018 ret
];

/// A phi-less merge of the entry stack pointer and the unwound one is the entry pointer, so the
/// shrink-wrapped return's machine state is proven and X1's merge is no unproven-exit seed (D356).
#[test]
fn a_shrink_wrapped_return_restores_the_entry_stack_pointer() {
    let machine = Machine::new("aarch64", "aarch64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: SHRINK_WRAPPED_RETURN.to_vec(),
        name: "pick",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(response.output.function().is_some(), "{output}");
    assert!(response.undecided.is_empty(), "{:?}", response.undecided);
}

/// A refusal names each obligation it leaves undecided by its operation and its seed (D174, D253).
#[test]
fn a_refusal_names_each_undecided_obligation_by_its_operation_and_seed() {
    let machine = Machine::new("aarch64", "aarch64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: UNBALANCED_RETURN.to_vec(),
        name: "pick",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("r2sleigh refused"), "{output}");
    let named = (response.undecided.iter()).map(ToString::to_string);
    let named = named.collect::<Vec<_>>();
    assert!(
        named.iter().any(|named| {
            named.starts_with("volatile-or-unknown at 0x1010:phi:Register:0x4008:8 (X1_")
                && named.contains(" = PHI(")
                && named.contains("seeded by the unproven exit 0x1018:op:")
        }),
        "{named:#?}\n{output}"
    );
}

/// Whether some return in `output` hands back `value`, as itself or in its unproven carrier.
fn returns_constant(output: &str, value: &str) -> bool {
    output.contains(&format!("return {value};")) || output.contains(&format!("({value});"))
}

/// A case that returns the table entry left in RAX reads it through the return's boundary.
#[test]
fn a_table_entry_a_case_returns_is_not_part_of_the_dispatch() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: TABLE_ENTRY_RETURNED.to_vec(),
        name: "pick",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    assert!(response.output.function().is_some(), "{}", response.output);
    let output = response.output.text();
    assert!(output.contains("switch ("), "{output}");
    assert!(!output.contains("residual"), "{output}");
}

/// `TABLE_SWITCH` as gcc -O0 compiles it: the index is spilled to its home
/// on entry, the guard compares the home, and the dispatch reloads it.
///
/// ```text
///   1000  push rbp ; mov rbp, rsp
///   1004  mov  [rbp - 4], edi          ; the parameter's home
///   1007  cmp  dword [rbp - 4], 3      ; the guard reads the home
///   100b  ja   0x1033
///   100d  mov  eax, [rbp - 4]          ; and so does the dispatch
///   1010  jmp  [rax*8 + 0x1040]
///   1017  case 0 .. 102c case 3, 1033 default: mov eax, k ; pop rbp ; ret
///   1040  the four entries
/// ```
const SPILLED_TABLE_SWITCH: &[u8] = &[
    0x55, 0x48, 0x89, 0xe5, // 1000 push rbp; mov rbp, rsp
    0x89, 0x7d, 0xfc, // 1004 mov [rbp-4], edi
    0x83, 0x7d, 0xfc, 0x03, // 1007 cmp dword [rbp-4], 3
    0x77, 0x26, // 100b ja 0x1033
    0x8b, 0x45, 0xfc, // 100d mov eax, [rbp-4]
    0xff, 0x24, 0xc5, 0x40, 0x10, 0x00, 0x00, // 1010 jmp [rax*8 + 0x1040]
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0x5d, 0xc3, // 1017 case 0
    0xb8, 0x14, 0x00, 0x00, 0x00, 0x5d, 0xc3, // 101e case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0x5d, 0xc3, // 1025 case 2
    0xb8, 0x28, 0x00, 0x00, 0x00, 0x5d, 0xc3, // 102c case 3
    0xb8, 0xff, 0xff, 0xff, 0xff, 0x5d, 0xc3, // 1033 default
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 103a padding
    0x17, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1040 -> 0x1017
    0x1e, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1048 -> 0x101e
    0x25, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1050 -> 0x1025
    0x2c, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1058 -> 0x102c
];

/// `SPILLED_TABLE_SWITCH` with the home's address stored to memory, so the guard (1015) and the dispatch (101c)
/// are two loads of one frame slot; the table is at 0x1060.
const ESCAPED_TABLE_SWITCH: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0x89, 0x7c, 0x24, 0x08, // 1004 mov [rsp+8], edi
    0x48, 0x8d, 0x44, 0x24, 0x08, // 1008 lea rax, [rsp+8]
    0x48, 0x89, 0x04, 0x25, 0x00, 0x20, 0x00, 0x00, // 100d mov [0x2000], rax
    0x83, 0x7c, 0x24, 0x08, 0x03, // 1015 cmp dword [rsp+8], 3
    0x77, 0x33, // 101a ja 0x104f
    0x8b, 0x44, 0x24, 0x08, // 101c mov eax, [rsp+8]
    0xff, 0x24, 0xc5, 0x60, 0x10, 0x00, 0x00, // 1020 jmp [rax*8 + 0x1060]
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x18, 0xc3, // 1027 case 0
    0xb8, 0x14, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x18, 0xc3, // 1031 case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x18, 0xc3, // 103b case 2
    0xb8, 0x28, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x18, 0xc3, // 1045 case 3
    0xb8, 0xff, 0xff, 0xff, 0xff, 0x48, 0x83, 0xc4, 0x18, 0xc3, // 104f default
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1059 padding
    0x27, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1060 -> 0x1027
    0x31, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1068 -> 0x1031
    0x3b, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1070 -> 0x103b
    0x45, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1078 -> 0x1045
];

/// The home's address leaves the function, so the home is not promoted; no write or call comes between
/// the guard's load and the dispatch's, so the second load reads the bits the guard bounded.
#[test]
fn a_guard_on_an_escaped_slot_bounds_the_dispatch_that_reloads_it() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: ESCAPED_TABLE_SWITCH.to_vec(),
        name: "pick",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("switch ("), "{output}");
    for (case, returns) in [(0, "10"), (1, "20"), (2, "30"), (3, "40")] {
        assert!(output.contains(&format!("case {case}:")), "{output}");
        assert!(output.contains(&format!("({returns});")), "{output}");
    }
    assert!(!output.contains("residual"), "{output}");
}

/// `TABLE_SWITCH` on a word behind a pointer, as find's `pred_and` tests `cmpl $4, 0x38(%rdx)`: the
/// guard (1000) and the dispatch (1005) are two loads of `[rdi]`; the table is at 0x1040.
const POINTED_TABLE_SWITCH: &[u8] = &[
    0x83, 0x3f, 0x03, // 1000 cmp dword [rdi], 3
    0x77, 0x2e, // 1003 ja 0x1033
    0x8b, 0x07, // 1005 mov eax, [rdi]
    0xff, 0x24, 0xc5, 0x40, 0x10, 0x00, 0x00, // 1007 jmp [rax*8 + 0x1040]
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3, // 100e case 0
    0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3, // 1014 case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3, // 101a case 2
    0xb8, 0x28, 0x00, 0x00, 0x00, 0xc3, // 1020 case 3
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, // 1026 padding
    0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3, // 1033 default
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1039 padding
    0x0e, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1040 -> 0x100e
    0x14, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1048 -> 0x1014
    0x1a, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1050 -> 0x101a
    0x20, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1058 -> 0x1020
];

/// D244: no write or call comes between the guard's load of the pointed word and the dispatch's, so
/// the second load reads the bits the guard bounded and the walk reads four entries.
#[test]
fn a_guard_on_a_pointed_word_bounds_the_dispatch_that_reloads_it() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: POINTED_TABLE_SWITCH.to_vec(),
        name: "pick",
    };
    let walk = r2engine::native::walk(&target, &program, BASE).expect("it walks");
    assert!(
        walk.body().unresolved.is_empty(),
        "{:?}",
        walk.body().unresolved
    );
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("switch ("), "{output}");
    for (case, returns) in [(0, "10"), (1, "20"), (2, "30"), (3, "40")] {
        assert!(output.contains(&format!("case {case}:")), "{output}");
        assert!(output.contains(&format!("({returns});")), "{output}");
    }
    assert!(!output.contains("residual"), "{output}");
}

/// `POINTED_TABLE_SWITCH` with `mov [rsi], edx` at 0x1005, between the guard's load and the dispatch's:
/// nothing proves `rsi` is not `rdi`, so the two loads are two values and the dispatch stays unresolved.
#[test]
fn a_store_through_an_unknown_pointer_keeps_the_pointed_loads_apart() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let mut bytes = POINTED_TABLE_SWITCH[..5].to_vec();
    bytes.extend([0x89, 0x16]);
    bytes.extend(&POINTED_TABLE_SWITCH[5..]);
    // Two bytes later: the `ja` reaches the default, the dispatch its table, each entry its arm.
    bytes[4] += 2;
    bytes[12] += 2;
    (0..4).for_each(|entry| bytes[0x42 + entry * 8] += 2);
    let program = Fixture {
        bytes,
        name: "pick",
    };
    let walk = r2engine::native::walk(&target, &program, BASE).expect("it walks");
    let stops = (walk.body().unresolved.iter())
        .map(|stop| (stop.addr, stop.reason))
        .collect::<Vec<_>>();
    assert_eq!(
        stops,
        vec![(0x1009, r2engine::body::UnresolvedReason::IndirectBranch)]
    );
}

/// The guard bounds the home and the dispatch reads the home, so the bound
/// reaches the index only if the home is one value: the parameter's home is
/// promoted, while the saved frame pointer beside it stays a save.
#[test]
fn a_guard_on_a_parameters_home_bounds_the_dispatch_that_reloads_it() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: SPILLED_TABLE_SWITCH.to_vec(),
        name: "pick",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("switch ("), "{output}");
    for (case, returns) in [(0, "10"), (1, "20"), (2, "30"), (3, "40")] {
        assert!(output.contains(&format!("case {case}:")), "{output}");
        assert!(output.contains(&format!("({returns});")), "{output}");
    }
    assert!(!output.contains("residual"), "{output}");
}

/// gcc -O0's `classify` without its spill: a relative jump table at `TABLE`
/// read through a 32-bit index nothing bounds, so the read reaches 2^32
/// entries -- 16 GiB -- of which the program maps sixteen bytes.
///
/// ```text
///   1000  mov  eax, edi              ; the index, zero-extended into rax
///   1002  lea  rdx, [rax*4]
///   100a  lea  rax, [rip + 0xfef]    ; TABLE
///   1011  mov  eax, [rdx + rax]      ; one entry
///   1014  cdqe
///   1016  lea  rdx, [rip + 0xfe3]    ; TABLE again, the base the entry is relative to
///   101d  add  rax, rdx
///   1020  jmp  rax
/// ```
const UNBOUNDED_TABLE: &[u8] = &[
    0x89, 0xf8, // 1000 mov eax, edi
    0x48, 0x8d, 0x14, 0x85, 0x00, 0x00, 0x00, 0x00, // 1002 lea rdx, [rax*4]
    0x48, 0x8d, 0x05, 0xef, 0x0f, 0x00, 0x00, // 100a lea rax, [rip + 0xfef]
    0x8b, 0x04, 0x02, // 1011 mov eax, [rdx + rax]
    0x48, 0x98, // 1014 cdqe
    0x48, 0x8d, 0x15, 0xe3, 0x0f, 0x00, 0x00, // 1016 lea rdx, [rip + 0xfe3]
    0x48, 0x01, 0xd0, // 101d add rax, rdx
    0xff, 0xe0, // 1020 jmp rax
];
/// Where that table lies: sixteen bytes of read-only data.
const TABLE: u64 = 0x2000;
const TABLE_BYTES: [u8; 16] = [0; 16];

/// `UNBOUNDED_TABLE` as code and `TABLE` as data, and every read anyone made of either.
#[derive(Default)]
struct Unbounded {
    reads: std::cell::RefCell<Vec<std::ops::Range<u64>>>,
    /// How far past the sixteen bytes the file holds the container says the
    /// table's segment runs, all of it zeros the loader fills.
    zero_filled: u64,
}

impl Unbounded {
    /// Every read that asked for a byte of the table's segment.
    fn table_reads(&self) -> Vec<std::ops::Range<u64>> {
        let end = TABLE + 16 + self.zero_filled;
        let reads = self.reads.borrow();
        let touched = reads
            .iter()
            .filter(|read| read.start < end && TABLE < read.end);
        touched.cloned().collect()
    }
}

impl r2engine::body::Bytes for Unbounded {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let region = self.region(vaddr)?;
        let bytes: &[u8] = match region.execute {
            true => UNBOUNDED_TABLE,
            false => &TABLE_BYTES,
        };
        // What was asked for is recorded, whatever is answered. Past what the
        // file holds this answers nothing rather than allocating the zeros,
        // so the old read runs out of bytes here and not out of memory.
        self.reads
            .borrow_mut()
            .push(vaddr..vaddr.saturating_add(max as u64));
        let rest = bytes.get(usize::try_from(vaddr - region.start).ok()?..)?;
        Some(rest[..rest.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        let code = code_region(UNBOUNDED_TABLE.len(), vaddr);
        let end = TABLE + 16 + self.zero_filled;
        let table = (TABLE..end)
            .contains(&vaddr)
            .then_some(r2engine::body::Region {
                start: TABLE,
                end,
                file_end: TABLE + 16,
                execute: false,
                write: false,
            });
        code.or(table)
    }
}

impl r2engine::body::Program for Unbounded {
    fn is_entry(&self, vaddr: u64) -> bool {
        vaddr == BASE
    }
}

impl AloneProgram for Unbounded {
    fn holds_static_data(&self, _vaddr: u64) -> bool {
        false
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == BASE).then(|| r2abi::SymbolName::new("classify"))
    }

    fn import_at(&self, _vaddr: u64) -> Option<r2abi::SymbolName> {
        None
    }
}

impl Program for Unbounded {}

#[test]
fn a_table_longer_than_the_region_it_starts_in_is_refused_before_a_byte_of_it_is_read() {
    // The read is sound -- the index does reach every 32-bit value -- and
    // what refuses it is that the program has sixteen bytes there, not 16
    // GiB. The old read built a label per entry first and ran out of memory.
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Unbounded::default();
    let prepared = r2engine::native::analysed(&target, &program, BASE).expect("analysed");
    let reads =
        r2ssa::indirect::dispatch_table_reads(prepared.artifact().shared_artifact().as_ref());
    assert_eq!(
        reads
            .iter()
            .map(|read| (read.address, read.count, read.span()))
            .collect::<Vec<_>>(),
        vec![(TABLE, 1 << 32, Some(1 << 34))],
        "the value analysis states the whole reach"
    );
    let touched = program.table_reads();
    assert!(touched.is_empty(), "the table was read: {touched:?}");
    unresolved_at_the_dispatch(&prepared);
}

/// Refused, so the dispatch is where the walk stops rather than a guess.
fn unresolved_at_the_dispatch(prepared: &r2engine::native::Prepared) {
    assert!(prepared.table_at(0x1020).is_none());
    assert_eq!(
        prepared
            .outline()
            .unresolved
            .iter()
            .map(|stop| (stop.addr, stop.reason))
            .collect::<Vec<_>>(),
        vec![(0x1020, r2engine::body::UnresolvedReason::IndirectBranch)]
    );
}

#[test]
fn a_table_running_into_bytes_the_loader_zero_fills_is_refused_before_a_byte_of_it_is_read() {
    // A container may state a segment far longer than the file holds -- a
    // large `.bss` after `.data`, or a header that simply claims it -- and
    // reading there answers zeros the image allocates. Bounded by the
    // segment alone, the same spilled index asked for 16 GiB of them. Zeros
    // the loader fills are bytes it writes, so the file states none of the
    // table and nothing past its sixteen bytes is asked for.
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Unbounded {
        zero_filled: 1 << 40,
        ..Unbounded::default()
    };
    let prepared = r2engine::native::analysed(&target, &program, BASE).expect("analysed");
    let touched = program.table_reads();
    assert!(touched.is_empty(), "the table was read: {touched:?}");
    unresolved_at_the_dispatch(&prepared);
}

#[test]
fn an_indirect_branch_the_walk_could_not_follow_is_no_tail_call() {
    // The dispatch is where the walk stopped, so the block names no successor
    // because none is known. Read as "control leaves here", it rendered as
    // `return ((int32_t(*)(void))*(...))();` with nothing refused: a tail
    // call the program never makes, in place of the switch it does.
    let machine = Machine::new("x86-64", "x86-64", 64);
    // The rendering traps where the walk stopped (D1).
    let staged = decompile(&machine.target(), &Unbounded::default(), BASE).expect("decompile");
    assert!(staged.output.function().is_some(), "{}", staged.output);
    assert!(
        staged.output.text().contains(
            "r2sleigh_residual_void(1); /* r2dec gap: UnresolvedIndirectBranch at 0x1000 "
        ),
        "{}",
        staged.output
    );
    let output = staged.output.text();
    assert!(!output.contains(")()"), "{output}");
    assert!(!output.contains("return (("), "{output}");
}

#[test]
fn what_a_function_returns_is_read_off_the_arms_its_dispatch_reaches() {
    // The first walk stops at the dispatch and sees no return; that is no proof the result is void.
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: SPILLED_SWITCH.to_vec(),
        name: "pick",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(response.output.function().is_some(), "{output}");
    assert!(!output.starts_with("void "), "{output}");
    for returns in ["10", "20", "30"] {
        let carried = format!("return r2sleigh_carrier_u32({returns});");
        assert!(output.contains(&carried), "{output}");
    }
}

/// A barrier has no C spelling and Sleigh gives it none either: it arrives as a user operation
/// with an index, which r2ssa accounts for as an unknown effect. The rendering marks it a gap named
/// by the specification, and does not call a function of that name, which would claim what the
/// effect is.
#[test]
fn a_machine_operation_the_specification_names_is_a_gap_by_that_name() {
    const BARRIER: &[u8] = &[
        0x10, 0x40, 0x2d, 0xe9, // push {r4, lr}
        0x5f, 0xf0, 0x7f, 0xf5, // dmb sy
        0x10, 0x80, 0xbd, 0xe8, // pop {r4, pc}
    ];
    let machine = Machine::new("arm", "arm", 32);
    let target = machine.target();
    let program = Fixture {
        bytes: BARRIER.to_vec(),
        name: "barrier",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(response.output.function().is_some(), "{output}");
    assert!(
        output.contains("r2dec gap: UserOperation(DataMemoryBarrier) at 0x1000:"),
        "{output}"
    );
    assert!(!output.contains("DataMemoryBarrier("), "{output}");
}

/// `ldrex`/`strex` are a linked read and a conditional store, and the machine model states both
/// exactly, so the function reaches the rendering. C has no statement of either: each is a gap,
/// not a call to a function named after it.
#[test]
fn an_exclusive_pair_reaches_the_rendering_rather_than_the_projection() {
    const ATOMIC_INCREMENT: &[u8] = &[
        0x10, 0xb5, // push {r4, lr}
        0x51, 0xe8, 0x00, 0x2f, // ldrex r2, [r1, 0]
        0x01, 0x32, // adds r2, 1
        0x41, 0xe8, 0x00, 0x23, // strex r3, r2, [r1, 0]
        0x10, 0xbd, // pop {r4, pc}
    ];
    let machine = Machine::new("thumb", "arm", 32);
    let target = machine.target();
    let program = Fixture {
        bytes: ATOMIC_INCREMENT.to_vec(),
        name: "increment",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(response.output.function().is_some(), "{output}");
    for site in ["0x1000:7", "0x1000:19"] {
        assert!(
            output.contains(&format!("r2dec gap: EffectNotRendered at {site} ")),
            "{output}"
        );
    }
    assert!(!output.contains("load_linked"), "{output}");
    assert!(!output.contains("store_conditional"), "{output}");
}

/// `atomic_fetch_add` without LSE, relaxed and acquire-release: the loaded value is returned, its
/// link and ordering a gap, and the loop exits on the store's status, not a constant (W20: endless).
#[test]
fn an_aarch64_exclusive_loop_returns_the_value_it_loaded() {
    for (ordered, load, store) in [
        (
            "relaxed",
            [0x08, 0x7c, 0x5f, 0x88],
            [0x09, 0x7c, 0x0a, 0x88],
        ),
        (
            "acq_rel",
            [0x08, 0xfc, 0x5f, 0x88],
            [0x09, 0xfc, 0x0a, 0x88],
        ),
    ] {
        let mut bytes = Vec::new();
        bytes.extend(load); // 0x1000 ldxr / ldaxr w8, [x0]
        bytes.extend([0x09, 0x01, 0x01, 0x0b]); // 0x1004 add w9, w8, w1
        bytes.extend(store); // 0x1008 stxr / stlxr w10, w9, [x0]
        bytes.extend([0xaa, 0xff, 0xff, 0x35]); // 0x100c cbnz w10, 0x1000
        bytes.extend([0xe0, 0x03, 0x08, 0x2a]); // 0x1010 mov w0, w8
        bytes.extend([0xc0, 0x03, 0x5f, 0xd6]); // 0x1014 ret
        let machine = Machine::new("aarch64", "aarch64", 64);
        let target = machine.target();
        let program = Fixture {
            bytes,
            name: "fetch_add",
        };
        let response = decompile(&target, &program, BASE).expect("decompile");
        let output = response.output.text();
        assert!(response.output.function().is_some(), "{ordered}: {output}");
        assert!(
            output.contains("r2dec gap: EffectNotRendered at 0x1000:0 covering"),
            "{ordered}: {output}"
        );
        let loaded = output
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_suffix(" = r2sleigh_load_u32((void*)(uint64_t)arg0);")
            })
            .unwrap_or_else(|| panic!("{ordered}: the loaded value is assigned: {output}"));
        assert!(
            output.contains(&format!("return r2sleigh_carrier_u32((uint32_t){loaded});")),
            "{ordered}: {output}"
        );
        for absent in [
            "ExclusiveMonitor",
            "Unimplemented",
            "UnsupportedInstruction",
            "load_linked",
            "store_conditional",
            "atomic",
            "r2sleigh_store",
            "if ((uint8_t)1U)",
            "r2sleigh_residual_u32",
        ] {
            assert!(!output.contains(absent), "{ordered}: {absent}: {output}");
        }
    }
}

/// An atomic read-modify-write renders as its builtin's helper at the machine's ordering (AArch64's
/// marks, x86's seq_cst LOCK), its value read assigned, never as a plain load and store.
#[test]
fn an_atomic_read_modify_write_renders_as_its_builtin_at_the_stated_ordering() {
    let aarch64 = Machine::new("aarch64", "aarch64", 64);
    let x86 = Machine::new("x86-64", "x86-64", 64);
    let ret = [0xc0, 0x03, 0x5f, 0xd6];
    for (machine, bytes, call) in [
        // ldadd w1, w0, [x0]
        (
            &aarch64,
            [&[0x00, 0x00, 0x21, 0xb8][..], &ret].concat(),
            "r2sleigh_atomic_fetch_add_u32_relaxed((void*)(uint64_t)arg0, (uint32_t)arg1)",
        ),
        // ldaddal x1, x0, [x0]
        (
            &aarch64,
            [&[0x00, 0x00, 0xe1, 0xf8][..], &ret].concat(),
            "r2sleigh_atomic_fetch_add_u64_acq_rel((void*)(uint64_t)arg0, (uint64_t)arg1)",
        ),
        // casal w1, w2, [x0]
        (
            &aarch64,
            [
                &[0x02, 0xfc, 0xe1, 0x88][..],
                &[0xe0, 0x03, 0x01, 0x2a],
                &ret,
            ]
            .concat(),
            "r2sleigh_atomic_compare_exchange_u32_acq_rel((void*)(uint64_t)arg0, (uint32_t)arg1, (uint32_t)arg2)",
        ),
        // mov eax, esi; lock xadd [rdi], eax; ret
        (
            &x86,
            vec![0x89, 0xf0, 0xf0, 0x0f, 0xc1, 0x07, 0xc3],
            "r2sleigh_atomic_fetch_add_u32_seq_cst((void*)(uint64_t)arg0, (uint32_t)arg1)",
        ),
    ] {
        let program = Fixture {
            bytes,
            name: "fetch_add",
        };
        let response = decompile(&machine.target(), &program, BASE).expect("decompile");
        let output = response.output.text();
        assert!(output.contains(call), "{call}: {output}");
        for absent in [
            "r2sleigh_load",
            "r2sleigh_store",
            "r2sleigh_residual",
            "r2dec gap",
        ] {
            assert!(!output.contains(absent), "{call}: {absent}: {output}");
        }
    }
}

/// `casp` of X registers writes two cells, which no builtin's helper states: each of its accesses
/// is a gap, and no plain store of either cell is printed.
#[test]
fn an_atomic_access_with_no_typed_statement_prints_no_plain_store() {
    let machine = Machine::new("aarch64", "aarch64", 64);
    let program = Fixture {
        // casp x0, x1, x2, x3, [x9]; ret
        bytes: vec![0x22, 0x7d, 0x20, 0x48, 0xc0, 0x03, 0x5f, 0xd6],
        name: "casp",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(
        output.contains("r2dec gap: EffectNotRendered at 0x1000:0"),
        "{output}"
    );
    assert!(!output.contains("r2sleigh_store"), "{output}");
    assert!(!output.contains("r2sleigh_atomic"), "{output}");
}

/// A general-register fixed-point conversion scales by 2^fbits as an IEEE constant, 2^63 and 2^64
/// too, and `fcvtzu` saturates to its destination instead of range-checking as a signed value.
#[test]
fn a_general_register_fixed_point_conversion_scales_by_its_full_fraction_width() {
    let machine = Machine::new("aarch64", "aarch64", 64);
    let ret = [0xc0, 0x03, 0x5f, 0xd6];
    let f64_scale = |bits: &str| format!("r2sleigh_float_from_bits_64((uint64_t)0x{bits}U)");
    let mut failures = Vec::new();
    for (name, bytes, scale, present, absent) in [
        // fcvtzs x0, d0, #64; ret
        (
            "fcvtzs_x_64",
            vec![0x00, 0x00, 0x58, 0x9e],
            f64_scale("43f0000000000000"),
            "",
            "",
        ),
        // fcvtzu w0, d0, #32; ret: all ones past 2^32, not the signed 32-bit range guard
        (
            "fcvtzu_w_32",
            vec![0x00, 0x80, 0x59, 0x1e],
            f64_scale("41f0000000000000"),
            "* (uint64_t)0xffffffffU",
            "2147483648.0",
        ),
        // fcvtzu x0, d0, #64; ret: all ones past 2^64
        (
            "fcvtzu_x_64",
            vec![0x00, 0x00, 0x59, 0x9e],
            f64_scale("43f0000000000000"),
            "* (uint64_t)-0x1",
            "",
        ),
        // scvtf d0, x0, #63; str d0, [x1]; ret
        (
            "scvtf_d_63",
            vec![0x00, 0x04, 0x42, 0x9e, 0x20, 0x00, 0x00, 0xfd],
            f64_scale("43e0000000000000"),
            "",
            "",
        ),
        // ucvtf d0, x0, #64; str d0, [x1]; ret
        (
            "ucvtf_d_64",
            vec![0x00, 0x00, 0x43, 0x9e, 0x20, 0x00, 0x00, 0xfd],
            f64_scale("43f0000000000000"),
            "",
            "",
        ),
        // scvtf s0, w0, #32; str s0, [x1]; ret
        (
            "scvtf_s_32",
            vec![0x00, 0x80, 0x02, 0x1e, 0x20, 0x00, 0x00, 0xbd],
            "r2sleigh_float_from_bits_32((uint32_t)0x4f800000U)".to_string(),
            "",
            "",
        ),
        // fcvtzs w0, d0, #16; ret: right before, only its scale was an `int2float` of an integer
        (
            "fcvtzs_w_16",
            vec![0x00, 0xc0, 0x58, 0x1e],
            f64_scale("40f0000000000000"),
            "",
            "",
        ),
    ] {
        let program = Fixture {
            bytes: [&bytes[..], &ret].concat(),
            name,
        };
        let response = decompile(&machine.target(), &program, BASE).expect("decompile");
        let output = response.output.text();
        let missing = [&scale[..], present]
            .into_iter()
            .find(|text| !output.contains(text));
        let found = (!absent.is_empty() && output.contains(absent)).then_some(absent);
        if missing.is_some() || found.is_some() {
            failures.push(format!("{name}: missing {missing:?}, found {found:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// `dmb` is a user operation with no output, and p-code says it writes nothing else: the value
/// before it is returned, and the barrier itself is a gap by its name.
#[test]
fn a_barrier_writes_no_register_so_the_value_before_it_is_returned() {
    const BARRIER_LEAF: &[u8] = &[
        0x07, 0x00, 0xa0, 0xe3, // mov r0, 7
        0x5f, 0xf0, 0x7f, 0xf5, // dmb sy
        0x1e, 0xff, 0x2f, 0xe1, // bx lr
    ];
    let machine = Machine::new("arm", "arm", 32);
    let target = machine.target();
    let program = Fixture {
        bytes: BARRIER_LEAF.to_vec(),
        name: "order",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(response.output.function().is_some(), "{output}");
    assert!(
        output.contains("r2dec gap: UserOperation(DataMemoryBarrier) at 0x1000:"),
        "{output}"
    );
    let returned = output
        .lines()
        .find(|line| line.trim_start().starts_with("return "))
        .expect("a return");
    assert!(returned.contains('7'), "{output}");
    assert!(!returned.contains("r2sleigh_residual"), "{output}");
}

/// Whether a rendering marks its return as unproven: the header declares the
/// result carrier a caller reads, and the return hands back a residual of it,
/// which traps if it is ever reached. Nothing else in the text claims a value.
fn marks_an_unproven_return(output: &str) -> bool {
    output.starts_with("r2sleigh_result_u64 ") && output.contains("return r2sleigh_residual_u64(")
}

/// A field of an element of a struct array, through a pointer the certified
/// accesses type by the width they read.
///
/// `v[i].beta = q; return v[i].beta + v[i].alpha;` over a 16-byte `Rec` is two
/// four-byte accesses at `v + 16 i + 4` and `v + 16 i`, so the parameter is
/// `uint32_t *`. Spelled `v[i].f_4` the rendering named a field of a scalar,
/// and spelled `v[i]` it would scale by four, not sixteen: the subscript
/// stands only where the declared element is the proven stride, and the C has
/// to compile and compute the original's answer.
#[test]
fn a_struct_stride_through_a_scalar_pointer_is_not_subscripted_by_the_scalar() {
    // clang -O0: every operand goes through its frame slot, and each access
    // recomputes `v + 16 i` from the reloaded parameter.
    const REC_INDEX: &[u8] = &[
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x48, 0x89, 0x7d, 0xf8, // mov [rbp - 8], rdi
        0x89, 0x75, 0xf4, // mov [rbp - 12], esi
        0x89, 0x55, 0xf0, // mov [rbp - 16], edx
        0x8b, 0x4d, 0xf0, // mov ecx, [rbp - 16]
        0x48, 0x8b, 0x45, 0xf8, // mov rax, [rbp - 8]
        0x48, 0x63, 0x55, 0xf4, // movsxd rdx, [rbp - 12]
        0x48, 0xc1, 0xe2, 0x04, // shl rdx, 4
        0x48, 0x01, 0xd0, // add rax, rdx
        0x89, 0x48, 0x04, // mov [rax + 4], ecx
        0x48, 0x8b, 0x45, 0xf8, // mov rax, [rbp - 8]
        0x48, 0x63, 0x4d, 0xf4, // movsxd rcx, [rbp - 12]
        0x48, 0xc1, 0xe1, 0x04, // shl rcx, 4
        0x48, 0x01, 0xc8, // add rax, rcx
        0x8b, 0x40, 0x04, // mov eax, [rax + 4]
        0x48, 0x8b, 0x4d, 0xf8, // mov rcx, [rbp - 8]
        0x48, 0x63, 0x55, 0xf4, // movsxd rdx, [rbp - 12]
        0x48, 0xc1, 0xe2, 0x04, // shl rdx, 4
        0x48, 0x01, 0xd1, // add rcx, rdx
        0x03, 0x01, // add eax, [rcx]
        0x5d, // pop rbp
        0xc3, // ret
    ];
    let text = rendered(REC_INDEX, "rec_index");
    assert!(!text.contains(".f_"), "{text}");
    run_rendered(
        "rec_index",
        &[&text],
        r#"int main(void) {
    int32_t recs[4][4] = {{1, 2, 3, 4}, {5, 6, 7, 8}, {9, 10, 11, 12}, {13, 14, 15, 16}};
    if ((int32_t)rec_index((void*)recs, 2, 100) != 109) {
        return 2;
    }
    return recs[2][1] != 100;
}"#,
    );
}

/// A result register filled on one path and holding the caller's on the other.
///
/// The caller never fills `rax` on x86-64, so the arm that skips the `mov`
/// hands back no value the program produced. That is a return proven on some
/// paths only, which is unproven, not a `uint64_t` result: the merge of the
/// written `rax` with the entry one read the entry value on the skipped arm,
/// where nothing assigned it, and declaration placement refused the function.
#[test]
fn a_result_written_on_one_path_only_is_a_marked_gap() {
    const HALF_FILLED: &[u8] = &[
        0x83, 0xff, 0x09, // cmp edi, 9
        0x7e, 0x02, // jle ret
        0x89, 0xf8, // mov eax, edi
        0xc3, // ret
    ];
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: HALF_FILLED.to_vec(),
        name: "half",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(response.output.function().is_some(), "{output}");
    // The written arm is carried; the skipped arm holds RAX's entry byte, a residual (D200).
    assert!(output.starts_with("r2sleigh_result_u32 half("), "{output}");
    assert!(
        output.contains("the result is unproven (Written)"),
        "{output}"
    );
    assert!(output.contains("return r2sleigh_carrier_u32("), "{output}");
    assert!(output.contains("r2sleigh_residual_u"), "{output}");
}

/// The kernel writes x0 and no declared contract says so, so the result is neither `void` nor the
/// value before the call. Nor does anything state what the call reads (x8, x0 to x5), so it is a
/// gap by its name, not `CallSupervisor(0)` with the syscall number dropped.
#[test]
fn a_system_call_leaves_the_return_a_marked_gap_and_the_function_still_renders() {
    const EXIT: &[u8] = &[
        0x00, 0x00, 0x80, 0xd2, // mov x0, 0
        0xa8, 0x0b, 0x80, 0xd2, // mov x8, 93
        0x01, 0x00, 0x00, 0xd4, // svc 0
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let machine = Machine::new("aarch64", "aarch64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: EXIT.to_vec(),
        name: "start",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(response.output.function().is_some(), "{output}");
    assert!(
        output.contains("r2dec gap: UserOperation(CallSupervisor) at 0x1000:2 "),
        "{output}"
    );
    assert!(!output.contains("CallSupervisor("), "{output}");
    assert!(marks_an_unproven_return(output), "{output}");
    assert!(!output.contains("return 0;"), "{output}");
}

#[test]
fn an_untouched_result_register_is_unproven_where_it_is_also_the_first_argument() {
    // On AArch64 x0 is arg1 and the result: leaving it alone may be returning it.
    const READ_ONLY: &[u8] = &[
        0x01, 0x00, 0x40, 0xb9, // ldr w1, [x0]
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let machine = Machine::new("aarch64", "aarch64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: READ_ONLY.to_vec(),
        name: "touch",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(response.output.function().is_some(), "{output}");
    assert!(marks_an_unproven_return(output), "{output}");

    // On x86-64 rax is no argument, so it defines nothing; XMM0's entry byte, an input, still may (D208).
    const STORE: &[u8] = &[
        0xc7, 0x07, 0x01, 0x00, 0x00, 0x00, // mov dword [rdi], 1
        0xc3, // ret
    ];
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: STORE.to_vec(),
        name: "store",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.starts_with("r2sleigh_result_u64 store("), "{output}");
    assert!(
        output.contains("the result is unproven (EntryInput)"),
        "{output}"
    );
}

/// `lea rax, [rbx + rsi]; ret`: one register the function entered holding, and
/// one argument slot read past an unread one, which makes that one a hole (D165).
const ENTRY_AND_ARGUMENT: &[u8] = &[
    0x48, 0x8d, 0x04, 0x33, // 1000 lea rax, [rbx + rsi]
    0xc3, // 1004 ret
];

/// A read of a value nothing in the body assigns is accounted by name, and the
/// two kinds are kept apart.
///
/// The proof line used to give a count of values held from entry. The count
/// included the return-address slot, which the body never spells, and it
/// excluded an argument slot on purpose. The certification gate took the count
/// as how many unassigned reads to skip, so here it skipped both `RBX_0` and
/// `RSI_0`, and an argument read with no parameter passed as certified.
#[test]
fn a_value_no_statement_assigns_is_named_on_the_proof_line() {
    let text = rendered(ENTRY_AND_ARGUMENT, "entry_and_argument");
    // Each value is named as its register's entry version, in either pipeline's case.
    let lower = text.to_ascii_lowercase();
    let proof = lower
        .lines()
        .find(|line| line.contains("r2dec proof:"))
        .unwrap_or_else(|| panic!("no proof line: {text}"));
    // rbx is not an argument slot, and the function never assigns it: that is
    // what held from entry means, and only that. C has no spelling for such a
    // value, so the read is a residual rather than an indeterminate object.
    assert!(
        proof.contains("; 1 held from entry, read as residuals (rbx_0)"),
        "{text}"
    );
    // rsi is the second parameter, read by name, and rdi below it a hole: no
    // argument slot is read without a parameter (D165's rule 2).
    assert!(
        text.contains("entry_and_argument(r2sleigh_unread_u64 arg0, r2sleigh_unproven_u64 arg1)"),
        "{text}"
    );
    assert!(!proof.contains("argument slot"), "{text}");
    // rbx is not declared as an object nothing assigns: its read traps.
    assert!(!lower.contains("uint64_t rbx_0;"), "{text}");
    assert_eq!(text.matches("r2sleigh_residual_u64(").count(), 1, "{text}");

    // The first stack argument is an argument slot too: above the return
    // address, where the caller placed it. It was counted as held from entry.
    let text = rendered(STACK_ARGUMENT, "stack_argument");
    let proof = text
        .lines()
        .find(|line| line.contains("r2dec proof:"))
        .unwrap_or_else(|| panic!("no proof line: {text}"));
    assert!(
        proof.contains("; 1 argument slot read with no parameter, read as residuals (stack_p8)"),
        "{text}"
    );
    assert!(!proof.contains("held from entry"), "{text}");
}

/// `mov rax, [rsp + 8]; ret`: the first stack argument, with no register
/// argument before it that recovery would admit.
const STACK_ARGUMENT: &[u8] = &[
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1000 mov rax, [rsp + 8]
    0xc3, // 1005 ret
];

/// A loop entered at two blocks, whose counter climbs on every pass.
///
/// ```text
///   1000  xor eax, eax
///   1002  test edi, edi
///   1004  je  0x100c        ; enter the loop at its second block
///   1006  inc eax           ; first block
///   1008  cmp eax, esi
///   100a  jae 0x1012
///   100c  inc eax           ; second block
///   100e  cmp eax, esi
///   1010  jb  0x1006
///   1012  ret
/// ```
const IRREDUCIBLE_COUNTER: &[u8] = &[
    0x31, 0xc0, // 1000 xor eax, eax
    0x85, 0xff, // 1002 test edi, edi
    0x74, 0x06, // 1004 je 0x100c
    0xff, 0xc0, // 1006 inc eax
    0x39, 0xf0, // 1008 cmp eax, esi
    0x73, 0x06, // 100a jae 0x1012
    0xff, 0xc0, // 100c inc eax
    0x39, 0xf0, // 100e cmp eax, esi
    0x72, 0xf4, // 1010 jb 0x1006
    0xc3, // 1012 ret
];

/// Neither block of the loop dominates the other, so it has no natural header;
/// the value fixpoint still has to widen on it or it climbs one step per round.
#[test]
fn a_loop_with_two_entries_is_decompiled_in_bounded_time() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: IRREDUCIBLE_COUNTER.to_vec(),
        name: "count",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    assert!(
        response.output.function().is_some() && response.output.text().contains("return"),
        "{}",
        response.output
    );
}

/// xor eax, eax; or rcx, -1; repne scasb; not rcx; lea rax, [rcx - 1]; ret
///
/// The inline `strlen` older compilers emit: the scan repeats its own
/// instruction until it finds the byte or runs out of count.
const REPEATED_SCAN: &[u8] = &[
    0x31, 0xc0, // 0x1000 xor eax, eax
    0x48, 0x83, 0xc9, 0xff, // 0x1002 or rcx, -1
    0xf2, 0xae, // 0x1006 repne scasb
    0x48, 0xf7, 0xd1, // 0x1008 not rcx
    0x48, 0x8d, 0x41, 0xff, // 0x100b lea rax, [rcx - 1]
    0xc3, // 0x100f ret
];

/// The inline `memcmp` sign, read from the flags of the last pair compared.
const REPEATED_COMPARE: &[u8] = &[
    0x31, 0xc0, // 0x1000 xor eax, eax
    0x48, 0x89, 0xd1, // 0x1002 mov rcx, rdx
    0xf3, 0xa6, // 0x1005 repe cmpsb
    0x0f, 0x97, 0xc0, // 0x1007 seta al
    0x1c, 0x00, // 0x100a sbb al, 0
    0x0f, 0xbe, 0xc0, // 0x100c movsx eax, al
    0xc3, // 0x100f ret
];

/// Render x86-64 bytes mapped at `BASE`, refusing nothing.
fn rendered(bytes: &'static [u8], name: &'static str) -> Rendered {
    rendered_on(&Machine::new("x86-64", "x86-64", 64), bytes, name)
}

/// A function as a reader is shown it, and the translation unit a compiler is handed: the unit
/// defines the helpers the definition calls.
struct Rendered {
    text: String,
    unit: String,
    signature: String,
}

impl Rendered {
    fn of(response: &r2engine::EngineDecompileResponse) -> Self {
        let text = response.output.text();
        assert!(response.output.function().is_some(), "{text}");
        let r2engine::EngineRendering::Function(rendered) = &response.output else {
            panic!("no function was rendered:\n{text}");
        };
        let emission = rendered.emission();
        Self {
            text: text.to_owned(),
            unit: emission.unit().to_owned(),
            signature: emission.signature().expect("a defined function").to_owned(),
        }
    }
}

impl std::ops::Deref for Rendered {
    type Target = str;

    fn deref(&self) -> &str {
        &self.text
    }
}

impl std::fmt::Display for Rendered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// x86-64 with a header's prototype for the body at `BASE`, spelled `int`, `uint32_t`, `uint64_t`
/// or `void *`: a body writing both RAX and XMM0 does not say which one its caller reads.
fn declaring(name: &str, returns: &str, parameters: &[&str]) -> Machine {
    declaring_at(BASE, name, returns, parameters)
}

/// `declaring`, for the body at `entry`.
fn declaring_at(entry: u64, name: &str, returns: &str, parameters: &[&str]) -> Machine {
    declaring_each(&[(entry, name, returns, parameters)])
}

/// `declaring_at`, for each body.
fn declaring_each(prototypes: &[(u64, &str, &str, &[&str])]) -> Machine {
    use r2abi::{Parameter, Prototype, Scalar, ScalarKind, Type, TypeGraph, Width};
    let mut graph = TypeGraph::new();
    let mut node = |spelled: &str| {
        let scalar = |kind, bits| {
            Type::Scalar(Scalar {
                kind,
                width: Width::Bits(bits),
                name: Some(spelled.to_owned()),
            })
        };
        match spelled {
            "int" => graph.add(scalar(ScalarKind::Signed, 32)),
            "uint32_t" => graph.add(scalar(ScalarKind::Unsigned, 32)),
            "uint64_t" => graph.add(scalar(ScalarKind::Unsigned, 64)),
            "void *" => {
                let target = graph.add(Type::Void);
                graph.add(Type::Pointer { target })
            }
            other => panic!("no type spelled {other}"),
        }
    };
    let declared = (prototypes.iter())
        .map(|&(entry, name, returns, parameters)| {
            let parameters = parameters
                .iter()
                .map(|spelled| Parameter::new(node(spelled), *spelled, None::<String>))
                .collect();
            let prototype = Prototype {
                name: name.to_owned(),
                parameters,
                returns: returns.into(),
                return_type: node(returns),
                ..Prototype::default()
            };
            (entry, prototype)
        })
        .collect::<Vec<_>>();
    let mut declarations = r2abi::Declarations::new(graph);
    for (entry, prototype) in declared {
        declarations.declare_function(entry, prototype);
    }
    let mut machine = Machine::new("x86-64", "x86-64", 64);
    machine.declarations = declarations;
    machine
}

/// `int caller(void)` is `call f; ret` over `int f(void)`, as clang -O0's `main` returns `counter()`.
const RETURNS_A_DECLARED_INT: &[u8] = &[
    0xe8, 0x0b, 0x00, 0x00, 0x00, // 0x1000 call 0x1010
    0xc3, // 0x1005 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 0x1006 padding
    0x6a, 0xff, // 0x1010 push -1
    0x58, // 0x1012 pop rax
    0xc3, // 0x1013 ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// A function declared `int` returns the low four bytes of RAX, so its caller reads no byte of a
/// call's `int` result above them: the call is returned as that `int`, with no residual.
#[test]
fn a_declared_int_returned_reads_no_bits_above_it() {
    let machine = declaring_each(&[(BASE, "caller", "int", &[]), (0x1010, "f", "int", &[])]);
    let text = rendered_on(&machine, RETURNS_A_DECLARED_INT, "caller");
    assert!(text.contains("(uint32_t)fcn_1010()"), "{text}");
    assert!(!text.contains("r2sleigh_residual"), "{text}");
}

/// `int f(void)` is `push -1; pop rax; ret`, and its caller stores all of RAX: `*arg0 = rax`.
const STORES_A_DECLARED_INT_WHOLE: &[u8] = &[
    0x53, // 0x1000 push rbx
    0x48, 0x89, 0xfb, // 0x1001 mov rbx, rdi
    0xe8, 0x07, 0x00, 0x00, 0x00, // 0x1004 call 0x1010
    0x48, 0x89, 0x03, // 0x1009 mov [rbx], rax
    0x5b, // 0x100c pop rbx
    0xc3, // 0x100d ret
    0x90, 0x90, // 0x100e padding
    0x6a, 0xff, // 0x1010 push -1
    0x58, // 0x1012 pop rax
    0xc3, // 0x1013 ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// `int wrapper(void) { g = 1; return rand(); }`, the call a tail transfer to an import's stub.
const TAIL_RETURNS_RAND: &[u8] = &[
    0xc7, 0x04, 0x25, 0x00, 0x30, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, // 0x1000 mov dword [0x3000], 1
    0xe9, 0x00, 0x00, 0x00, 0x00, // 0x100b jmp 0x1010
    0xc3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, // 0x1010 rand's stub
];

/// `TAIL_RETURNS_RAND`, with `rand` an import's stub at 0x1010.
struct TailToRand;

impl r2engine::body::Bytes for TailToRand {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let offset = usize::try_from(vaddr.checked_sub(BASE)?).ok()?;
        let slice = TAIL_RETURNS_RAND.get(offset..)?;
        (!slice.is_empty()).then(|| slice[..slice.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        code_region(TAIL_RETURNS_RAND.len(), vaddr)
    }
}

impl r2engine::body::Program for TailToRand {
    fn is_entry(&self, vaddr: u64) -> bool {
        matches!(vaddr, BASE | 0x1010)
    }
}

impl AloneProgram for TailToRand {
    fn holds_static_data(&self, _vaddr: u64) -> bool {
        false
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.import_at(vaddr)
            .or_else(|| (vaddr == BASE).then(|| r2abi::SymbolName::new("wrapper")))
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == 0x1010).then(|| r2abi::SymbolName::new("rand"))
    }
}

impl Program for TailToRand {}

/// A tail transfer returns `int rand(void)` as the wrapper's own `int`: the wrapper's caller reads
/// its declared four bytes, so the bits above them hold no residual.
#[test]
fn a_tail_transfer_returning_a_declared_int_reads_no_bits_above_it() {
    let machine = declaring_at(BASE, "wrapper", "int", &[]);
    let target = machine.target();
    let text = decompile(&target, &TailToRand, BASE)
        .expect("decompile")
        .output
        .text()
        .to_owned();
    assert!(text.contains("rand()"), "{text}");
    assert!(!text.contains("r2sleigh_residual"), "{text}");
}

/// Stripped, the wrapper's result is its tail callee's: `rand` states four bytes and nothing above
/// them, so the wrapper returns four bytes and the tail holds no residual (D161, diff `0x9e70`).
#[test]
fn a_tail_transfer_to_a_declared_int_returns_the_callees_width() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let text = decompile(&machine.target(), &TailToRand, BASE)
        .expect("decompile")
        .output
        .text()
        .to_owned();
    assert!(text.contains("r2sleigh_result_u32 wrapper(void)"), "{text}");
    assert!(
        text.contains("return r2sleigh_carrier_u32((uint32_t)rand());"),
        "{text}"
    );
    assert!(!text.contains("r2sleigh_residual"), "{text}");
}

/// `if (edi == 0) jmp rand; else return 0x1122334455667788;`.
const TAILS_NARROW_BESIDE_A_WIDE_RETURN: &[u8] = &[
    0x85, 0xff, // 0x1000 test edi, edi
    0x74, 0x0c, // 0x1002 je 0x1010
    0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // 0x1004 movabs rax, imm64
    0xc3, // 0x100e ret
    0x90, // 0x100f padding
    0xe9, 0x0b, 0x00, 0x00, 0x00, // 0x1010 jmp 0x1020
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 0x1015 padding
    0x89, 0xf8, // 0x1020 mov eax, edi
    0xc3, // 0x1022 ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// `TAILS_NARROW_BESIDE_A_WIDE_RETURN`, with `rand` an import's stub at 0x1020.
struct WideOrTail;

impl r2engine::body::Bytes for WideOrTail {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let offset = usize::try_from(vaddr.checked_sub(BASE)?).ok()?;
        let slice = TAILS_NARROW_BESIDE_A_WIDE_RETURN.get(offset..)?;
        (!slice.is_empty()).then(|| slice[..slice.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        code_region(TAILS_NARROW_BESIDE_A_WIDE_RETURN.len(), vaddr)
    }
}

impl r2engine::body::Program for WideOrTail {
    fn is_entry(&self, vaddr: u64) -> bool {
        matches!(vaddr, BASE | 0x1020)
    }
}

impl AloneProgram for WideOrTail {
    fn holds_static_data(&self, _vaddr: u64) -> bool {
        false
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.import_at(vaddr)
            .or_else(|| (vaddr == BASE).then(|| r2abi::SymbolName::new("wide_or_tail")))
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == 0x1020).then(|| r2abi::SymbolName::new("rand"))
    }
}

impl Program for WideOrTail {}

/// A tail into `int rand(void)` does not narrow a function whose direct return writes eight bytes:
/// every return path's width joins, so the result stays 64-bit (D161, PR #350 review).
#[test]
fn a_narrow_tail_beside_a_wide_return_keeps_the_wide_result() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let text = decompile(&machine.target(), &WideOrTail, BASE)
        .expect("decompile")
        .output
        .text()
        .to_owned();
    assert!(text.contains("rand()"), "{text}");
    assert!(text.contains("r2sleigh_result_u64 wide_or_tail("), "{text}");
    assert!(text.contains("0x1122334455667788"), "{text}");
}

/// `call f; mov edi, eax; jmp g` over `int f(void)` and `int g(int)`, as gzip's `rpl_fseeko`
/// hands `fileno`'s result on and tails into `fseeko` on another path.
const TAILS_AFTER_A_DECLARED_INT: &[u8] = &[
    0xe8, 0x0b, 0x00, 0x00, 0x00, // 0x1000 call 0x1010
    0x89, 0xc7, // 0x1005 mov edi, eax
    0xe9, 0x14, 0x00, 0x00, 0x00, // 0x1007 jmp 0x1020
    0x90, 0x90, 0x90, 0x90, // 0x100c padding
    0x6a, 0xff, // 0x1010 push -1
    0x58, // 0x1012 pop rax
    0xc3, // 0x1013 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 0x1014 padding
    0x89, 0xf8, // 0x1020 mov eax, edi
    0xc3, // 0x1022 ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// A tail into `int g(int)` reads its argument and four bytes of the result lane, so `f`'s `int`
/// handed on holds no residual above it: the tail exit is named for demand (D161).
#[test]
fn a_tail_exit_reads_the_tail_callees_width() {
    let machine = declaring_each(&[(0x1010, "f", "int", &[]), (0x1020, "g", "int", &["int"])]);
    let text = rendered_on(&machine, TAILS_AFTER_A_DECLARED_INT, "tails_on");
    assert!(text.contains("fcn_1010()"), "{text}");
    assert!(!text.contains("r2sleigh_residual"), "{text}");
}

/// `STORES_A_DECLARED_INT_WHOLE` with the store `mov [rbx], eax`: the caller reads only EAX.
const STORES_A_DECLARED_INT: &[u8] = &[
    0x53, // 0x1000 push rbx
    0x48, 0x89, 0xfb, // 0x1001 mov rbx, rdi
    0xe8, 0x08, 0x00, 0x00, 0x00, // 0x1004 call 0x1011
    0x89, 0x03, // 0x1009 mov [rbx], eax
    0x31, 0xc0, // 0x100b xor eax, eax
    0x5b, // 0x100d pop rbx
    0xc3, // 0x100e ret
    0x90, 0x90, // 0x100f padding
    0x6a, 0xff, // 0x1011 push -1
    0x58, // 0x1013 pop rax
    0xc3, // 0x1014 ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Bits above a declared `int` that r2ssa proves no reader takes hold no residual: the store
/// reads EAX alone, so the call is the `int` itself.
#[test]
fn bits_above_a_declared_narrower_result_nothing_reads_are_no_residual() {
    let machine = declaring_at(0x1011, "f", "int", &[]);
    let text = rendered_on(&machine, STORES_A_DECLARED_INT, "stores");
    assert!(text.contains("= (uint64_t)(uint32_t)fcn_1011();"), "{text}");
    assert!(!text.contains("r2sleigh_residual"), "{text}");
}

/// The ABI leaves RAX above a declared `int` result undefined: a 64-bit read of it is no
/// zero-extension of the `int` (the machine stores 0xffffffffffffffff here, not 0xffffffff).
#[test]
fn bits_above_a_declared_narrower_result_are_never_zero() {
    let machine = declaring_at(0x1010, "f", "int", &[]);
    let text = rendered_on(&machine, STORES_A_DECLARED_INT_WHOLE, "stores");
    assert!(text.contains("int32_t fcn_1010(void);"), "{text}");
    assert!(
        text.contains("rax_1 = (uint64_t)(uint32_t)fcn_1010() | r2sleigh_residual_u64(1) << 32;"),
        "{text}"
    );
}

/// `STORES_A_DECLARED_INT_WHOLE` over a body no declaration states: `mov eax, edi; add eax, esi;
/// ret` writes EAX on its one path, and the 32-bit write zeroes RAX above it.
const STORES_A_BODY_INT_WHOLE: &[u8] = &[
    0x53, // 0x1000 push rbx
    0x48, 0x89, 0xfb, // 0x1001 mov rbx, rdi
    0xe8, 0x07, 0x00, 0x00, 0x00, // 0x1004 call 0x1010
    0x48, 0x89, 0x03, // 0x1009 mov [rbx], rax
    0x5b, // 0x100c pop rbx
    0xc3, // 0x100d ret
    0x90, 0x90, // 0x100e padding
    0x89, 0xf8, // 0x1010 mov eax, edi
    0x01, 0xf0, // 0x1012 add eax, esi
    0xc3, // 0x1014 ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// The machine zeroes RAX above a 32-bit write, so a body that writes EAX on every return path
/// states `Zero` above its four bytes: the caller's 64-bit read is the zero extension (S24, G1).
#[test]
fn a_body_result_zero_extended_on_every_path_states_zero_above() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let text = rendered_on(&machine, STORES_A_BODY_INT_WHOLE, "stores");
    assert!(text.contains("r2sleigh_result_u32 fcn_1010("), "{text}");
    assert!(text.contains("(uint64_t)fcn_1010("), "{text}");
    assert!(!text.contains("r2sleigh_residual"), "{text}");
}

/// `STORES_A_BODY_INT_WHOLE` over `test edi, edi; je L; lea eax, [rdi + rdi*2]; ret; L: ret`: one
/// return leaves RAX as the caller left it.
const STORES_A_SOME_PATH_INT_WHOLE: &[u8] = &[
    0x53, // 0x1000 push rbx
    0x48, 0x89, 0xfb, // 0x1001 mov rbx, rdi
    0xe8, 0x07, 0x00, 0x00, 0x00, // 0x1004 call 0x1010
    0x48, 0x89, 0x03, // 0x1009 mov [rbx], rax
    0x5b, // 0x100c pop rbx
    0xc3, // 0x100d ret
    0x90, 0x90, // 0x100e padding
    0x85, 0xff, // 0x1010 test edi, edi
    0x74, 0x04, // 0x1012 je 0x1018
    0x8d, 0x04, 0x7f, // 0x1014 lea eax, [rdi + rdi*2]
    0xc3, // 0x1017 ret
    0xc3, // 0x1018 ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// A return path no write reaches states no fill: the caller's read above the four bytes is no
/// zero extension.
#[test]
fn a_body_result_one_path_never_writes_states_nothing_above() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let text = rendered_on(&machine, STORES_A_SOME_PATH_INT_WHOLE, "stores");
    assert!(
        text.contains("fcn_1010((uint32_t)arg0) | r2sleigh_residual_u64(1) << 32;"),
        "{text}"
    );
}

/// `mov eax, 5; ret` writes EAX: the constant is four bytes wide with zero above, never the eight
/// the register holds (D74), and no width is read from its magnitude.
const RETURNS_A_CONSTANT: &[u8] = &[
    0xb8, 0x05, 0x00, 0x00, 0x00, // 0x1000 mov eax, 5
    0xc3, // 0x1005 ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// `movabs rax, 5; ret` writes RAX whole: the same magnitude at the instruction's eight bytes.
const RETURNS_A_WIDE_CONSTANT: &[u8] = &[
    0x48, 0xb8, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 0x1000 movabs rax, 5
    0xc3, // 0x100a ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

#[test]
fn a_returned_constant_is_as_wide_as_the_instruction_that_wrote_it() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let narrow = rendered_on(&machine, RETURNS_A_CONSTANT, "five");
    assert!(narrow.contains("r2sleigh_result_u32 five("), "{narrow}");
    let wide = rendered_on(&machine, RETURNS_A_WIDE_CONSTANT, "five");
    assert!(wide.contains("r2sleigh_result_u64 five("), "{wide}");
}

/// Render bytes of `machine` mapped at `BASE`, refusing nothing.
fn rendered_on(machine: &Machine, bytes: &'static [u8], name: &'static str) -> Rendered {
    let target = machine.target();
    let program = Fixture {
        bytes: bytes.to_vec(),
        name,
    };
    Rendered::of(&decompile(&target, &program, BASE).expect("decompile"))
}

/// Compile each rendered unit as its own translation unit beside a C harness, and run it; the
/// harness exits zero when every check holds.
///
/// A rendering that never returns is as wrong as one that returns the wrong
/// value, so the harness is killed by `SIGALRM` if it is still running after
/// thirty seconds, and the check fails instead of hanging the suite.
fn run_rendered(name: &str, units: &[&Rendered], harness: &str) {
    let dir = std::env::temp_dir().join(format!("r2engine-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch directory");
    let binary = dir.join("rendered");
    let mut sources = Vec::new();
    for (index, rendered) in units.iter().enumerate() {
        let source = dir.join(format!("rendered_{index}.c"));
        std::fs::write(&source, &rendered.unit).expect("write the rendering");
        sources.push(source);
    }
    let prototypes = units
        .iter()
        .map(|rendered| format!("{};\n", rendered.signature))
        .collect::<String>();
    let main = dir.join("harness.c");
    std::fs::write(
        &main,
        format!(
            "#define _POSIX_C_SOURCE 200809L\n#include <stdint.h>\n#include <string.h>\n\
             #include <unistd.h>\n\
             __attribute__((constructor)) static void r2engine_watchdog(void) {{ alarm(30); }}\n\
             typedef uint8_t r2sleigh_result_u8; typedef uint16_t r2sleigh_result_u16;\n\
             typedef uint32_t r2sleigh_result_u32; typedef uint64_t r2sleigh_result_u64;\n\
             typedef uint8_t r2sleigh_unproven_u8; typedef uint16_t r2sleigh_unproven_u16;\n\
             typedef uint32_t r2sleigh_unproven_u32; typedef uint64_t r2sleigh_unproven_u64;\n\
             typedef uint8_t r2sleigh_unproven_u8; typedef uint16_t r2sleigh_unproven_u16;\n\
             typedef uint32_t r2sleigh_unproven_u32; typedef uint64_t r2sleigh_unproven_u64;\n\
             {prototypes}\n{harness}\n"
        ),
    )
    .expect("write the harness");
    let function = units
        .iter()
        .map(|rendered| rendered.unit.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let compiled = std::process::Command::new("cc")
        .args(["-std=c11", "-w", "-o"])
        .arg(&binary)
        .args(&sources)
        .arg(&main)
        .output()
        .expect("a C compiler");
    assert!(
        compiled.status.success(),
        "{}\n{function}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let ran = std::process::Command::new(&binary)
        .status()
        .expect("run the rendering");
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(
        ran.code(),
        Some(0),
        "check {:?} failed:\n{function}",
        ran.code()
    );
}

/// R10 as the caller left it where EDI is nonzero, its low byte written over; EAX is then CLEAR
/// under `setne al`, `and`ed with it. Cleared by `xor`, EAX reads no other byte of R10.
const fn masked_entry_register(clear: [u8; 2]) -> [u8; 57] {
    [
        0x85, 0xff, // 0x1000 test edi, edi
        0x75, 0x03, // 0x1002 jne 0x1007
        0x41, 0x89, 0xf2, // 0x1004 mov r10d, esi
        0x83, 0xff, 0x31, // 0x1007 cmp edi, 0x31
        0x0f, 0x95, 0xc1, // 0x100a setne cl
        0x0f, 0xb6, 0xc9, // 0x100d movzx ecx, cl
        0x41, 0x81, 0xe2, 0x00, 0xff, 0xff, 0xff, // 0x1010 and r10d, 0xffffff00
        0x41, 0x09, 0xca, // 0x1017 or r10d, ecx
        clear[0], clear[1], // 0x101a xor eax, eax, or mov eax, edi
        0x81, 0xfe, 0xd0, 0x00, 0x00, 0x00, // 0x101c cmp esi, 0xd0
        0x0f, 0x95, 0xc0, // 0x1022 setne al
        0x44, 0x21, 0xd0, // 0x1025 and eax, r10d
        0xc3, // 0x1028 ret
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 0x1029 nop
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 0x1031 nop
    ]
}

/// A zero stands for an entry register only while no reader demands a byte of it: the text gives
/// one result whatever stands there, and one reader of the bytes makes it a residual (D1007, D1012).
#[test]
fn a_zero_for_an_entry_register_gives_way_to_a_residual_once_a_reader_demands_it() {
    const UNREAD: [u8; 57] = masked_entry_register([0x31, 0xc0]);
    const DEMANDED: [u8; 57] = masked_entry_register([0x89, 0xf8]);
    let demanded = rendered(&DEMANDED, "masked");
    assert!(
        demanded.contains("? (uint64_t)r2sleigh_residual_u64("),
        "{demanded}"
    );
    assert!(!demanded.contains("? 0 :"), "{demanded}");

    let mut unread = rendered(&UNREAD, "masked");
    assert!(!unread.contains("r2sleigh_residual_u64("), "{unread}");
    assert_eq!(unread.unit.matches("? 0 :").count(), 1, "{unread}");
    let unit = unread.unit.clone();
    for left in [
        "0",
        "0x100",
        "0xffffff00",
        "0x5a5a5a5a5a5a5a5a",
        "UINT64_MAX",
    ] {
        unread.unit = unit.replace("? 0 :", &format!("? (uint64_t){left} :"));
        run_rendered(
            "masked",
            &[&unread],
            r#"int main(void) {
    const uint32_t cases[] = {0, 1, 49, 208, 0xffffffff};
    for (int i = 0; i < 25; i++) {
        uint32_t edi = cases[i / 5], esi = cases[i % 5];
        if (masked(edi, esi) != ((edi != 49) & (esi != 208))) {
            return 1 + i;
        }
    }
    return 0;
}"#,
        );
    }
}

/// A repeated scan renders as the walk it is, and the walk is `strlen`.
#[test]
fn a_repeated_scan_renders_as_the_walk_it_is() {
    let text = rendered(REPEATED_SCAN, "scan");
    assert!(text.contains("while (reached != "), "{text}");
    assert!(text.contains("break;"), "{text}");
    run_rendered(
        "scan",
        &[&text],
        r#"int main(void) {
    const char *words[] = {"", "a", "hello", "bash"};
    for (int i = 0; i < 4; i++) {
        if (scan((uint64_t)(uintptr_t)words[i]) != strlen(words[i])) {
            return 1 + i;
        }
    }
    return 0;
}"#,
    );
}

/// A repeated compare leaves the flags of its last pair, or of the `xor` where the count is zero.
#[test]
fn a_repeated_compare_leaves_the_flags_of_its_last_pair() {
    let text = rendered(REPEATED_COMPARE, "compare");
    assert!(text.contains("if (other != element)"), "{text}");
    run_rendered(
        "compare",
        &[&text],
        r#"static int sign(int value) { return (value > 0) - (value < 0); }
int main(void) {
    const struct { const char *dst, *src; uint64_t n; } cases[] = {
        {"abc", "abc", 3}, {"abc", "abd", 3}, {"abd", "abc", 3}, {"abc", "xyz", 0},
        {"\x80", "\x01", 1}, {"xa", "ya", 2}, {"ab", "ab", 1},
    };
    for (int i = 0; i < 7; i++) {
        int want = sign(memcmp(cases[i].src, cases[i].dst, cases[i].n));
        int got = (int32_t)compare((uint64_t)(uintptr_t)cases[i].dst,
                                   (uint64_t)(uintptr_t)cases[i].src, cases[i].n);
        if (got != want) {
            return 1 + i;
        }
    }
    return 0;
}"#,
    );
}

/// A loop whose header is the function's entry: control reaches the first
/// instruction both from the caller and from the latch.
const ENTRY_LOOP: &[u8] = &[
    0x48, 0x01, 0xfe, // 0x1000 add rsi, rdi
    0x48, 0xff, 0xcf, // 0x1003 dec rdi
    0x75, 0xf8, // 0x1006 jnz 0x1000
    0x48, 0x89, 0xf0, // 0x1008 mov rax, rsi
    0xc3, // 0x100b ret
];

/// The entry is a loop header with two latches, one of which also counts.
const ENTRY_LOOP_TWO_LATCHES: &[u8] = &[
    0x48, 0x85, 0xff, // 0x1000 test rdi, rdi
    0x74, 0x0d, // 0x1003 je 0x1012
    0x48, 0xff, 0xcf, // 0x1005 dec rdi
    0x48, 0x85, 0xf6, // 0x1008 test rsi, rsi
    0x74, 0xf3, // 0x100b je 0x1000
    0x48, 0xff, 0xc2, // 0x100d inc rdx
    0xeb, 0xee, // 0x1010 jmp 0x1000
    0x48, 0x89, 0xd0, // 0x1012 mov rax, rdx
    0xc3, // 0x1015 ret
];

/// `shape_mutual_even` and `shape_mutual_odd` of `tests/corpus/shapes.c` as
/// GCC -O2 compiles them, each tail-jumping to the other; only `even` is a
/// declared entry, so its body takes in `odd` and the jump back to the entry
/// closes a loop.
const MUTUAL_TAIL_RECURSION: &[u8] = &[
    0x48, 0x85, 0xff, // 0x1000 even: test rdi, rdi
    0x75, 0x09, // 0x1003 jne 0x100e
    0xb8, 0xa5, 0xa5, 0xa5, 0xa5, // 0x1005 mov eax, 0xa5a5a5a5
    0x48, 0x31, 0xf0, // 0x100a xor rax, rsi
    0xc3, // 0x100d ret
    0x48, 0x89, 0xf0, // 0x100e mov rax, rsi
    0x48, 0xc1, 0xe0, 0x05, // 0x1011 shl rax, 5
    0x48, 0x29, 0xf0, // 0x1015 sub rax, rsi
    0x48, 0x8d, 0x34, 0x38, // 0x1018 lea rsi, [rax + rdi]
    0x48, 0x83, 0xef, 0x01, // 0x101c sub rdi, 1
    0xeb, 0x00, // 0x1020 jmp odd
    0x48, 0x89, 0xf0, // 0x1022 odd: mov rax, rsi
    0x48, 0x85, 0xff, // 0x1025 test rdi, rdi
    0x75, 0x07, // 0x1028 jne 0x1031
    0x48, 0x35, 0x5a, 0x5a, 0x5a, 0x5a, // 0x102a xor rax, 0x5a5a5a5a
    0xc3, // 0x1030 ret
    0x48, 0xc1, 0xe0, 0x04, // 0x1031 shl rax, 4
    0x48, 0x01, 0xf0, // 0x1035 add rax, rsi
    0x48, 0x8d, 0x34, 0xb8, // 0x1038 lea rsi, [rax + rdi*4]
    0x48, 0x83, 0xef, 0x01, // 0x103c sub rdi, 1
    0xeb, 0xbe, // 0x1040 jmp even
];

/// A prologue in a block the body branches back to: every pass opens another
/// frame under the last, so no displacement names one slot on both arrivals.
const PROLOGUE_IN_A_LOOP: &[u8] = &[
    0x48, 0x83, 0xec, 0x10, // 0x1000 sub rsp, 0x10
    0x48, 0x89, 0x3c, 0x24, // 0x1004 mov [rsp], rdi
    0x48, 0xff, 0xcf, // 0x1008 dec rdi
    0x75, 0xf3, // 0x100b jnz 0x1000
    0x48, 0x8b, 0x04, 0x24, // 0x100d mov rax, [rsp]
    0x48, 0x83, 0xc4, 0x10, // 0x1011 add rsp, 0x10
    0xc3, // 0x1015 ret
];

/// The same body with the branch taken past the prologue, which runs once.
const PROLOGUE_BEFORE_A_LOOP: &[u8] = &[
    0x48, 0x83, 0xec, 0x10, // 0x1000 sub rsp, 0x10
    0x48, 0x89, 0x3c, 0x24, // 0x1004 mov [rsp], rdi
    0x48, 0xff, 0xcf, // 0x1008 dec rdi
    0x75, 0xf7, // 0x100b jnz 0x1004
    0x48, 0x8b, 0x04, 0x24, // 0x100d mov rax, [rsp]
    0x48, 0x83, 0xc4, 0x10, // 0x1011 add rsp, 0x10
    0xc3, // 0x1015 ret
];

/// Promotion names a frame slot by its place under the frame the entry
/// block's prologue opens, which holds only if that block runs once, on the
/// way in: a slot is promoted past a prologue the body loops after, and kept
/// in memory where the body loops back through it.
#[test]
fn a_frame_slot_is_promoted_only_where_the_prologue_runs_once() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let promoted = |bytes: &[u8]| {
        let program = Fixture {
            bytes: bytes.to_vec(),
            name: "framed",
        };
        let prepared = r2engine::native::prepared(&target, &program, BASE).expect("prepared");
        prepared.artifact().function().promoted_slots().len()
    };
    assert!(promoted(PROLOGUE_BEFORE_A_LOOP) > 0);
    assert_eq!(promoted(PROLOGUE_IN_A_LOOP), 0);
}

/// The first pass of a loop at the entry reads what the caller passed, and
/// every later pass what the latch left: the latch's decrement is observed.
#[test]
fn a_loop_at_the_entry_carries_what_its_latch_writes() {
    let text = rendered(ENTRY_LOOP, "entry_loop");
    run_rendered(
        "entry_loop",
        &[&text],
        r#"int main(void) {
    const uint64_t n[] = {1, 2, 5, 10, 3};
    const uint64_t acc[] = {0, 0, 0, 7, 100};
    for (int i = 0; i < 5; i++) {
        if (entry_loop(n[i], acc[i]) != acc[i] + n[i] * (n[i] + 1) / 2) {
            return 1 + i;
        }
    }
    return 0;
}"#,
    );
}

/// Two latches and the caller all reach the entry, so each merge there has
/// three ways in, and the one from the caller is the argument.
#[test]
fn an_entry_with_two_latches_merges_the_caller_and_both_latches() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: ENTRY_LOOP_TWO_LATCHES.to_vec(),
        name: "two_latches",
    };
    let prepared = r2engine::native::prepared(&target, &program, BASE).expect("prepared");
    let artifact = prepared.artifact();
    let graph = artifact.graph();
    let header = graph
        .block_id_for_addr(BASE)
        .and_then(|id| graph.block(id))
        .expect("the entry block");
    let dump = artifact.dump();
    assert_eq!(header.predecessors.len(), 3, "{dump}");
    // The counter is written on one latch only, so its merge is the one
    // that has to take the caller's value, the counting latch's and the
    // other latch's.
    let merges_the_caller = header.insts.iter().any(|inst| {
        let inst = graph.inst(*inst).expect("an instruction of the block");
        matches!(&inst.payload, InstPayload::Phi { predecessors } if predecessors.len() == 3)
            && (graph.inputs(inst.id).iter()).any(|input| graph.caller_supplied(*input))
    });
    assert!(
        merges_the_caller,
        "no merge at the entry takes the caller's value:\n{dump}"
    );

    let text = rendered(ENTRY_LOOP_TWO_LATCHES, "two_latches");
    run_rendered(
        "two_latches",
        &[&text],
        r#"int main(void) {
    const uint64_t n[] = {0, 1, 4, 4, 9};
    const uint64_t flag[] = {1, 1, 1, 0, 3};
    const uint64_t acc[] = {5, 0, 10, 10, 1};
    for (int i = 0; i < 5; i++) {
        uint64_t want = acc[i] + (flag[i] != 0 ? n[i] : 0);
        if (two_latches(n[i], flag[i], acc[i]) != want) {
            return 1 + i;
        }
    }
    return 0;
}"#,
    );
}

/// A latch that leaves a carried value as it is has nothing to copy for it: the merge keeps its
/// variable, and the text assigns a variable to itself nowhere (doc/adr-decompiler-rewrite.md, "Merges").
#[test]
fn a_latch_that_leaves_a_carried_value_copies_nothing() {
    let text = rendered(ENTRY_LOOP_TWO_LATCHES, "two_latches");
    let own: Vec<&str> = (text.lines().map(str::trim))
        .filter(|line| {
            let assigned = line
                .strip_suffix(';')
                .and_then(|line| line.split_once(" = "));
            assigned.is_some_and(|(name, value)| name == value)
        })
        .collect();
    assert!(own.is_empty(), "{own:?} in\n{text}");
}

/// Mutual tail recursion walked into one body is a loop through the entry,
/// and each pass takes both partners' steps.
#[test]
fn mutual_tail_recursion_takes_both_partners_steps() {
    let text = rendered(MUTUAL_TAIL_RECURSION, "mutual_even");
    run_rendered(
        "mutual_even",
        &[&text],
        r#"static uint64_t ref_odd(uint64_t depth, uint64_t accumulator);
static uint64_t ref_even(uint64_t depth, uint64_t accumulator) {
    return depth == 0 ? accumulator ^ 0xa5a5a5a5u : ref_odd(depth - 1u, accumulator * 31u + depth);
}
static uint64_t ref_odd(uint64_t depth, uint64_t accumulator) {
    return depth == 0 ? accumulator ^ 0x5a5a5a5au : ref_even(depth - 1u, accumulator * 17u + (depth << 2));
}
int main(void) {
    for (uint64_t depth = 0; depth < 12; depth++) {
        const uint64_t accumulator = 0x0123456789abcdefULL ^ (depth * 0x9e3779b97f4a7c15ULL);
        if (mutual_even(depth, accumulator) != ref_even(depth, accumulator)) {
            return 1 + (int)depth;
        }
    }
    return 0;
}"#,
    );
}

/// mov rax, rdi; and rax, -2; ret
///
/// The constant clears one bit and keeps some bit of every byte, so every
/// byte of the argument reaches the result.
const CLEAR_LOW_BIT: &[u8] = &[
    0x48, 0x89, 0xf8, // 0x1000 mov rax, rdi
    0x48, 0x83, 0xe0, 0xfe, // 0x1003 and rax, -2
    0xc3, // 0x1007 ret
];

/// An `and` that clears one bit reads the whole argument, not its low byte.
#[test]
fn an_and_that_clears_one_bit_takes_the_whole_argument() {
    let text = rendered(CLEAR_LOW_BIT, "clear_low_bit");
    assert!(
        text.starts_with("r2sleigh_result_u64 clear_low_bit(r2sleigh_unproven_u64 "),
        "{text}"
    );
    run_rendered(
        "clear_low_bit",
        &[&text],
        r#"int main(void) {
    const uint64_t cases[] = {
        0x1234567890abcdefULL, 0, 1, 0xffffffffffffffffULL, 0x8000000000000001ULL,
    };
    for (int i = 0; i < 5; i++) {
        if (clear_low_bit(cases[i]) != (cases[i] & ~(uint64_t)1)) {
            return 1 + i;
        }
    }
    return 0;
}"#,
    );
}

/// mov eax, edi; and eax, 0xffffff; ret
const MASK_24_OF_EDI: &[u8] = &[
    0x89, 0xf8, // 0x1000 mov eax, edi
    0x25, 0xff, 0xff, 0xff, 0x00, // 0x1002 and eax, 0xffffff
    0xc3, // 0x1007 ret
];

/// mov rax, rdi; and rax, 0xffffff; ret
const MASK_24_OF_RDI: &[u8] = &[
    0x48, 0x89, 0xf8, // 0x1000 mov rax, rdi
    0x48, 0x25, 0xff, 0xff, 0xff, 0x00, // 0x1003 and rax, 0xffffff
    0xc3, // 0x1009 ret
];

/// and w0, w0, #0xffffff; ret
const AARCH64_MASK_24_OF_W0: &[u8] = &[
    0x00, 0x5c, 0x00, 0x12, // 0x1000 and w0, w0, #0xffffff
    0xc0, 0x03, 0x5f, 0xd6, // 0x1004 ret
];

/// A mask is read at the lane its operation reads whole, never at the bytes it keeps (D266):
/// `and eax` takes the four-byte lane, `and rax` the whole register.
#[test]
fn an_and_that_keeps_three_bytes_takes_the_four_byte_lane() {
    let text = rendered(MASK_24_OF_EDI, "mask24_of_edi");
    assert!(
        text.starts_with("r2sleigh_result_u32 mask24_of_edi(r2sleigh_unproven_u32 "),
        "{text}"
    );
    run_rendered(
        "mask24_of_edi",
        &[&text],
        r#"int main(void) {
    if (mask24_of_edi(0xabcdef12u) != 0xcdef12u) {
        return 1;
    }
    if (mask24_of_edi(0xffffffffu) != 0xffffffu) {
        return 2;
    }
    if (mask24_of_edi(0) != 0) {
        return 3;
    }
    return 0;
}"#,
    );

    let text = rendered(MASK_24_OF_RDI, "mask24_of_rdi");
    assert!(
        text.starts_with("r2sleigh_result_u64 mask24_of_rdi(r2sleigh_unproven_u64 "),
        "{text}"
    );
    run_rendered(
        "mask24_of_rdi",
        &[&text],
        r#"int main(void) {
    const uint64_t cases[] = {
        0xffffffffffffffffULL, 0x1234567890abcdefULL, 0xabcdef12ULL, 0, 0x80000000ff000000ULL,
    };
    for (int i = 0; i < 5; i++) {
        if (mask24_of_rdi(cases[i]) != (cases[i] & 0xffffff)) {
            return 1 + i;
        }
    }
    return 0;
}"#,
    );

    let text = rendered_on(
        &Machine::new("aarch64", "aarch64", 64),
        AARCH64_MASK_24_OF_W0,
        "mask24_of_w0",
    );
    assert!(
        text.starts_with("r2sleigh_result_u32 mask24_of_w0(r2sleigh_unproven_u32 "),
        "{text}"
    );
    run_rendered(
        "mask24_of_w0",
        &[&text],
        r#"int main(void) {
    if (mask24_of_w0(0xabcdef12u) != 0xcdef12u) {
        return 1;
    }
    if (mask24_of_w0(0xffffffffu) != 0xffffffu) {
        return 2;
    }
    return 0;
}"#,
    );
}

/// `v ^= 0xff` on the low byte of a spilled `uint64_t`, as gcc -O0 writes
/// siphash's `xor dl, 0xff`.
const FLIP_LOW_BYTE: &[u8] = &[
    0x55, // 0x1000 push rbp
    0x48, 0x89, 0xe5, // 0x1001 mov rbp, rsp
    0x48, 0x89, 0x7d, 0xf8, // 0x1004 mov [rbp-8], rdi
    0x48, 0x8b, 0x45, 0xf8, // 0x1008 mov rax, [rbp-8]
    0x34, 0xff, // 0x100c xor al, 0xff
    0x48, 0x89, 0x45, 0xf8, // 0x100e mov [rbp-8], rax
    0x48, 0x8b, 0x45, 0xf8, // 0x1012 mov rax, [rbp-8]
    0x5d, // 0x1016 pop rbp
    0xc3, // 0x1017 ret
];

/// mov rax, rdi; mov edx, esi; mov ah, dl; ret -- the second byte replaced.
const REPLACE_SECOND_BYTE: &[u8] = &[
    0x48, 0x89, 0xf8, // 0x1000 mov rax, rdi
    0x89, 0xf2, // 0x1003 mov edx, esi
    0x88, 0xd4, // 0x1005 mov ah, dl
    0xc3, // 0x1007 ret
];

/// mov rax, rdi; mov ax, si; not rax; ret -- the low half-word replaced,
/// and then the whole register read.
const REPLACE_LOW_WORD: &[u8] = &[
    0x48, 0x89, 0xf8, // 0x1000 mov rax, rdi
    0x66, 0x89, 0xf0, // 0x1003 mov ax, si
    0x48, 0xf7, 0xd0, // 0x1006 not rax
    0xc3, // 0x1009 ret
];

/// A write to part of a register keeps the rest of the register.
///
/// The lane's mask was spelled `~(uint8_t)0`, which C promotes to the `int`
/// -1 before the complement applies; widened to the register it is all ones,
/// so `root & ~mask` kept nothing and every bit above the lane was lost. The
/// renderings are compiled and run, so C's own promotion rules judge them.
#[test]
fn a_write_to_part_of_a_register_keeps_the_rest_of_it() {
    let text = rendered(FLIP_LOW_BYTE, "flip_low_byte");
    run_rendered(
        "flip_low_byte",
        &[&text],
        r#"int main(void) {
    const uint64_t cases[] = {0x1122334455667788ULL, 0, 0xffffffffffffffffULL, 0xff00ULL};
    for (int i = 0; i < 4; i++) {
        if (flip_low_byte(cases[i]) != (cases[i] ^ 0xff)) {
            return 1 + i;
        }
    }
    return 0;
}"#,
    );

    let text = rendered(REPLACE_SECOND_BYTE, "replace_second_byte");
    run_rendered(
        "replace_second_byte",
        &[&text],
        r#"int main(void) {
    const uint64_t roots[] = {0x1122334455667788ULL, 0, 0xffffffffffffffffULL};
    const uint64_t lanes[] = {0xa5, 0x1ff, 0};
    for (int i = 0; i < 3; i++) {
        for (int j = 0; j < 3; j++) {
            uint64_t want = (roots[i] & ~0xff00ULL) | (lanes[j] & 0xff) << 8;
            if (replace_second_byte(roots[i], lanes[j]) != want) {
                return 1 + 3 * i + j;
            }
        }
    }
    return 0;
}"#,
    );

    let text = rendered(REPLACE_LOW_WORD, "replace_low_word");
    run_rendered(
        "replace_low_word",
        &[&text],
        r#"int main(void) {
    const uint64_t roots[] = {0x1122334455667788ULL, 0, 0xffffffffffffffffULL};
    const uint64_t lanes[] = {0xa5a5, 0x1ffff, 0};
    for (int i = 0; i < 3; i++) {
        for (int j = 0; j < 3; j++) {
            uint64_t want = ~((roots[i] & ~0xffffULL) | (lanes[j] & 0xffff));
            if (replace_low_word(roots[i], lanes[j]) != want) {
                return 1 + 3 * i + j;
            }
        }
    }
    return 0;
}"#,
    );
}

/// `int typed_compete(int q) { g_sink = q; g_note = q; return g_sink +
/// (int)g_note; }` for an `int g_sink` and a `long g_note` at fixed
/// addresses, as gcc -O0 writes it: the parameter spilled, and each store
/// made from its own reload, the second sign-extended.
#[cfg(target_os = "linux")]
const TYPED_COMPETE: &[u8] = &[
    0x55, // 0x1000 push rbp
    0x48, 0x89, 0xe5, // 0x1001 mov rbp, rsp
    0x89, 0x7d, 0xfc, // 0x1004 mov [rbp-4], edi
    0x8b, 0x45, 0xfc, // 0x1007 mov eax, [rbp-4]
    0x89, 0x04, 0x25, 0x08, 0x00, 0x00, 0x40, // 0x100a mov [0x40000008], eax
    0x8b, 0x45, 0xfc, // 0x1011 mov eax, [rbp-4]
    0x48, 0x98, // 0x1014 cdqe
    0x48, 0x89, 0x04, 0x25, 0x00, 0x00, 0x00, 0x40, // 0x1016 mov [0x40000000], rax
    0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x00, 0x40, // 0x101e mov rax, [0x40000000]
    0x89, 0xc2, // 0x1026 mov edx, eax
    0x8b, 0x04, 0x25, 0x08, 0x00, 0x00, 0x40, // 0x1028 mov eax, [0x40000008]
    0x01, 0xd0, // 0x102f add eax, edx
    0x5d, // 0x1031 pop rbp
    0xc3, // 0x1032 ret
];

/// A store writes the bytes the instruction writes, whatever its value is typed.
///
/// The sign extension of the parameter's reload was certified as the reload
/// itself, so the eight-byte value carried the four-byte parameter's type,
/// and the store was spelled at that type: `*(uint32_t*)g_note = ...` left
/// the upper four bytes of `g_note` as they were. The harness maps both
/// globals, fills them, and checks every byte after each call. The globals
/// sit at a fixed address the harness maps with a Linux mapping.
#[cfg(target_os = "linux")]
#[test]
fn a_store_writes_the_bytes_the_instruction_writes() {
    let text = rendered(TYPED_COMPETE, "typed_compete");
    run_rendered(
        "typed_compete",
        &[&text],
        r#"#include <sys/mman.h>
/* -std=c11 hides the Linux names; the values are the kernel's. */
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS 0x20
#endif
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
int main(void) {
    void *page = mmap((void *)0x40000000, 4096, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (page != (void *)0x40000000) {
        return 100;
    }
    volatile int64_t *g_note = (volatile int64_t *)0x40000000;
    volatile uint32_t *g_sink = (volatile uint32_t *)0x40000008;
    const int32_t cases[] = {-1, INT32_MIN, 7, 0};
    for (int i = 0; i < 4; i++) {
        *g_note = 0x5555555555555555LL;
        *g_sink = 0x55555555u;
        uint32_t sum = (uint32_t)typed_compete((uint32_t)cases[i]);
        if (*g_note != (int64_t)cases[i]) {
            return 1 + i;
        }
        if (*g_sink != (uint32_t)cases[i] || sum != 2u * (uint32_t)cases[i]) {
            return 11 + i;
        }
    }
    return 0;
}"#,
    );
}

/// and x0, x0, #0xffffffffffff; ret
const AARCH64_MASK_48: &[u8] = &[
    0x00, 0xbc, 0x40, 0x92, // 0x1000 and x0, x0, #0xffffffffffff
    0xc0, 0x03, 0x5f, 0xd6, // 0x1004 ret
];

/// and x0, x0, #0xffffffffffffff; ret -- the top-byte-ignore untag.
const AARCH64_MASK_56: &[u8] = &[
    0x00, 0xdc, 0x40, 0x92, // 0x1000 and x0, x0, #0xffffffffffffff
    0xc0, 0x03, 0x5f, 0xd6, // 0x1004 ret
];

/// An `and` that keeps six or seven bytes of a 64-bit register reads more
/// than any narrower lane holds, so the formal is the whole register.
#[test]
fn an_and_that_keeps_six_or_seven_bytes_takes_the_whole_register() {
    let machine = Machine::new("aarch64", "aarch64", 64);
    for (bytes, name, kept) in [
        (AARCH64_MASK_48, "mask48", "0xffffffffffffULL"),
        (AARCH64_MASK_56, "untag56", "0xffffffffffffffULL"),
    ] {
        let text = rendered_on(&machine, bytes, name);
        assert!(
            text.starts_with(&format!(
                "r2sleigh_result_u64 {name}(r2sleigh_unproven_u64 "
            )),
            "{text}"
        );
        run_rendered(
            name,
            &[&text],
            &format!(
                r#"int main(void) {{
    const uint64_t cases[] = {{
        0xabcd123456789abcULL, 0xffffffffffffffffULL, 0x8000000000000001ULL, 0,
    }};
    for (int i = 0; i < 4; i++) {{
        if ({name}(cases[i]) != (cases[i] & {kept})) {{
            return 1 + i;
        }}
    }}
    return 0;
}}"#
            ),
        );
    }
}

/// The argument copied into both halves of a vector and read back out of
/// the high one, which starts at the vector's eighth byte.
///
/// ```text
///   1000  movq    xmm0, rdi
///   1005  pshufd  xmm0, xmm0, 0x44
///   100a  movhlps xmm0, xmm0
///   100d  movq    rax, xmm0
///   1012  ret
/// ```
const HIGH_QWORD: &[u8] = &[
    0x66, 0x48, 0x0f, 0x6e, 0xc7, // 1000 movq xmm0, rdi
    0x66, 0x0f, 0x70, 0xc0, 0x44, // 1005 pshufd xmm0, xmm0, 0x44
    0x0f, 0x12, 0xc0, // 100a movhlps xmm0, xmm0
    0x66, 0x48, 0x0f, 0x7e, 0xc0, // 100d movq rax, xmm0
    0xc3, // 1012 ret
];

/// A read of a vector's high half observes the argument that filled it, so
/// the argument is a parameter rather than a local nothing assigns.
#[test]
fn an_argument_read_back_from_the_high_half_of_a_vector_is_a_parameter() {
    let text = rendered_on(
        &declaring("high_qword", "uint64_t", &["uint64_t"]),
        HIGH_QWORD,
        "high_qword",
    );
    assert!(text.starts_with("uint64_t high_qword(uint64_t "), "{text}");
    run_rendered(
        "high_qword",
        &[&text],
        r#"int main(void) {
    const uint64_t cases[] = {
        0x1234567890abcdefULL, 0, 1, 0xffffffffffffffffULL, 0x8000000000000001ULL,
    };
    for (int i = 0; i < 5; i++) {
        if (high_qword(cases[i]) != cases[i]) {
            return 1 + i;
        }
    }
    return 0;
}"#,
    );
}

/// `pmovsxbd xmm0, [rdi]`, stored a quadword at a time, returning zero.
///
/// ```text
///   1000  pmovsxbd xmm0, dword [rdi]
///   1005  movq     qword [rsi], xmm0
///   1009  movhps   qword [rsi + 8], xmm0
///   100d  xor      eax, eax
///   100f  ret
/// ```
///
/// `eax` is the result so that the vector register is not mistaken for one.
const PACKED_SIGN_EXTEND: &[u8] = &[
    0x66, 0x0f, 0x38, 0x21, 0x07, // 1000 pmovsxbd xmm0, dword [rdi]
    0x66, 0x0f, 0xd6, 0x06, // 1005 movq qword [rsi], xmm0
    0x0f, 0x17, 0x46, 0x08, // 1009 movhps qword [rsi + 8], xmm0
    0x31, 0xc0, // 100d xor eax, eax
    0xc3, // 100f ret
];

/// The same with `pmovzxbd`.
const PACKED_ZERO_EXTEND: &[u8] = &[
    0x66, 0x0f, 0x38, 0x31, 0x07, // 1000 pmovzxbd xmm0, dword [rdi]
    0x66, 0x0f, 0xd6, 0x06, // 1005 movq qword [rsi], xmm0
    0x0f, 0x17, 0x46, 0x08, // 1009 movhps qword [rsi + 8], xmm0
    0x31, 0xc0, // 100d xor eax, eax
    0xc3, // 100f ret
];

/// `movd xmm0, edi; pmovsxbd xmm1, xmm0`, stored a quadword at a time.
const PACKED_SIGN_EXTEND_ARGUMENT: &[u8] = &[
    0x66, 0x0f, 0x6e, 0xc7, // 1000 movd xmm0, edi
    0x66, 0x0f, 0x38, 0x21, 0xc8, // 1004 pmovsxbd xmm1, xmm0
    0x66, 0x0f, 0xd6, 0x0e, // 1009 movq qword [rsi], xmm1
    0x0f, 0x17, 0x4e, 0x08, // 100d movhps qword [rsi + 8], xmm1
    0xc3, // 1011 ret
];

/// `movd xmm0, edi; pmovsxwq xmm1, xmm0; pshufd xmm1, xmm1, 0x0e; movq rax, xmm1; ret`
///
/// The argument's high word, sign-extended to the upper quadword, and read
/// back out of it.
const PACKED_SIGN_EXTEND_HIGH_LANE: &[u8] = &[
    0x66, 0x0f, 0x6e, 0xc7, // 1000 movd xmm0, edi
    0x66, 0x0f, 0x38, 0x24, 0xc8, // 1004 pmovsxwq xmm1, xmm0
    0x66, 0x0f, 0x70, 0xc9, 0x0e, // 1009 pshufd xmm1, xmm1, 0x0e
    0x66, 0x48, 0x0f, 0x7e, 0xc8, // 100e movq rax, xmm1
    0xc3, // 1013 ret
];

/// A packed extension renders as the lanes the SDM defines: no opaque
/// operation is spelled and no part of the body is a marked gap.
fn assert_packed_extension_rendered(text: &str) {
    assert!(!text.contains("pmov"), "{text}");
    assert!(!text.contains("r2dec gap"), "{text}");
    assert!(text.contains(" 0 refused"), "{text}");
}

/// Sign and zero extension of each byte of a dword read from memory: all
/// sixteen bytes of the result are what the SDM says, and the bytes chosen
/// set the top bit, so the two extensions disagree.
#[test]
fn a_packed_extension_from_memory_renders_every_lane() {
    for (bytes, name, lanes) in [
        (
            PACKED_SIGN_EXTEND,
            "sign_extend_bytes",
            "0x00000001u, 0xffffff80u, 0x0000007fu, 0xfffffffeu",
        ),
        (
            PACKED_ZERO_EXTEND,
            "zero_extend_bytes",
            "0x00000001u, 0x00000080u, 0x0000007fu, 0x000000feu",
        ),
    ] {
        let text = rendered_on(&declaring(name, "int", &["void *", "void *"]), bytes, name);
        assert_packed_extension_rendered(&text);
        run_rendered(
            name,
            &[&text],
            &format!(
                r#"int main(void) {{
    const uint8_t source[4] = {{0x01, 0x80, 0x7f, 0xfe}};
    const uint32_t want[4] = {{{lanes}}};
    uint32_t got[4];
    memset(got, 0xa5, sizeof got);
    if ({name}((void*)source, (void*)got) != 0) {{
        return 2;
    }}
    return memcmp(got, want, sizeof want) != 0;
}}"#
            ),
        );
    }
}

/// A packed extension of an argument reads the argument: the formals are the
/// thirty-two bits `movd` takes and the destination, not a local nothing
/// assigns, and the upper lane holds the sign of the argument's high word
/// rather than zero.
#[test]
fn a_packed_extension_of_an_argument_takes_the_argument() {
    let text = rendered(PACKED_SIGN_EXTEND_ARGUMENT, "sign_extend_argument");
    assert_packed_extension_rendered(&text);
    // The packed result is left in XMM0, a written float lane no reading call decides (D200).
    assert!(
        text.starts_with("r2sleigh_result_u64 sign_extend_argument(r2sleigh_unproven_u32 "),
        "{text}"
    );
    run_rendered(
        "sign_extend_argument",
        &[&text],
        r#"#include <setjmp.h>
#include <signal.h>
/* The result is unproven, so each return traps once the body ran; the harness resumes after it. */
static sigjmp_buf resumed;
static void returned(int sig) { (void)sig; siglongjmp(resumed, 1); }
#define UNPROVEN(call) do { if (!sigsetjmp(resumed, 1)) { call; } } while (0)
int main(void) {
    /* sigaction keeps the handler: under -std=c11 glibc's signal() resets it after one trap. */
    struct sigaction on = {0};
    on.sa_handler = returned;
    sigaction(SIGILL, &on, 0);
    sigaction(SIGTRAP, &on, 0);
    const uint32_t want[4] = {0x00000001u, 0xffffff80u, 0x0000007fu, 0xfffffffeu};
    static uint32_t got[4];
    memset(got, 0xa5, sizeof got);
    UNPROVEN(sign_extend_argument(0xfe7f8001u, (void*)got));
    return memcmp(got, want, sizeof want) != 0;
}"#,
    );

    let text = rendered_on(
        &declaring("sign_extend_high_lane", "uint64_t", &["uint32_t"]),
        PACKED_SIGN_EXTEND_HIGH_LANE,
        "sign_extend_high_lane",
    );
    assert_packed_extension_rendered(&text);
    assert!(
        text.starts_with("uint64_t sign_extend_high_lane(uint32_t "),
        "{text}"
    );
    run_rendered(
        "sign_extend_high_lane",
        &[&text],
        r#"int main(void) {
    if (sign_extend_high_lane(0x80000000u) != 0xffffffffffff8000ULL) {
        return 1;
    }
    if (sign_extend_high_lane(0x7fff1234u) != 0x7fffULL) {
        return 2;
    }
    if (sign_extend_high_lane(0xfffe0000u) != 0xfffffffffffffffeULL) {
        return 3;
    }
    return 0;
}"#,
    );
}

/// `vpmovzxbd ymm0, [rdi]`: eight bytes zero-extended to a 256-bit result,
/// whose halves are stored a quadword at a time.
///
/// ```text
///   1000  vpmovzxbd    ymm0, qword [rdi]
///   1005  vextracti128 xmm1, ymm0, 1
///   100b  vzeroupper
///   100e  movq         qword [rsi], xmm0
///   1012  movhps       qword [rsi + 8], xmm0
///   1016  movq         qword [rsi + 0x10], xmm1
///   101b  movhps       qword [rsi + 0x18], xmm1
///   101f  xor          eax, eax
///   1021  ret
/// ```
const WIDE_ZERO_EXTEND: &[u8] = &[
    0xc4, 0xe2, 0x7d, 0x31, 0x07, // 1000 vpmovzxbd ymm0, qword [rdi]
    0xc4, 0xe3, 0x7d, 0x39, 0xc1, 0x01, // 1005 vextracti128 xmm1, ymm0, 1
    0xc5, 0xf8, 0x77, // 100b vzeroupper
    0x66, 0x0f, 0xd6, 0x06, // 100e movq qword [rsi], xmm0
    0x0f, 0x17, 0x46, 0x08, // 1012 movhps qword [rsi + 8], xmm0
    0x66, 0x0f, 0xd6, 0x4e, 0x10, // 1016 movq qword [rsi + 0x10], xmm1
    0x0f, 0x17, 0x4e, 0x18, // 101b movhps qword [rsi + 0x18], xmm1
    0x31, 0xc0, // 101f xor eax, eax
    0xc3, // 1021 ret
];

/// The same with `vpmovsxbd`.
const WIDE_SIGN_EXTEND: &[u8] = &[
    0xc4, 0xe2, 0x7d, 0x21, 0x07, // 1000 vpmovsxbd ymm0, qword [rdi]
    0xc4, 0xe3, 0x7d, 0x39, 0xc1, 0x01, // 1005 vextracti128 xmm1, ymm0, 1
    0xc5, 0xf8, 0x77, // 100b vzeroupper
    0x66, 0x0f, 0xd6, 0x06, // 100e movq qword [rsi], xmm0
    0x0f, 0x17, 0x46, 0x08, // 1012 movhps qword [rsi + 8], xmm0
    0x66, 0x0f, 0xd6, 0x4e, 0x10, // 1016 movq qword [rsi + 0x10], xmm1
    0x0f, 0x17, 0x4e, 0x18, // 101b movhps qword [rsi + 0x18], xmm1
    0x31, 0xc0, // 101f xor eax, eax
    0xc3, // 1021 ret
];

/// A 256-bit result is a wide carrier the rendering defines, composed and
/// taken apart only by the helpers it also defines: the rendering compiles
/// with nothing but `<stdint.h>` above it, and computes every lane.
#[test]
fn a_256_bit_packed_extension_compiles_on_its_own() {
    for (bytes, name, widen) in [
        (WIDE_ZERO_EXTEND, "zero_extend_wide", "(uint32_t)source[i]"),
        (
            WIDE_SIGN_EXTEND,
            "sign_extend_wide",
            "(uint32_t)(int32_t)(int8_t)source[i]",
        ),
    ] {
        let text = rendered_on(&declaring(name, "int", &["void *", "void *"]), bytes, name);
        assert_packed_extension_rendered(&text);
        assert!(
            text.starts_with("struct r2sleigh_bits_256 {\n    uint8_t bytes[32];\n};\n"),
            "{text}"
        );
        assert!(
            text.contains("r2sleigh_bits_insert_256_128(r2sleigh_bits_zero_extend_128_256("),
            "{text}"
        );
        run_rendered(
            name,
            &[&text],
            &format!(
                r#"int main(void) {{
    const uint8_t source[8] = {{0x01, 0x80, 0x7f, 0xfe, 0x00, 0xff, 0x81, 0x7e}};
    uint32_t want[8];
    uint32_t got[8];
    for (int i = 0; i < 8; i++) {{
        want[i] = {widen};
    }}
    memset(got, 0xa5, sizeof got);
    if ({name}((void*)source, (void*)got) != 0) {{
        return 2;
    }}
    return memcmp(got, want, sizeof want) != 0;
}}"#
            ),
        );
    }
}

/// `movdqu xmm0, [rdi]; movdqu [rsi], xmm0; xor eax, eax; ret`
const COPY_16: &[u8] = &[
    0xf3, 0x0f, 0x6f, 0x07, // 1000 movdqu xmm0, xmmword [rdi]
    0xf3, 0x0f, 0x7f, 0x06, // 1004 movdqu xmmword [rsi], xmm0
    0x31, 0xc0, // 1008 xor eax, eax
    0xc3, // 100a ret
];

/// `movdqu xmm2, [rdi]; movq [rsi], xmm2; movhps [rsi + 8], xmm2; xor eax, eax; ret`
const COPY_16_IN_HALVES: &[u8] = &[
    0xf3, 0x0f, 0x6f, 0x17, // 1000 movdqu xmm2, xmmword [rdi]
    0x66, 0x0f, 0xd6, 0x16, // 1004 movq qword [rsi], xmm2
    0x0f, 0x17, 0x56, 0x08, // 1008 movhps qword [rsi + 8], xmm2
    0x31, 0xc0, // 100c xor eax, eax
    0xc3, // 100e ret
];

/// `pmovsxbd xmm0, dword [rdi]; movdqu [rsi], xmm0; xor eax, eax; ret`
const SIGN_EXTEND_STORED_WHOLE: &[u8] = &[
    0x66, 0x0f, 0x38, 0x21, 0x07, // 1000 pmovsxbd xmm0, dword [rdi]
    0xf3, 0x0f, 0x7f, 0x06, // 1005 movdqu xmmword [rsi], xmm0
    0x31, 0xc0, // 1009 xor eax, eax
    0xc3, // 100b ret
];

/// `vmovdqu ymm0, [rdi]; vmovdqu [rsi], ymm0; xor eax, eax; vzeroupper; ret`
const COPY_32: &[u8] = &[
    0xc5, 0xfe, 0x6f, 0x07, // 1000 vmovdqu ymm0, ymmword [rdi]
    0xc5, 0xfe, 0x7f, 0x06, // 1004 vmovdqu ymmword [rsi], ymm0
    0x31, 0xc0, // 1008 xor eax, eax
    0xc5, 0xf8, 0x77, // 100a vzeroupper
    0xc3, // 100d ret
];

/// A load or store wider than eight bytes is typed as the storage it is --
/// a 128-bit integer, or the carrier a wider value is -- so the rendering is
/// C: it compiles, every byte it moves arrives, and none past them.
///
/// Such an access was typed `byte[N]` upstream, and `byte[16]` is not a C
/// type, so `*(byte[16]*)p` did not compile.
#[test]
fn an_access_wider_than_eight_bytes_moves_every_byte() {
    for (bytes, name, width) in [
        (COPY_16, "copy_16", 16),
        (COPY_16_IN_HALVES, "copy_16_in_halves", 16),
        (COPY_32, "copy_32", 32),
    ] {
        let machine = declaring(name, "int", &["void *", "void *"]);
        let text = rendered_on(&machine, bytes, name);
        assert!(!text.contains("byte["), "{text}");
        run_rendered(
            name,
            &[&text],
            &format!(
                r#"int main(void) {{
    _Alignas(32) uint8_t source[48];
    _Alignas(32) uint8_t got[48];
    for (int i = 0; i < 48; i++) {{
        source[i] = (uint8_t)(0x80 + 7 * i);
    }}
    memset(got, 0xa5, sizeof got);
    if ({name}((void*)source, (void*)got) != 0) {{
        return 2;
    }}
    if (memcmp(got, source, {width}) != 0) {{
        return 3;
    }}
    for (int i = {width}; i < 48; i++) {{
        if (got[i] != 0xa5) {{
        return 4;
        }}
    }}
    return 0;
}}"#
            ),
        );
    }

    let text = rendered_on(
        &declaring("sign_extend_stored_whole", "int", &["void *", "void *"]),
        SIGN_EXTEND_STORED_WHOLE,
        "sign_extend_stored_whole",
    );
    assert_packed_extension_rendered(&text);
    assert!(!text.contains("byte["), "{text}");
    run_rendered(
        "sign_extend_stored_whole",
        &[&text],
        r#"int main(void) {
    const uint8_t source[4] = {0x01, 0x80, 0x7f, 0xfe};
    const uint32_t want[4] = {0x00000001u, 0xffffff80u, 0x0000007fu, 0xfffffffeu};
    _Alignas(16) uint32_t got[8];
    memset(got, 0xa5, sizeof got);
    if (sign_extend_stored_whole((void*)source, (void*)got) != 0) {
        return 2;
    }
    if (memcmp(got, want, sizeof want) != 0) {
        return 3;
    }
    return got[4] != 0xa5a5a5a5u;
}"#,
    );
}

/// `movq xmm0, rdi; movq xmm1, rsi; pshufb xmm0, xmm1; movq rax, xmm0; ret`
///
/// `pshufb` is an operation the specification declares and gives no p-code,
/// and the lift does not model it.
const UNMODELLED_SHUFFLE: &[u8] = &[
    0x66, 0x48, 0x0f, 0x6e, 0xc7, // 1000 movq xmm0, rdi
    0x66, 0x48, 0x0f, 0x6e, 0xce, // 1005 movq xmm1, rsi
    0x66, 0x0f, 0x38, 0x00, 0xc1, // 100a pshufb xmm0, xmm1
    0x66, 0x48, 0x0f, 0x7e, 0xc0, // 100f movq rax, xmm0
    0xc3, // 1014 ret
];

/// A value no model gives a meaning is a gap that names the specification's operation and where
/// it stands: the third operation of the block at 0x1000 in the SSA form `pdim` prints, after the
/// two `movq` zero extensions. The value it would produce is a residual.
#[test]
fn an_unmodelled_user_operation_is_a_gap_by_name() {
    let machine = declaring("shuffle", "uint64_t", &["uint64_t", "uint64_t"]);
    let target = machine.target();
    let program = Fixture {
        bytes: UNMODELLED_SHUFFLE.to_vec(),
        name: "shuffle",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let text = response.output.text().to_string();
    assert!(response.output.function().is_some(), "{text}");
    assert!(
        text.contains("r2dec gap: UserOperation(pshufb) at 0x1000:2 "),
        "{text}"
    );
    assert!(
        text.contains("return (uint64_t)r2sleigh_residual_u128("),
        "{text}"
    );
}

/// The byte widening a vectorised count does between its compare and its
/// accumulate (`mem_scan2` at clang -O2), and a word reversal:
///
/// ```text
///   widen:   movd xmm0, edi; punpcklbw xmm0, xmm0; pshuflw xmm0, xmm0, 0x50
///            pshufd xmm0, xmm0, 0x50; movq rax, xmm0; ret
///   reverse: movq xmm0, rdi; pshuflw xmm0, xmm0, 0x1b; movq rax, xmm0; ret
/// ```
const WIDENED_BYTE: &[u8] = &[
    0x66, 0x0f, 0x6e, 0xc7, // movd xmm0, edi
    0x66, 0x0f, 0x60, 0xc0, // punpcklbw xmm0, xmm0
    0xf2, 0x0f, 0x70, 0xc0, 0x50, // pshuflw xmm0, xmm0, 0x50
    0x66, 0x0f, 0x70, 0xc0, 0x50, // pshufd xmm0, xmm0, 0x50
    0x66, 0x48, 0x0f, 0x7e, 0xc0, // movq rax, xmm0
    0xc3, // ret
];
const REVERSED_WORDS: &[u8] = &[
    0x66, 0x48, 0x0f, 0x6e, 0xc7, // movq xmm0, rdi
    0xf2, 0x0f, 0x70, 0xc0, 0x1b, // pshuflw xmm0, xmm0, 0x1b
    0x66, 0x48, 0x0f, 0x7e, 0xc0, // movq rax, xmm0
    0xc3, // ret
];

/// `pshuflw` is a user operation the specification declares without p-code,
/// and the lift gives it the SDM's meaning, so a function using it renders,
/// and the C computes what the machine does: the low byte repeated eight
/// times, and the four words in reverse order.
#[test]
fn a_word_shuffle_renders_what_the_machine_computes() {
    let declared = |name| declaring(name, "uint64_t", &["uint64_t"]);
    let widen = rendered_on(&declared("widen"), WIDENED_BYTE, "widen");
    let reverse = rendered_on(&declared("reverse"), REVERSED_WORDS, "reverse");
    run_rendered(
        "word_shuffle",
        &[&widen, &reverse],
        r#"int main(void) {
    const uint64_t cases[] = {0, 1, 0xff, 0x1234, 0x80c3, 0x0123456789abcdefull, ~0ull};
    for (int i = 0; i < 7; i++) {
        uint64_t x = cases[i];
        if (widen(x) != (x & 0xff) * 0x0101010101010101ull) {
            return 1 + i;
        }
        uint64_t reversed = (x >> 48) | ((x >> 16) & 0xffff0000ull)
            | ((x << 16) & 0xffff00000000ull) | (x << 48);
        if (reverse(x) != reversed) {
            return 10 + i;
        }
    }
    return 0;
}"#,
    );
}

/// `tzcnt rax, rdi; ret`, and `mov rax, rsi; bsf rax, rdi; ret`.
///
/// Both are p-code loops in the specification. TZCNT counts the width at
/// zero; BSF writes nothing the machine defines at zero, and the destination
/// keeps what the `mov` put there.
const TRAILING_ZEROS: &[u8] = &[
    0xf3, 0x48, 0x0f, 0xbc, 0xc7, // tzcnt rax, rdi
    0xc3, // ret
];
const LOWEST_SET_BIT: &[u8] = &[
    0x48, 0x89, 0xf0, // mov rax, rsi
    0x48, 0x0f, 0xbc, 0xc7, // bsf rax, rdi
    0xc3, // ret
];

/// A bit scan is lifted as the count it computes, not as a loop the renderer
/// cannot follow, so functions using `tzcnt` and `bsf` render, and compute
/// what the machine does at every source, zero included.
#[test]
fn a_bit_scan_renders_as_the_count_it_computes() {
    let trailing = rendered(TRAILING_ZEROS, "trailing");
    let lowest = rendered(LOWEST_SET_BIT, "lowest");
    run_rendered(
        "bit_scan",
        &[&trailing, &lowest],
        r#"int main(void) {
    const uint64_t cases[] = {0, 1, 2, 0x80, 0x100, 0x8000000000000000ull, 0x0123456789abcde0ull, ~0ull};
    for (int i = 0; i < 8; i++) {
    uint64_t x = cases[i];
    uint64_t count = x ? (uint64_t)__builtin_ctzll(x) : 64;
    if (trailing(x) != count) {
        return 1 + i;
    }
    if (lowest(x, 0x5a5a5a5a5a5a5a5aull) != (x ? count : 0x5a5a5a5a5a5a5a5aull)) {
        return 10 + i;
    }
    }
    return 0;
}"#,
    );
}

/// `vpxor` of two 256-bit loads, whose high half is read back:
///
/// ```text
///   1000  vmovdqu      ymm0, ymmword [rdi]
///   1004  vmovdqu      ymm1, ymmword [rsi]
///   1008  vpxor        ymm0, ymm0, ymm1
///   100c  vextracti128 xmm1, ymm0, 1
///   1012  vzeroupper
///   1015  movq         rax, xmm1
///   101a  ret
/// ```
///
/// The exclusive or is a 256-bit `INT_XOR`, an operator on a value no C
/// integer holds.
const WIDE_EXCLUSIVE_OR: &[u8] = &[
    0xc5, 0xfe, 0x6f, 0x07, // 1000 vmovdqu ymm0, ymmword [rdi]
    0xc5, 0xfe, 0x6f, 0x0e, // 1004 vmovdqu ymm1, ymmword [rsi]
    0xc5, 0xfd, 0xef, 0xc1, // 1008 vpxor ymm0, ymm0, ymm1
    0xc4, 0xe3, 0x7d, 0x39, 0xc1, 0x01, // 100c vextracti128 xmm1, ymm0, 1
    0xc5, 0xf8, 0x77, // 1012 vzeroupper
    0x66, 0x48, 0x0f, 0x7e, 0xc8, // 1015 movq rax, xmm1
    0xc3, // 101a ret
];

/// An operator on a carrier wider than any C integer has no C spelling: the
/// carrier is a struct, and a struct has no `^`. The exclusive or is a gap,
/// rather than `struct r2sleigh_bits_256 x = a ^ b;`, which no C compiler
/// accepts; the loads around it are byte copies, and the unit compiles.
#[test]
fn an_operator_on_a_wide_carrier_is_a_gap() {
    let machine = declaring("wide_xor", "uint64_t", &["void *", "void *"]);
    let target = machine.target();
    let program = Fixture {
        bytes: WIDE_EXCLUSIVE_OR.to_vec(),
        name: "wide_xor",
    };
    let rendered = Rendered::of(&decompile(&target, &program, BASE).expect("decompile"));
    assert!(
        rendered.contains("r2dec gap: TermNotSpelled at 0x1000:20 "),
        "{rendered}"
    );
    assert!(
        rendered.contains("= r2sleigh_bits_load_256((void*)(uint64_t)arg1);"),
        "{rendered}"
    );
    run_rendered(
        "wide_xor",
        &[&rendered],
        "int main(void) {\n    return 0;\n}",
    );
}

/// Two values held across a call to an import nothing declares, then stored:
///
/// ```text
///   1000  movsd xmm8, [rip + 0x27]    ; 0x1030
///   1009  mov   rsi, [rip + 0x28]     ; 0x1038
///   1010  call  0x1026                ; the import's stub
///   1015  movsd [rip + 0x22], xmm8    ; 0x1040
///   101e  mov   [rip + 0x23], rsi     ; 0x1048
///   1025  ret
///   1026  jmp   [rip + 0x24]          ; the stub, through its slot at 0x1050
/// ```
const HELD_ACROSS_A_CALL: &[u8] = &[
    0xf2, 0x44, 0x0f, 0x10, 0x05, 0x27, 0x00, 0x00, 0x00, // 1000 movsd xmm8, [rip + 0x27]
    0x48, 0x8b, 0x35, 0x28, 0x00, 0x00, 0x00, // 1009 mov rsi, [rip + 0x28]
    0xe8, 0x11, 0x00, 0x00, 0x00, // 1010 call 0x1026
    0xf2, 0x44, 0x0f, 0x11, 0x05, 0x22, 0x00, 0x00, 0x00, // 1015 movsd [rip + 0x22], xmm8
    0x48, 0x89, 0x35, 0x23, 0x00, 0x00, 0x00, // 101e mov [rip + 0x23], rsi
    0xc3, // 1025 ret
    0xff, 0x25, 0x24, 0x00, 0x00, 0x00, // 1026 jmp [rip + 0x24]
    0xcc, 0xcc, 0xcc, 0xcc, // 102c padding
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x3f, // 1030 1.5
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // 1038 a word
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1040 where xmm8 goes
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1048 where rsi goes
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1050 the stub's slot
];

/// Bytes at `BASE` that call an import whose stub is at `stub`.
struct ImportCaller {
    bytes: &'static [u8],
    stub: u64,
}

impl r2engine::body::Bytes for ImportCaller {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let offset = usize::try_from(vaddr.checked_sub(BASE)?).ok()?;
        let slice = self.bytes.get(offset..)?;
        (!slice.is_empty()).then(|| slice[..slice.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        code_region(self.bytes.len(), vaddr)
    }
}

impl r2engine::body::Program for ImportCaller {
    fn is_entry(&self, vaddr: u64) -> bool {
        vaddr == BASE || vaddr == self.stub
    }
}

impl AloneProgram for ImportCaller {
    fn holds_static_data(&self, _vaddr: u64) -> bool {
        false
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.import_at(vaddr)
            .or_else(|| (vaddr == BASE).then(|| r2abi::SymbolName::new("caller")))
    }

    /// No prototype table declares this name, so nothing says what it touches.
    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == self.stub).then(|| r2abi::SymbolName::new("undeclared_import"))
    }
}

impl Program for ImportCaller {}

/// The operation defining what one instruction stores, through the copies and lane reads between.
fn stored_value_origin(artifact: &r2ssa::SsaArtifact, instruction: u64) -> SSAOp<r2ssa::ValueId> {
    let graph = artifact.graph();
    let mut value = graph
        .insts_for_instruction(instruction)
        .find_map(|inst| match &graph.inst(inst)?.payload {
            InstPayload::Op(SSAOp::Store { val, .. }) => Some(*val),
            _ => None,
        })
        .expect("the instruction stores");
    let mut last = None;
    loop {
        // A value read from bytes the program never writes is the literal they hold: its copy, or the literal, is the origin.
        if graph.value(value).is_some_and(|value| value.var.is_const()) {
            return last.unwrap_or(SSAOp::Copy {
                dst: value,
                src: value,
            });
        }
        let inst = graph
            .def_inst(value)
            .and_then(|inst| graph.inst(inst))
            .expect("the stored value has a definition");
        match &inst.payload {
            InstPayload::Op(op @ (SSAOp::Copy { src, .. } | SSAOp::Subpiece { src, .. })) => {
                last = Some(op.clone());
                value = *src;
            }
            InstPayload::Op(op) => return op.clone(),
            InstPayload::Phi { .. } => panic!("a straight line has no merge"),
        }
    }
}

/// A call clobbers what its convention does not preserve: `xmm8` and `rsi` under System V, neither under Microsoft x64.
#[test]
fn what_a_call_clobbers_is_what_its_convention_says() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = ImportCaller {
        bytes: HELD_ACROSS_A_CALL,
        stub: 0x1026,
    };
    for (convention, clobbered) in [("amd64", true), ("ms", false)] {
        let prepared = r2engine::native::prepared(&machine.under(convention), &program, BASE)
            .expect("prepared");
        for store in [0x1015, 0x101e] {
            let origin = stored_value_origin(prepared.artifact(), store);
            assert_eq!(
                matches!(origin, SSAOp::CallDefine { .. }),
                clobbered,
                "{convention}: the store at {store:#x} reads what {origin:?} defined"
            );
        }
    }
}

/// Two AArch64 values held across a call to an import nothing declares, then stored:
///
/// ```text
///   1000  ldr  d8, 0x1030       ; callee-saved: its low 64 bits survive
///   1004  ldr  d16, 0x1038      ; caller-saved
///   1008  bl   0x1020           ; the import's stub
///   100c  adr  x9, 0x1040
///   1010  str  d8, [x9]
///   1014  str  d16, [x9, 8]
///   1018  ret
///   1020  ldr  x16, 0x1050 ; br x16   ; the stub, through its slot
/// ```
const AARCH64_HELD_ACROSS_A_CALL: &[u8] = &[
    0x88, 0x01, 0x00, 0x5c, // 1000 ldr d8, 0x1030
    0xb0, 0x01, 0x00, 0x5c, // 1004 ldr d16, 0x1038
    0x06, 0x00, 0x00, 0x94, // 1008 bl 0x1020
    0xa9, 0x01, 0x00, 0x10, // 100c adr x9, 0x1040
    0x28, 0x01, 0x00, 0xfd, // 1010 str d8, [x9]
    0x30, 0x05, 0x00, 0xfd, // 1014 str d16, [x9, 8]
    0xc0, 0x03, 0x5f, 0xd6, // 1018 ret
    0x1f, 0x20, 0x03, 0xd5, // 101c nop
    0x90, 0x01, 0x00, 0x58, // 1020 ldr x16, 0x1050
    0x00, 0x02, 0x1f, 0xd6, // 1024 br x16
    0x1f, 0x20, 0x03, 0xd5, // 1028 nop
    0x1f, 0x20, 0x03, 0xd5, // 102c nop
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x3f, // 1030 1.5
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x40, // 1038 2.5
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1040 where d8 goes
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1048 where d16 goes
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1050 the stub's slot
];

/// AAPCS64 keeps `d8` across a call and not `d16`.
#[test]
fn a_call_keeps_the_low_half_of_a_callee_saved_vector_register() {
    let machine = Machine::new("aarch64", "aarch64", 64);
    let program = ImportCaller {
        bytes: AARCH64_HELD_ACROSS_A_CALL,
        stub: 0x1020,
    };
    let prepared = r2engine::native::prepared(&machine.target(), &program, BASE).expect("prepared");
    for (store, clobbered) in [(0x1010, false), (0x1014, true)] {
        let origin = stored_value_origin(prepared.artifact(), store);
        assert_eq!(
            matches!(origin, SSAOp::CallDefine { .. }),
            clobbered,
            "the store at {store:#x} reads what {origin:?} defined"
        );
    }
}

/// An AArch64 argument held across a call to an import nothing declares, of
/// which only the low byte is read afterwards:
///
/// ```text
///   1000  stp  x29, x30, [sp, #-32]!
///   1004  str  x21, [sp, #16]
///   1008  mov  x21, x2           ; the whole register, held across the call
///   100c  add  x0, x0, x1
///   1010  mov  w1, #2
///   1014  bl   0x1028            ; the import's stub
///   1018  and  w0, w21, #0xff    ; the only byte of it anything reads
///   101c  ldr  x21, [sp, #16]
///   1020  ldp  x29, x30, [sp], #32
///   1024  ret
///   1028  ldr  x16, 0x1030 ; br x16   ; the stub, through its slot
/// ```
const AARCH64_NARROWED_ARGUMENT_BESIDE_A_CALL: &[u8] = &[
    0xfd, 0x7b, 0xbe, 0xa9, // 1000 stp x29, x30, [sp, #-32]!
    0xf5, 0x0b, 0x00, 0xf9, // 1004 str x21, [sp, #16]
    0xf5, 0x03, 0x02, 0xaa, // 1008 mov x21, x2
    0x00, 0x00, 0x01, 0x8b, // 100c add x0, x0, x1
    0x41, 0x00, 0x80, 0x52, // 1010 mov w1, #2
    0x05, 0x00, 0x00, 0x94, // 1014 bl 0x1028
    0xa0, 0x1e, 0x00, 0x12, // 1018 and w0, w21, #0xff
    0xf5, 0x0b, 0x40, 0xf9, // 101c ldr x21, [sp, #16]
    0xfd, 0x7b, 0xc2, 0xa8, // 1020 ldp x29, x30, [sp], #32
    0xc0, 0x03, 0x5f, 0xd6, // 1024 ret
    0x50, 0x00, 0x00, 0x58, // 1028 ldr x16, 0x1030
    0x00, 0x02, 0x1f, 0xd6, // 102c br x16
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1030 the stub's slot
];

/// A call nothing declares takes its arity from the argument registers the
/// body wrote before it. `x2` it never wrote: the interface declares only its
/// low byte, and the register is rebuilt from that lane for the whole read at
/// 0x1008, but the rebuild restates what the caller passed, so it is no write.
/// It is this function's own parameter, though, which the call may be handed
/// unchanged: the count stops at `x0`, `x1` unproven, and the call is a
/// residual rather than `undeclared_import(X0_0 + X1_0, 2)` (decided 2026-10-07).
#[test]
fn a_register_rebuilt_from_a_narrowed_formal_is_not_a_call_argument() {
    let machine = Machine::new("aarch64", "aarch64", 64);
    let program = ImportCaller {
        bytes: AARCH64_NARROWED_ARGUMENT_BESIDE_A_CALL,
        stub: 0x1028,
    };
    let prepared = r2engine::native::prepared(&machine.target(), &program, BASE).expect("prepared");
    let artifact: &r2ssa::SsaArtifact = prepared.artifact();
    let graph = artifact.graph();
    // The case this is about: the value of `x2` reaching the call has a
    // defining instruction, the rebuild, and none of the body's.
    let rebuilt = graph
        .values
        .iter()
        .filter(|value| {
            value.canonical_storage.is_some_and(|storage| {
                storage.space == r2ssa::CanonicalStorageSpace::Register && storage.size == 8
            }) && graph.def_inst(value.id).is_some()
                && !graph.written_by_body(value.id)
        })
        .map(|value| value.var.display_name())
        .collect::<Vec<_>>();
    assert_eq!(rebuilt.len(), 1, "one register rebuilt: {rebuilt:?}");
    let calls = &artifact.facts().boundaries.calls;
    assert_eq!(calls.len(), 1, "{calls:#?}");
    let call = calls.values().next().expect("the one call");
    let slots = call
        .arguments
        .iter()
        .map(|argument| match argument.slot {
            r2ssa::CallBoundarySlot::Register { index, .. } => index,
            ref other => panic!("an argument outside the registers: {other:?}"),
        })
        .collect::<Vec<_>>();
    assert_eq!(slots, [0, 1], "{call:#?}");
    assert!(!call.arguments_complete, "{call:#?}");
    assert!(call.results_complete, "{call:#?}");

    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(
        !text.contains("undeclared_import(X0_0 + X1_0, 2);"),
        "{text}"
    );
}

/// Every register a default prototype names is one register of its
/// machine, and the call effect states it: none is dropped on the way.
#[test]
fn every_register_a_default_prototype_names_is_one_of_its_machine() {
    for (sleigh, family, bits) in [
        ("x86-64", "x86-64", 64),
        ("x86", "x86", 32),
        ("aarch64", "aarch64", 64),
        ("arm", "arm", 32),
    ] {
        let machine = Machine::new(sleigh, family, bits);
        let prototype = machine
            .compiler()
            .default_prototype()
            .expect("a default prototype");
        let named = prototype
            .input
            .iter()
            .chain(&prototype.output)
            .map(|entry| &entry.at)
            .chain(&prototype.killed_by_call)
            .chain(&prototype.unaffected)
            .filter_map(|storage| match storage {
                SpecStorage::Register(name) => Some(name.as_str()),
                SpecStorage::Address { .. } => None,
            })
            .collect::<Vec<_>>();
        assert!(!named.is_empty(), "{sleigh}");
        let effect = &*machine.conventions[machine.default].convention;
        assert_eq!(effect.effect_refused(), None, "{sleigh}");
        for register in named {
            let placed = machine
                .embedded
                .arch
                .registers
                .iter()
                .filter(|candidate| candidate.name.eq_ignore_ascii_case(register))
                .map(|candidate| CanonicalStorageId {
                    space: CanonicalStorageSpace::Register,
                    offset: candidate.offset,
                    size: candidate.size,
                })
                .collect::<Vec<_>>();
            assert_eq!(placed.len(), 1, "{sleigh}: {register}");
            assert!(
                effect.clobbered().is_some_and(|it| it.contains(&placed[0]))
                    || effect.preserved_registers().contains(&placed[0]),
                "{sleigh}: {register} is in neither list"
            );
        }
    }
}

/// A block copy of `rdx` quadwords.
const REPEATED_MOVE: &[u8] = &[
    0x48, 0x89, 0xd1, // 0x1000 mov rcx, rdx
    0xf3, 0x48, 0xa5, // 0x1003 rep movsq
    0xc3, // 0x1006 ret
];

/// The specification's clear direction flag settles which way the copy walks.
#[test]
fn a_repeated_move_walks_the_way_the_specification_says() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: REPEATED_MOVE.to_vec(),
        name: "copy",
    };
    let rendered = Rendered::of(&decompile(&target, &program, BASE).expect("decompile"));
    assert!(
        rendered.contains("uint64_t to = (uint64_t)arg0;"),
        "{rendered}"
    );
    assert!(
        rendered.contains("uint64_t from = (uint64_t)arg1;"),
        "{rendered}"
    );
    assert!(
        rendered.contains("while (transferred != count)"),
        "{rendered}"
    );
    run_rendered(
        "copy",
        &[&rendered],
        r#"#include <setjmp.h>
#include <signal.h>
/* The result is unproven, so each return traps once the body ran; the harness resumes after it. */
static sigjmp_buf resumed;
static void returned(int sig) { (void)sig; siglongjmp(resumed, 1); }
#define UNPROVEN(call) do { if (!sigsetjmp(resumed, 1)) { call; } } while (0)
int main(void) {
    /* sigaction keeps the handler: under -std=c11 glibc's signal() resets it after one trap. */
    struct sigaction on = {0};
    on.sa_handler = returned;
    sigaction(SIGILL, &on, 0);
    sigaction(SIGTRAP, &on, 0);
    uint64_t words[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    UNPROVEN(copy((uint64_t)(uintptr_t)&words[0], (uint64_t)(uintptr_t)&words[4], 3));
    /* Ascending one element at a time, as the machine walks. */
    UNPROVEN(copy((uint64_t)(uintptr_t)&words[5], (uint64_t)(uintptr_t)&words[4], 3));
    const uint64_t want[8] = {5, 6, 7, 4, 5, 5, 5, 5};
    return memcmp(words, want, sizeof want) != 0;
}"#,
    );
}

/// A block copy after a call to an import nothing declares, from callee-saved registers:
///
/// ```text
///   1000  call 0x1012             ; the import's stub
///   1005  mov  rdi, rbx
///   1008  mov  rsi, rbp
///   100b  mov  rcx, r12
///   100e  rep  movsq
///   1011  ret
///   1012  jmp  [rip + 8]          ; the stub, through its slot at 0x1020
/// ```
const MOVE_AFTER_A_CALL: &[u8] = &[
    0xe8, 0x0d, 0x00, 0x00, 0x00, // 1000 call 0x1012
    0x48, 0x89, 0xdf, // 1005 mov rdi, rbx
    0x48, 0x89, 0xee, // 1008 mov rsi, rbp
    0x4c, 0x89, 0xe1, // 100b mov rcx, r12
    0xf3, 0x48, 0xa5, // 100e rep movsq
    0xc3, // 1011 ret
    0xff, 0x25, 0x08, 0x00, 0x00, 0x00, // 1012 jmp [rip + 8]
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1018 padding
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1020 the stub's slot
];

/// The entry's clear direction flag survives a call because every x86 convention preserves it, so
/// the copy walks forward.
#[test]
fn a_clear_direction_flag_survives_a_call() {
    use r2dec::prelude::ResidualCause;
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = ImportCaller {
        bytes: MOVE_AFTER_A_CALL,
        stub: 0x1012,
    };
    for convention in ["amd64", "ms"] {
        let response = decompile(&machine.under(convention), &program, BASE).expect("decompile");
        let text = response.output.text();
        assert!(response.output.function().is_some(), "{convention}\n{text}");
        // The import states no result, so the return is a residual. The move's operands are
        // registers the function entered holding, which C cannot spell: a residual each.
        assert!(marks_an_unproven_return(text), "{convention}\n{text}");
        let r2engine::EngineRendering::Function(rendered) = &response.output else {
            panic!("{convention}\n{text}");
        };
        let causes = rendered
            .emission()
            .residuals()
            .iter()
            .map(|site| site.cause)
            .collect::<Vec<_>>();
        // No declaration states the import's arguments, so its call is a gap, never `f()` (P7).
        assert_eq!(causes.len(), 5, "{convention}\n{text}");
        assert_eq!(causes[0], ResidualCause::Gap, "{convention}\n{text}");
        assert_eq!(
            causes[1..4],
            [ResidualCause::HeldFromEntry; 3],
            "{convention}\n{text}"
        );
        // The interface proves no result, so the return's residual says so, not that it is a gap.
        assert_eq!(
            causes[4],
            ResidualCause::UnprovenReturn,
            "{convention}\n{text}"
        );
        for held in ["to", "from", "count"] {
            assert!(
                text.contains(&format!(
                    "uint64_t {held} = (uint64_t)r2sleigh_residual_u64("
                )),
                "{convention}\n{text}"
            );
        }
        // Ascending, which is what a clear flag means.
        assert!(
            text.contains("(to + (uint64_t)transferred * (uint64_t)8U)"),
            "{convention}\n{text}"
        );
        assert!(
            text.contains("transferred = transferred + 1U;"),
            "{convention}\n{text}"
        );
        assert!(
            text.contains("while (transferred != count)"),
            "{convention}\n{text}"
        );
    }
}

/// How many instructions read the one value nothing can render.
const STORES_OF_AN_UNRENDERABLE_VALUE: u32 = 2_000;

/// `xor ecx, ecx; crc32 ecx, edi`, a `mov [rsi + 4*i], ecx` per `i`, `xor eax, eax; ret`: no model
/// gives `crc32` a value, so its readers fan out from one marked gap.
fn stores_of_an_unrenderable_value() -> Vec<u8> {
    let mut bytes = vec![0x31, 0xc9, 0xf2, 0x0f, 0x38, 0xf1, 0xcf];
    for store in 0..STORES_OF_AN_UNRENDERABLE_VALUE {
        bytes.extend_from_slice(&[0x89, 0x8e]);
        bytes.extend_from_slice(&(4 * store).to_le_bytes());
    }
    bytes.extend_from_slice(&[0x31, 0xc0, 0xc3]);
    bytes
}

/// One gap answers for every cell its closure claims, on a small stack.
///
/// The gap here claims tens of thousands of cells. They used to hang off the
/// one gap statement one wrapper per cell, so every recursive pass over the
/// rendered tree recursed once per cell, and this aborted the process with a
/// stack overflow long before it finished; `fcn.1000414cc` in macOS `ssh`
/// did the same at the default eight megabytes. An occurrence now carries
/// its cells as one set, so the depth of the tree does not grow with them.
#[test]
fn one_gap_answers_for_thousands_of_cells_on_a_small_stack() {
    let rendering = std::thread::Builder::new()
        .name("half-megabyte stack".to_owned())
        .stack_size(512 << 10)
        .spawn(|| {
            let machine = Machine::new("x86-64", "x86-64", 64);
            let program = Fixture {
                bytes: stores_of_an_unrenderable_value(),
                name: "stores",
            };
            let response = decompile(&machine.target(), &program, BASE).expect("decompile");
            (
                response.output.function().is_some(),
                response.output.text().to_string(),
                response.effect_obligations(),
            )
        })
        .expect("spawn the rendering thread")
        .join()
        .expect("the rendering finishes on half a megabyte of stack");
    let (rendered, text, effects) = rendering;
    // Rendered, with every effect accounted for and none refused.
    assert!(rendered, "{text}");

    // One marker, and every store is accounted to it: covered by the gap, or written reading the
    // value the gap did not compute as a residual.
    assert_eq!(text.matches("r2dec gap:").count(), 1, "{text}");
    let covered = text
        .split("covering ")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .and_then(|count| count.parse::<u32>().ok())
        .expect("the marker says how many operations it covers");
    let residual_stores = text
        .lines()
        .filter(|line| line.contains("r2sleigh_store_u32(") && line.contains("r2sleigh_residual_"))
        .count();
    let accounted = covered + u32::try_from(residual_stores).expect("a count");
    assert!(accounted > STORES_OF_AN_UNRENDERABLE_VALUE, "{text}");

    // The proof line states what the ledger gapped, and that is every store.
    assert_eq!(effects.unaccounted, 0, "{effects:?}");
    assert!(
        effects.gapped >= STORES_OF_AN_UNRENDERABLE_VALUE as usize,
        "{effects:?}"
    );
    assert!(
        text.contains(&format!(", {} residual;", effects.gapped)),
        "{text}"
    );
}

/// gcc -O0 `long mul_div(long a, long b) { return b ? a * 7 / b + a % b : 0; }`,
/// both parameters spilled to their homes and read back for each division:
///
/// ```text
///   1000  endbr64
///   1004  push rbp ; mov rbp, rsp
///   1008  mov [rbp-8], rdi ; mov [rbp-0x10], rsi
///   1010  cmp qword [rbp-0x10], 0 ; jne 0x101e
///   1017  mov eax, 0 ; jmp 0x1045
///   101e  mov rdx, [rbp-8] ; mov rax, rdx ; shl rax, 3 ; sub rax, rdx
///   102c  cqo ; idiv qword [rbp-0x10] ; mov rcx, rax
///   1035  mov rax, [rbp-8] ; cqo ; idiv qword [rbp-0x10]
///   103f  mov rax, rdx ; add rax, rcx
///   1045  pop rbp ; ret
/// ```
const MUL_DIV_O0: &[u8] = &[
    0xf3, 0x0f, 0x1e, 0xfa, // 1000 endbr64
    0x55, // 1004 push rbp
    0x48, 0x89, 0xe5, // 1005 mov rbp, rsp
    0x48, 0x89, 0x7d, 0xf8, // 1008 mov [rbp-8], rdi
    0x48, 0x89, 0x75, 0xf0, // 100c mov [rbp-0x10], rsi
    0x48, 0x83, 0x7d, 0xf0, 0x00, // 1010 cmp qword [rbp-0x10], 0
    0x75, 0x07, // 1015 jne 0x101e
    0xb8, 0x00, 0x00, 0x00, 0x00, // 1017 mov eax, 0
    0xeb, 0x27, // 101c jmp 0x1045
    0x48, 0x8b, 0x55, 0xf8, // 101e mov rdx, [rbp-8]
    0x48, 0x89, 0xd0, // 1022 mov rax, rdx
    0x48, 0xc1, 0xe0, 0x03, // 1025 shl rax, 3
    0x48, 0x29, 0xd0, // 1029 sub rax, rdx
    0x48, 0x99, // 102c cqo
    0x48, 0xf7, 0x7d, 0xf0, // 102e idiv qword [rbp-0x10]
    0x48, 0x89, 0xc1, // 1032 mov rcx, rax
    0x48, 0x8b, 0x45, 0xf8, // 1035 mov rax, [rbp-8]
    0x48, 0x99, // 1039 cqo
    0x48, 0xf7, 0x7d, 0xf0, // 103b idiv qword [rbp-0x10]
    0x48, 0x89, 0xd0, // 103f mov rax, rdx
    0x48, 0x01, 0xc8, // 1042 add rax, rcx
    0x5d, // 1045 pop rbp
    0xc3, // 1046 ret
];

/// `cqo` writes the sign word of a reload of `a` into RDX: the high half of
/// its sign extension, the same width as `a`'s home and computed from what
/// the home holds, but not what it holds. Certifying it as a reload of the
/// home made it a member of the parameter's binding, and the rendering then
/// assigned the sign word to `a` before the division read `a` again.
///
/// The value view says what a reload's copies are: only a value with the
/// reload's bits at its width is the slot's, so no lane at a non-zero offset
/// -- a sign word -- is ever certified as a home's contents, and the
/// rendering writes neither parameter.
#[test]
fn the_sign_word_a_division_extends_into_is_not_the_parameter_it_extends() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = Fixture {
        bytes: MUL_DIV_O0.to_vec(),
        name: "mul_div",
    };
    let prepared = r2engine::native::prepared(&machine.target(), &program, BASE).expect("prepared");
    let artifact: &r2ssa::SsaArtifact = prepared.artifact();
    let graph = artifact.graph();
    let is_high_lane = |value: r2ssa::ValueId| {
        graph
            .def_inst(value)
            .and_then(|inst| graph.inst(inst))
            .is_some_and(|inst| {
                matches!(
                    inst.payload,
                    InstPayload::Op(SSAOp::Subpiece { offset, .. }) if offset > 0
                )
            })
    };
    let high_lanes = graph
        .values
        .iter()
        .filter(|value| value.var.size == 8 && is_high_lane(value.id))
        .map(|value| value.id)
        .collect::<Vec<_>>();
    assert!(
        high_lanes.len() >= 2,
        "each cqo leaves the high half of a sign extension in RDX: {high_lanes:?}"
    );
    let homes = &artifact.certificates().stack_slots;
    assert!(
        homes.values().any(|slot| !slot.reload_values.is_empty()),
        "the homes are read back: {homes:#?}"
    );
    for slot in homes.values() {
        for lane in &high_lanes {
            assert!(
                !slot.reload_values.contains(*lane),
                "{lane:?} is a sign word, not the contents of the slot at {}",
                slot.offset
            );
        }
    }

    // The rendering never writes a parameter: both are read, only.
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(response.output.function().is_some(), "{text}");
    let signature = text
        .lines()
        .find(|line| line.contains("mul_div("))
        .expect("the signature");
    let parameters = signature
        .split_once('(')
        .and_then(|(_, rest)| rest.split_once(')'))
        .map(|(inside, _)| inside)
        .expect("a parameter list")
        .split(',')
        .filter_map(|parameter| parameter.split_whitespace().last())
        .map(|name| name.trim_start_matches('*').to_owned())
        .collect::<Vec<_>>();
    assert_eq!(parameters.len(), 2, "{signature}");
    for parameter in &parameters {
        let assigned = text.lines().any(|line| {
            line.trim_start()
                .strip_prefix(parameter.as_str())
                .is_some_and(|rest| rest.trim_start().starts_with("= "))
        });
        assert!(!assigned, "{parameter} is assigned:\n{text}");
    }
}

/// `long f(long *p, long *q, void (**g)(long *)) { long x = *p; (*g)(q); }`:
///
/// ```text
///   1000  mov rax, [rdi]     ; the first argument's first word
///   1003  mov rdi, rsi       ; the call is handed the second argument
///   1006  mov rax, [rdx]     ; the function pointer, through the third
///   1009  call rax
///   100b  ret
/// ```
const HANDS_ON_ITS_SECOND_ARGUMENT: &[u8] = &[
    0x48, 0x8b, 0x07, // 1000 mov rax, [rdi]
    0x48, 0x89, 0xf7, // 1003 mov rdi, rsi
    0x48, 0x8b, 0x02, // 1006 mov rax, [rdx]
    0xff, 0xd0, // 1009 call rax
    0xc3, // 100b ret
];

/// A call the summary cannot see into reaches through what it is handed and
/// nothing else. Emptying every argument's reach for it threw away the first
/// argument's eight bytes, which the call is never given: its register is
/// overwritten with the second argument before the call.
#[test]
fn an_unknown_call_leaves_the_reach_through_an_argument_it_is_not_handed() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = Fixture {
        bytes: HANDS_ON_ITS_SECOND_ARGUMENT.to_vec(),
        name: "hands_on",
    };
    let prepared = r2engine::native::prepared(&machine.target(), &program, BASE).expect("prepared");
    let shared = prepared.shared_artifact();
    let summary = r2ssa::PreparedCalleeSummary::derive(r2ssa::InterprocFunctionId(BASE), &shared)
        .expect("a summary");
    let reach = summary.argument_touch_reach();
    assert_eq!(
        reach.get(&0),
        Some(&r2ssa::ArgumentReach::from([
            r2ssa::SummaryArgumentReach::Bytes(8)
        ])),
        "{reach:?}"
    );
    // The second argument is handed to the call, which may touch any of it,
    // and so is the third: it is still in its register at the call, and a
    // callee no interface states the arity of may read every argument
    // register.
    assert!(
        reach
            .get(&1)
            .is_some_and(r2ssa::ArgumentReach::is_unbounded),
        "{reach:?}"
    );
    assert!(
        reach
            .get(&2)
            .is_some_and(r2ssa::ArgumentReach::is_unbounded),
        "{reach:?}"
    );
}

/// `long f(char *buf, void (*cb)(char **)) { char *local = buf; cb(&local); return *buf; }`:
///
/// ```text
///   1000  push rbx
///   1001  sub rsp, 0x10
///   1005  mov rbx, rdi           ; buf, kept across the call
///   1008  mov [rsp+8], rdi       ; local = buf
///   100d  lea rdi, [rsp+8]       ; the call is handed &local
///   1012  call rsi
///   1014  movsx rax, byte [rbx]  ; *buf
///   1018  add rsp, 0x10
///   101c  pop rbx
///   101d  ret
/// ```
const HANDS_ON_A_FRAME_OBJECT_HOLDING_ITS_FIRST_ARGUMENT: &[u8] = &[
    0x53, // 1000 push rbx
    0x48, 0x83, 0xec, 0x10, // 1001 sub rsp, 0x10
    0x48, 0x89, 0xfb, // 1005 mov rbx, rdi
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1008 mov [rsp+8], rdi
    0x48, 0x8d, 0x7c, 0x24, 0x08, // 100d lea rdi, [rsp+8]
    0xff, 0xd6, // 1012 call rsi
    0x48, 0x0f, 0xbe, 0x03, // 1014 movsx rax, byte [rbx]
    0x48, 0x83, 0xc4, 0x10, // 1018 add rsp, 0x10
    0x5b, // 101c pop rbx
    0xc3, // 101d ret
];

/// A formal stored into a frame object whose address a call is handed reaches
/// that call as surely as the formal handed over itself: the callee reads the
/// object and writes through what it holds. The first argument is never in an
/// argument register at the call, so only the frame object carries it there,
/// and a reach of one byte through it would let the caller split an object
/// the callee may write anywhere in.
#[test]
fn a_formal_laundered_through_a_frame_object_a_call_is_handed_is_unbounded() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = Fixture {
        bytes: HANDS_ON_A_FRAME_OBJECT_HOLDING_ITS_FIRST_ARGUMENT.to_vec(),
        name: "launders",
    };
    let prepared = r2engine::native::prepared(&machine.target(), &program, BASE).expect("prepared");
    let shared = prepared.shared_artifact();
    let summary = r2ssa::PreparedCalleeSummary::derive(r2ssa::InterprocFunctionId(BASE), &shared)
        .expect("a summary");
    let reach = summary.argument_touch_reach();
    assert!(
        reach
            .get(&0)
            .is_some_and(r2ssa::ArgumentReach::is_unbounded),
        "{reach:?}"
    );
}

/// `long g(char *buf, long c, void (*cb)(char *)) { long x = buf[0]; if (c) buf += 1; cb(buf); return x; }`
/// at -O0: the call is handed a reload of `buf`'s home that two stores reach.
///
/// ```text
///   1000  push rbp; mov rbp, rsp; sub rsp, 0x20
///   1008  mov [rbp-8], rdi; mov [rbp-0x10], rsi; mov [rbp-0x18], rdx
///   1014  mov rax, [rbp-8]; movsx rax, byte [rax]; mov [rbp-0x20], rax
///   1020  cmp qword [rbp-0x10], 0; je 102c
///   1027  add qword [rbp-8], 1
///   102c  mov rax, [rbp-8]; mov rdi, rax     ; buf, from either store
///   1033  mov rax, [rbp-0x18]; call rax
///   1039  mov rax, [rbp-0x20]; leave; ret
/// ```
const HANDS_ON_A_MERGED_RELOAD_OF_ITS_FIRST_ARGUMENT: &[u8] = &[
    0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, // 1000
    0x48, 0x89, 0x7d, 0xf8, 0x48, 0x89, 0x75, 0xf0, 0x48, 0x89, 0x55, 0xe8, // 1008
    0x48, 0x8b, 0x45, 0xf8, 0x48, 0x0f, 0xbe, 0x00, 0x48, 0x89, 0x45, 0xe0, // 1014
    0x48, 0x83, 0x7d, 0xf0, 0x00, 0x74, 0x05, // 1020
    0x48, 0x83, 0x45, 0xf8, 0x01, // 1027
    0x48, 0x8b, 0x45, 0xf8, 0x48, 0x89, 0xc7, // 102c
    0x48, 0x8b, 0x45, 0xe8, 0xff, 0xd0, // 1033
    0x48, 0x8b, 0x45, 0xe0, 0xc9, 0xc3, // 1039
];

/// A load of the frame reads whatever was stored where it reads, whether or
/// not one store alone reaches it. The reload of `buf`'s home after the
/// branch is reached by the prologue's spill and by the increment, so no
/// reload certificate names one source; it is still `buf`, and the call it
/// is handed may touch any of `buf`'s object.
#[test]
fn a_frame_load_two_stores_reach_carries_the_formal_they_stored() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = Fixture {
        bytes: HANDS_ON_A_MERGED_RELOAD_OF_ITS_FIRST_ARGUMENT.to_vec(),
        name: "merged_reload",
    };
    let prepared = r2engine::native::prepared(&machine.target(), &program, BASE).expect("prepared");
    let shared = prepared.shared_artifact();
    let summary = r2ssa::PreparedCalleeSummary::derive(r2ssa::InterprocFunctionId(BASE), &shared)
        .expect("a summary");
    let reach = summary.argument_touch_reach();
    assert!(
        reach
            .get(&0)
            .is_some_and(r2ssa::ArgumentReach::is_unbounded),
        "{reach:?}"
    );
}

/// What the summary of the function at `entry` says it reaches through each
/// argument.
fn touch_reach_at(
    bytes: &[u8],
    name: &'static str,
    entry: u64,
) -> std::collections::BTreeMap<usize, r2ssa::ArgumentReach> {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = Fixture {
        bytes: bytes.to_vec(),
        name,
    };
    let prepared =
        r2engine::native::prepared(&machine.target(), &program, entry).expect("prepared");
    let shared = prepared.shared_artifact();
    r2ssa::PreparedCalleeSummary::derive(r2ssa::InterprocFunctionId(entry), &shared)
        .expect("a summary")
        .argument_touch_reach()
}

/// clang -O2 of `struct holder { char *p; long x; };`
/// `void ws(struct holder *h) { h->p[12] = 5; }` and
/// `void fstruct(char *buf) { struct holder h; h.p = buf; h.x = 0; buf[0] = 1; ws(&h); }`:
///
/// ```text
///   1000  sub rsp, 0x18
///   1004  mov [rsp+8], rdi          ; h.p = buf
///   1009  mov qword [rsp+0x10], 0   ; h.x = 0
///   1012  mov byte [rdi], 1         ; buf[0] = 1
///   1015  lea rdi, [rsp+8]          ; &h
///   101a  call 0x1030               ; ws
///   101f  add rsp, 0x18
///   1023  ret
///   1030  mov rax, [rdi]            ; ws: h->p
///   1033  mov byte [rax+0xc], 5     ;     h->p[12] = 5
///   1037  ret
/// ```
const HANDS_A_DIRECT_CALLEE_A_STRUCT_HOLDING_ITS_ARGUMENT: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1004 mov [rsp+8], rdi
    0x48, 0xc7, 0x44, 0x24, 0x10, 0x00, 0x00, 0x00, 0x00, // 1009 mov qword [rsp+0x10], 0
    0xc6, 0x07, 0x01, // 1012 mov byte [rdi], 1
    0x48, 0x8d, 0x7c, 0x24, 0x08, // 1015 lea rdi, [rsp+8]
    0xe8, 0x11, 0x00, 0x00, 0x00, // 101a call 0x1030
    0x48, 0x83, 0xc4, 0x18, // 101f add rsp, 0x18
    0xc3, // 1023 ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1024
    0x48, 0x8b, 0x07, // 1030 mov rax, [rdi]
    0xc6, 0x40, 0x0c, 0x05, // 1033 mov byte [rax+0xc], 5
    0xc3, // 1037 ret
];

/// A formal stored into a struct whose address a direct call is handed
/// reaches that callee: `ws` writes `buf[12]` through `h.p`. The body itself
/// touches `buf[0]` only, and a reach of one byte let the caller split its
/// buffer at the second byte.
#[test]
fn a_formal_stored_in_a_struct_a_direct_callee_is_handed_is_unbounded() {
    let reach = touch_reach_at(
        HANDS_A_DIRECT_CALLEE_A_STRUCT_HOLDING_ITS_ARGUMENT,
        "fstruct",
        BASE,
    );
    assert!(
        reach
            .get(&0)
            .is_some_and(r2ssa::ArgumentReach::is_unbounded),
        "{reach:?}"
    );
}

/// clang -O2 of `void wcont(long *x) { container_of(x, struct holder, x)->p[12] = 6; }`
/// and `void fcont(char *buf) { struct holder h; h.p = buf; h.x = 3; buf[0] = 1; wcont(&h.x); }`:
///
/// ```text
///   1000  sub rsp, 0x18
///   1004  mov [rsp+8], rdi          ; h.p = buf
///   1009  lea rax, [rsp+0x10]       ; &h.x
///   100e  mov qword [rsp+0x10], 3   ; h.x = 3
///   1017  mov byte [rdi], 1         ; buf[0] = 1
///   101a  mov rdi, rax
///   101d  call 0x1030               ; wcont(&h.x)
///   1022  add rsp, 0x18
///   1026  ret
///   1030  mov rax, [rdi-8]          ; wcont: h->p, eight bytes below x
///   1034  mov byte [rax+0xc], 6     ;        h->p[12] = 6
///   1038  ret
/// ```
const HANDS_A_DIRECT_CALLEE_THE_MEMBER_ABOVE_ITS_ARGUMENT: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0x48, 0x89, 0x7c, 0x24, 0x08, // 1004 mov [rsp+8], rdi
    0x48, 0x8d, 0x44, 0x24, 0x10, // 1009 lea rax, [rsp+0x10]
    0x48, 0xc7, 0x44, 0x24, 0x10, 0x03, 0x00, 0x00, 0x00, // 100e mov qword [rsp+0x10], 3
    0xc6, 0x07, 0x01, // 1017 mov byte [rdi], 1
    0x48, 0x89, 0xc7, // 101a mov rdi, rax
    0xe8, 0x0e, 0x00, 0x00, 0x00, // 101d call 0x1030
    0x48, 0x83, 0xc4, 0x18, // 1022 add rsp, 0x18
    0xc3, // 1026 ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1027
    0x48, 0x8b, 0x47, 0xf8, // 1030 mov rax, [rdi-8]
    0xc6, 0x40, 0x0c, 0x06, // 1034 mov byte [rax+0xc], 6
    0xc3, // 1038 ret
];

/// `container_of`: the callee is handed `&h.x` and reads `h.p` eight bytes
/// below it. A frame address that leaves the function says nothing about
/// where the object it names starts, so the formal stored below the address
/// handed out is as reachable as one above it.
#[test]
fn a_formal_stored_below_the_frame_address_a_direct_callee_is_handed_is_unbounded() {
    let reach = touch_reach_at(
        HANDS_A_DIRECT_CALLEE_THE_MEMBER_ABOVE_ITS_ARGUMENT,
        "fcont",
        BASE,
    );
    assert!(
        reach
            .get(&0)
            .is_some_and(r2ssa::ArgumentReach::is_unbounded),
        "{reach:?}"
    );
}

/// The callee's own reach: it reads eight bytes *below* the pointer it is
/// handed. A reach is a span upward from that pointer, and `[-8, -1]` is no
/// such span; taking its end alone stated `Bytes(0)`, that it touches none of
/// what it was handed.
#[test]
fn a_read_below_the_pointer_a_callee_is_handed_is_no_span_from_it() {
    let reach = touch_reach_at(
        HANDS_A_DIRECT_CALLEE_THE_MEMBER_ABOVE_ITS_ARGUMENT,
        "wcont",
        BASE + 0x30,
    );
    assert!(
        reach
            .get(&0)
            .is_some_and(r2ssa::ArgumentReach::is_unbounded),
        "{reach:?}"
    );
}

/// `long mn(long a, long b) { long sa = a, sb = b; long r = sa < sb ? sa : sb; return r + sa; }`
/// at clang -O0: the merge's two inputs are reloads of two other variables.
///
/// ```text
///   1000  push rbp; mov rbp, rsp
///   1004  mov [rbp-8], rdi; mov [rbp-0x10], rsi
///   100c  mov rax, [rbp-8];    mov [rbp-0x18], rax    ; sa
///   1014  mov rax, [rbp-0x10]; mov [rbp-0x20], rax    ; sb
///   101c  mov rax, [rbp-0x18]; cmp rax, [rbp-0x20]; jge 1037
///   102a  mov rax, [rbp-0x18]; mov [rbp-0x30], rax; jmp 103f
///   1037  mov rax, [rbp-0x20]; mov [rbp-0x30], rax
///   103f  mov rax, [rbp-0x30]; mov [rbp-0x28], rax
///   1047  mov rax, [rbp-0x28]; add rax, [rbp-0x18]; pop rbp; ret
/// ```
const SELECTS_BETWEEN_TWO_VARIABLES: &[u8] = &[
    0x55, 0x48, 0x89, 0xe5, // 1000
    0x48, 0x89, 0x7d, 0xf8, 0x48, 0x89, 0x75, 0xf0, // 1004
    0x48, 0x8b, 0x45, 0xf8, 0x48, 0x89, 0x45, 0xe8, // 100c
    0x48, 0x8b, 0x45, 0xf0, 0x48, 0x89, 0x45, 0xe0, // 1014
    0x48, 0x8b, 0x45, 0xe8, 0x48, 0x3b, 0x45, 0xe0, // 101c
    0x0f, 0x8d, 0x0d, 0x00, 0x00, 0x00, // 1024 jge 1037
    0x48, 0x8b, 0x45, 0xe8, 0x48, 0x89, 0x45, 0xd0, // 102a
    0xe9, 0x08, 0x00, 0x00, 0x00, // 1032 jmp 103f
    0x48, 0x8b, 0x45, 0xe0, 0x48, 0x89, 0x45, 0xd0, // 1037
    0x48, 0x8b, 0x45, 0xd0, 0x48, 0x89, 0x45, 0xd8, // 103f
    0x48, 0x8b, 0x45, 0xd8, 0x48, 0x03, 0x45, 0xe8, // 1047
    0x5d, 0xc3, // 104f
];

/// Two arms that each assign one variable from another become one assignment
/// of a conditional, and the merge each arm assigned is still the variable
/// the assignment writes. The arm's value marker used to be moved onto the
/// arm's right-hand side, which spells the *input's* variable, so the seal
/// read the merge as two bindings and refused the function.
#[test]
fn a_merge_of_two_variables_is_one_assignment_of_a_conditional() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = Fixture {
        bytes: SELECTS_BETWEEN_TWO_VARIABLES.to_vec(),
        name: "select",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(response.output.function().is_some(), "{text}");
    // One statement assigns the merge, choosing between the two variables.
    let selection = text
        .lines()
        .find(|line| line.contains(" ? "))
        .unwrap_or_else(|| panic!("no conditional assignment:\n{text}"));
    let (merge, choice) = selection
        .trim()
        .split_once(" = ")
        .unwrap_or_else(|| panic!("not an assignment: {selection}"));
    let (_, arms) = choice
        .split_once(" ? ")
        .unwrap_or_else(|| panic!("not a selection: {choice}"));
    let (then_arm, else_arm) = arms
        .trim_end_matches(';')
        .split_once(" : ")
        .unwrap_or_else(|| panic!("not two arms: {arms}"));
    assert_ne!(then_arm, else_arm, "{selection}");
    assert!(
        ![then_arm, else_arm].contains(&merge),
        "the merge is not one of its inputs: {selection}"
    );
    // And the return reads the merge it assigned.
    let returned = text
        .lines()
        .find(|line| line.trim_start().starts_with("return"))
        .unwrap_or_else(|| panic!("no return:\n{text}"));
    assert!(returned.contains(merge), "{returned}\n{text}");
}

/// ```text
///   1000  push rbx                     ; a save: the frame's, not a local's
///   1001  sub rsp, 0x20
///   1005  mov dword [rsp+0x10], 1
///   100d  mov dword [rsp+0x18], 2
///   1015  lea rdi, [rsp+0x10]
///   101a  call rsi                     ; nothing describes this callee
///   101c  mov eax, [rsp+0x18]
///   1020  add rsp, 0x20
///   1024  pop rbx
///   1025  ret
/// ```
const HANDS_A_BUFFER_TO_AN_UNKNOWN_CALL: &[u8] = &[
    0x53, // 1000 push rbx
    0x48, 0x83, 0xec, 0x20, // 1001 sub rsp, 0x20
    0xc7, 0x44, 0x24, 0x10, 0x01, 0x00, 0x00, 0x00, // 1005 mov dword [rsp+0x10], 1
    0xc7, 0x44, 0x24, 0x18, 0x02, 0x00, 0x00, 0x00, // 100d mov dword [rsp+0x18], 2
    0x48, 0x8d, 0x7c, 0x24, 0x10, // 1015 lea rdi, [rsp+0x10]
    0xff, 0xd6, // 101a call rsi
    0x8b, 0x44, 0x24, 0x18, // 101c mov eax, [rsp+0x18]
    0x48, 0x83, 0xc4, 0x20, // 1020 add rsp, 0x20
    0x5b, // 1024 pop rbx
    0xc3, // 1025 ret
];

/// A callee nothing describes, handed `&buf`, may reach anywhere in the object
/// `buf` is, and nothing states where that object ends: under the UB-free
/// premise it ends at the nearest slot no local extends across, here the
/// `rbx` save. So the word at +8 is a member of what the call was handed, not
/// a neighbour the call cannot touch. Splitting them let a rendering keep the
/// constant 2 across the call, which the callee may have overwritten.
#[test]
fn a_buffer_an_unknown_call_is_handed_runs_to_the_nearest_save_slot() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = Fixture {
        bytes: HANDS_A_BUFFER_TO_AN_UNKNOWN_CALL.to_vec(),
        name: "hands_a_buffer",
    };
    let prepared = r2engine::native::prepared(&machine.target(), &program, BASE).expect("prepared");
    let artifact = prepared.shared_artifact();
    let graph = artifact.graph();
    let objects = artifact.objects();
    let object_stored_at = |instruction: u64| {
        graph
            .insts_for_instruction(instruction)
            .find_map(|inst| match &graph.inst(inst)?.payload {
                InstPayload::Op(SSAOp::Store { addr, space, .. }) => {
                    objects.object_for_value(*addr, *space)
                }
                _ => None,
            })
            .expect("the instruction stores to an object")
    };
    let first = object_stored_at(BASE + 0x05);
    let second = object_stored_at(BASE + 0x0d);
    let save = object_stored_at(BASE);
    assert_eq!(first, second, "{:#?}", objects.stack_objects);
    assert_ne!(first, save, "{:#?}", objects.stack_objects);
}

/// clang -O0's `return *rows[index];`: both formals are spilled to their homes
/// and reloaded, and `index` is the `esi` lane of `rsi`.
///
/// ```text
///   1000  push rbp ; mov rbp, rsp
///   1004  mov [rbp - 8], rdi ; mov [rbp - 0xc], esi
///   100b  mov rax, [rbp - 8] ; mov ecx, [rbp - 0xc]
///   1012  mov rax, [rax + rcx*8] ; mov rax, [rax]
///   1019  pop rbp ; ret
/// ```
const INDEXED_THROUGH_HOMES: &[u8] = &[
    0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8, 0x89, 0x75, 0xf4, 0x48, 0x8b, 0x45, 0xf8, 0x8b,
    0x4d, 0xf4, 0x48, 0x8b, 0x04, 0xc8, 0x48, 0x8b, 0x00, 0x5d, 0xc3,
];

/// Once the homes are promoted, the index is `zext(esi)`. The formal is the
/// `esi` lane, minted after the value view was first solved, so the view must
/// name the lane by the bits of `rsi` it is -- otherwise the reach through
/// `rows` loses its stride and becomes unbounded, and every caller merges its
/// frame into one object.
#[test]
fn a_reach_indexed_by_a_lane_formal_keeps_its_stride() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = Fixture {
        bytes: INDEXED_THROUGH_HOMES.to_vec(),
        name: "indirect_load",
    };
    let prepared = r2engine::native::prepared(&machine.target(), &program, BASE).expect("prepared");
    let shared = prepared.shared_artifact();
    let summary = r2ssa::PreparedCalleeSummary::derive(r2ssa::InterprocFunctionId(BASE), &shared)
        .expect("a summary");
    let reach = summary.argument_touch_reach();
    let rows = reach.get(&0).expect("a reach through rows");
    assert!(!rows.is_unbounded(), "{reach:?}");
    assert!(
        rows.terms().any(|term| matches!(
            term,
            r2ssa::SummaryArgumentReach::Scaled {
                argument: 1,
                stride: 8,
                ..
            }
        )),
        "{reach:?}"
    );
}

/// clang -O0's `static int zero_of(int q) { return q ^ q; }`: the home is
/// promoted, so both reads are the parameter and `q ^ q` rewrites to `0`.
/// Nothing reads the parameter by name any more; its declaration is its one
/// occurrence, and the function renders rather than refusing.
#[test]
fn a_parameter_every_read_of_which_is_rewritten_away_is_still_declared() {
    // push rbp; mov rbp, rsp; mov [rbp-4], edi; mov eax, [rbp-4];
    // xor eax, [rbp-4]; pop rbp; ret
    const ZERO_OF: &[u8] = &[
        0x55, 0x48, 0x89, 0xe5, 0x89, 0x7d, 0xfc, 0x8b, 0x45, 0xfc, 0x33, 0x45, 0xfc, 0x5d, 0xc3,
        0x00,
    ];
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = Fixture {
        bytes: ZERO_OF.to_vec(),
        name: "zero_of",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    assert!(response.output.function().is_some(), "{}", response.output);
    let output = response.output.text();
    assert!(
        output.contains("return r2sleigh_carrier_u32(0);"),
        "{output}"
    );
}

/// A stack-protector check around a call: the canary is read through the
/// thread pointer before the call and again after it. The callee calls
/// through a register, so its own body proves nothing about `fs` either.
const CANARY_AROUND_A_CALL: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00, // 1004 mov rax, fs:[0x28]
    0x48, 0x89, 0x44, 0x24, 0x08, // 100d mov [rsp+8], rax
    0xe8, 0x19, 0x00, 0x00, 0x00, // 1012 call 0x1030
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1017 mov rax, [rsp+8]
    0x64, 0x48, 0x2b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00, // 101c sub rax, fs:[0x28]
    0x48, 0x83, 0xc4, 0x18, // 1025 add rsp, 0x18
    0xc3, // 1029 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 102a padding
    0xff, 0xd7, // 1030 call rdi
    0xc3, // 1032 ret
];

/// Every `FS_OFFSET_<n>` a rendering names.
fn thread_pointer_versions(text: &str) -> BTreeSet<String> {
    text.match_indices("FS_OFFSET_")
        .map(|(at, _)| {
            text[at..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<String>()
        })
        .collect()
}

/// The platform reserves the thread pointer to the system, so no call is a
/// definition of it: both reads of the canary go through the one value the
/// function entered with. The convention's lists say nothing about `fs`, and
/// before the platform's table was read the call redefined it, so the second
/// read named a register nothing ever assigned.
#[test]
fn a_call_does_not_redefine_the_register_the_platform_reserves() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes: CANARY_AROUND_A_CALL.to_vec(),
        name: "canary",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    assert_eq!(
        thread_pointer_versions(response.output.text()),
        BTreeSet::from(["FS_OFFSET_0".to_owned()]),
        "{}",
        response.output
    );
    // Without the platform the convention alone decides, and it calls the
    // register clobbered: that is the precision the table buys.
    let unknown = Machine::new("x86-64", "x86-64", 64);
    let without = decompile(&unknown.target(), &program, BASE).expect("decompile");
    assert!(
        thread_pointer_versions(without.output.text()).contains("FS_OFFSET_1"),
        "{}",
        without.output
    );
}

/// A stack-protector check: the canary is stored from `fs:[0x28]`, reloaded, compared with a
/// second read of the guard, and a mismatch calls a function that never returns.
const CANARY_CHECKED: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00, // 1004 mov rax, fs:[0x28]
    0x48, 0x89, 0x44, 0x24, 0x08, // 100d mov [rsp+8], rax
    0x31, 0xc0, // 1012 xor eax, eax
    0x48, 0x8b, 0x54, 0x24, 0x08, // 1014 mov rdx, [rsp+8]
    0x64, 0x48, 0x2b, 0x14, 0x25, 0x28, 0x00, 0x00, 0x00, // 1019 sub rdx, fs:[0x28]
    0x75, 0x05, // 1022 jne 0x1029
    0x48, 0x83, 0xc4, 0x18, // 1024 add rsp, 0x18
    0xc3, // 1028 ret
    0xe8, 0x02, 0x00, 0x00, 0x00, // 1029 call 0x1030
    0x90, 0x90, // 102e padding
    0xeb, 0xfe, // 1030 jmp 0x1030
];

/// No frame address escapes, so no store reaches the canary and the check passes: the rendering
/// reads no thread pointer, calls nothing, and rests on no premise (D800).
#[test]
fn a_stack_protector_check_no_store_reaches_is_compiler_inserted() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Halting {
        fixture: Fixture {
            bytes: CANARY_CHECKED.to_vec(),
            name: "canary_checked",
        },
        halts: 0x1030,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(thread_pointer_versions(output).is_empty(), "{output}");
    assert!(
        output.contains("return r2sleigh_carrier_u32(0);"),
        "{output}"
    );
    assert!(!output.contains("fcn_1030"), "{output}");
    assert!(output.contains("compiler-inserted"), "{output}");
    assert!(!output.contains("assuming ub-free"), "{output}");
    assert!(response.premises.is_empty(), "{:?}", response.premises);
}

/// `buf` at `rsp` goes to a callee that writes `[rdi + 8]`, the canary: a store may reach it, so
/// the check renders, its compare and its call that does not return (D800).
const CANARY_REACHED_BY_A_CALLEE: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00, // 1004 mov rax, fs:[0x28]
    0x48, 0x89, 0x44, 0x24, 0x08, // 100d mov [rsp + 8], rax
    0x48, 0x89, 0xe7, // 1012 mov rdi, rsp
    0xe8, 0x26, 0x00, 0x00, 0x00, // 1015 call 0x1040
    0x48, 0x8b, 0x54, 0x24, 0x08, // 101a mov rdx, [rsp + 8]
    0x64, 0x48, 0x2b, 0x14, 0x25, 0x28, 0x00, 0x00, 0x00, // 101f sub rdx, fs:[0x28]
    0x75, 0x05, // 1028 jne 0x102f
    0x48, 0x83, 0xc4, 0x18, // 102a add rsp, 0x18
    0xc3, // 102e ret
    0xe8, 0x04, 0x00, 0x00, 0x00, // 102f call 0x1038
    0x90, 0x90, 0x90, 0x90, // 1034 padding
    0xeb, 0xfe, // 1038 jmp 0x1038
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 103a padding
    0x48, 0xc7, 0x47, 0x08, 0x00, 0x00, 0x00, 0x00, // 1040 mov qword [rdi + 8], 0
    0xc3, // 1048 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1049 padding
];

#[test]
fn a_stack_protector_check_a_store_may_reach_renders() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Halting {
        fixture: Fixture {
            bytes: CANARY_REACHED_BY_A_CALLEE.to_vec(),
            name: "canary_reached_by_a_callee",
        },
        halts: 0x1038,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("fcn_1038"), "{output}");
    assert!(!thread_pointer_versions(output).is_empty(), "{output}");
    assert!(!output.contains("compiler-inserted"), "{output}");
    assert!(!output.contains("assuming ub-free"), "{output}");
    assert!(response.premises.is_empty(), "{:?}", response.premises);
}

/// The guard's address (`fs_base + 0x28`) is the check's too: staged counts no residual for it
/// (before, `1 residual` with no site in the text).
#[test]
fn a_staged_stack_protector_check_owns_the_guard_address() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Halting {
        fixture: Fixture {
            bytes: CANARY_CHECKED.to_vec(),
            name: "canary_checked",
        },
        halts: 0x1030,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    let proof = (output.lines())
        .find(|line| line.contains("r2dec proof:"))
        .unwrap_or_else(|| panic!("a proof line: {output}"));
    assert!(proof.contains("compiler-inserted"), "{proof}");
    assert!(!proof.contains("assuming ub-free"), "{proof}");
    assert!(
        !proof.contains("residual") && !proof.contains("unaccounted"),
        "{proof}"
    );
}

/// `cmp edi, 5; jle next` where `next` is the fallthrough: both arms reach one block.
const MEETING_ARMS: &[u8] = &[
    0x83, 0xff, 0x05, // 1000 cmp edi, 5
    0x7e, 0x00, // 1003 jle 0x1005
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1005 mov eax, 1
    0xc3, // 100a ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
];

/// The branch owes its transfer with no inputs, so nothing observes the parameter-fed condition.
#[test]
fn a_branch_whose_arms_meet_leaves_its_condition_unobserved() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = Fixture {
        bytes: MEETING_ARMS.to_vec(),
        name: "meeting_arms",
    };
    let prepared = r2engine::native::prepared(&machine.target(), &program, BASE).expect("prepared");
    let artifact: &r2ssa::SsaArtifact = prepared.artifact();
    let graph = artifact.graph();
    let branch = (graph.insts.iter())
        .find(|inst| matches!(inst.payload, InstPayload::Op(SSAOp::CBranch { .. })))
        .expect("the jle");
    let owed = (artifact.facts().obligations.obligations_for_inst(branch.id))
        .map(|o| (o.id.kind, o.inputs.clone()))
        .collect::<Vec<_>>();
    assert_eq!(
        owed,
        [(r2ssa::SemanticObligationKind::ControlTransfer, Vec::new())]
    );
    let condition = *graph.inputs(branch.id).last().expect("the condition");
    assert!(
        artifact.unobserved_values().contains(condition),
        "{condition:?}"
    );
}

/// The slot is written again before the check, so the check can fail and stays a residual.
#[test]
fn a_canary_written_twice_is_not_decided() {
    let mut bytes = CANARY_CHECKED[..0x14].to_vec();
    bytes.extend([0x48, 0x89, 0x44, 0x24, 0x08]); // 1014 mov [rsp+8], rax
    bytes.extend(&CANARY_CHECKED[0x14..0x22]); // 1019 the reload and compare
    bytes.extend([0x75, 0x05]); // 1027 jne 0x102e
    bytes.extend(&CANARY_CHECKED[0x24..0x29]); // 1029 add rsp; ret
    bytes.extend([0xe8, 0x02, 0x00, 0x00, 0x00, 0x90, 0x90, 0xeb, 0xfe]); // 102e call 0x1035
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Halting {
        fixture: Fixture {
            bytes,
            name: "canary_overwritten",
        },
        halts: 0x1035,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("FS_OFFSET_0"), "{output}");
    assert!(!output.contains("compiler-inserted"), "{output}");
    assert!(response.premises.is_empty(), "{:?}", response.premises);
}

/// Two reads of a thread-local variable at `fs:[0x30]` compared the same way are a program's
/// own check: a call between may change the variable, and only `fs:[0x28]` is the platform's guard.
#[test]
fn a_thread_local_read_twice_is_no_stack_guard() {
    let mut bytes = CANARY_CHECKED.to_vec();
    bytes[0x09] = 0x30; // 1004 mov rax, fs:[0x30]
    bytes[0x1e] = 0x30; // 1019 sub rdx, fs:[0x30]
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Halting {
        fixture: Fixture {
            bytes,
            name: "thread_local_checked",
        },
        halts: 0x1030,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("FS_OFFSET_0"), "{output}");
    assert!(!output.contains("compiler-inserted"), "{output}");
}

/// The canary is still in RAX at `ret`: a compiler-inserted write defines no result byte (D200 case
/// 3), so no guard is returned; XMM0's entry byte leaves the result unproven (D208).
#[test]
fn a_canary_left_in_the_result_register_is_no_value() {
    let mut bytes = CANARY_CHECKED.to_vec();
    bytes[0x12..0x14].copy_from_slice(&[0x90, 0x90]); // 1012 no `xor eax, eax`
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Halting {
        fixture: Fixture {
            bytes,
            name: "canary_returned",
        },
        halts: 0x1030,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(!output.contains("FS_OFFSET_0"), "{output}");
    assert!(
        output.contains("the result is unproven (EntryInput)"),
        "{output}"
    );
    assert!(!output.contains("fcn_1030"), "{output}");
    assert!(output.contains("compiler-inserted"), "{output}");
}

/// gcc -O0's check in the result register: `rax` holds `reload - guard`, which no C expression
/// defines, so no `return 0` is claimed (D200 case 3; bzip2 -O0 `mainQSort3`).
#[test]
fn a_check_whose_difference_is_returned_reads_no_guard() {
    let mut bytes = CANARY_CHECKED.to_vec();
    bytes[0x16] = 0x44; // 1014 mov rax, [rsp+8]
    bytes[0x1c] = 0x04; // 1019 sub rax, fs:[0x28]
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Halting {
        fixture: Fixture {
            bytes,
            name: "canary_difference_returned",
        },
        halts: 0x1030,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(thread_pointer_versions(output).is_empty(), "{output}");
    assert!(!output.contains("return 0;"), "{output}");
    assert!(
        output.contains("the result is unproven (EntryInput)"),
        "{output}"
    );
    assert!(output.contains("compiler-inserted"), "{output}");
}

/// gcc's prologue in a function that never returns: the guard is stored and never checked, and
/// no UB-free code reads it or the slot (bzip2 -O0 `cleanUpAndFail`, hand audit 3.8.4).
#[test]
fn an_unchecked_canary_in_a_function_that_never_returns_is_compiler_inserted() {
    let mut bytes = CANARY_CHECKED[..0x14].to_vec();
    bytes.extend([0xe8, 0x17, 0x00, 0x00, 0x00]); // 1014 call 0x1030
    bytes.resize(0x30, 0x90);
    bytes.extend([0xeb, 0xfe]); // 1030 jmp 0x1030
    bytes.resize(0x40, 0x90);
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Halting {
        fixture: Fixture {
            bytes,
            name: "canary_unchecked",
        },
        halts: 0x1030,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(thread_pointer_versions(output).is_empty(), "{output}");
    assert!(output.contains("compiler-inserted"), "{output}");
}

/// `rax = rdx + 1` is computed off the passing edge, so the return still reads the guard. Its
/// `return 1` is base's: the rereads are copies of the first read (doc/adr-frame-model.md, P4.4).
#[test]
fn a_value_computed_from_the_difference_before_the_branch_is_not_zeroed() {
    let mut bytes = CANARY_CHECKED[..0x22].to_vec(); // through 1019 sub rdx, fs:[0x28]
    bytes.extend([0x48, 0x8d, 0x42, 0x01]); // 1022 lea rax, [rdx + 1]
    bytes.extend([0x75, 0x05]); // 1026 jne 0x102d
    bytes.extend([0x48, 0x83, 0xc4, 0x18, 0xc3]); // 1028 add rsp, 0x18; ret
    bytes.extend([0xe8, 0x02, 0x00, 0x00, 0x00, 0x90, 0x90, 0xeb, 0xfe]); // 102d call 0x1034
    bytes.resize(0x50, 0x90);
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Halting {
        fixture: Fixture {
            bytes,
            name: "canary_difference_used_early",
        },
        halts: 0x1034,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("FS_OFFSET_0"), "{output}");
}

/// The slot's address goes to a callee that may read the stored guard, so the store stays (PR 354).
#[test]
fn an_unchecked_canary_whose_slot_address_escapes_stays() {
    let mut bytes = CANARY_CHECKED[..0x14].to_vec();
    bytes.extend([0x48, 0x8d, 0x7c, 0x24, 0x08]); // 1014 lea rdi, [rsp + 8]
    bytes.extend([0xe8, 0x12, 0x00, 0x00, 0x00]); // 1019 call 0x1030
    bytes.resize(0x30, 0x90);
    bytes.extend([0xeb, 0xfe]); // 1030 jmp 0x1030
    bytes.resize(0x40, 0x90);
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Halting {
        fixture: Fixture {
            bytes,
            name: "canary_slot_escapes",
        },
        halts: 0x1030,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("FS_OFFSET_0"), "{output}");
    assert!(!output.contains("compiler-inserted"), "{output}");
    assert!(response.premises.is_empty(), "{:?}", response.premises);
}

/// `buf` at entry - 0x28 goes to `clear`, which writes 16 bytes through it, over the canary at
/// - 0x20; the function returns `buf`, so it escapes, and the local at - 0x18 is stored 5.
const CANARY_INSIDE_A_WRITE: &[u8] = &[
    0x48, 0x83, 0xec, 0x28, // 1000 sub rsp, 0x28
    0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00, // 1004 mov rax, fs:[0x28]
    0x48, 0x89, 0x44, 0x24, 0x08, // 100d mov [rsp + 8], rax
    0xc7, 0x44, 0x24, 0x10, 0x05, 0x00, 0x00, 0x00, // 1012 mov dword [rsp + 0x10], 5
    0x48, 0x89, 0xe7, // 101a mov rdi, rsp
    0xe8, 0x2e, 0x00, 0x00, 0x00, // 101d call 0x1050
    0x48, 0x8b, 0x54, 0x24, 0x08, // 1022 mov rdx, [rsp + 8]
    0x64, 0x48, 0x2b, 0x14, 0x25, 0x28, 0x00, 0x00, 0x00, // 1027 sub rdx, fs:[0x28]
    0x75, 0x08, // 1030 jne 0x103a
    0x48, 0x89, 0xe0, // 1032 mov rax, rsp
    0x48, 0x83, 0xc4, 0x28, // 1035 add rsp, 0x28
    0xc3, // 1039 ret
    0xe8, 0x21, 0x00, 0x00, 0x00, // 103a call 0x1060
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, // 103f padding
    0x48, 0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, // 1050 clear: mov qword [rdi], 0
    0x48, 0xc7, 0x47, 0x08, 0x00, 0x00, 0x00, 0x00, // 1057 mov qword [rdi + 8], 0
    0xc3, // 105f ret
    0xeb, 0xfe, // 1060 jmp 0x1060
];

/// The canary lies inside `clear`'s write, so it ends no escape run: `buf`'s run is one object up
/// to the local (D290), and `clear` writes the canary, so the check stays (D800).
#[test]
fn a_canary_inside_a_callee_write_ends_no_escape_run() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Halting {
        fixture: Fixture {
            bytes: CANARY_INSIDE_A_WRITE.to_vec(),
            name: "canary_inside_a_write",
        },
        halts: 0x1060,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("compiler-inserted"), "{text}");
    assert!(text.contains("fcn_1060"), "{text}");
    assert!(text.contains("fcn_1050((r2sleigh_unproven_u8*)"), "{text}");
    assert!(text.contains("(uint32_t)5U);"), "{text}");
    assert!(!text.contains("CallNotRendered"), "{text}");
}

/// `r11`'s entry value at entry - 0x20, between `buf` (- 0x28), which `clear` writes through, and
/// a local (- 0x18) read after the call. No convention keeps `r11`, so the slot is no compiler's.
const SCRATCH_ENTRY_SAVED: &[u8] = &[
    0x48, 0x83, 0xec, 0x28, // 1000 sub rsp, 0x28
    0x4c, 0x89, 0x5c, 0x24, 0x08, // 1004 mov [rsp + 8], r11
    0xc7, 0x44, 0x24, 0x10, 0x05, 0x00, 0x00, 0x00, // 1009 mov dword [rsp + 0x10], 5
    0x48, 0x89, 0xe7, // 1011 mov rdi, rsp
    0xe8, 0x27, 0x00, 0x00, 0x00, // 1014 call 0x1040
    0x8b, 0x44, 0x24, 0x10, // 1019 mov eax, [rsp + 0x10]
    0x48, 0x83, 0xc4, 0x28, // 101d add rsp, 0x28
    0xc3, // 1021 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, // 1022
    0x48, 0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, // 1040 clear: mov qword [rdi], 0
    0xc3, // 1047 ret
];

/// A scratch register's entry value bounds no escape run: the run reaches the local as one object
/// and the store stays. Before, the slot was the compiler's and its store elided as assumed.
#[test]
fn a_scratch_registers_entry_value_ends_no_escape_run() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes: SCRATCH_ENTRY_SAVED.to_vec(),
        name: "scratch_entry_saved",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(text.contains("R11_0"), "{text}");
    assert!(!text.contains("frame extent unproven"), "{text}");
    assert!(text.contains("(uint32_t)5U);"), "{text}");
}

/// `mov dword [rsp + 8], 5; call rdi; mov eax, [rsp + 8]`: an indirect call states no arity.
const READ_BACK_PAST_AN_INDIRECT_CALL: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov dword [rsp + 8], 5
    0xff, 0xd7, // 100c call rdi
    0x8b, 0x44, 0x24, 0x08, // 100e mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 1012 add rsp, 0x18
    0xc3, // 1016 ret
];

/// The engine's premises without frame isolation: what a request that withdraws it decides.
fn without_isolation(machine: &Machine) -> NativeTarget<'_> {
    let mut target = machine.target();
    target.premises.remove(&r2source::Premise::FrameIsolation);
    target
}

/// An indirect call writes no frame slot the function did not expose under frame isolation, so
/// the 5 is read back; withdrawn, the call may rewrite its argument area (D369, D471).
#[test]
fn a_place_an_unstated_call_may_rewrite_stays_a_load() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes: READ_BACK_PAST_AN_INDIRECT_CALL.to_vec(),
        name: "read_back_past_an_indirect_call",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("r2sleigh_load_u32("), "{text}");
    assert!(text.contains("r2sleigh_carrier_u32(5)"), "{text}");
    assert!(text.contains("(assuming frame-isolation)"), "{text}");
    let isolation = r2source::Premise::FrameIsolation;
    assert!(
        response.premises.contains(&isolation),
        "{:?}",
        response.premises
    );
    let withdrawn = decompile(&without_isolation(&machine), &program, BASE).expect("decompile");
    let text = withdrawn.output.text();
    assert!(text.contains("r2sleigh_load_u32("), "{text}");
    assert!(!text.contains("r2sleigh_carrier_u32(5)"), "{text}");
    assert!(
        !withdrawn.premises.contains(&isolation),
        "{:?}",
        withdrawn.premises
    );
}

/// `mov dword [rsp + 8], 5; call rdi; mov dword [rsp + 8], 7; mov eax, [rsp + 8]`.
const STORED_AGAIN_PAST_AN_INDIRECT_CALL: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov dword [rsp + 8], 5
    0xff, 0xd7, // 100c call rdi
    0xc7, 0x44, 0x24, 0x08, 0x07, 0x00, 0x00, 0x00, // 100e mov dword [rsp + 8], 7
    0x8b, 0x44, 0x24, 0x08, // 1016 mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 101a add rsp, 0x18
    0xc3, // 101e ret
];

/// A store of the place's whole width after the call kills what the call may have written: the
/// load reads the 7 stored, and the place is a variable (D427).
#[test]
fn a_place_stored_again_after_an_unstated_call_folds() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes: STORED_AGAIN_PAST_AN_INDIRECT_CALL.to_vec(),
        name: "stored_again_past_an_indirect_call",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("r2sleigh_load_u32("), "{text}");
    assert!(text.contains("return r2sleigh_carrier_u32(7);"), "{text}");
}

/// The same with `test esi, esi; jz` around the second store: on one path the call's write
/// reaches the load.
const STORED_ON_ONE_PATH_PAST_AN_INDIRECT_CALL: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov dword [rsp + 8], 5
    0xff, 0xd7, // 100c call rdi
    0x85, 0xf6, // 100e test esi, esi
    0x74, 0x08, // 1010 jz 0x101a
    0xc7, 0x44, 0x24, 0x08, 0x07, 0x00, 0x00, 0x00, // 1012 mov dword [rsp + 8], 7
    0x8b, 0x44, 0x24, 0x08, // 101a mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 101e add rsp, 0x18
    0xc3, // 1022 ret
];

/// Under frame isolation the load reads 5 or 7 by path; withdrawn, a kill on one path only leaves
/// the call's write reaching the load on the other (D427, D471).
#[test]
fn a_place_stored_on_one_path_after_an_unstated_call_stays_a_load() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes: STORED_ON_ONE_PATH_PAST_AN_INDIRECT_CALL.to_vec(),
        name: "stored_on_one_path_past_an_indirect_call",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("r2sleigh_load_u32("), "{text}");
    assert!(text.contains("5") && text.contains("7"), "{text}");
    let isolation = r2source::Premise::FrameIsolation;
    assert!(
        response.premises.contains(&isolation),
        "{:?}",
        response.premises
    );
    let withdrawn = decompile(&without_isolation(&machine), &program, BASE).expect("decompile");
    let text = withdrawn.output.text();
    assert!(text.contains("r2sleigh_load_u32("), "{text}");
}

/// `mov dword [rsp + 8], 5; lea rsi, [rsp + 8]; call rdi; mov eax, [rsp + 8]`: the call is handed
/// the slot's address.
const READ_BACK_PAST_AN_INDIRECT_CALL_HANDED_THE_SLOT: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov dword [rsp + 8], 5
    0x48, 0x8d, 0x74, 0x24, 0x08, // 100c lea rsi, [rsp + 8]
    0xff, 0xd7, // 1011 call rdi
    0x8b, 0x44, 0x24, 0x08, // 1013 mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 1017 add rsp, 0x18
    0xc3, // 101b ret
];

/// `mov dword [rsp + 8], 5; mov rbx, rdi; lea rdi, [rsp + 8]; call rsi; call rbx; mov eax,
/// [rsp + 8]`: an earlier call is handed the slot's address and may keep it.
const READ_BACK_PAST_AN_INDIRECT_CALL_AFTER_THE_SLOT_ESCAPED: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov dword [rsp + 8], 5
    0x48, 0x89, 0xfb, // 100c mov rbx, rdi
    0x48, 0x8d, 0x7c, 0x24, 0x08, // 100f lea rdi, [rsp + 8]
    0xff, 0xd6, // 1014 call rsi
    0xff, 0xd3, // 1016 call rbx
    0x8b, 0x44, 0x24, 0x08, // 1018 mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 101c add rsp, 0x18
    0xc3, // 1020 ret
];

/// `mov dword [rsp + 8], 5; lea rax, [rsp + 8]; mov [0x2000], rax; call rdi; mov eax, [rsp + 8]`:
/// the slot's address is stored to a global before the call.
const READ_BACK_PAST_AN_INDIRECT_CALL_AFTER_A_GLOBAL_HOLDS_THE_SLOT: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov dword [rsp + 8], 5
    0x48, 0x8d, 0x44, 0x24, 0x08, // 100c lea rax, [rsp + 8]
    0x48, 0x89, 0x04, 0x25, 0x00, 0x20, 0x00, 0x00, // 1011 mov [0x2000], rax
    0xff, 0xd7, // 1019 call rdi
    0x8b, 0x44, 0x24, 0x08, // 101b mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 101f add rsp, 0x18
    0xc3, // 1023 ret
];

/// Frame isolation lets a call write a slot whose address the function exposed: handed to it, to
/// an earlier call or stored to a global, the slot is read back as memory (D471, default-deny).
#[test]
fn a_slot_an_indirect_call_may_reach_through_an_exposed_address_stays_a_load() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let fixtures = [
        (READ_BACK_PAST_AN_INDIRECT_CALL_HANDED_THE_SLOT, "handed"),
        (
            READ_BACK_PAST_AN_INDIRECT_CALL_AFTER_THE_SLOT_ESCAPED,
            "escaped",
        ),
        (
            READ_BACK_PAST_AN_INDIRECT_CALL_AFTER_A_GLOBAL_HOLDS_THE_SLOT,
            "global",
        ),
    ];
    for (bytes, name) in fixtures {
        let program = Fixture {
            bytes: bytes.to_vec(),
            name,
        };
        let response = decompile(&machine.target(), &program, BASE).expect("decompile");
        let text = response.output.text();
        assert!(text.contains("r2sleigh_load_u32("), "{name}: {text}");
        assert!(
            !text.contains("return r2sleigh_carrier_u32(5)"),
            "{name}: {text}"
        );
    }
}

/// `mov dword [rsp - 16], 5; call rdi; mov eax, [rsp - 16]`: the place lies below the call's
/// pointer, where its return address and its callee's frame go.
const READ_BACK_BELOW_AN_INDIRECT_CALLS_POINTER: &[u8] = &[
    0xc7, 0x44, 0x24, 0xf0, 0x05, 0x00, 0x00, 0x00, // 1000 mov dword [rsp - 0x10], 5
    0xff, 0xd7, // 1008 call rdi
    0x8b, 0x44, 0x24, 0xf0, // 100a mov eax, [rsp - 0x10]
    0xc3, // 100e ret
];

/// Every call writes below its own pointer, so a place there is read back as memory, never the
/// 5 stored before the call (D427).
#[test]
fn a_place_below_an_unstated_calls_pointer_stays_a_load() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes: READ_BACK_BELOW_AN_INDIRECT_CALLS_POINTER.to_vec(),
        name: "read_back_below_an_indirect_calls_pointer",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(text.contains("r2sleigh_load_u32("), "{text}");
    assert!(!text.contains("r2sleigh_carrier_u32(5)"), "{text}");
}

/// `mov qword [rsp - 8], 5; call leaf; mov rax, [rsp - 8]`, where `leaf` is `ret`.
const READ_BACK_WHERE_A_STATED_CALL_PUSHES: &[u8] = &[
    0x48, 0xc7, 0x44, 0x24, 0xf8, 0x05, 0x00, 0x00, 0x00, // 1000 mov qword [rsp - 8], 5
    0xe8, 0x12, 0x00, 0x00, 0x00, // 1009 call 0x1020
    0x48, 0x8b, 0x44, 0x24, 0xf8, // 100e mov rax, [rsp - 8]
    0xc3, // 1013 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1014
    0xc3, // 1020 leaf: ret
];

/// A callee stating no write still has its return address pushed where the place is, so the
/// load stays memory (D427).
#[test]
fn a_place_a_stated_calls_push_overwrites_stays_a_load() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes: READ_BACK_WHERE_A_STATED_CALL_PUSHES.to_vec(),
        name: "read_back_where_a_stated_call_pushes",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(text.contains("r2sleigh_load_u64("), "{text}");
    assert!(!text.contains("r2sleigh_carrier_u64(5)"), "{text}");
}

/// `mov dword [rsp + 8], 5; call clear; mov eax, [rsp + 8]`, where `clear` (no parameters) writes
/// `[rsp + 0x10]` on its entry pointer: the caller's slot.
const READ_BACK_PAST_A_CALLEE_WRITING_ITS_CALLERS_FRAME: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov dword [rsp + 8], 5
    0xe8, 0x0f, 0x00, 0x00, 0x00, // 100c call 0x1020
    0x8b, 0x44, 0x24, 0x08, // 1011 mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 1015 add rsp, 0x18
    0xc3, // 1019 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 101a
    0xc7, 0x44, 0x24, 0x10, 0x00, 0x00, 0x00, 0x00, // 1020 clear: mov dword [rsp + 0x10], 0
    0xc3, // 1028 ret
];

/// A stated callee may write incoming stack bytes its parameters do not cover: the slot it writes
/// is read back as memory, never the 5 stored before the call (D376, default-deny).
#[test]
fn a_place_a_stated_callee_writes_above_its_arguments_stays_a_load() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes: READ_BACK_PAST_A_CALLEE_WRITING_ITS_CALLERS_FRAME.to_vec(),
        name: "read_back_past_a_callee_writing_its_callers_frame",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("r2sleigh_carrier_u32(5)"), "{text}");
    assert!(!text.contains("return 5"), "{text}");
}

/// The root of [`READ_BACK_PAST_A_CALLEE_WRITING_ITS_CALLERS_FRAME`] calls `middle` (`call clear;
/// mov eax, 7; ret`), and `clear` writes `[rsp + 0x18]` on its entry pointer: the root's slot.
const READ_BACK_PAST_A_CALLEE_WHOSE_CALLEE_WRITES_ITS_FRAME: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov dword [rsp + 8], 5
    0xe8, 0x0f, 0x00, 0x00, 0x00, // 100c call 0x1020
    0x8b, 0x44, 0x24, 0x08, // 1011 mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 1015 add rsp, 0x18
    0xc3, // 1019 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 101a
    0xe8, 0x0b, 0x00, 0x00, 0x00, // 1020 middle: call 0x1030
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1025 mov eax, 7
    0xc3, // 102a ret
    0x90, 0x90, 0x90, 0x90, 0x90, // 102b
    0xc7, 0x44, 0x24, 0x18, 0x00, 0x00, 0x00, 0x00, // 1030 clear: mov dword [rsp + 0x18], 0
    0xc3, // 1038 ret
];

/// `middle` writes nothing above its entry pointer itself, but its call to `clear` may: its
/// statement bounds no write, so the root reads its slot back as memory (D377, default-deny).
#[test]
fn a_place_a_callees_callee_writes_stays_a_load() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes: READ_BACK_PAST_A_CALLEE_WHOSE_CALLEE_WRITES_ITS_FRAME.to_vec(),
        name: "read_back_past_a_callee_whose_callee_writes_its_frame",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("r2sleigh_carrier_u32(5)"), "{text}");
    assert!(!text.contains("return 5"), "{text}");
}

/// `f` writes `[rsp + 0x100000]` and calls itself while `edi` is not zero; the root stores 5 at
/// `[rsp + 8]`, calls `f` and reloads it.
const READ_BACK_PAST_A_SELF_CALL_WHOSE_WRITES_MOVE: &[u8] = &[
    0xc7, 0x84, 0x24, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
    0x00, // 1000 f: mov dword [rsp + 0x100000], 0
    0x85, 0xff, // 100b test edi, edi
    0x74, 0x05, // 100d je 0x1014
    0xe8, 0xec, 0xff, 0xff, 0xff, // 100f call 0x1000
    0xc3, // 1014 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1015
    0x48, 0x83, 0xec, 0x18, // 1020 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1024 mov dword [rsp + 8], 5
    0xe8, 0xcf, 0xff, 0xff, 0xff, // 102c call 0x1000
    0x8b, 0x44, 0x24, 0x08, // 1031 mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 1035 add rsp, 0x18
    0xc3, // 1039 ret
];

/// Each round of `f`'s own writes moves them 8 bytes: the fixpoint would run 131,072 rounds, so
/// two rounds that disagree bound nothing and the root's slot stays a load (D377, default-deny).
#[test]
fn a_self_call_whose_writes_move_each_round_bounds_nothing() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes: READ_BACK_PAST_A_SELF_CALL_WHOSE_WRITES_MOVE.to_vec(),
        name: "read_back_past_a_self_call_whose_writes_move",
    };
    let started = std::time::Instant::now();
    let response = decompile(&machine.target(), &program, BASE + 0x20).expect("decompile");
    let text = response.output.text();
    stays_unfolded(text);
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
}

/// A fixture whose program states more entries than `BASE`: a branch to one is a tail transfer.
struct Entered {
    fixture: Fixture,
    entries: &'static [u64],
}

impl r2engine::body::Bytes for Entered {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        self.fixture.read(vaddr, max)
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        self.fixture.region(vaddr)
    }
}

impl r2engine::body::Program for Entered {
    fn is_entry(&self, vaddr: u64) -> bool {
        vaddr == BASE || self.entries.contains(&vaddr)
    }
}

impl AloneProgram for Entered {
    fn holds_static_data(&self, vaddr: u64) -> bool {
        self.fixture.holds_static_data(vaddr)
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        self.fixture.extents()
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.fixture.name_at(vaddr)
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.fixture.import_at(vaddr)
    }
}

impl Program for Entered {}

/// What `machine` renders of `BASE` in `bytes`, with `entries` stated as functions.
fn rendered_entered(
    machine: &Machine,
    bytes: &[u8],
    entries: &'static [u64],
    name: &'static str,
) -> String {
    let mut bytes = bytes.to_vec();
    bytes.resize(bytes.len() + 16, 0x90);
    let program = Entered {
        fixture: Fixture { bytes, name },
        entries,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    response.output.text().to_owned()
}

/// `mov dword [rsp + 8], 5; call f; mov eax, [rsp + 8]`, where `f: jmp clear` and `clear` writes
/// `[rsp + 0x10]` on its entry pointer, the caller's slot.
const READ_BACK_PAST_A_TAIL_TO_A_WRITER: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov dword [rsp + 8], 5
    0xe8, 0x0f, 0x00, 0x00, 0x00, // 100c call 0x1020
    0x8b, 0x44, 0x24, 0x08, // 1011 mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 1015 add rsp, 0x18
    0xc3, // 1019 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 101a
    0xe9, 0x0b, 0x00, 0x00, 0x00, // 1020 f: jmp 0x1030
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1025
    0xc7, 0x44, 0x24, 0x10, 0x00, 0x00, 0x00, 0x00, // 1030 clear: mov dword [rsp + 0x10], 0
    0xc3, // 1038 ret
];

/// A tail transfer's callee writes what the body writes: `f` states no bound where `clear` is
/// unstated to it, so the slot is read back as memory, never the 5 (D381, default-deny).
#[test]
fn a_place_a_tail_callee_writes_stays_a_load() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let text = rendered_entered(
        &machine,
        READ_BACK_PAST_A_TAIL_TO_A_WRITER,
        &[0x1030],
        "tail",
    );
    assert!(text.contains("r2sleigh_load_u32("), "{text}");
    assert!(!text.contains("r2sleigh_carrier_u32(5)"), "{text}");
}

/// `f: test edi, edi; je clear; ret`: a conditional transfer to another entry the source names
/// no site for still leaves the body, and its callee may write the caller's slot (D381).
#[test]
fn a_place_a_conditional_tail_callee_writes_stays_a_load() {
    let mut bytes = READ_BACK_PAST_A_TAIL_TO_A_WRITER.to_vec();
    bytes[0x20..0x25].copy_from_slice(&[0x85, 0xff, 0x74, 0x0c, 0xc3]);
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let text = rendered_entered(&machine, &bytes, &[0x1030], "conditional_tail");
    assert!(text.contains("r2sleigh_load_u32("), "{text}");
    assert!(!text.contains("r2sleigh_carrier_u32(5)"), "{text}");
}

/// AArch64: `str w8, [sp, #8]; bl f; ldr w0, [sp, #8]`, where `f: b clear` and `clear` writes
/// `[sp, #8]` on its entry pointer, the caller's slot.
const ARM_READ_BACK_PAST_A_TAIL_TO_A_WRITER: &[u8] = &[
    0xff, 0x83, 0x00, 0xd1, // 1000 sub sp, sp, #0x20
    0xfd, 0x7b, 0x01, 0xa9, // 1004 stp x29, x30, [sp, #0x10]
    0xa8, 0x00, 0x80, 0x52, // 1008 mov w8, #5
    0xe8, 0x0b, 0x00, 0xb9, // 100c str w8, [sp, #8]
    0x05, 0x00, 0x00, 0x94, // 1010 bl 0x1024
    0xe0, 0x0b, 0x40, 0xb9, // 1014 ldr w0, [sp, #8]
    0xfd, 0x7b, 0x41, 0xa9, // 1018 ldp x29, x30, [sp, #0x10]
    0xff, 0x83, 0x00, 0x91, // 101c add sp, sp, #0x20
    0xc0, 0x03, 0x5f, 0xd6, // 1020 ret
    0x03, 0x00, 0x00, 0x14, // 1024 f: b 0x1030
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, // 1028 nop; nop
    0xff, 0x0b, 0x00, 0xb9, // 1030 clear: str wzr, [sp, #8]
    0xc0, 0x03, 0x5f, 0xd6, // 1034 ret
];

#[test]
fn an_aarch64_place_a_tail_callee_writes_stays_a_load() {
    let machine = Machine::on("aarch64", "aarch64", 64, Platform::Linux);
    let text = rendered_entered(
        &machine,
        ARM_READ_BACK_PAST_A_TAIL_TO_A_WRITER,
        &[0x1030],
        "arm_tail",
    );
    assert!(text.contains("r2sleigh_load_u32("), "{text}");
    assert!(!text.contains("r2sleigh_carrier_u32(5)"), "{text}");
}

/// `f: mov qword [rsp + 8], 0x2a; jmp g`, where `g` returns its first stack parameter: the tail
/// hands `g` the pointer it found, so the argument sits at `g`'s own entry offset.
const TAIL_PASSING_A_STACK_ARGUMENT: &[u8] = &[
    0x48, 0xc7, 0x44, 0x24, 0x08, 0x2a, 0x00, 0x00, 0x00, // 1000 mov qword [rsp + 8], 0x2a
    0xe9, 0x12, 0x00, 0x00, 0x00, // 1009 jmp 0x1020
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, 0x90, // 100e
    0x48, 0x8b, 0x44, 0x24, 0x08, // 1020 g: mov rax, [rsp + 8]
    0x48, 0x01, 0xf8, 0x48, 0x01, 0xf0, 0x48, 0x01, 0xd0, // 1025 add rax, rdi; rsi; rdx
    0x48, 0x01, 0xc8, 0x4c, 0x01, 0xc0, 0x4c, 0x01, 0xc8, // 102e add rax, rcx; r8; r9
    0xc3, // 1037 ret
];

/// A minted call site keeps the callee's own coordinate of each stack argument: a tail transfer,
/// which records no restore, reads the 42 at `g`'s entry + 8, never its return address (D386).
#[test]
fn a_tail_transfer_reads_a_stack_argument_at_the_callees_own_offset() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let text = rendered_entered(
        &machine,
        TAIL_PASSING_A_STACK_ARGUMENT,
        &[0x1020],
        "tail_arg",
    );
    assert!(
        text.contains("fcn_1020(arg0, arg1, arg2, arg3, arg4, arg5, 42)"),
        "{text}"
    );
}

/// `mov dword [rsp + 8], 5; call rec; mov eax, [rsp + 8]`, where `rec` writes `[rsp + 0x18]`
/// after calling itself one address lower: only the recursion reaches the caller's slot.
const READ_BACK_PAST_A_RECURSIVE_WRITER: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov dword [rsp + 8], 5
    0xbf, 0x03, 0x00, 0x00, 0x00, // 100c mov edi, 3
    0xe8, 0x0a, 0x00, 0x00, 0x00, // 1011 call 0x1020
    0x8b, 0x44, 0x24, 0x08, // 1016 mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 101a add rsp, 0x18
    0xc3, 0x90, // 101e ret
    0x85, 0xff, // 1020 rec: test edi, edi
    0x74, 0x07, // 1022 je 0x102b
    0xff, 0xcf, // 1024 dec edi
    0xe8, 0xf5, 0xff, 0xff, 0xff, // 1026 call 0x1020
    0xc7, 0x44, 0x24, 0x18, 0x00, 0x00, 0x00, 0x00, // 102b mov dword [rsp + 0x18], 0
    0xc3, // 1033 ret
];

/// A self call writes the body's own incoming writes, each level one address lower: the least
/// fixpoint reaches the caller's slot, which stays a load (D377's own writes, default-deny).
#[test]
fn a_place_only_a_recursion_writes_stays_a_load() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let text = rendered_entered(
        &machine,
        READ_BACK_PAST_A_RECURSIVE_WRITER,
        &[],
        "recursive",
    );
    stays_unfolded(&text);
}

/// The root's slot holding 5 is never read back as 5 past a self-recursive callee's writes (D377):
/// its result loads it, or is a residual where the exact callee leaves the float lane too (D693).
fn stays_unfolded(text: &str) {
    assert!(text.contains("(uint32_t)5U)"), "{text}");
    assert!(!text.contains("r2sleigh_carrier_u32(5)"), "{text}");
    assert!(!text.contains("return 5"), "{text}");
    assert!(
        text.contains("r2sleigh_load_u32(") || text.contains("the result is unproven (Ambiguous)"),
        "{text}"
    );
}

/// `READ_BACK_PAST_A_RECURSIVE_WRITER` with the self call made above the entry pointer: each
/// level writes higher, past any bound, so the caller's slot above `rec`'s store stays a load.
const READ_BACK_PAST_A_RECURSION_ABOVE_ITS_SPEND: &[u8] = &[
    0x48, 0x83, 0xec, 0x28, // 1000 sub rsp, 0x28
    0xc7, 0x44, 0x24, 0x18, 0x05, 0x00, 0x00, 0x00, // 1004 mov dword [rsp + 0x18], 5
    0xbf, 0x03, 0x00, 0x00, 0x00, // 100c mov edi, 3
    0xe8, 0x0a, 0x00, 0x00, 0x00, // 1011 call 0x1020
    0x8b, 0x44, 0x24, 0x18, // 1016 mov eax, [rsp + 0x18]
    0x48, 0x83, 0xc4, 0x28, // 101a add rsp, 0x28
    0xc3, 0x90, // 101e ret
    0x85, 0xff, // 1020 rec: test edi, edi
    0x74, 0x0f, // 1022 je 0x1033
    0xff, 0xcf, // 1024 dec edi
    0x48, 0x83, 0xc4, 0x10, // 1026 add rsp, 0x10
    0xe8, 0xf1, 0xff, 0xff, 0xff, // 102a call 0x1020
    0x48, 0x83, 0xec, 0x10, // 102f sub rsp, 0x10
    0xc7, 0x44, 0x24, 0x18, 0x00, 0x00, 0x00, 0x00, // 1033 mov dword [rsp + 0x18], 0
    0xc3, // 103b ret
];

#[test]
fn a_place_a_recursion_above_its_spend_writes_stays_a_load() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let bytes = READ_BACK_PAST_A_RECURSION_ABOVE_ITS_SPEND;
    let text = rendered_entered(&machine, bytes, &[], "recursive_above");
    stays_unfolded(&text);
}
/// A body that returns and stores the guard without checking it is no prologue the bytes prove.
#[test]
fn an_unchecked_canary_in_a_function_that_returns_stays() {
    let mut bytes = CANARY_CHECKED[..0x14].to_vec();
    bytes.extend([0x48, 0x83, 0xc4, 0x18, 0xc3]); // 1014 add rsp, 0x18; ret
    bytes.resize(0x30, 0x90);
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes,
        name: "canary_unchecked_returning",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(!output.contains("compiler-inserted"), "{output}");
    assert!(response.premises.is_empty(), "{:?}", response.premises);
}

/// gcc -O0's `rbx` save, reloaded through the frame base before `leave` (bzip2 -O0 `mapSuffix`):
/// no `rsp` phi meets the reload, and each edge hands it one offset (hand audit 3.8.5).
const SAVE_RELOADED_THROUGH_THE_FRAME_BASE: &[u8] = &[
    0x55, // 1000 push rbp
    0x48, 0x89, 0xe5, // 1001 mov rbp, rsp
    0x53, // 1004 push rbx
    0x48, 0x83, 0xec, 0x18, // 1005 sub rsp, 0x18
    0x89, 0xfb, // 1009 mov ebx, edi
    0x85, 0xff, // 100b test edi, edi
    0x74, 0x05, // 100d je 0x1014
    0xe8, 0x1c, 0x00, 0x00, 0x00, // 100f call 0x1030
    0x89, 0xd8, // 1014 mov eax, ebx
    0x48, 0x8b, 0x5d, 0xf8, // 1016 mov rbx, [rbp - 8]
    0xc9, // 101a leave
    0xc3, // 101b ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 101c padding
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1026 padding
    0xc3, // 1030 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
];

#[test]
fn a_save_reloaded_through_the_frame_base_is_the_frames() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes: SAVE_RELOADED_THROUGH_THE_FRAME_BASE.to_vec(),
        name: "save_through_frame_base",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(!output.contains("RBX_0"), "{output}");
    assert!(!output.contains("held from entry"), "{output}");
    assert!(!output.contains("r2sleigh_store"), "{output}");
}

/// AAPCS64 6.1.2 keeps `v8` bytes 0..8: `str d8` and `ldr d8` around a call handed a frame address
/// are a lane's save and restore, which bound what the address reaches (hand audit 3.8.6).
const LANE_SAVED: &[u8] = &[
    0xfd, 0x7b, 0xbd, 0xa9, // 1000 stp x29, x30, [sp, #-48]!
    0xfd, 0x03, 0x00, 0x91, // 1004 mov x29, sp
    0xe8, 0x0b, 0x00, 0xfd, // 1008 str d8, [sp, #16]
    0x28, 0x40, 0x60, 0x1e, // 100c fmov d8, d1
    0xe0, 0x63, 0x00, 0x91, // 1010 add x0, sp, #24
    0x04, 0x00, 0x00, 0x94, // 1014 bl 0x1024
    0xe8, 0x0b, 0x40, 0xfd, // 1018 ldr d8, [sp, #16]
    0xfd, 0x7b, 0xc3, 0xa8, // 101c ldp x29, x30, [sp], #48
    0xc0, 0x03, 0x5f, 0xd6, // 1020 ret
    0x1f, 0x00, 0x00, 0xf9, // 1024 str xzr, [x0]
    0x20, 0x00, 0x80, 0x52, // 1028 mov w0, #1
    0xc0, 0x03, 0x5f, 0xd6, // 102c ret
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, // 1030 nop; nop
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, // 1038 nop; nop
];

#[test]
fn a_saved_vector_lane_is_the_frames() {
    let machine = Machine::on("aarch64", "aarch64", 64, Platform::Linux);
    let program = Fixture {
        bytes: LANE_SAVED.to_vec(),
        name: "lane_saved",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    let proof = (output.lines())
        .find(|line| line.contains("r2dec proof:"))
        .unwrap_or_else(|| panic!("a proof line: {output}"));
    assert!(!proof.contains("residual"), "{output}");
    assert!(!output.contains("r2sleigh_store"), "{output}");
}

/// The failure path calls a function that returns, so nothing proves the check is a protector.
#[test]
fn a_check_whose_failure_returns_is_not_decided() {
    let bytes = CANARY_CHECKED.to_vec();
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes,
        name: "canary_returning_failure",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("FS_OFFSET_0"), "{output}");
    assert!(!output.contains("compiler-inserted"), "{output}");
}

/// A fixture whose program states that the pointer held at one slot is a function that never returns.
struct HaltingSlot {
    fixture: Fixture,
    slot: u64,
}

impl r2engine::body::Bytes for HaltingSlot {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        self.fixture.read(vaddr, max)
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        self.fixture.region(vaddr)
    }
}

impl r2engine::body::Program for HaltingSlot {
    fn is_entry(&self, vaddr: u64) -> bool {
        self.fixture.is_entry(vaddr)
    }

    fn exit_through(&self, slot: u64) -> Option<r2engine::discovery::Never> {
        // `exit`'s cited row states it never returns.
        let rows = r2abi::LibraryRows::embedded(r2abi::CLibrary::Glibc);
        let exit = rows.find(r2abi::CLibrary::Glibc.scope(), "exit")?;
        let citation = r2engine::discovery::Citation::of(exit)?;
        (slot == self.slot).then(|| r2engine::discovery::Never::cited(citation))
    }
}

impl AloneProgram for HaltingSlot {
    fn holds_static_data(&self, vaddr: u64) -> bool {
        self.fixture.holds_static_data(vaddr)
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        self.fixture.extents()
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.fixture.name_at(vaddr)
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.fixture.import_at(vaddr)
    }
}

impl Program for HaltingSlot {}

/// `CANARY_CHECKED` with the failure called through a slot, as `-fno-plt` calls `__stack_chk_fail`.
const CANARY_CHECKED_THROUGH_A_SLOT: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00, // 1004 mov rax, fs:[0x28]
    0x48, 0x89, 0x44, 0x24, 0x08, // 100d mov [rsp+8], rax
    0x31, 0xc0, // 1012 xor eax, eax
    0x48, 0x8b, 0x54, 0x24, 0x08, // 1014 mov rdx, [rsp+8]
    0x64, 0x48, 0x2b, 0x14, 0x25, 0x28, 0x00, 0x00, 0x00, // 1019 sub rdx, fs:[0x28]
    0x75, 0x05, // 1022 jne 0x1029
    0x48, 0x83, 0xc4, 0x18, // 1024 add rsp, 0x18
    0xc3, // 1028 ret
    0xff, 0x15, 0x11, 0x00, 0x00, 0x00, // 1029 call [rip+0x11], the slot at 0x1040
    0xc3, // 102f ret, reached only if the slot's function comes back
];

/// The failure path is a call through a slot the program says never returns, which is as much a
/// call that does not come back as a direct one: the check is decided the same.
#[test]
fn a_stack_protector_check_whose_failure_calls_through_a_slot_is_decided() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = HaltingSlot {
        fixture: Fixture {
            bytes: CANARY_CHECKED_THROUGH_A_SLOT.to_vec(),
            name: "canary_through_a_slot",
        },
        slot: 0x1040,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(thread_pointer_versions(output).is_empty(), "{output}");
    assert!(
        output.contains("return r2sleigh_carrier_u32(0);"),
        "{output}"
    );
    assert!(output.contains("compiler-inserted"), "{output}");
    assert!(!output.contains("assuming ub-free"), "{output}");
    // A slot the program says nothing about may come back, and then nothing proves a protector.
    let silent = Fixture {
        bytes: CANARY_CHECKED_THROUGH_A_SLOT.to_vec(),
        name: "canary_through_a_slot",
    };
    let response = decompile(&machine.target(), &silent, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("FS_OFFSET_0"), "{output}");
    assert!(!output.contains("compiler-inserted"), "{output}");
}

/// `CANARY_CHECKED` with the failure path `call`, then `jmp rax`: the call may come back and the
/// block's only exit is the jump, so no call ends it and nothing proves a protector.
fn check_failing_through_a_call_then_a_jump(call: &[u8], name: &'static str) {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let mut bytes = CANARY_CHECKED_THROUGH_A_SLOT[..0x29].to_vec();
    bytes.extend(call);
    bytes.extend([0xff, 0xe0]); // jmp rax
    let response = decompile(&machine.target(), &Fixture { bytes, name }, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("FS_OFFSET_0"), "{output}");
    assert!(!output.contains("compiler-inserted"), "{output}");
}

#[test]
fn a_check_whose_failure_calls_through_a_slot_and_then_jumps_is_not_decided() {
    check_failing_through_a_call_then_a_jump(&[0xff, 0x15, 0x11, 0x00, 0x00, 0x00], "slot_jump");
}

#[test]
fn a_check_whose_failure_calls_and_then_jumps_is_not_decided() {
    check_failing_through_a_call_then_a_jump(&[0xe8, 0x0c, 0x00, 0x00, 0x00], "call_jump");
}

/// `if (edi == 0) goto done; call [slot]; done: ret`, the slot at 0x1040.
const CALL_THROUGH_A_SLOT_BEFORE_A_JOIN: &[u8] = &[
    0x85, 0xff, // 1000 test edi, edi
    0x74, 0x06, // 1002 je 0x100a
    0xff, 0x15, 0x36, 0x00, 0x00, 0x00, // 1004 call [rip+0x36], the slot at 0x1040
    0xc3, // 100a ret, which the jump reaches
];

/// The program states the slot's function never returns, so the join after the call is reached
/// only by the jump: nothing returns a value on the call's path.
#[test]
fn a_call_through_a_halting_slot_has_no_edge_to_the_join_after_it() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = HaltingSlot {
        fixture: Fixture {
            bytes: CALL_THROUGH_A_SLOT_BEFORE_A_JOIN.to_vec(),
            name: "halting_slot_before_join",
        },
        slot: 0x1040,
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let output = response.output.text();
    // One return: XMM0's entry byte reaches it, so its value is the one residual (D208).
    let returns = (output.lines())
        .filter(|line| line.trim_start().starts_with("return"))
        .collect::<Vec<_>>();
    assert_eq!(returns.len(), 1, "{output}");
    assert!(returns[0].contains("r2sleigh_residual_u64("), "{output}");
    assert_eq!(output.matches("residual_u64(").count(), 1, "{output}");
    assert!(
        output.contains("the result is unproven (EntryInput)"),
        "{output}"
    );
}

/// `mul_div` from `tests/gold/review.c` at gcc -O0: `a * 7 / b + a % b`, with
/// `a` and `b` spilled to the frame and reloaded for each division.
const DIVIDE_AFTER_RELOAD: &[u8] = &[
    0xf3, 0x0f, 0x1e, 0xfa, // 1000 endbr64
    0x55, // 1004 push rbp
    0x48, 0x89, 0xe5, // 1005 mov rbp, rsp
    0x48, 0x89, 0x7d, 0xf8, // 1008 mov [rbp-8], rdi
    0x48, 0x89, 0x75, 0xf0, // 100c mov [rbp-0x10], rsi
    0x48, 0x83, 0x7d, 0xf0, 0x00, // 1010 cmp qword [rbp-0x10], 0
    0x75, 0x07, // 1015 jne 0x101e
    0xb8, 0x00, 0x00, 0x00, 0x00, // 1017 mov eax, 0
    0xeb, 0x27, // 101c jmp 0x1045
    0x48, 0x8b, 0x55, 0xf8, // 101e mov rdx, [rbp-8]
    0x48, 0x89, 0xd0, // 1022 mov rax, rdx
    0x48, 0xc1, 0xe0, 0x03, // 1025 shl rax, 3
    0x48, 0x29, 0xd0, // 1029 sub rax, rdx
    0x48, 0x99, // 102c cqo
    0x48, 0xf7, 0x7d, 0xf0, // 102e idiv qword [rbp-0x10]
    0x48, 0x89, 0xc1, // 1032 mov rcx, rax
    0x48, 0x8b, 0x45, 0xf8, // 1035 mov rax, [rbp-8]
    0x48, 0x99, // 1039 cqo
    0x48, 0xf7, 0x7d, 0xf0, // 103b idiv qword [rbp-0x10]
    0x48, 0x89, 0xd0, // 103f mov rax, rdx
    0x48, 0x01, 0xc8, // 1042 add rax, rcx
    0x5d, // 1045 pop rbp
    0xc3, // 1046 ret
];

/// The second division's dividend is `a` reloaded from its slot, and `cqo`
/// then writes the reload's sign into `rdx`, which the slot's variable also
/// holds. Read through that variable after the sign was written into it, the
/// reload is stale: the remainder divided the sign word by `b` twice over and
/// returned `a * 7 / b` plus nonsense. Either the reload reads its own value --
/// promotion makes the home a variable, so there is no reload left -- or the
/// reaching-values check gives it a variable of its own; whichever, the
/// function computes what the machine does, which is what is run here.
#[test]
fn a_reload_read_after_its_variable_is_overwritten_gets_a_variable_of_its_own() {
    let text = rendered(DIVIDE_AFTER_RELOAD, "mul_div");
    run_rendered(
        "mul_div",
        &[&text],
        r#"int main(void) {
    const int64_t cases[][2] = {{7, 3}, {-7, 3}, {100, -9}, {0, 5}, {5, 0}, {-1, 1}};
    for (int i = 0; i < 6; i++) {
        int64_t a = cases[i][0], b = cases[i][1];
        int64_t want = b == 0 ? 0 : a * 7 / b + a % b;
        if ((int64_t)mul_div((uint64_t)a, (uint64_t)b) != want) {
            return 1 + i;
        }
    }
    return 0;
}"#,
    );
}

/// `rbx` pushed and popped around a frame whose buffer is indexed by a byte
/// nothing bounds below 0xf8: the index's reach covers the slot `rbx` is saved
/// in, and the return address beyond it.
const SAVE_BESIDE_AN_INDEXED_BUFFER: &[u8] = &[
    0x53, // 1000 push rbx
    0x48, 0x83, 0xec, 0x60, // 1001 sub rsp, 0x60
    0x89, 0xf8, // 1005 mov eax, edi
    0x25, 0xf8, 0x00, 0x00, 0x00, // 1007 and eax, 0xf8
    0x40, 0x88, 0x34, 0x04, // 100c mov [rsp+rax], sil
    0x0f, 0xb6, 0x04, 0x24, // 1010 movzx eax, byte [rsp]
    0x48, 0x83, 0xc4, 0x60, // 1014 add rsp, 0x60
    0x5b, // 1018 pop rbx
    0xc3, // 1019 ret
];

/// The convention makes the callee put `rbx` back, and it puts it back from
/// the slot it pushed it to, so no store of the program's lands there: that
/// slot is the compiler's, however far the buffer's index is proved to reach.
/// Before the save was evidence an object ends there, the buffer's recovered
/// extent absorbed it, and the push rendered as a store of `rbx`'s entry
/// value into the buffer, a residual held from entry.
#[test]
fn a_register_saved_beside_an_indexed_buffer_is_no_store_of_the_program() {
    let text = rendered(SAVE_BESIDE_AN_INDEXED_BUFFER, "indexed_store");
    // rbx's entry value would be a residual, or legacy's `RBX_0`; the one store is of `sil`, the second parameter.
    assert!(!text.contains("r2sleigh_residual"), "{text}");
    assert!(!text.contains("RBX_0"), "{text}");
    let parameters = common::parameters(&text);
    assert_eq!(parameters.len(), 2, "{text}");
    let stored = &parameters[1].1;
    let stores = text
        .lines()
        .skip(1)
        .filter(|line| {
            let line = line.trim_end();
            line.ends_with(&format!("{stored};")) || line.ends_with(&format!("{stored});"))
        })
        .count();
    assert_eq!(stores, 1, "{text}");
}

/// gcc -O1 `bool_relay(m, n)`: `setg al` writes one byte of RAX, and the
/// only reader keeps that byte (`or %ecx,%eax` then `movzbl %al`).
const SETCC_INTO_AN_ENTRY_REGISTER: &[u8] = &[
    0xf3, 0x0f, 0x1e, 0xfa, // 1000 endbr64
    0x85, 0xff, // 1004 test edi, edi
    0x0f, 0x9f, 0xc0, // 1006 setg al
    0x85, 0xf6, // 1009 test esi, esi
    0x0f, 0x9f, 0xc1, // 100b setg cl
    0x84, 0xc0, // 100e test al, al
    0x74, 0x09, // 1010 je 0x101b
    0xba, 0x02, 0x00, 0x00, 0x00, // 1012 mov edx, 2
    0x84, 0xc9, // 1017 test cl, cl
    0x75, 0x05, // 1019 jne 0x1020
    0x09, 0xc8, // 101b or eax, ecx
    0x0f, 0xb6, 0xd0, // 101d movzx edx, al
    0x89, 0xd0, // 1020 mov eax, edx
    0xc3, // 1022 ret
];

/// The seven bytes `setg al` leaves in RAX are the caller's, and nothing
/// reads them: the demanded-bytes fact says the INSERT reads none of its
/// base, so the entry value of RAX is no input and nothing renders a read of
/// a value no statement assigned. Before, it rendered as a residual trap.
#[test]
fn a_lane_write_whose_other_bytes_nobody_reads_does_not_read_them() {
    let text = rendered(SETCC_INTO_AN_ENTRY_REGISTER, "bool_relay");
    assert!(!text.contains("r2sleigh_residual"), "{text}");
    run_rendered(
        "bool_relay",
        &[&text],
        r#"int main(void) {
    const int cases[][2] = {{1, 1}, {1, 0}, {0, 1}, {0, 0}, {-3, 4}, {5, -2}};
    for (int i = 0; i < 6; i++) {
        int m = cases[i][0], n = cases[i][1];
        int a = m > 0, b = n > 0;
        int want = (a && b) ? 2 : (a || b) ? 1 : 0;
        if ((int)bool_relay(m, n) != want) {
            return 1 + i;
        }
    }
    return 0;
}"#,
    );
}

/// `mov rdi, rsi; call 0x1010; ret`, and at 0x1010 `mov rax, rdi; ret`.
const COPY_INTO_AN_ARGUMENT: &[u8] = &[
    0x48, 0x89, 0xf7, // 0x1000 mov rdi, rsi
    0xe8, 0x08, 0x00, 0x00, 0x00, // 0x1003 call 0x1010
    0xc3, // 0x1008 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // padding to 0x1010
    0x48, 0x89, 0xf8, // 0x1010 mov rax, rdi
    0xc3, // 0x1013 ret
];

/// Copy forwarding leaves both of the call's reads naming `rsi`'s value. No statement bounds the
/// undeclared import's reads, so neither read is ignored (D283, default-deny).
#[test]
fn a_call_reading_the_value_its_copied_argument_carried_reads_it() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = ImportCaller {
        bytes: COPY_INTO_AN_ARGUMENT,
        stub: 0x1010,
    };
    let prepared = r2engine::native::prepared(&machine.target(), &program, BASE).expect("prepared");
    let artifact: &r2ssa::SsaArtifact = prepared.artifact();
    let graph = artifact.graph();
    let calls = &artifact.facts().boundaries.calls;
    let call = calls.values().next().expect("the call");
    let r2ssa::SourceCallArgumentValue::Value(passed) = call
        .arguments
        .first()
        .unwrap_or_else(|| panic!("{call:#?}\n{}", artifact.dump()))
        .value
    else {
        panic!("the first argument is a value: {call:#?}");
    };
    let passed = &graph.value(passed).expect("a value").var;
    let Some(SSAOp::Copy { src, .. }) = graph.defining_op(passed) else {
        panic!("the argument is the copy: {passed:?}");
    };
    let carried = *src;
    let call_reads = graph
        .use_sites(carried)
        .iter()
        .filter(|site| {
            matches!(
                graph.inst(site.inst).map(|inst| &inst.payload),
                Some(InstPayload::Op(SSAOp::CallUse { .. }))
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(call_reads.len(), 2, "{}", artifact.dump());
    for site in call_reads {
        assert!(
            !artifact.ignored_reads().contains(site),
            "{site:?} is a read the undeclared callee may perform\n{}",
            artifact.dump()
        );
    }
}

/// `fnv1a32` from `tests/coverage/pinned/hashes_gcc_x64_O2`, gcc -O2:
/// `for (i = 0; i < len; i++) { h ^= data[i]; h *= 16777619; }`.
const FNV1A32_O2: &[u8] = &[
    0xf3, 0x0f, 0x1e, 0xfa, // endbr64
    0x48, 0x85, 0xf6, // test rsi, rsi
    0x74, 0x27, // je 0x30
    0x48, 0x01, 0xfe, // add rsi, rdi
    0xb8, 0xc5, 0x9d, 0x1c, 0x81, // mov eax, 0x811c9dc5
    0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00, // nop
    0x0f, 0xb6, 0x17, // 0x18 movzx edx, byte [rdi]
    0x48, 0x83, 0xc7, 0x01, // add rdi, 1
    0x31, 0xd0, // xor eax, edx
    0x69, 0xc0, 0x93, 0x01, 0x00, 0x01, // imul eax, eax, 0x1000193
    0x48, 0x39, 0xfe, // cmp rsi, rdi
    0x75, 0xec, // jne 0x18
    0xc3, // ret
    0x0f, 0x1f, 0x00, // nop
    0xb8, 0xc5, 0x9d, 0x1c, 0x81, // 0x30 mov eax, 0x811c9dc5
    0xc3, // ret
];

/// A merge is placed only where some byte of its storage is live on entry
/// (issue #56). The loop carries the hash and the pointer; every flag the
/// compare sets is written again before it is read, no Sleigh temporary
/// outlives its instruction, and the `movzx` writes the four bytes of `rdx`
/// the `xor` reads before anything reads them, so none of those merges.
#[test]
fn a_loop_header_merges_only_what_the_loop_carries() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = Fixture {
        bytes: FNV1A32_O2.to_vec(),
        name: "fnv1a32",
    };
    let prepared = r2engine::native::prepared(&machine.target(), &program, BASE).expect("prepared");
    let artifact = prepared.artifact();
    let header = artifact
        .named_block(BASE + 0x18)
        .unwrap_or_else(|| panic!("the loop header\n{}", artifact.dump()));
    let merged = header
        .phis()
        .iter()
        .map(|phi| phi.dst.display_name())
        .collect::<Vec<_>>();
    assert_eq!(merged, ["RAX_2", "RDI_1"], "{}", artifact.dump());
}

/// clang -O1's `classify`: a switch over 0..=7 lowered to a lookup in an
/// `int[8]` at `LOOKUP`, or -1 above it.
///
/// ```text
/// mov eax, 0xffffffff
/// cmp edi, 7
/// ja  done
/// mov eax, edi
/// mov eax, dword [LOOKUP + rax*4]
/// done: ret
/// ```
const LOOKUP: u64 = 0x2068;
const CLASSIFY: &[u8] = &[
    0xb8, 0xff, 0xff, 0xff, 0xff, // mov eax, -1
    0x83, 0xff, 0x07, // cmp edi, 7
    0x77, 0x09, // ja +9
    0x89, 0xf8, // mov eax, edi
    0x8b, 0x04, 0x85, 0x68, 0x20, 0x00, 0x00, // mov eax, [rax*4 + 0x2068]
    0xc3, // ret
];
/// The table's eight words. The first is 10 -- `0a 00 00 00` -- so its
/// first two bytes read as the text "\n", which is what the string scan
/// finds there.
const LOOKUP_BYTES: [u8; 32] = [
    10, 0, 0, 0, 21, 0, 0, 0, 32, 0, 0, 0, 43, 0, 0, 0, 54, 0, 0, 0, 65, 0, 0, 0, 0xff, 0xff, 0xff,
    0xff, 87, 0, 0, 0,
];

/// `CLASSIFY` as code and `LOOKUP_BYTES` as static data at `LOOKUP`.
struct LookupTable;

impl r2engine::body::Bytes for LookupTable {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let region = self.region(vaddr)?;
        let bytes: &[u8] = match region.execute {
            true => CLASSIFY,
            false => &LOOKUP_BYTES,
        };
        let rest = bytes.get(usize::try_from(vaddr - region.start).ok()?..)?;
        Some(rest[..rest.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        let end = LOOKUP + LOOKUP_BYTES.len() as u64;
        code_region(CLASSIFY.len(), vaddr).or_else(|| {
            (LOOKUP..end)
                .contains(&vaddr)
                .then_some(r2engine::body::Region {
                    start: LOOKUP,
                    end,
                    file_end: end,
                    execute: false,
                    write: false,
                })
        })
    }
}

impl r2engine::body::Program for LookupTable {
    fn is_entry(&self, vaddr: u64) -> bool {
        vaddr == BASE
    }
}

impl AloneProgram for LookupTable {
    fn holds_static_data(&self, vaddr: u64) -> bool {
        (LOOKUP..LOOKUP + LOOKUP_BYTES.len() as u64).contains(&vaddr)
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == BASE).then(|| r2abi::SymbolName::new("classify"))
    }

    fn import_at(&self, _vaddr: u64) -> Option<r2abi::SymbolName> {
        None
    }
}

impl Program for LookupTable {}

/// An address the function computes with is a number, whatever text its
/// first bytes happen to spell: the table is read a word at a time at
/// `LOOKUP + 4 * x`, and a string literal there would be two bytes the
/// compiler places somewhere else, so the read would leave it.
#[test]
fn the_base_of_an_indexed_word_read_is_no_string_literal() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let response = decompile(&target, &LookupTable, BASE).expect("decompile");
    let text = response.output.text().to_string();
    assert!(response.output.function().is_some(), "{text}");
    assert!(
        !text.contains("\"\\n\""),
        "the table's address is spelled as text: {text}"
    );
    assert!(
        text.contains("0x2068"),
        "the table is read at its own address: {text}"
    );
}

/// `dl` written on both arms of a branch and read back after they merge:
/// only the byte `sete` wrote is read, so the caller's `rdx` is no input of
/// the function. The merge is what keeps the read from folding into the
/// write.
const SETE_LOW_BYTE: &[u8] = &[
    0x48, 0x85, 0xff, // 0x1000 test rdi, rdi
    0x0f, 0x94, 0xc2, // 0x1003 sete dl
    0x74, 0x08, // 0x1006 je 0x1010
    0x48, 0x85, 0xf6, // 0x1008 test rsi, rsi
    0x0f, 0x94, 0xc2, // 0x100b sete dl
    0x90, 0x90, // 0x100e nop; nop
    0x0f, 0xb6, 0xc2, // 0x1010 movzx eax, dl
    0xc3, // 0x1013 ret
];

/// The convention's argument registers are construction's carriers, so
/// `sete dl` writes the low byte of the whole `rdx`, and the bytes above it
/// are the caller's. Reading back the byte it wrote reads none of those: a
/// parameter is an entry register some byte of which an observation reaches,
/// and here only `rdi` is.
#[test]
fn a_lane_written_and_read_back_is_no_parameter() {
    let text = rendered(SETE_LOW_BYTE, "is_null");
    // RDI and RSI are the first two argument slots; RDX, the third, would be a third parameter.
    let types = common::parameters(&text)
        .into_iter()
        .map(|(ty, _)| ty)
        .collect::<Vec<_>>();
    assert_eq!(
        types,
        ["r2sleigh_unproven_u64", "r2sleigh_unproven_u64"],
        "the signature names a register the function never reads: {text}"
    );
}

/// `f` is called in a loop with `rsi = 1` and `rdi` the last result, or the
/// pointer itself on the first pass: the body writes `rsi`, and `rdi` merges.
const LOOPED_INDIRECT_CALL: &[u8] = &[
    0x53, // 0x1000 push rbx
    0x48, 0x89, 0xfb, // 0x1001 mov rbx, rdi
    0x48, 0xc7, 0xc6, 0x01, 0x00, 0x00, 0x00, // 0x1004 mov rsi, 1
    0xff, 0xd3, // 0x100b call rbx
    0x48, 0x89, 0xc7, // 0x100d mov rdi, rax
    0x48, 0x85, 0xc0, // 0x1010 test rax, rax
    0x75, 0xef, // 0x1013 jne 0x1004
    0x5b, // 0x1015 pop rbx
    0xc3, // 0x1016 ret
];

/// A call whose first argument slot the scan cannot see, while the body
/// writes the second, passes an unproven count: it is never a call of none.
#[test]
fn an_unseen_argument_below_a_written_one_leaves_the_call_unrendered() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: LOOPED_INDIRECT_CALL.to_vec(),
        name: "looped",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("(void))"), "{text}");
    assert!(text.contains("r2sleigh_residual"), "{text}");
}

/// `f` hands `rdi` on unchanged to a call through memory and adds `rsi` to its
/// result; `main` calls it with `edi = 3, esi = 5, edx = 7`.
const READS_PAST_ITS_PARAMETERS: &[u8] = &[
    0x53, // 0x1000 push rbx
    0x48, 0x89, 0xf3, // 0x1001 mov rbx, rsi
    0xff, 0x14, 0x25, 0x00, 0x20, 0x00, 0x00, // 0x1004 call [0x2000]
    0x48, 0x01, 0xd8, // 0x100b add rax, rbx
    0x5b, // 0x100e pop rbx
    0xc3, // 0x100f ret
    0xbf, 0x03, 0x00, 0x00, 0x00, // 0x1010 mov edi, 3
    0xbe, 0x05, 0x00, 0x00, 0x00, // 0x1015 mov esi, 5
    0xba, 0x07, 0x00, 0x00, 0x00, // 0x101a mov edx, 7
    0xe8, 0xdc, 0xff, 0xff, 0xff, // 0x101f call 0x1000
    0xc3, // 0x1024 ret
];

/// A callee whose parameters are a floor mints no contract, and what its caller wrote past the floor
/// is no argument the callee is shown to take: `past` reads `rsi` and hands `rdi` and maybe `rdx` to
/// a call nothing describes, a floor of two, so `past(3, 5, 7)` would invent `7` (audit W7).
#[test]
fn a_call_past_its_callees_floor_is_a_residual() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: READS_PAST_ITS_PARAMETERS.to_vec(),
        name: "past",
    };
    let response = decompile(&target, &program, BASE + 0x10).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("past(3, 5"), "{text}");
    assert!(text.contains("r2sleigh_residual"), "{text}");
}

/// `f` hands every argument register on unread to a call through memory; the caller writes `edi`
/// and, on one of two paths each, `esi`.
const AN_ARGUMENT_MERGED_FROM_TWO_WRITES: &[u8] = &[
    0xff, 0x14, 0x25, 0x00, 0x20, 0x00, 0x00, // 0x1000 call [0x2000]
    0xb8, 0x07, 0x00, 0x00, 0x00, // 0x1007 mov eax, 7
    0xc3, // 0x100c ret
    0xcc, 0xcc, 0xcc, // 0x100d padding
    0x85, 0xff, // 0x1010 test edi, edi
    0x74, 0x07, // 0x1012 je 0x101b
    0xbe, 0x05, 0x00, 0x00, 0x00, // 0x1014 mov esi, 5
    0xeb, 0x05, // 0x1019 jmp 0x1020
    0xbe, 0x07, 0x00, 0x00, 0x00, // 0x101b mov esi, 7
    0xbf, 0x03, 0x00, 0x00, 0x00, // 0x1020 mov edi, 3
    0xe8, 0xd6, 0xff, 0xff, 0xff, // 0x1025 call 0x1000
    0xc3, // 0x102a ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 0x102b padding
];

/// Past the callee's floor, a slot the count cannot see but the caller writes on some path may be
/// an argument: the call is a residual, never `merged(3)` without the `esi` it was handed.
#[test]
fn an_argument_merged_from_two_writes_past_the_floor_refuses_the_count() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: AN_ARGUMENT_MERGED_FROM_TWO_WRITES.to_vec(),
        name: "merged",
    };
    let response = decompile(&target, &program, BASE + 0x10).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("merged(3)"), "{text}");
    assert!(text.contains("r2sleigh_residual"), "{text}");
}

/// `f(a, b)` calls itself with `(a - 1, b + 1)`, passing `b + 1` through `rdx`
/// on the way to `rsi`, and returns `b` or zero.
const SELF_CALL_WITH_A_SCRATCH_REGISTER: &[u8] = &[
    0x48, 0x85, 0xff, // 0x1000 test rdi, rdi
    0x74, 0x12, // 0x1003 je 0x1017
    0x48, 0x8d, 0x56, 0x01, // 0x1005 lea rdx, [rsi + 1]
    0x48, 0xff, 0xcf, // 0x1009 dec rdi
    0x48, 0x89, 0xd6, // 0x100c mov rsi, rdx
    0xe8, 0xec, 0xff, 0xff, 0xff, // 0x100f call 0x1000
    0x31, 0xc0, // 0x1014 xor eax, eax
    0xc3, // 0x1016 ret
    0x48, 0x89, 0xf0, // 0x1017 mov rax, rsi
    0xc3, // 0x101a ret
];

/// A call to the function itself takes the interface its body settled, so a
/// scratch register written before it is no third argument.
#[test]
fn a_self_call_takes_the_functions_own_interface() {
    let text = rendered(SELF_CALL_WITH_A_SCRATCH_REGISTER, "recurse");
    let arguments =
        common::call_arguments(&text, "recurse").unwrap_or_else(|| panic!("no self call: {text}"));
    assert_eq!(arguments.len(), 2, "{text}");
    // The first argument is `a - 1`, computed from the first parameter.
    let parameters = common::parameters(&text);
    assert!(arguments[0].contains(parameters[0].1.as_str()), "{text}");
}

/// `f` calls through memory in a loop with `rsi = b + 1` and `rdi` its own
/// first argument or the last result, then returns 7; `main` calls `f(3, 5)`.
const PARAMETERS_HANDED_TO_AN_UNPROVEN_CALL: &[u8] = &[
    0x53, // 0x1000 push rbx
    0x48, 0x89, 0xf3, // 0x1001 mov rbx, rsi
    0x48, 0x8d, 0x73, 0x01, // 0x1004 lea rsi, [rbx + 1]
    0xff, 0x14, 0x25, 0x00, 0x20, 0x00, 0x00, // 0x1008 call [0x2000]
    0x48, 0x89, 0xc7, // 0x100f mov rdi, rax
    0x48, 0x85, 0xc0, // 0x1012 test rax, rax
    0x75, 0xed, // 0x1015 jne 0x1004
    0xb8, 0x07, 0x00, 0x00, 0x00, // 0x1017 mov eax, 7
    0x5b, // 0x101c pop rbx
    0xc3, // 0x101d ret
    0xbf, 0x03, 0x00, 0x00, 0x00, // 0x101e mov edi, 3
    0xbe, 0x05, 0x00, 0x00, 0x00, // 0x1023 mov esi, 5
    0xe8, 0xd3, 0xff, 0xff, 0xff, // 0x1028 call 0x1000
    0xc3, // 0x102d ret
];

/// A body whose first unclaimed argument slot reaches a call of unproven
/// arity unseen may be passed that argument, so it states no call arity.
#[test]
fn a_parameter_handed_to_an_unproven_call_leaves_the_arity_unproven() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: PARAMETERS_HANDED_TO_AN_UNPROVEN_CALL.to_vec(),
        name: "handed",
    };
    let response = decompile(&target, &program, BASE + 0x1e).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("handed()"), "{text}");
}

/// `a = x + 1` and `b = y + 1` sit side by side, and `&a` goes to a callee
/// nothing describes.
const NEIGHBOUR_OF_AN_ESCAPED_LOCAL: &[u8] = &[
    0x48, 0x83, 0xec, 0x28, // 0x1000 sub rsp, 40
    0x48, 0xff, 0xc7, // 0x1004 inc rdi
    0x48, 0x89, 0x7c, 0x24, 0x08, // 0x1007 mov [rsp + 8], rdi
    0x48, 0xff, 0xc6, // 0x100c inc rsi
    0x48, 0x89, 0x74, 0x24, 0x10, // 0x100f mov [rsp + 16], rsi
    0x48, 0x8d, 0x7c, 0x24, 0x08, // 0x1014 lea rdi, [rsp + 8]
    0xff, 0x14, 0x25, 0x00, 0x20, 0x00, 0x00, // 0x1019 call [0x2000]
    0x48, 0x8b, 0x44, 0x24, 0x10, // 0x1020 mov rax, [rsp + 16]
    0x48, 0x83, 0xc4, 0x28, // 0x1025 add rsp, 40
    0xc3, // 0x1029 ret
];

/// Every object an escaped address may reach is one object, so the callee's
/// pointer arithmetic from `&a` into `b` is defined C (the extent rule).
#[test]
fn the_objects_an_escaped_address_reaches_are_one() {
    let text = rendered(NEIGHBOUR_OF_AN_ESCAPED_LOCAL, "neighbour");
    // The frame's storage is one declared array, and no slot of it a scalar of its own.
    let declarations = text
        .lines()
        .map(|line| {
            let line = line.trim();
            line.strip_prefix("_Alignas(")
                .and_then(|rest| rest.split_once(") "))
                .map_or(line, |(_, declared)| declared)
        })
        .filter(|line| {
            line.starts_with("r2sleigh_unproven_u")
                && line.ends_with(';')
                && !line.contains('=')
                && !line.contains('(')
        });
    let arrays = declarations
        .clone()
        .filter(|line| line.contains('['))
        .count();
    assert_eq!(arrays, 1, "{text}");
    assert!(
        !declarations
            .into_iter()
            .any(|line| line.contains("stack_") && !line.contains('[')),
        "{text}"
    );
    assert!(!text.contains("assumed (frame extent"), "{text}");
}

/// `table[x % 3]` on AArch64, with the divisor held in a register:
/// `udiv x10, x0, x9; msub x10, x10, x9, x0`.
const REMAINDER_BY_A_DIVIDE: &[u8] = &[
    0xff, 0x83, 0x00, 0xd1, // sub sp, sp, #32
    0x69, 0x00, 0x80, 0xd2, // mov x9, #3
    0x0a, 0x08, 0xc9, 0x9a, // udiv x10, x0, x9
    0x4a, 0x81, 0x09, 0x9b, // msub x10, x10, x9, x0
    0xe1, 0x03, 0x00, 0xf9, // str x1, [sp]
    0xe2, 0x07, 0x00, 0xf9, // str x2, [sp, #8]
    0xe3, 0x0b, 0x00, 0xf9, // str x3, [sp, #16]
    0xe0, 0x7b, 0x6a, 0xf8, // ldr x0, [sp, x10, lsl #3]
    0xff, 0x83, 0x00, 0x91, // add sp, sp, #32
    0xc0, 0x03, 0x5f, 0xd6, // ret
];

/// A divide by a constant is an exact quotient, so its remainder bounds the
/// index and the table is its three stored rows, none dropped.
#[test]
fn a_remainder_by_a_divide_bounds_a_table_index() {
    let machine = Machine::new("aarch64", "aarch64", 64);
    let rendered = rendered_on(&machine, REMAINDER_BY_A_DIVIDE, "remainder");
    let text = &rendered.text;
    // The table is one stack object of the 24 bytes its three rows fill, whatever array the C
    // declares it in.
    let program = Fixture {
        bytes: REMAINDER_BY_A_DIVIDE.to_vec(),
        name: "remainder",
    };
    let prepared = r2engine::native::prepared(&machine.target(), &program, BASE).expect("prepared");
    let slots = &prepared.artifact().certificates().stack_slots;
    assert!(
        slots.values().any(|slot| slot.size == Some(24)),
        "{slots:?}\n{text}"
    );
    // Each row is stored, x1 to x3, and the indexed read is spelled, not left a residual.
    let parameters = common::parameters(text);
    assert_eq!(parameters.len(), 4, "{text}");
    for (_, row) in &parameters[1..] {
        let stored = text
            .lines()
            .skip(1)
            .filter(|line| line.contains(row.as_str()));
        assert_eq!(stored.count(), 1, "{row} is not stored once: {text}");
    }
    assert!(!text.contains("residual"), "{text}");
    assert!(!text.contains("assumed (frame extent"), "{text}");
}

/// A slot written once and read only by a callee, through the address the caller hands it.
///
/// No access in the body reads the slot, but its address escapes to `g`, so the store is
/// observable: eliding it as a dead frame slot left staged's `shape_pointer_to_pointer`
/// (aarch64 clang-O1) passing pointers to slots it never wrote.
#[test]
fn a_store_into_a_slot_whose_address_escapes_is_rendered() {
    const ESCAPED_SLOT: &[u8] = &[
        0xff, 0x83, 0x00, 0xd1, // 0x1000 sub sp, sp, #0x20
        0xfd, 0x7b, 0x01, 0xa9, // 0x1004 stp x29, x30, [sp, #16]
        0xfd, 0x43, 0x00, 0x91, // 0x1008 add x29, sp, #16
        0x08, 0x00, 0x01, 0xca, // 0x100c eor x8, x0, x1
        0xe8, 0x07, 0x00, 0xf9, // 0x1010 str x8, [sp, #8]
        0xe0, 0x23, 0x00, 0x91, // 0x1014 add x0, sp, #8
        0x04, 0x00, 0x00, 0x94, // 0x1018 bl 0x1028
        0xfd, 0x7b, 0x41, 0xa9, // 0x101c ldp x29, x30, [sp, #16]
        0xff, 0x83, 0x00, 0x91, // 0x1020 add sp, sp, #0x20
        0xc0, 0x03, 0x5f, 0xd6, // 0x1024 ret
        0x00, 0x00, 0x40, 0xf9, // 0x1028 g: ldr x0, [x0]
        0xc0, 0x03, 0x5f, 0xd6, // 0x102c ret
    ];
    let machine = Machine::new("aarch64", "aarch64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: ESCAPED_SLOT.to_vec(),
        name: "escape",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    let stores = output
        .lines()
        .filter(|line| line.contains("r2sleigh_store_u64("))
        .count();
    assert_eq!(stores, 1, "{output}");
    assert!(!output.contains("r2sleigh_residual"), "{output}");
}

/// `uint64_t *rows[4]` of four frame addresses, indexed by callees with an unbounded `w1` (aarch64
/// clang-O1 `shape_pointer_to_pointer`, D368): the run from `rows` to the `x29` save is one object.
#[test]
fn an_escaped_run_a_callee_indexes_without_a_bound_is_one_object_to_the_save() {
    const ROWS: &[u8] = &[
        0x08, 0x58, 0x61, 0xf8, // 0x1000 load: ldr x8, [x0, w1, uxtw 3]
        0x00, 0x01, 0x40, 0xf9, // 0x1004 ldr x0, [x8]
        0xc0, 0x03, 0x5f, 0xd6, // 0x1008 ret
        0x08, 0x58, 0x61, 0xf8, // 0x100c store: ldr x8, [x0, w1, uxtw 3]
        0x02, 0x01, 0x00, 0xf9, // 0x1010 str x2, [x8]
        0xc0, 0x03, 0x5f, 0xd6, // 0x1014 ret
        0xff, 0xc3, 0x01, 0xd1, // 0x1018 rows: sub sp, sp, 0x70
        0xfd, 0x7b, 0x04, 0xa9, // 0x101c stp x29, x30, [sp, 0x40]
        0xf5, 0x2b, 0x00, 0xf9, // 0x1020 str x21, [sp, 0x50]
        0xf4, 0x4f, 0x06, 0xa9, // 0x1024 stp x20, x19, [sp, 0x60]
        0xfd, 0x03, 0x01, 0x91, // 0x1028 add x29, sp, 0x40
        0x28, 0x00, 0x00, 0xca, // 0x102c eor x8, x1, x0
        0x29, 0x00, 0x00, 0x8b, // 0x1030 add x9, x1, x0
        0x75, 0x48, 0x88, 0x52, // 0x1034 mov w21, 0x4243
        0xa8, 0x07, 0x3f, 0xa9, // 0x1038 stp x8, x1, [x29, -0x10]
        0xa8, 0x63, 0x00, 0x91, // 0x103c add x8, x29, 0x18
        0xf4, 0x03, 0x1f, 0x2a, // 0x1040 mov w20, wzr
        0xa9, 0x83, 0x1e, 0xf8, // 0x1044 stur x9, [x29, -0x18]
        0xa9, 0x23, 0x00, 0xd1, // 0x1048 sub x9, x29, 8
        0xf3, 0x03, 0x1f, 0xaa, // 0x104c mov x19, xzr
        0xe8, 0xa7, 0x00, 0xa9, // 0x1050 stp x8, x9, [sp, 8]
        0xa8, 0x43, 0x00, 0xd1, // 0x1054 sub x8, x29, 0x10
        0xa9, 0x63, 0x00, 0xd1, // 0x1058 sub x9, x29, 0x18
        0xf5, 0x01, 0xa0, 0x72, // 0x105c movk w21, 0xf, lsl 16
        0xa0, 0x0f, 0x00, 0xf9, // 0x1060 str x0, [x29, 0x18]
        0xe8, 0xa7, 0x01, 0xa9, // 0x1064 stp x8, x9, [sp, 0x18]
        0xe0, 0x23, 0x00, 0x91, // 0x1068 add x0, sp, 8
        0xe1, 0x03, 0x14, 0x2a, // 0x106c mov w1, w20
        0xe4, 0xff, 0xff, 0x97, // 0x1070 bl 0x1000
        0x73, 0x02, 0x15, 0x9b, // 0x1074 madd x19, x19, x21, x0
        0x94, 0x06, 0x00, 0x11, // 0x1078 add w20, w20, 1
        0x9f, 0x12, 0x00, 0x71, // 0x107c cmp w20, 4
        0x41, 0xff, 0xff, 0x54, // 0x1080 b.ne 0x1068
        0xe0, 0x23, 0x00, 0x91, // 0x1084 add x0, sp, 8
        0x21, 0x00, 0x80, 0x52, // 0x1088 mov w1, 1
        0xe2, 0x03, 0x13, 0xaa, // 0x108c mov x2, x19
        0xdf, 0xff, 0xff, 0x97, // 0x1090 bl 0x100c
        0xa8, 0x0f, 0x40, 0xf9, // 0x1094 ldr x8, [x29, 0x18]
        0xe0, 0x23, 0x00, 0x91, // 0x1098 add x0, sp, 8
        0x61, 0x00, 0x80, 0x52, // 0x109c mov w1, 3
        0x02, 0x01, 0x13, 0xca, // 0x10a0 eor x2, x8, x19
        0xda, 0xff, 0xff, 0x97, // 0x10a4 bl 0x100c
        0xf5, 0x03, 0x1f, 0xaa, // 0x10a8 mov x21, xzr
        0xf4, 0x03, 0x1f, 0xaa, // 0x10ac mov x20, xzr
        0xe0, 0x23, 0x00, 0x91, // 0x10b0 add x0, sp, 8
        0xe1, 0x03, 0x14, 0x2a, // 0x10b4 mov w1, w20
        0xd2, 0xff, 0xff, 0x97, // 0x10b8 bl 0x1000
        0x08, 0x20, 0xd5, 0x9a, // 0x10bc lsl x8, x0, x21
        0x94, 0x06, 0x00, 0x91, // 0x10c0 add x20, x20, 1
        0xb5, 0x0e, 0x00, 0x91, // 0x10c4 add x21, x21, 3
        0x9f, 0x12, 0x00, 0xf1, // 0x10c8 cmp x20, 4
        0x13, 0x01, 0x13, 0xca, // 0x10cc eor x19, x8, x19
        0x01, 0xff, 0xff, 0x54, // 0x10d0 b.ne 0x10b0
        0xe0, 0x03, 0x13, 0xaa, // 0x10d4 mov x0, x19
        0xf4, 0x4f, 0x46, 0xa9, // 0x10d8 ldp x20, x19, [sp, 0x60]
        0xf5, 0x2b, 0x40, 0xf9, // 0x10dc ldr x21, [sp, 0x50]
        0xfd, 0x7b, 0x44, 0xa9, // 0x10e0 ldp x29, x30, [sp, 0x40]
        0xff, 0xc3, 0x01, 0x91, // 0x10e4 add sp, sp, 0x70
        0xc0, 0x03, 0x5f, 0xd6, // 0x10e8 ret
    ];
    let machine = Machine::new("aarch64", "aarch64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: ROWS.to_vec(),
        name: "rows",
    };
    let prepared = r2engine::native::prepared(&target, &program, BASE + 0x18).expect("prepared");
    let slots = &prepared.artifact().certificates().stack_slots;
    // `rows` at entry -104 runs to the `x29` save at -48: the three scalars at -72 to -56 are in it.
    assert!(
        (slots.values()).any(|slot| slot.offset == -104 && slot.size == Some(56)),
        "no 56-byte object at entry -104"
    );
    let response = decompile(&target, &program, BASE + 0x18).expect("decompile");
    let output = response.output.text();
    // Four rows, three scalars and `zero` between the saves.
    let stores = (output.lines())
        .filter(|line| line.contains("r2sleigh_store_u64("))
        .count();
    assert_eq!(stores, 8, "{output}");
    assert!(!output.contains("StoreNotSpelled"), "{output}");
}

/// Two byte stores from bases one apart, at an index no range bounds, read through the second
/// base: staged clang-O2 `shape_stack_buffer` elided the first as dead and read unwritten bytes.
#[test]
fn a_store_at_an_unbounded_index_is_rendered_though_its_own_slot_is_never_read() {
    const INTERLEAVED: &[u8] = &[
        0xba, 0x01, 0x00, 0x00, 0x00, // 0x1000 mov edx, 1
        0x40, 0x88, 0x7c, 0x14, 0xb7, // 0x1005 mov [rsp+rdx-0x49], dil
        0x40, 0x88, 0x74, 0x14, 0xb8, // 0x100a mov [rsp+rdx-0x48], sil
        0x48, 0x83, 0xc2, 0x02, // 0x100f add rdx, 2
        0x48, 0x83, 0xfa, 0x41, // 0x1013 cmp rdx, 0x41
        0x75, 0xec, // 0x1017 jne 0x1005
        0x83, 0xe7, 0x3f, // 0x1019 and edi, 0x3f
        0x0f, 0xb6, 0x44, 0x3c, 0xb8, // 0x101c movzx eax, byte [rsp+rdi-0x48]
        0xc3, // 0x1021 ret
    ];
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: INTERLEAVED.to_vec(),
        name: "interleaved",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    let stores = output
        .lines()
        .filter(|line| {
            line.contains("r2sleigh_store_u8(")
                || line
                    .split_once(" = ")
                    .is_some_and(|(place, _)| place.trim_end().ends_with(']'))
        })
        .count();
    assert_eq!(stores, 2, "{output}");
}

/// The first stack argument, read and never written, is an argument slot no parameter admits, as
/// r2ssa's `caller_stack_slots` certifies; written first, it is no such slot.
#[test]
fn staged_names_an_unwritten_stack_argument_slot_from_the_certificate() {
    const WRITTEN_FIRST: &[u8] = &[
        0x48, 0x89, 0x7c, 0x24, 0x08, // 0x1000 mov [rsp + 8], rdi
        0x48, 0x8b, 0x44, 0x24, 0x08, // 0x1005 mov rax, [rsp + 8]
        0xc3, // 0x100a ret
    ];
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let proof_of = |bytes: &[u8], name: &'static str| {
        let program = Fixture {
            bytes: bytes.to_vec(),
            name,
        };
        let response = decompile(&target, &program, BASE).expect("decompile");
        let text = response.output.text().to_owned();
        let proof = (text.lines())
            .find(|line| line.contains("r2dec proof:"))
            .unwrap_or_else(|| panic!("no proof line: {text}"))
            .to_owned();
        (proof, text)
    };
    let (proof, text) = proof_of(STACK_ARGUMENT, "stack_argument");
    assert!(
        proof.contains("; 1 argument slot read with no parameter, read as residuals (stack_p8)"),
        "{text}"
    );
    assert!(!proof.contains("held from entry"), "{text}");
    let (proof, text) = proof_of(WRITTEN_FIRST, "written_first");
    assert!(!proof.contains("stack_p8"), "{text}");
}

/// A slot only written, above a read at an index no range bounds, which may land on it.
#[test]
fn a_store_a_read_at_an_unbounded_index_may_reach_is_rendered() {
    const REACHED: &[u8] = &[
        0x40, 0x88, 0x7c, 0x24, 0xb8, // 0x1000 mov [rsp-0x48], dil
        0xba, 0x08, 0x00, 0x00, 0x00, // 0x1005 mov edx, 8
        0x31, 0xc9, // 0x100a xor ecx, ecx
        0x0f, 0xb6, 0x44, 0x14, 0xb0, // 0x100c movzx eax, byte [rsp+rdx-0x50]
        0x01, 0xc1, // 0x1011 add ecx, eax
        0x48, 0x83, 0xc2, 0x01, // 0x1013 add rdx, 1
        0x48, 0x39,
        0xf2, // 0x1017 cmp rdx, rsi: against 9 the constants end the loop after one pass
        0x75, 0xf0, // 0x101a jne 0x100c
        0x89, 0xc8, // 0x101c mov eax, ecx
        0xc3, // 0x101e ret
    ];
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: REACHED.to_vec(),
        name: "reached",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("r2sleigh_store_u8("), "{output}");
    assert!(!output.contains("r2sleigh_residual"), "{output}");
}

/// i386 -O0 `for (i = 0; i < n; i++) buf[i] = 1;` beside a dword store at `buf` (entry -0x21):
/// `i < n` bounds `i` only by its type, as lab1B `0x80489b7`'s `u32::MAX`-byte buffer (D761).
const TYPE_BOUNDED_INDEX: &[u8] = &[
    0x83, 0xec, 0x28, // 1000 sub esp, 0x28
    0xc7, 0x44, 0x24, 0x07, 0x11, 0x00, 0x00, 0x00, // 1003 mov dword [esp + 7], 0x11
    0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00, // 100b mov dword [esp], 0
    0xeb, 0x10, // 1012 jmp 0x1024
    0x8d, 0x54, 0x24, 0x07, // 1014 lea edx, [esp + 7]
    0x8b, 0x04, 0x24, // 1018 mov eax, [esp]
    0x01, 0xd0, // 101b add eax, edx
    0xc6, 0x00, 0x01, // 101d mov byte [eax], 1
    0x83, 0x04, 0x24, 0x01, // 1020 add dword [esp], 1
    0x8b, 0x04, 0x24, // 1024 mov eax, [esp]
    0x3b, 0x44, 0x24, 0x2c, // 1027 cmp eax, [esp + 0x2c]
    0x72, 0xe7, // 102b jb 0x1014
    0x0f, 0xb6, 0x44, 0x24, 0x08, // 102d movzx eax, byte [esp + 8]
    0x83, 0xc4, 0x28, // 1032 add esp, 0x28
    0xc3, // 1035 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // padding
];

/// A frame object's extent is bounded by the frame (D761): the index's range is MAY evidence, so
/// the buffer ends at the entry stack pointer, 0x21 bytes up, and `afv` states it.
#[test]
fn an_index_bounded_only_by_its_type_reaches_no_further_than_the_frame() {
    let functions = [("f", BASE, 0x36)];
    let literal = common::Literal::of_code(TYPE_BOUNDED_INDEX, &functions).in_i386();
    let mut open = r2engine::program::OpenProgram::of(literal);
    let prepared = open.prepared(BASE).expect("it prepares");
    let slots = &prepared.artifact().artifact().certificates().stack_slots;
    let buffer = (slots.values()).find(|slot| slot.offset == -0x21);
    assert_eq!(buffer.map(|slot| slot.size), Some(Some(0x21)), "{slots:?}");
    let info = open.function_info(BASE).expect("it is described");
    let local = (info.locals().iter()).find(|local| local.offset == -0x21);
    assert!(
        local.is_some_and(|local| local.ty.contains("264")),
        "{:?}",
        info.locals()
    );
}

/// i386, go_stripped `0x080afdb0` reduced: `test byte [ebp-0x30], 2` lifts `ebp + 0xffffffd0`,
/// displaced from the saved ebp's slot (D761).
const FRAME_POINTER_BELOW: &[u8] = &[
    0x72, 0x11, // 1000 jb 0x1013
    0x55, // 1002 push ebp
    0x89, 0xe5, // 1003 mov ebp, esp
    0x57, // 1005 push edi
    0x83, 0xec, 0x3c, // 1006 sub esp, 0x3c
    0x74, 0x01, // 1009 je 0x100c
    0xc3, // 100b ret
    0x75, 0x05, // 100c jne 0x1013
    0xf6, 0x45, 0xd0, 0x02, // 100e test byte [ebp-0x30], 2
    0xc3, // 1012 ret
    0x83, 0xec, 0x0c, // 1013 sub esp, 0xc
    0x6a, 0x65, // 1016 push 0x65
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, // 1018 int3, padding
];

/// A displacement is signed at its width (D761): `ebp-0x30` is 0x34 below the entry stack pointer,
/// not 4 GiB above the saved ebp, so no frame object is sized past the frame and `afv` describes it.
#[test]
fn a_frame_pointer_displacement_is_signed_at_its_width() {
    let functions = [("f", BASE, 0x19)];
    let literal = common::Literal::of_code(FRAME_POINTER_BELOW, &functions).in_i386();
    let mut open = r2engine::program::OpenProgram::of(literal);
    let prepared = open.prepared(BASE).expect("it prepares");
    let slots = &prepared.artifact().artifact().certificates().stack_slots;
    let framed = (slots.values()).all(|slot| slot.size.is_none_or(|size| size <= 0x40));
    assert!(framed, "{slots:?}");
    let info = open.function_info(BASE).expect("it is described");
    let huge = (info.locals().iter()).find(|local| local.ty.contains("4294"));
    assert!(huge.is_none(), "{:?}", info.locals());
}

/// A masked byte store and a store at an index no range bounds into one stack buffer, then a read
/// past the 16 bytes the mask admits. The mask alone proved a 16-byte array that nothing reads, so
/// staged elided both stores.
#[test]
fn an_unbounded_store_beside_a_bounded_one_keeps_both() {
    const MIXED: &[u8] = &[
        0x83, 0xe7, 0x0f, // 0x1000 and edi, 0xf
        0xc6, 0x44, 0x3c, 0xb8, 0x07, // 0x1003 mov byte [rsp+rdi-0x48], 7
        0xc6, 0x44, 0x34, 0xb8, 0x09, // 0x1008 mov byte [rsp+rsi-0x48], 9
        0x0f, 0xb6, 0x44, 0x24, 0xd8, // 0x100d movzx eax, byte [rsp-0x28]
        0xc3, // 0x1012 ret
    ];
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: MIXED.to_vec(),
        name: "mixed",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    let stores = output
        .lines()
        .filter(|line| line.contains("r2sleigh_store_u8("))
        .count();
    assert_eq!(stores, 2, "{output}");
    assert!(!output.contains("r2sleigh_residual"), "{output}");
}

/// A masked byte store, a store at an index no range bounds, and a read inside the buffer. The
/// unbounded store may land past every access, so the buffer's extent is assumed (extent rule,
/// "assume and label"), and the proof line counts each access that relies on it.
#[test]
fn accesses_relying_on_an_assumed_extent_are_counted_on_the_proof_line() {
    const IN_BOUNDS: &[u8] = &[
        0x83, 0xe7, 0x0f, // 0x1000 and edi, 0xf
        0xc6, 0x44, 0x3c, 0xb8, 0x07, // 0x1003 mov byte [rsp+rdi-0x48], 7
        0xc6, 0x44, 0x34, 0xb8, 0x09, // 0x1008 mov byte [rsp+rsi-0x48], 9
        0x0f, 0xb6, 0x44, 0x24, 0xbb, // 0x100d movzx eax, byte [rsp-0x45]
        0xc3, // 0x1012 ret
    ];
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: IN_BOUNDS.to_vec(),
        name: "in_bounds",
    };
    // The masked store's 16-byte span holds the read, which proved no extent the other store keeps.
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(
        output.contains(", 3 assumed (frame extent unproven)"),
        "{output}"
    );
}

/// The same three accesses: each line holding one ends naming why (D799), the counts sum to the
/// proof line's, and a line holding none carries no marker.
#[test]
fn each_access_relying_on_an_assumed_extent_is_marked_where_it_is_written() {
    const IN_BOUNDS: &[u8] = &[
        0x83, 0xe7, 0x0f, // 0x1000 and edi, 0xf
        0xc6, 0x44, 0x3c, 0xb8, 0x07, // 0x1003 mov byte [rsp+rdi-0x48], 7
        0xc6, 0x44, 0x34, 0xb8, 0x09, // 0x1008 mov byte [rsp+rsi-0x48], 9
        0x0f, 0xb6, 0x44, 0x24, 0xbb, // 0x100d movzx eax, byte [rsp-0x45]
        0xc3, // 0x1012 ret
    ];
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: IN_BOUNDS.to_vec(),
        name: "in_bounds",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    let marked = |line: &str| {
        let (_, marker) = line.split_once("/* r2dec assumed: ")?;
        let count = marker
            .split_once(" frame extents")
            .map_or(Some(1), |(n, _)| n.parse().ok())?;
        Some((count, marker.contains("(unbounded index)")))
    };
    let markers = output
        .lines()
        .filter_map(marked)
        .collect::<Vec<(u32, bool)>>();
    assert!(markers.iter().all(|(_, why)| *why), "{output}");
    assert_eq!(markers.iter().map(|(n, _)| n).sum::<u32>(), 3, "{output}");
    for line in output.lines().filter(|line| marked(line).is_some()) {
        assert!(
            line.trim_end().ends_with("*/") && line.contains(';'),
            "{line}\n{output}"
        );
    }
    let store = output
        .lines()
        .filter(|line| line.contains("r2sleigh_store_u8("));
    assert!(
        store.clone().count() == 2 && store.into_iter().all(|line| marked(line).is_some()),
        "{output}"
    );
    // The return reads the loaded byte's variable, not the frame: it states no assumption.
    let returns = output.lines().filter(|line| line.contains("return "));
    assert!(
        returns.into_iter().all(|line| marked(line).is_none()),
        "{output}"
    );
    let stripped = output
        .lines()
        .map(|line| line.split(" /* r2dec assumed: ").next().unwrap_or(line));
    assert!(
        stripped
            .into_iter()
            .all(|line| !line.contains("r2dec assumed")),
        "{output}"
    );
}

/// RISC-V calls as `auipc ra, 0; jalr ra, imm(ra)`: `CALLIND` of a target the block folds. The
/// first call leaves a stray `a2`, so the callee's body, not each call's writes, says the arity.
#[cfg(feature = "riscv")]
const RISCV_AUIPC_CALLS: &[u8] = &[
    0x13, 0x01, 0x01, 0xff, // 0x1000 addi sp, sp, -16
    0x23, 0x34, 0x11, 0x00, // 0x1004 sd ra, 8(sp)
    0x13, 0x06, 0x70, 0x00, // 0x1008 li a2, 7
    0x97, 0x00, 0x00, 0x00, // 0x100c auipc ra, 0
    0xe7, 0x80, 0x40, 0x02, // 0x1010 jalr ra, 36(ra) -> 0x1030
    0x93, 0x05, 0x30, 0x00, // 0x1014 li a1, 3
    0x97, 0x00, 0x00, 0x00, // 0x1018 auipc ra, 0
    0xe7, 0x80, 0x80, 0x01, // 0x101c jalr ra, 24(ra) -> 0x1030
    0x83, 0x30, 0x81, 0x00, // 0x1020 ld ra, 8(sp)
    0x13, 0x01, 0x01, 0x01, // 0x1024 addi sp, sp, 16
    0x67, 0x80, 0x00, 0x00, // 0x1028 ret
    0x13, 0x00, 0x00, 0x00, // 0x102c nop
    0x33, 0x05, 0xb5, 0x00, // 0x1030 add a0, a0, a1
    0x67, 0x80, 0x00, 0x00, // 0x1034 ret
];

/// A call through a target its block folds to a constant reaches that function: its body is
/// captured and its two parameters are both calls' arity.
#[cfg(feature = "riscv")]
#[test]
fn a_call_through_a_folded_target_takes_the_callees_interface() {
    let machine = Machine::new("riscv64", "riscv", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: RISCV_AUIPC_CALLS.to_vec(),
        name: "caller",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("r2dec gap"), "{text}");
    assert!(
        text.contains("fcn_1030(r2sleigh_unproven_u64, r2sleigh_unproven_u64);"),
        "{text}"
    );
    let calls = text.matches("fcn_1030(").count();
    assert_eq!(calls, 3, "{text}");
    // The survey walk, which keeps no lifts, folds the same call.
    let trace = r2engine::body::Trace::start(BASE, &machine.embedded.disasm, &program, false)
        .expect("trace");
    assert!(trace.calls().contains(&0x1030), "{:?}", trace.calls());
}

/// Microsoft x64 states its argument registers as positional pairs: integers in RCX, RDX,
/// R8, R9 and floats in the low lanes of XMM0 to XMM3, the nth of each sharing position n.
#[test]
fn microsoft_x64_states_four_positional_register_pairs() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = ImportCaller {
        bytes: HELD_ACROSS_A_CALL,
        stub: 0x1026,
    };
    let place = |name: &str| {
        let register = (machine.embedded.arch.registers.iter())
            .find(|register| register.name.eq_ignore_ascii_case(name))
            .unwrap_or_else(|| panic!("{name} is a register"));
        CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset: register.offset,
            size: register.size,
        }
    };
    let prepared =
        r2engine::native::prepared(&machine.under("ms"), &program, BASE).expect("prepared");
    let slots = (prepared.artifact().machine_context().convention()).expect("slots");
    let integers = ["RCX", "RDX", "R8", "R9"].map(place);
    let floats = ["XMM0_Qa", "XMM1_Qa", "XMM2_Qa", "XMM3_Qa"].map(place);
    assert_eq!(
        slots.arguments(r2source::convention::SlotClass::Integer),
        integers
    );
    assert_eq!(
        slots.arguments(r2source::convention::SlotClass::Float),
        floats
    );
    assert!(slots.shares_positions());
    // System V counts its two classes apart.
    let prepared =
        r2engine::native::prepared(&machine.under("amd64"), &program, BASE).expect("prepared");
    let slots = (prepared.artifact().machine_context().convention()).expect("slots");
    assert!(!slots.shares_positions());
}

/// Apple's arm64 sends every variadic argument to the stack because its compiler specification
/// says so; the usual AAPCS64 specification does not, and the platform's convention is no owner.
#[test]
fn an_arm64_variadic_tail_is_on_the_stack_where_the_compiler_specification_says() {
    let ret = Fixture {
        bytes: 0xd65f_03c0u32.to_le_bytes().to_vec(),
        name: "f",
    };
    let on_stack = |platform| {
        let machine = Machine::on("aarch64", "aarch64", 64, platform);
        let prepared = r2engine::native::prepared(&machine.target(), &ret, BASE).expect("prepared");
        let slots = (prepared.artifact().machine_context().convention()).expect("slots");
        slots.forms.variadic_on_stack
    };
    assert!(on_stack(Platform::Darwin));
    assert!(!on_stack(Platform::Linux));
}

/// `ldexpf(0.0f, 3)` under Microsoft x64, the stub at 0x1010.
const LDEXPF_THREE: &[u8] = &[
    0x0f, 0x57, 0xc0, // 0x1000 xorps xmm0, xmm0
    0xba, 0x03, 0x00, 0x00, 0x00, // 0x1003 mov edx, 3
    0xe8, 0x03, 0x00, 0x00, 0x00, // 0x1008 call 0x1010
    0xc3, // 0x100d ret
    0x00, 0x00, // to 0x1010
    0xc3, // 0x1010 the stub
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// `LDEXPF_THREE`, its stub the import `ldexpf(float, int)`.
struct Ldexpf;

impl r2engine::body::Bytes for Ldexpf {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let offset = usize::try_from(vaddr.checked_sub(BASE)?).ok()?;
        let slice = LDEXPF_THREE.get(offset..)?;
        (!slice.is_empty()).then(|| slice[..slice.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        code_region(LDEXPF_THREE.len(), vaddr)
    }
}

impl r2engine::body::Program for Ldexpf {
    fn is_entry(&self, vaddr: u64) -> bool {
        matches!(vaddr, BASE | 0x1010)
    }
}

impl AloneProgram for Ldexpf {
    fn holds_static_data(&self, _vaddr: u64) -> bool {
        false
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.import_at(vaddr)
            .or_else(|| (vaddr == BASE).then(|| r2abi::SymbolName::new("caller")))
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == 0x1010).then(|| r2abi::SymbolName::new("ldexpf"))
    }
}

impl Program for Ldexpf {}

/// The int after a float takes the second position's RDX under Microsoft x64, never RCX.
#[test]
fn a_microsoft_x64_int_after_a_float_takes_the_second_position() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let response = decompile(&machine.under("ms"), &Ldexpf, BASE).expect("decompile");
    let text = response.output.text();
    let arguments = common::call_arguments(text, "ldexpf").expect("a call to ldexpf");
    assert_eq!(arguments.len(), 2, "{text}");
    assert_eq!(common::bare(&arguments[1]), "3", "{text}");
}

/// `rax = f(rdi); rdi = rax + 1; f(rdi); return 0`, `f` at 0x1011 being `mov eax, edi; ret`.
const CALL_TWICE: &[u8] = &[
    0xe8, 0x0c, 0x00, 0x00, 0x00, // 0x1000 call 0x1011
    0x48, 0x8d, 0x78, 0x01, // 0x1005 lea rdi, [rax+1]
    0xe8, 0x03, 0x00, 0x00, 0x00, // 0x1009 call 0x1011
    0x31, 0xc0, // 0x100e xor eax, eax
    0xc3, // 0x1010 ret
    0x89, 0xf8, 0xc3, // 0x1011 mov eax, edi; ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// A call that spelled its argument and then failed is a gap, so the `lea` its argument absorbed
/// reaches the text only through that gap: the ledger may not call any of its obligations rendered.
#[test]
fn an_absorbed_producer_of_an_unwritten_call_is_not_rendered() {
    // Through the program, so what the callee keeps is its register effect's (D320).
    let functions = [("caller", BASE, 0x11), ("arg0", 0x1011, 3)];
    let program =
        r2engine::program::OpenProgram::of(common::Literal::of_code(CALL_TWICE, &functions));
    let target = Program::target_at(&program, BASE).expect("a machine");
    let response = decompile(&target, &program, BASE).expect("decompile");
    let text = response.output.text().to_owned();
    // The callee reads `edi` alone, so `arg0` is its 32-bit lane and one projection precedes the call.
    assert!(
        text.contains("r2dec gap: CallNotRendered at 0x1000:15 "),
        "{text}"
    );
    let prepared = r2engine::native::prepared(&target, &program, BASE).expect("prepared");
    let graph = prepared.artifact().graph();
    let at_lea = response
        .obligation_ledger
        .as_ref()
        .expect("a ledger")
        .entries()
        .filter_map(|(id, outcome)| match id.instruction.site {
            r2ssa::CanonicalInstructionSite::Op(op) => graph
                .inst_for_op(op)
                .and_then(|inst| graph.instruction_for_inst(inst))
                .filter(|at| *at == 0x1005)
                .map(|_| (op, outcome)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(!at_lea.is_empty(), "{text}");
    for (op, outcome) in at_lea {
        assert_eq!(outcome, r2dec::ledger::Outcome::Gapped, "{op:?}\n{text}");
    }
}

/// `mov rax, rdi`, then `mov rcx, rax; shr rcx, 1; xor rax, rcx` `steps` times, then `ret`.
fn gray_steps(steps: usize) -> Vec<u8> {
    let mut bytes = vec![0x48, 0x89, 0xf8];
    for _ in 0..steps {
        bytes.extend([0x48, 0x89, 0xc1, 0x48, 0xd1, 0xe9, 0x48, 0x31, 0xc8]);
    }
    bytes.push(0xc3);
    bytes.resize(bytes.len() + 16, 0);
    bytes
}

/// Each step reads the value before it twice, so inlining every read doubles the text per step:
/// sixteen steps were 2^16 leaves. Over the duplication budget the value is a local: text is linear.
#[test]
fn a_value_read_twice_per_step_renders_in_text_linear_in_the_steps() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let length = |steps: usize| {
        let program = Fixture {
            bytes: gray_steps(steps),
            name: "gray",
        };
        let response = decompile(&machine.target(), &program, BASE).expect("decompile");
        let text = response.output.text().to_owned();
        assert!(!text.contains("r2dec gap"), "{text}");
        text.len()
    };
    let (eight, sixteen, thirty_two) = (length(8), length(16), length(32));
    // Linear text grows by twice as much over sixteen steps as over eight; doubling grows by 2^16.
    assert!(
        thirty_two - sixteen < 3 * (sixteen - eight),
        "8 steps: {eight} bytes, 16: {sixteen}, 32: {thirty_two}"
    );
}

/// `mov eax, edi; cdq; idiv esi; ret`: Sleigh divides EDX:EAX, a 64-bit dividend, by ESI.
const SIGNED_DIVIDE: &[u8] = &[
    0x89, 0xf8, // 1000 mov eax, edi
    0x99, // 1002 cdq
    0xf7, 0xfe, // 1003 idiv esi
    0xc3, // 1005 ret
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// The most negative dividend over -1 has no p-code quotient (r2il::eval) and is undefined in C,
/// so the quotient's arm for it is a residual; the remainder there is 0 in p-code, and C's `%` is
/// undefined, so that arm is the literal 0.
#[test]
fn a_signed_divide_of_the_most_negative_value_by_minus_one_is_not_a_c_division() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = Fixture {
        bytes: SIGNED_DIVIDE.to_vec(),
        name: "divide",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text().to_owned();
    let line = |operator: &str| {
        text.lines()
            .find(|line| line.contains(operator))
            .unwrap_or_else(|| panic!("no {operator}:\n{text}"))
    };
    let quotient = line(" / (int64_t)");
    assert!(quotient.contains("r2sleigh_residual_u64("), "{text}");
    assert!(quotient.contains(" ? "), "{text}");
    let remainder = line(" % (int64_t)");
    assert!(remainder.contains(" ? "), "{text}");
    assert!(!remainder.contains("r2sleigh_residual"), "{text}");
}

/// Staged renders `bytes` (padded for the lifter) with every obligation accounted: no refusal and
/// no unaccounted obligation in the proof line. The rendered text.
fn sited_staged(arch: &str, name: &'static str, bytes: &[u8]) -> String {
    let bytes = [bytes, &[0x90; 16]].concat();
    sited(arch, &Fixture { bytes, name })
}

/// `sited_staged` for a program that states the function at `halts` never returns.
fn sited_staged_halting(arch: &str, name: &'static str, bytes: &[u8], halts: u64) -> String {
    let bytes = [bytes, &[0x90; 16]].concat();
    sited(
        arch,
        &Halting {
            fixture: Fixture { bytes, name },
            halts,
        },
    )
}

fn sited(arch: &str, program: &dyn Program) -> String {
    let machine = Machine::on(arch, arch, 64, Platform::Linux);
    let response = decompile(&machine.target(), program, BASE).expect("decompile");
    let text = response.output.text().to_owned();
    assert!(!text.contains("r2sleigh refused"), "{text}");
    let proof = (text.lines())
        .find(|line| line.contains("r2dec proof:"))
        .unwrap_or_else(|| panic!("a proof line: {text}"));
    assert!(!proof.contains("unaccounted"), "{proof}");
    text
}

/// clang -O1 aarch64 `table_dispatch`: `blr x8` (arguments unproven) is a gap, and the `add x1,
/// x19, x20` it may read reaches it only through the call's CallUse carrier: the gap is its site.
const GAPPED_INDIRECT_CALL_A64: &[u8] = &[
    0xfd, 0x7b, 0xbd, 0xa9, 0xf5, 0x0b, 0x00, 0xf9, 0xf4, 0x4f, 0x02, 0xa9, 0xfd, 0x03, 0x00, 0x91,
    0xf3, 0x03, 0x01, 0xaa, 0xf4, 0x03, 0x1f, 0xaa, 0x15, 0x00, 0x00, 0x90, 0xb5, 0x02, 0x1c, 0x91,
    0xa8, 0x7a, 0x74, 0xf8, 0x61, 0x02, 0x14, 0x8b, 0x00, 0x01, 0x3f, 0xd6, 0x94, 0x06, 0x00, 0x91,
    0x9f, 0x0e, 0x00, 0xf1, 0x61, 0xff, 0xff, 0x54, 0xf4, 0x4f, 0x42, 0xa9, 0xf5, 0x0b, 0x40, 0xf9,
    0xfd, 0x7b, 0xc3, 0xa8, 0xc0, 0x03, 0x5f, 0xd6,
];

#[test]
fn a_gapped_call_is_the_site_of_the_carriers_it_reads() {
    let text = sited_staged("aarch64", "table_dispatch", GAPPED_INDIRECT_CALL_A64);
    assert!(text.contains("r2sleigh_residual_"), "{text}");
}

/// `rsi` is stored before a loop around `call r12` and carried through it; the loop phi reaches
/// only the gapped call's carrier read, so the call's gap is the phi's site too.
const LOOP_PHI_INTO_A_GAP: &[u8] = &[
    0x41, 0x54, // 1000 push r12
    0x53, // 1002 push rbx
    0x48, 0x83, 0xec, 0x18, // 1003 sub rsp, 0x18
    0x49, 0x89, 0xfc, // 1007 mov r12, rdi
    0x48, 0x89, 0x74, 0x24, 0x08, // 100a mov [rsp+8], rsi
    0x31, 0xdb, // 100f xor ebx, ebx
    0x48, 0x8d, 0x7c, 0x24, 0x08, // 1011 lea rdi, [rsp+8]
    0x41, 0xff, 0xd4, // 1016 call r12
    0x83, 0xc3, 0x01, // 1019 add ebx, 1
    0x83, 0xfb, 0x04, // 101c cmp ebx, 4
    0x75, 0xf0, // 101f jne 0x1011
    0x48, 0x83, 0xc4, 0x18, // 1021 add rsp, 0x18
    0x5b, // 1025 pop rbx
    0x41, 0x5c, // 1026 pop r12
    0xc3, // 1028 ret
];

#[test]
fn a_loop_phi_reaching_only_a_residual_has_that_site() {
    let text = sited_staged("x86-64", "loop_phi_into_a_gap", LOOP_PHI_INTO_A_GAP);
    assert!(text.contains("r2sleigh_residual_"), "{text}");
}

/// gcc -O2 `shape_byte_indexed_buffer`: the loop walks frame address `r9` in the unknown object
/// (S27), so one run escapes from `rsp + 8`, the lowest place whose address leaves (D290).
const EDGE_COPY_GAP: &[u8] = &[
    0xf3, 0x0f, 0x1e, 0xfa, 0x48, 0x83, 0xec, 0x68, 0x49, 0x89, 0xf0, 0x64, 0x48, 0x8b, 0x04, 0x25,
    0x28, 0x00, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x58, 0x31, 0xc0, 0x4c, 0x8d, 0x4c, 0x24, 0x10,
    0x8d, 0x0c, 0x40, 0x4c, 0x89, 0xc6, 0x48, 0x89, 0xfa, 0x83, 0xe1, 0x38, 0x48, 0xd3, 0xee, 0x89,
    0xc1, 0x83, 0xe1, 0x38, 0x48, 0xd3, 0xea, 0x31, 0xc2, 0x31, 0xf2, 0x41, 0x88, 0x14, 0x01, 0x48,
    0x83, 0xc0, 0x01, 0x48, 0x83, 0xf8, 0x40, 0x75, 0xd7, 0x66, 0x48, 0x0f, 0x6e, 0xe7, 0x48, 0x8d,
    0x54, 0x24, 0x50, 0x66, 0x0f, 0xef, 0xdb, 0x4c, 0x89, 0xc8, 0x66, 0x0f, 0x6f, 0x15, 0xde, 0x01,
    0x00, 0x00, 0x66, 0x0f, 0x6f, 0x2d, 0xe6, 0x01, 0x00, 0x00, 0x66, 0x0f, 0x6c, 0xe4, 0x66, 0x0f,
    0x6f, 0xc2, 0x48, 0x83, 0xc0, 0x20, 0x66, 0x0f, 0xfe, 0xd5, 0x66, 0x0f, 0x6f, 0xc8, 0x66, 0x0f,
    0x62, 0xc3, 0x66, 0x0f, 0x6a, 0xcb, 0x66, 0x0f, 0xef, 0xc4, 0x66, 0x0f, 0xd4, 0x40, 0xe0, 0x66,
    0x0f, 0xef, 0xcc, 0x66, 0x0f, 0xd4, 0x48, 0xf0, 0x0f, 0x29, 0x40, 0xe0, 0x0f, 0x29, 0x48, 0xf0,
    0x48, 0x39, 0xc2, 0x75, 0xc9, 0x48, 0xb8, 0x3f, 0x82, 0xfb, 0x08, 0xee, 0x23, 0xb8, 0x8f, 0x49,
    0xf7, 0xe0, 0x48, 0xc1, 0xea, 0x05, 0x48, 0x8d, 0x04, 0xd5, 0x00, 0x00, 0x00, 0x00, 0x48, 0x29,
    0xd0, 0x48, 0x8d, 0x04, 0xc2, 0x49, 0x29, 0xc0, 0x4a, 0x8b, 0x54, 0x04, 0x10, 0x48, 0x89, 0xd0,
    0x48, 0xc1, 0xe0, 0x05, 0x48, 0x29, 0xd0, 0x40, 0xf6, 0xc7, 0x01, 0x48, 0x8d, 0x54, 0x24, 0x08,
    0x49, 0x0f, 0x45, 0xd1, 0x48, 0x89, 0x44, 0x24, 0x08, 0x83, 0xe7, 0x07, 0x0f, 0xb6, 0x14, 0x3a,
    0x48, 0x01, 0xd0, 0x48, 0x8b, 0x54, 0x24, 0x58, 0x64, 0x48, 0x2b, 0x14, 0x25, 0x28, 0x00, 0x00,
    0x00, 0x75, 0x05, 0x48, 0x83, 0xc4, 0x68, 0xc3, 0xe8, 0x23, 0xf1, 0xff, 0xff,
];

#[test]
fn a_frame_address_a_vector_loop_walks_is_carried_on_its_edge() {
    // The protector's failure is `call 0x230`, which the program states never returns; the
    // unbounded byte index may reach the canary, so the check and its slot stay (D800).
    let text = sited_staged_halting("x86-64", "shape_byte_indexed_buffer", EDGE_COPY_GAP, 0x230);
    assert!(!text.contains("ValuesNotRendered"), "{text}");
    assert!(
        text.contains("rax_6 = (uint64_t)((uint64_t)(frame + 24U) + (uint64_t)8U);"),
        "{text}"
    );
    assert!(!text.contains("compiler-inserted"), "{text}");
}

/// A loop around `call r12` passing `&frame[8]` (never stored): the stack pointer the loop carries
/// is frame setup r2ssa states, so its loop obligations elide with the frame.
const LOOP_CARRIED_FRAME_SETUP: &[u8] = &[
    0x41, 0x54, // 1000 push r12
    0x53, // 1002 push rbx
    0x48, 0x83, 0xec, 0x18, // 1003 sub rsp, 0x18
    0x49, 0x89, 0xfc, // 1007 mov r12, rdi
    0x31, 0xdb, // 100a xor ebx, ebx
    0x48, 0x8d, 0x7c, 0x24, 0x08, // 100c lea rdi, [rsp+8]
    0x41, 0xff, 0xd4, // 1011 call r12
    0x83, 0xc3, 0x01, // 1014 add ebx, 1
    0x83, 0xfb, 0x04, // 1017 cmp ebx, 4
    0x75, 0xf0, // 101a jne 0x100c
    0x48, 0x83, 0xc4, 0x18, // 101c add rsp, 0x18
    0x5b, // 1020 pop rbx
    0x41, 0x5c, // 1021 pop r12
    0xc3, // 1023 ret
];

#[test]
fn a_loop_carried_stack_pointer_stated_as_frame_setup_elides_with_the_frame() {
    sited_staged(
        "x86-64",
        "loop_carried_frame_setup",
        LOOP_CARRIED_FRAME_SETUP,
    );
}

/// gcc -O1 aarch64 `shape_struct_array`: `add sp, sp, 0x60` before `ret` computes flags nothing
/// reads, which no longer keep the exit stack pointer out of the frame restore.
const RESTORE_BESIDE_UNREAD_FLAGS_A64: &[u8] = &[
    0xff, 0x83, 0x01, 0xd1, 0xfd, 0x7b, 0x05, 0xa9, 0xfd, 0x43, 0x01, 0x91, 0xe2, 0x00, 0x00, 0xf0,
    0x43, 0xf0, 0x46, 0xf9, 0xe3, 0x27, 0x00, 0xf9, 0x03, 0x00, 0x80, 0xd2, 0xe2, 0x03, 0x00, 0x2a,
    0xe4, 0x23, 0x00, 0x91, 0x06, 0xb1, 0x99, 0x52, 0x66, 0x37, 0xbe, 0x72, 0xc6, 0x00, 0x00, 0x0b,
    0xe0, 0x03, 0x04, 0xaa, 0x27, 0x36, 0x8f, 0x52, 0xe7, 0xc6, 0xb3, 0x72, 0xe8, 0x20, 0x00, 0x11,
    0x02, 0x00, 0x00, 0xb9, 0x65, 0x00, 0x01, 0x4a, 0x05, 0x04, 0x00, 0xb9, 0x42, 0x00, 0x07, 0x0b,
    0x00, 0x20, 0x00, 0x91, 0x63, 0x00, 0x08, 0x0b, 0x5f, 0x00, 0x06, 0x6b, 0x21, 0xff, 0xff, 0x54,
    0x61, 0x00, 0x80, 0x52, 0x00, 0x00, 0x80, 0xd2, 0x65, 0x36, 0x80, 0xd2, 0x05, 0x20, 0xc0, 0xf2,
    0xe3, 0x33, 0x00, 0x91, 0x82, 0x84, 0x40, 0xb8, 0x00, 0x08, 0x05, 0x9b, 0x22, 0x08, 0x7d, 0xd3,
    0x62, 0x68, 0x62, 0xb8, 0x00, 0x40, 0x02, 0xca, 0x21, 0x04, 0x00, 0x11, 0x3f, 0x2c, 0x00, 0x71,
    0x21, 0xff, 0xff, 0x54, 0xe1, 0x00, 0x00, 0xf0, 0xe3, 0x27, 0x40, 0xf9, 0x22, 0xf0, 0x46, 0xf9,
    0x63, 0x00, 0x02, 0xeb, 0x02, 0x00, 0x80, 0xd2, 0x81, 0x00, 0x00, 0x54, 0xfd, 0x7b, 0x45, 0xa9,
    0xff, 0x83, 0x01, 0x91, 0xc0, 0x03, 0x5f, 0xd6, 0x12, 0xfe, 0xff, 0x97,
];

#[test]
fn a_frame_restore_ignores_flags_nothing_reads() {
    sited_staged(
        "aarch64",
        "shape_struct_array",
        RESTORE_BESIDE_UNREAD_FLAGS_A64,
    );
}

/// Go's prologue: `lea r12, [rsp-0x20]; cmp r12, [r14+0x10]; jbe grow`, a body returning 1, and a
/// `grow` block calling `runtime.morestack_noctxt` and jumping back to the entry.
const GO_STACK_CHECK: &[u8] = &[
    0x4c, 0x8d, 0x64, 0x24, 0xe0, // 0x00 lea r12, [rsp - 0x20]
    0x4d, 0x3b, 0x66, 0x10, // 0x05 cmp r12, [r14 + 0x10]
    0x76, 0x0e, // 0x09 jbe 0x19
    0x48, 0x83, 0xec, 0x28, // 0x0b sub rsp, 0x28
    0xb8, 0x01, 0x00, 0x00, 0x00, // 0x0f mov eax, 1
    0x48, 0x83, 0xc4, 0x28, // 0x14 add rsp, 0x28
    0xc3, // 0x18 ret
    0xe8, 0x12, 0x00, 0x00, 0x00, // 0x19 call 0x30
    0xe9, 0xdd, 0xff, 0xff, 0xff, // 0x1e jmp 0x00
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 0x23
    0xc3, // 0x30 runtime.morestack_noctxt.abi0
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

/// The prologue on AArch64: `ldr x16, [x28, 0x10]; sub x17, sp, 0x20; cmp x17, x16; b.ls grow`,
/// whose `b.ls` is `!(x16 <= x17) || x17 - x16 == 0`.
const GO_STACK_CHECK_A64: &[u8] = &[
    0x90, 0x0b, 0x40, 0xf9, // 0x00 ldr x16, [x28, 0x10]
    0xf1, 0x83, 0x00, 0xd1, // 0x04 sub x17, sp, 0x20
    0x3f, 0x02, 0x10, 0xeb, // 0x08 cmp x17, x16
    0xa9, 0x00, 0x00, 0x54, // 0x0c b.ls 0x20
    0xff, 0x83, 0x00, 0xd1, // 0x10 sub sp, sp, 0x20
    0x20, 0x00, 0x80, 0xd2, // 0x14 mov x0, 1
    0xff, 0x83, 0x00, 0x91, // 0x18 add sp, sp, 0x20
    0xc0, 0x03, 0x5f, 0xd6, // 0x1c ret
    0xe3, 0x03, 0x1e, 0xaa, // 0x20 mov x3, x30
    0x03, 0x00, 0x00, 0x94, // 0x24 bl 0x30
    0xf6, 0xff, 0xff, 0x17, // 0x28 b 0x00
    0x1f, 0x20, 0x03, 0xd5, // 0x2c nop
    0xc0, 0x03, 0x5f, 0xd6, // 0x30 runtime.morestack_noctxt.abi0
    0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, // 0x34
];

/// The same prologue whose growth path runs `cpuid` before it calls: an effect no model accounts
/// for.
const GO_STACK_CHECK_EFFECTFUL: &[u8] = &[
    0x4c, 0x8d, 0x64, 0x24, 0xe0, // 0x00 lea r12, [rsp - 0x20]
    0x4d, 0x3b, 0x66, 0x10, // 0x05 cmp r12, [r14 + 0x10]
    0x76, 0x0e, // 0x09 jbe 0x19
    0x48, 0x83, 0xec, 0x28, // 0x0b sub rsp, 0x28
    0xb8, 0x01, 0x00, 0x00, 0x00, // 0x0f mov eax, 1
    0x48, 0x83, 0xc4, 0x28, // 0x14 add rsp, 0x28
    0xc3, // 0x18 ret
    0x0f, 0xa2, // 0x19 cpuid
    0xe8, 0x10, 0x00, 0x00, 0x00, // 0x1b call 0x30
    0xe9, 0xdb, 0xff, 0xff, 0xff, // 0x20 jmp 0x00
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 0x25
    0xc3, // 0x30 runtime.morestack_noctxt.abi0
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
];

/// The Go prologue's bytes, stated Go, its stack-growth routine under the name a test gives it.
struct GoStack {
    fixture: Fixture,
    growth: String,
}

impl r2engine::body::Bytes for GoStack {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        self.fixture.read(vaddr, max)
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        self.fixture.region(vaddr)
    }
}

impl r2engine::body::Program for GoStack {
    fn is_entry(&self, vaddr: u64) -> bool {
        self.fixture.is_entry(vaddr)
    }
}

impl AloneProgram for GoStack {
    fn holds_static_data(&self, vaddr: u64) -> bool {
        self.fixture.holds_static_data(vaddr)
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        self.fixture.extents()
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        match vaddr.checked_sub(BASE) {
            Some(0x30) => Some(r2abi::SymbolName::new(self.growth.as_str())),
            _ => self.fixture.name_at(vaddr),
        }
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.fixture.import_at(vaddr)
    }

    fn language_at(&self, _vaddr: u64) -> r2engine::program::SourceLanguage {
        r2engine::program::SourceLanguage::Go
    }
}

impl Program for GoStack {}

/// The machine under Go's ABIInternal, which states `g.stackguard0`.
fn go_machine() -> Machine {
    go_machine_on("x86-64")
}

fn go_machine_on(arch: &str) -> Machine {
    let mut machine = Machine::on(arch, arch, 64, Platform::Linux);
    let id = ConventionId::go(arch, 64, Kernel::Linux, Some((1, 21))).expect("ABIInternal");
    let compiler = LanguageProfile::parse(
        machine
            .embedded
            .compiler_spec_of("golang")
            .expect("a Go specification"),
    )
    .expect("parses")
    .under("abi-internal")
    .expect("ABIInternal's prototype");
    let model = convention_model(
        &machine.embedded.arch,
        64,
        (Kernel::Linux, CLibrary::Glibc, Default::default()),
        &compiler,
        id.row(),
    )
    .expect("ABIInternal's model");
    assert!(
        model.stack_bound().is_some(),
        "the convention states g.stackguard0"
    );
    machine.conventions.insert(
        "golang",
        Under {
            convention: std::sync::Arc::new(model),
            compiler,
        },
    );
    machine
}

/// The Go prologue's program, its growth routine under `growth`'s name.
fn go_stack(growth: &str) -> GoStack {
    GoStack {
        fixture: Fixture {
            bytes: GO_STACK_CHECK.to_vec(),
            name: "main.main",
        },
        growth: growth.to_owned(),
    }
}

#[test]
fn a_go_stack_check_is_compiler_inserted_by_the_runtime_model() {
    let machine = go_machine();
    let program = go_stack("runtime.morestack_noctxt.abi0");
    let response = decompile(&machine.under("golang"), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("morestack"), "{text}");
    assert!(
        !text.contains("if ("),
        "the body runs unconditionally:\n{text}"
    );
    assert!(
        text.contains("compiler-inserted (assuming go-runtime)"),
        "{text}"
    );
}

#[test]
fn an_aarch64_go_stack_check_is_compiler_inserted_by_the_runtime_model() {
    let machine = go_machine_on("aarch64");
    let program = GoStack {
        fixture: Fixture {
            bytes: GO_STACK_CHECK_A64.to_vec(),
            name: "main.main",
        },
        growth: "runtime.morestack_noctxt.abi0".to_owned(),
    };
    let response = decompile(&machine.under("golang"), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("morestack"), "{text}");
    assert!(
        !text.contains("if ("),
        "the body runs unconditionally:\n{text}"
    );
    assert!(
        text.contains("compiler-inserted (assuming go-runtime)"),
        "{text}"
    );
}

/// The same compare stays a branch where the convention states no bound, or where no runtime
/// model says the failing edge's callee re-enters.
#[test]
fn a_stack_compare_without_a_bound_or_a_model_stays_a_branch() {
    let machine = go_machine();
    let c = decompile(
        &machine.target(),
        &go_stack("runtime.morestack_noctxt.abi0"),
        BASE,
    )
    .expect("decompile");
    assert!(c.output.text().contains("morestack"), "{}", c.output);
    let unmodelled =
        decompile(&machine.under("golang"), &go_stack("main.grow"), BASE).expect("decompile");
    assert!(
        unmodelled.output.text().contains("main_grow"),
        "{}",
        unmodelled.output
    );
    assert!(!unmodelled.output.text().contains("compiler-inserted"));
    let effectful = GoStack {
        fixture: Fixture {
            bytes: GO_STACK_CHECK_EFFECTFUL.to_vec(),
            name: "main.main",
        },
        growth: "runtime.morestack_noctxt.abi0".to_owned(),
    };
    let effectful = decompile(&machine.under("golang"), &effectful, BASE).expect("decompile");
    assert!(
        !effectful.output.text().contains("compiler-inserted"),
        "{}",
        effectful.output
    );
}

/// `mixed_touch` of `tests/corpus/shapes.c`, stripped: a byte at `rdi`, a word at `rdi + 2`, a
/// dword at `rdi + 4` and a qword at `rdi + 8`.
const FIELDS_THROUGH_RDI: &[u8] = &[
    0x0f, 0xb6, 0x07, // movzx eax, byte [rdi]
    0x04, 0x03, // add al, 3
    0x88, 0x07, // mov [rdi], al
    0x66, 0x81, 0x77, 0x02, 0xef, 0xbe, // xor word [rdi + 2], 0xbeef
    0xc7, 0x47, 0x04, 0x07, 0x00, 0x00, 0x00, // mov dword [rdi + 4], 7
    0x48, 0xc7, 0x47, 0x08, 0x09, 0x00, 0x00, 0x00, // mov qword [rdi + 8], 9
    0xc3, // ret
];

/// A parameter read only through constant offsets is a pointer to the structure they lay out
/// (doc/adr-aggregates.md).
#[test]
fn a_parameter_read_at_constant_offsets_points_to_the_structure_they_lay_out() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: FIELDS_THROUGH_RDI.to_vec(),
        name: "fields",
    };
    let text = decompile(&target, &program, BASE)
        .expect("decompile")
        .output;
    let text = text.text();
    let tag = format!("fcn_{BASE:x}_arg0");
    for line in [
        format!("struct {tag} {{"),
        "    r2sleigh_unproven_u8 f_0;".into(),
        "    r2sleigh_unproven_u8 _pad_1[1];".into(),
        "    r2sleigh_unproven_u16 f_2;".into(),
        "    r2sleigh_unproven_u64 f_8;".into(),
    ] {
        assert!(text.contains(&line), "no `{line}`:\n{text}");
    }
    assert!(text.contains(&format!("(struct {tag}* arg0)")), "{text}");
    assert!(
        text.contains("1 structure laid out from a parameter's accesses"),
        "{text}"
    );
    // Each access through the parameter is a byte copy at the member's address (P9b).
    assert!(
        text.contains("r2sleigh_load_u16((void*)&arg0->f_2)"),
        "{text}"
    );
    assert!(!text.contains("(uint64_t)arg0 + "), "{text}");
}

/// One access at the parameter itself is a scalar pointer, fields of one width are an array's as
/// much as a structure's, and an indexed access is an element: none lays out a structure.
#[test]
fn a_parameter_read_once_or_by_index_lays_out_no_structure() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    for (name, bytes) in [
        // mov dword [rdi], 7; ret
        ("once", vec![0xc7, 0x07, 0x07, 0x00, 0x00, 0x00, 0xc3]),
        // mov qword [rdi], 1; mov qword [rdi + 8], 2; ret: one width is an array's as much
        (
            "uniform",
            vec![
                0x48, 0xc7, 0x07, 0x01, 0x00, 0x00, 0x00, 0x48, 0xc7, 0x47, 0x08, 0x02, 0x00, 0x00,
                0x00, 0xc3,
            ],
        ),
        // mov dword [rdi + rsi*4], 7; mov dword [rdi + 4], 1; ret
        (
            "indexed",
            vec![
                0xc7, 0x04, 0xb7, 0x07, 0x00, 0x00, 0x00, 0xc7, 0x47, 0x04, 0x01, 0x00, 0x00, 0x00,
                0xc3,
            ],
        ),
    ] {
        let program = Fixture { bytes, name };
        let output = decompile(&target, &program, BASE)
            .expect("decompile")
            .output;
        assert!(!output.text().contains("struct fcn_"), "{name}:\n{output}");
    }
}

/// Whether the `RAX` a block of the prepared tier begins with merges its ways in.
fn merges_rax_at(artifact: &r2ssa::SsaArtifact, block: u64) -> bool {
    artifact
        .named_block(block)
        .is_some_and(|block| block.phis().iter().any(|phi| phi.dst.name() == "RAX"))
}

/// Whether a `rax` the C assigns before its loop is assigned again inside it: the value the
/// back edge carries, rather than the one the loop was entered with on every pass.
fn loop_carries_rax(output: &str) -> bool {
    let opens = |line: &str| {
        let line = line.trim();
        line == "for (; ; ) {"
            || line == "do {"
            || (line.starts_with("while (") && line.ends_with(") {"))
    };
    let Some(at) = output.lines().position(opens) else {
        return false;
    };
    let lines: Vec<&str> = output.lines().collect();
    let (before, inside) = (lines[..at].join("\n"), lines[at + 1..].join("\n"));
    let assigned = |text: &str| {
        text.lines()
            .filter_map(|line| line.trim_start().split_once(" = ").map(|(name, _)| name))
            .filter(|name| name.starts_with("rax_"))
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    };
    !assigned(&before).is_disjoint(&assigned(&inside))
}

/// A loop that writes its accumulator only by `cmpxchg`'s or `cmovcc`'s `SELECT` carries it to its
/// header: a retry compares against what the failed compare loaded, which equivalence never runs.
#[test]
fn a_loop_carries_a_register_only_a_conditional_write_defines() {
    for (name, header, bytes) in [
        (
            "cmpxchg32",
            0x1002,
            &[
                0x8b, 0x07, // 1000 mov eax, [rdi]
                0x89, 0xc1, // 1002 mov ecx, eax
                0x09, 0xf1, // 1004 or ecx, esi
                0x0f, 0xb1, 0x0f, // 1006 cmpxchg [rdi], ecx
                0x75, 0xf7, // 1009 jne 0x1002
                0xc3, // 100b ret
            ][..],
        ),
        (
            "cmpxchg64",
            0x1003,
            &[
                0x48, 0x8b, 0x07, // 1000 mov rax, [rdi]
                0x48, 0x89, 0xc1, // 1003 mov rcx, rax
                0x48, 0x09, 0xf1, // 1006 or rcx, rsi
                0x48, 0x0f, 0xb1, 0x0f, // 1009 cmpxchg [rdi], rcx
                0x75, 0xf4, // 100d jne 0x1003
                0xc3, // 100f ret
            ][..],
        ),
        (
            "cmpxchg16",
            0x1003,
            &[
                0x66, 0x8b, 0x07, // 1000 mov ax, [rdi]
                0x89, 0xc1, // 1003 mov ecx, eax
                0x09, 0xf1, // 1005 or ecx, esi
                0x66, 0x0f, 0xb1, 0x0f, // 1007 cmpxchg [rdi], cx
                0x75, 0xf6, // 100b jne 0x1003
                0xc3, // 100d ret
            ][..],
        ),
        (
            "cmov64",
            0x1002,
            &[
                0x31, 0xc0, // 1000 xor eax, eax
                0x48, 0x8b, 0x17, // 1002 mov rdx, [rdi]
                0x48, 0x39, 0xc2, // 1005 cmp rdx, rax
                0x48, 0x0f, 0x4f, 0xc2, // 1008 cmovg rax, rdx
                0x48, 0x83, 0xc7, 0x08, // 100c add rdi, 8
                0xff, 0xce, // 1010 dec esi
                0x75, 0xee, // 1012 jne 0x1002
                0xc3, // 1014 ret
            ][..],
        ),
        (
            "cmov16",
            0x1002,
            &[
                0x31, 0xc0, // 1000 xor eax, eax
                0x66, 0x8b, 0x17, // 1002 mov dx, [rdi]
                0x66, 0x39, 0xc2, // 1005 cmp dx, ax
                0x66, 0x0f, 0x4f, 0xc2, // 1008 cmovg ax, dx
                0x48, 0x83, 0xc7, 0x02, // 100c add rdi, 2
                0xff, 0xce, // 1010 dec esi
                0x75, 0xee, // 1012 jne 0x1002
                0xc3, // 1014 ret
            ][..],
        ),
    ] {
        let machine = Machine::new("x86-64", "x86-64", 64);
        let target = machine.target();
        let program = Fixture {
            bytes: bytes.to_vec(),
            name,
        };
        let artifact = r2engine::native::prepared(&target, &program, BASE).expect("prepared");
        let ssa = artifact.artifact();
        assert!(merges_rax_at(ssa, header), "{name}: {}", ssa.dump());
        let response = decompile(&target, &program, BASE).expect("decompile");
        let output = response.output.text();
        assert!(loop_carries_rax(output), "{name}: {output}");
    }
}

/// `xor eax, eax; test rsi, rsi; je ret; cmpxchg [rdi], edx; ret`: the return reads `rax` merged
/// from the skipped arm and the compare's, rather than refusing the function as unsupported.
#[test]
fn a_conditional_write_on_one_arm_merges_where_the_arms_join() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: vec![
            0x31, 0xc0, // 1000 xor eax, eax
            0x48, 0x85, 0xf6, // 1002 test rsi, rsi
            0x74, 0x03, // 1005 je 0x100a
            0x0f, 0xb1, 0x17, // 1007 cmpxchg [rdi], edx
            0xc3, // 100a ret
        ],
        name: "exchange_if",
    };
    let artifact = r2engine::native::prepared(&target, &program, BASE).expect("prepared");
    let ssa = artifact.artifact();
    assert!(merges_rax_at(ssa, 0x100a), "{}", ssa.dump());
    let output = decompile(&target, &program, BASE)
        .expect("decompile")
        .output;
    let text = output.text();
    for absent in ["UnsupportedInstruction", "r2sleigh_residual_u64"] {
        assert!(!text.contains(absent), "{absent}: {text}");
    }
}

/// `mov eax, [rip+1]; ret` over the four bytes at 0x1007, which nothing writes: the load reads
/// what the container holds there on every run, so it is the constant (P5).
#[test]
fn a_load_of_bytes_nothing_writes_is_the_constant_they_hold() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: vec![
            0x8b, 0x05, 0x01, 0x00, 0x00, 0x00, // 1000 mov eax, [rip+1]
            0xc3, // 1006 ret
            0x44, 0x33, 0x22, 0x11, // 1007 the bytes
        ],
        name: "load",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(output.contains("0x11223344"), "{output}");
    assert!(!output.contains("r2sleigh_load_u32("), "{output}");
}

/// `cmpxchg [rip+7], ecx; mov eax, [rip+1]; ret` over the four bytes at 0x100e: the compare may write
/// them, so the load reads memory rather than the constant the container holds there (P5).
#[test]
fn a_load_of_bytes_a_conditional_store_writes_is_not_read_only() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    let program = Fixture {
        bytes: vec![
            0x0f, 0xb1, 0x0d, 0x07, 0x00, 0x00, 0x00, // 1000 cmpxchg [rip+7], ecx
            0x8b, 0x05, 0x01, 0x00, 0x00, 0x00, // 1007 mov eax, [rip+1]
            0xc3, // 100d ret
            0x44, 0x33, 0x22, 0x11, // 100e the bytes
        ],
        name: "exchange_then_load",
    };
    let response = decompile(&target, &program, BASE).expect("decompile");
    let output = response.output.text();
    assert!(!output.contains("0x11223344"), "{output}");
}

/// `mov eax, 0; test rax, rax; je; call rax`, a weak undefined reference the linker made 0: the
/// guard is decided, so the call under it is no obligation (audit D13, P5).
#[test]
fn a_call_under_a_guard_the_constants_decide_is_no_call_to_zero() {
    let rendered = rendered(
        &[
            0xb8, 0x00, 0x00, 0x00, 0x00, // 1000 mov eax, 0
            0x48, 0x85, 0xc0, // 1005 test rax, rax
            0x74, 0x02, // 1008 je 0x100c
            0xff, 0xd0, // 100a call rax
            0xc3, // 100c ret
            0x90, 0x90, 0x90, // 100d padding
        ],
        "weak_guard",
    );
    for absent in ["fcn_0", "1U", "r2sleigh_residual", "r2dec gap"] {
        assert!(!rendered.contains(absent), "{absent}:\n{rendered}");
    }
}

/// `test rdi, rdi; je skip; call 0; skip: mov rsi, rsp; call callee`: the guard is a parameter, so
/// the call to an unmapped target stays, and the stack pointer merging past it is still the frame.
#[test]
fn a_stack_pointer_merged_past_a_call_to_nowhere_is_the_frame_argument_it_is() {
    let rendered = rendered(
        &[
            0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
            0x48, 0x85, 0xff, // 1004 test rdi, rdi
            0x74, 0x05, // 1007 je 0x100e
            0xe8, 0xf2, 0xef, 0xff, 0xff, // 1009 call 0
            0xbf, 0x00, 0x10, 0x00, 0x00, // 100e mov edi, 0x1000
            0x48, 0x89, 0xe6, // 1013 mov rsi, rsp
            0x48, 0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00, // 1016 mov qword [rsp], 0
            0xe8, 0x0d, 0x00, 0x00, 0x00, // 101e call 0x1030
            0x48, 0x83, 0xc4, 0x18, // 1023 add rsp, 0x18
            0xc3, // 1027 ret
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 1028 padding
            0x48, 0x8b, 0x06, // 1030 mov rax, [rsi]
            0x48, 0x01, 0xf8, // 1033 add rax, rdi
            0xc3, // 1036 ret
        ],
        "frame_past_a_missing_call",
    );
    assert!(!rendered.contains("r2sleigh refused"), "{rendered}");
    assert!(
        // The extern is the callee's header, whose second parameter is the pointer it loads through.
        rendered.contains("fcn_1030(0x1000, (r2sleigh_unproven_u8*)(uint64_t)(frame + 16U))"),
        "{rendered}"
    );
}

/// glibc's `__run_exit_handlers`: registers its loop writes only on some paths, merged with their
/// arrival before an indirect call, are no count of that call's arguments, so the formals stay three.
#[test]
fn registers_written_on_one_path_before_an_unknown_call_are_no_parameters() {
    let rendered = rendered(
        &[
            0x41, 0x55, 0x41, 0x54, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x55, 0x53, 0x48, 0x89, 0xf5,
            0x89, 0xfb, 0x41, 0x89, 0xd4, 0x48, 0x83, 0xec, 0x08, 0x48, 0x85, 0xc0, 0x74, 0x05,
            0xe8, 0xbf, 0x97, 0xbf, 0xff, 0x4c, 0x8b, 0x6d, 0x00, 0x4d, 0x85, 0xed, 0x74, 0x5a,
            0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00, 0x49, 0x8b, 0x45, 0x08, 0x48, 0x89, 0xc2, 0x48,
            0xc1, 0xe2, 0x05, 0x48, 0x85, 0xc0, 0x49, 0x8d, 0x4c, 0x15, 0xf0, 0x74, 0x2e, 0x48,
            0x83, 0xe8, 0x01, 0x49, 0x89, 0x45, 0x08, 0x48, 0x8b, 0x11, 0x48, 0x83, 0xfa, 0x03,
            0x0f, 0x84, 0xb6, 0x00, 0x00, 0x00, 0x48, 0x83, 0xfa, 0x04, 0x0f, 0x84, 0x7c, 0x00,
            0x00, 0x00, 0x48, 0x83, 0xfa, 0x02, 0x74, 0x46, 0x48, 0x83, 0xe9, 0x20, 0x48, 0x85,
            0xc0, 0x75, 0xd2, 0x49, 0x8b, 0x45, 0x00, 0x48, 0x85, 0xc0, 0x48, 0x89, 0x45, 0x00,
            0x0f, 0x85, 0xa9, 0x00, 0x00, 0x00, 0x45, 0x84, 0xe4, 0x74, 0x20, 0xb8, 0x48, 0x6b,
            0x4a, 0x00, 0x48, 0x3d, 0x50, 0x6b, 0x4a, 0x00, 0x73, 0x13, 0x48, 0x89, 0xc5, 0xff,
            0x55, 0x00, 0x48, 0x83, 0xc5, 0x08, 0x48, 0x81, 0xfd, 0x50, 0x6b, 0x4a, 0x00, 0x72,
            0xf0, 0x89, 0xdf, 0xe8, 0x40, 0xa4, 0x02, 0x00, 0x48, 0xc1, 0xe0, 0x05, 0x89, 0xdf,
            0x49, 0x8d, 0x54, 0x05, 0x10, 0x48, 0x8b, 0x42, 0x08, 0x48, 0x8b, 0x72, 0x10, 0x48,
            0xc1, 0xc8, 0x11, 0x64, 0x48, 0x33, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00, 0xff, 0xd0,
            0xe9, 0x59, 0xff, 0xff, 0xff, 0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x48, 0xc1, 0xe0, 0x05, 0x89, 0xde, 0x49, 0x8d, 0x54, 0x05, 0x10, 0x48, 0x8b, 0x42,
            0x08, 0x48, 0x8b, 0x7a, 0x10, 0x48, 0xc1, 0xc8, 0x11, 0x64, 0x48, 0x33, 0x04, 0x25,
            0x30, 0x00, 0x00, 0x00, 0xff, 0xd0, 0xe9, 0x29, 0xff, 0xff, 0xff, 0x66, 0x0f, 0x1f,
            0x84, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xc1, 0xe0, 0x05, 0x49, 0x8b, 0x44, 0x05,
            0x18, 0x48, 0xc1, 0xc8, 0x11, 0x64, 0x48, 0x33, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00,
            0xff, 0xd0, 0xe9, 0x03, 0xff, 0xff, 0xff, 0x4c, 0x89, 0xef, 0xe8, 0xfb, 0xb8, 0x00,
            0x00, 0xe9, 0xe7, 0xfe, 0xff, 0xff,
        ],
        "run_exit_handlers",
    );
    assert!(
        rendered.signature.contains("arg2)"),
        "{}",
        rendered.signature
    );
    assert!(
        !rendered.signature.contains("arg3"),
        "{}",
        rendered.signature
    );
}

/// `edi == 0 ? 5 : 7` the way a compiler joins two returns of different values: both arms move
/// theirs into eax and one `ret` follows.
const RETURNS_JOINED_BY_A_JUMP: &[u8] = &[
    0x85, 0xff, // 1000 test edi, edi
    0x74, 0x07, // 1002 je 0x100b
    0xb8, 0x07, 0x00, 0x00, 0x00, // 1004 mov eax, 7
    0xeb, 0x05, // 1009 jmp 0x1010
    0xb8, 0x05, 0x00, 0x00, 0x00, // 100b mov eax, 5
    0xc3, // 1010 ret
];

/// The same two arms with the same value in both, which is one return the source wrote once.
const ONE_VALUE_JOINED_BY_A_JUMP: &[u8] = &[
    0x85, 0xff, // 1000 test edi, edi
    0x74, 0x07, // 1002 je 0x100b
    0xb8, 0x05, 0x00, 0x00, 0x00, // 1004 mov eax, 5
    0xeb, 0x05, // 1009 jmp 0x1010
    0xb8, 0x05, 0x00, 0x00, 0x00, // 100b mov eax, 5
    0xc3, // 1010 ret
];

#[test]
fn returns_a_compiler_joined_are_written_in_the_arms_that_choose_their_values() {
    let text = rendered(RETURNS_JOINED_BY_A_JUMP, "joined_returns");
    assert_eq!(statements_returning(&text), 2, "{text}");
    assert!(!text.contains("goto"), "{text}");
    run_rendered(
        "joined_returns",
        &[&text],
        r#"int main(void) {
    if (joined_returns(0) != 5) return 1;
    if (joined_returns(1) != 7) return 2;
    if (joined_returns(0x100000000ull) != 5) return 3;
    return 0;
}"#,
    );
}

#[test]
fn a_value_every_edge_carries_is_one_return() {
    let text = rendered(ONE_VALUE_JOINED_BY_A_JUMP, "one_value");
    assert_eq!(statements_returning(&text), 1, "{text}");
}

/// `edi == 0 && esi == 0 ? 1 : 0` as a compiler joins it: both tests jump to the `xor`, the `1`
/// arm jumps over it, and one `ret` follows.
const CONJUNCTION_JOINED_BY_A_JUMP: &[u8] = &[
    0x85, 0xff, // 1000 test edi, edi
    0x75, 0x0b, // 1002 jne 0x100f
    0x85, 0xf6, // 1004 test esi, esi
    0x75, 0x07, // 1006 jne 0x100f
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1008 mov eax, 1
    0xeb, 0x02, // 100d jmp 0x1011
    0x31, 0xc0, // 100f xor eax, eax
    0xc3, // 1011 ret
];

#[test]
fn a_conjunction_whose_arms_join_at_one_return_returns_in_each_arm() {
    // The chain stage makes one test of the two, then the arms that fall to the `ret` each hold it.
    let text = rendered(CONJUNCTION_JOINED_BY_A_JUMP, "both_zero");
    let tests = text
        .lines()
        .filter(|line| line.trim_start().starts_with("if "));
    assert_eq!(tests.clone().count(), 1, "{text}");
    assert!(tests.clone().all(|line| line.contains(" && ")), "{text}");
    assert_eq!(statements_returning(&text), 2, "{text}");
    assert!(!text.contains("goto"), "{text}");
    run_rendered(
        "both_zero",
        &[&text],
        r#"int main(void) {
    if (both_zero(0, 0) != 1) return 1;
    if (both_zero(1, 0) != 0) return 2;
    if (both_zero(0, 1) != 0) return 3;
    if (both_zero(1, 1) != 0) return 4;
    return 0;
}"#,
    );
}

/// How many `return` statements a rendering writes.
fn statements_returning(text: &str) -> usize {
    (text.lines())
        .filter(|line| line.trim_start().starts_with("return"))
        .count()
}

/// `while (*p) { if (*p == c) return 1; p++; } return 0;`: the loop has two exits, and the second
/// is reached from inside it.
const SEARCH_WITH_TWO_EXITS: &[u8] = &[
    0x80, 0x3f, 0x00, // 1000 cmp byte [rdi], 0
    0x74, 0x0a, // 1003 je 0x100f
    0x40, 0x3a, 0x37, // 1005 cmp sil, [rdi]
    0x74, 0x08, // 1008 je 0x1012
    0x48, 0xff, 0xc7, // 100a inc rdi
    0xeb, 0xf1, // 100d jmp 0x1000
    0x31, 0xc0, // 100f xor eax, eax
    0xc3, // 1011 ret
    0xb8, 0x01, 0x00, 0x00, 0x00, // 1012 mov eax, 1
    0xc3, // 1017 ret
];

#[test]
fn a_return_a_loop_exits_to_is_written_where_it_exits() {
    let text = rendered(SEARCH_WITH_TWO_EXITS, "has_byte");
    assert!(!text.contains("goto"), "{text}");
    run_rendered(
        "has_byte",
        &[&text],
        r#"int main(void) {
    if ((uint32_t)has_byte((uint64_t)"abc", 'b') != 1) return 1;
    if ((uint32_t)has_byte((uint64_t)"abc", 'c') != 1) return 2;
    if ((uint32_t)has_byte((uint64_t)"abc", 'z') != 0) return 3;
    if ((uint32_t)has_byte((uint64_t)"", 'z') != 0) return 4;
    return 0;
}"#,
    );
}

/// The same search whose end-of-string exit goes on to choose between two returns on `edx`: an
/// exit with one way in and a closed subtree of three blocks, beside the found exit.
const SEARCH_WITH_A_BRANCHING_EXIT: &[u8] = &[
    0x80, 0x3f, 0x00, // 1000 cmp byte [rdi], 0
    0x74, 0x0a, // 1003 je 0x100f
    0x40, 0x3a, 0x37, // 1005 cmp sil, [rdi]
    0x74, 0x15, // 1008 je 0x101f
    0x48, 0xff, 0xc7, // 100a inc rdi
    0xeb, 0xf1, // 100d jmp 0x1000
    0x85, 0xd2, // 100f test edx, edx
    0x74, 0x06, // 1011 je 0x1019
    0xb8, 0x00, 0x00, 0x00, 0x00, // 1013 mov eax, 0
    0xc3, // 1018 ret
    0xb8, 0x03, 0x00, 0x00, 0x00, // 1019 mov eax, 3
    0xc3, // 101e ret
    0xb8, 0x01, 0x00, 0x00, 0x00, // 101f mov eax, 1
    0xc3, // 1024 ret
];

#[test]
fn an_exit_that_only_the_loop_reaches_is_written_in_the_loop_with_what_it_goes_on_to() {
    let text = rendered(SEARCH_WITH_A_BRANCHING_EXIT, "which_byte");
    assert!(!text.contains("goto"), "{text}");
    run_rendered(
        "which_byte",
        &[&text],
        r#"int main(void) {
    if ((uint32_t)which_byte((uint64_t)"abc", 'b', 1) != 1) return 1;
    if ((uint32_t)which_byte((uint64_t)"abc", 'c', 0) != 1) return 2;
    if ((uint32_t)which_byte((uint64_t)"abc", 'z', 1) != 0) return 3;
    if ((uint32_t)which_byte((uint64_t)"abc", 'z', 0) != 3) return 4;
    return 0;
}"#,
    );
}

/// Code whose second function, at `callee`, the first calls and no summary reads: each call
/// declares the callee's own signature (D801).
struct CallsAFunction {
    code: &'static [u8],
    callee: u64,
    /// The stub of the import the callee ends by jumping to, and its name.
    import: (u64, &'static str),
}

impl r2engine::body::Bytes for CallsAFunction {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        let offset = usize::try_from(vaddr.checked_sub(BASE)?).ok()?;
        let slice = self.code.get(offset..)?;
        (!slice.is_empty()).then(|| slice[..slice.len().min(max)].to_vec())
    }

    fn region(&self, vaddr: u64) -> Option<r2engine::body::Region> {
        code_region(self.code.len(), vaddr)
    }
}

impl r2engine::body::Program for CallsAFunction {
    fn is_entry(&self, vaddr: u64) -> bool {
        vaddr == BASE || vaddr == self.callee || self.import_at(vaddr).is_some()
    }
}

impl AloneProgram for CallsAFunction {
    fn holds_static_data(&self, _vaddr: u64) -> bool {
        false
    }

    fn extents(&self) -> &r2types::ProgramExtents {
        const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
        NONE
    }

    fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        self.import_at(vaddr)
            .or_else(|| (vaddr == BASE).then(|| r2abi::SymbolName::new("scan")))
    }

    fn import_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
        (vaddr == self.import.0).then(|| r2abi::SymbolName::new(self.import.1))
    }
}

impl Program for CallsAFunction {}

/// `release` hands XMM0 back (D208) and its arity is a floor, so its call states no result: its
/// extern is its header's, the carrier, never `void` (S36); `scan`'s result is unproven either way.
#[test]
fn a_call_to_a_void_callee_leaves_the_exit_returning_it_no_value_in_either_layout() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let target = machine.target();
    for (code, callee) in [
        (RELEASE_AT_BOTH_EXITS, 0x1030),
        (RELEASE_AFTER_A_SECOND_WAY_IN, 0x1034),
    ] {
        let program = CallsAFunction {
            code,
            callee,
            import: (callee + 30, "free"),
        };
        let response = decompile(&target, &program, BASE).expect("decompile");
        let text = response.output.text();
        // The call declares the callee's one signature, its definition's (D801).
        let declaration = format!(
            "r2sleigh_result_u64 fcn_{callee:x}(r2sleigh_unproven_u8*, r2sleigh_unproven_u8*);"
        );
        let definition = decompile(&target, &program, callee).expect("decompile the callee");
        let header = format!(
            "r2sleigh_result_u64 fcn_{callee:x}(r2sleigh_unproven_u8* arg0, r2sleigh_unproven_u8* arg1)"
        );
        assert!(definition.output.text().contains(&header), "{header}");
        assert_eq!(
            text.matches(&declaration).count(),
            1,
            "{declaration}:\n{text}"
        );
        assert!(text.contains("the result is unproven (Written)"), "{text}");
        assert_eq!(
            text.matches("return r2sleigh_residual_u32(").count(),
            2,
            "{text}"
        );
    }
}

/// `while (*p) { if (*p == c) return release(p, c); p++; } release(p, c); return 0;`, the lower exit
/// returning what the call leaves in `rax` and the higher overwriting it.
const RELEASE_AT_BOTH_EXITS: &[u8] = &[
    0x80, 0x3f, 0x00, // 1000 cmp byte [rdi], 0
    0x74, 0x10, // 1003 je 0x1015
    0x40, 0x3a, 0x37, // 1005 cmp sil, [rdi]
    0x74, 0x05, // 1008 je 0x100f
    0x48, 0xff, 0xc7, // 100a inc rdi
    0xeb, 0xf1, // 100d jmp 0x1000
    0xe8, 0x1c, 0x00, 0x00, 0x00, // 100f call 0x1030
    0xc3, // 1014 ret
    0xe8, 0x16, 0x00, 0x00, 0x00, // 1015 call 0x1030
    0xb8, 0x00, 0x00, 0x00, 0x00, // 101a mov eax, 0
    0xc3, // 101f ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, // 1020 padding
    0x48, 0x85, 0xff, // +0 release: test rdi, rdi
    0x74, 0x13, // +3 je +24
    0x48, 0x85, 0xf6, // +5 test rsi, rsi
    0x74, 0x0e, // +8 je +24
    0x48, 0x8b, 0x87, 0x78, 0x04, 0x00, 0x00, // +10 mov rax, [rdi + 0x478]
    0x48, 0x85, 0xc0, // +17 test rax, rax
    0x74, 0x03, // +20 je +25
    0xff, 0xe0, // +22 jmp rax
    0xc3, // +24 ret
    0x48, 0x89, 0xf7, // +25 mov rdi, rsi
    0xeb, 0x00, // +28 jmp +30
    0xc3, // +30 free's stub
];

/// The same search entered through a test of `rdi` that also reaches the higher exit, so that exit
/// has a second way in and the lower one is the exit written in the loop.
const RELEASE_AFTER_A_SECOND_WAY_IN: &[u8] = &[
    0x48, 0x85, 0xff, // 1000 test rdi, rdi
    0x74, 0x15, // 1003 je 0x101a
    0x80, 0x3f, 0x00, // 1005 cmp byte [rdi], 0
    0x74, 0x10, // 1008 je 0x101a
    0x40, 0x3a, 0x37, // 100a cmp sil, [rdi]
    0x74, 0x05, // 100d je 0x1014
    0x48, 0xff, 0xc7, // 100f inc rdi
    0xeb, 0xf1, // 1012 jmp 0x1005
    0xe8, 0x1b, 0x00, 0x00, 0x00, // 1014 call 0x1034
    0xc3, // 1019 ret
    0xe8, 0x15, 0x00, 0x00, 0x00, // 101a call 0x1034
    0xb8, 0x00, 0x00, 0x00, 0x00, // 101f mov eax, 0
    0xc3, // 1024 ret
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, // 1025 padding
    0x48, 0x85, 0xff, // +0 release: test rdi, rdi
    0x74, 0x13, // +3 je +24
    0x48, 0x85, 0xf6, // +5 test rsi, rsi
    0x74, 0x0e, // +8 je +24
    0x48, 0x8b, 0x87, 0x78, 0x04, 0x00, 0x00, // +10 mov rax, [rdi + 0x478]
    0x48, 0x85, 0xc0, // +17 test rax, rax
    0x74, 0x03, // +20 je +25
    0xff, 0xe0, // +22 jmp rax
    0xc3, // +24 ret
    0x48, 0x89, 0xf7, // +25 mov rdi, rsi
    0xeb, 0x00, // +28 jmp +30
    0xc3, // +30 free's stub
];

/// Only a row citing a fixed prototype bounds an import's reads; a tail reads every other argument
/// register (SysV `al`; Apple arm64 on the stack). doc/adr-call-boundary.md, "Lower bounds".
#[test]
fn an_import_reads_past_its_fixed_parameters_unless_its_citation_fixes_them() {
    let names = |machine: &Machine, target: &r2engine::native::NativeTarget<'_>, import: &str| {
        let reads = r2engine::native::import_reads(target, import).expect(import);
        let name = |storage: CanonicalStorageId| {
            let registers = machine.embedded.arch.registers.iter();
            let named = registers
                .filter(|r| r.offset == storage.offset && r.size == storage.size)
                .map(|r| r.name.to_ascii_lowercase())
                .min_by_key(String::len);
            named.unwrap_or_else(|| format!("{storage:?}"))
        };
        let registers = reads
            .registers()
            .iter()
            .copied()
            .map(name)
            .collect::<Vec<_>>();
        (registers, reads.count_register().map(name))
    };
    let sysv = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let (fixed, count) = names(&sysv, &sysv.target(), "__assert_fail");
    assert_eq!(
        (fixed, count),
        (
            ["rdi", "rsi", "rdx", "rcx"].map(str::to_owned).to_vec(),
            None
        )
    );
    let (error, count) = names(&sysv, &sysv.target(), "error");
    assert_eq!(error.len(), 6 + 8, "{error:?}");
    assert_eq!(count.as_deref(), Some("al"));
    // radare2's `user_from_uid` row is uncited, so a call may read past it; `puts` cites ISO C17.
    assert_eq!(names(&sysv, &sysv.target(), "user_from_uid").0.len(), 6 + 8);
    assert_eq!(
        names(&sysv, &sysv.target(), "puts").0,
        vec!["rdi".to_owned()]
    );
    let aapcs64 = Machine::on("aarch64", "aarch64", 64, Platform::Linux);
    let (error, count) = names(&aapcs64, &aapcs64.target(), "error");
    assert_eq!((error.len(), count), (8 + 8, None), "{error:?}");
    let apple = Machine::on("aarch64", "aarch64", 64, Platform::Darwin);
    let (printf, count) = names(&apple, &apple.target(), "printf");
    assert_eq!((printf, count), (vec!["x0".to_owned()], None));
    let microsoft = Machine::new("x86-64", "x86-64", 64);
    let (printf, _) = names(&microsoft, &microsoft.under("ms"), "printf");
    assert_eq!(printf.len(), 4 + 4, "{printf:?}");
}

/// `mov rdi, rsi; call rax; ret`: an indirect call nothing states.
const INDIRECT_AFTER_A_COPY: &[u8] = &[
    0x48, 0x89, 0xf7, // 0x1000 mov rdi, rsi
    0xff, 0xd0, // 0x1003 call rax
    0xc3, // 0x1005 ret
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // padding to 0x1010
];

/// A call whose callee nothing states may read every argument register: liveness ignores none of
/// its `CallUse` reads, though the arity scan lists `rdi` alone (D283, default-deny).
#[test]
fn an_unstated_indirect_call_reads_every_register_it_names() {
    let machine = Machine::new("x86-64", "x86-64", 64);
    let program = ImportCaller {
        bytes: INDIRECT_AFTER_A_COPY,
        stub: 0x1010,
    };
    let prepared = r2engine::native::prepared(&machine.target(), &program, BASE).expect("prepared");
    let artifact: &r2ssa::SsaArtifact = prepared.artifact();
    let graph = artifact.graph();
    let call = (artifact.facts().boundaries.calls.values().next()).expect("the call");
    assert!(call.may_read_unlisted(), "{call:#?}");
    let reads = graph.call_boundary_reads(call.at);
    assert!(reads.len() >= 2, "{}", artifact.dump());
    for read in reads {
        let site = r2ssa::UseSite {
            inst: read,
            input_idx: 0,
        };
        assert!(
            !artifact.ignored_reads().contains(&site),
            "{:?}\n{}",
            graph.op(read),
            artifact.dump()
        );
    }
}

/// `root: sub rsp, 0x18; mov dword [rsp + 8], 5; mov edi, 3; call even; mov eax, [rsp + 8]`.
const WRITE_CYCLE_ROOT: [u8; 0x20] = [
    0x48, 0x83, 0xec, 0x18, // 1000 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov dword [rsp + 8], 5
    0xbf, 0x03, 0x00, 0x00, 0x00, // 100c mov edi, 3
    0xe8, 0x0a, 0x00, 0x00, 0x00, // 1011 call 0x1020
    0x8b, 0x44, 0x24, 0x08, // 1016 mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 101a add rsp, 0x18
    0xc3, 0x90, // 101e ret
];

/// Every other argument register set before a call, reading none, so no call hands on a
/// parameter and the caller's arity owns no callee: `mov esi, 0` to `mov r9d, 0`.
const NOTHING_HANDED_ON: [u8; 27] = [
    0xbe, 0x00, 0x00, 0x00, 0x00, 0xba, 0x00, 0x00, 0x00, 0x00, 0xb9, 0x00, 0x00, 0x00, 0x00, 0x41,
    0xb8, 0x00, 0x00, 0x00, 0x00, 0x41, 0xb9, 0x00, 0x00, 0x00, 0x00,
];

/// How a write-cycle member leaves for the other.
#[derive(Clone, Copy)]
enum Leaves {
    Call,
    /// `jmp`: a tail the source correlates with a site.
    Tail,
    /// `jne`: a transfer to another entry the source names no site for.
    Branch,
}

/// One member at `at`: `before`, the registers cleared, the transfer to `to`, `after`, then
/// `xor eax, eax; ret`, so its result is no member's.
fn member(at: u64, (before, after): (&[u8], &[u8]), leaves: Leaves, to: u64) -> Vec<u8> {
    let mut code = before.to_vec();
    code.extend(NOTHING_HANDED_ON);
    let opcode: &[u8] = match leaves {
        Leaves::Call => &[0xe8],
        Leaves::Tail => &[0xe9],
        // test r11d, r11d: flags no constant decides.
        Leaves::Branch => &[0x45, 0x85, 0xdb, 0x0f, 0x85],
    };
    code.extend(opcode);
    let next = at + code.len() as u64 + 4;
    code.extend(((to as i64 - next as i64) as i32).to_le_bytes());
    code.extend(after);
    code.extend([0x31, 0xc0, 0xc3]);
    code
}

/// `root`; `even` at 0x1020 (`push rbp`, `call odd` unless `edi` is 0, `pop rbp`: a reload that
/// asks `odd`); `odd` at 0x1060 (`before`, `mov edi, 0`); each body 0x40 bytes.
fn write_cycle(odd: (&[u8], &[u8]), leaves: Leaves, more: &[u8]) -> &'static [u8] {
    let mut code = WRITE_CYCLE_ROOT.to_vec();
    let mut even = vec![0x55, 0x85, 0xff, 0x74, 0x00, 0xff, 0xcf];
    even.extend(member(
        BASE + 0x27,
        (&[], &[0x5d]),
        Leaves::Call,
        BASE + 0x60,
    ));
    // je to the `pop rbp`, three bytes before the end.
    even[4] = (even.len() - 3 - 5) as u8;
    let before = [odd.0, &[0xbf, 0x00, 0x00, 0x00, 0x00]].concat();
    let odd = member(BASE + 0x60, (&before, odd.1), leaves, BASE + 0x20);
    for body in [even, odd] {
        assert!(body.len() <= 0x40, "{body:x?}");
        let padded = code.len() + 0x40;
        code.extend(body);
        code.resize(padded, 0x90);
    }
    code.extend(more);
    Vec::leak(code)
}

/// The fixtures' functions, as far as `code` holds them.
fn surveyed_cycle(code: &'static [u8], first: Option<u64>, root: u64) -> String {
    let functions = [
        ("root", BASE, 0x20),
        ("even", BASE + 0x20, 0x40),
        ("odd", BASE + 0x60, 0x40),
        ("other", BASE + 0xa0, 0x20),
    ];
    let functions = functions
        .iter()
        .filter(|(_, at, _)| *at < BASE + code.len() as u64);
    let functions = functions.copied().collect::<Vec<_>>();
    let mut open = r2engine::program::OpenProgram::of(common::Literal::of_code(code, &functions));
    open.analyse_program().expect("it surveys");
    let mut render = |at: u64| {
        open.rendered(at)
            .expect("it renders")
            .response
            .output
            .into_text()
    };
    if let Some(first) = first {
        render(first);
    }
    render(root)
}

/// D441: `even` and `odd` call each other, own neither's result nor arity and write nothing of
/// their callers' stack: the component's seed holds, so `root`'s slot past `call even` is its 5.
#[test]
fn a_place_past_a_mutual_recursion_that_writes_nothing_folds() {
    let text = surveyed_cycle(write_cycle((&[], &[]), Leaves::Call, &[]), None, BASE);
    assert!(!text.contains("r2sleigh_load_u32("), "{text}");
    assert!(text.contains("return r2sleigh_carrier_u32(5);"), "{text}");
}

/// D441, default-deny: `odd` stores `[rsp + 0x18]` on its entry pointer, the slot `root` reloads
/// (`even` calls it at its own entry pointer): the seed fails and the place stays a load.
#[test]
fn a_place_a_write_cycle_member_stores_stays_a_load() {
    let store = [0xc7, 0x44, 0x24, 0x18, 0x00, 0x00, 0x00, 0x00];
    let text = surveyed_cycle(write_cycle((&store, &[]), Leaves::Call, &[]), None, BASE);
    assert!(text.contains("r2sleigh_load_u32("), "{text}");
}

/// D441, default-deny: `odd` writes `[rsp + 0x7f]`, above the slot `root` reloads: the component
/// computes other writes than its seed, so it states none and the place stays a load.
#[test]
fn a_write_cycle_whose_writes_differ_from_its_seed_bounds_nothing() {
    let store = [0xc6, 0x44, 0x24, 0x7f, 0x00];
    let text = surveyed_cycle(write_cycle((&store, &[]), Leaves::Call, &[]), None, BASE);
    assert!(text.contains("r2sleigh_load_u32("), "{text}");
}

/// D441, default-deny: `odd` also calls through `rsi`, which states no write.
#[test]
fn a_write_cycle_member_with_an_indirect_call_bounds_nothing() {
    let text = surveyed_cycle(
        write_cycle((&[0xff, 0xd6], &[]), Leaves::Call, &[]),
        None,
        BASE,
    );
    assert!(text.contains("r2sleigh_load_u32("), "{text}");
}

/// D441, default-deny: `odd` calls `even` with its pointer 0x10 above its entry pointer, above
/// what a transfer spends, where a cycle's spans could move up each round.
#[test]
fn a_write_cycle_call_above_the_entry_pointer_bounds_nothing() {
    let around = ([0x48, 0x83, 0xc4, 0x10], [0x48, 0x83, 0xec, 0x10]);
    let text = surveyed_cycle(
        write_cycle((&around.0, &around.1), Leaves::Call, &[]),
        None,
        BASE,
    );
    assert!(text.contains("r2sleigh_load_u32("), "{text}");
}

/// D441: `odd` leaves through `jmp even`, a tail the source correlates, whose spans it states.
#[test]
fn a_write_cycle_through_a_correlated_tail_folds() {
    let text = surveyed_cycle(write_cycle((&[], &[]), Leaves::Tail, &[]), None, BASE);
    assert!(text.contains("return r2sleigh_carrier_u32(5);"), "{text}");
}

/// `root` calling `a` (`mov edi, 0` and the other registers set, then `leaves` to `b`), and `b`
/// at 0x1060 (`xor eax, eax; ret`), which writes nothing.
fn leaving_for_a_leaf(leaves: Leaves) -> &'static [u8] {
    let mut code = WRITE_CYCLE_ROOT.to_vec();
    code.extend(member(
        BASE + 0x20,
        (&[0xbf, 0, 0, 0, 0], &[]),
        leaves,
        BASE + 0x60,
    ));
    code.resize(0x60, 0x90);
    code.extend([0x31, 0xc0, 0xc3]);
    Vec::leak(code)
}

/// D441: `a` calls `b`, and `a`'s closed world decides nothing, so no ask runs at `a`: the `aa`
/// root states `a`'s writes composed over `b`'s, none, and its slot folds.
#[test]
fn a_place_past_a_callee_whose_callee_writes_nothing_folds() {
    let text = surveyed_cycle(leaving_for_a_leaf(Leaves::Call), None, BASE);
    assert!(text.contains("return r2sleigh_carrier_u32(5);"), "{text}");
}

/// D441: `a` leaves for `b` through `jmp`, a tail the source correlates: `b`'s statement (no
/// write) is `a`'s, so `root`'s slot folds.
#[test]
fn a_place_past_a_correlated_tail_to_a_leaf_folds() {
    let text = surveyed_cycle(leaving_for_a_leaf(Leaves::Tail), None, BASE);
    assert!(text.contains("return r2sleigh_carrier_u32(5);"), "{text}");
}

/// D441, default-deny: `a` leaves for `b` through `jne`, a transfer no source site names: the
/// tail is uncorrelated, so `a` states no write and the slot stays a load.
#[test]
fn a_place_past_an_uncorrelated_tail_to_a_leaf_stays_a_load() {
    let text = surveyed_cycle(leaving_for_a_leaf(Leaves::Branch), None, BASE);
    assert!(text.contains("r2sleigh_load_u32("), "{text}");
}

/// `other` at 0x10a0: `sub rsp, 0x18; mov dword [rsp + 8], 7; mov edi, 4; call odd; mov eax,
/// [rsp + 8]`.
const WRITE_CYCLE_OTHER_ROOT: [u8; 0x20] = [
    0x48, 0x83, 0xec, 0x18, // 10a0 sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x07, 0x00, 0x00, 0x00, // 10a4 mov dword [rsp + 8], 7
    0xbf, 0x04, 0x00, 0x00, 0x00, // 10ac mov edi, 4
    0xe8, 0xaa, 0xff, 0xff, 0xff, // 10b1 call 0x1060
    0x8b, 0x44, 0x24, 0x08, // 10b6 mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 10ba add rsp, 0x18
    0xc3, 0x90, // 10be ret
];

/// D441: `odd` also reloads `rbp` past its call, so `root` asks the component at `odd` and
/// `other` at `even`; asked from either root first, it states one summary.
#[test]
fn a_write_cycle_asked_from_either_root_first_states_one_summary() {
    let code = write_cycle((&[0x55], &[0x5d]), Leaves::Call, &WRITE_CYCLE_OTHER_ROOT);
    let (root, other) = (BASE, BASE + 0xa0);
    let alone = (
        surveyed_cycle(code, None, root),
        surveyed_cycle(code, None, other),
    );
    assert_eq!(surveyed_cycle(code, Some(other), root), alone.0);
    assert_eq!(surveyed_cycle(code, Some(root), other), alone.1);
    assert!(
        alone.0.contains("return r2sleigh_carrier_u32(5);"),
        "{}",
        alone.0
    );
    assert!(
        alone.1.contains("return r2sleigh_carrier_u32(7);"),
        "{}",
        alone.1
    );
}

/// `rootA` reads `even`'s writes through its result cycle with `odd` (`Resolved`); `rootB` through
/// `mid`, which owns nothing of `even` and asks its writes (`IncomingWrites`).
const READ_BACK_PAST_A_RESULT_AND_WRITE_CYCLE: [u8; 0xa6] = [
    0x48, 0x83, 0xec, 0x18, // 1000 rootA: sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // 1004 mov dword [rsp + 8], 5
    0xbf, 0x03, 0x00, 0x00, 0x00, // 100c mov edi, 3
    0xe8, 0x2a, 0x00, 0x00, 0x00, // 1011 call even
    0x8b, 0x44, 0x24, 0x08, // 1016 mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 101a add rsp, 0x18
    0xc3, 0x90, // 101e ret
    0x48, 0x83, 0xec, 0x18, // 1020 rootB: sub rsp, 0x18
    0xc7, 0x44, 0x24, 0x08, 0x07, 0x00, 0x00, 0x00, // 1024 mov dword [rsp + 8], 7
    0xbf, 0x03, 0x00, 0x00, 0x00, // 102c mov edi, 3
    0xe8, 0x3a, 0x00, 0x00, 0x00, // 1031 call mid
    0x8b, 0x44, 0x24, 0x08, // 1036 mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 103a add rsp, 0x18
    0xc3, 0x90, // 103e ret
    0x85, 0xff, // 1040 even: test edi, edi
    0x74, 0x09, // 1042 je 0x104d
    0xff, 0xcf, // 1044 dec edi
    0xe8, 0x0d, 0x00, 0x00, 0x00, // 1046 call odd
    0xc3, 0x90, // 104b ret
    0xb8, 0x01, 0x00, 0x00, 0x00, // 104d mov eax, 1
    0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, // 1052 ret
    0x85, 0xff, // 1058 odd: test edi, edi
    0x74, 0x09, // 105a je 0x1065
    0xff, 0xcf, // 105c dec edi
    0xe8, 0xdd, 0xff, 0xff, 0xff, // 105e call even
    0xc3, 0x90, // 1063 ret
    0xb8, 0x00, 0x00, 0x00, 0x00, // 1065 mov eax, 0
    0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, // 106a ret
    0x48, 0x83, 0xec, 0x18, // 1070 mid: sub rsp, 0x18
    0x89, 0x7c, 0x24, 0x08, // 1074 mov [rsp + 8], edi
    0xbf, 0x00, 0x00, 0x00, 0x00, // 1078 mov edi, 0
    0xbe, 0x00, 0x00, 0x00, 0x00, 0xba, 0x00, 0x00, 0x00, 0x00, // 107d mov esi, 0; mov edx, 0
    0xb9, 0x00, 0x00, 0x00, 0x00, 0x41, 0xb8, 0x00, 0x00, 0x00,
    0x00, // 1087 mov ecx, 0; mov r8d, 0
    0x41, 0xb9, 0x00, 0x00, 0x00, 0x00, // 1092 mov r9d, 0
    0xe8, 0xa3, 0xff, 0xff, 0xff, // 1098 call even
    0x8b, 0x44, 0x24, 0x08, // 109d mov eax, [rsp + 8]
    0x48, 0x83, 0xc4, 0x18, // 10a1 add rsp, 0x18
    0xc3, // 10a5 ret
];

/// D441: `even` in a result cycle and a write cycle states one answer on both paths: both slots
/// fold (doc/adr-callee-builds.md, "D441 as built", names each reader's path).
#[test]
fn a_result_cycle_and_a_write_cycle_state_one_answer() {
    let functions = [
        ("rootA", BASE, 0x20),
        ("rootB", BASE + 0x20, 0x20),
        ("even", BASE + 0x40, 0x18),
        ("odd", BASE + 0x58, 0x18),
        ("mid", BASE + 0x70, 0x36),
    ];
    let code = &READ_BACK_PAST_A_RESULT_AND_WRITE_CYCLE;
    let mut open = r2engine::program::OpenProgram::of(common::Literal::of_code(code, &functions));
    open.analyse_program().expect("it surveys");
    let mut render = |at: u64| {
        open.rendered(at)
            .expect("it renders")
            .response
            .output
            .into_text()
    };
    let (a, b) = (render(BASE), render(BASE + 0x20));
    assert!(a.contains("return r2sleigh_carrier_u32(5);"), "{a}");
    assert!(b.contains("return r2sleigh_carrier_u32(7);"), "{b}");
}

/// D441 beside D694: `root` calls `a`, `a` calls `b`, and `b` writes above `a`'s entry pointer:
/// `a`, prepared again with `b`'s writes, places it, and `root` reloads only where it may land.
#[test]
fn a_write_past_the_entry_pointer_a_body_prepared_again_places_is_reloaded_only_where_it_lands() {
    let render = |disp: u8| {
        let mut code = WRITE_CYCLE_ROOT.to_vec();
        let a = member(
            BASE + 0x20,
            (&[0xbf, 0, 0, 0, 0], &[]),
            Leaves::Call,
            BASE + 0x60,
        );
        code.extend(a);
        code.resize(0x60, 0x90);
        // 1060 b: mov dword [rsp + disp], 0; xor eax, eax; ret
        code.extend([
            0xc7, 0x44, 0x24, disp, 0x00, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xc3,
        ]);
        surveyed_cycle(Vec::leak(code), None, BASE)
    };
    // `[rsp + 0x10]` is `root`'s `[rsp]`, below the slot it reloads; `[rsp + 0x18]` is that slot.
    let beside = render(0x10);
    assert!(
        beside.contains("return r2sleigh_carrier_u32(5);"),
        "{beside}"
    );
    let onto = render(0x18);
    assert!(onto.contains("r2sleigh_load_u32("), "{onto}");
    assert!(!onto.contains("return r2sleigh_carrier_u32(5);"), "{onto}");
}

/// `pop rax; pop rax; call rdi; sub rsp, 0x10; ret`: the indirect call's pointer lies above the
/// entry's stack pointer (upxtest 0x56d5), so the span frame isolation bounds is empty.
const AN_INDIRECT_CALL_ABOVE_THE_ENTRY_STACK_POINTER: &[u8] = &[
    0x58, // 1000 pop rax
    0x58, // 1001 pop rax
    0xff, 0xd7, // 1002 call rdi
    0x48, 0x83, 0xec, 0x10, // 1004 sub rsp, 0x10
    0xc3, // 1008 ret
];

/// An indirect call made above the entry's stack pointer bounds no place under frame isolation,
/// and the function renders (D471: an empty span was a reversed range query, a panic).
#[test]
fn an_indirect_call_above_the_entry_stack_pointer_renders() {
    let machine = Machine::on("x86-64", "x86-64", 64, Platform::Linux);
    let program = Fixture {
        bytes: AN_INDIRECT_CALL_ABOVE_THE_ENTRY_STACK_POINTER.to_vec(),
        name: "above",
    };
    let response = decompile(&machine.target(), &program, BASE).expect("decompile");
    let text = response.output.text();
    assert!(!text.contains("panicked"), "{text}");
}
