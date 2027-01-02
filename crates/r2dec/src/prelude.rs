//! The one statement of every scalar helper a rendering may call.
//!
//! C has no operator for a P-code flag (`INT_CARRY`, `INT_SCARRY`,
//! `INT_SBORROW`), for reinterpreting an integer's bits as a float, or for a
//! value the rendering could not prove. Each of those is a call to a helper
//! named here, and a rendering that calls one defines it, `static inline`,
//! above the function: the translation unit a rendering hands out compiles on
//! its own, with nothing but `<stdint.h>`, and there is no header beside it
//! that could say something different.
//!
//! A helper is a typed value, not a name. The lowering builds the call from
//! [`Helper::call`], which is what puts [`ExternalKind::Helper`] on it, or,
//! for a residual, from [`residual`], which puts [`ExternalKind::Residual`] on
//! it with the residual's cause; the prelude is read back off those kinds
//! ([`helpers_called`]), and nothing parses a spelling to find out what a
//! rendering needs.
//!
//! Every definition is exact for the P-code operation it stands for and has no
//! undefined behaviour: arithmetic is done in an unsigned type at least as wide
//! as `unsigned int`, so no operand is promoted to a signed `int`, and every
//! shift count is below the width it shifts. Two things are not ISO C and are
//! used on purpose: `__uint128_t`, which is the only spelling of a 128-bit
//! integer the rendering already uses, and the compiler builtins for the
//! square root, the roundings and the trap, which need no header. A header
//! would declare library functions the rendering may itself declare with the
//! machine's types, and the two declarations would contradict each other.
//!
//! [`ExternalKind::Helper`]: crate::symbol::ExternalKind::Helper
//! [`ExternalKind::Residual`]: crate::symbol::ExternalKind::Residual

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::ast::{BinaryOp, CExpr, CFunction, CStmt, CType};

/// One P-code flag computed from two operands of one width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FlagOp {
    /// `INT_CARRY`: the unsigned sum does not fit.
    Carry,
    /// `INT_SCARRY`: the signed sum does not fit.
    SignedCarry,
    /// `INT_SBORROW`: the signed difference does not fit.
    SignedBorrow,
}

impl FlagOp {
    const fn spelling(self) -> &'static str {
        match self {
            Self::Carry => "carry",
            Self::SignedCarry => "scarry",
            Self::SignedBorrow => "sborrow",
        }
    }
}

/// One P-code unary floating-point operation C has no operator for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FloatOp {
    /// `FLOAT_ABS`: the operand with its sign bit clear.
    Absolute,
    /// `FLOAT_SQRT`.
    SquareRoot,
    /// `FLOAT_CEIL`.
    Ceiling,
    /// `FLOAT_FLOOR`.
    Floor,
    /// `FLOAT_ROUND`, which P-code defines as `floor(x + 0.5)`.
    Round,
    /// `FLOAT_NAN`: whether the operand is a NaN, as a byte.
    IsNan,
}

impl FloatOp {
    const fn spelling(self) -> &'static str {
        match self {
            Self::Absolute => "abs",
            Self::SquareRoot => "sqrt",
            Self::Ceiling => "ceil",
            Self::Floor => "floor",
            Self::Round => "round",
            Self::IsNan => "isnan",
        }
    }
}

/// The C type a residual stands in for, which its helper returns.
///
/// A residual is a construct the rendering could not prove, spelled as a call
/// that traps if it is ever executed. It has to be an expression of the type
/// the construct would have had, so the rest of the function still compiles
/// around it; this is that type, as one of the scalars C can return.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ResidualType {
    /// A statement: nothing is produced.
    Void,
    /// `_Bool`.
    Bool,
    /// An unsigned integer of 8, 16, 32, 64 or 128 bits.
    Unsigned(u32),
    /// A signed integer of 8, 16, 32, 64 or 128 bits.
    Signed(u32),
    /// A `float` (32) or a `double` (64).
    Float(u32),
    /// `void *`, which converts to every object pointer; a use is cast to the
    /// pointer type it stands for.
    Pointer,
}

impl ResidualType {
    /// The residual a value of `ty` is spelled with, when `ty` is a scalar C
    /// can return. An aggregate, an array, a carrier wider than any integer or
    /// a type nothing states has no residual.
    pub fn of(ty: &CType) -> Option<Self> {
        match ty {
            CType::Void => Some(Self::Void),
            CType::Bool => Some(Self::Bool),
            CType::Int {
                bits,
                signedness: r2types::Signedness::Unsigned,
            } if CType::is_integer_width(*bits) => Some(Self::Unsigned(*bits)),
            CType::Int { bits, .. } if CType::is_integer_width(*bits) => Some(Self::Signed(*bits)),
            CType::Float(bits @ (32 | 64)) => Some(Self::Float(*bits)),
            CType::Pointer(_) => Some(Self::Pointer),
            CType::Typedef { ty, .. } | CType::Const(ty) => Self::of(ty),
            _ => None,
        }
    }

    /// The tag in the helper's name.
    pub fn tag(self) -> String {
        match self {
            Self::Void => "void".to_owned(),
            Self::Bool => "bool".to_owned(),
            Self::Unsigned(bits) => format!("u{bits}"),
            Self::Signed(bits) => format!("i{bits}"),
            Self::Float(bits) => format!("f{bits}"),
            Self::Pointer => "ptr".to_owned(),
        }
    }

    /// The C type the helper returns.
    fn spelled(self) -> String {
        match self {
            Self::Void => "void".to_owned(),
            Self::Bool => "_Bool".to_owned(),
            Self::Unsigned(128) => "__uint128_t".to_owned(),
            Self::Signed(128) => "__int128_t".to_owned(),
            Self::Unsigned(bits) => format!("uint{bits}_t"),
            Self::Signed(bits) => format!("int{bits}_t"),
            Self::Float(32) => "float".to_owned(),
            Self::Float(_) => "double".to_owned(),
            Self::Pointer => "void*".to_owned(),
        }
    }
}

/// What one atomic helper does, by the builtin that does it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AtomicOp {
    /// `__atomic_fetch_<op>`, `__atomic_exchange_n` for a swap: the value read.
    Fetch(r2il::AtomicFetchOp),
    /// `__atomic_compare_exchange_n`, answering the value read whether or not it wrote.
    CompareExchange,
}

/// The C11 order an atomic helper passes, as the access's ordering states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AtomicOrder {
    Relaxed,
    Acquire,
    Release,
    AcqRel,
    SeqCst,
}

impl AtomicOrder {
    /// The order an access states; `Unknown` states none.
    pub fn of(ordering: r2il::MemoryOrdering) -> Option<Self> {
        use r2il::MemoryOrdering as Ordering;
        match ordering {
            Ordering::Relaxed => Some(Self::Relaxed),
            Ordering::Acquire => Some(Self::Acquire),
            Ordering::Release => Some(Self::Release),
            Ordering::AcqRel => Some(Self::AcqRel),
            Ordering::SeqCst => Some(Self::SeqCst),
            Ordering::Unknown => None,
        }
    }

    const fn tag(self) -> &'static str {
        match self {
            Self::Relaxed => "relaxed",
            Self::Acquire => "acquire",
            Self::Release => "release",
            Self::AcqRel => "acq_rel",
            Self::SeqCst => "seq_cst",
        }
    }

    const fn builtin(self) -> &'static str {
        match self {
            Self::Relaxed => "__ATOMIC_RELAXED",
            Self::Acquire => "__ATOMIC_ACQUIRE",
            Self::Release => "__ATOMIC_RELEASE",
            Self::AcqRel => "__ATOMIC_ACQ_REL",
            Self::SeqCst => "__ATOMIC_SEQ_CST",
        }
    }

    /// A failed compare-and-exchange only reads, so it keeps no release (C17 7.17.7.4).
    const fn on_failure(self) -> Self {
        match self {
            Self::Release => Self::Relaxed,
            Self::AcqRel => Self::Acquire,
            order => order,
        }
    }
}

/// A scalar operation spelled as a call to a helper the rendering defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Helper {
    /// A P-code flag of two operands of `bits` each: 8, 16, 32, 64 or 128.
    Flag { op: FlagOp, bits: u32 },
    /// A unary float operation at `bits`: 32 or 64.
    Float { op: FloatOp, bits: u32 },
    /// The float whose bits are this integer.
    FloatFromBits { bits: u32 },
    /// The integer whose bits are this float.
    FloatToBits { bits: u32 },
    /// `LZCOUNT` of an unsigned integer of `bits`: 8, 16, 32 or 64.
    LeadingZeros { bits: u32 },
    /// An unsigned integer of `bits` (8, 16, 32 or 64) rotated left by a count `0 < k < bits`,
    /// which rule `shift.rotate` states (ROADMAP D473).
    RotateLeft { bits: u32 },
    /// A construct the rendering could not prove: it traps if executed.
    Residual(ResidualType),
    /// The identity over an unproven result's carrier of `bits`: the value a return leaves there,
    /// claimed as no C result (doc/adr-scratch-result.md, "Rendering of Unproven").
    Carrier { bits: u32 },
    /// A read of a scalar of this type from memory whose declared type is not
    /// it -- the bytes of a frame object the partition merged. C defines the
    /// read only through a byte copy, so it is one.
    Load(ResidualType),
    /// The matching write.
    Store(ResidualType),
    /// One atomic access of an unsigned integer of `bits` (8 to 64) at an address.
    Atomic {
        op: AtomicOp,
        bits: u32,
        order: AtomicOrder,
    },
}

impl Helper {
    /// A flag helper, where the width is a C integer's.
    pub fn flag(op: FlagOp, bits: u32) -> Option<Self> {
        CType::is_integer_width(bits).then_some(Self::Flag { op, bits })
    }

    /// A unary float helper, where the width is `float`'s or `double`'s.
    pub fn float(op: FloatOp, bits: u32) -> Option<Self> {
        matches!(bits, 32 | 64).then_some(Self::Float { op, bits })
    }

    /// The reinterpretation of an integer's bits as a float of `bits`.
    pub fn float_from_bits(bits: u32) -> Option<Self> {
        matches!(bits, 32 | 64).then_some(Self::FloatFromBits { bits })
    }

    /// The reinterpretation of a float's bits as an integer of `bits`.
    pub fn float_to_bits(bits: u32) -> Option<Self> {
        matches!(bits, 32 | 64).then_some(Self::FloatToBits { bits })
    }

    /// The count of leading zeros of an integer of `bits`.
    pub fn leading_zeros(bits: u32) -> Option<Self> {
        matches!(bits, 8 | 16 | 32 | 64).then_some(Self::LeadingZeros { bits })
    }

    /// The left rotation of an integer of `bits`.
    pub fn rotate_left(bits: u32) -> Option<Self> {
        matches!(bits, 8 | 16 | 32 | 64).then_some(Self::RotateLeft { bits })
    }

    /// An atomic helper, where a GCC and Clang builtin states the operation at that width: no
    /// builtin takes a maximum or a minimum, and 128 bits needs a library.
    pub fn atomic(op: AtomicOp, bits: u32, order: AtomicOrder) -> Option<Self> {
        use r2il::AtomicFetchOp as Fetch;
        let stated = !matches!(
            op,
            AtomicOp::Fetch(
                Fetch::SignedMax | Fetch::SignedMin | Fetch::UnsignedMax | Fetch::UnsignedMin
            )
        );
        (stated && matches!(bits, 8 | 16 | 32 | 64)).then_some(Self::Atomic { op, bits, order })
    }

    /// The helper's name.
    pub fn name(self) -> String {
        match self {
            Self::Flag { op, bits } => format!("r2sleigh_int_{}_{bits}", op.spelling()),
            Self::Float { op, bits } => format!("r2sleigh_float_{}_{bits}", op.spelling()),
            Self::FloatFromBits { bits } => format!("r2sleigh_float_from_bits_{bits}"),
            Self::FloatToBits { bits } => format!("r2sleigh_float_to_bits_{bits}"),
            Self::LeadingZeros { bits } => format!("r2sleigh_lzcount_{bits}"),
            Self::RotateLeft { bits } => format!("r2sleigh_rotl{bits}"),
            Self::Residual(ty) => format!("r2sleigh_residual_{}", ty.tag()),
            Self::Carrier { bits } => format!("r2sleigh_carrier_u{bits}"),
            Self::Load(ty) => format!("r2sleigh_load_{}", ty.tag()),
            Self::Store(ty) => format!("r2sleigh_store_{}", ty.tag()),
            Self::Atomic { op, bits, order } => {
                format!(
                    "r2sleigh_atomic_{}_u{bits}_{}",
                    atomic_verb(op),
                    order.tag()
                )
            }
        }
    }

    /// The name, as the expression a call is made through.
    pub(crate) fn callee(self) -> CExpr {
        CExpr::External {
            name: self.name(),
            kind: crate::symbol::ExternalKind::Helper(self),
        }
    }

    /// A call to the helper.
    pub(crate) fn call(self, args: Vec<CExpr>) -> CExpr {
        CExpr::call(self.callee(), args)
    }

    /// The helper's C definition.
    pub fn definition(self) -> String {
        let name = self.name();
        match self {
            Self::Flag { op, bits } => flag_definition(&name, op, bits),
            Self::Float { op, bits } => float_definition(&name, op, bits),
            Self::FloatFromBits { bits } => {
                let (float, int) = float_and_bits(bits);
                pun_definition(&name, (int, "bits"), (float, "value"))
            }
            Self::FloatToBits { bits } => {
                let (float, int) = float_and_bits(bits);
                pun_definition(&name, (float, "value"), (int, "bits"))
            }
            // `__builtin_clzll` of zero is undefined, so zero is the width, as P-code defines it.
            Self::LeadingZeros { bits } => format!(
                "static inline uint32_t {name}(uint{bits}_t x)\n\
                 {{\n\
                 \x20   return x == 0 ? {bits}u : (uint32_t)__builtin_clzll(x) - {}u;\n\
                 }}\n",
                64 - bits
            ),
            // Exact for `0 < k < bits`, the only counts the rule states.
            Self::RotateLeft { bits } => format!(
                "static inline uint{bits}_t {name}(uint{bits}_t x, uint32_t k)\n\
                 {{\n\
                 \x20   return (uint{bits}_t)(x << k) | (uint{bits}_t)(x >> ({bits}u - k));\n\
                 }}\n"
            ),
            Self::Carrier { bits } => format!(
                "static inline {0} {name}({0} x)\n\
                 {{\n\
                 \x20   return x;\n\
                 }}\n",
                ResidualType::Unsigned(bits).spelled()
            ),
            // A gap's residual takes what its refused call still passes after the site.
            Self::Residual(ty) => format!(
                "static inline {} {name}(uint32_t site{})\n\
                 {{\n\
                 \x20   (void)site;\n\
                 \x20   __builtin_trap();\n\
                 }}\n",
                ty.spelled(),
                if ty == ResidualType::Void {
                    ", ..."
                } else {
                    ""
                },
            ),
            Self::Load(ty) => {
                let ty = ty.spelled();
                format!(
                    "static inline {ty} {name}(const void *at)\n\
                     {{\n\
                     \x20   {ty} value;\n\
                     \x20   __builtin_memcpy(&value, at, sizeof value);\n\
                     \x20   return value;\n\
                     }}\n"
                )
            }
            Self::Store(ty) => {
                let ty = ty.spelled();
                format!(
                    "static inline void {name}(void *at, {ty} value)\n\
                     {{\n\
                     \x20   __builtin_memcpy(at, &value, sizeof value);\n\
                     }}\n"
                )
            }
            Self::Atomic { op, bits, order } => atomic_definition(&name, op, bits, order),
        }
    }
}

/// The verb an atomic helper's name and builtin share.
fn atomic_verb(op: AtomicOp) -> &'static str {
    use r2il::AtomicFetchOp as Fetch;
    match op {
        AtomicOp::Fetch(Fetch::Add) => "fetch_add",
        AtomicOp::Fetch(Fetch::Sub) => "fetch_sub",
        AtomicOp::Fetch(Fetch::And) => "fetch_and",
        AtomicOp::Fetch(Fetch::Or) => "fetch_or",
        AtomicOp::Fetch(Fetch::Xor) => "fetch_xor",
        AtomicOp::Fetch(Fetch::Swap) => "exchange",
        AtomicOp::Fetch(_) => "fetch_unstated",
        AtomicOp::CompareExchange => "compare_exchange",
    }
}

/// The builtin at the access's width and order; a compare-and-exchange answers what it read.
fn atomic_definition(name: &str, op: AtomicOp, bits: u32, order: AtomicOrder) -> String {
    let (ty, verb, at) = (format!("uint{bits}_t"), atomic_verb(op), order.builtin());
    match op {
        AtomicOp::CompareExchange => format!(
            "static inline {ty} {name}(void *at, {ty} expected, {ty} desired)\n\
             {{\n\
             \x20   __atomic_compare_exchange_n(({ty} *)at, &expected, desired, 0, {at}, {});\n\
             \x20   return expected;\n\
             }}\n",
            order.on_failure().builtin()
        ),
        AtomicOp::Fetch(r2il::AtomicFetchOp::Swap) => format!(
            "static inline {ty} {name}(void *at, {ty} value)\n\
             {{\n\
             \x20   return __atomic_exchange_n(({ty} *)at, value, {at});\n\
             }}\n"
        ),
        AtomicOp::Fetch(_) => format!(
            "static inline {ty} {name}(void *at, {ty} value)\n\
             {{\n\
             \x20   return __atomic_{verb}(({ty} *)at, value, {at});\n\
             }}\n"
        ),
    }
}

/// The same bytes read as another type: each side is its C type and its member's name.
fn pun_definition(name: &str, from: (&str, &str), to: (&str, &str)) -> String {
    let ((from, given), (to, read)) = (from, to);
    format!(
        "static inline {to} {name}({from} {given})\n\
         {{\n\
         \x20   union {{ {from} {given}; {to} {read}; }} pun;\n\
         \x20   pun.{given} = {given};\n\
         \x20   return pun.{read};\n\
         }}\n"
    )
}

/// `float` and its bits, or `double` and its bits.
fn float_and_bits(bits: u32) -> (&'static str, &'static str) {
    if bits == 32 {
        ("float", "uint32_t")
    } else {
        ("double", "uint64_t")
    }
}

/// A flag of two `bits`-wide operands.
///
/// The operands are widened into an unsigned type no narrower than
/// `unsigned int` before any arithmetic, so no operation is on a promoted
/// signed `int`. Below that type's width the sum keeps its carry in the next
/// bit and the result is masked back to `bits`; at that width the carry is the
/// wrapped sum being smaller than an operand.
fn flag_definition(name: &str, op: FlagOp, bits: u32) -> String {
    let operand = match bits {
        128 => "__uint128_t".to_owned(),
        bits => format!("uint{bits}_t"),
    };
    let (wide, wide_bits) = match bits {
        128 => ("__uint128_t", 128),
        64 => ("uint64_t", 64),
        _ => ("uint32_t", 32),
    };
    let top = bits - 1;
    let masked = |expr: &str| {
        if bits == wide_bits {
            format!("({wide})({expr})")
        } else {
            format!("({wide})(({expr}) & ((({wide})1 << {bits}) - 1u))")
        }
    };
    let body = match op {
        FlagOp::Carry if bits == wide_bits => "    return (uint8_t)((a + b) < a);\n".to_owned(),
        FlagOp::Carry => format!("    return (uint8_t)(((a + b) >> {bits}) & 1u);\n"),
        FlagOp::SignedCarry => format!(
            "    const {wide} result = {};\n\
             \x20   return (uint8_t)(((~(a ^ b) & (a ^ result)) >> {top}) & 1u);\n",
            masked("a + b")
        ),
        FlagOp::SignedBorrow => format!(
            "    const {wide} result = {};\n\
             \x20   return (uint8_t)((((a ^ b) & (a ^ result)) >> {top}) & 1u);\n",
            masked("a - b")
        ),
    };
    format!(
        "static inline uint8_t {name}({operand} left, {operand} right)\n\
         {{\n\
         \x20   const {wide} a = left;\n\
         \x20   const {wide} b = right;\n\
         {body}\
         }}\n"
    )
}

/// A unary float operation on a `bits`-wide float.
fn float_definition(name: &str, op: FloatOp, bits: u32) -> String {
    let (float, int) = float_and_bits(bits);
    let suffix = if bits == 32 { "f" } else { "" };
    match op {
        // The sign bit cleared, so a NaN keeps its payload and `-0.0` is
        // `0.0`, which is what the operation is defined to do.
        FloatOp::Absolute => format!(
            "static inline {float} {name}({float} x)\n\
             {{\n\
             \x20   union {{ {float} value; {int} bits; }} pun;\n\
             \x20   pun.value = x;\n\
             \x20   pun.bits &= ~(({int})1 << {top});\n\
             \x20   return pun.value;\n\
             }}\n",
            top = bits - 1
        ),
        FloatOp::IsNan => format!(
            "static inline uint8_t {name}({float} x)\n\
             {{\n\
             \x20   return (uint8_t)(x != x);\n\
             }}\n"
        ),
        FloatOp::SquareRoot | FloatOp::Ceiling | FloatOp::Floor | FloatOp::Round => {
            let expr = match op {
                FloatOp::SquareRoot => format!("__builtin_sqrt{suffix}(x)"),
                FloatOp::Ceiling => format!("__builtin_ceil{suffix}(x)"),
                FloatOp::Floor => format!("__builtin_floor{suffix}(x)"),
                // P-code's FLOAT_ROUND is `floor(x + 0.5)` evaluated in double
                // at every width, and so is this: in float, `0.49999997f + 0.5f`
                // rounds up to 1 before the floor sees it. The floor of a float
                // plus a half is a float again, so the conversion back is exact.
                _ if bits == 32 => "(float)__builtin_floor((double)x + 0.5)".to_owned(),
                _ => "__builtin_floor(x + 0.5)".to_owned(),
            };
            format!(
                "static inline {float} {name}({float} x)\n\
                 {{\n\
                 \x20   return {expr};\n\
                 }}\n"
            )
        }
    }
}

/// Why a residual stands where it does: which construct the rendering could
/// not prove.
///
/// Carried on the residual's callee from where it is made to where the
/// emitter numbers it, so a consumer of the unit reads each site's cause
/// rather than guessing it from the text around the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ResidualCause {
    /// The interface proves no result, and this return hands one back.
    UnprovenReturn,
    /// A read of a value the function entered holding, in storage no
    /// convention argument slot delivers.
    HeldFromEntry,
    /// A read of an argument slot no recovered parameter admits.
    UnadmittedArgument,
    /// A read of an object nothing assigns and no entry supplies: a result a
    /// call left that nothing claimed, for one.
    NeverAssigned,
    /// An argument a refused call passes, whose value C has no spelling of here.
    UnspelledArgument,
    /// A conversion to or from a float C has no type for.
    UnrepresentableFloat,
    /// A float converted to an integer that does not hold it, which C leaves undefined.
    UndefinedConversion,
    /// The most negative value divided by -1, which neither p-code nor C gives a quotient.
    UndefinedQuotient,
    /// The bits of a result register above the declared result, which the ABI leaves undefined.
    UnspecifiedAbove,
    /// A marked gap: an operation, or a branch or dispatch test, the renderer
    /// could not lower. The gap's own marker says which.
    Gap,
}

impl ResidualCause {
    /// The cause as a consumer of the unit reads it.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::UnprovenReturn => "unproven-return",
            Self::HeldFromEntry => "held-from-entry",
            Self::UnadmittedArgument => "unadmitted-argument",
            Self::NeverAssigned => "never-assigned",
            Self::UnspelledArgument => "unspelled-argument",
            Self::UnrepresentableFloat => "unrepresentable-float",
            Self::UndefinedConversion => "undefined-conversion",
            Self::UndefinedQuotient => "undefined-quotient",
            Self::UnspecifiedAbove => "unspecified-above",
            Self::Gap => "gap",
        }
    }
}

/// A residual of `ty`: an expression of that type which traps if evaluated,
/// standing for a construct unproven for `cause`.
///
/// The site is the emitter's to number, so the call carries no argument until
/// it is written: the number is where the residual stands in the text, and
/// only the text knows that.
pub(crate) fn residual(ty: &CType, cause: ResidualCause) -> Option<CExpr> {
    let residual = ResidualType::of(ty)?;
    let call = CExpr::call(
        CExpr::External {
            name: Helper::Residual(residual).name(),
            kind: crate::symbol::ExternalKind::Residual(residual, cause),
        },
        Vec::new(),
    );
    // A `void *` converts to an object pointer on assignment and nowhere else,
    // so a pointer residual is cast to the pointer it stands for.
    Some(if residual == ResidualType::Pointer {
        CExpr::cast(ty.clone(), call)
    } else {
        call
    })
}

/// `x`, a float with no effect, toward zero into a signed `int_bits` integer where C defines it, and
/// a residual elsewhere (C17 6.3.1.4; doc/adr-floating-point.md, decision 5).
pub(crate) fn guarded_truncation(x: CExpr, float_bits: u32, int_bits: u32) -> Option<CExpr> {
    let significand = match float_bits {
        32 => 24,
        64 => 53,
        _ => return None,
    };
    if !matches!(int_bits, 8 | 16 | 32 | 64) {
        return None;
    }
    let ty = CType::int(int_bits);
    let limit = 2f64.powi(i32::try_from(int_bits).ok()? - 1);
    // The tests read the value again: one occurrence carries its observations, as a read once.
    let tested = x.clone_without_render_observations();
    // The bound below the range is exact where the format holds `-limit - 1`, else `-limit` is.
    let (op, bound) = if int_bits < significand {
        (BinaryOp::Gt, -limit - 1.0)
    } else {
        (BinaryOp::Ge, -limit)
    };
    let low = CExpr::binary(op, tested.clone(), CExpr::FloatLit(bound, float_bits));
    let high = CExpr::binary(BinaryOp::Lt, tested, CExpr::FloatLit(limit, float_bits));
    Some(CExpr::Ternary {
        cond: Box::new(CExpr::binary(BinaryOp::And, low, high)),
        then_expr: Box::new(CExpr::cast(ty.clone(), x)),
        else_expr: Box::new(residual(&ty, ResidualCause::UndefinedConversion)?),
    })
}

/// A hole's type at a call: r2types' typedef over the argument's class (`r2types::unread_slot`).
pub(crate) fn unread_slot(class: &CType) -> Option<CType> {
    match class {
        CType::Int { bits, .. } => {
            r2types::unread_slot(r2source::convention::SlotClass::Integer, *bits)
        }
        CType::Float(bits) => r2types::unread_slot(r2source::convention::SlotClass::Float, *bits),
        _ => None,
    }
}

/// Whether `ty` is a hole's typedef.
pub(crate) fn is_unread_slot(ty: &CType) -> bool {
    matches!(ty.prelude(), Some(r2types::PreludeTypedef::UnreadSlot))
}

/// The tag under which a record only a typedef names is declared and not laid out: C declares no
/// typedef incomplete without one, and the prefix says it is r2s's (doc/adr-declared-types.md).
pub(crate) fn incomplete_tag(typedef: &str) -> String {
    format!("r2sleigh_incomplete_{typedef}")
}

/// Every prelude typedef `ty` spells, through pointers, arrays, qualifiers and function types.
pub(crate) fn typedefs_within(ty: &CType, out: &mut std::collections::BTreeSet<String>) {
    out.extend(result_typedef(ty));
    match ty {
        CType::Pointer(inner) | CType::Array(inner, _) | CType::Const(inner) => {
            typedefs_within(inner, out);
        }
        CType::Function { ret, params } => {
            typedefs_within(ret, out);
            params.iter().for_each(|param| typedefs_within(param, out));
        }
        CType::UnprototypedFunction(ret) => typedefs_within(ret, out),
        _ => {}
    }
}

/// Why a rendering spells the unproven typedef (ROADMAP D884).
const UNDECLARED: &str = " /* no applied declaration states the type */";

/// The prelude's declaration of `ty`, where it is an unproven result's carrier typedef or a hole's.
pub(crate) fn result_typedef(ty: &CType) -> Option<String> {
    use r2types::PreludeTypedef::{ResultCarrier, UnprovenParameter, UnreadSlot};
    let CType::Typedef {
        name,
        ty,
        prelude: Some(prelude),
    } = ty
    else {
        return None;
    };
    match (prelude, ty.as_ref()) {
        // `uint128_t` is no C name; the compiler's own is.
        (ResultCarrier, CType::Int { bits: 128, .. }) => {
            Some(format!("typedef __uint128_t {name};\n"))
        }
        (UnprovenParameter, CType::Int { bits: 128, .. }) => {
            Some(format!("typedef __uint128_t {name};{UNDECLARED}\n"))
        }
        (UnprovenParameter, CType::Int { bits, .. }) => {
            Some(format!("typedef uint{bits}_t {name};{UNDECLARED}\n"))
        }
        (ResultCarrier | UnreadSlot, CType::Int { bits, .. }) => {
            Some(format!("typedef uint{bits}_t {name};\n"))
        }
        (UnreadSlot, CType::Float(32)) => Some(format!("typedef float {name};\n")),
        (UnreadSlot, CType::Float(64)) => Some(format!("typedef double {name};\n")),
        _ => None,
    }
}

/// The carrier helper of an unproven result at `bits`, where C has an unsigned integer that wide.
pub(crate) fn carrier(bits: u32) -> Option<Helper> {
    matches!(bits, 8 | 16 | 32 | 64 | 128).then_some(Helper::Carrier { bits })
}

/// How the returns hand back an unproven result: through the carrier, or as a residual (D233).
pub(crate) fn unproven_returns(function: &CFunction) -> (usize, usize) {
    let (mut carried, mut residual) = (0usize, 0usize);
    let mut count = |stmt: &CStmt| {
        let CStmt::Return(Some(value)) = stmt else {
            return;
        };
        match value.unobserved() {
            CExpr::Call { func, .. }
                if matches!(
                    func.unobserved(),
                    CExpr::External {
                        kind: crate::symbol::ExternalKind::Helper(Helper::Carrier { .. }),
                        ..
                    }
                ) =>
            {
                carried += 1;
            }
            value if holds_residual(value) => residual += 1,
            _ => {}
        }
    };
    function
        .body
        .iter()
        .for_each(|stmt| each_stmt(stmt, &mut count));
    (carried, residual)
}

/// Whether this expression node is a residual call's callee.
pub(crate) fn is_residual_callee(expr: &CExpr) -> Option<ResidualType> {
    residual_callee(expr).map(|(ty, _)| ty)
}

/// The type and the cause of the residual this callee names, if it names one.
pub(crate) fn residual_callee(expr: &CExpr) -> Option<(ResidualType, ResidualCause)> {
    match expr.unobserved() {
        CExpr::External {
            kind: crate::symbol::ExternalKind::Residual(ty, cause),
            ..
        } => Some((*ty, *cause)),
        _ => None,
    }
}

/// Every helper a function calls, and the trap a marked gap stands for, in the
/// order their definitions are emitted.
pub(crate) fn helpers_called(function: &CFunction) -> BTreeSet<Helper> {
    let mut helpers = BTreeSet::new();
    function.visit_body_exprs(&mut |expr| match expr {
        CExpr::External {
            kind: crate::symbol::ExternalKind::Helper(helper),
            ..
        } => {
            helpers.insert(*helper);
        }
        // One definition per type, whatever each site's cause.
        CExpr::External {
            kind: crate::symbol::ExternalKind::Residual(ty, _),
            ..
        } => {
            helpers.insert(Helper::Residual(*ty));
        }
        _ => {}
    });
    if function.body.iter().any(stmt_holds_gap) {
        helpers.insert(Helper::Residual(ResidualType::Void));
    }
    helpers
}

/// Whether an expression evaluates a residual somewhere inside it.
pub(crate) fn holds_residual(expr: &CExpr) -> bool {
    let mut found = false;
    expr.visit(&mut |inner| {
        found |= matches!(inner, CExpr::Call { func, .. } if is_residual_callee(func).is_some());
    });
    found
}

/// How many residuals a function holds: one for each residual call and each
/// marked gap, which is exactly how many sites the emitter numbers.
pub(crate) fn count_residuals(function: &CFunction) -> usize {
    let mut calls = 0usize;
    function.visit_body_exprs(&mut |expr| {
        if let CExpr::Call { func, .. } = expr
            && is_residual_callee(func).is_some()
        {
            calls += 1;
        }
    });
    calls + function.body.iter().map(count_gaps).sum::<usize>()
}

fn stmt_holds_gap(stmt: &CStmt) -> bool {
    count_gaps(stmt) > 0
}

/// Marked gaps in a statement and the statements inside it.
fn count_gaps(stmt: &CStmt) -> usize {
    let mut gaps = 0usize;
    each_stmt(stmt, &mut |stmt| {
        gaps += usize::from(matches!(stmt, CStmt::Gap(_)))
    });
    gaps
}

/// `stmt` and every statement inside it, outermost first, each through its markers.
fn each_stmt(stmt: &CStmt, f: &mut impl FnMut(&CStmt)) {
    let stmt = stmt.unobserved();
    f(stmt);
    match stmt {
        CStmt::Block(body) => body.iter().for_each(|inner| each_stmt(inner, f)),
        CStmt::If {
            then_body,
            else_body,
            ..
        } => {
            each_stmt(then_body, f);
            if let Some(inner) = else_body.as_deref() {
                each_stmt(inner, f);
            }
        }
        CStmt::While { body, .. } | CStmt::DoWhile { body, .. } => each_stmt(body, f),
        CStmt::For { init, body, .. } => {
            if let Some(inner) = init.as_deref() {
                each_stmt(inner, f);
            }
            each_stmt(body, f);
        }
        CStmt::Switch { cases, default, .. } => {
            let bodies = cases.iter().map(|case| case.body.as_slice());
            for inner in bodies.chain(default.as_deref()).flatten() {
                each_stmt(inner, f);
            }
        }
        _ => {}
    }
}

/// The headers a translation unit includes.
///
/// Only `<stdint.h>`: the rendering spells every integer at a fixed width, and
/// no helper here needs a library declaration.
pub(crate) const INCLUDES: &[&str] = &["#include <stdint.h>"];

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// `pddj` names each residual by its cause's tag, so no two causes share one.
    #[test]
    fn each_residual_cause_has_a_tag_of_its_own() {
        use ResidualCause as Cause;
        let causes = [
            Cause::UnprovenReturn,
            Cause::HeldFromEntry,
            Cause::UnadmittedArgument,
            Cause::NeverAssigned,
            Cause::UnspelledArgument,
            Cause::UnrepresentableFloat,
            Cause::UndefinedConversion,
            Cause::UndefinedQuotient,
            Cause::UnspecifiedAbove,
            Cause::Gap,
        ];
        let tags = causes.map(Cause::tag);
        let distinct = tags.iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(distinct.len(), causes.len(), "{tags:?}");
    }

    /// A prelude typedef is its stated mark: a source typedef spelled like one declares nothing.
    #[test]
    fn a_prelude_typedef_is_its_mark_never_its_spelling() {
        use r2source::convention::SlotClass::{Float, Integer};
        let unread = |class, bits| r2types::unread_slot(class, bits).expect("a hole");
        let declared = |ty: &CType| result_typedef(ty).expect("a prelude typedef");
        assert_eq!(
            declared(&unread(Integer, 32)),
            "typedef uint32_t r2sleigh_unread_u32;\n"
        );
        assert_eq!(
            declared(&unread(Float, 32)),
            "typedef float r2sleigh_unread_f32;\n"
        );
        assert_eq!(
            declared(&unread(Float, 64)),
            "typedef double r2sleigh_unread_f64;\n"
        );
        assert!(is_unread_slot(&unread(Float, 64)));
        assert_eq!(
            declared(&r2types::unproven_result(16)),
            "typedef uint16_t r2sleigh_result_u16;\n"
        );
        assert_eq!(
            declared(&r2types::unproven_result(128)),
            "typedef __uint128_t r2sleigh_result_u128;\n"
        );
        assert!(!is_unread_slot(&r2types::unproven_result(16)));
        for bits in [8, 64, 128] {
            let marked = r2types::unproven_parameter(bits);
            assert!(result_typedef(&marked).is_some() && !is_unread_slot(&marked));
        }
        assert_eq!(
            declared(&r2types::unproven_parameter(128)),
            "typedef __uint128_t r2sleigh_unproven_u128; /* no applied declaration states the type */\n"
        );
        for spelled in [
            "r2sleigh_unread_u32",
            "r2sleigh_result_u16",
            "r2sleigh_unproven_u8",
        ] {
            let source = CType::named(spelled, CType::uint(32));
            assert_eq!(result_typedef(&source), None, "{spelled}");
            assert!(!is_unread_slot(&source), "{spelled}");
        }
        let odd = CType::Typedef {
            name: "r2sleigh_unread_f16".to_owned(),
            ty: Box::new(CType::Float(16)),
            prelude: Some(r2types::PreludeTypedef::UnreadSlot),
        };
        assert_eq!(result_typedef(&odd), None, "no C type holds a 16-bit float");
    }

    /// Each atomic helper wraps its builtin at the access's order; a failed compare-and-exchange
    /// keeps only the acquire; no builtin states a maximum, a minimum or 128 bits.
    #[test]
    fn an_atomic_helper_wraps_its_builtin_at_the_stated_order() {
        use r2il::AtomicFetchOp as Fetch;
        let helper = |op, bits, order| Helper::atomic(op, bits, order).expect("a stated helper");
        let add = helper(AtomicOp::Fetch(Fetch::Add), 32, AtomicOrder::Relaxed);
        assert_eq!(add.name(), "r2sleigh_atomic_fetch_add_u32_relaxed");
        assert!(
            add.definition()
                .contains("return __atomic_fetch_add((uint32_t *)at, value, __ATOMIC_RELAXED);")
        );
        let swap = helper(AtomicOp::Fetch(Fetch::Swap), 8, AtomicOrder::AcqRel);
        assert!(
            swap.definition()
                .contains("return __atomic_exchange_n((uint8_t *)at, value, __ATOMIC_ACQ_REL);")
        );
        for (order, success, failure) in [
            (AtomicOrder::Release, "__ATOMIC_RELEASE", "__ATOMIC_RELAXED"),
            (AtomicOrder::AcqRel, "__ATOMIC_ACQ_REL", "__ATOMIC_ACQUIRE"),
            (AtomicOrder::SeqCst, "__ATOMIC_SEQ_CST", "__ATOMIC_SEQ_CST"),
        ] {
            let cas = helper(AtomicOp::CompareExchange, 64, order).definition();
            assert!(
                cas.contains(&format!(
                    "__atomic_compare_exchange_n((uint64_t *)at, &expected, desired, 0, {success}, {failure});"
                )) && cas.contains("return expected;"),
                "{cas}"
            );
        }
        for op in [
            AtomicOp::Fetch(Fetch::SignedMax),
            AtomicOp::Fetch(Fetch::UnsignedMin),
        ] {
            assert_eq!(Helper::atomic(op, 32, AtomicOrder::SeqCst), None);
        }
        assert_eq!(
            Helper::atomic(AtomicOp::CompareExchange, 128, AtomicOrder::SeqCst),
            None
        );
        assert_eq!(AtomicOrder::of(r2il::MemoryOrdering::Unknown), None);
    }

    /// The range a truncation is defined on: the bound below is `-2^(n-1) - 1` exclusive where the
    /// float format holds it, else `-2^(n-1)` inclusive; above, `2^(n-1)` exclusive.
    #[test]
    fn a_truncation_is_guarded_by_the_range_c_defines() {
        let symbols = std::cell::RefCell::new(crate::symbol::SymbolTable::new());
        let x = || CExpr::var(crate::symbol::declare(&symbols, "x"));
        let bounds = |float_bits, int_bits| match guarded_truncation(x(), float_bits, int_bits) {
            Some(CExpr::Ternary {
                cond, else_expr, ..
            }) => {
                let CExpr::Binary { left, right, .. } = *cond else {
                    panic!("a conjunction")
                };
                let bound = |side: &CExpr| match side {
                    CExpr::Binary {
                        op, right: limit, ..
                    } => match limit.as_ref() {
                        CExpr::FloatLit(value, _) => (*op, *value),
                        other => panic!("a float literal: {other:?}"),
                    },
                    other => panic!("a comparison: {other:?}"),
                };
                assert!(
                    is_residual_callee(match *else_expr {
                        CExpr::Call { ref func, .. } => func,
                        ref other => panic!("a residual: {other:?}"),
                    })
                    .is_some()
                );
                (bound(&left), bound(&right))
            }
            other => panic!("a guarded cast: {other:?}"),
        };
        assert_eq!(
            bounds(64, 32),
            (
                (BinaryOp::Gt, -2_147_483_649.0),
                (BinaryOp::Lt, 2_147_483_648.0)
            )
        );
        assert_eq!(
            bounds(32, 32),
            (
                (BinaryOp::Ge, -2_147_483_648.0),
                (BinaryOp::Lt, 2_147_483_648.0)
            )
        );
        assert_eq!(
            bounds(64, 64).0,
            (BinaryOp::Ge, -9_223_372_036_854_775_808.0)
        );
        assert_eq!(bounds(32, 16).0, (BinaryOp::Gt, -32_769.0));
        assert!(guarded_truncation(x(), 80, 32).is_none());
    }

    /// Every helper at every width it is made for.
    fn every_helper() -> BTreeSet<Helper> {
        let mut helpers = BTreeSet::new();
        for bits in [8, 16, 32, 64, 128] {
            for op in [FlagOp::Carry, FlagOp::SignedCarry, FlagOp::SignedBorrow] {
                helpers.insert(Helper::flag(op, bits).expect("integer width"));
            }
        }
        for bits in [32, 64] {
            for op in [
                FloatOp::Absolute,
                FloatOp::SquareRoot,
                FloatOp::Ceiling,
                FloatOp::Floor,
                FloatOp::Round,
                FloatOp::IsNan,
            ] {
                helpers.insert(Helper::float(op, bits).expect("float width"));
            }
            helpers.insert(Helper::float_from_bits(bits).expect("float width"));
            helpers.insert(Helper::float_to_bits(bits).expect("float width"));
        }
        for bits in [8, 16, 32, 64] {
            helpers.insert(Helper::leading_zeros(bits).expect("integer width"));
            helpers.insert(Helper::rotate_left(bits).expect("integer width"));
        }
        for ty in [
            ResidualType::Void,
            ResidualType::Bool,
            ResidualType::Unsigned(64),
            ResidualType::Signed(32),
            ResidualType::Float(64),
            ResidualType::Pointer,
        ] {
            helpers.insert(Helper::Residual(ty));
        }
        helpers
    }

    /// Checks of each helper against its P-code definition, at the values
    /// where the definition turns; `main` returns the failing line.
    const CHECKS: &str = r#"
#define CHECK(c) do { if (!(c)) return __LINE__; } while (0)
int main(void)
{
    CHECK(r2sleigh_int_carry_8(0xff, 1) == 1 && r2sleigh_int_carry_8(0xfe, 1) == 0);
    CHECK(r2sleigh_int_carry_16(0xffff, 0xffff) == 1 && r2sleigh_int_carry_16(1, 2) == 0);
    CHECK(r2sleigh_int_carry_32(0xffffffffu, 1) == 1 && r2sleigh_int_carry_32(7, 9) == 0);
    CHECK(r2sleigh_int_carry_64(~(uint64_t)0, 1) == 1 && r2sleigh_int_carry_64(1, 1) == 0);
    CHECK(r2sleigh_int_carry_128(~(__uint128_t)0, 1) == 1 && r2sleigh_int_carry_128(1, 1) == 0);
    CHECK(r2sleigh_int_scarry_8(0x7f, 1) == 1 && r2sleigh_int_scarry_8(0x80, 0xff) == 1);
    CHECK(r2sleigh_int_scarry_8(0x7f, 0xff) == 0 && r2sleigh_int_scarry_8(1, 1) == 0);
    CHECK(r2sleigh_int_scarry_16(0x7fff, 1) == 1 && r2sleigh_int_scarry_16(0xffff, 1) == 0);
    CHECK(r2sleigh_int_scarry_32(0x7fffffffu, 1) == 1 && r2sleigh_int_scarry_32(0x80000000u, 0x80000000u) == 1);
    CHECK(r2sleigh_int_scarry_32(0xffffffffu, 1) == 0);
    CHECK(r2sleigh_int_scarry_64(0x7fffffffffffffffull, 1) == 1 && r2sleigh_int_scarry_64(2, 3) == 0);
    CHECK(r2sleigh_int_scarry_128(~(__uint128_t)0 >> 1, 1) == 1 && r2sleigh_int_scarry_128(2, 3) == 0);
    CHECK(r2sleigh_int_sborrow_8(0x80, 1) == 1 && r2sleigh_int_sborrow_8(0x7f, 0xff) == 1);
    CHECK(r2sleigh_int_sborrow_8(0, 1) == 0 && r2sleigh_int_sborrow_8(0x80, 0x80) == 0);
    CHECK(r2sleigh_int_sborrow_16(0x8000, 1) == 1 && r2sleigh_int_sborrow_16(5, 7) == 0);
    CHECK(r2sleigh_int_sborrow_32(0x80000000u, 1) == 1 && r2sleigh_int_sborrow_32(0, 0x80000000u) == 1);
    CHECK(r2sleigh_int_sborrow_32(2, 2) == 0);
    CHECK(r2sleigh_int_sborrow_64(0x8000000000000000ull, 1) == 1 && r2sleigh_int_sborrow_64(9, 3) == 0);
    CHECK(r2sleigh_int_sborrow_128((__uint128_t)1 << 127, 1) == 1 && r2sleigh_int_sborrow_128(9, 3) == 0);
    CHECK(r2sleigh_float_to_bits_64(r2sleigh_float_from_bits_64(0x400921fb54442d18ull)) == 0x400921fb54442d18ull);
    CHECK(r2sleigh_float_from_bits_64(0x3ff0000000000000ull) == 1.0);
    CHECK(r2sleigh_float_from_bits_32(0x3f800000u) == 1.0f && r2sleigh_float_to_bits_32(-0.0f) == 0x80000000u);
    CHECK(r2sleigh_float_to_bits_64(r2sleigh_float_abs_64(-0.0)) == 0);
    CHECK(r2sleigh_float_to_bits_32(r2sleigh_float_abs_32(r2sleigh_float_from_bits_32(0xffc00001u))) == 0x7fc00001u);
    CHECK(r2sleigh_float_abs_64(-2.5) == 2.5 && r2sleigh_float_abs_32(-2.5f) == 2.5f);
    CHECK(r2sleigh_float_sqrt_64(9.0) == 3.0 && r2sleigh_float_sqrt_32(16.0f) == 4.0f);
    CHECK(r2sleigh_float_ceil_64(-1.5) == -1.0 && r2sleigh_float_ceil_32(1.25f) == 2.0f);
    CHECK(r2sleigh_float_floor_64(-1.5) == -2.0 && r2sleigh_float_floor_32(1.75f) == 1.0f);
    CHECK(r2sleigh_float_round_64(2.5) == 3.0 && r2sleigh_float_round_64(-2.5) == -2.0);
    CHECK(r2sleigh_float_round_32(0.25f) == 0.0f);
    CHECK(r2sleigh_float_round_32(0.49999997f) == 0.0f && r2sleigh_float_round_32(-2.5f) == -2.0f);
    CHECK(r2sleigh_float_isnan_64(r2sleigh_float_from_bits_64(0x7ff8000000000000ull)) == 1);
    CHECK(r2sleigh_float_isnan_32(1.0f) == 0);
    CHECK(r2sleigh_lzcount_8(0) == 8 && r2sleigh_lzcount_8(1) == 7 && r2sleigh_lzcount_8(0x80) == 0);
    CHECK(r2sleigh_lzcount_16(0) == 16 && r2sleigh_lzcount_16(0x00ff) == 8);
    CHECK(r2sleigh_lzcount_32(0) == 32 && r2sleigh_lzcount_32(1) == 31 && r2sleigh_lzcount_32(0x80000000u) == 0);
    CHECK(r2sleigh_lzcount_64(0) == 64 && r2sleigh_lzcount_64(1) == 63 && r2sleigh_lzcount_64(~(uint64_t)0) == 0);
    CHECK(r2sleigh_rotl8(0x81, 1) == 0x03 && r2sleigh_rotl8(0x81, 7) == 0xc0);
    CHECK(r2sleigh_rotl16(0x8001, 4) == 0x0018 && r2sleigh_rotl16(0x1234, 8) == 0x3412);
    CHECK(r2sleigh_rotl32(0x80000001u, 13) == 0x00003000u && r2sleigh_rotl32(0x12345678u, 31) == 0x091a2b3cu);
    CHECK(r2sleigh_rotl64(0x8000000000000001ull, 1) == 3 && r2sleigh_rotl64(1, 63) == 0x8000000000000000ull);
    return 0;
}
"#;

    /// Every helper at every width it is made for, defined in one translation
    /// unit and exercised on the values where each operation's definition
    /// turns: a carry out of the top bit, a sign change, a NaN, a negative
    /// zero and a halfway rounding. The compiled program checks each answer
    /// against the P-code definition and exits non-zero on the first wrong
    /// one. Skipped where no C compiler is installed.
    #[test]
    fn every_helper_compiles_strictly_and_computes_its_pcode_operation() {
        let Some(cc) = compiler() else {
            return;
        };
        let helpers = every_helper();
        let mut unit = INCLUDES.join("\n");
        unit.push('\n');
        for helper in &helpers {
            unit.push_str(&helper.definition());
        }
        // A residual traps when called, so it is referenced, not run.
        let referenced = helpers
            .iter()
            .map(|helper| format!("    (void)&{};\n", helper.name()))
            .collect::<String>();
        unit.push_str(&CHECKS.replacen(
            "int main(void)\n{\n",
            &format!("int main(void)\n{{\n{referenced}"),
            1,
        ));
        let dir = std::env::temp_dir().join(format!(
            "r2dec-prelude-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).expect("temporary directory");
        let source = dir.join("prelude.c");
        let binary = dir.join("prelude");
        std::fs::write(&source, &unit).expect("write the unit");
        let compiled = std::process::Command::new(&cc)
            .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", "-o"])
            .arg(&binary)
            .arg(&source)
            .output()
            .expect("run the compiler");
        assert!(
            compiled.status.success(),
            "{}\n{unit}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let ran = std::process::Command::new(&binary)
            .status()
            .expect("run the checks");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            ran.code(),
            Some(0),
            "the check at that line failed:\n{unit}"
        );
    }

    /// The C compiler a test may use, when one is installed.
    pub(crate) fn compiler() -> Option<String> {
        ["cc", "gcc", "clang"]
            .into_iter()
            .find(|cc| {
                std::process::Command::new(cc)
                    .arg("--version")
                    .output()
                    .is_ok_and(|out| out.status.success())
            })
            .map(str::to_owned)
    }

    /// A residual's type is the scalar it stands in for, and nothing that is
    /// not one has a residual.
    #[test]
    fn a_residual_is_typed_by_the_scalar_it_stands_for() {
        assert_eq!(
            ResidualType::of(&CType::uint(64)),
            Some(ResidualType::Unsigned(64))
        );
        assert_eq!(
            ResidualType::of(&CType::int(16)),
            Some(ResidualType::Signed(16))
        );
        assert_eq!(
            ResidualType::of(&CType::Pointer(Box::new(CType::Float(64)))),
            Some(ResidualType::Pointer)
        );
        assert_eq!(ResidualType::of(&CType::BitVector(256)), None);
        assert_eq!(
            ResidualType::of(&CType::Struct(r2ssa::AggregateName::tag("s"))),
            None
        );
        assert_eq!(ResidualType::of(&CType::Unknown), None);
        assert_eq!(
            Helper::Residual(ResidualType::Unsigned(64)).name(),
            "r2sleigh_residual_u64"
        );
    }
}
