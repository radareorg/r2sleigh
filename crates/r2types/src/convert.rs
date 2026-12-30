use r2source::AggregateName;

use crate::model::{Signedness, Type, TypeArena, TypeId};

/// What every bit-vector struct tag starts with.
const BIT_VECTOR_TAG_PREFIX: &str = "r2sleigh_bits_";

/// The struct tag a bit vector of `bits` is declared at: the one spelling of
/// it, which the type spellings here print and parse and the renderer defines.
pub fn bit_vector_tag(bits: u32) -> String {
    format!("{BIT_VECTOR_TAG_PREFIX}{bits}")
}

/// A typedef r2sleigh declares in a rendering's prelude: it states a width and no C type the
/// program gives (D165, D201, D265, D610).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum PreludeTypedef {
    /// A scalar no declaration types: `r2sleigh_unproven_uN`.
    UnprovenParameter,
    /// An argument slot the callee does not read: `r2sleigh_unread_uN` or `_fN`.
    UnreadSlot,
    /// A result of no proven type, as its carrier: `r2sleigh_result_uN`.
    ResultCarrier,
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum CTypeLike {
    Void,
    Bool,
    Int {
        bits: u32,
        signedness: Signedness,
    },
    Float(u32),
    /// An exact machine bitvector wider than, or not expressible in, C's native
    /// integer domain, declared at the struct tag [`bit_vector_tag`] names.
    ///
    /// Distinct from `Int` on purpose: keeping it apart is what stops ordinary
    /// C arithmetic and casts being emitted for a value the language has no
    /// scalar for. The renderer owns the struct's layout and the helpers that
    /// operate on it (`r2dec::bitvector`).
    BitVector(u32),
    Pointer(Box<CTypeLike>),
    Array(Box<CTypeLike>, Option<usize>),
    Struct(AggregateName),
    Union(AggregateName),
    Enum(String),
    /// A name the source gave a type, with what the name stands for.
    ///
    /// The name is presentation and the target is the type: width, signedness
    /// and indirection all come from `ty`, so a named type is not a hole in
    /// the width machinery. It was one -- the variant carried a name alone,
    /// every consumer that needed a width re-parsed the text, that only worked
    /// for standard spellings, and `admit_declaration_type` replaced every
    /// other named type with the machine word. A name the capture could not
    /// resolve carries `Unknown`, which is exactly what the variant used to
    /// mean everywhere.
    Typedef {
        name: String,
        ty: Box<CTypeLike>,
        /// Which of r2sleigh's own prelude typedefs this is, so no reader parses `name` for it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prelude: Option<PreludeTypedef>,
    },
    /// A function type, with the signature it was recovered with.
    ///
    /// This carried no signature until the two type models were folded
    /// together: `r2dec`'s `CType::Function` had a return type and parameters,
    /// and every trip through here erased them.
    Function {
        ret: Box<CTypeLike>,
        /// A boxed slice rather than a growable list: nothing appends to a
        /// recovered signature after it is made, and the capacity word made
        /// every type in the tree eight bytes wider -- a type sits inside
        /// every cast and every declaration a rendering emits.
        params: Box<[CTypeLike]>,
    },
    /// A `const`-qualified pointee: what `const char *` points at.
    ///
    /// Only a pointee carries the qualifier. A top-level qualifier is not part
    /// of a prototype's type, but a pointee's is: a declaration of `printf`
    /// that spells `char *` where the library says `const char *` is a
    /// different type to the compiler, and it refuses the redeclaration.
    Const(Box<CTypeLike>),
    /// A pointer to a function whose parameters its declaration does not state (`int (*)()`), as
    /// `Function` is a pointer to one whose parameters it does.
    UnprototypedFunction(Box<CTypeLike>),
    Unknown,
}

impl std::fmt::Display for CTypeLike {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&render_c_type_like(self))
    }
}

impl CTypeLike {
    /// A signed integer of the given width.
    pub const fn int(bits: u32) -> Self {
        CTypeLike::Int {
            bits,
            signedness: Signedness::Signed,
        }
    }

    /// An unsigned integer of the given width.
    pub const fn uint(bits: u32) -> Self {
        CTypeLike::Int {
            bits,
            signedness: Signedness::Unsigned,
        }
    }

    /// A signed 8-bit integer.
    pub const fn i8() -> Self {
        Self::int(8)
    }

    /// A signed 16-bit integer.
    pub const fn i16() -> Self {
        Self::int(16)
    }

    /// A signed 32-bit integer.
    pub const fn i32() -> Self {
        Self::int(32)
    }

    /// A signed 64-bit integer.
    pub const fn i64() -> Self {
        Self::int(64)
    }

    /// A unsigned 8-bit integer.
    pub const fn u8() -> Self {
        Self::uint(8)
    }

    /// A unsigned 16-bit integer.
    pub const fn u16() -> Self {
        Self::uint(16)
    }

    /// A unsigned 32-bit integer.
    pub const fn u32() -> Self {
        Self::uint(32)
    }

    /// A unsigned 64-bit integer.
    pub const fn u64() -> Self {
        Self::uint(64)
    }

    /// Whether C has an integer exactly `bits` wide: `uint8_t` through
    /// `uint64_t`, or `__uint128_t`.
    ///
    /// The one statement of which machine widths are C integers. The supported
    /// compiler contract has scalar integer spellings through 128 bits; any
    /// other width is a [`CTypeLike::BitVector`] carrier rather than an
    /// invented name such as `uint256_t`.
    pub const fn is_integer_width(bits: u32) -> bool {
        matches!(bits, 8 | 16 | 32 | 64 | 128)
    }

    /// Exact unsigned machine storage of the given width.
    ///
    /// An unsigned integer where [`Self::is_integer_width`] says C has one,
    /// and otherwise a [`CTypeLike::BitVector`] carrier of the whole width,
    /// whose representation the renderer defines in each rendering that
    /// declares one.
    pub const fn machine_bits(bits: u32) -> Self {
        Self::machine_storage(bits, Signedness::Unsigned)
    }

    /// Exact machine storage of the given width, read with `signedness`.
    ///
    /// [`Self::machine_bits`] with the sign stated: an integer of that
    /// signedness where [`Self::is_integer_width`] says C has one, and
    /// otherwise the same [`CTypeLike::BitVector`] carrier, which has no sign
    /// to state.
    pub const fn machine_storage(bits: u32, signedness: Signedness) -> Self {
        if Self::is_integer_width(bits) {
            CTypeLike::Int { bits, signedness }
        } else {
            CTypeLike::BitVector(bits)
        }
    }

    /// A pointer to the given type.
    pub fn ptr(inner: CTypeLike) -> Self {
        CTypeLike::Pointer(Box::new(inner))
    }

    /// A pointer to void.
    pub fn void_ptr() -> Self {
        Self::ptr(CTypeLike::Void)
    }

    /// The width in bits, where the type has one.
    /// A name whose target the capture did not resolve.
    pub fn typedef(name: impl Into<String>) -> Self {
        CTypeLike::Typedef {
            prelude: None,
            name: name.into(),
            ty: Box::new(CTypeLike::Unknown),
        }
    }

    /// Plain `char`, spelled as itself over the byte it is, signed where the
    /// target states it.
    pub fn plain_char(signed: Option<bool>) -> Self {
        let signedness = match signed {
            Some(true) => Signedness::Signed,
            Some(false) => Signedness::Unsigned,
            None => Signedness::Unknown,
        };
        Self::named(
            "char",
            CTypeLike::Int {
                bits: 8,
                signedness,
            },
        )
    }

    /// A name over the type it stands for.
    /// Which prelude typedef this is, where it is one.
    pub const fn prelude(&self) -> Option<PreludeTypedef> {
        match self {
            CTypeLike::Typedef { prelude, .. } => *prelude,
            _ => None,
        }
    }

    pub fn named(name: impl Into<String>, ty: CTypeLike) -> Self {
        CTypeLike::Typedef {
            prelude: None,
            name: name.into(),
            ty: Box::new(ty),
        }
    }

    /// This type with every name resolved away, which is the type it is.
    pub fn unaliased(&self) -> &CTypeLike {
        match self {
            CTypeLike::Typedef { ty, .. } if !matches!(ty.as_ref(), CTypeLike::Unknown) => {
                ty.unaliased()
            }
            CTypeLike::Const(ty) => ty.unaliased(),
            other => other,
        }
    }

    /// This type without its qualifier, which is what it is a type of.
    pub fn unqualified(&self) -> &CTypeLike {
        match self {
            CTypeLike::Const(ty) => ty.unqualified(),
            other => other,
        }
    }

    /// Whether this is an array, through any names.
    pub fn is_array(&self) -> bool {
        matches!(self.unaliased(), CTypeLike::Array(..))
    }

    /// What `name[i]` reaches: a pointer's target or an array's element.
    ///
    /// The two are one question at a subscript, because an array decays to a
    /// pointer to its element exactly where it is subscripted.
    pub fn subscript_element(&self) -> Option<&CTypeLike> {
        match self.unaliased() {
            CTypeLike::Pointer(inner) | CTypeLike::Array(inner, _) => Some(inner),
            _ => None,
        }
    }

    /// Whether `name[i]` is legal on this type, through any names.
    ///
    /// `Unknown` is admitted: nothing has said the value is not a pointer, and
    /// refusing on no evidence is not a claim this model makes.
    ///
    /// The element has to be a complete object type: `p[i]` through a
    /// `void *` or a pointer to code is not C.
    pub fn may_be_subscripted(&self) -> bool {
        match self.subscript_element() {
            Some(element) => !matches!(
                element.unaliased(),
                CTypeLike::Void | CTypeLike::Function { .. }
            ),
            None => matches!(self.unaliased(), CTypeLike::Unknown),
        }
    }

    pub fn bits(&self, ptr_bits: u32) -> Option<u32> {
        match self {
            CTypeLike::Bool => Some(8),
            CTypeLike::Int { bits, .. } | CTypeLike::BitVector(bits) | CTypeLike::Float(bits) => {
                Some(*bits)
            }
            CTypeLike::Pointer(_) => Some(ptr_bits),
            // A name stands for its target, so it is as wide as the target is.
            CTypeLike::Typedef { ty, .. } | CTypeLike::Const(ty) => ty.bits(ptr_bits),
            _ => None,
        }
    }

    /// Whether this is an integer, boolean included.
    pub fn is_integer(&self) -> bool {
        matches!(self, CTypeLike::Int { .. } | CTypeLike::Bool)
    }

    /// Whether this is a pointer to anything.
    pub fn is_pointer(&self) -> bool {
        matches!(self, CTypeLike::Pointer(_))
    }
}

pub(crate) fn to_c_type_like(arena: &TypeArena, ty: TypeId) -> CTypeLike {
    match arena.get(ty) {
        Type::Top | Type::Bottom => CTypeLike::Unknown,
        Type::Bool => CTypeLike::Bool,
        Type::Int { bits, signedness } => CTypeLike::Int {
            bits: *bits,
            signedness: *signedness,
        },
        Type::Float { bits } => CTypeLike::Float(*bits),
        Type::Ptr(inner) => CTypeLike::Pointer(Box::new(to_c_type_like(arena, *inner))),
        Type::Array { elem, len, .. } => {
            CTypeLike::Array(Box::new(to_c_type_like(arena, *elem)), *len)
        }
        // An empty tag is no C identifier: a shape no declaration names (D482).
        Type::Struct(shape) => {
            CTypeLike::Struct(AggregateName::Tag(shape.name.clone().unwrap_or_default()))
        }
        Type::Function { params, ret, .. } => CTypeLike::Function {
            ret: Box::new(to_c_type_like(arena, *ret)),
            params: params
                .iter()
                .map(|param| to_c_type_like(arena, *param))
                .collect(),
        },
        Type::Nominal(named) => named.clone(),
    }
}

/// The type alone: its abstract declarator, as a cast or a parameter list writes it.
pub(crate) fn render_c_type_like(ty: &CTypeLike) -> String {
    c_object_declaration(ty, "")
}

/// The one speller of a C type (C17 6.7.6, 6.7.7): a declaration of `name`, or the type alone where
/// that is empty. Each step enters a strict part of `ty`, so it ends, in O(type) steps.
pub fn c_object_declaration(ty: &CTypeLike, name: &str) -> String {
    let list = |params: &[CTypeLike]| match params.is_empty() {
        // Proven to take nothing; an empty list would leave the parameters unstated.
        true => "(void)".to_string(),
        false => {
            let params: Vec<_> = params.iter().map(render_c_type_like).collect();
            format!("({})", params.join(", "))
        }
    };
    let mut declarator = Declarator::of(name);
    let mut ty = ty;
    let specifier = loop {
        ty = match ty {
            CTypeLike::Const(inner) => {
                declarator.constant = true;
                inner
            }
            CTypeLike::Pointer(target) => {
                declarator.point();
                target
            }
            CTypeLike::Array(element, extent) => {
                let extent = extent.map(|extent| extent.to_string()).unwrap_or_default();
                declarator.suffix(&format!("[{extent}]"));
                element
            }
            // Both are the model's pointer to code, so each is a `*` and its parameters.
            CTypeLike::Function { ret, params } => {
                declarator.point();
                declarator.suffix(&list(params));
                ret
            }
            CTypeLike::UnprototypedFunction(ret) => {
                declarator.point();
                declarator.suffix("()");
                ret
            }
            CTypeLike::Void => break "void".to_string(),
            // The unit includes no `<stdbool.h>`, whose macro `bool` is.
            CTypeLike::Bool => break "_Bool".to_string(),
            CTypeLike::Int { bits, signedness } => break integer_name(*bits, *signedness),
            CTypeLike::Float(32) => break "float".to_string(),
            CTypeLike::Float(64) => break "double".to_string(),
            CTypeLike::Float(bits) => break format!("float{bits}"),
            CTypeLike::BitVector(bits) => break format!("struct {}", bit_vector_tag(*bits)),
            CTypeLike::Struct(name) => break name.spelled("struct"),
            CTypeLike::Union(name) => break name.spelled("union"),
            CTypeLike::Enum(name) => break format!("enum {name}"),
            CTypeLike::Typedef { name, .. } => break name.clone(),
            CTypeLike::Unknown => break "/* unknown */".to_string(),
        };
    };
    declarator.declares(&specifier)
}

/// C has no integer of an unstated sign, so the unproven carrier's name stands (D884), and spells a
/// 128-bit one only as the compilers' `__int128_t`.
fn integer_name(bits: u32, signedness: Signedness) -> String {
    match (bits, signedness) {
        (_, Signedness::Unknown) => format!("r2sleigh_unproven_u{bits}"),
        (128, Signedness::Signed) => "__int128_t".to_string(),
        (128, Signedness::Unsigned) => "__uint128_t".to_string(),
        (_, Signedness::Signed) => format!("int{bits}_t"),
        (_, Signedness::Unsigned) => format!("uint{bits}_t"),
    }
}

/// What C writes around a name, gathered from the outermost level of its type inward.
struct Declarator<'a> {
    name: &'a str,
    /// Closed groups before the name, the nearest to it first.
    before: Vec<&'static str>,
    after: String,
    /// The `*`s no group holds yet, the nearest to the name first, and whether each is `const`.
    pointers: Vec<bool>,
    /// A `const` read for the next level inward; an array's is its element's (C17 6.7.3p9).
    constant: bool,
}

impl<'a> Declarator<'a> {
    fn of(name: &'a str) -> Self {
        Self {
            name,
            before: Vec::new(),
            after: String::new(),
            pointers: Vec::new(),
            constant: false,
        }
    }

    fn point(&mut self) {
        self.pointers.push(std::mem::take(&mut self.constant));
    }

    /// `[4]` or `(int32_t)`, which binds tighter than a `*`, so the open ones are grouped first.
    fn suffix(&mut self, text: &str) {
        if !self.pointers.is_empty() {
            self.group();
        }
        self.after.push_str(text);
    }

    /// Closes the open `*`s into one group around the name.
    fn group(&mut self) {
        for constant in self.pointers.drain(..) {
            let last = self.name.is_empty() && self.before.is_empty();
            let qualifier = if last { "const" } else { "const " };
            self.before.extend(constant.then_some(qualifier));
            self.before.push("*");
        }
        self.before.push("(");
        self.after.push(')');
    }

    /// The whole declaration, whose innermost level is `specifier`.
    fn declares(self, specifier: &str) -> String {
        let mut text = String::from(if self.constant { "const " } else { "" });
        text.push_str(specifier);
        for constant in self.pointers.iter().rev() {
            text.push_str(if *constant { "* const" } else { "*" });
        }
        text.push_str(if self.name.is_empty() { "" } else { " " });
        text.extend(self.before.iter().rev().copied());
        text.push_str(self.name);
        text.push_str(&self.after);
        text
    }
}

/// The same type with anything C cannot spell replaced by the storage it names.
///
/// `/* unknown */` is a comment, not a type: a declaration carrying one is not
/// C and the translation unit is rejected. Where the recovery reached no type,
/// the machine word the value occupies stands, which is the rule a parameter
/// with no evidence already follows. Behind a pointer the same absence is
/// `void`, because `void *` is what C spells for a pointer to something
/// unknown.
pub fn spellable_c_type_like(ty: &CTypeLike, machine_bits: u32) -> CTypeLike {
    match ty {
        CTypeLike::Unknown => crate::unproven_parameter(machine_bits),
        CTypeLike::Pointer(inner) => CTypeLike::Pointer(Box::new(match inner.as_ref() {
            CTypeLike::Unknown => CTypeLike::Void,
            other => spellable_c_type_like(other, machine_bits),
        })),
        CTypeLike::Array(inner, extent) => CTypeLike::Array(
            Box::new(spellable_c_type_like(inner, machine_bits)),
            *extent,
        ),
        CTypeLike::Function { ret, params } => CTypeLike::Function {
            ret: Box::new(spellable_c_type_like(ret, machine_bits)),
            params: params
                .iter()
                .map(|param| spellable_c_type_like(param, machine_bits))
                .collect(),
        },
        other => other.clone(),
    }
}

/// The one converter of a `SourceTypeGraph` node (ADR call-boundary, Types on the wire): an alias
/// names its node, and one held incompletely ([`declared_type_loss`]) claims only its width.
pub fn source_type_like(graph: &r2source::SourceTypeGraph, type_id: u32) -> Option<CTypeLike> {
    match converted(graph, type_id)? {
        Ok(ty) => Some(ty),
        Err((loss, ty)) => {
            r2il::refusal_evidence!(
                "declared-types",
                "{} is not held: {ty:?} claims its width alone",
                loss.name()
            );
            Some(ty)
        }
    }
}

/// What the declaration of `type_id` states and its node, or one its spelling reaches, does not
/// hold (D890).
pub(crate) fn declared_type_loss(
    graph: &r2source::SourceTypeGraph,
    type_id: u32,
) -> Option<r2source::SourceTypeLoss> {
    let (loss, _) = converted(graph, type_id)?.err()?;
    Some(loss)
}

/// Each declared type of `interface`'s result and parameters its graph holds incompletely (D890).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnheldTypes {
    pub result: Option<r2source::SourceTypeLoss>,
    pub parameters: Vec<(usize, r2source::SourceTypeLoss)>,
}

impl UnheldTypes {
    /// One conversion for the result and for each parameter.
    pub fn of(interface: &r2source::SourceFunctionInterface) -> Self {
        let Some(graph) = (interface.type_graph()).filter(|_| interface.types_are_declared())
        else {
            return Self::default();
        };
        let loss = |value: r2source::SourceLogicalValue| declared_type_loss(graph, value.type_id());
        Self {
            result: interface.return_logical_value().and_then(loss),
            parameters: (0..interface.parameters().len())
                .filter_map(|index| {
                    let value = interface.parameter_logical_value(index)?;
                    Some((index, loss(value)?))
                })
                .collect(),
        }
    }
}

/// The node's C type, or the first loss its spelling reaches and the type that claims none of it.
pub(crate) fn converted(
    graph: &r2source::SourceTypeGraph,
    type_id: u32,
) -> Option<Result<CTypeLike, (r2source::SourceTypeLoss, CTypeLike)>> {
    let mut conversion = SourceConversion {
        graph,
        visiting: std::collections::BTreeSet::new(),
        loss: None,
    };
    let ty = conversion.node(type_id)?;
    Some(match conversion.loss {
        None => Ok(ty),
        Some(loss) => Err((loss, crate::printed::width_alone(&ty))),
    })
}

struct SourceConversion<'a> {
    graph: &'a r2source::SourceTypeGraph,
    /// The first loss a converted node states.
    loss: Option<r2source::SourceTypeLoss>,
    /// Nodes being converted: a node reached again describes itself and states nothing.
    visiting: std::collections::BTreeSet<u32>,
}

impl SourceConversion<'_> {
    fn node(&mut self, type_id: u32) -> Option<CTypeLike> {
        use r2source::SourceTypeKind;
        if !self.visiting.insert(type_id) {
            return None;
        }
        let graph = self.graph;
        let source_type = graph
            .types()
            .get(usize::try_from(type_id).ok()?)
            .filter(|source_type| source_type.id() == type_id)?;
        self.loss = self.loss.or(source_type.loss());
        let bits = u32::try_from(source_type.size_bits()).ok()?;
        let aggregate = |aggregate_id: u32| {
            graph
                .aggregates()
                .get(usize::try_from(aggregate_id).ok()?)
                .filter(|aggregate| {
                    aggregate.id() == aggregate_id && aggregate.type_id() == type_id
                })
                .map(|aggregate| aggregate.name().clone())
        };
        let ty = match source_type.kind() {
            SourceTypeKind::Bool => CTypeLike::Bool,
            SourceTypeKind::SignedInteger => CTypeLike::Int {
                bits,
                signedness: Signedness::Signed,
            },
            SourceTypeKind::UnsignedInteger => CTypeLike::Int {
                bits,
                signedness: Signedness::Unsigned,
            },
            SourceTypeKind::Char { signed } => CTypeLike::plain_char(signed),
            SourceTypeKind::Pointer {
                target_type_id,
                const_target,
            } => self.pointer(target_type_id, const_target),
            SourceTypeKind::Struct { aggregate_id } => CTypeLike::Struct(aggregate(aggregate_id)?),
            SourceTypeKind::Union { aggregate_id } => CTypeLike::Union(aggregate(aggregate_id)?),
            SourceTypeKind::Array {
                element_type_id,
                count,
            } => CTypeLike::Array(
                Box::new(self.node(element_type_id)?),
                match count {
                    Some(count) => Some(usize::try_from(count).ok()?),
                    None => None,
                },
            ),
            SourceTypeKind::Float => CTypeLike::Float(bits),
            SourceTypeKind::Void => CTypeLike::Void,
            SourceTypeKind::Code { signature_id } => self.code(signature_id)?,
            SourceTypeKind::Opaque { tag_id } => self.opaque(tag_id)?,
        };
        self.visiting.remove(&type_id);
        Some(
            match graph
                .aliases()
                .iter()
                .find(|alias| alias.type_id() == type_id)
            {
                Some(alias) => CTypeLike::named(alias.name(), ty),
                None => ty,
            },
        )
    }

    fn pointer(&mut self, target_type_id: u32, const_target: bool) -> CTypeLike {
        let targets_code = (usize::try_from(target_type_id).ok())
            .and_then(|index| self.graph.types().get(index))
            .is_some_and(|ty| matches!(ty.kind(), r2source::SourceTypeKind::Code { .. }));
        match self.node(target_type_id) {
            // `Function` already spells a pointer to code, a named one (`callback *`) too; a
            // pointer to that pointer is one level more.
            Some(code) if targets_code => code.unaliased().clone(),
            Some(target) if const_target => {
                CTypeLike::Pointer(Box::new(CTypeLike::Const(Box::new(target))))
            }
            Some(target) => CTypeLike::Pointer(Box::new(target)),
            // A pointer to code the type layer cannot spell is still a pointer.
            None => CTypeLike::Pointer(Box::new(CTypeLike::Unknown)),
        }
    }

    /// A tag the graph names and does not lay out.
    fn opaque(&self, tag_id: u32) -> Option<CTypeLike> {
        use r2source::SourceTagKeyword;
        let tag = self
            .graph
            .opaque_tags()
            .get(usize::try_from(tag_id).ok()?)?;
        let name = tag.name().clone();
        Some(match tag.keyword() {
            SourceTagKeyword::Struct => CTypeLike::Struct(name),
            SourceTagKeyword::Union => CTypeLike::Union(name),
            SourceTagKeyword::Enum => CTypeLike::Enum(name.identifier().to_owned()),
            SourceTagKeyword::Typedef => CTypeLike::typedef(name.identifier()),
        })
    }

    /// Code of one signature. A variadic one has no spelling here.
    fn code(&mut self, signature_id: u32) -> Option<CTypeLike> {
        let signature = self
            .graph
            .signatures()
            .get(usize::try_from(signature_id).ok()?)
            .filter(|signature| !signature.variadic())?;
        let ret = Box::new(self.node(signature.return_type_id())?);
        if !signature.prototyped() {
            return Some(CTypeLike::UnprototypedFunction(ret));
        }
        let params = signature
            .parameter_type_ids()
            .iter()
            .map(|parameter| self.node(*parameter))
            .collect::<Option<Box<[_]>>>()?;
        Some(CTypeLike::Function { ret, params })
    }
}

/// radare2's type-name spellings, read only by the test fixtures' parser (D347).
#[cfg(test)]
mod spelling {
    fn normalize_prefixed_aggregate_type(ty: &str, prefix: &str) -> Option<String> {
        let dotted = format!("{prefix}.");
        if !ty.to_ascii_lowercase().starts_with(&dotted) {
            return None;
        }
        let rest = &ty[dotted.len()..];
        let ident_len = rest
            .char_indices()
            .find_map(|(idx, ch)| {
                if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' {
                    None
                } else {
                    Some(idx)
                }
            })
            .unwrap_or(rest.len());
        if ident_len == 0 {
            return None;
        }
        let raw_name = &rest[..ident_len];
        let name = raw_name.replace('.', "_");
        if name.is_empty() {
            return None;
        }
        let suffix = rest[ident_len..].trim_start();
        if suffix.is_empty() {
            Some(format!("{prefix} {name}"))
        } else {
            Some(format!("{prefix} {name} {suffix}"))
        }
    }

    fn normalize_primitive_alias(base: &str) -> Option<&'static str> {
        match base.to_ascii_lowercase().as_str() {
            "idx" => Some("idx_t"),
            "long" | "long int" | "longint" => Some("long"),
            "longu" | "unsigned long" | "unsigned long int" | "unsignedlong"
            | "unsignedlongint" => Some("unsigned long"),
            "long long" | "long long int" | "longlong" | "longlongint" => Some("long long"),
            "long long unsigned"
            | "unsigned long long"
            | "unsigned long long int"
            | "unsignedlonglong"
            | "unsignedlonglongint"
            | "longlongu" => Some("unsigned long long"),
            "bool" | "_bool" => Some("bool"),
            "boolean" => Some("bool"),
            "uintptr_t" => Some("size_t"),
            "intptr_t" => Some("ssize_t"),
            _ => None,
        }
    }

    fn is_type_qualifier(token: &str) -> bool {
        matches!(
            token.to_ascii_lowercase().as_str(),
            "const"
                | "volatile"
                | "restrict"
                | "register"
                | "__const"
                | "__const__"
                | "__volatile"
                | "__volatile__"
                | "__restrict"
                | "__restrict__"
        )
    }

    fn strip_type_qualifiers(spelling: &str) -> String {
        let mut normalized = String::with_capacity(spelling.len());
        let mut start = 0usize;
        for (idx, ch) in spelling.char_indices() {
            if ch == '_' || ch.is_ascii_alphanumeric() {
                continue;
            }
            let token = &spelling[start..idx];
            if !is_type_qualifier(token) {
                normalized.push_str(token);
            }
            normalized.push(ch);
            start = idx + ch.len_utf8();
        }
        let token = &spelling[start..];
        if !is_type_qualifier(token) {
            normalized.push_str(token);
        }
        normalized
    }

    pub(super) fn normalize(ty: &str) -> String {
        let mut normalized = strip_type_qualifiers(ty.trim()).trim().to_string();

        loop {
            let lower = normalized.to_ascii_lowercase();
            if lower.starts_with("type.") {
                normalized = normalized[5..].trim_start().to_string();
                continue;
            }
            if lower.starts_with("struct type.") {
                normalized = format!("struct {}", normalized["struct type.".len()..].trim_start());
                continue;
            }
            if lower.starts_with("union type.") {
                normalized = format!("union {}", normalized["union type.".len()..].trim_start());
                continue;
            }
            if lower.starts_with("enum type.") {
                normalized = format!("enum {}", normalized["enum type.".len()..].trim_start());
                continue;
            }
            break;
        }

        if let Some(tagged) = normalize_prefixed_aggregate_type(&normalized, "struct") {
            normalized = tagged;
        } else if let Some(tagged) = normalize_prefixed_aggregate_type(&normalized, "union") {
            normalized = tagged;
        } else if let Some(tagged) = normalize_prefixed_aggregate_type(&normalized, "enum") {
            normalized = tagged;
        }

        let mut ptr_suffix = String::new();
        while normalized.trim_end().ends_with('*') {
            normalized = normalized.trim_end_matches('*').trim_end().to_string();
            if ptr_suffix.is_empty() {
                ptr_suffix.push_str(" *");
            } else {
                ptr_suffix.push('*');
            }
        }

        let lower = normalized.to_ascii_lowercase();
        if lower.starts_with("struct ") || lower.starts_with("union ") || lower.starts_with("enum ")
        {
            normalized = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
            if normalized.contains('.') {
                let mut parts = normalized.splitn(2, ' ');
                let prefix = parts.next().unwrap_or("struct");
                let ident = parts.next().unwrap_or("").replace('.', "_");
                normalized = format!("{prefix} {}", ident.trim());
            }
        } else if let Some(alias) = normalize_primitive_alias(&normalized) {
            normalized = alias.to_string();
        }

        normalized = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
        format!("{normalized}{ptr_suffix}")
    }
}

/// A spelling read back as a type, for test fixtures. Production types arrive as
/// `SourceTypeGraph` (ADR call-boundary, Types on the wire).
#[cfg(test)]
pub(crate) fn parse_c_type_like(spelling: &str, ptr_bits: u32) -> Option<CTypeLike> {
    // A pointer level is peeled before the qualifiers go, because the
    // qualifier of what it points at is part of the pointer's type. What
    // follows the star qualifies the pointer itself and is dropped with the
    // rest.
    let spelling = spelling.trim();
    if let Some(inner) = spelling.strip_suffix('*') {
        let pointee = parse_c_type_like(inner, ptr_bits)?;
        let pointee = if !matches!(pointee, CTypeLike::Pointer(_) | CTypeLike::Const(_))
            && spells_const(inner)
        {
            CTypeLike::Const(Box::new(pointee))
        } else {
            pointee
        };
        return Some(CTypeLike::Pointer(Box::new(pointee)));
    }
    let normalized = spelling::normalize(spelling);
    parse_normalized(normalized.trim(), ptr_bits)
}

/// The width of the carrier a spelling names, if it names one.
#[cfg(test)]
pub(crate) fn bit_vector_spelling_bits(spelling: &str) -> Option<u32> {
    spelling
        .trim()
        .strip_prefix("struct ")
        .and_then(|tag| tag.trim_start().strip_prefix(BIT_VECTOR_TAG_PREFIX))
        .and_then(|bits| bits.parse::<u32>().ok())
}

/// Whether a spelling carries `const` as a word of its own.
#[cfg(test)]
fn spells_const(spelling: &str) -> bool {
    spelling
        .split(|ch: char| !(ch == '_' || ch.is_ascii_alphanumeric()))
        .any(|token| matches!(token, "const" | "__const" | "__const__"))
}

#[cfg(test)]
fn parse_normalized(spelling: &str, ptr_bits: u32) -> Option<CTypeLike> {
    let spelling = spelling.trim();
    if spelling.is_empty() {
        return None;
    }
    if matches!(
        spelling.to_ascii_lowercase().as_str(),
        "/* unknown */" | "unknown" | "unknown_t" | "undefined" | "undefined_t"
    ) {
        return Some(CTypeLike::Unknown);
    }
    if let Some(inner) = spelling.strip_suffix('*') {
        return Some(CTypeLike::Pointer(Box::new(parse_normalized(
            inner, ptr_bits,
        )?)));
    }
    if let Some(open) = spelling.rfind('[')
        && spelling.ends_with(']')
    {
        let len = spelling[open + 1..spelling.len() - 1].trim();
        let len = if len.is_empty() {
            None
        } else {
            Some(len.parse::<usize>().ok()?)
        };
        return Some(CTypeLike::Array(
            Box::new(parse_normalized(&spelling[..open], ptr_bits)?),
            len,
        ));
    }
    if let Some(bits) = bit_vector_spelling_bits(spelling) {
        return Some(CTypeLike::BitVector(bits));
    }
    for (keyword, build) in [
        (
            "struct ",
            (|tag| CTypeLike::Struct(AggregateName::Tag(tag))) as fn(String) -> CTypeLike,
        ),
        ("union ", |tag| CTypeLike::Union(AggregateName::Tag(tag))),
        ("enum ", CTypeLike::Enum),
    ] {
        if let Some(name) = spelling.strip_prefix(keyword) {
            let name = name.trim();
            return is_c_type_identifier(name).then(|| build(name.to_string()));
        }
    }
    if let Some((ret, rest)) = spelling.split_once("(*[")
        && let Some((len, params)) = rest.split_once("])")
    {
        let code = parse_normalized(&format!("{ret}(*){params}"), ptr_bits)?;
        return Some(CTypeLike::Array(Box::new(code), len.parse().ok()));
    }
    if spelling.contains("(**)") {
        let code = parse_normalized(&spelling.replace("(**)", "(*)"), ptr_bits)?;
        return Some(CTypeLike::Pointer(Box::new(code)));
    }
    if spelling.contains("(*)") {
        // A spelling reached here only says it is a function pointer; the
        // signature it was written with is not recovered from the text.
        return Some(CTypeLike::Function {
            ret: Box::new(CTypeLike::Unknown),
            params: Box::new([]),
        });
    }

    let collapsed = spelling.split_whitespace().collect::<Vec<_>>().join(" ");
    let classification = collapsed.to_ascii_lowercase();
    if let Some(width) = fixed_width_integer(&classification) {
        return Some(width);
    }
    match classification.as_str() {
        "void" => Some(CTypeLike::Void),
        "bool" | "_bool" => Some(CTypeLike::Bool),
        "float" => Some(CTypeLike::Float(32)),
        "double" | "long double" => Some(CTypeLike::Float(64)),
        _ => named_integer_bits(&classification, ptr_bits)
            .map(|(bits, signedness)| CTypeLike::Int { bits, signedness })
            .or_else(|| is_c_type_identifier(&collapsed).then(|| CTypeLike::typedef(collapsed))),
    }
}

/// What a name stands for: its stated target, or what C defines the name as.
pub(crate) fn typedef_target(name: &str, ty: &CTypeLike, ptr_bits: u32) -> Option<CTypeLike> {
    match ty.unaliased() {
        CTypeLike::Unknown => standard_type(name, ptr_bits),
        target => Some(target.clone()),
    }
}

/// Whether C, `<stddef.h>` or `<stdint.h>` defines this name for a scalar.
pub(crate) fn names_a_standard_type(name: &str) -> bool {
    name.trim() == "char" || standard_type(name, 64).is_some()
}

/// The scalar C, `<stddef.h>` or `<stdint.h>` defines a name as. Plain `char`
/// has no sign without the target's model, so it is not one.
pub(crate) fn standard_type(name: &str, ptr_bits: u32) -> Option<CTypeLike> {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    match name.as_str() {
        "char" => None,
        "void" => Some(CTypeLike::Void),
        "bool" | "_Bool" => Some(CTypeLike::Bool),
        "float" => Some(CTypeLike::Float(32)),
        "double" | "long double" => Some(CTypeLike::Float(64)),
        _ => fixed_width_integer(&name).or_else(|| {
            named_integer_bits(&name, ptr_bits)
                .map(|(bits, signedness)| CTypeLike::Int { bits, signedness })
        }),
    }
}

/// Whether a name is one the type layer gives a structure anyway (`uint64_t`), so it names nothing more.
pub fn spells_its_structure(name: &str) -> bool {
    fixed_width_integer(name.trim()).is_some()
}

/// Whether a spelling *names* a type rather than being a way of writing one.
///
/// `size_t` is a name: it renders as itself and a declaration can say what it
/// stands for. `unsigned int` is not -- it is the type, written out, and
/// treating it as a name produced `typedef uint32_t unsigned int;`, which no
/// compiler accepts. The test is the language's: one identifier, and not one
/// of the specifier keywords.
pub fn spelling_names_a_type(spelling: &str) -> bool {
    let trimmed = spelling.trim();
    is_c_type_identifier(trimmed)
        && !matches!(
            trimmed,
            "void"
                | "char"
                | "short"
                | "int"
                | "long"
                | "float"
                | "double"
                | "signed"
                | "unsigned"
                | "_Bool"
                | "bool"
                | "const"
                | "volatile"
        )
}

fn is_c_type_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

/// The `intN_t` family, including the `__int128_t` spelling that is the only
/// one a C compiler accepts for that width.
fn fixed_width_integer(spelling: &str) -> Option<CTypeLike> {
    let (rest, signedness) = match spelling
        .strip_prefix("__")
        .unwrap_or(spelling)
        .strip_prefix('u')
    {
        Some(rest) => (rest, Signedness::Unsigned),
        None => (
            spelling.strip_prefix("__").unwrap_or(spelling),
            Signedness::Signed,
        ),
    };
    let bits = rest.strip_prefix("int")?.strip_suffix("_t")?;
    Some(CTypeLike::Int {
        bits: bits.parse::<u32>().ok()?,
        signedness,
    })
}

/// The spellings whose width depends on the target, plus the plain C keywords.
fn named_integer_bits(spelling: &str, ptr_bits: u32) -> Option<(u32, Signedness)> {
    // The declared names first: each stands for one integer type and none of
    // them combines with a specifier.
    match spelling {
        "size_t" | "uintptr_t" => return Some((ptr_bits, Signedness::Unsigned)),
        "ssize_t" | "intptr_t" | "ptrdiff_t" => return Some((ptr_bits, Signedness::Signed)),
        _ => {}
    }
    // Then the specifiers, in any order, because C says their order is
    // immaterial and the debug information takes it at its word: GCC writes
    // `long unsigned int`, which no leading-`unsigned` rule reads.
    let mut signed = None;
    let mut longs = 0u32;
    let mut short = false;
    let mut char_ = false;
    let mut int = false;
    for token in spelling.split_whitespace() {
        match token {
            "unsigned" => signed = Some(Signedness::Unsigned),
            "signed" => signed = Some(Signedness::Signed),
            "long" => longs += 1,
            "short" => short = true,
            "char" => char_ = true,
            "int" => int = true,
            _ => return None,
        }
    }
    // `unsigned` alone is `unsigned int`; `long` alone is `long int`.
    if !(int || char_ || short || longs > 0 || signed.is_some()) {
        return None;
    }
    // A `char` is neither `short` nor `long` and a `short` is not `long`, so a
    // spelling combining them is not a type this states a width for.
    if char_ && (short || longs > 0 || int) || (short && longs > 0) || longs > 2 {
        return None;
    }
    let bits = match (char_, short, longs) {
        (true, _, _) => 8,
        (_, true, _) => 16,
        (_, _, 0) => 32,
        (_, _, 1) => ptr_bits,
        (_, _, _) => 64,
    };
    Some((bits, signed.unwrap_or(Signedness::Signed)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The prelude typedefs carry their mark; a source typedef of the same spelling carries none.
    #[test]
    fn a_prelude_typedef_is_its_mark_never_its_spelling() {
        use crate::{is_width_only, unproven_parameter};
        let unproven = unproven_parameter(64);
        assert_eq!(unproven.prelude(), Some(PreludeTypedef::UnprovenParameter));
        let unread = crate::unread_slot(r2source::convention::SlotClass::Integer, 64);
        assert_eq!(
            unread.as_ref().and_then(CTypeLike::prelude),
            Some(PreludeTypedef::UnreadSlot)
        );
        assert!(!is_width_only(unread.as_ref().expect("a hole")));
        let spelled = CTypeLike::named("r2sleigh_unproven_u64", CTypeLike::machine_bits(64));
        assert_eq!(spelled.prelude(), None);
        assert!(!is_width_only(&spelled));
        assert_eq!(CTypeLike::machine_bits(64).prelude(), None);
        let resolved = crate::signature_infer::resolve_builtin_typedefs(unproven.clone(), 64);
        assert_eq!(resolved, unproven, "folding typedefs keeps the mark");
    }

    /// `typedef int callback(int);` and a `callback *`: one pointer, to the code.
    #[test]
    fn a_pointer_to_a_named_function_type_is_one_pointer() {
        use r2source::{
            SourceCodeSignature, SourceType, SourceTypeAlias, SourceTypeGraph,
            SourceTypeGraphParts, SourceTypeKind,
        };
        let parts = SourceTypeGraphParts {
            types: vec![
                SourceType::new(0, SourceTypeKind::SignedInteger, 32, 32),
                SourceType::new(1, SourceTypeKind::Code { signature_id: 0 }, 0, 0),
                SourceType::new(
                    2,
                    SourceTypeKind::Pointer {
                        target_type_id: 1,
                        const_target: false,
                    },
                    64,
                    64,
                ),
            ],
            signatures: vec![SourceCodeSignature::new(0, 0, [0], false, true)],
            aliases: vec![SourceTypeAlias::new("callback".to_owned(), 1)],
            ..SourceTypeGraphParts::default()
        };
        let graph = SourceTypeGraph::from_parts(parts).expect("the graph states");
        assert_eq!(
            source_type_like(&graph, 2),
            Some(CTypeLike::Function {
                ret: Box::new(CTypeLike::i32()),
                params: Box::new([CTypeLike::i32()]),
            })
        );
    }

    /// A loss anywhere the spelling reaches leaves the width alone; one behind a record's name is the
    /// member's own (D890).
    #[test]
    fn a_lost_part_of_a_type_leaves_its_width() {
        use r2source::SourceTypeLoss::{FloatFormat, Volatile};
        use r2source::{
            SourceAggregateLayout, SourceAggregateMember, SourceType, SourceTypeGraph,
            SourceTypeGraphParts, SourceTypeKind,
        };
        let pointer = |target_type_id| SourceTypeKind::Pointer {
            target_type_id,
            const_target: false,
        };
        let array = SourceTypeKind::Array {
            element_type_id: 6,
            count: Some(2),
        };
        let parts = SourceTypeGraphParts {
            types: vec![
                SourceType::new(0, SourceTypeKind::Bool, 8, 8),
                SourceType::new(1, pointer(0), 64, 64).without(Some(Volatile)),
                SourceType::new(2, pointer(1), 64, 64),
                SourceType::new(3, SourceTypeKind::Float, 128, 128).without(Some(FloatFormat)),
                SourceType::new(4, SourceTypeKind::Struct { aggregate_id: 0 }, 64, 64),
                SourceType::new(5, pointer(4), 64, 64),
                SourceType::new(6, SourceTypeKind::Float, 64, 64).without(Some(Volatile)),
                SourceType::new(7, array, 128, 64),
            ],
            aggregates: vec![SourceAggregateLayout::new(
                0,
                4,
                64,
                64,
                AggregateName::tag("held"),
                [SourceAggregateMember::new(0, 1, 0, 64, "status")],
            )],
            ..SourceTypeGraphParts::default()
        };
        let graph = SourceTypeGraph::from_parts(parts).expect("the graph states");
        let record = CTypeLike::Struct(AggregateName::tag("held"));
        let unproven = crate::unproven_parameter;
        let doubles = CTypeLike::Array(Box::new(unproven(64)), Some(2));
        for (id, loss, ty) in [
            (0, None, CTypeLike::Bool),
            (1, Some(Volatile), crate::unproven_pointer()),
            (2, Some(Volatile), crate::unproven_pointer()),
            (3, Some(FloatFormat), unproven(128)),
            (5, None, CTypeLike::ptr(record)),
            (6, Some(Volatile), unproven(64)),
            (7, Some(Volatile), doubles),
        ] {
            assert_eq!(declared_type_loss(&graph, id), loss, "node {id}");
            let by = crate::Declaration::of_test(r2source::Basis::Declared);
            let whole = by.of_node(&graph, id).is_some();
            assert_eq!(whole, loss.is_none(), "node {id}");
            assert_eq!(source_type_like(&graph, id), Some(ty), "node {id}");
        }
    }

    /// `volatile int` returned by `f(int, _Atomic int)`: a declaration's losses are listed by subject,
    /// and an interface no declaration types has none (D890).
    #[test]
    fn an_interface_lists_what_its_declaration_loses() {
        use r2source::SourceTypeLoss::{Atomic, Volatile};
        use r2source::*;
        let slot = |offset| CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size: 4,
        };
        let types = [(0, Some(Volatile)), (1, None), (2, Some(Atomic))].map(|(id, loss)| {
            SourceType::new(id, SourceTypeKind::SignedInteger, 32, 32).without(loss)
        });
        let whole = SourceCarrierProjection::new(SourceCarrierKind::Full, 0, 32);
        let value = |id| Some(SourceLogicalValue::new(id, whole));
        let interface = SourceFunctionInterface::new_exact_with_logical_types(
            b"losses".to_vec(),
            ConventionId::SysVAmd64,
            [
                SourceAbiParameterSpec::new(0, slot(8), SourceSlot::integer(0)),
                SourceAbiParameterSpec::new(1, slot(16), SourceSlot::integer(1)),
            ],
            SourceFunctionReturn::Register { storage: slot(0) },
            [],
            [value(1), value(2)],
            value(0),
            SourceTypeGraph::new(types, []).ok(),
        )
        .expect("the interface states");
        assert_eq!(UnheldTypes::of(&interface), UnheldTypes::default());
        let declared = interface.with_types(Confidence::of(Basis::Declared));
        let expected = UnheldTypes {
            result: Some(Volatile),
            parameters: vec![(1, Atomic)],
        };
        assert_eq!(UnheldTypes::of(&declared), expected);
    }

    /// Each level of a declarator, in C's order (C17 6.7.6).
    #[test]
    fn a_pointer_to_a_code_pointer_is_declared_inside_it() {
        let code = CTypeLike::Function {
            ret: Box::new(CTypeLike::Void),
            params: Box::new([CTypeLike::i32()]),
        };
        let constant = |ty| CTypeLike::Const(Box::new(ty));
        let row = CTypeLike::Array(Box::new(CTypeLike::i32()), Some(4));
        for (ty, declared, spelled) in [
            (
                CTypeLike::ptr(code.clone()),
                "void (**p)(int32_t)",
                "void(**)(int32_t)",
            ),
            (
                CTypeLike::ptr(constant(code.clone())),
                "void (*const *p)(int32_t)",
                "void(*const *)(int32_t)",
            ),
            (
                constant(code),
                "void (*const p)(int32_t)",
                "void(*const)(int32_t)",
            ),
            (
                CTypeLike::ptr(CTypeLike::ptr(row)),
                "int32_t (**p)[4]",
                "int32_t(**)[4]",
            ),
            (
                CTypeLike::ptr(constant(CTypeLike::ptr(CTypeLike::Bool))),
                "_Bool* const* p",
                "_Bool* const*",
            ),
        ] {
            assert_eq!(c_object_declaration(&ty, "p"), declared);
            assert_eq!(render_c_type_like(&ty), spelled);
        }
    }

    /// Each spelling is hand-written; an array's const is its element's (C17 6.7.3p9).
    #[test]
    fn a_declarator_nests_as_c_reads_it() {
        let (constant, to) = (|ty| CTypeLike::Const(Box::new(ty)), CTypeLike::ptr);
        let array = |ty, extent| CTypeLike::Array(Box::new(ty), extent);
        let code = |ret, params: &[CTypeLike]| CTypeLike::Function {
            ret: Box::new(ret),
            params: params.into(),
        };
        let int = CTypeLike::i32;
        let row = || array(int(), Some(4));
        for (ty, declared, spelled) in [
            (constant(row()), "const int32_t p[4]", "const int32_t[4]"),
            (
                constant(constant(int())),
                "const int32_t p",
                "const int32_t",
            ),
            (
                to(constant(row())),
                "const int32_t (*p)[4]",
                "const int32_t(*)[4]",
            ),
            (
                constant(to(constant(array(row(), Some(2))))),
                "const int32_t (*const p)[2][4]",
                "const int32_t(*const)[2][4]",
            ),
            (
                constant(array(to(int()), Some(2))),
                "int32_t* const p[2]",
                "int32_t* const[2]",
            ),
            (array(row(), None), "int32_t p[][4]", "int32_t[][4]"),
            (
                array(code(int(), &[]), Some(3)),
                "int32_t (*p[3])(void)",
                "int32_t(*[3])(void)",
            ),
            (
                code(to(constant(row())), &[to(row())]),
                "const int32_t (*(*p)(int32_t(*)[4]))[4]",
                "const int32_t(*(*)(int32_t(*)[4]))[4]",
            ),
            (
                code(code(CTypeLike::Void, &[int()]), &[]),
                "void (*(*p)(void))(int32_t)",
                "void(*(*)(void))(int32_t)",
            ),
            (
                CTypeLike::UnprototypedFunction(Box::new(to(CTypeLike::Bool))),
                "_Bool* (*p)()",
                "_Bool*(*)()",
            ),
        ] {
            assert_eq!(c_object_declaration(&ty, "p"), declared);
            assert_eq!(render_c_type_like(&ty), spelled);
        }
    }

    /// `ty` named by a chain of typedefs, one level each, or nothing where C has no such type.
    fn typedef_chain(ty: &CTypeLike, lines: &mut Vec<String>, tag: usize) -> Option<String> {
        fn extent(ty: &CTypeLike) -> Option<Option<usize>> {
            match ty.unqualified() {
                CTypeLike::Array(_, extent) => Some(*extent),
                _ => None,
            }
        }
        let is_void = |ty: &CTypeLike| matches!(ty.unqualified(), CTypeLike::Void);
        let mut named = |ty: &CTypeLike| typedef_chain(ty, lines, tag);
        let declared = match ty {
            CTypeLike::Const(inner) => format!("const {} @", named(inner)?),
            CTypeLike::Pointer(inner) => format!("{} *@", named(inner)?),
            CTypeLike::Array(inner, _) if is_void(inner) || extent(inner) == Some(None) => {
                return None;
            }
            CTypeLike::Array(inner, Some(extent)) => format!("{} @[{extent}]", named(inner)?),
            CTypeLike::Array(inner, None) => format!("{} @[]", named(inner)?),
            CTypeLike::Function { ret, params } => {
                if extent(ret).is_some() || params.iter().any(is_void) {
                    return None;
                }
                let ret = named(ret)?;
                let params = params.iter().map(named).collect::<Option<Vec<_>>>()?;
                let params = match params.is_empty() {
                    true => "void".to_owned(),
                    false => params.join(", "),
                };
                format!("{ret} (*@)({params})")
            }
            CTypeLike::UnprototypedFunction(ret) if extent(ret).is_some() => return None,
            CTypeLike::UnprototypedFunction(ret) => format!("{} (*@)()", named(ret)?),
            leaf => format!("{leaf} @"),
        };
        let name = format!("t{tag}_{}", lines.len());
        lines.push(format!("typedef {};", declared.replace('@', &name)));
        Some(name)
    }

    /// Object `p{index}` declared by its typedef chain, then by the speller twice; none for `void`.
    fn redeclared(ty: &CTypeLike, index: usize) -> Option<String> {
        if matches!(ty.unqualified(), CTypeLike::Void) {
            return None;
        }
        let mut lines = Vec::new();
        let chain = typedef_chain(ty, &mut lines, index)?;
        let name = format!("p{index}");
        let declared = c_object_declaration(ty, &name);
        let spelled = render_c_type_like(ty);
        lines.push(format!(
            "extern {chain} {name}; extern {declared}; extern __typeof__({spelled}) {name};\n"
        ));
        Some(lines.join(" "))
    }

    /// Every shape three levels deep, redeclared beside its typedef chain: C refuses the second
    /// declaration of an object at another type.
    #[test]
    fn every_nested_spelling_is_the_type_c_builds_level_by_level() {
        let Some(cc) = ["cc", "gcc", "clang"].into_iter().find(|cc| {
            let ran = std::process::Command::new(cc).arg("--version").output();
            ran.is_ok_and(|out| out.status.success())
        }) else {
            eprintln!("note: no C compiler here; the nested spellings are not compared");
            return;
        };
        let mut level = vec![
            CTypeLike::i32(),
            CTypeLike::Void,
            CTypeLike::Struct(AggregateName::tag("s")),
        ];
        let mut unit = "#include <stdint.h>\nstruct s { int a; };\n".to_owned();
        let mut compared = 0;
        for _ in 0..=3 {
            for ty in &level {
                let text = redeclared(ty, compared);
                compared += usize::from(text.is_some());
                unit += &text.unwrap_or_default();
            }
            level = (level.iter())
                .flat_map(|ty| {
                    let inner = || Box::new(ty.clone());
                    [
                        CTypeLike::Const(inner()),
                        CTypeLike::Pointer(inner()),
                        CTypeLike::Array(inner(), Some(4)),
                        CTypeLike::Array(inner(), None),
                        CTypeLike::UnprototypedFunction(inner()),
                        CTypeLike::Function {
                            ret: inner(),
                            params: Box::new([]),
                        },
                        CTypeLike::Function {
                            ret: Box::new(CTypeLike::Void),
                            params: Box::new([ty.clone(), CTypeLike::i32()]),
                        },
                    ]
                })
                .collect();
        }
        assert!(compared > 700, "{compared} shapes compared");
        let dir = std::env::temp_dir().join(format!("r2types-spellings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a directory for the unit");
        let source = dir.join("spellings.c");
        std::fs::write(&source, unit).expect("the unit is written");
        let ran = std::process::Command::new(cc)
            .args(["-std=gnu11", "-w", "-fsyntax-only"])
            .arg(&source)
            .output()
            .expect("the compiler runs");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            ran.status.success(),
            "{}",
            String::from_utf8_lossy(&ran.stderr)
        );
    }

    /// `p[i]` needs a complete element: through `void *` it is not C, and a
    /// recovered pointer whose accesses read several widths is `void *`.
    #[test]
    fn only_a_pointer_to_a_complete_object_is_subscripted() {
        let byte = CTypeLike::Int {
            bits: 8,
            signedness: Signedness::Unsigned,
        };
        assert!(CTypeLike::Pointer(Box::new(byte)).may_be_subscripted());
        assert!(!CTypeLike::Pointer(Box::new(CTypeLike::Void)).may_be_subscripted());
        assert!(CTypeLike::Unknown.may_be_subscripted());
        assert!(!CTypeLike::Void.may_be_subscripted());
    }
    /// C says the order of type specifiers is immaterial, and the debug
    /// information takes it at its word: GCC writes `long unsigned int`.
    #[test]
    fn integer_specifiers_are_read_in_any_order() {
        let unsigned_long = CTypeLike::Int {
            bits: 64,
            signedness: Signedness::Unsigned,
        };
        for spelling in ["unsigned long", "long unsigned", "long unsigned int"] {
            assert_eq!(
                parse_c_type_like(spelling, 64),
                Some(unsigned_long.clone()),
                "{spelling}"
            );
        }
        assert_eq!(
            parse_c_type_like("short unsigned int", 64),
            Some(CTypeLike::Int {
                bits: 16,
                signedness: Signedness::Unsigned
            })
        );
        assert_eq!(
            parse_c_type_like("long long unsigned int", 64),
            Some(CTypeLike::Int {
                bits: 64,
                signedness: Signedness::Unsigned
            })
        );
    }

    /// A run of specifiers that names no type states no width.
    #[test]
    fn specifiers_that_do_not_combine_name_nothing() {
        for spelling in ["short long", "long char", "short char int"] {
            assert_eq!(parse_c_type_like(spelling, 64), None, "{spelling}");
        }
    }

    /// radare2's own spellings, which arrive dotted and unspaced.
    ///
    /// These are what `canonical type spelling` was rewriting by
    /// hand, searching a rendered string for the first `*` and inserting a
    /// space in front of it. Parsing reaches the same type from every spelling,
    /// so the normalisation belongs at the point the spelling arrives rather
    /// than at each point one is consumed.
    #[test]
    fn radare_dotted_spellings_reach_the_same_type() {
        let foo = CTypeLike::Pointer(Box::new(CTypeLike::Struct(AggregateName::tag("Foo"))));
        for spelling in ["struct.Foo*", "struct.Foo *", "struct Foo*", "struct Foo *"] {
            assert_eq!(
                parse_c_type_like(spelling, 64),
                Some(foo.clone()),
                "{spelling}"
            );
        }
        assert_eq!(
            parse_c_type_like("union.Bar*", 64),
            Some(CTypeLike::Pointer(Box::new(CTypeLike::Union(
                AggregateName::tag("Bar")
            ))))
        );
        assert_eq!(
            parse_c_type_like("type.Foo", 64),
            Some(CTypeLike::typedef("Foo"))
        );
    }

    #[test]
    fn unplaceable_spellings_are_refused_instead_of_becoming_types() {
        for spelling in [
            "",
            "not a type",
            "type.Namespace.member",
            "not a type *",
            "uint8_t[not-a-length]",
            "struct Name trailing",
        ] {
            assert_eq!(parse_c_type_like(spelling, 64), None, "{spelling}");
        }
    }

    #[test]
    fn qualified_pointer_spellings_reach_the_same_type() {
        let signed_char_ptr =
            CTypeLike::Pointer(Box::new(CTypeLike::Const(Box::new(CTypeLike::Int {
                bits: 8,
                signedness: Signedness::Signed,
            }))));
        let void_ptr = CTypeLike::Pointer(Box::new(CTypeLike::Const(Box::new(CTypeLike::Void))));

        for spelling in ["char const *", "char const*", "const char *"] {
            assert_eq!(
                parse_c_type_like(spelling, 64),
                Some(signed_char_ptr.clone()),
                "{spelling}"
            );
        }
        assert_eq!(parse_c_type_like("void __const*", 64), Some(void_ptr));
    }

    #[test]
    fn external_typedef_pointer_is_structurally_placeable() {
        assert_eq!(
            parse_c_type_like("FILE *", 64),
            Some(CTypeLike::Pointer(Box::new(CTypeLike::typedef("FILE"))))
        );
    }

    #[test]
    fn c_bool_spellings_reach_the_same_type() {
        assert_eq!(parse_c_type_like("_Bool", 64), Some(CTypeLike::Bool));
        assert_eq!(
            parse_c_type_like("_Bool *", 64),
            Some(CTypeLike::Pointer(Box::new(CTypeLike::Bool)))
        );
    }

    /// Every type the renderer can emit, rendered and parsed back.
    ///
    /// This is the property the seam depends on: a type that survives a trip
    /// through its own spelling is one that can safely be stored as a spelling
    /// at a boundary that needs one. Any case that fails is a place where a
    /// string is lossy and the type must be carried instead.
    #[test]
    fn every_rendered_type_parses_back_to_itself() {
        let mut cases = vec![
            CTypeLike::Void,
            CTypeLike::Bool,
            CTypeLike::Float(32),
            CTypeLike::Float(64),
            CTypeLike::Struct(AggregateName::tag("Demo")),
            CTypeLike::Union(AggregateName::tag("Demo")),
            CTypeLike::Enum("Demo".to_string()),
            CTypeLike::typedef("demo_t"),
            CTypeLike::Unknown,
            CTypeLike::Function {
                ret: Box::new(CTypeLike::Unknown),
                params: Box::new([]),
            },
        ];
        for bits in [8u32, 16, 32, 64, 128] {
            for signedness in [Signedness::Signed, Signedness::Unsigned] {
                cases.push(CTypeLike::Int { bits, signedness });
            }
        }
        let scalars = cases.clone();
        for scalar in scalars {
            cases.push(CTypeLike::Pointer(Box::new(scalar.clone())));
            cases.push(CTypeLike::Array(Box::new(scalar), Some(4)));
        }

        let mut lossy = Vec::new();
        for case in &cases {
            let rendered = render_c_type_like(case);
            let parsed = parse_c_type_like(&rendered, 64);
            if parsed.as_ref() != Some(case) {
                lossy.push(format!("{case:?} rendered {rendered:?} parsed {parsed:?}"));
            }
        }
        assert!(
            lossy.is_empty(),
            "types lost through their spelling:\n{}",
            lossy.join("\n")
        );
    }

    /// The spellings that arrive from radare2 and DWARF rather than from us.
    #[test]
    fn external_spellings_parse_to_the_same_types_our_own_do() {
        let ptr_bits = 64;
        for (spelling, expected) in [
            (
                "unsigned int",
                CTypeLike::Int {
                    bits: 32,
                    signedness: Signedness::Unsigned,
                },
            ),
            (
                "int",
                CTypeLike::Int {
                    bits: 32,
                    signedness: Signedness::Signed,
                },
            ),
            (
                "unsigned char",
                CTypeLike::Int {
                    bits: 8,
                    signedness: Signedness::Unsigned,
                },
            ),
            (
                "long",
                CTypeLike::Int {
                    bits: 64,
                    signedness: Signedness::Signed,
                },
            ),
            (
                "size_t",
                CTypeLike::Int {
                    bits: 64,
                    signedness: Signedness::Unsigned,
                },
            ),
            (
                "char *",
                CTypeLike::Pointer(Box::new(CTypeLike::Int {
                    bits: 8,
                    signedness: Signedness::Signed,
                })),
            ),
            (
                "const char *",
                CTypeLike::Pointer(Box::new(CTypeLike::Const(Box::new(CTypeLike::Int {
                    bits: 8,
                    signedness: Signedness::Signed,
                })))),
            ),
            (
                "struct Demo *",
                CTypeLike::Pointer(Box::new(CTypeLike::Struct(AggregateName::tag("Demo")))),
            ),
            (
                "__uint128_t",
                CTypeLike::Int {
                    bits: 128,
                    signedness: Signedness::Unsigned,
                },
            ),
            (
                "uint64_t",
                CTypeLike::Int {
                    bits: 64,
                    signedness: Signedness::Unsigned,
                },
            ),
        ] {
            assert_eq!(
                parse_c_type_like(spelling, ptr_bits),
                Some(expected),
                "{spelling}"
            );
        }
    }

    /// C has no integer of an unstated sign, so it spells as the unproven carrier, never signed.
    #[test]
    fn an_unstated_sign_spells_no_sign() {
        let unknown = CTypeLike::Int {
            bits: 32,
            signedness: Signedness::Unknown,
        };
        assert_eq!(render_c_type_like(&unknown), "r2sleigh_unproven_u32");
        assert_eq!(
            parse_c_type_like("int32_t", 64),
            Some(CTypeLike::Int {
                bits: 32,
                signedness: Signedness::Signed,
            })
        );
    }

    /// `long` is target-width, so the caller supplies the width.
    #[test]
    fn target_width_spellings_follow_the_pointer_width_given() {
        assert_eq!(
            parse_c_type_like("long", 32),
            Some(CTypeLike::Int {
                bits: 32,
                signedness: Signedness::Signed
            })
        );
        assert_eq!(
            parse_c_type_like("long", 64),
            Some(CTypeLike::Int {
                bits: 64,
                signedness: Signedness::Signed
            })
        );
    }

    #[test]
    fn render_c_type_like_preserves_unknown_without_materializing() {
        assert_eq!(render_c_type_like(&CTypeLike::Unknown), "/* unknown */");
        assert_eq!(
            render_c_type_like(&CTypeLike::Pointer(Box::new(CTypeLike::Unknown))),
            "/* unknown */*"
        );
    }

    #[test]
    fn render_c_type_like_formats_named_and_integer_types() {
        assert_eq!(
            render_c_type_like(&CTypeLike::Int {
                bits: 32,
                signedness: Signedness::Signed
            }),
            "int32_t"
        );
        assert_eq!(
            render_c_type_like(&CTypeLike::Struct(AggregateName::tag("Demo"))),
            "struct Demo"
        );
    }
}
