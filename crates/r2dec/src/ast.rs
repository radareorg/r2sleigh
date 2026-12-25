//! C Abstract Syntax Tree representation.
//!
//! This module defines the AST types used to represent decompiled C code.

use serde::{Deserialize, Serialize};

/// The C type model.
///
/// This was a second type enum with its own renderer, and the two had already
/// disagreed once -- about how to spell a 128-bit integer -- with nothing to
/// catch it. It is now the shared model, so there is one set of variants and
/// one spelling for each of them.
pub use r2types::CTypeLike as CType;
/// Why a cast is in the rendered tree.
///
/// The distinction cannot be recovered from the types: a pointer converted to
/// a `uint64_t` and a `uint32_t` widened to a `uint64_t` are the same cast to
/// look at, and only the site that emitted one knows which it made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CastRole {
    /// A conversion the program performs.
    Conversion,
    /// The address-width step C requires between a pointer and an integer
    /// that is not the pointer's own width.
    PointerWidthStep,
}

/// The width of an integer cast target, or `None` for anything else; `_Bool` converts by `!= 0`, not modulo (C11 6.3.1.2).
fn integer_cast_width(ty: &CType) -> Option<u32> {
    match ty {
        CType::Int { bits, .. } => Some(*bits),
        _ => None,
    }
}

fn is_signed_integer(ty: &CType) -> bool {
    matches!(
        ty,
        CType::Int {
            signedness: r2types::Signedness::Signed,
            ..
        }
    )
}

/// A C expression.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CExpr {
    /// Internal marker attached to one exact rendered expression occurrence.
    ///
    /// This is transparent to C rendering and must be stripped before a
    /// `CFunction` leaves the decompiler. Every observation the occurrence
    /// carries is in `ids`, and `expr` is never itself `Observed`: build it
    /// with [`CExpr::observe_one`] or [`CExpr::observe_all`], which fuse.
    #[doc(hidden)]
    #[serde(skip)]
    Observed {
        ids: ObservationSet,
        expr: Box<CExpr>,
    },
    /// Integer literal.
    IntLit(i64),
    /// Unsigned integer literal.
    UIntLit(u64),
    /// Float literal.
    /// A floating literal and the width it is spelled at, 32 or 64.
    FloatLit(f64, u32),
    /// String literal.
    StringLit(String),
    /// Character literal.
    CharLit(char),
    /// Reference to a name this function declares.
    Var(crate::symbol::SymbolId),
    /// A name for something the function does not own, and what kind of thing it is.
    ///
    /// `Var` is for values this function has. An intrinsic the target defines, or
    /// a marker the lowering emits where it has nothing to say, is neither a value
    /// nor something a declaration could give it, and spelling it as a variable is
    /// what let a machine name look exactly like a local.
    External {
        name: String,
        kind: crate::symbol::ExternalKind,
    },
    /// A program-scope data object. Its address is the identity; `name` is
    /// presentation only.
    DataObject { address: u64, name: String },
    /// Unary operation.
    Unary { op: UnaryOp, operand: Box<CExpr> },
    /// Binary operation.
    Binary {
        op: BinaryOp,
        left: Box<CExpr>,
        right: Box<CExpr>,
    },
    /// Ternary conditional: cond ? then : else.
    Ternary {
        cond: Box<CExpr>,
        then_expr: Box<CExpr>,
        else_expr: Box<CExpr>,
    },
    /// Type cast: (type)expr.
    Cast {
        ty: CType,
        expr: Box<CExpr>,
        role: CastRole,
    },
    /// Function call.
    /// A call, and the site that makes it when one is known.
    ///
    /// Two layers build an expression for one call and nothing downstream could
    /// tell they were the same call, because the only handle either offered was
    /// the shape of the expression and the shapes differ. The site is an
    /// identity that does not change when the rendering does.
    Call {
        func: Box<CExpr>,
        args: Vec<CExpr>,
        /// The call instruction, in the source graph.
        site: Option<r2ssa::InstId>,
    },
    /// Array/pointer subscript: `arr[index]`.
    Subscript { base: Box<CExpr>, index: Box<CExpr> },
    /// Member access: obj.member.
    Member { base: Box<CExpr>, member: String },
    /// Pointer member access: ptr->member.
    PtrMember { base: Box<CExpr>, member: String },
    /// Sizeof expression.
    Sizeof(Box<CExpr>),
    /// Sizeof type.
    SizeofType(CType),
    /// Address-of: &expr.
    AddrOf(Box<CExpr>),
    /// Dereference: *expr.
    Deref(Box<CExpr>),
    /// Comma expression: (a, b, c).
    Comma(Vec<CExpr>),
    /// Parenthesized expression.
    Paren(Box<CExpr>),
    /// An expression and what is proven of it that its type does not say, printed as a comment.
    Noted { expr: Box<CExpr>, note: String },
}

/// Unary operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnaryOp {
    /// Logical NOT: !x
    Not,
    /// Bitwise NOT: ~x
    BitNot,
    /// Negation: -x
    Neg,
    /// Pre-increment: ++x
    PreInc,
    /// Pre-decrement: --x
    PreDec,
    /// Post-increment: x++
    PostInc,
    /// Post-decrement: x--
    PostDec,
}

/// Binary operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinaryOp {
    // Arithmetic
    Add,
    Sub,
    Mul,
    Div,
    Mod,

    // Bitwise
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,

    // Comparison
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    /// Ordered float comparisons: false when either operand is a NaN, so their negation is no
    /// opposite comparison (`!(a < b)` is not `a >= b`). They print as `<`, `<=`, `>`, `>=`.
    FLt,
    FLe,
    FGt,
    FGe,

    // Logical
    And,
    Or,

    // Assignment
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
    ModAssign,
    BitAndAssign,
    BitOrAssign,
    BitXorAssign,
    ShlAssign,
    ShrAssign,
}

impl CExpr {
    /// Attach observations, given outermost first, to this exact occurrence.
    ///
    /// They go outside any the occurrence already carries, and into the same
    /// node: an occurrence has one observation set however many cells it
    /// answers for. No ids leaves the expression as it is.
    pub(crate) fn observe_all(
        outer_to_inner: impl IntoIterator<Item = RenderObservationId>,
        expr: CExpr,
    ) -> Self {
        match ObservationSet::new(outer_to_inner.into_iter().collect()) {
            Some(outer) => Self::observe_set(outer, expr),
            None => expr,
        }
    }

    /// Attach a whole set outside any the occurrence already carries.
    fn observe_set(outer: ObservationSet, expr: CExpr) -> Self {
        match expr {
            Self::Observed { ids: inner, expr } => Self::Observed {
                ids: outer.join(inner),
                expr,
            },
            expr => Self::Observed {
                ids: outer,
                expr: Box::new(expr),
            },
        }
    }

    /// The observations this occurrence carries, outermost first.
    ///
    /// Every id on the sets stacked over [`Self::unobserved`], so the two are
    /// one decomposition: a walk or a rebuild that takes the semantic
    /// expression from one and the ids from the other neither misses nor
    /// drops an id. On a canonical tree that is the one set, borrowed. See
    /// [`Self::unobserved`] for a tree some pass left nested.
    pub(crate) fn observation_ids(&self) -> std::borrow::Cow<'_, [RenderObservationId]> {
        stacked_observation_ids(self, |expr| match expr {
            Self::Observed { ids, expr } => Some((ids, expr.as_ref())),
            _ => None,
        })
    }

    /// Borrow the semantic expression beneath this occurrence's observations.
    ///
    /// One step: an occurrence carries all of its observations on one node.
    /// A tree some pass left nested is still seen through, and
    /// [`Self::observation_ids`] joins every set this steps over, so no pair
    /// of the two loses an id on it. A rebuild from such a pair puts the ids
    /// back as one set, canonical again. A read-only walk leaves the nesting
    /// standing, and the seal refuses it as `NestedObservation`.
    pub(crate) fn unobserved(&self) -> &Self {
        let mut expr = self;
        while let Self::Observed { expr: inner, .. } = expr {
            expr = inner;
        }
        expr
    }

    /// Clone semantic expression structure without copying occurrence-owned
    /// observation IDs into a second location.
    pub(crate) fn clone_without_render_observations(&self) -> Self {
        fn strip(expr: CExpr) -> CExpr {
            match expr {
                CExpr::Observed { expr, .. } => strip(*expr),
                other => other.map_children(&mut strip),
            }
        }

        strip(self.clone())
    }

    /// Create an integer literal.
    pub fn int(value: i64) -> Self {
        Self::IntLit(value)
    }

    /// Create an unsigned integer literal.
    pub fn uint(value: u64) -> Self {
        Self::UIntLit(value)
    }

    /// Create a variable reference to an already declared name.
    pub fn var(name: crate::symbol::SymbolId) -> Self {
        Self::Var(name)
    }

    /// Create a binary operation.
    pub fn binary(op: BinaryOp, left: CExpr, right: CExpr) -> Self {
        Self::Binary {
            op,
            left: Box::new(left),
            right: Box::new(right),
        }
    }

    /// Create a unary operation.
    pub fn unary(op: UnaryOp, operand: CExpr) -> Self {
        Self::Unary {
            op,
            operand: Box::new(operand),
        }
    }

    /// Create a function call.
    pub fn call(func: CExpr, args: Vec<CExpr>) -> Self {
        Self::Call {
            func: Box::new(func),
            args,
            site: None,
        }
    }

    /// A call that knows which site makes it.
    pub fn call_at(site: r2ssa::InstId, func: CExpr, args: Vec<CExpr>) -> Self {
        Self::Call {
            func: Box::new(func),
            args,
            site: Some(site),
        }
    }

    /// Create a cast expression.
    /// Create a cast, which never nests directly inside itself.
    ///
    /// Converting to a type a value has already been converted to converts
    /// nothing: `(uint32_t)(uint32_t)x` and `(uint32_t)x` are the same value,
    /// the same type and the same bits, for every type C can spell. Casting
    /// is idempotent, so the constructor states it once.
    ///
    /// This is where the rule belongs rather than at each caller. A cast is
    /// applied at a type boundary, and a projection, an operand rule and an
    /// assignment policy each state their own boundary without being able to
    /// see what the others already said; twenty-six sites in operation
    /// lowering alone call this, and asking each of them to check first is
    /// twenty-six chances to forget. The nesting the renderer does need --
    /// a narrowing inside a widening, or the pointer-width step before a
    /// pointer becomes a smaller integer -- is between two *different* types
    /// and is untouched.
    /// Create a conversion the program performs.
    ///
    /// Adjacent conversions that say one thing twice are said once; see
    /// [`CExpr::cast_with_role`] for the rules and their side conditions.
    pub fn cast(ty: CType, expr: CExpr) -> Self {
        Self::cast_with_role(ty, expr, CastRole::Conversion)
    }

    /// Create the address-width step C requires beside a pointer conversion.
    ///
    /// Only a site that is converting a pointer to or from its own
    /// address-width integer calls this, and it knows that at the moment it
    /// emits. Nothing downstream can tell such a step from an ordinary
    /// widening by looking at the types, which is exactly why it is recorded
    /// here rather than re-derived later by inspecting the expression.
    pub fn pointer_width_cast(ty: CType, expr: CExpr) -> Self {
        Self::cast_with_role(ty, expr, CastRole::PointerWidthStep)
    }

    /// The collapse rules for adjacent casts.
    ///
    /// Each rule is an equality between two spellings of one conversion, and
    /// each is stated over the cast types alone, never over the operand's
    /// text. `w(T)` is T's width in bits.
    ///
    /// - **Same type.** `(T)(T)e` is `(T)e`. Converting to a type a value has
    ///   already been converted to converts nothing.
    /// - **A narrowing absorbs the conversion beneath it.** `(A)(B)e` is
    ///   `(A)e` when both are integers and `w(A) <= w(B)`: `(B)e` has the low
    ///   `w(B)` bits of `e`, and the low `w(A) <= w(B)` of those are the low
    ///   `w(A)` bits of `e`. B's signedness cannot matter because only the bit
    ///   pattern survives the second truncation.
    /// - **Transitive widening.** `(A)(B)(C)e` is `(A)(C)e` when
    ///   `w(C) <= w(B) <= w(A)` and C's signedness implies B's: widening a
    ///   value twice widens it once. The signedness condition is load-bearing.
    ///   `(uint64_t)(uint32_t)(int8_t)e` is **not** `(uint64_t)(int8_t)e`,
    ///   because the first stops sign-extending at thirty-two bits.
    /// - **Pointer round trip.** `(P)(I)(P)e` is `(P)e` when `I` is a recorded
    ///   address-width step: a pointer converted to its own address integer
    ///   and back is the pointer.
    ///
    /// The middle two never look through a recorded address-width step.
    /// `(uint32_t)(uint64_t)p` is a pointer narrowed to a smaller integer
    /// through its own width, and dropping the step leaves
    /// `-Wpointer-to-int-cast`, which is a hard error under the corpus flags.
    /// That is the whole reason the step is recorded.
    pub fn cast_with_role(ty: CType, expr: CExpr, role: CastRole) -> Self {
        // Through the render markers, which are metadata: the cast the
        // renderer already spelled is the one under them. A marker on a cast
        // that goes away moves onto what replaces it, at the same depth, so
        // the occurrence it records is still in the sealed tree. `carried` is
        // every id `bare` sits beneath, however many sets they stand in.
        let (carried, bare) = (expr.observation_ids(), expr.unobserved());
        if let CExpr::Cast {
            ty: inner_ty,
            expr: inner_expr,
            role: inner_role,
        } = bare
        {
            if *inner_ty == ty {
                return expr;
            }
            let surviving =
                |inner: &CExpr| CExpr::observe_all(carried.iter().copied(), inner.clone());
            // Two pointer conversions in a row are one. C11 6.3.2.3p1 and p7
            // make a conversion to `void *` and back the same pointer, and an
            // object pointer converted twice lands where converting once would
            // have: `(char *)(void *)p` is `(char *)p`. Function pointers are
            // left alone -- only object pointers carry that guarantee.
            if matches!(ty, CType::Pointer(_))
                && matches!(inner_ty, CType::Pointer(_))
                && !matches!(&ty, CType::Pointer(inner) if matches!(**inner, CType::Function { .. }))
                && !matches!(inner_ty, CType::Pointer(inner) if matches!(**inner, CType::Function { .. }))
            {
                return Self::cast_with_role(ty, surviving(inner_expr), role);
            }
            // A conversion sitting directly on a pointer is the address-width
            // step whether or not the site that emitted it said so, and
            // dropping it leaves a pointer converted straight to a narrower
            // integer. The recorded role catches the step over a pointer the
            // AST cannot see into, such as a bare name; this catches the step
            // over a pointer the AST can.
            let over_a_pointer = matches!(
                inner_expr.unobserved(),
                CExpr::Cast {
                    ty: CType::Pointer(_),
                    ..
                }
            );
            if *inner_role == CastRole::Conversion
                && !over_a_pointer
                && let (Some(outer_bits), Some(inner_bits)) =
                    (integer_cast_width(&ty), integer_cast_width(inner_ty))
            {
                if outer_bits <= inner_bits {
                    return Self::cast_with_role(ty, surviving(inner_expr), role);
                }
                if let CExpr::Cast {
                    ty: innermost_ty, ..
                } = inner_expr.unobserved()
                    && let Some(innermost_bits) = integer_cast_width(innermost_ty)
                    && innermost_bits <= inner_bits
                    && (!is_signed_integer(innermost_ty) || is_signed_integer(inner_ty))
                {
                    return Self::cast_with_role(ty, surviving(inner_expr), role);
                }
            }
            if matches!(ty, CType::Pointer(_))
                && *inner_role == CastRole::PointerWidthStep
                && let CExpr::Cast {
                    ty: innermost_ty, ..
                } = inner_expr.unobserved()
                && *innermost_ty == ty
            {
                return surviving(inner_expr);
            }
        }
        Self::Cast {
            ty,
            expr: Box::new(expr),
            role,
        }
    }

    /// Create an assignment.
    pub fn assign(target: CExpr, value: CExpr) -> Self {
        Self::binary(BinaryOp::Assign, target, value)
    }

    /// Create a dereference.
    pub fn deref(expr: CExpr) -> Self {
        Self::Deref(Box::new(expr))
    }

    /// Create an address-of.
    pub fn addr_of(expr: CExpr) -> Self {
        Self::AddrOf(Box::new(expr))
    }

    /// Create a subscript.
    pub fn subscript(base: CExpr, index: CExpr) -> Self {
        Self::Subscript {
            base: Box::new(base),
            index: Box::new(index),
        }
    }

    /// Get operator precedence (higher = binds tighter).
    pub fn precedence(&self) -> u8 {
        match self {
            Self::Observed { expr, .. } | Self::Noted { expr, .. } => expr.precedence(),
            Self::Comma(_) => 1,
            Self::Binary {
                op:
                    BinaryOp::Assign
                    | BinaryOp::AddAssign
                    | BinaryOp::SubAssign
                    | BinaryOp::MulAssign
                    | BinaryOp::DivAssign
                    | BinaryOp::ModAssign
                    | BinaryOp::BitAndAssign
                    | BinaryOp::BitOrAssign
                    | BinaryOp::BitXorAssign
                    | BinaryOp::ShlAssign
                    | BinaryOp::ShrAssign,
                ..
            } => 2,
            Self::Ternary { .. } => 3,
            Self::Binary {
                op: BinaryOp::Or, ..
            } => 4,
            Self::Binary {
                op: BinaryOp::And, ..
            } => 5,
            Self::Binary {
                op: BinaryOp::BitOr,
                ..
            } => 6,
            Self::Binary {
                op: BinaryOp::BitXor,
                ..
            } => 7,
            Self::Binary {
                op: BinaryOp::BitAnd,
                ..
            } => 8,
            Self::Binary {
                op: BinaryOp::Eq | BinaryOp::Ne,
                ..
            } => 9,
            Self::Binary {
                op:
                    BinaryOp::Lt
                    | BinaryOp::Le
                    | BinaryOp::Gt
                    | BinaryOp::Ge
                    | BinaryOp::FLt
                    | BinaryOp::FLe
                    | BinaryOp::FGt
                    | BinaryOp::FGe,
                ..
            } => 10,
            Self::Binary {
                op: BinaryOp::Shl | BinaryOp::Shr,
                ..
            } => 11,
            Self::Binary {
                op: BinaryOp::Add | BinaryOp::Sub,
                ..
            } => 12,
            Self::Binary {
                op: BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod,
                ..
            } => 13,
            Self::Unary { .. }
            | Self::Cast { .. }
            | Self::Sizeof(_)
            | Self::SizeofType(_)
            | Self::AddrOf(_)
            | Self::Deref(_) => 14,
            Self::Subscript { .. }
            | Self::Member { .. }
            | Self::PtrMember { .. }
            | Self::Call { .. } => 15,
            _ => 16, // Literals, variables, parenthesized
        }
    }

    /// Apply a transformation to immediate child expressions.
    pub fn map_children(self, f: &mut impl FnMut(CExpr) -> CExpr) -> Self {
        match self {
            // Through the fusing constructor: the rewritten child may carry
            // observations of its own, and they join this occurrence's.
            Self::Observed { ids, expr } => Self::observe_all(ids, f(*expr)),
            Self::Unary { op, operand } => Self::Unary {
                op,
                operand: Box::new(f(*operand)),
            },
            Self::Binary { op, left, right } => Self::Binary {
                op,
                left: Box::new(f(*left)),
                right: Box::new(f(*right)),
            },
            Self::Ternary {
                cond,
                then_expr,
                else_expr,
            } => Self::Ternary {
                cond: Box::new(f(*cond)),
                then_expr: Box::new(f(*then_expr)),
                else_expr: Box::new(f(*else_expr)),
            },
            Self::Cast { ty, expr, role } => Self::Cast {
                ty,
                expr: Box::new(f(*expr)),
                role,
            },
            Self::Call { func, args, site } => Self::Call {
                func: Box::new(f(*func)),
                args: args.into_iter().map(f).collect(),
                site,
            },
            Self::Subscript { base, index } => Self::Subscript {
                base: Box::new(f(*base)),
                index: Box::new(f(*index)),
            },
            Self::Member { base, member } => Self::Member {
                base: Box::new(f(*base)),
                member,
            },
            Self::PtrMember { base, member } => Self::PtrMember {
                base: Box::new(f(*base)),
                member,
            },
            Self::Sizeof(inner) => Self::Sizeof(Box::new(f(*inner))),
            Self::AddrOf(inner) => Self::AddrOf(Box::new(f(*inner))),
            Self::Deref(inner) => Self::Deref(Box::new(f(*inner))),
            Self::Comma(items) => Self::Comma(items.into_iter().map(f).collect()),
            Self::Paren(inner) => Self::Paren(Box::new(f(*inner))),
            Self::Noted { expr, note } => Self::Noted {
                expr: Box::new(f(*expr)),
                note,
            },
            leaf => leaf,
        }
    }

    /// The immediate child expressions, in the order they are written.
    ///
    /// The borrowing twin of [`Self::map_children`], for a walk that has to
    /// carry state down the tree and cannot rebuild it on the way back.
    pub fn children(&self) -> Vec<&CExpr> {
        match self {
            Self::Observed { expr, .. }
            | Self::Unary { operand: expr, .. }
            | Self::Cast { expr, .. }
            | Self::Sizeof(expr)
            | Self::AddrOf(expr)
            | Self::Deref(expr)
            | Self::Paren(expr)
            | Self::Noted { expr, .. }
            | Self::Member { base: expr, .. }
            | Self::PtrMember { base: expr, .. } => vec![expr],
            Self::Binary { left, right, .. }
            | Self::Subscript {
                base: left,
                index: right,
            } => vec![left, right],
            Self::Ternary {
                cond,
                then_expr,
                else_expr,
            } => vec![cond, then_expr, else_expr],
            Self::Call { func, args, .. } => std::iter::once(&**func).chain(args.iter()).collect(),
            Self::Comma(items) => items.iter().collect(),
            _ => Vec::new(),
        }
    }

    /// Visit this expression and all descendants in pre-order.
    pub fn visit(&self, f: &mut impl FnMut(&CExpr)) {
        if let Self::Observed { expr, .. } = self {
            expr.visit(f);
            return;
        }
        f(self);
        match self {
            Self::Unary { operand, .. }
            | Self::Cast { expr: operand, .. }
            | Self::Sizeof(operand)
            | Self::AddrOf(operand)
            | Self::Deref(operand)
            | Self::Paren(operand)
            | Self::Noted { expr: operand, .. } => operand.visit(f),
            Self::Binary { left, right, .. } => {
                left.visit(f);
                right.visit(f);
            }
            Self::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                cond.visit(f);
                then_expr.visit(f);
                else_expr.visit(f);
            }
            Self::Call { func, args, .. } => {
                func.visit(f);
                for arg in args {
                    arg.visit(f);
                }
            }
            Self::Subscript { base, index } => {
                base.visit(f);
                index.visit(f);
            }
            Self::Member { base, .. } | Self::PtrMember { base, .. } => base.visit(f),
            Self::Comma(items) => {
                for item in items {
                    item.visit(f);
                }
            }
            Self::IntLit(_)
            | Self::UIntLit(_)
            | Self::FloatLit(..)
            | Self::StringLit(_)
            | Self::CharLit(_)
            | Self::Var(_)
            | Self::External { .. }
            | Self::DataObject { .. }
            | Self::SizeofType(_) => {}
            Self::Observed { .. } => unreachable!("handled before visiting semantic nodes"),
        }
    }
}

impl CExpr {
    /// Every node, pre-order and through observations, for rewriting in place.
    pub(crate) fn visit_mut(&mut self, f: &mut impl FnMut(&mut CExpr)) {
        if let Self::Observed { expr, .. } = self {
            expr.visit_mut(f);
            return;
        }
        f(self);
        match self {
            Self::Unary { operand, .. }
            | Self::Cast { expr: operand, .. }
            | Self::Sizeof(operand)
            | Self::AddrOf(operand)
            | Self::Deref(operand)
            | Self::Paren(operand)
            | Self::Noted { expr: operand, .. }
            | Self::Member { base: operand, .. }
            | Self::PtrMember { base: operand, .. } => operand.visit_mut(f),
            Self::Binary { left, right, .. }
            | Self::Subscript {
                base: left,
                index: right,
            } => {
                left.visit_mut(f);
                right.visit_mut(f);
            }
            Self::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                cond.visit_mut(f);
                then_expr.visit_mut(f);
                else_expr.visit_mut(f);
            }
            Self::Call { func, args, .. } => {
                func.visit_mut(f);
                args.iter_mut().for_each(|arg| arg.visit_mut(f));
            }
            Self::Comma(items) => items.iter_mut().for_each(|item| item.visit_mut(f)),
            Self::IntLit(_)
            | Self::UIntLit(_)
            | Self::FloatLit(..)
            | Self::StringLit(_)
            | Self::CharLit(_)
            | Self::Var(_)
            | Self::External { .. }
            | Self::DataObject { .. }
            | Self::SizeofType(_)
            | Self::Observed { .. } => {}
        }
    }
}

impl CExpr {
    /// Every type this expression spells, in pre-order.
    ///
    /// A cast and a `sizeof` write a type into the page just as a declaration
    /// does, so any question about what the rendering names has to ask them
    /// too. Answering it from the tree rather than from the emitted text is
    /// what keeps the answer stable when the spelling changes.
    pub fn visit_types(&self, f: &mut impl FnMut(&CType)) {
        self.visit(&mut |expr| match expr {
            Self::Cast { ty, .. } | Self::SizeofType(ty) => f(ty),
            _ => {}
        });
    }
}

impl CExpr {
    /// Every type this expression spells, for rewriting one in place.
    pub fn visit_types_mut(&mut self, f: &mut impl FnMut(&mut CType)) {
        match self {
            Self::Cast { ty, expr, .. } => {
                f(ty);
                expr.visit_types_mut(f);
            }
            Self::SizeofType(ty) => f(ty),
            Self::Unary { operand, .. } => operand.visit_types_mut(f),
            Self::Sizeof(operand)
            | Self::AddrOf(operand)
            | Self::Deref(operand)
            | Self::Paren(operand)
            | Self::Noted { expr: operand, .. } => operand.visit_types_mut(f),
            Self::Observed { expr, .. } => expr.visit_types_mut(f),
            Self::Binary { left, right, .. } => {
                left.visit_types_mut(f);
                right.visit_types_mut(f);
            }
            Self::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                cond.visit_types_mut(f);
                then_expr.visit_types_mut(f);
                else_expr.visit_types_mut(f);
            }
            Self::Call { func, args, .. } => {
                func.visit_types_mut(f);
                args.iter_mut().for_each(|arg| arg.visit_types_mut(f));
            }
            Self::Subscript { base, index } => {
                base.visit_types_mut(f);
                index.visit_types_mut(f);
            }
            Self::Member { base, .. } | Self::PtrMember { base, .. } => base.visit_types_mut(f),
            Self::Comma(items) => items.iter_mut().for_each(|item| item.visit_types_mut(f)),
            Self::IntLit(_)
            | Self::UIntLit(_)
            | Self::FloatLit(..)
            | Self::StringLit(_)
            | Self::CharLit(_)
            | Self::Var(_)
            | Self::External { .. }
            | Self::DataObject { .. } => {}
        }
    }
}

impl CStmt {
    /// Every type this statement and its descendants spell, for rewriting.
    pub fn visit_types_mut(&mut self, f: &mut impl FnMut(&mut CType)) {
        match self {
            Self::Observed { stmt, .. } => {
                stmt.visit_types_mut(f);
            }
            Self::Decl { ty, init, .. } => {
                f(ty);
                if let Some(init) = init {
                    init.visit_types_mut(f);
                }
            }
            Self::Expr(expr) => expr.visit_types_mut(f),
            Self::Block(stmts) => stmts.iter_mut().for_each(|stmt| stmt.visit_types_mut(f)),
            Self::If {
                cond,
                then_body,
                else_body,
            } => {
                cond.visit_types_mut(f);
                then_body.visit_types_mut(f);
                if let Some(body) = else_body {
                    body.visit_types_mut(f);
                }
            }
            Self::While { cond, body } | Self::DoWhile { body, cond } => {
                cond.visit_types_mut(f);
                body.visit_types_mut(f);
            }
            Self::For {
                init,
                cond,
                update,
                body,
            } => {
                if let Some(init) = init {
                    init.visit_types_mut(f);
                }
                if let Some(cond) = cond {
                    cond.visit_types_mut(f);
                }
                if let Some(update) = update {
                    update.visit_types_mut(f);
                }
                body.visit_types_mut(f);
            }
            Self::Switch {
                expr,
                cases,
                default,
            } => {
                expr.visit_types_mut(f);
                for case in cases {
                    case.test
                        .iter_mut()
                        .for_each(|test| test.visit_types_mut(f));
                    case.body
                        .iter_mut()
                        .for_each(|stmt| stmt.visit_types_mut(f));
                }
                if let Some(default) = default {
                    default.iter_mut().for_each(|stmt| stmt.visit_types_mut(f));
                }
            }
            Self::Return(expr) => {
                if let Some(expr) = expr {
                    expr.visit_types_mut(f);
                }
            }
            Self::Empty
            | Self::Break
            | Self::Continue
            | Self::Goto(_)
            | Self::Label(_)
            | Self::Comment(_) => {}
            Self::Gap(marker) => marker
                .passed
                .iter_mut()
                .for_each(|expr| expr.visit_types_mut(f)),
        }
    }
}

impl CStmt {
    /// Every expression this statement and its descendants hold at the top,
    /// in pre-order; [`CExpr::visit`] reaches what is inside each.
    pub fn visit_exprs(&self, f: &mut impl FnMut(&CExpr)) {
        match self {
            Self::Observed { stmt, .. } => {
                stmt.visit_exprs(f);
            }
            Self::Decl { init, .. } => {
                if let Some(init) = init {
                    f(init);
                }
            }
            Self::Expr(expr) => f(expr),
            Self::Block(stmts) => stmts.iter().for_each(|stmt| stmt.visit_exprs(f)),
            Self::If {
                cond,
                then_body,
                else_body,
            } => {
                f(cond);
                then_body.visit_exprs(f);
                if let Some(body) = else_body {
                    body.visit_exprs(f);
                }
            }
            Self::While { cond, body } | Self::DoWhile { body, cond } => {
                f(cond);
                body.visit_exprs(f);
            }
            Self::For {
                init,
                cond,
                update,
                body,
            } => {
                if let Some(init) = init {
                    init.visit_exprs(f);
                }
                if let Some(cond) = cond {
                    f(cond);
                }
                if let Some(update) = update {
                    f(update);
                }
                body.visit_exprs(f);
            }
            Self::Switch {
                expr,
                cases,
                default,
            } => {
                f(expr);
                for case in cases {
                    f(&case.value);
                    case.test.iter().for_each(&mut *f);
                    case.body.iter().for_each(|stmt| stmt.visit_exprs(f));
                }
                if let Some(default) = default {
                    default.iter().for_each(|stmt| stmt.visit_exprs(f));
                }
            }
            Self::Return(expr) => {
                if let Some(expr) = expr {
                    f(expr);
                }
            }
            Self::Empty
            | Self::Break
            | Self::Continue
            | Self::Goto(_)
            | Self::Label(_)
            | Self::Comment(_) => {}
            Self::Gap(marker) => marker.passed.iter().for_each(f),
        }
    }

    /// Every root expression of this statement and its descendants, for
    /// rewriting in place, in the order [`Self::visit_exprs`] visits them.
    pub(crate) fn visit_exprs_mut(&mut self, f: &mut impl FnMut(&mut CExpr)) {
        match self {
            Self::Observed { stmt, .. } => {
                stmt.visit_exprs_mut(f);
            }
            Self::Decl { init, .. } => {
                if let Some(init) = init {
                    f(init);
                }
            }
            Self::Expr(expr) => f(expr),
            Self::Block(stmts) => stmts.iter_mut().for_each(|stmt| stmt.visit_exprs_mut(f)),
            Self::If {
                cond,
                then_body,
                else_body,
            } => {
                f(cond);
                then_body.visit_exprs_mut(f);
                if let Some(body) = else_body {
                    body.visit_exprs_mut(f);
                }
            }
            Self::While { cond, body } | Self::DoWhile { body, cond } => {
                f(cond);
                body.visit_exprs_mut(f);
            }
            Self::For {
                init,
                cond,
                update,
                body,
            } => {
                if let Some(init) = init {
                    init.visit_exprs_mut(f);
                }
                if let Some(cond) = cond {
                    f(cond);
                }
                if let Some(update) = update {
                    f(update);
                }
                body.visit_exprs_mut(f);
            }
            Self::Switch {
                expr,
                cases,
                default,
            } => {
                f(expr);
                for case in cases {
                    f(&mut case.value);
                    case.test.iter_mut().for_each(&mut *f);
                    case.body
                        .iter_mut()
                        .for_each(|stmt| stmt.visit_exprs_mut(f));
                }
                if let Some(default) = default {
                    default.iter_mut().for_each(|stmt| stmt.visit_exprs_mut(f));
                }
            }
            Self::Return(expr) => {
                if let Some(expr) = expr {
                    f(expr);
                }
            }
            Self::Empty
            | Self::Break
            | Self::Continue
            | Self::Goto(_)
            | Self::Label(_)
            | Self::Comment(_) => {}
            Self::Gap(marker) => marker.passed.iter_mut().for_each(f),
        }
    }

    /// Every type this statement and its descendants spell, in pre-order.
    pub fn visit_types(&self, f: &mut impl FnMut(&CType)) {
        match self {
            Self::Observed { stmt, .. } => {
                stmt.visit_types(f);
            }
            Self::Decl { ty, init, .. } => {
                f(ty);
                if let Some(init) = init {
                    init.visit_types(f);
                }
            }
            Self::Expr(expr) => expr.visit_types(f),
            Self::Block(stmts) => stmts.iter().for_each(|stmt| stmt.visit_types(f)),
            Self::If {
                cond,
                then_body,
                else_body,
            } => {
                cond.visit_types(f);
                then_body.visit_types(f);
                if let Some(body) = else_body {
                    body.visit_types(f);
                }
            }
            Self::While { cond, body } | Self::DoWhile { body, cond } => {
                cond.visit_types(f);
                body.visit_types(f);
            }
            Self::For {
                init,
                cond,
                update,
                body,
            } => {
                if let Some(init) = init {
                    init.visit_types(f);
                }
                if let Some(cond) = cond {
                    cond.visit_types(f);
                }
                if let Some(update) = update {
                    update.visit_types(f);
                }
                body.visit_types(f);
            }
            Self::Switch {
                expr,
                cases,
                default,
            } => {
                expr.visit_types(f);
                for case in cases {
                    case.test.iter().for_each(|test| test.visit_types(f));
                    case.body.iter().for_each(|stmt| stmt.visit_types(f));
                }
                if let Some(default) = default {
                    default.iter().for_each(|stmt| stmt.visit_types(f));
                }
            }
            Self::Return(expr) => {
                if let Some(expr) = expr {
                    expr.visit_types(f);
                }
            }
            Self::Empty
            | Self::Break
            | Self::Continue
            | Self::Goto(_)
            | Self::Label(_)
            | Self::Comment(_) => {}
            Self::Gap(marker) => marker.passed.iter().for_each(|expr| expr.visit_types(f)),
        }
    }
}

impl CFunction {
    /// Every expression node in the body, in pre-order, through markers.
    pub(crate) fn visit_body_exprs(&self, f: &mut impl FnMut(&CExpr)) {
        for stmt in &self.body {
            stmt.visit_exprs(&mut |root| root.visit(f));
        }
    }

    /// Every type this rendering spells, for rewriting one in place.
    pub fn visit_types_mut(&mut self, f: &mut impl FnMut(&mut CType)) {
        f(&mut self.ret_type);
        for param in &mut self.params {
            f(&mut param.ty);
        }
        for local in &mut self.locals {
            f(&mut local.ty);
        }
        for decl in &mut self.externs {
            f(&mut decl.ret_type);
            for param in decl.params.iter_mut().flatten() {
                f(param);
            }
        }
        for aggregate in &mut self.aggregates {
            for (ty, _) in &mut aggregate.members {
                f(ty);
            }
        }
        for typedef in &mut self.typedefs {
            f(&mut typedef.target);
        }
        self.body
            .iter_mut()
            .for_each(|stmt| stmt.visit_types_mut(f));
    }

    pub fn visit_types(&self, f: &mut impl FnMut(&CType)) {
        f(&self.ret_type);
        for param in &self.params {
            f(&param.ty);
        }
        for local in &self.locals {
            f(&local.ty);
        }
        for decl in &self.externs {
            f(&decl.ret_type);
            for param in decl.params.iter().flatten() {
                f(param);
            }
        }
        for aggregate in &self.aggregates {
            for (ty, _) in &aggregate.members {
                f(ty);
            }
        }
        for typedef in &self.typedefs {
            f(&typedef.target);
        }
        self.body.iter().for_each(|stmt| stmt.visit_types(f));
    }
}

/// Opaque dense identity of one marked AST occurrence: the writer's per-statement marker. Neither
/// serializable nor deserializable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RenderObservationId(u32);

impl RenderObservationId {
    pub(crate) const fn index(self) -> u32 {
        self.0
    }

    pub(crate) fn from_dense_index(index: usize) -> Self {
        Self(u32::try_from(index).expect("validated observation domain fits u32"))
    }
}

#[cfg(test)]
pub(crate) const fn test_render_observation_id(index: u32) -> RenderObservationId {
    RenderObservationId::from_index(index)
}

/// Test-only marker allocator. Production IDs are owned by the sealed journal.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct RenderObservationOwner {
    next: u32,
}

/// Allocation failed before an observation could be attached.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RenderObservationAllocationError {
    IdSpaceExhausted,
}

#[cfg(test)]
impl RenderObservationOwner {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn allocate(&mut self) -> Result<RenderObservationId, RenderObservationAllocationError> {
        let next = self
            .next
            .checked_add(1)
            .ok_or(RenderObservationAllocationError::IdSpaceExhausted)?;
        let id = test_render_observation_id(self.next);
        self.next = next;
        Ok(id)
    }

    pub(crate) fn observe_expr(
        &mut self,
        expr: CExpr,
    ) -> Result<(RenderObservationId, CExpr), RenderObservationAllocationError> {
        let id = self.allocate()?;
        Ok((id, CExpr::observe_one(id, expr)))
    }

    pub(crate) fn observe_stmt(
        &mut self,
        stmt: CStmt,
    ) -> Result<(RenderObservationId, CStmt), RenderObservationAllocationError> {
        let id = self.allocate()?;
        Ok((id, CStmt::observe_one(id, stmt)))
    }

    pub(crate) fn expected_count(&self) -> usize {
        usize::try_from(self.next).unwrap_or(usize::MAX)
    }
}

impl BinaryOp {
    /// True for the operators whose left operand is written, not read.
    pub const fn writes_left_operand(self) -> bool {
        matches!(
            self,
            Self::Assign
                | Self::AddAssign
                | Self::SubAssign
                | Self::MulAssign
                | Self::DivAssign
                | Self::ModAssign
                | Self::BitAndAssign
                | Self::BitOrAssign
                | Self::BitXorAssign
                | Self::ShlAssign
                | Self::ShrAssign
        )
    }

    /// Get the C operator string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Mod => "%",
            Self::BitAnd => "&",
            Self::BitOr => "|",
            Self::BitXor => "^",
            Self::Shl => "<<",
            Self::Shr => ">>",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt | Self::FLt => "<",
            Self::Le | Self::FLe => "<=",
            Self::Gt | Self::FGt => ">",
            Self::Ge | Self::FGe => ">=",
            Self::And => "&&",
            Self::Or => "||",
            Self::Assign => "=",
            Self::AddAssign => "+=",
            Self::SubAssign => "-=",
            Self::MulAssign => "*=",
            Self::DivAssign => "/=",
            Self::ModAssign => "%=",
            Self::BitAndAssign => "&=",
            Self::BitOrAssign => "|=",
            Self::BitXorAssign => "^=",
            Self::ShlAssign => "<<=",
            Self::ShrAssign => ">>=",
        }
    }
}

impl UnaryOp {
    /// Get the C operator string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Not => "!",
            Self::BitNot => "~",
            Self::Neg => "-",
            Self::PreInc => "++",
            Self::PreDec => "--",
            Self::PostInc => "++",
            Self::PostDec => "--",
        }
    }

    /// Check if this is a postfix operator.
    pub fn is_postfix(&self) -> bool {
        matches!(self, Self::PostInc | Self::PostDec)
    }
}

/// A C statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CStmt {
    /// Internal marker attached to one exact rendered statement occurrence.
    ///
    /// This is transparent to C rendering and must be stripped before a
    /// `CFunction` leaves the decompiler. Every observation the occurrence
    /// carries is in `ids`, and `stmt` is never itself `Observed`: build it
    /// with [`CStmt::observe_one`] or [`CStmt::observe_all`], which fuse.
    #[doc(hidden)]
    #[serde(skip)]
    Observed {
        ids: ObservationSet,
        stmt: Box<CStmt>,
    },
    /// Empty statement.
    Empty,
    /// Expression statement.
    Expr(CExpr),
    /// Variable declaration.
    Decl {
        ty: CType,
        name: crate::symbol::SymbolId,
        init: Option<CExpr>,
    },
    /// Block of statements.
    Block(Vec<CStmt>),
    /// If statement.
    If {
        cond: CExpr,
        then_body: Box<CStmt>,
        else_body: Option<Box<CStmt>>,
    },
    /// While loop.
    While { cond: CExpr, body: Box<CStmt> },
    /// Do-while loop.
    DoWhile { body: Box<CStmt>, cond: CExpr },
    /// For loop.
    For {
        init: Option<Box<CStmt>>,
        cond: Option<CExpr>,
        update: Option<CExpr>,
        body: Box<CStmt>,
    },
    /// Switch statement.
    Switch {
        expr: CExpr,
        cases: Vec<SwitchCase>,
        default: Option<Vec<CStmt>>,
    },
    /// Return statement.
    Return(Option<CExpr>),
    /// Break statement.
    Break,
    /// Continue statement.
    Continue,
    /// Goto statement.
    Goto(String),
    /// Label.
    Label(String),
    /// Comment.
    Comment(String),
    /// A cell the renderer could not prove, marked where it stands.
    ///
    /// The gap is the honest alternative to refusing the whole function: the
    /// operations it covers are accounted for in the obligation ledger under
    /// [`crate::ledger::Outcome::Gapped`], the reader and the compiler both
    /// see that something is missing here, and nothing downstream may treat
    /// the function as fully proven.
    Gap(GapMarker),
}

/// Why a marked gap opened, which the marker prints and control reads.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GapKind {
    /// A block's values, or a merge copy, D2 could not spell.
    ValuesNotRendered,
    /// An instruction the inventory could not account for.
    UnsupportedInstruction,
    /// A user operation the specification names, by that name.
    UserOperation(String),
    /// A call no statement states: who it reaches and the first fact it lacks (audit M3).
    CallNotRendered(CallGap),
    EffectNotRendered,
    StoreNotSpelled,
    TermNotSpelled,
    ValueHasNoCType,
    ValueNotComputed,
    /// A return the interface proves no result for.
    UnprovenReturn,
    /// A transfer the text cannot make: control does not go on past it.
    UnresolvedIndirectBranch,
    TransferNotFollowed,
    /// A tail transfer with no C; the call it stands for where its plan was refused.
    TailTransferNotRendered(Option<CallGap>),
}

impl GapKind {
    /// Whether control does not go on past a gap of this kind.
    pub const fn ends_control(&self) -> bool {
        matches!(
            self,
            Self::UnresolvedIndirectBranch
                | Self::TransferNotFollowed
                | Self::TailTransferNotRendered(_)
        )
    }

    /// The kind as a marker spells it.
    pub fn name(&self) -> std::borrow::Cow<'_, str> {
        let fixed = match self {
            Self::ValuesNotRendered => "ValuesNotRendered",
            Self::UnsupportedInstruction => "UnsupportedInstruction",
            Self::UserOperation(name) => return format!("UserOperation({name})").into(),
            Self::CallNotRendered(_) => "CallNotRendered",
            Self::EffectNotRendered => "EffectNotRendered",
            Self::StoreNotSpelled => "StoreNotSpelled",
            Self::TermNotSpelled => "TermNotSpelled",
            Self::ValueHasNoCType => "ValueHasNoCType",
            Self::ValueNotComputed => "ValueNotComputed",
            Self::UnprovenReturn => "UnprovenReturn",
            Self::UnresolvedIndirectBranch => "UnresolvedIndirectBranch",
            Self::TransferNotFollowed => "TransferNotFollowed",
            Self::TailTransferNotRendered(_) => "TailTransferNotRendered",
        };
        fixed.into()
    }

    /// The call a call gap stands for.
    pub const fn call(&self) -> Option<&CallGap> {
        match self {
            Self::CallNotRendered(call) | Self::TailTransferNotRendered(Some(call)) => Some(call),
            _ => None,
        }
    }
}

impl std::fmt::Display for GapKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name())
    }
}

/// A call the rendering states no statement for.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CallGap {
    pub callee: GapCallee,
    pub reason: CallRefusal,
}

impl std::fmt::Display for CallGap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "call to {}: {}", self.callee, self.reason)
    }
}

/// Who an unrendered call reaches, as the facts name it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GapCallee {
    /// The callee `r2types` resolved, by the name the rendering would call it.
    Named(String),
    /// A direct target no name covers.
    Address(u64),
    /// A target computed at run time, among these functions a stated table holds (P5).
    OneOf(Vec<u64>),
    /// A target computed at run time, loaded from this RAM slot where its block shows one (D521).
    Through(Option<u64>),
}

impl std::fmt::Display for GapCallee {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Named(name) => f.write_str(name),
            Self::Address(addr) => write!(f, "{addr:#x}"),
            Self::OneOf(targets) => {
                let spelled = targets.iter().map(|target| format!("{target:#x}"));
                write!(f, "one of {}", spelled.collect::<Vec<_>>().join(", "))
            }
            Self::Through(None) => f.write_str("an indirect target"),
            Self::Through(Some(slot)) => write!(f, "an indirect target through [{slot:#x}]"),
        }
    }
}

/// Why a call has no statement: r2ssa's boundary refusal, or the first fact the plan or the
/// spelling needed that the facts do not state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CallRefusal {
    Boundary(r2ssa::CallBoundaryRefusal),
    NoCallSite,
    /// A tail the source names leaves with the stack pointer off its entry value (D796).
    TailOffEntryFrame,
    NoCertificate,
    NoCallee,
    ResultUnclear,
    VariadicWithoutFixedCount,
    SignatureArity,
    ArgumentClass,
    ResultClass,
    IndirectVariadic,
    ArgumentType,
    ArgumentOperand,
    ArgumentFit,
    FloatOnStack,
    TargetNotSpelled,
    CalleeShadowed,
    DeclarationDisagrees,
    DeclarationNotSpelled,
    Undeclared,
    ResultNotSpelled,
    SelfCallNotSpelled,
}

impl CallRefusal {
    /// The reason's stable tag, as `pddj` states it.
    pub const fn tag(self) -> &'static str {
        use r2ssa::CallBoundaryRefusal as B;
        match self {
            Self::Boundary(boundary) => match boundary {
                B::NoConvention => "no-convention",
                B::InterfaceIncomplete => "interface-incomplete",
                B::ArgumentAreaUnseen => "argument-area-unseen",
                B::DeclaredArgumentUnreached { .. } => "declared-argument-unreached",
                B::StatedArgumentUnreached { .. } => "stated-argument-unreached",
                B::VariadicCount(_) => "variadic-count",
                B::ResultUnreached => "result-unreached",
                B::Floor { .. } => "arity-floor",
                B::MayHandOn { .. } => "may-hand-on",
                B::SlotSkipped { .. } => "slot-skipped",
                B::ResultPassedOn { .. } => "result-passed-on",
                B::CountFromRegisters => "count-from-registers",
                B::CountRegisterSet => "count-register-set",
                B::ImportUnstated(r2ssa::UnstatedImport::Undeclared) => "import-undeclared",
                B::ImportUnstated(r2ssa::UnstatedImport::Unplaced) => "import-unplaced",
                B::AssignedByType => "assigned-by-type",
            },
            Self::NoCallSite => "no-call-site",
            Self::TailOffEntryFrame => "tail-off-entry-frame",
            Self::NoCertificate => "no-certificate",
            Self::NoCallee => "no-callee",
            Self::ResultUnclear => "result-unclear",
            Self::VariadicWithoutFixedCount => "variadic-without-fixed-count",
            Self::SignatureArity => "signature-arity",
            Self::ArgumentClass => "argument-class",
            Self::ResultClass => "result-class",
            Self::IndirectVariadic => "indirect-variadic",
            Self::ArgumentType => "argument-type",
            Self::ArgumentOperand => "argument-operand",
            Self::ArgumentFit => "argument-fit",
            Self::FloatOnStack => "float-on-stack",
            Self::TargetNotSpelled => "target-not-spelled",
            Self::CalleeShadowed => "callee-shadowed",
            Self::DeclarationDisagrees => "declaration-disagrees",
            Self::DeclarationNotSpelled => "declaration-not-spelled",
            Self::Undeclared => "undeclared",
            Self::ResultNotSpelled => "result-not-spelled",
            Self::SelfCallNotSpelled => "self-call-not-spelled",
        }
    }
}

impl std::fmt::Display for CallRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let fixed = match self {
            Self::Boundary(boundary) => return write!(f, "{boundary}"),
            Self::NoCallSite => "r2ssa states no call site here",
            Self::TailOffEntryFrame => "the stack pointer is off its entry value at the jump",
            Self::NoCertificate => "no callsite certificate",
            Self::NoCallee => "no callee is named",
            Self::ResultUnclear => "its result is unclear",
            Self::VariadicWithoutFixedCount => "variadic, with no fixed argument count",
            Self::SignatureArity => "its signature's arity disagrees with the call",
            Self::ArgumentClass => "an argument's class disagrees with its signature",
            Self::ResultClass => "its result's class is unproven",
            Self::IndirectVariadic => "an indirect call to a variadic callee",
            Self::ArgumentType => "an argument has no machine type",
            Self::ArgumentOperand => "an argument has no C spelling",
            Self::ArgumentFit => "an argument does not fit its class",
            Self::FloatOnStack => "a float argument passes on the stack",
            Self::TargetNotSpelled => "its target has no C spelling",
            Self::CalleeShadowed => "a variable holds the callee's name",
            Self::DeclarationDisagrees => "the call disagrees with its callee's declaration",
            Self::DeclarationNotSpelled => "its callee's declaration has no C spelling here",
            Self::Undeclared => "no declaration of its callee is stated",
            Self::ResultNotSpelled => "its result is not assigned",
            Self::SelfCallNotSpelled => "the call to itself disagrees with the definition",
        };
        f.write_str(fixed)
    }
}

/// What one marked gap covers and why it is there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GapMarker {
    /// The refusal that opened the gap.
    pub kind: GapKind,
    /// Where in the decompiler the refusal was decided, as `file.rs:line`.
    pub origin: String,
    /// The block whose operation could not be proven.
    pub block_addr: u64,
    /// The index of that operation within the block.
    pub op_idx: usize,
    /// How many graph instructions this one marker accounts for.
    pub ops: usize,
    /// What a refused call still provably passes, spelled as its residual's arguments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passed: Vec<CExpr>,
}

impl std::fmt::Display for GapMarker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A gap over no operation marks control the text could not state.
        if self.ops == 0 {
            write!(
                f,
                "r2dec gap: {} at {:#x} ({})",
                self.kind, self.block_addr, self.origin
            )?;
        } else {
            write!(
                f,
                "r2dec gap: {} at {:#x}:{} covering {} op{} ({})",
                self.kind,
                self.block_addr,
                self.op_idx,
                self.ops,
                if self.ops == 1 { "" } else { "s" },
                self.origin
            )?;
        }
        match self.kind.call() {
            Some(call) => write!(f, ": {call}"),
            None => Ok(()),
        }
    }
}

/// Every observation one rendered occurrence carries, outermost first.
///
/// An observation set is an attribute of one occurrence. It used to be one
/// wrapper per id, and an occurrence answers for as many cells as it stands
/// for -- a gap claims every cell of its closure, tens of thousands in one
/// function -- so the depth of the render tree grew with that count, and every
/// recursive pass over the tree overflowed the stack on it. One node holding
/// the whole set keeps the depth independent of the count and makes reaching
/// the semantic node beneath it one step.
///
/// Never empty, and constructed only here: an occurrence with no observations
/// has no `Observed` node, and one that gains more fuses them into the node it
/// has. The one constructor answers `None` for no ids and the one combinator
/// joins two sets, so no path builds an empty set in any build profile.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationSet {
    outer_to_inner: Box<[RenderObservationId]>,
}

impl ObservationSet {
    /// The set of these ids, outermost first; none for no ids.
    fn new(outer_to_inner: Vec<RenderObservationId>) -> Option<Self> {
        (!outer_to_inner.is_empty()).then(|| Self {
            outer_to_inner: outer_to_inner.into_boxed_slice(),
        })
    }

    /// This set outside `inner`: one occurrence's ids, this set's first.
    fn join(self, inner: Self) -> Self {
        let mut outer_to_inner = self.outer_to_inner.into_vec();
        outer_to_inner.extend_from_slice(&inner.outer_to_inner);
        Self {
            outer_to_inner: outer_to_inner.into_boxed_slice(),
        }
    }

    /// The ids, outermost first.
    pub(crate) fn ids(&self) -> &[RenderObservationId] {
        &self.outer_to_inner
    }

    /// The ids, outermost first, by value.
    pub(crate) fn iter(&self) -> impl DoubleEndedIterator<Item = RenderObservationId> + '_ {
        self.outer_to_inner.iter().copied()
    }

    /// The ids, outermost first, as a vector of their own.
    fn into_ids(self) -> Vec<RenderObservationId> {
        self.outer_to_inner.into_vec()
    }
}

impl IntoIterator for ObservationSet {
    type Item = RenderObservationId;
    type IntoIter = std::vec::IntoIter<RenderObservationId>;

    fn into_iter(self) -> Self::IntoIter {
        self.into_ids().into_iter()
    }
}

/// Every id on the observation sets stacked from `node` down, outermost
/// first, where `layer` answers a node's set and the node beneath it.
///
/// On a canonical tree there is at most one set, which is borrowed. A tree
/// some pass left nested has its sets joined in the order they stand, which is
/// the order the one-box-per-id chains met them.
fn stacked_observation_ids<'a, T: 'a>(
    node: &'a T,
    layer: impl Fn(&'a T) -> Option<(&'a ObservationSet, &'a T)>,
) -> std::borrow::Cow<'a, [RenderObservationId]> {
    use std::borrow::Cow;
    let mut sets =
        std::iter::successors(layer(node), |(_, beneath)| layer(beneath)).map(|(set, _)| set.ids());
    match (sets.next(), sets.next()) {
        (None, _) => Cow::Borrowed(&[]),
        (Some(only), None) => Cow::Borrowed(only),
        (Some(outer), Some(next)) => Cow::Owned(
            outer
                .iter()
                .chain(next)
                .chain(sets.flatten())
                .copied()
                .collect(),
        ),
    }
}

/// A case in a switch statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwitchCase {
    /// Case value.
    pub value: CExpr,
    /// Case body.
    pub body: Vec<CStmt>,
    /// The equality test a chained switch case was written as, carrying its block's markers: the
    /// control certificate reads it, nothing prints it (ROADMAP D474). `None` for a table switch.
    #[serde(skip)]
    pub test: Option<CExpr>,
}

impl CStmt {
    /// Attach one observation to this exact occurrence, outside any it
    /// already carries.
    #[cfg(test)]
    pub(crate) fn observe_one(id: RenderObservationId, stmt: CStmt) -> Self {
        Self::observe_all([id], stmt)
    }

    /// Attach observations, given outermost first, to this exact occurrence.
    ///
    /// They go outside any the occurrence already carries, and into the same
    /// node: an occurrence has one observation set however many cells it
    /// answers for. No ids leaves the statement as it is.
    pub(crate) fn observe_all(
        outer_to_inner: impl IntoIterator<Item = RenderObservationId>,
        stmt: CStmt,
    ) -> Self {
        match ObservationSet::new(outer_to_inner.into_iter().collect()) {
            Some(outer) => Self::observe_set(outer, stmt),
            None => stmt,
        }
    }

    /// Attach a whole set outside any the occurrence already carries.
    fn observe_set(outer: ObservationSet, stmt: CStmt) -> Self {
        match stmt {
            Self::Observed { ids: inner, stmt } => Self::Observed {
                ids: outer.join(inner),
                stmt,
            },
            stmt => Self::Observed {
                ids: outer,
                stmt: Box::new(stmt),
            },
        }
    }

    /// The observations this occurrence carries, outermost first.
    ///
    /// Every id on the sets stacked over [`Self::unobserved`], so the two are
    /// one decomposition: a walk or a rebuild that takes the semantic
    /// statement from one and the ids from the other neither misses nor drops
    /// an id. On a canonical tree that is the one set, borrowed. See
    /// [`Self::unobserved`] for a tree some pass left nested.
    pub(crate) fn observation_ids(&self) -> std::borrow::Cow<'_, [RenderObservationId]> {
        stacked_observation_ids(self, |stmt| match stmt {
            Self::Observed { ids, stmt } => Some((ids, stmt.as_ref())),
            _ => None,
        })
    }

    /// Borrow the semantic statement beneath this occurrence's observations.
    ///
    /// One step: an occurrence carries all of its observations on one node.
    /// A tree some pass left nested is still seen through, and
    /// [`Self::observation_ids`] joins every set this steps over, so no pair
    /// of the two loses an id on it. A rebuild from such a pair puts the ids
    /// back as one set, canonical again. A read-only walk leaves the nesting
    /// standing, and the seal refuses it as `NestedObservation`.
    pub(crate) fn unobserved(&self) -> &Self {
        let mut stmt = self;
        while let Self::Observed { stmt: inner, .. } = stmt {
            stmt = inner;
        }
        stmt
    }

    /// Create an expression statement.
    pub fn expr(e: CExpr) -> Self {
        Self::Expr(e)
    }

    /// Create a return statement.
    pub fn ret(value: Option<CExpr>) -> Self {
        Self::Return(value)
    }

    /// Create an if statement.
    pub fn if_stmt(cond: CExpr, then_body: CStmt, else_body: Option<CStmt>) -> Self {
        Self::If {
            cond,
            then_body: Box::new(then_body),
            else_body: else_body.map(Box::new),
        }
    }

    /// Create a while loop.
    pub fn while_loop(cond: CExpr, body: CStmt) -> Self {
        Self::While {
            cond,
            body: Box::new(body),
        }
    }

    /// Create a block.
    pub fn block(stmts: Vec<CStmt>) -> Self {
        Self::Block(stmts)
    }

    /// Create a comment.
    pub fn comment(text: impl Into<String>) -> Self {
        Self::Comment(text.into())
    }
}

/// A C function definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CFunction {
    /// Every name this function declares.
    ///
    /// Owned here because every pass that runs after folding already takes
    /// `&mut CFunction`, so none of them needs the table threaded to it.
    /// The names this function declares, shared with everything that renders
    /// it. Handing a copy over instead would give the renderer identifiers the
    /// copy never issued.
    pub symbols: std::rc::Rc<std::cell::RefCell<crate::symbol::SymbolTable>>,
    /// Function name.
    pub name: String,
    /// Return type.
    pub ret_type: CType,
    /// Parameters.
    pub params: Vec<CParam>,
    /// Local variables.
    pub locals: Vec<CLocal>,
    /// Function body.
    pub body: Vec<CStmt>,
    /// The proof line the body opens with (doc/adr-decompiler-rewrite.md, "The proof line").
    pub proof: Option<String>,
    /// False when the parameter list was never recovered, as opposed to being
    /// recovered and found empty. An empty list prints as `(void)`, which
    /// asserts the function takes no arguments; a function whose interface is
    /// unknown must not make that claim.
    pub params_known: bool,
    /// Whether arguments continue past `params`: a variadic tail the interface states.
    pub variadic: bool,
    /// The functions this one calls, in the order their names sort.
    ///
    /// C requires a declaration before a call, and a decompiled function that
    /// calls another is not readable, compilable or checkable without one.
    /// These are emitted above the definition.
    pub externs: Vec<CExternDecl>,
    /// Why this function is declared rather than defined, when it is.
    ///
    /// A PLT stub for a variadic import forwards the caller's variadic tail,
    /// and C has no syntax for that, so the honest rendering names what the
    /// address resolves to and defines nothing.
    pub declaration_only: Option<String>,
    /// Named types the rendering spells, declared so the names resolve.
    ///
    /// Emitted above the aggregates: a typedef may name a tag defined below it,
    /// and an aggregate member may be declared at a typedef name.
    pub typedefs: Vec<CTypedefDef>,
    /// Aggregate definitions the rendering declares a value of.
    ///
    /// A pointer to an undefined tag is legal C; a value of one is not. The
    /// layout comes from the same type graph the declaration's type did, so
    /// defining it here costs nothing the declaration did not already claim.
    pub aggregates: Vec<CAggregateDef>,
    /// The wide-carrier helpers the body calls, defined above the function.
    ///
    /// A carrier wider than any C integer has no operators, so every
    /// operation on one is a call; the rendering defines what it calls, so it
    /// compiles on its own. `crate::bitvector` is their one definition.
    pub bitvector_helpers: Vec<crate::bitvector::BitVectorHelper>,
    /// Named data objects the body refers to, declared so the rendering stays a
    /// self-contained translation unit.
    ///
    /// An accepted type remains marked with its radare2 provenance. Without
    /// one, the emitter keeps the honest incomplete-byte-array declaration.
    pub extern_objects: Vec<CExternObject>,
}

/// One named type this rendering declares, so the name it spells resolves.
///
/// A pointer to an undeclared *tag* is legal C; a pointer to an undeclared
/// *typedef name* is not, so a rendering that writes `UInt16 *p` has to say
/// what `UInt16` is. The target comes from the same type database that
/// admitted the name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CTypedefDef {
    pub name: String,
    pub target: CType,
    /// The text to declare the name with, where the type model has no spelling
    /// for it. A name the C implementation owns is defined by the
    /// implementation's own words -- `size_t` is `unsigned long` on a machine
    /// whose long is its address width -- and those are not fixed-width names.
    pub spelling: Option<String>,
}

/// One aggregate this rendering defines, so a value of it can be declared.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CAggregateDef {
    /// `struct` or `union`, as the tag was introduced.
    pub is_union: bool,
    pub name: r2ssa::AggregateName,
    /// Each member's declared type and name, in offset order; none declares the tag alone (C has
    /// no empty aggregate), which a pointer to it needs.
    pub members: Vec<(CType, String)>,
}

/// One program data object used by this function's rendered body.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CExternObject {
    pub name: String,
    pub address: u64,
    pub type_fact: Option<r2types::DataObjectTypeFact>,
    pub type_refusal: Option<r2types::DataObjectTypeRefusal>,
}

/// The name a linker knows an import by, with radare2's flag namespace removed.
fn import_namespace_stripped(name: &str) -> &str {
    for space in ["sym.imp.", "imp.", "reloc.imp.", "sym.func.imp."] {
        if let Some(stripped) = name.strip_prefix(space) {
            return stripped;
        }
    }
    name
}

/// A machine symbol spelled as a C identifier.
///
/// radare2 names a symbol `sym._rotl32`, and a decompiler that puts that in its
/// output has written something no C compiler will parse -- it reads as a
/// member access on an undeclared `sym`. The name still has to be recognisable,
/// so every character C does not allow becomes an underscore and nothing else
/// changes.
///
/// An import is the exception, because it is the one name here that a linker
/// has to resolve. `sym.imp.__stack_chk_fail` spelled with its namespace
/// intact is `sym_imp___stack_chk_fail`, which nothing defines, and every
/// stack-protected rendering failed to link on that symbol. The namespace is
/// radare2's, not the program's, so an import carries the name the program
/// was linked against. A defined symbol keeps its namespace: its definition
/// is rendered here under the same spelling, and stripping `sym.` from
/// `sym._rotl32` would make the rendering collide with the real `_rotl32`.
pub fn c_identifier(name: &str) -> String {
    let name = import_namespace_stripped(name);
    let mut identifier = String::with_capacity(name.len());
    for character in name.chars() {
        if character.is_ascii_alphanumeric() || character == '_' {
            identifier.push(character);
        } else {
            identifier.push('_');
        }
    }
    if identifier.is_empty() {
        return "_".to_string();
    }
    if identifier.starts_with(|character: char| character.is_ascii_digit()) {
        identifier.insert(0, '_');
    }
    identifier
}

/// Whether C allows `main` this prototype (C11 5.1.2.2.1): returning `int`,
/// taking nothing, `(int, char **)` or `(int, char **, char **)`.
fn main_may_have(ret: &CType, params: Option<&[CType]>) -> bool {
    fn bare(ty: &CType) -> &CType {
        match ty {
            r2types::CTypeLike::Typedef { name, ty, .. } if name != "char" => bare(ty),
            other => other,
        }
    }
    let int = |ty: &CType| {
        matches!(
            bare(ty),
            r2types::CTypeLike::Int {
                bits: 32,
                signedness: r2types::Signedness::Signed
            }
        )
    };
    let strings = |ty: &CType| match bare(ty) {
        r2types::CTypeLike::Pointer(inner) => matches!(
            bare(inner),
            r2types::CTypeLike::Pointer(inner) if matches!(inner.as_ref(), r2types::CTypeLike::Typedef { name, .. } if name == "char")
        ),
        _ => false,
    };
    int(ret)
        && match params {
            None | Some([]) => true,
            Some([count, vector]) => int(count) && strings(vector),
            Some([count, vector, environment]) => {
                int(count) && strings(vector) && strings(environment)
            }
            Some(_) => false,
        }
}

/// Spell a `main` whose proven prototype C forbids as the unnamed function at
/// its address, everywhere this unit names it; its symbol stays `main`.
pub(crate) fn respell_nonconforming_main(func: &mut CFunction, entry: u64) {
    let params = func
        .params
        .iter()
        .map(|param| param.ty.clone())
        .collect::<Vec<_>>();
    let mut respelled = None;
    if func.name == "main" && !main_may_have(&func.ret_type, Some(&params)) {
        func.name = format!("fcn_{entry:x}");
        func.body.insert(
            0,
            CStmt::comment("symbol `main`; C allows that name no other prototype"),
        );
        respelled = Some(func.name.clone());
    }
    for declaration in &mut func.externs {
        if declaration.name == "main"
            && let Some(address) = declaration.address.map(CalleeAddress::get)
            && !main_may_have(&declaration.ret_type, declaration.params.as_deref())
        {
            declaration.name = format!("fcn_{address:x}");
            respelled = Some(declaration.name.clone());
        }
    }
    if let Some(spelling) = respelled {
        let mut rename = |expr: &mut CExpr| {
            if let CExpr::External { name, .. } = expr
                && name == "main"
            {
                name.clone_from(&spelling);
            }
        };
        for stmt in &mut func.body {
            stmt.visit_exprs_mut(&mut |root| root.visit_mut(&mut rename));
        }
    }
}

/// A prototype for a function this one calls.
///
/// Only what the call needs to be well formed: the name, what it returns, and
/// the types of the arguments the call passes. Where the callee's interface is
/// not recovered the parameter list is left unspecified rather than asserted
/// empty, for the same reason `params_known` exists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CExternDecl {
    /// The callee's name, as the call spells it.
    pub name: String,
    /// What the callee returns.
    pub ret_type: CType,
    /// The callee's parameter types, or `None` when they are unknown.
    pub params: Option<Vec<CType>>,
    /// Whether the callee takes a variadic tail.
    ///
    /// One declaration has to describe every call to the callee in this
    /// function, and a fixed parameter list cannot describe two calls that
    /// pass different numbers of arguments. Declaring the ellipsis is what
    /// makes both of them legal C rather than a call the declaration
    /// contradicts.
    pub variadic: bool,
    /// Whether the source says the callee never returns: the block that
    /// calls it has no successor, and the prototype has to say so too.
    pub noreturn: bool,
    /// Where in the program the name resolves. `None` for a machine
    /// operation, which is no place in the program at all.
    pub address: Option<CalleeAddress>,
}

/// Where a declared callee resolves: an entry only where the transfer enters it (D751).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CalleeAddress {
    /// The entry the call enters, directly or through a constant: the function, or an import's stub.
    Entry(u64),
    /// The sealed slot binding an import the call goes through, its only place in the program.
    Slot(u64),
    /// Where the callee's identity places a call that enters elsewhere: the slot it goes through.
    Indirect(u64),
}

impl CalleeAddress {
    pub const fn get(self) -> u64 {
        match self {
            Self::Entry(address) | Self::Slot(address) | Self::Indirect(address) => address,
        }
    }
}

/// A function parameter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CParam {
    /// Parameter type.
    pub ty: CType,
    /// Parameter name.
    pub name: crate::symbol::SymbolId,
}

/// A local variable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CLocal {
    /// Variable type.
    pub ty: CType,
    /// Variable name.
    pub name: crate::symbol::SymbolId,
    /// Stack offset (if known).
    pub stack_offset: Option<i64>,
    /// The alignment the declaration states (`_Alignas`), where the object keeps the machine's.
    #[serde(default)]
    pub align: Option<u32>,
}

impl CFunction {
    /// Create a new function.
    pub fn new(name: impl Into<String>, ret_type: CType) -> Self {
        Self {
            symbols: std::rc::Rc::new(std::cell::RefCell::new(crate::symbol::SymbolTable::new())),
            name: name.into(),
            ret_type,
            externs: Vec::new(),
            typedefs: Vec::new(),
            aggregates: Vec::new(),
            bitvector_helpers: Vec::new(),
            extern_objects: Vec::new(),
            params: Vec::new(),
            locals: Vec::new(),
            body: Vec::new(),
            proof: None,
            params_known: true,
            variadic: false,
            declaration_only: None,
        }
    }

    /// Declare what this address resolves to instead of defining it.
    pub fn as_declaration_only(mut self, reason: impl Into<String>) -> Self {
        self.declaration_only = Some(reason.into());
        self
    }

    /// Mark the parameter list as unrecovered, so it is not rendered as a
    /// proven-empty `(void)` list.
    pub fn with_unknown_params(mut self) -> Self {
        self.params_known = false;
        self
    }

    /// Set the body.
    pub fn with_body(mut self, body: Vec<CStmt>) -> Self {
        self.body = body;
        self
    }
}

/// Validated reachability for one owner's fixed observation-ID domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReachableObservations {
    reachable: Vec<bool>,
}

impl ReachableObservations {
    #[cfg(test)]
    pub(crate) fn contains(&self, id: RenderObservationId) -> bool {
        usize::try_from(id.index())
            .ok()
            .and_then(|index| self.reachable.get(index))
            .copied()
            .unwrap_or(false)
    }

    #[cfg(test)]
    pub(crate) fn ids(&self) -> impl Iterator<Item = RenderObservationId> + '_ {
        self.reachable
            .iter()
            .enumerate()
            .filter_map(|(index, reachable)| {
                if *reachable {
                    u32::try_from(index).ok().map(test_render_observation_id)
                } else {
                    None
                }
            })
    }
}

/// A marked AST did not belong to the supplied dense observation-ID domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RenderObservationStripError {
    DomainTooLarge {
        expected_count: usize,
    },
    CapacityUnavailable {
        expected_count: usize,
    },
    OutOfRange {
        id: RenderObservationId,
        expected_count: usize,
    },
    /// An observed occurrence directly inside another: one occurrence's ids
    /// split over two nodes. Every constructor fuses them, so this is a pass
    /// that built the node by hand or rewrote a child without rejoining.
    NestedObservation {
        id: RenderObservationId,
    },
}

impl std::fmt::Display for RenderObservationStripError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DomainTooLarge { expected_count } => write!(
                f,
                "observation domain of size {expected_count} exceeds the ID space"
            ),
            Self::CapacityUnavailable { expected_count } => {
                write!(
                    f,
                    "cannot allocate observation domain of size {expected_count}"
                )
            }
            Self::OutOfRange { id, expected_count } => write!(
                f,
                "observation {} is outside expected domain 0..{expected_count}",
                id.index()
            ),
            Self::NestedObservation { id } => write!(
                f,
                "observation {} wraps another observed node instead of sharing its set",
                id.index()
            ),
        }
    }
}

impl std::error::Error for RenderObservationStripError {}

/// Final AST node carried by one validated observation marker.
///
/// The node is borrowed from inside the wrapper, after every render rewrite
/// has completed.  Consumers therefore inspect what survived, rather than
/// treating marker reachability as a proxy for the final disposition.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RenderObservationNode<'a> {
    Expr(&'a CExpr),
    Stmt(&'a CStmt),
}

fn validate_render_observations(
    function: &CFunction,
    expected_count: usize,
) -> Result<ReachableObservations, RenderObservationStripError> {
    if expected_count > usize::try_from(u32::MAX).unwrap_or(usize::MAX) {
        return Err(RenderObservationStripError::DomainTooLarge { expected_count });
    }
    let mut reachable = Vec::new();
    reachable
        .try_reserve_exact(expected_count)
        .map_err(|_| RenderObservationStripError::CapacityUnavailable { expected_count })?;
    reachable.resize(expected_count, false);
    let mut observations = ReachableObservations { reachable };
    // Through the inspecting walk, which hands over the node beneath each
    // set: canonical form is checked there in constant time per id, at the
    // first node that breaks it, without following the chain it starts.
    for stmt in &function.body {
        inspect_stmt_observations(stmt, &mut |id, node| {
            let nested = match node {
                RenderObservationNode::Expr(expr) => matches!(expr, CExpr::Observed { .. }),
                RenderObservationNode::Stmt(stmt) => matches!(stmt, CStmt::Observed { .. }),
            };
            if nested {
                return Err(RenderObservationStripError::NestedObservation { id });
            }
            observations.record(id)
        })?;
    }
    Ok(observations)
}

/// Whether a function still contains any internal render observation marker.
pub(crate) fn has_render_observations(function: &CFunction) -> bool {
    validate_render_observations(function, 0).is_err()
}

/// Whether one statement subtree contains any render observation marker.
#[cfg(test)]
pub(crate) fn stmt_has_render_observations(stmt: &CStmt) -> bool {
    inspect_stmt_observations(stmt, &mut |_, _| Err(())).is_err()
}

/// Validate and remove every internal render observation before a `CFunction`
/// is exposed or serialized.
///
/// Validation is a read-only linear pass over a fixed-size dense bitset. The
/// AST is stripped only after every reachable marker is proven unique and in
/// range, so an error leaves the input unchanged.
#[cfg(test)]
pub(crate) fn strip_render_observations(
    function: &mut CFunction,
    expected_count: usize,
) -> Result<ReachableObservations, RenderObservationStripError> {
    let observations = validate_render_observations(function, expected_count)?;
    for stmt in &mut function.body {
        strip_stmt_observations(stmt);
    }
    Ok(observations)
}

/// Remove every internal observation wrapper after the audit path has failed.
///
/// This deliberately performs no validation: the observation journal owns the
/// authority to report that failure, while native rendering must still emit the
/// same marker-free AST it would have emitted without the shadow audit.
pub(crate) fn discard_render_observations(function: &mut CFunction) {
    for stmt in &mut function.body {
        strip_stmt_observations(stmt);
    }
}

fn inspect_expr_observations<E>(
    expr: &CExpr,
    inspect: &mut impl FnMut(RenderObservationId, RenderObservationNode<'_>) -> Result<(), E>,
) -> Result<(), E> {
    if let CExpr::Observed { ids, expr } = expr {
        for id in ids.iter() {
            inspect(id, RenderObservationNode::Expr(expr))?;
        }
        return inspect_expr_observations(expr, inspect);
    }
    match expr {
        CExpr::Observed { .. } => unreachable!("handled before semantic expression"),
        CExpr::Unary { operand, .. }
        | CExpr::Cast { expr: operand, .. }
        | CExpr::Sizeof(operand)
        | CExpr::AddrOf(operand)
        | CExpr::Deref(operand)
        | CExpr::Paren(operand)
        | CExpr::Noted { expr: operand, .. } => inspect_expr_observations(operand, inspect)?,
        CExpr::Binary { left, right, .. } => {
            inspect_expr_observations(left, inspect)?;
            inspect_expr_observations(right, inspect)?;
        }
        CExpr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            inspect_expr_observations(cond, inspect)?;
            inspect_expr_observations(then_expr, inspect)?;
            inspect_expr_observations(else_expr, inspect)?;
        }
        CExpr::Call { func, args, .. } => {
            inspect_expr_observations(func, inspect)?;
            for arg in args {
                inspect_expr_observations(arg, inspect)?;
            }
        }
        CExpr::Subscript { base, index } => {
            inspect_expr_observations(base, inspect)?;
            inspect_expr_observations(index, inspect)?;
        }
        CExpr::Member { base, .. } | CExpr::PtrMember { base, .. } => {
            inspect_expr_observations(base, inspect)?;
        }
        CExpr::Comma(items) => {
            for item in items {
                inspect_expr_observations(item, inspect)?;
            }
        }
        CExpr::IntLit(_)
        | CExpr::UIntLit(_)
        | CExpr::FloatLit(..)
        | CExpr::StringLit(_)
        | CExpr::CharLit(_)
        | CExpr::Var(_)
        | CExpr::External { .. }
        | CExpr::DataObject { .. }
        | CExpr::SizeofType(_) => {}
    }
    Ok(())
}

impl ReachableObservations {
    fn record(&mut self, id: RenderObservationId) -> Result<(), RenderObservationStripError> {
        let Ok(index) = usize::try_from(id.index()) else {
            return Err(RenderObservationStripError::OutOfRange {
                id,
                expected_count: self.reachable.len(),
            });
        };
        let Some(reachable) = self.reachable.get_mut(index) else {
            return Err(RenderObservationStripError::OutOfRange {
                id,
                expected_count: self.reachable.len(),
            });
        };
        // A marker met twice is not refused here. Two occurrences of one cell
        // are a duplicate only if both can happen, and that is a question about
        // the structure this walk cannot see: a return specialised into the
        // arms of a conditional is written twice and performed once. The seal
        // asks it, over the same tree, where the region tree is in hand.
        if *reachable {
            return Ok(());
        }
        *reachable = true;
        Ok(())
    }
}

fn strip_expr_observations(expr: &mut CExpr) {
    // A loop rather than one step: this also strips an audit that failed,
    // whose tree is not known to be canonical.
    while let CExpr::Observed { expr: inner, .. } = expr {
        *expr = std::mem::replace(inner.as_mut(), CExpr::IntLit(0));
    }
    match expr {
        CExpr::Observed { .. } => unreachable!("all leading observations were stripped"),
        CExpr::Unary { operand, .. }
        | CExpr::Cast { expr: operand, .. }
        | CExpr::Sizeof(operand)
        | CExpr::AddrOf(operand)
        | CExpr::Deref(operand)
        | CExpr::Paren(operand)
        | CExpr::Noted { expr: operand, .. } => strip_expr_observations(operand),
        CExpr::Binary { left, right, .. } => {
            strip_expr_observations(left);
            strip_expr_observations(right);
        }
        CExpr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            strip_expr_observations(cond);
            strip_expr_observations(then_expr);
            strip_expr_observations(else_expr);
        }
        CExpr::Call { func, args, .. } => {
            strip_expr_observations(func);
            for arg in args {
                strip_expr_observations(arg);
            }
        }
        CExpr::Subscript { base, index } => {
            strip_expr_observations(base);
            strip_expr_observations(index);
        }
        CExpr::Member { base, .. } | CExpr::PtrMember { base, .. } => {
            strip_expr_observations(base);
        }
        CExpr::Comma(items) => {
            for item in items {
                strip_expr_observations(item);
            }
        }
        CExpr::IntLit(_)
        | CExpr::UIntLit(_)
        | CExpr::FloatLit(..)
        | CExpr::StringLit(_)
        | CExpr::CharLit(_)
        | CExpr::Var(_)
        | CExpr::External { .. }
        | CExpr::DataObject { .. }
        | CExpr::SizeofType(_) => {}
    }
}

fn inspect_stmt_observations<E>(
    stmt: &CStmt,
    inspect: &mut impl FnMut(RenderObservationId, RenderObservationNode<'_>) -> Result<(), E>,
) -> Result<(), E> {
    if let CStmt::Observed { ids, stmt } = stmt {
        for id in ids.iter() {
            inspect(id, RenderObservationNode::Stmt(stmt))?;
        }
        return inspect_stmt_observations(stmt, inspect);
    }
    match stmt {
        CStmt::Observed { .. } => unreachable!("handled before semantic statement"),
        CStmt::Expr(expr) => inspect_expr_observations(expr, inspect)?,
        CStmt::Decl { init, .. } | CStmt::Return(init) => {
            if let Some(expr) = init {
                inspect_expr_observations(expr, inspect)?;
            }
        }
        CStmt::Block(stmts) => {
            for stmt in stmts {
                inspect_stmt_observations(stmt, inspect)?;
            }
        }
        CStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            inspect_expr_observations(cond, inspect)?;
            inspect_stmt_observations(then_body, inspect)?;
            if let Some(else_body) = else_body {
                inspect_stmt_observations(else_body, inspect)?;
            }
        }
        CStmt::While { cond, body } => {
            inspect_expr_observations(cond, inspect)?;
            inspect_stmt_observations(body, inspect)?;
        }
        CStmt::DoWhile { body, cond } => {
            inspect_stmt_observations(body, inspect)?;
            inspect_expr_observations(cond, inspect)?;
        }
        CStmt::For {
            init,
            cond,
            update,
            body,
        } => {
            if let Some(init) = init {
                inspect_stmt_observations(init, inspect)?;
            }
            if let Some(cond) = cond {
                inspect_expr_observations(cond, inspect)?;
            }
            if let Some(update) = update {
                inspect_expr_observations(update, inspect)?;
            }
            inspect_stmt_observations(body, inspect)?;
        }
        CStmt::Switch {
            expr,
            cases,
            default,
        } => {
            inspect_expr_observations(expr, inspect)?;
            for case in cases {
                inspect_expr_observations(&case.value, inspect)?;
                for stmt in &case.body {
                    inspect_stmt_observations(stmt, inspect)?;
                }
            }
            if let Some(default) = default {
                for stmt in default {
                    inspect_stmt_observations(stmt, inspect)?;
                }
            }
        }
        CStmt::Empty
        | CStmt::Break
        | CStmt::Continue
        | CStmt::Goto(_)
        | CStmt::Label(_)
        | CStmt::Comment(_) => {}
        CStmt::Gap(marker) => {
            for expr in &marker.passed {
                inspect_expr_observations(expr, inspect)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn strip_stmt_observations(stmt: &mut CStmt) {
    // A loop rather than one step: this also strips an audit that failed,
    // whose tree is not known to be canonical.
    while let CStmt::Observed { stmt: inner, .. } = stmt {
        *stmt = std::mem::replace(inner.as_mut(), CStmt::Empty);
    }
    match stmt {
        CStmt::Observed { .. } => unreachable!("all leading observations were stripped"),
        CStmt::Expr(expr) => strip_expr_observations(expr),
        CStmt::Decl { init, .. } | CStmt::Return(init) => {
            if let Some(expr) = init {
                strip_expr_observations(expr);
            }
        }
        CStmt::Block(stmts) => {
            for stmt in stmts {
                strip_stmt_observations(stmt);
            }
        }
        CStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            strip_expr_observations(cond);
            strip_stmt_observations(then_body);
            if let Some(else_body) = else_body {
                strip_stmt_observations(else_body);
            }
        }
        CStmt::While { cond, body } => {
            strip_expr_observations(cond);
            strip_stmt_observations(body);
        }
        CStmt::DoWhile { body, cond } => {
            strip_stmt_observations(body);
            strip_expr_observations(cond);
        }
        CStmt::For {
            init,
            cond,
            update,
            body,
        } => {
            if let Some(init) = init {
                strip_stmt_observations(init);
            }
            if let Some(cond) = cond {
                strip_expr_observations(cond);
            }
            if let Some(update) = update {
                strip_expr_observations(update);
            }
            strip_stmt_observations(body);
        }
        CStmt::Switch {
            expr,
            cases,
            default,
        } => {
            strip_expr_observations(expr);
            for case in cases {
                strip_expr_observations(&mut case.value);
                for stmt in &mut case.body {
                    strip_stmt_observations(stmt);
                }
            }
            if let Some(default) = default {
                for stmt in default {
                    strip_stmt_observations(stmt);
                }
            }
        }
        CStmt::Empty
        | CStmt::Break
        | CStmt::Continue
        | CStmt::Goto(_)
        | CStmt::Label(_)
        | CStmt::Comment(_) => {}
        CStmt::Gap(marker) => marker.passed.iter_mut().for_each(strip_expr_observations),
    }
}

/// The unsigned value of an integer literal, ignoring any cast around it.
pub(crate) fn literal_value(expr: &CExpr) -> Option<u64> {
    match expr {
        CExpr::Observed { expr, .. } => literal_value(expr),
        CExpr::UIntLit(value) => Some(*value),
        CExpr::IntLit(value) => u64::try_from(*value).ok(),
        CExpr::Paren(inner) | CExpr::Cast { expr: inner, .. } => literal_value(inner),
        _ => None,
    }
}

#[cfg(test)]
impl RenderObservationId {
    pub(crate) const fn from_index(index: u32) -> Self {
        Self(index)
    }
}

#[cfg(test)]
impl CExpr {
    /// Attach one observation to this exact occurrence, outside any it
    /// already carries.
    pub(crate) fn observe_one(id: RenderObservationId, expr: CExpr) -> Self {
        Self::observe_all([id], expr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names a fixture in this module declares.
    fn test_table() -> std::cell::RefCell<crate::symbol::SymbolTable> {
        std::cell::RefCell::new(crate::symbol::SymbolTable::new())
    }

    /// A gap's passed arguments are the statement's expressions and types, read and rewritten alike.
    #[test]
    fn a_gap_s_passed_arguments_are_its_expressions_and_types() {
        let word = r2types::CTypeLike::Int {
            bits: 64,
            signedness: r2types::Signedness::Unsigned,
        };
        let mut gap = CStmt::Gap(GapMarker {
            kind: GapKind::ValuesNotRendered,
            origin: "test".to_owned(),
            block_addr: 0x1000,
            op_idx: 0,
            ops: 1,
            passed: vec![CExpr::cast(word.clone(), CExpr::IntLit(5))],
        });
        let (mut exprs, mut types) = (0, Vec::new());
        gap.visit_exprs(&mut |_| exprs += 1);
        gap.visit_types(&mut |ty| types.push(ty.clone()));
        assert_eq!((exprs, types), (1, vec![word]));
        gap.visit_types_mut(&mut |ty| *ty = r2types::CTypeLike::Void);
        let passed = |gap: &CStmt| match gap {
            CStmt::Gap(marker) => marker.passed.clone(),
            _ => Vec::new(),
        };
        let void = CExpr::cast(r2types::CTypeLike::Void, CExpr::IntLit(5));
        assert_eq!(passed(&gap), vec![void]);
        gap.visit_exprs_mut(&mut |expr| *expr = CExpr::IntLit(7));
        assert_eq!(passed(&gap), vec![CExpr::IntLit(7)]);
    }

    /// `main` is spelled only for a prototype C allows it; plain `char` is not
    /// `int8_t`, and a 64-bit count is not `int`.
    #[test]
    fn main_keeps_its_name_only_for_a_prototype_c_allows() {
        let int = r2types::CTypeLike::Int {
            bits: 32,
            signedness: r2types::Signedness::Signed,
        };
        let strings = |element: CType| {
            r2types::CTypeLike::Pointer(Box::new(r2types::CTypeLike::Pointer(Box::new(element))))
        };
        let char_ = r2types::CTypeLike::plain_char(Some(true));
        let int8 = r2types::CTypeLike::Int {
            bits: 8,
            signedness: r2types::Signedness::Signed,
        };
        let word = r2types::CTypeLike::Int {
            bits: 64,
            signedness: r2types::Signedness::Unsigned,
        };
        assert!(main_may_have(&int, Some(&[])));
        assert!(main_may_have(&int, None));
        assert!(main_may_have(
            &int,
            Some(&[int.clone(), strings(char_.clone())])
        ));
        assert!(main_may_have(
            &int,
            Some(&[int.clone(), strings(char_.clone()), strings(char_.clone())])
        ));
        assert!(!main_may_have(&int, Some(&[int.clone(), strings(int8)])));
        assert!(!main_may_have(&word, Some(&[])));
        assert!(!main_may_have(&int, Some(&[word, strings(char_)])));
        // A typedef is its target, `int` included; `char` alone stays a name.
        let named_int = CType::named("int", int.clone());
        assert!(main_may_have(&named_int, Some(&[])));
        assert!(!main_may_have(&CType::named("char", int), Some(&[])));
    }

    /// An import is spelled the way the linker knows it; a defined symbol is
    /// not, because its definition is rendered here under the same spelling.
    #[test]
    fn an_import_loses_the_flag_namespace_and_a_defined_symbol_keeps_it() {
        assert_eq!(c_identifier("sym.imp.__stack_chk_fail"), "__stack_chk_fail");
        assert_eq!(c_identifier("imp.__memcpy_chk"), "__memcpy_chk");
        assert_eq!(c_identifier("sym._rotl32"), "sym__rotl32");
        assert_eq!(c_identifier("sym.imp."), "_");
        assert_eq!(c_identifier("7up"), "_7up");
    }

    #[test]
    fn test_type_display() {
        assert_eq!(CType::Void.to_string(), "void");
        assert_eq!(CType::i32().to_string(), "int32_t");
        assert_eq!(CType::u64().to_string(), "uint64_t");
        assert_eq!(CType::ptr(CType::i32()).to_string(), "int32_t*");
    }

    #[test]
    fn test_expr_creation() {
        let symbols = test_table();
        let a = CExpr::var(crate::symbol::declare(&symbols, "a"));
        let b = CExpr::var(crate::symbol::declare(&symbols, "b"));
        let sum = CExpr::binary(BinaryOp::Add, a, b);

        if let CExpr::Binary { op, left, right } = sum {
            assert_eq!(op, BinaryOp::Add);
            assert_eq!(*left, CExpr::var(crate::symbol::declare(&symbols, "a")));
            assert_eq!(*right, CExpr::var(crate::symbol::declare(&symbols, "b")));
        } else {
            panic!("Expected Binary expression");
        }
    }

    #[test]
    fn test_stmt_creation() {
        let symbols = test_table();
        let stmt = CStmt::if_stmt(
            CExpr::var(crate::symbol::declare(&symbols, "x")),
            CStmt::ret(Some(CExpr::int(1))),
            Some(CStmt::ret(Some(CExpr::int(0)))),
        );

        if let CStmt::If {
            cond,
            then_body: _,
            else_body,
        } = stmt
        {
            assert_eq!(cond, CExpr::var(crate::symbol::declare(&symbols, "x")));
            assert!(else_body.is_some());
        } else {
            panic!("Expected If statement");
        }
    }

    #[test]
    fn test_expr_visit_traverses_all_nodes() {
        let symbols = test_table();
        let expr = CExpr::binary(
            BinaryOp::Add,
            CExpr::var(crate::symbol::declare(&symbols, "a")),
            CExpr::call(
                CExpr::var(crate::symbol::declare(&symbols, "f")),
                vec![
                    CExpr::int(1),
                    CExpr::var(crate::symbol::declare(&symbols, "b")),
                ],
            ),
        );
        let mut vars = Vec::new();
        expr.visit(&mut |node| {
            if let CExpr::Var(name) = node {
                vars.push(*name);
            }
        });
        assert!(vars.iter().any(|v| symbols.borrow().name(*v) == "a"));
        assert!(vars.iter().any(|v| symbols.borrow().name(*v) == "f"));
        assert!(vars.iter().any(|v| symbols.borrow().name(*v) == "b"));
    }

    #[test]
    fn test_expr_map_children_updates_direct_children() {
        let symbols = test_table();
        let expr = CExpr::binary(
            BinaryOp::Add,
            CExpr::var(crate::symbol::declare(&symbols, "a")),
            CExpr::int(1),
        );
        let mut mapper = |child: CExpr| match child {
            CExpr::Var(name) if name == crate::symbol::declare(&symbols, "a") => {
                CExpr::var(crate::symbol::declare(&symbols, "x"))
            }
            other => other,
        };
        let rewritten = expr.map_children(&mut mapper);
        let CExpr::Binary { left, .. } = rewritten else {
            panic!("expected binary expression");
        };
        assert_eq!(*left, CExpr::var(crate::symbol::declare(&symbols, "x")));
    }

    #[test]
    fn observations_survive_recursive_expression_rewrites() {
        fn rewrite(expr: CExpr) -> CExpr {
            let expr = expr.map_children(&mut rewrite);
            match expr {
                CExpr::IntLit(1) => CExpr::IntLit(2),
                other => other,
            }
        }

        let mut owner = RenderObservationOwner::new();
        let (id, observed_one) = owner
            .observe_expr(CExpr::IntLit(1))
            .expect("allocate observation");
        let rewritten = rewrite(CExpr::binary(BinaryOp::Add, observed_one, CExpr::IntLit(1)));
        assert_eq!(
            rewritten,
            CExpr::binary(
                BinaryOp::Add,
                CExpr::observe_one(id, CExpr::IntLit(2)),
                CExpr::IntLit(2),
            )
        );
    }

    #[test]
    fn semantic_clones_drop_occurrence_owned_observations() {
        let mut owner = RenderObservationOwner::new();
        let (_, left) = owner
            .observe_expr(CExpr::IntLit(1))
            .expect("left observation");
        let (_, right) = owner
            .observe_expr(CExpr::IntLit(2))
            .expect("right observation");
        let source = CExpr::binary(BinaryOp::Add, left, right);
        assert_eq!(
            source.clone_without_render_observations(),
            CExpr::binary(BinaryOp::Add, CExpr::IntLit(1), CExpr::IntLit(2))
        );
        let mut function =
            CFunction::new("fold", CType::Void).with_body(vec![CStmt::Expr(CExpr::IntLit(3))]);
        let reachable = strip_render_observations(&mut function, owner.expected_count())
            .expect("eliminated observations remain unaccounted");
        assert_eq!(reachable.ids().count(), 0);
        assert_eq!(function.body, vec![CStmt::Expr(CExpr::IntLit(3))]);
    }

    #[test]
    fn stripping_reports_only_reachable_observations_and_restores_the_ast() {
        let mut plain = CFunction::new(
            "observed",
            CType::Int {
                bits: 32,
                signedness: r2types::Signedness::Signed,
            },
        )
        .with_body(vec![CStmt::Block(vec![CStmt::Expr(CExpr::binary(
            BinaryOp::Add,
            CExpr::IntLit(1),
            CExpr::IntLit(2),
        ))])]);
        let expected = plain.clone();
        let mut owner = RenderObservationOwner::new();
        let (nested_expr_id, nested_expr) = owner
            .observe_expr(CExpr::IntLit(1))
            .expect("allocate nested expression observation");
        let (expr_id, expr) = owner
            .observe_expr(CExpr::binary(BinaryOp::Add, nested_expr, CExpr::IntLit(2)))
            .expect("allocate expression observation");
        let (stmt_id, stmt) = owner
            .observe_stmt(CStmt::Block(vec![CStmt::Expr(expr)]))
            .expect("allocate statement observation");
        let (dropped_id, dropped_stmt) = owner
            .observe_stmt(CStmt::Expr(CExpr::IntLit(99)))
            .expect("allocate dropped observation");
        plain.body = vec![stmt, dropped_stmt];

        plain.body.pop();
        let reachable = strip_render_observations(&mut plain, owner.expected_count())
            .expect("valid observation domain");

        assert_eq!(
            reachable.ids().collect::<Vec<_>>(),
            vec![nested_expr_id, expr_id, stmt_id],
            "dense-ID order is independent of AST traversal order"
        );
        assert!(!reachable.contains(dropped_id));
        assert_eq!(plain, expected);
        assert_eq!(expr_id.index(), 1);
    }

    #[test]
    fn observations_are_rejected_by_serde_until_the_boundary_strips_them() {
        let mut owner = RenderObservationOwner::new();
        let (id, stmt) = owner
            .observe_stmt(CStmt::Expr(CExpr::IntLit(1)))
            .expect("allocate observation");
        let mut function = CFunction::new("observed", CType::Void).with_body(vec![stmt]);

        assert!(serde_json::to_string(&function).is_err());
        assert!(
            serde_json::from_str::<CStmt>(
                r#"{"Observed":{"ids":[0],"stmt":{"Expr":{"IntLit":1}}}}"#,
            )
            .is_err()
        );

        let reachable = strip_render_observations(&mut function, owner.expected_count())
            .expect("valid observation domain");
        assert_eq!(reachable.ids().collect::<Vec<_>>(), vec![id]);
        let stripped = serde_json::to_string(&function).expect("serialize stripped AST");
        assert!(!stripped.contains("Observed"));
    }

    /// A marker written twice is not refused here.
    ///
    /// Two occurrences of one cell are a duplicate only when both can happen,
    /// and that is a question about the structure the walk cannot see. The
    /// seal asks it, where the region tree is in hand.
    #[test]
    fn stripping_admits_a_repeated_observation_for_the_seal_to_judge() {
        let duplicate = RenderObservationId::from_index(0);
        let mut duplicate_function =
            CFunction::new("duplicate", CType::Void).with_body(vec![CStmt::observe_one(
                duplicate,
                CStmt::Expr(CExpr::observe_one(duplicate, CExpr::IntLit(1))),
            )]);
        let reachable = strip_render_observations(&mut duplicate_function, 1)
            .expect("a repeat is not a strip failure");
        assert_eq!(reachable.ids().collect::<Vec<_>>(), vec![duplicate]);
    }

    #[test]
    fn stripping_rejects_out_of_range_observations_without_mutation() {
        let out_of_range = RenderObservationId::from_index(1);
        let mut out_of_range_function = CFunction::new("range", CType::Void)
            .with_body(vec![CStmt::observe_one(out_of_range, CStmt::Empty)]);
        let out_of_range_before = out_of_range_function.clone();
        assert_eq!(
            strip_render_observations(&mut out_of_range_function, 1),
            Err(RenderObservationStripError::OutOfRange {
                id: out_of_range,
                expected_count: 1,
            })
        );
        assert_eq!(out_of_range_function, out_of_range_before);

        #[cfg(target_pointer_width = "64")]
        {
            let mut empty = CFunction::new("large", CType::Void);
            let expected_count = usize::try_from(u64::from(u32::MAX) + 1).unwrap();
            assert_eq!(
                strip_render_observations(&mut empty, expected_count),
                Err(RenderObservationStripError::DomainTooLarge { expected_count })
            );
        }
    }
}

#[cfg(test)]
mod cast_collapse {
    use super::*;

    fn u(bits: u32) -> CType {
        CType::Int {
            bits,
            signedness: r2types::Signedness::Unsigned,
        }
    }

    fn i(bits: u32) -> CType {
        CType::Int {
            bits,
            signedness: r2types::Signedness::Signed,
        }
    }

    fn ptr() -> CType {
        CType::Pointer(Box::new(u(8)))
    }

    fn leaf() -> CExpr {
        CExpr::UIntLit(0)
    }

    /// Build a chain without any collapsing, outermost type first.
    fn raw(types: &[(CType, CastRole)]) -> CExpr {
        types
            .iter()
            .rev()
            .fold(leaf(), |acc, (ty, role)| CExpr::Cast {
                ty: ty.clone(),
                expr: Box::new(acc),
                role: *role,
            })
    }

    /// Build a chain through the constructor, outermost type last applied.
    fn built(types: &[(CType, CastRole)]) -> CExpr {
        types.iter().rev().fold(leaf(), |acc, (ty, role)| {
            CExpr::cast_with_role(ty.clone(), acc, *role)
        })
    }

    /// The cast types of a chain, outermost first.
    fn spine(expr: &CExpr) -> Vec<CType> {
        let mut out = Vec::new();
        let mut cursor = expr;
        while let CExpr::Cast {
            ty, expr: inner, ..
        } = cursor.unobserved()
        {
            out.push(ty.clone());
            cursor = inner;
        }
        out
    }

    fn conv(types: &[CType]) -> Vec<(CType, CastRole)> {
        types
            .iter()
            .cloned()
            .map(|t| (t, CastRole::Conversion))
            .collect()
    }

    /// Apply one C conversion to a value held at `width` bits with `signed`
    /// interpretation, returning the new bits and type.
    fn convert(bits: u128, width: u32, signed: bool, to: &CType) -> (u128, u32, bool) {
        let (to_bits, to_signed) = match to {
            CType::Int { bits, signedness } => (*bits, *signedness == r2types::Signedness::Signed),
            // C11 6.3.1.2: a conversion to _Bool is whether the value compares unequal to 0.
            CType::Bool => return (u128::from(bits != 0), 8, false),
            _ => unreachable!("only integer conversions are evaluated"),
        };
        let mask = |w: u32| {
            if w >= 128 {
                u128::MAX
            } else {
                (1u128 << w) - 1
            }
        };
        let value = if to_bits <= width {
            bits & mask(to_bits)
        } else if signed && (bits >> (width - 1)) & 1 == 1 {
            (bits | !mask(width)) & mask(to_bits)
        } else {
            bits & mask(width)
        };
        (value, to_bits, to_signed)
    }

    /// Evaluate a chain over one input, innermost cast first.
    fn eval(chain: &[CType], input: u128, source: &CType) -> u128 {
        let (mut bits, mut width, mut signed) = match source {
            CType::Int {
                bits: w,
                signedness,
            } => (input, *w, *signedness == r2types::Signedness::Signed),
            _ => unreachable!(),
        };
        for ty in chain.iter().rev() {
            let (b, w, s) = convert(bits, width, signed, ty);
            bits = b;
            width = w;
            signed = s;
        }
        bits
    }

    /// Every input of the source width agrees between the two chains.
    fn agrees(before: &[CType], after: &[CType], source: &CType) {
        let width = match source {
            CType::Int { bits, .. } => *bits,
            _ => unreachable!(),
        };
        for input in 0..(1u128 << width) {
            let a = eval(before, input, source);
            let b = eval(after, input, source);
            assert_eq!(
                a, b,
                "chains disagree on input {input:#x} of {source:?}: {before:?} gave {a:#x}, {after:?} gave {b:#x}"
            );
        }
    }

    /// Every collapse `cast_with_role` makes over integer and `_Bool` conversions, against C's
    /// conversion rules: each chain of two and three conversions, every 8- and 16-bit source (R1d).
    #[test]
    fn every_collapse_is_the_conversion_chain_it_replaces() {
        let types = [
            u(8),
            i(8),
            u(16),
            i(16),
            u(32),
            i(32),
            u(64),
            i(64),
            CType::Bool,
        ];
        let pairs = types
            .iter()
            .flat_map(|a| types.iter().map(move |b| vec![a.clone(), b.clone()]));
        let pairs: Vec<Vec<CType>> = pairs.collect();
        let triples = pairs.iter().flat_map(|pair| {
            types
                .iter()
                .map(move |c| [pair.as_slice(), std::slice::from_ref(c)].concat())
        });
        let chains: Vec<Vec<CType>> = pairs.iter().cloned().chain(triples).collect();
        for chain in &chains {
            let collapsed = spine(&built(&conv(chain)));
            if &collapsed == chain {
                continue;
            }
            for source in [u(8), i(8), u(16), i(16)] {
                agrees(chain, &collapsed, &source);
            }
        }
    }

    #[test]
    fn same_type_says_it_once() {
        let collapsed = built(&conv(&[u(32), u(32)]));
        assert_eq!(spine(&collapsed), vec![u(32)]);
    }

    #[test]
    fn a_narrowing_absorbs_the_conversion_beneath_it() {
        for (outer, inner) in [
            (u(32), u(64)),
            (u(16), u(32)),
            (u(32), u(32)),
            (i(32), u(32)),
            (u(32), i(64)),
            (u(8), u(64)),
        ] {
            let collapsed = built(&conv(&[outer.clone(), inner.clone()]));
            assert_eq!(
                spine(&collapsed),
                vec![outer.clone()],
                "({outer:?})({inner:?}) should be one conversion"
            );
            for source in [u(8), i(8)] {
                agrees(
                    &[outer.clone(), inner.clone()],
                    std::slice::from_ref(&outer),
                    &source,
                );
            }
        }
    }

    #[test]
    fn widening_is_transitive() {
        let before = [u(64), u(32), u(8)];
        let collapsed = built(&conv(&before));
        assert_eq!(spine(&collapsed), vec![u(64), u(8)]);
        for source in [u(8), i(8)] {
            agrees(&before, &[u(64), u(8)], &source);
        }
        let signed = [i(64), i(32), i(8)];
        assert_eq!(spine(&built(&conv(&signed))), vec![i(64), i(8)]);
        for source in [u(8), i(8)] {
            agrees(&signed, &[i(64), i(8)], &source);
        }
    }

    #[test]
    fn a_pointer_round_trip_is_the_pointer() {
        let chain = built(&[
            (ptr(), CastRole::PointerWidthStep),
            (u(64), CastRole::PointerWidthStep),
            (ptr(), CastRole::PointerWidthStep),
        ]);
        assert_eq!(spine(&chain), vec![ptr()]);
    }

    // ---- the shapes that must not collapse ----

    #[test]
    fn a_widening_of_a_narrowing_stays_two() {
        // `(uint64_t)(uint32_t)x` truncates and then widens. It is not
        // `(uint64_t)x`, and it is how a thirty-two bit machine write reaches
        // the C.
        let before = [u(64), u(32)];
        assert_eq!(spine(&built(&conv(&before))), vec![u(64), u(32)]);
        // A signed source exhibits it: `(uint32_t)` of a negative `int16_t`
        // keeps the sign bits only up to thirty-two, and the widening then
        // zero-fills, where converting straight to `uint64_t` sign-fills.
        let mut differs = false;
        for input in 0..(1u128 << 16) {
            if eval(&before, input, &i(16)) != eval(&[u(64)], input, &i(16)) {
                differs = true;
                break;
            }
        }
        assert!(differs, "the rule would have been sound after all");
        // With an unsigned source narrower than the inner cast the two do
        // agree, which is why the collapse needs the operand's type and is
        // not stated on the cast types alone.
        agrees(&before, &[u(64)], &u(8));
    }

    #[test]
    fn a_widening_over_a_signed_narrowing_keeps_its_middle_step() {
        // `(uint64_t)(uint32_t)(int8_t)e` is not `(uint64_t)(int8_t)e`: the
        // first stops sign-extending at thirty-two bits.
        let before = [u(64), u(32), i(8)];
        assert_eq!(spine(&built(&conv(&before))), vec![u(64), u(32), i(8)]);
        let mut differs = false;
        for input in 0..(1u128 << 8) {
            if eval(&before, input, &u(8)) != eval(&[u(64), i(8)], input, &u(8)) {
                differs = true;
                break;
            }
        }
        assert!(
            differs,
            "the signedness condition would have been unnecessary"
        );
    }

    #[test]
    fn a_recorded_address_width_step_is_never_dropped() {
        // `(uint32_t)(uint64_t)p` narrows a pointer through its own width.
        // Dropping the step leaves `-Wpointer-to-int-cast`, a hard error under
        // the corpus flags, which is the whole reason the step is recorded.
        let chain = built(&[
            (u(32), CastRole::Conversion),
            (u(64), CastRole::PointerWidthStep),
            (ptr(), CastRole::PointerWidthStep),
        ]);
        assert_eq!(spine(&chain), vec![u(32), u(64), ptr()]);
        // The same widths with an ordinary conversion in the middle do
        // collapse, so it is the recording that makes the difference.
        let unmarked = built(&[
            (u(32), CastRole::Conversion),
            (u(64), CastRole::Conversion),
            (u(32), CastRole::Conversion),
        ]);
        assert_eq!(spine(&unmarked), vec![u(32)]);
    }

    #[test]
    fn collapsing_is_idempotent() {
        for types in [
            vec![u(64), u(32), u(64), u(32)],
            vec![u(64), u(32), u(8)],
            vec![u(64), i(64), i(32), u(32)],
        ] {
            let once = built(&conv(&types));
            let twice = built(&conv(&spine(&once)));
            assert_eq!(
                spine(&once),
                spine(&twice),
                "{types:?} is not a fixed point"
            );
            let raw_chain = raw(&conv(&types));
            assert_eq!(
                spine(&raw_chain),
                types,
                "the raw builder must not collapse"
            );
            for source in [u(8), i(8)] {
                agrees(&types, &spine(&once), &source);
            }
        }
    }

    /// A note and an observation print as the expression they hold: its precedence, its types.
    #[test]
    fn a_note_reads_as_the_expression_it_holds() {
        let sum = || {
            let cast = CExpr::cast(u(32), CExpr::IntLit(1));
            CExpr::binary(BinaryOp::Add, cast, CExpr::IntLit(2))
        };
        let mut noted = CExpr::Noted {
            expr: Box::new(sum()),
            note: "text".to_owned(),
        };
        assert_eq!(noted.precedence(), sum().precedence());
        let mut seen = Vec::new();
        noted.visit_types_mut(&mut |ty| seen.push(std::mem::replace(ty, u(64))));
        assert_eq!(seen, [u(32)]);
        noted.visit_types_mut(&mut |ty| assert_eq!(*ty, u(64)));
    }
}
