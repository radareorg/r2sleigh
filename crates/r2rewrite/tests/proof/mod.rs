//! The Z3 encoding of terms, the twin of `r2rewrite::eval`.
//!
//! A term of width `w` is a bit-vector of `w` bits. A Bool-typed term is a
//! bit-vector of its storage width holding 0 or 1; a Bool-typed variable is
//! `ite(b, 1, 0)` over a fresh Boolean, which is the invariant every boolean
//! producer in the machine maintains. Memory is one uninterpreted array per
//! address width and cell width, so two reads of one address at one width are
//! one value and nothing else is assumed. A placed object's address is its
//! frame base plus its offset, over one fresh bit-vector per frame base, and
//! every certificate the arena carries becomes a hypothesis: a leaf holding a
//! frame position equals that base plus that position, and a walked pointer
//! equals its entry value plus the counter times the stride. Every rule's
//! equivalence is checked by asserting the hypotheses and `before != after`
//! and requiring Unsat.

#![allow(
    dead_code,
    reason = "shared by several test binaries, each using a subset"
)]

use r2rewrite::{ObjectPlacement, TermArena, TermId, TermKind};
use r2ssa::{
    MachineArithmeticFlagOp, MachineArithmeticOp, MachineBitwiseOp, MachineBooleanOp,
    MachineCastKind, MachineComparisonOp, MachineOvershiftBehavior, MachineShiftKind,
    MachineSignedness, MachineType, ObjectId, StackAddressBase,
};
use rustc_hash::FxHashMap;
use z3::Sort;
use z3::ast::{Array, BV, Bool};

pub(crate) struct Encoder<'a> {
    arena: &'a TermArena,
    variables: FxHashMap<(u32, MachineType), BV>,
    memo: FxHashMap<TermId, BV>,
    /// `leaf == definition` for every defined leaf the encoding met, and the
    /// certificate equations of every stack-rooted or walked leaf: the
    /// hypotheses under which a certificate-aware rule is an equivalence, to
    /// be asserted beside the negated equation.
    hypotheses: Vec<Bool>,
    memories: FxHashMap<(u32, u32), Array>,
    frames: FxHashMap<(StackAddressBase, u32), BV>,
}

fn zero(width: u32) -> BV {
    BV::from_u64(0, width)
}

fn one(width: u32) -> BV {
    BV::from_u64(1, width)
}

fn resize(bv: &BV, width: u32) -> BV {
    let have = bv.get_size();
    if have < width {
        bv.zero_ext(width - have)
    } else if have > width {
        bv.extract(width - 1, 0)
    } else {
        bv.clone()
    }
}

fn as_bool(bv: &BV) -> Bool {
    bv.eq(zero(bv.get_size())).not()
}

fn from_bool(b: &Bool, width: u32) -> BV {
    b.ite(&one(width), &zero(width))
}

impl<'a> Encoder<'a> {
    pub(crate) fn new(arena: &'a TermArena) -> Self {
        Self {
            arena,
            variables: FxHashMap::default(),
            memo: FxHashMap::default(),
            hypotheses: Vec::new(),
            memories: FxHashMap::default(),
            frames: FxHashMap::default(),
        }
    }

    /// The frame base `base` at `width` bits.
    fn frame(&mut self, base: StackAddressBase, width: u32) -> BV {
        self.frames
            .entry((base, width))
            .or_insert_with(|| BV::new_const(format!("frame_{base:?}_{width}"), width))
            .clone()
    }

    /// The cell of `width` bits at `address`.
    fn select(&mut self, address: &BV, width: u32) -> BV {
        let address_width = address.get_size();
        let memory = self
            .memories
            .entry((address_width, width))
            .or_insert_with(|| {
                Array::new_const(
                    format!("memory_{address_width}_{width}"),
                    &Sort::bitvector(address_width),
                    &Sort::bitvector(width),
                )
            })
            .clone();
        memory
            .select(address)
            .as_bv()
            .expect("a cell is a bit-vector")
    }

    /// Where `object` sits, at `width` bits: its placement, or a fresh
    /// address when it has none.
    fn object_address(&mut self, object: ObjectId, ty: MachineType) -> BV {
        let width = ty.width_bits();
        match self.arena.placement(object) {
            Some(ObjectPlacement::Stack(root)) => {
                let frame = self.frame(root.base, width);
                frame.bvadd(BV::from_i64(root.offset, width))
            }
            Some(ObjectPlacement::Global(address)) => BV::from_u64(address, width),
            None => self.variable(0x4000_0000 | object.0, ty),
        }
    }

    pub(crate) fn hypotheses(&self) -> &[Bool] {
        &self.hypotheses
    }

    pub(crate) fn variables(&self) -> &FxHashMap<(u32, MachineType), BV> {
        &self.variables
    }

    fn variable(&mut self, index: u32, ty: MachineType) -> BV {
        if let Some(bv) = self.variables.get(&(index, ty)) {
            return bv.clone();
        }
        let width = ty.width_bits();
        let bv = match ty {
            MachineType::Bool { .. } => {
                let b = Bool::new_const(format!("b{index}_{width}"));
                from_bool(&b, width)
            }
            _ => BV::new_const(format!("v{index}_{width}"), width),
        };
        self.variables.insert((index, ty), bv.clone());
        bv
    }

    pub(crate) fn encode(&mut self, id: TermId) -> BV {
        if let Some(bv) = self.memo.get(&id) {
            return bv.clone();
        }
        let term = self.arena.term(id);
        let width = term.width_bits();
        let bv = match term.kind {
            TermKind::Variable(index) => {
                let bv = self.variable(index, term.ty);
                if let Some(definition) = self.arena.definition(id) {
                    let defined = self.encode(definition);
                    self.hypotheses.push(bv.eq(defined));
                }
                if let Some(root) = self.arena.stack_root(id) {
                    let frame = self.frame(root.base, width);
                    self.hypotheses
                        .push(bv.eq(frame.bvadd(BV::from_i64(root.offset, width))));
                }
                if let Some(walk) = self.arena.walk(id) {
                    let init = self.encode(walk.init);
                    let counter = self.encode(walk.counter);
                    let stride = BV::from_u64(walk.stride, width);
                    self.hypotheses
                        .push(bv.eq(init.bvadd(counter.bvmul(stride))));
                }
                bv
            }
            TermKind::ObjectAddress(object) => self.object_address(object, term.ty),
            TermKind::Load { address, .. } => {
                let address = self.encode(address);
                self.select(&address, width)
            }
            TermKind::Subscript { base, index } => {
                let base = self.encode(base);
                let index = self.encode(index);
                let stride = BV::from_u64(u64::from(width / 8), base.get_size());
                let address = base.bvadd(index.bvmul(stride));
                self.select(&address, width)
            }
            TermKind::Leaf(read) => self.variable(0x8000_0000 | read.expr.index() as u32, term.ty),
            TermKind::Opaque(expr) => {
                // A base node in a proof term is a free variable keyed by
                // its id; templates do not build these, but nothing forbids
                // a fixture from encoding a real term.
                self.variable(0x8000_0000 | expr.index() as u32, term.ty)
            }
            TermKind::Literal(bits) => BV::from_u64(bits.bits(), width),
            TermKind::Arithmetic { op, left, right } => {
                let l = self.encode(left);
                let r = self.encode(right);
                match op {
                    MachineArithmeticOp::Add => l.bvadd(r),
                    MachineArithmeticOp::Subtract => l.bvsub(r),
                    MachineArithmeticOp::Multiply => l.bvmul(r),
                }
            }
            TermKind::Negate(input) => self.encode(input).bvneg(),
            TermKind::Bitwise { op, left, right } => {
                let l = self.encode(left);
                let r = self.encode(right);
                match op {
                    MachineBitwiseOp::And => l.bvand(r),
                    MachineBitwiseOp::Or => l.bvor(r),
                    MachineBitwiseOp::Xor => l.bvxor(r),
                }
            }
            TermKind::BitwiseNot(input) => self.encode(input).bvnot(),
            TermKind::Boolean { op, left, right } => {
                let l = as_bool(&self.encode(left));
                let r = as_bool(&self.encode(right));
                let result = match op {
                    MachineBooleanOp::And => Bool::and(&[l, r]),
                    MachineBooleanOp::Or => Bool::or(&[l, r]),
                    MachineBooleanOp::Xor => l.eq(r).not(),
                };
                from_bool(&result, width)
            }
            TermKind::BooleanNot(input) => {
                let x = self.encode(input);
                from_bool(&as_bool(&x).not(), width)
            }
            TermKind::Shift {
                kind,
                overshift,
                value,
                count,
            } => {
                let v = self.encode(value);
                let c = self.encode(count);
                let count_width = c.get_size();
                let c_wide = if count_width < 64 {
                    c.zero_ext(64 - count_width)
                } else {
                    c
                };
                let c_wide = match overshift {
                    MachineOvershiftBehavior::MaskCount => {
                        c_wide.bvand(BV::from_u64(u64::from(width) - 1, 64))
                    }
                    _ => c_wide,
                };
                let over = c_wide.bvuge(BV::from_u64(u64::from(width), 64));
                let amount = resize(&c_wide, width);
                let sign_fill = v.bvashr(BV::from_u64(u64::from(width) - 1, width));
                match kind {
                    MachineShiftKind::Left => over.ite(&zero(width), &v.bvshl(amount)),
                    MachineShiftKind::LogicalRight => over.ite(&zero(width), &v.bvlshr(amount)),
                    MachineShiftKind::ArithmeticRight => {
                        let overflowed = match overshift {
                            MachineOvershiftBehavior::Zero => zero(width),
                            _ => sign_fill,
                        };
                        over.ite(&overflowed, &v.bvashr(amount))
                    }
                }
            }
            // Z3's own rotate, an oracle independent of `eval`'s shift-or definition.
            TermKind::Rotate { value, count } => {
                let v = self.encode(value);
                let c = self.encode(count);
                let c = c.bvurem(BV::from_u64(u64::from(width), c.get_size()));
                v.bvrotl(resize(&c, width))
            }
            TermKind::Compare {
                op,
                interpretation,
                left,
                right,
            } => {
                let l = self.encode(left);
                let r = self.encode(right);
                let result = match (op, interpretation) {
                    (MachineComparisonOp::Equal, _) => l.eq(r),
                    (MachineComparisonOp::NotEqual, _) => l.eq(r).not(),
                    (MachineComparisonOp::LessThan, MachineSignedness::Unsigned) => l.bvult(r),
                    (MachineComparisonOp::LessThanOrEqual, MachineSignedness::Unsigned) => {
                        l.bvule(r)
                    }
                    (MachineComparisonOp::LessThan, MachineSignedness::Signed) => l.bvslt(r),
                    (MachineComparisonOp::LessThanOrEqual, MachineSignedness::Signed) => l.bvsle(r),
                };
                from_bool(&result, width)
            }
            TermKind::Flag { op, left, right } => {
                let l = self.encode(left);
                let r = self.encode(right);
                let lw = l.get_size();
                let result = match op {
                    MachineArithmeticFlagOp::UnsignedCarry => {
                        let sum = l.zero_ext(1).bvadd(r.zero_ext(1));
                        sum.extract(lw, lw).eq(one(1))
                    }
                    MachineArithmeticFlagOp::SignedCarry => {
                        let exact = l.sign_ext(1).bvadd(r.sign_ext(1));
                        let wrapped = l.bvadd(r).sign_ext(1);
                        exact.eq(wrapped).not()
                    }
                    MachineArithmeticFlagOp::SignedBorrow => {
                        let exact = l.sign_ext(1).bvsub(r.sign_ext(1));
                        let wrapped = l.bvsub(r).sign_ext(1);
                        exact.eq(wrapped).not()
                    }
                };
                from_bool(&result, width)
            }
            TermKind::Cast { kind, input } => {
                let x = self.encode(input);
                let from = x.get_size();
                match kind {
                    MachineCastKind::ZeroExtend => x.zero_ext(width - from),
                    MachineCastKind::SignExtend => x.sign_ext(width - from),
                    MachineCastKind::BitReinterpret
                    | MachineCastKind::IntegerToAddress
                    | MachineCastKind::AddressToInteger => x,
                    MachineCastKind::IntegerToFloat
                    | MachineCastKind::FloatToInteger
                    | MachineCastKind::FloatToFloat => {
                        BV::new_const(format!("float{}_{width}", id.index()), width)
                    }
                }
            }
            // No rule rewrites a floating term, so each is an uninterpreted
            // symbol: a rule that touched one could not be proved.
            TermKind::FloatCast { .. }
            | TermKind::FloatArithmetic { .. }
            | TermKind::FloatUnary { .. }
            | TermKind::FloatCompare { .. } => {
                BV::new_const(format!("float{}_{width}", id.index()), width)
            }
            TermKind::Extract { input, lsb_bits } => {
                self.encode(input).extract(lsb_bits + width - 1, lsb_bits)
            }
            TermKind::Concat { high, low } => {
                let h = self.encode(high);
                let l = self.encode(low);
                h.concat(l)
            }
            TermKind::Select {
                condition,
                if_true,
                if_false,
            } => {
                let c = as_bool(&self.encode(condition));
                let t = self.encode(if_true);
                let f = self.encode(if_false);
                c.ite(&t, &f)
            }
        };
        assert_eq!(
            bv.get_size(),
            width,
            "encoding of {:?} has the wrong width",
            term
        );
        self.memo.insert(id, bv.clone());
        bv
    }
}
