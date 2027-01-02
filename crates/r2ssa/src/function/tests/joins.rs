//! What a join bounds of a word or a low byte that each way into it tested.

use super::*;

/// The address each way loads through, merged at the join; each way's own addresses; the value a low
/// byte is taken of.
const MERGED: u64 = 0x60;
const FIRST: u64 = 0x30;
const SECOND: u64 = 0x38;
const WHOLE: u64 = 0x70;
const OUT: u64 = 0x3680;
const JOIN: u64 = 0x3660;

/// Every value of a byte: nothing bounds it.
const ANY: Option<(u64, u64)> = Some((0, 0xff));

/// Two ways into a join and, where there is one, a loop back to it. A way is the operations up to its
/// compare and those after the branch on it.
#[derive(Clone)]
struct Shape {
    entry: Vec<R2ILOp>,
    ways: [(Vec<R2ILOp>, Vec<R2ILOp>); 2],
    join: Vec<R2ILOp>,
    back: Option<(Vec<R2ILOp>, Vec<R2ILOp>)>,
}

fn load(temp: u64, addr: Varnode, size: u32) -> R2ILOp {
    R2ILOp::Load {
        dst: make_unique(temp, size),
        space: SpaceId::Ram,
        addr,
        ordering: r2il::AccessOrdering::Plain,
    }
}

fn store(addr: u64) -> R2ILOp {
    R2ILOp::Store {
        space: SpaceId::Ram,
        addr: make_reg(addr, 8),
        val: make_const(1, 1),
        ordering: r2il::AccessOrdering::Plain,
    }
}

fn copy(dst: u64, src: Varnode) -> R2ILOp {
    R2ILOp::Copy {
        dst: make_reg(dst, 8),
        src,
    }
}

fn plus(dst: Varnode, a: Varnode, offset: u64) -> R2ILOp {
    let b = make_const(offset, 8);
    R2ILOp::IntAdd { dst, a, b }
}

/// `limit < byte`, whose branch leaves.
fn above(limit: u64, temp: u64, size: u32) -> R2ILOp {
    R2ILOp::IntLess {
        dst: make_unique(0x45, 1),
        a: make_const(limit, size),
        b: make_unique(temp, size),
    }
}

/// Load the byte at `base + offset` and compare it with `limit`.
fn guard(base: Varnode, offset: u64, limit: u64) -> Vec<R2ILOp> {
    let at = make_unique(0x40, 8);
    vec![
        plus(at.clone(), base, offset),
        load(0x42, at, 1),
        above(limit, 0x42, 1),
    ]
}

/// Load the byte at the merged address and `offset`, and widen it: the index that is measured.
fn index(offset: u64) -> Vec<R2ILOp> {
    let at = make_unique(0x50, 8);
    let widened = R2ILOp::IntZExt {
        dst: make_unique(0x58, 8),
        src: make_unique(0x52, 1),
    };
    vec![
        plus(at.clone(), make_reg(MERGED, 8), offset),
        load(0x52, at, 1),
        widened,
    ]
}

/// The way that loads through `address`: it guards `[address + offset]` with `limit`.
fn way(address: u64, offset: u64, limit: u64) -> (Vec<R2ILOp>, Vec<R2ILOp>) {
    let mut ops = vec![copy(MERGED, make_reg(address, 8))];
    ops.extend(guard(make_reg(MERGED, 8), offset, limit));
    (ops, vec![])
}

/// Both ways guard the byte 15 past their own address, against seven and nine.
fn both_guarded() -> Shape {
    Shape {
        entry: vec![],
        ways: [way(FIRST, 15, 7), way(SECOND, 15, 9)],
        join: index(15),
        back: None,
    }
}

/// The range of the widened index at the join.
fn index_range(shape: Shape) -> Option<(u64, u64)> {
    let branch = |target| R2ILOp::CBranch {
        target: make_const(target, 8),
        cond: make_unique(0x45, 1),
    };
    let to = |target| R2ILOp::Branch {
        target: make_const(target, 8),
    };
    let taken = |reg, target| R2ILOp::CBranch {
        target: make_const(target, 8),
        cond: make_reg(reg, 1),
    };
    let leave = R2ILOp::Return {
        target: make_reg(0x20, 8),
    };
    let block = |addr, ops: Vec<R2ILOp>, last: Option<R2ILOp>| R2ILBlock {
        addr,
        size: 0x10,
        ops: ops.into_iter().chain(last).collect(),
        ..Default::default()
    };
    let [(first, first_after), (second, second_after)] = shape.ways;
    let loops = shape.back.is_some();
    let mut blocks = vec![
        block(0x3600, shape.entry, Some(taken(0x48, 0x3640))),
        block(0x3610, first, Some(branch(OUT))),
        block(0x3620, first_after, Some(to(JOIN))),
        block(0x3640, second, Some(branch(OUT))),
        block(0x3650, second_after, Some(to(JOIN))),
        block(JOIN, shape.join, loops.then(|| taken(0x49, 0x3690))),
        block(0x3670, vec![], Some(leave.clone())),
        block(OUT, vec![], Some(leave)),
    ];
    if let Some((back, back_after)) = shape.back {
        blocks.push(block(0x3690, back, Some(branch(OUT))));
        blocks.push(block(0x36a0, back_after, Some(to(JOIN))));
    }
    let (arch, interface) = super::stack::custom_frame();
    let arch = crate::Arch::from(arch);
    let artifact = SsaArtifact::for_decompile_with_interface(&blocks, Some(&arch), interface)
        .expect("the shape builds");
    let graph = artifact.graph();
    let widened = (graph.insts.iter()).find(|inst| {
        matches!(
            inst.payload,
            crate::graph::InstPayload::Op(SSAOp::IntZExt { .. })
        ) && graph.block_id_for_addr(JOIN) == Some(inst.block)
    })?;
    artifact.facts().values.get(widened.output?)?.bounds()
}

#[test]
fn a_byte_each_way_guards_at_its_own_address_is_bounded_at_the_join() {
    assert_eq!(index_range(both_guarded()), Some((0, 9)));
    let mut swapped = both_guarded();
    swapped.ways.swap(0, 1);
    assert_eq!(index_range(swapped), Some((0, 9)));
}

#[test]
fn a_byte_at_an_address_from_above_both_ways_is_bounded_at_the_join() {
    let mut shape = both_guarded();
    shape.entry = vec![
        load(0x3a, make_reg(FIRST, 8), 8),
        copy(MERGED, make_unique(0x3a, 8)),
    ];
    for (ops, _) in &mut shape.ways {
        ops.remove(0);
    }
    assert_eq!(index_range(shape), Some((0, 9)));
}

/// The join also reads the bytes beside the guarded one, and only one way has a load of each.
#[test]
fn a_word_one_way_never_loads_leaves_the_others_bounded_at_the_join() {
    let beside = |offset: u64, temp: u64| {
        let at = make_unique(temp, 8);
        let address = plus(at.clone(), make_reg(MERGED, 8), offset);
        [address, load(temp + 8, at, 1)]
    };
    let mut shape = both_guarded();
    shape.ways[0].1.extend(beside(14, 0x80));
    shape.ways[1].1.extend(beside(16, 0x80));
    shape.join.splice(0..0, beside(14, 0x90));
    shape.join.extend(beside(16, 0xa0));
    assert_eq!(index_range(shape), Some((0, 9)));
}

/// Each way's address is a slot of the frame, eight bytes apart.
#[test]
fn a_frame_byte_each_way_guards_is_bounded_at_the_join() {
    let mut shape = both_guarded();
    for (at, (ops, _)) in shape.ways.iter_mut().enumerate() {
        let below = 0x40 - 8 * at as u64;
        ops[0] = plus(make_reg(MERGED, 8), make_reg(0x10, 8), below.wrapping_neg());
    }
    assert_eq!(index_range(shape.clone()), Some((0, 9)));
    shape.join = index(14);
    assert_eq!(index_range(shape), ANY);
}

#[test]
fn a_way_that_tests_another_byte_or_none_bounds_nothing() {
    for other in [way(SECOND, 14, 9), way(SECOND, 16, 9)] {
        let mut shape = both_guarded();
        shape.ways[1] = other;
        assert_eq!(index_range(shape), ANY);
    }
    let mut untested = both_guarded();
    untested.ways[1].0.pop();
    untested.ways[1].0.push(above(9, 0x48, 1));
    assert_eq!(index_range(untested), ANY);
    let mut wider = both_guarded();
    let at = make_unique(0x40, 8);
    wider.ways[1].0[2] = load(0x42, at, 2);
    wider.ways[1].0[3] = above(9, 0x42, 2);
    assert_eq!(index_range(wider), ANY);
}

#[test]
fn a_write_on_either_way_or_at_the_join_bounds_nothing() {
    let opaque = R2ILOp::CallOther {
        output: None,
        userop: 7,
        inputs: vec![],
    };
    for write in [store(0x50), opaque] {
        for at in 0..3 {
            let mut shape = both_guarded();
            match at {
                2 => shape.join.insert(0, write.clone()),
                way => shape.ways[way].1.push(write.clone()),
            }
            assert_eq!(index_range(shape), ANY, "{write:?} at {at}");
        }
    }
}

/// A loop back to the join brings the byte it guards, where it stepped the address or wrote before the
/// guard; a byte it only reads again is the join's own.
#[test]
fn a_loop_back_to_the_join_brings_the_byte_it_guards() {
    let merged = || make_reg(MERGED, 8);
    let back = |ops, after| {
        let mut shape = both_guarded();
        shape.back = Some((ops, after));
        index_range(shape)
    };
    assert_eq!(back(guard(merged(), 15, 12), vec![]), Some((0, 9)));
    let mut written = vec![store(0x50)];
    written.extend(guard(merged(), 15, 12));
    assert_eq!(back(written, vec![]), Some((0, 12)));
    assert_eq!(back(guard(merged(), 15, 12), vec![store(0x50)]), ANY);
    let mut steps = vec![plus(merged(), merged(), 1)];
    steps.extend(guard(merged(), 15, 12));
    assert_eq!(back(steps, vec![]), Some((0, 12)));
    let after = vec![plus(merged(), merged(), 1)];
    assert_eq!(back(guard(merged(), 15, 12), after), ANY);
}

/// Nothing is added to the merged address, so a loop's stepped address is itself the place.
#[test]
fn a_loop_that_steps_a_bare_address_brings_the_byte_it_guards() {
    let merged = || make_reg(MERGED, 8);
    let bare = |base: Varnode, limit| vec![load(0x42, base, 1), above(limit, 0x42, 1)];
    let mut shape = both_guarded();
    for ((ops, _), limit) in shape.ways.iter_mut().zip([7, 9]) {
        ops.truncate(1);
        ops.extend(bare(merged(), limit));
    }
    shape.join = index(0);
    shape.join[1] = load(0x52, merged(), 1);
    assert_eq!(index_range(shape.clone()), Some((0, 9)));
    let mut steps = vec![plus(merged(), merged(), 1)];
    steps.extend(bare(merged(), 12));
    shape.back = Some((steps, vec![]));
    assert_eq!(index_range(shape), Some((0, 12)));
}

/// Each way tests the low `size` bytes of its own value, and the join takes those of the merged one.
fn low_bytes(tested: u32, read: u32) -> Shape {
    let low = |temp, size| R2ILOp::Subpiece {
        dst: make_unique(temp, size),
        src: make_reg(WHOLE, 8),
        offset: 0,
    };
    let way = |from: u64, limit| {
        let ops = vec![
            load(0x3a, make_reg(from, 8), 8),
            copy(WHOLE, make_unique(0x3a, 8)),
            low(0x42, tested),
            above(limit, 0x42, tested),
        ];
        (ops, vec![])
    };
    let widened = R2ILOp::IntZExt {
        dst: make_unique(0x58, 8),
        src: make_unique(0x52, read),
    };
    Shape {
        entry: vec![],
        ways: [way(FIRST, 7), way(SECOND, 9)],
        join: vec![low(0x52, read), widened],
        back: None,
    }
}

#[test]
fn low_bytes_each_way_tests_are_bounded_at_the_merge() {
    for size in [1, 2, 4] {
        assert_eq!(index_range(low_bytes(size, size)), Some((0, 9)), "{size}");
    }
    // The low byte of a tested low word may be any byte of it; a write of memory changes no register.
    assert_eq!(index_range(low_bytes(1, 2)), Some((0, 0xffff)));
    let mut written = low_bytes(1, 1);
    written.ways[0].1.push(store(0x50));
    assert_eq!(index_range(written), Some((0, 9)));
}

#[test]
fn low_bytes_one_way_leaves_untested_are_unbounded_at_the_merge() {
    let mut untested = low_bytes(1, 1);
    untested.ways[1].0.pop();
    untested.ways[1].0.push(above(9, 0x48, 1));
    assert_eq!(index_range(untested), ANY);
    let mut changed = low_bytes(1, 1);
    let whole = || make_reg(WHOLE, 8);
    changed.ways[1].1.push(plus(whole(), whole(), 1));
    assert_eq!(index_range(changed), ANY);
}

/// A way brings a byte with its sign and tests the low `size` bytes of the same byte with zeros: the two
/// share their low byte and no more.
#[test]
fn two_extensions_of_a_byte_share_its_low_byte_only() {
    let signed = |size, limit| {
        let (byte, zeros) = (make_unique(0x3a, 1), make_unique(0x80, 8));
        let mut shape = low_bytes(size, size);
        shape.ways[1].0 = vec![
            load(0x3a, make_reg(SECOND, 8), 1),
            R2ILOp::IntSExt {
                dst: make_reg(WHOLE, 8),
                src: byte.clone(),
            },
            R2ILOp::IntZExt {
                dst: zeros.clone(),
                src: byte,
            },
            R2ILOp::Subpiece {
                dst: make_unique(0x42, size),
                src: zeros,
                offset: 0,
            },
            above(limit, 0x42, size),
        ];
        index_range(shape)
    };
    assert_eq!(signed(1, 9), Some((0, 9)));
    assert_eq!(signed(2, 0x90), Some((0, 0xffff)));
}
