use super::*;

fn ty(id: u32, kind: SourceTypeKind, size: u64, align: u64) -> SourceType {
    SourceType::new(id, kind, size, align)
}

fn int(id: u32, bits: u64, align: u64) -> SourceType {
    ty(id, SourceTypeKind::SignedInteger, bits, align)
}

/// `struct { int a; double d; }` as i386 lays it out: `d` at four bytes,
/// because the i386 ABI aligns a `double` in a struct to four. The natural
/// layout puts it at eight, and demanding that refused every such struct.
#[test]
fn an_i386_layout_is_a_stated_layout() {
    let graph = SourceTypeGraph::new(
        [
            int(0, 32, 32),
            ty(1, SourceTypeKind::Float, 64, 32),
            ty(2, SourceTypeKind::Struct { aggregate_id: 0 }, 96, 32),
        ],
        [SourceAggregateLayout::new(
            0,
            2,
            96,
            32,
            AggregateName::tag("mixed"),
            [
                SourceAggregateMember::new(0, 0, 0, 32, "a"),
                SourceAggregateMember::new(1, 1, 32, 64, "d"),
            ],
        )],
    );
    assert!(graph.is_ok(), "{graph:?}");
}

/// `struct { char c; int x; } __attribute__((packed))`: `x` at one byte.
#[test]
fn a_packed_layout_is_a_stated_layout() {
    let graph = SourceTypeGraph::new(
        [
            int(0, 8, 8),
            int(1, 32, 32),
            ty(2, SourceTypeKind::Struct { aggregate_id: 0 }, 40, 8),
        ],
        [SourceAggregateLayout::new(
            0,
            2,
            40,
            8,
            AggregateName::tag("packed"),
            [
                SourceAggregateMember::new(0, 0, 0, 8, "c"),
                SourceAggregateMember::new(1, 1, 8, 32, "x"),
            ],
        )],
    );
    assert!(graph.is_ok(), "{graph:?}");
}

/// What makes a layout a layout still holds: no member over another, none
/// outside its record.
#[test]
fn an_inconsistent_layout_is_refused() {
    let members = |second_offset: u64| {
        SourceTypeGraph::new(
            [
                int(0, 32, 32),
                ty(1, SourceTypeKind::Struct { aggregate_id: 0 }, 64, 32),
            ],
            [SourceAggregateLayout::new(
                0,
                1,
                64,
                32,
                AggregateName::tag("pair"),
                [
                    SourceAggregateMember::new(0, 0, 0, 32, "a"),
                    SourceAggregateMember::new(1, 0, second_offset, 32, "b"),
                ],
            )],
        )
    };
    assert!(members(32).is_ok());
    assert_eq!(members(16), Err(SourceTypeGraphError::InvalidMember));
    assert_eq!(members(48), Err(SourceTypeGraphError::InvalidMember));
    // A size that is no multiple of its alignment is no C object.
    assert_eq!(
        SourceTypeGraph::new([int(0, 32, 64)], []),
        Err(SourceTypeGraphError::InvalidType)
    );
}

/// `FILE *`: a pointer to a tag the source never completes.
#[test]
fn a_pointer_to_an_incomplete_type_is_a_pointer() {
    let graph = SourceTypeGraph::from_parts(SourceTypeGraphParts {
        types: vec![
            ty(0, SourceTypeKind::Opaque { tag_id: 0 }, 0, 0),
            ty(
                1,
                SourceTypeKind::Pointer {
                    target_type_id: 0,
                    const_target: false,
                },
                64,
                64,
            ),
        ],
        opaque_tags: vec![SourceOpaqueTag::new(
            0,
            SourceTagKeyword::Typedef,
            AggregateName::tag("FILE"),
        )],
        ..SourceTypeGraphParts::default()
    })
    .expect("a pointer to FILE");
    assert_eq!(graph.opaque_tags()[0].name(), &AggregateName::tag("FILE"));
    // An incomplete type holds nothing: it is no member and no value.
    let value = SourceLogicalValue::new(
        0,
        SourceCarrierProjection::new(SourceCarrierKind::Full, 0, 0),
    );
    assert!(!graph.validates_logical_value(value, 8));
}

/// An opaque row stands at its own id and is named by an identifier; either failing alone refuses.
#[test]
fn an_opaque_tag_out_of_place_or_misnamed_is_refused() {
    let stated = |id, name| {
        SourceTypeGraph::from_parts(SourceTypeGraphParts {
            types: vec![ty(0, SourceTypeKind::Opaque { tag_id: 0 }, 0, 0)],
            opaque_tags: vec![SourceOpaqueTag::new(
                id,
                SourceTagKeyword::Struct,
                AggregateName::tag(name),
            )],
            ..SourceTypeGraphParts::default()
        })
        .map(|_| ())
    };
    assert_eq!(stated(0, "item"), Ok(()));
    assert_eq!(stated(1, "item"), Err(SourceTypeGraphError::InvalidTag));
    assert_eq!(stated(0, "1tem"), Err(SourceTypeGraphError::InvalidTag));
}

/// `struct flags { unsigned ready : 1; unsigned mode : 3; unsigned char tag;
/// int values[]; }`: two bit-fields and a flexible array member.
#[test]
fn bit_fields_and_a_flexible_array_member_are_a_layout() {
    let graph = SourceTypeGraph::new(
        [
            ty(0, SourceTypeKind::UnsignedInteger, 32, 32),
            ty(1, SourceTypeKind::UnsignedInteger, 8, 8),
            int(2, 32, 32),
            ty(
                3,
                SourceTypeKind::Array {
                    element_type_id: 2,
                    count: None,
                },
                0,
                32,
            ),
            ty(4, SourceTypeKind::Struct { aggregate_id: 0 }, 32, 32),
        ],
        [SourceAggregateLayout::new(
            0,
            4,
            32,
            32,
            AggregateName::tag("flags"),
            [
                SourceAggregateMember::new_bit_field(0, 0, 0, 1, "ready"),
                SourceAggregateMember::new_bit_field(1, 0, 1, 3, "mode"),
                SourceAggregateMember::new(2, 1, 8, 8, "tag"),
                SourceAggregateMember::new(3, 3, 32, 0, "values"),
            ],
        )],
    );
    assert!(graph.is_ok(), "{graph:?}");
}

/// `int (*)(int, int)`: code with the signature the source states.
#[test]
fn code_carries_its_signature() {
    let graph = SourceTypeGraph::from_parts(SourceTypeGraphParts {
        types: vec![
            int(0, 32, 32),
            ty(1, SourceTypeKind::Code { signature_id: 0 }, 0, 0),
            ty(
                2,
                SourceTypeKind::Pointer {
                    target_type_id: 1,
                    const_target: false,
                },
                64,
                64,
            ),
        ],
        signatures: vec![SourceCodeSignature::new(0, 0, [0, 0], false, true)],
        ..SourceTypeGraphParts::default()
    })
    .expect("a function pointer");
    assert_eq!(graph.signatures()[0].parameter_type_ids(), [0, 0]);
}

/// A slot dropped from an interface leaves its type named by nothing. The
/// closure keeps what the rest names and renumbers it; it never refuses.
#[test]
fn a_closure_keeps_what_its_roots_reach_and_nothing_else() {
    let graph = SourceTypeGraph::new(
        [
            int(0, 32, 32),
            ty(1, SourceTypeKind::Float, 64, 64),
            ty(
                2,
                SourceTypeKind::Pointer {
                    target_type_id: 3,
                    const_target: false,
                },
                64,
                64,
            ),
            ty(3, SourceTypeKind::Struct { aggregate_id: 0 }, 128, 64),
        ],
        [SourceAggregateLayout::new(
            0,
            3,
            128,
            64,
            AggregateName::tag("node"),
            [
                SourceAggregateMember::new(0, 0, 0, 32, "key"),
                SourceAggregateMember::new(1, 2, 64, 64, "next"),
            ],
        )],
    )
    .expect("a node graph");
    let closure = graph.closure([2]);
    assert_eq!(closure.id(1), None, "the double nothing names is gone");
    assert_eq!(closure.id(2), Some(1));
    let closed = closure.graph();
    assert_eq!(closed.types().len(), 3);
    // The cycle through `next` survives renumbering.
    assert_eq!(
        closed.types()[1].kind(),
        SourceTypeKind::Pointer {
            target_type_id: 2,
            const_target: false
        }
    );
    assert_eq!(closed.aggregates()[0].members()[1].type_id(), 1);
    // And the closure is itself a valid graph.
    assert!(SourceTypeGraph::new(closed.types().to_vec(), closed.aggregates().to_vec()).is_ok());
    // A closed graph closes onto itself unchanged.
    assert_eq!(graph.closure([0, 1, 2]).graph(), &graph);
}

/// A struct of one member whose type is `inner`, at offset zero.
fn wrapper(id: u32, type_id: u32, inner: u32) -> SourceAggregateLayout {
    SourceAggregateLayout::new(
        id,
        type_id,
        32,
        32,
        AggregateName::tag(format!("wrapper{id}")),
        [SourceAggregateMember::new(0, inner, 0, 32, "inner")],
    )
}

/// C gives a member a complete type, and a struct is incomplete inside its
/// own definition, so no object contains itself. A graph that states one
/// would send every walk into its members round forever.
#[test]
fn a_type_graph_in_which_an_aggregate_contains_itself_is_refused() {
    let int = SourceType::new(0, SourceTypeKind::SignedInteger, 32, 32);
    let direct = SourceTypeGraph::new(
        [
            int.clone(),
            SourceType::new(1, SourceTypeKind::Struct { aggregate_id: 0 }, 32, 32),
        ],
        [wrapper(0, 1, 1)],
    );
    assert_eq!(direct, Err(SourceTypeGraphError::InvalidAggregate));

    let mutual = SourceTypeGraph::new(
        [
            int.clone(),
            SourceType::new(1, SourceTypeKind::Struct { aggregate_id: 0 }, 32, 32),
            SourceType::new(2, SourceTypeKind::Struct { aggregate_id: 1 }, 32, 32),
        ],
        [wrapper(0, 1, 2), wrapper(1, 2, 1)],
    );
    assert_eq!(mutual, Err(SourceTypeGraphError::InvalidAggregate));

    let through_an_array = SourceTypeGraph::new(
        [
            int.clone(),
            SourceType::new(1, SourceTypeKind::Struct { aggregate_id: 0 }, 32, 32),
            SourceType::new(
                2,
                SourceTypeKind::Array {
                    element_type_id: 1,
                    count: Some(1),
                },
                32,
                32,
            ),
        ],
        [wrapper(0, 1, 2)],
    );
    assert_eq!(
        through_an_array,
        Err(SourceTypeGraphError::InvalidAggregate)
    );

    // Containment through a pointer is a reference, not an object inside
    // an object, and a chain that ends at a scalar is well founded.
    let linked = SourceTypeGraph::new(
        [
            int.clone(),
            SourceType::new(1, SourceTypeKind::Struct { aggregate_id: 0 }, 32, 32),
            SourceType::new(
                2,
                SourceTypeKind::Pointer {
                    target_type_id: 1,
                    const_target: false,
                },
                32,
                32,
            ),
            SourceType::new(3, SourceTypeKind::Struct { aggregate_id: 1 }, 32, 32),
        ],
        [wrapper(0, 1, 2), wrapper(1, 3, 1)],
    );
    assert!(linked.is_ok(), "{linked:?}");
    let nested = SourceTypeGraph::new(
        [
            int,
            SourceType::new(1, SourceTypeKind::Struct { aggregate_id: 0 }, 32, 32),
            SourceType::new(2, SourceTypeKind::Struct { aggregate_id: 1 }, 32, 32),
        ],
        [wrapper(0, 1, 0), wrapper(1, 2, 1)],
    );
    assert!(nested.is_ok(), "{nested:?}");
}

/// `_Bool` is one byte on every graded ABI; a node of another size or alignment states another
/// type (D890).
#[test]
fn a_bool_is_one_byte() {
    let stated = |size, align| {
        let types = vec![SourceType::new(0, SourceTypeKind::Bool, size, align)];
        SourceTypeGraph::new(types, []).is_ok()
    };
    assert!(stated(8, 8));
    for (size, align) in [(32, 32), (16, 8), (8, 16)] {
        assert!(!stated(size, align), "{size} bits aligned to {align}");
    }
}

/// An integer or a float narrower than its register is that register's low bits. One that fills it
/// is the whole of it, and a pointer is no such scalar.
#[test]
fn a_value_in_the_low_bits_is_a_scalar_narrower_than_its_carrier() {
    let pointer = SourceTypeKind::Pointer {
        target_type_id: 0,
        const_target: false,
    };
    let graph = SourceTypeGraph::new(
        [
            int(0, 32, 32),
            ty(1, SourceTypeKind::Float, 64, 64),
            ty(2, pointer, 32, 32),
        ],
        [],
    )
    .expect("three scalars");
    let low_bits = |id: u32, carrier_bytes| {
        let bits = graph.types()[id as usize].size_bits();
        let low = SourceCarrierProjection::new(SourceCarrierKind::LowBits, 0, bits);
        graph.validates_logical_value(SourceLogicalValue::new(id, low), carrier_bytes)
    };
    assert!(low_bits(0, 8), "an int in rax");
    assert!(low_bits(1, 16), "a double in xmm0");
    assert!(!low_bits(0, 4), "an int in a register of its own width");
    assert!(!low_bits(2, 8), "a pointer");
}

/// C17 6.7.2.1p4: a named bit-field has an integer type, at least one bit, and no more than its
/// type holds.
#[test]
fn a_bit_field_is_some_bits_of_an_integer() {
    let with_field = |kind, bits| {
        let field = SourceAggregateMember::new_bit_field(0, 0, 0, bits, "field");
        let record = SourceTypeKind::Struct { aggregate_id: 0 };
        let layout = SourceAggregateLayout::new(0, 1, 64, 32, AggregateName::tag("flags"), [field]);
        SourceTypeGraph::new([ty(0, kind, 32, 32), ty(1, record, 64, 32)], [layout]).map(|_| ())
    };
    let refused = Err(SourceTypeGraphError::InvalidMember);
    let integer = SourceTypeKind::UnsignedInteger;
    assert_eq!(with_field(integer, 3), Ok(()));
    assert_eq!(with_field(integer, 32), Ok(()));
    assert_eq!(with_field(integer, 0), refused);
    assert_eq!(with_field(integer, 33), refused);
    assert_eq!(with_field(SourceTypeKind::Float, 3), refused);
}

/// What a node lacks travels with it through a graph's closure, under the name a verdict prints
/// (D890).
#[test]
fn a_loss_stays_with_its_node_and_has_a_name() {
    use SourceTypeLoss::{Atomic, FloatFormat, Pointee, Volatile};
    let losses = [
        None,
        Some(Volatile),
        Some(Atomic),
        Some(FloatFormat),
        Some(Pointee),
    ];
    let float = |id| ty(id, SourceTypeKind::Float, 128, 128);
    let types = (0..).zip(losses).map(|(id, loss)| float(id).without(loss));
    let graph = SourceTypeGraph::new(types.collect::<Vec<_>>(), []).expect("five floats");
    let closure = graph.closure([1, 2, 3, 4]);
    let kept = closure.graph().types().iter();
    let names = kept.map(|node| node.loss().map(SourceTypeLoss::name));
    assert_eq!(
        names.collect::<Vec<_>>(),
        [
            Some("volatile"),
            Some("atomic"),
            Some("float-format"),
            Some("pointee")
        ]
    );
    assert_eq!(graph.types()[0].loss(), None);
}
