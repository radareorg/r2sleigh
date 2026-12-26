//! The four shared analyses answer through r2engine queries before any is built, and every
//! stub refuses: no fact is held, no account is complete (shared-analyses.md, CONTRACT).

use crate::common;

use common::{BASE, Literal};
use r2engine::program::{OpenProgram, SharedAnalyses};
use r2source::{Account, Known};
use r2ssa::{
    BlockId, BoundaryRefusal, CallContinuation, CalleeSummary, ControlAccount, EffectRefusal,
    EntryReads, EscapeRefusal, InstId, LocationVersion, OpenEdge, OpenEdges, Origin, OriginKind,
    OriginSet, ReadGap, ReadRefusal, SlotSet, SummaryGap, ValueId, ValueLane, ValueRefusal,
    VersionRefusal, VersionedLocation,
};

/// `f`: `mov esi, 5; call g; ret`, and `g`: `ret`: a call whose boundary, continuation and clobbers
/// every analysis would have to state.
const CALLS: &[u8] = &[
    0xbe, 0x05, 0x00, 0x00, 0x00, // 1000 mov esi, 5
    0xe8, 0x01, 0x00, 0x00, 0x00, // 1005 call 0x100b
    0xc3, // 100a ret
    0xc3, // 100b ret
];

fn unbuilt() -> OpenEdges {
    OpenEdges([OpenEdge::Unbuilt].into())
}

#[test]
fn every_shared_analysis_refuses_until_its_item_builds_it() {
    let functions = [("f", BASE, 0x0b), ("g", BASE + 0x0b, 1)];
    let mut open = OpenProgram::of(Literal::of_code(CALLS, &functions));
    let facts: SharedAnalyses = open.shared_analyses(BASE).expect("f walks");
    let (value, block, call) = (ValueId(0), BlockId(0), InstId(0));

    let origin: Known<OriginSet, _> = facts.value.origin(value, ValueLane(0));
    assert_eq!(origin, Known::Unknown(ValueRefusal::Unbuilt));
    let reads: Known<EntryReads, _> = facts.value.entry_reads();
    assert_eq!(reads, Known::Unknown(ReadRefusal::Unbuilt));
    assert_eq!(facts.value.read_account(), Account::open(ReadGap::Unbuilt));
    assert_eq!(
        facts.value.ra_escapes(),
        Known::Unknown(EscapeRefusal::Unbuilt)
    );

    let location = VersionedLocation::Unplaced;
    let version: Known<LocationVersion, _> = facts.memory.version_at(block, location);
    assert_eq!(version, Known::Unknown(VersionRefusal::Unbuilt));
    assert_eq!(
        facts.memory.locations(),
        Account::open(r2ssa::OpenSpan::Unbuilt)
    );

    assert_eq!(facts.effects, CalleeSummary::unbuilt());
    let may_write: &Known<SlotSet, _> = &facts.effects.may_write;
    assert_eq!(may_write, &Known::Unknown(EffectRefusal::Unbuilt));
    assert_eq!(facts.effects.account, Account::open(SummaryGap::Unbuilt));
    assert_eq!(facts.effects.reads, Known::Unknown(ReadRefusal::Unbuilt));

    assert_eq!(
        facts.control.account(),
        ControlAccount(Account::open(unbuilt()))
    );
    let continuation: Known<CallContinuation, _> = facts.control.continuation(call);
    assert_eq!(continuation, Known::Unknown(unbuilt()));
    assert_eq!(facts.control.edges_from(block), Account::open(unbuilt()));

    assert_eq!(
        facts.boundaries.at(call),
        Known::Unknown(BoundaryRefusal::Unbuilt)
    );
}

/// One lane state has one representation: a held set, whose kind BOUNDARY reads; no refusal
/// stands for a set's contents (hole c's `{CallLeftover} ∪ Origin(src)` is held, and Mixed).
#[test]
fn a_held_origin_set_is_read_by_kind() {
    let kind = |origins: &[Origin]| OriginSet(origins.iter().copied().collect()).kind();
    let result = Origin::CallResult { lane: 0 };
    assert_eq!(kind(&[]), OriginKind::Unreached);
    assert_eq!(kind(&[Origin::Local, result]), OriginKind::Value);
    let leftover = [Origin::CallLeftover, Origin::EntryForeign];
    assert_eq!(kind(&leftover), OriginKind::Garbage);
    let hole_c = [Origin::CallLeftover, Origin::EntryArg];
    assert_eq!(kind(&hole_c), OriginKind::Mixed);
    let unstated = [Origin::Unstated, Origin::Local];
    assert_eq!(kind(&unstated), OriginKind::Unstated);
}

#[test]
fn an_address_with_no_body_refuses_as_every_request_does() {
    let mut open = OpenProgram::of(Literal::of_code(CALLS, &[("f", BASE, 0x0b)]));
    let unmapped = 0x0dea_d000;
    let refused = open.shared_analyses(unmapped).map(|_| ());
    let walked = open.walk(unmapped).map(|_| ());
    assert_eq!(
        refused.expect_err("no function"),
        walked.expect_err("no function")
    );
}
