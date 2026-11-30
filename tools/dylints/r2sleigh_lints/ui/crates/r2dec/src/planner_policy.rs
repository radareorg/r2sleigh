// aux-build:r2types.rs

extern crate r2types;

use r2types::function_facts::{DecompileRouteFacts, DecompileRouteKind, FunctionFacts};

fn chosen_here(blocks: usize) -> DecompileRouteFacts {
    let kind = if blocks > 32 {
        DecompileRouteKind::FallbackComment
    } else {
        DecompileRouteKind::Standard
    };
    DecompileRouteFacts { kind }
}

fn overridden(route: &mut DecompileRouteFacts) {
    route.kind = DecompileRouteKind::Standard;
}

trait Decode {
    fn decode(bytes: &[u8]) -> Self;
}

impl Decode for DecompileRouteKind {
    fn decode(_: &[u8]) -> Self {
        DecompileRouteKind::FallbackComment
    }
}

// A route decoded from bytes is a route r2dec chose, as a serde round trip would be.
fn decoded<T: Decode>(bytes: &[u8]) -> T {
    T::decode(bytes)
}

fn swapped(facts: &mut FunctionFacts, other: &mut Option<DecompileRouteFacts>) {
    std::mem::swap(&mut facts.route, other);
}

fn read_only(facts: &FunctionFacts) -> &'static str {
    let Some(route) = facts.decompile_route() else {
        return "none";
    };
    let copied = facts.decompile_route().cloned();
    let _ = copied.map(|route| route.kind);
    if route.kind == DecompileRouteKind::Standard {
        return "standard";
    }
    match route.kind {
        DecompileRouteKind::Standard => "standard",
        DecompileRouteKind::FallbackComment => "refused",
    }
}

fn is_kind(facts: &FunctionFacts, kind: DecompileRouteKind) -> bool {
    facts.decompile_route().is_some_and(|route| route.kind == kind)
}

fn main() {
    let mut route = chosen_here(64);
    overridden(&mut route);
    let mut facts = FunctionFacts { route: None };
    swapped(&mut facts, &mut None);
    let _ = (read_only(&facts), decoded::<DecompileRouteKind>(b"0"));
    let _ = Some(&b"0"[..]).map(<DecompileRouteKind as Decode>::decode);
    // A kind handed to a function is one r2dec chose; a comparison is `==` or a `match`.
    let _ = is_kind(&facts, DecompileRouteKind::Standard);
}
