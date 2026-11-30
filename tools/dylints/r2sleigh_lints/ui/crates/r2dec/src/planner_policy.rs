#[derive(Clone, Copy, PartialEq)]
enum DecompileRouteKind {
    Standard,
    FallbackComment,
}

struct DecompileRouteFacts {
    kind: DecompileRouteKind,
}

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

fn read_only(route: &DecompileRouteFacts) -> &'static str {
    if route.kind == DecompileRouteKind::Standard {
        return "standard";
    }
    match route.kind {
        DecompileRouteKind::Standard => "standard",
        DecompileRouteKind::FallbackComment => "refused",
    }
}

fn main() {
    let mut route = chosen_here(64);
    overridden(&mut route);
    let _ = read_only(&route);
}
