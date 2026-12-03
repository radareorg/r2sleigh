//! What the predicate that refused was looking at.
//!
//! A refusal already records where it was decided, and where is never the
//! question. Every investigation into one starts the same way: print the
//! operands the failing predicate compared, then read the code around them.
//! Four separate defects were found that way in one session, each by adding a
//! temporary `eprintln` and removing it again, which is four chances to
//! instrument the wrong branch and four probes that taught the next reader
//! nothing.
//!
//! So the operands stay. `refusal_evidence!` prints them under
//! `R2DEC_TRACE_REFUSAL`, beside the refusal's own line, and costs nothing when
//! the variable is unset: the arguments live inside the macro body and are
//! never evaluated.
//!
//! It lives in the base crate because refusing is not one layer's job. The
//! lift, the SSA and the renderer all decline, and the answer to "why" is as
//! often in a predicate below the renderer as in one inside it -- the return
//! kind a function's recovered interface claims is decided in `r2ssa`, and the
//! renderer can only report that the boundary it produced was incomplete.
//!
//! This is deliberately a diagnostic channel and not a payload the refusal
//! carries. What travels with a refusal is its static site name, which is free
//! and reaches the reader through the rendered comment; what the predicate saw
//! is unbounded, per-function, and only wanted when someone is looking.

use std::sync::OnceLock;

/// Which predicates `R2DEC_TRACE_REFUSAL` traces: unset none, `1` or empty every one, else the
/// comma-separated predicate names it lists (`arity-containment` alone for `census.py contain`).
fn traced() -> &'static Option<Option<Box<[String]>>> {
    static TRACED: OnceLock<Option<Option<Box<[String]>>>> = OnceLock::new();
    TRACED.get_or_init(|| {
        let value = std::env::var("R2DEC_TRACE_REFUSAL").ok()?;
        let every = value.is_empty() || value == "1";
        Some((!every).then(|| value.split(',').map(str::to_owned).collect()))
    })
}

/// Whether refusal tracing is on, for any predicate.
///
/// Read once. The predicates this guards sit in loops over every value in a
/// function, and an environment lookup per refusal was measurable.
pub fn tracing() -> bool {
    traced().is_some()
}

/// Whether `predicate`'s operands are printed: tracing is on and names it, or names none.
pub fn traces(predicate: &str) -> bool {
    match traced() {
        None => false,
        Some(None) => true,
        Some(Some(names)) => names.iter().any(|name| name == predicate),
    }
}

/// Print the operands of a predicate that is about to refuse.
///
/// `file!()` and `line!()` expand at the call site, so the location names the
/// predicate rather than whatever called it.
#[macro_export]
macro_rules! refusal_evidence {
    ($predicate:literal, $($operands:tt)*) => {
        if $crate::refusal_evidence::traces($predicate) {
            ::std::eprintln!(
                "refusal evidence {} at {}:{}: {}",
                $predicate,
                ::std::file!(),
                ::std::line!(),
                ::std::format_args!($($operands)*)
            );
        }
    };
}
