//! The function an address is in: the engine's answer, never an entry invented at the address (D749).

use std::fmt;

/// Which function holds an address, and on what evidence. `None` names no entry, so no caller can
/// render a function at an address the program does not show beginning one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Containing {
    /// A function the survey lists begins at the address.
    Listed(u64),
    /// A listed function's walked body holds it: the hinted entry where it is one of them, else the
    /// nearest entry at or below the address, else the nearest above; a hint naming none is unused.
    Held(u64),
    /// No listed body holds it; the body walked from the caller's hinted start does.
    Hinted(u64),
    None(Uncontained),
}

impl Containing {
    /// The entry of the function holding the address, or why there is none.
    pub fn entry(self) -> Result<u64, Uncontained> {
        match self {
            Self::Listed(entry) | Self::Held(entry) | Self::Hinted(entry) => Ok(entry),
            Self::None(uncontained) => Err(uncontained),
        }
    }
}

/// Why no function holds an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Uncontained {
    /// Nothing maps the address.
    Unmapped(u64),
    /// No body the program lists holds it, and no start was hinted.
    Unheld(u64),
    /// Nor does the body walked from the hinted start.
    Unreached { address: u64, hint: u64 },
    /// The hinted start cannot be walked, for this reason.
    Unwalked {
        address: u64,
        hint: u64,
        refusal: crate::native::NativeRefusal,
    },
}

impl fmt::Display for Uncontained {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let unheld = |f: &mut fmt::Formatter<'_>, address: &u64| {
            write!(
                f,
                "no function holds {address:#x}: no body the program lists reaches it"
            )
        };
        match self {
            Self::Unmapped(address) => write!(f, "nothing mapped at {address:#x}"),
            Self::Unheld(address) => unheld(f, address),
            Self::Unreached { address, hint } => {
                unheld(f, address)?;
                write!(f, ", nor does the one walked from {hint:#x}")
            }
            Self::Unwalked {
                address,
                hint,
                refusal,
            } => {
                unheld(f, address)?;
                write!(f, ", and none is walked from {hint:#x}: {refusal}")
            }
        }
    }
}
