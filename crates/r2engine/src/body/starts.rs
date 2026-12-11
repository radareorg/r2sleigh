//! The size of each instruction a walk decoded, by address, one byte per byte of code (D788).

use std::collections::BTreeMap;

use super::WINDOW;

/// Bytes per page: an instruction's start is one byte of its page, its size that byte's value.
const PAGE: u64 = 64;

/// Each decoded instruction's start and size, in pages of `PAGE` bytes keyed by address; a byte
/// holds 0 where no instruction begins. `O(log p)` per lookup over p pages, in address order.
#[derive(Debug, Clone, Default)]
pub(super) struct Starts {
    pages: BTreeMap<u64, [u8; PAGE as usize]>,
    len: usize,
}

/// The page holding `address`, and its byte there.
fn split(address: u64) -> (u64, usize) {
    (address / PAGE, (address % PAGE) as usize)
}

impl Starts {
    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn get(&self, address: u64) -> Option<u32> {
        let (page, at) = split(address);
        let size = self.pages.get(&page)?[at];
        (size != 0).then_some(u32::from(size))
    }

    pub(super) fn contains(&self, address: u64) -> bool {
        self.get(address).is_some()
    }

    /// Record the instruction of `size` bytes at `address`; the decode window bounds every size.
    pub(super) fn insert(&mut self, address: u64, size: u32) {
        let size = u8::try_from(size)
            .ok()
            .filter(|size| (1..=WINDOW).contains(&usize::from(*size)))
            .expect("an instruction is one to WINDOW bytes");
        let (page, at) = split(address);
        let slot = &mut self.pages.entry(page).or_insert([0; PAGE as usize])[at];
        self.len += usize::from(*slot == 0);
        *slot = size;
    }

    /// The instructions in address order, as (start, size).
    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, u32)> + Clone + '_ {
        self.pages.iter().flat_map(|(&page, bytes)| {
            (bytes.iter().enumerate())
                .filter(|(_, size)| **size != 0)
                .map(move |(at, size)| (page * PAGE + at as u64, u32::from(*size)))
        })
    }

    /// The instruction beginning nearest below `address`, where it begins near enough to reach it:
    /// no size passes `WINDOW`, so only that many bytes are read. `O(log p)`.
    pub(super) fn before(&self, address: u64) -> Option<(u64, u32)> {
        let low = address.saturating_sub(WINDOW as u64);
        (low..address)
            .rev()
            .find_map(|start| self.get(start).map(|size| (start, size)))
    }

    /// The first instruction beginning in `[address, address + len)`, `len` at most `WINDOW`.
    pub(super) fn first_in(&self, address: u64, len: u64) -> Option<u64> {
        (address..address.saturating_add(len)).find(|at| self.contains(*at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_read_back_in_address_order_across_pages() {
        let mut decoded = Starts::default();
        for (at, size) in [(0x1040, 3), (0x103e, 2), (0x2000, 16), (0x1043, 1)] {
            decoded.insert(at, size);
        }
        decoded.insert(0x1040, 3);
        assert_eq!(decoded.len(), 4);
        let all = decoded.iter().collect::<Vec<_>>();
        assert_eq!(all, [(0x103e, 2), (0x1040, 3), (0x1043, 1), (0x2000, 16)]);
        assert_eq!(decoded.get(0x1041), None);
        // The nearest start below, up to `WINDOW` bytes back; whether it reaches is the caller's test.
        assert_eq!(decoded.before(0x1040), Some((0x103e, 2)));
        assert_eq!(decoded.before(0x1042), Some((0x1040, 3)));
        assert_eq!(decoded.before(0x2010), Some((0x2000, 16)));
        assert_eq!(decoded.before(0x2011), None);
        assert_eq!(decoded.first_in(0x1041, 3), Some(0x1043));
        assert_eq!(decoded.first_in(0x1044, 16), None);
        assert!(decoded.contains(0x1040) && !decoded.contains(0x1042));
    }
}
