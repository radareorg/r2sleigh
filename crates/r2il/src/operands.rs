//! An operation's operands in operand order, borrowed without allocating (ROADMAP D781).

use std::fmt;
use std::iter::FusedIterator;
use std::slice;

/// The most operands an operation names as fields: a block transfer's four.
const INLINE: usize = 4;

/// Up to [`INLINE`] borrowed fields, yielded from either end.
#[derive(Clone)]
struct Inline<R> {
    slots: [Option<R>; INLINE],
    front: u8,
    back: u8,
}

impl<R> Inline<R> {
    fn new<const N: usize>(fields: [R; N]) -> Self {
        const {
            assert!(
                N <= INLINE,
                "an operation names at most four operand fields"
            )
        };
        let mut slots = [const { None }; INLINE];
        for (slot, field) in slots.iter_mut().zip(fields) {
            *slot = Some(field);
        }
        Self {
            slots,
            front: 0,
            back: N as u8,
        }
    }

    fn len(&self) -> usize {
        usize::from(self.back - self.front)
    }

    fn next(&mut self) -> Option<R> {
        if self.front == self.back {
            return None;
        }
        self.front += 1;
        self.slots[usize::from(self.front - 1)].take()
    }

    fn next_back(&mut self) -> Option<R> {
        if self.front == self.back {
            return None;
        }
        self.back -= 1;
        self.slots[usize::from(self.back)].take()
    }
}

/// An operation's operands, in operand order: its named fields, then any operand list
/// (a `CALLOTHER`'s, a `MULTIEQUAL`'s or a phi's). No heap; collect where a `Vec` is needed.
pub struct Operands<'a, T> {
    inline: Inline<&'a T>,
    rest: slice::Iter<'a, T>,
}

/// [`Operands`] borrowed mutably, for passes that rewrite operands in place.
pub(crate) struct OperandsMut<'a, T> {
    inline: Inline<&'a mut T>,
    rest: slice::IterMut<'a, T>,
}

impl<'a, T, const N: usize> From<[&'a T; N]> for Operands<'a, T> {
    fn from(fields: [&'a T; N]) -> Self {
        Self {
            inline: Inline::new(fields),
            rest: [].iter(),
        }
    }
}

impl<'a, T> From<&'a [T]> for Operands<'a, T> {
    fn from(list: &'a [T]) -> Self {
        Self {
            inline: Inline::new([]),
            rest: list.iter(),
        }
    }
}

impl<'a, T, const N: usize> From<[&'a mut T; N]> for OperandsMut<'a, T> {
    fn from(fields: [&'a mut T; N]) -> Self {
        Self {
            inline: Inline::new(fields),
            rest: [].iter_mut(),
        }
    }
}

impl<'a, T> From<&'a mut [T]> for OperandsMut<'a, T> {
    fn from(list: &'a mut [T]) -> Self {
        Self {
            inline: Inline::new([]),
            rest: list.iter_mut(),
        }
    }
}

macro_rules! operand_iterator {
    ($name:ident, $item:ty) => {
        impl<'a, T> Iterator for $name<'a, T> {
            type Item = $item;

            #[inline]
            fn next(&mut self) -> Option<Self::Item> {
                self.inline.next().or_else(|| self.rest.next())
            }

            #[inline]
            fn size_hint(&self) -> (usize, Option<usize>) {
                let len = self.len();
                (len, Some(len))
            }
        }

        impl<'a, T> DoubleEndedIterator for $name<'a, T> {
            #[inline]
            fn next_back(&mut self) -> Option<Self::Item> {
                self.rest.next_back().or_else(|| self.inline.next_back())
            }
        }

        impl<'a, T> ExactSizeIterator for $name<'a, T> {
            #[inline]
            fn len(&self) -> usize {
                self.inline.len() + self.rest.len()
            }
        }

        impl<'a, T> FusedIterator for $name<'a, T> {}
    };
}

operand_iterator!(Operands, &'a T);
operand_iterator!(OperandsMut, &'a mut T);

impl<T> Clone for Operands<'_, T> {
    fn clone(&self) -> Self {
        Self {
            inline: self.inline.clone(),
            rest: self.rest.clone(),
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for Operands<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.clone()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_then_list_from_either_end_with_exact_length() {
        let (a, b, c) = (1, 2, 3);
        let mut fields = Operands::from([&a, &b, &c]);
        assert_eq!(fields.len(), 3);
        assert_eq!(fields.next_back(), Some(&3));
        assert_eq!(fields.next(), Some(&1));
        assert_eq!(fields.len(), 1);
        assert_eq!(fields.clone().collect::<Vec<_>>(), [&2]);
        assert_eq!(fields.next(), Some(&2));
        assert_eq!((fields.next(), fields.next_back()), (None, None));
        assert_eq!(format!("{:?}", Operands::from([&a, &b])), "[1, 2]");

        let list = [4, 5];
        let operands = Operands::from(&list[..]);
        assert_eq!(operands.rev().collect::<Vec<_>>(), [&5, &4]);
        assert_eq!(Operands::<u8>::from([]).len(), 0);
    }

    #[test]
    fn mutable_operands_rewrite_in_place() {
        let (mut a, mut b) = (1, 2);
        OperandsMut::from([&mut a, &mut b]).for_each(|operand| *operand *= 10);
        let mut list = [3, 4];
        OperandsMut::from(&mut list[..])
            .rev()
            .for_each(|operand| *operand += 1);
        assert_eq!((a, b, list), (10, 20, [4, 5]));
    }
}
