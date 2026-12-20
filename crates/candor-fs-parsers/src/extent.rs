//! Byte ranges on a volume or image, shared by every recovery parser and scanner.

use serde::{Deserialize, Serialize};

/// A contiguous byte range on a volume or image: `length` bytes from `offset`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
pub struct ByteExtent {
    /// The first byte, from the start of the volume or image.
    pub offset: u64,
    /// The number of bytes.
    pub length: u64,
} // End of struct ByteExtent.

impl ByteExtent {
    /// The range of `length` bytes from `offset`.
    #[must_use]
    pub fn new(offset: u64, length: u64) -> Self {
        Self { offset, length }
    } // End of fn new.

    /// The first byte past the range, or `None` when it would overflow.
    #[must_use]
    pub fn end(&self) -> Option<u64> {
        self.offset.checked_add(self.length)
    } // End of fn end.

    /// True when the range holds no byte.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.length == 0
    } // End of fn is_empty.
} // End of impl ByteExtent.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_is_checked() {
        assert_eq!(ByteExtent::new(10, 5).end(), Some(15));
        assert_eq!(ByteExtent::new(u64::MAX, 1).end(), None);
        assert!(ByteExtent::new(3, 0).is_empty());
    }
}
