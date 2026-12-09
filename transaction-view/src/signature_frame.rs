use {
    crate::{
        bytes::{advance_offset_for_array, check_remaining, checked_offset, read_byte},
        result::{Result, TransactionViewError},
    },
    solana_signature::Signature,
    solana_typed_signature::{SignatureScheme, TypedSignature},
};

/// Metadata for accessing transaction-level signatures in a transaction view.
#[derive(Debug, Clone)]
pub(crate) struct SignatureFrame {
    /// The number of signatures in the transaction.
    pub(crate) num_signatures: u8,
    /// Offset to the first signature in the transaction packet.
    pub(crate) offset: u16,
    /// The length of the signatures in bytes.
    pub(crate) len: u16,
    /// Whether the signatures are typed ([SIMD-0759]): each prefixed with its
    /// scheme, as in a v1 transaction with typed signatures enabled.
    /// Otherwise, every signature is a bare 64-byte Ed25519 signature.
    ///
    /// [SIMD-0759]: https://github.com/solana-foundation/solana-improvement-documents/pull/759
    pub(crate) typed: bool,
}

impl SignatureFrame {
    /// Get the number of signatures and the offset to the first signature in
    /// the transaction packet, starting at the given `offset`.
    #[inline(always)]
    pub(crate) fn try_new(bytes: &[u8], offset: &mut usize) -> Result<Self> {
        let num_signatures = read_byte(bytes, offset)?;
        // A high bit denotes a multi-byte compact-u16 count, which cannot be
        // distinguished from the version byte of a v1 transaction here.
        if num_signatures == 0 || num_signatures & 0x80 != 0 {
            return Err(TransactionViewError::ParseError);
        }

        let signature_offset = *offset;
        advance_offset_for_array::<Signature>(bytes, offset, u16::from(num_signatures))?;

        Ok(Self {
            num_signatures,
            offset: checked_offset(signature_offset)?,
            len: checked_offset(offset.wrapping_sub(signature_offset))?,
            typed: false,
        })
    }

    /// Get the `num_signatures` signatures of a v1 transaction, starting at
    /// the given `offset`.
    ///
    /// Typed signatures are each prefixed with a known scheme, which
    /// determines their length.
    #[inline(always)]
    pub(crate) fn try_new_v1(
        bytes: &[u8],
        offset: &mut usize,
        num_signatures: u8,
        typed: bool,
    ) -> Result<Self> {
        let signature_offset = *offset;
        if typed {
            for _ in 0..num_signatures {
                let scheme = SignatureScheme::try_from(read_byte(bytes, offset)?)
                    .map_err(|_| TransactionViewError::ParseError)?;
                check_remaining(bytes, *offset, scheme.data_len())?;
                *offset = offset.wrapping_add(scheme.data_len());
            }
        } else {
            advance_offset_for_array::<Signature>(bytes, offset, u16::from(num_signatures))?;
        }

        Ok(Self {
            num_signatures,
            offset: checked_offset(signature_offset)?,
            len: checked_offset(offset.wrapping_sub(signature_offset))?,
            typed,
        })
    }

    /// Return the bytes of the signatures in the transaction.
    #[inline]
    pub(crate) fn data<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        let start = usize::from(self.offset);
        &bytes[start..start.wrapping_add(usize::from(self.len))]
    }

    /// Return the slice of signatures in the transaction, or `None` if they
    /// are typed.
    /// # Safety
    ///   - This function must be called with the same `bytes` slice that was
    ///     used to create the `SignatureFrame` instance.
    #[inline]
    pub(crate) unsafe fn ed25519_signatures<'a>(&self, bytes: &'a [u8]) -> Option<&'a [Signature]> {
        if self.typed {
            return None;
        }

        // Verify at compile time there are no alignment constraints.
        const _: () = assert!(
            core::mem::align_of::<Signature>() == 1,
            "Signature alignment"
        );
        // The length of the slice is not greater than isize::MAX.
        const _: () =
            assert!(u8::MAX as usize * core::mem::size_of::<Signature>() <= isize::MAX as usize);

        // SAFETY:
        // - If this `SignatureFrame` was created from `bytes`:
        //     - the pointer is valid for the range and is properly aligned.
        // - `num_signatures` has been verified against the bounds if
        //   `SignatureFrame` was created successfully.
        // - `Signature` are just byte arrays; there is no possibility the
        //   `Signature` are not initialized properly.
        // - The lifetime of the returned slice is the same as the input
        //   `bytes`. This means it will not be mutated or deallocated while
        //   holding the slice.
        // - The length does not overflow `isize`.
        Some(unsafe {
            core::slice::from_raw_parts(
                bytes.as_ptr().add(usize::from(self.offset)) as *const Signature,
                usize::from(self.num_signatures),
            )
        })
    }

    /// Return an iterator over the signatures in the transaction.
    /// # Safety
    ///   - This function must be called with the same `bytes` slice that was
    ///     used to create the `SignatureFrame` instance.
    #[inline]
    pub(crate) unsafe fn signatures<'a>(&self, bytes: &'a [u8]) -> SignatureIterator<'a> {
        // SAFETY: the caller guarantees `bytes` created this frame.
        match unsafe { self.ed25519_signatures(bytes) } {
            Some(signatures) => SignatureIterator::Ed25519(signatures.iter()),
            None => SignatureIterator::Typed {
                bytes: self.data(bytes),
                remaining: self.num_signatures,
            },
        }
    }
}

/// An iterator over the signatures of a transaction view.
#[derive(Clone)]
pub enum SignatureIterator<'a> {
    /// Bare Ed25519 signatures.
    Ed25519(core::slice::Iter<'a, Signature>),
    /// Scheme-prefixed signatures, validated when the view was parsed.
    Typed { bytes: &'a [u8], remaining: u8 },
}

impl<'a> Iterator for SignatureIterator<'a> {
    type Item = TypedSignature<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ed25519(signatures) => signatures.next().map(TypedSignature::from),
            Self::Typed { bytes, remaining } => {
                // Entries were validated when the frame was parsed, so parsing
                // cannot fail.
                let (signature, rest) = TypedSignature::from_prefixed_bytes(bytes).ok()?;
                *bytes = rest;
                *remaining = remaining.saturating_sub(1);
                Some(signature)
            }
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = match self {
            Self::Ed25519(signatures) => signatures.len(),
            Self::Typed { remaining, .. } => usize::from(*remaining),
        };
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for SignatureIterator<'_> {}

impl core::fmt::Debug for SignatureIterator<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.clone()).finish()
    }
}

#[cfg(test)]
mod tests {
    use {super::*, solana_short_vec::ShortU16, wincode::Serialize};

    fn serialize_short_vec(vec: &Vec<Signature>) -> Vec<u8> {
        wincode::containers::Vec::<Signature, ShortU16>::serialize(vec).unwrap()
    }

    #[test]
    fn test_zero_signatures() {
        let bytes = serialize_short_vec(&vec![]);
        let mut offset = 0;
        assert!(SignatureFrame::try_new(&bytes, &mut offset).is_err());
    }

    #[test]
    fn test_one_signature() {
        let bytes = serialize_short_vec(&vec![Signature::default()]);
        let mut offset = 0;
        let frame = SignatureFrame::try_new(&bytes, &mut offset).unwrap();
        assert_eq!(frame.num_signatures, 1);
        assert_eq!(frame.offset, 1);
        assert_eq!(offset, 1 + core::mem::size_of::<Signature>());
    }

    #[test]
    fn test_signatures_above_packet_policy_limit() {
        let signatures = vec![Signature::default(); 13];
        let bytes = serialize_short_vec(&signatures);
        let mut offset = 0;
        let frame = SignatureFrame::try_new(&bytes, &mut offset).unwrap();
        assert_eq!(frame.num_signatures, 13);
        assert_eq!(frame.offset, 1);
        assert_eq!(offset, 1 + 13 * core::mem::size_of::<Signature>());
    }

    #[test]
    fn test_non_zero_offset() {
        let mut bytes = serialize_short_vec(&vec![Signature::default()]);
        bytes.insert(0, 0); // Insert a byte at the beginning of the packet.
        let mut offset = 1; // Start at the second byte.
        let frame = SignatureFrame::try_new(&bytes, &mut offset).unwrap();
        assert_eq!(frame.num_signatures, 1);
        assert_eq!(frame.offset, 2);
        assert_eq!(offset, 2 + core::mem::size_of::<Signature>());
    }

    #[test]
    fn test_multibyte_signature_count() {
        let signatures = vec![Signature::default(); 128];
        let bytes = serialize_short_vec(&signatures);
        let mut offset = 0;
        assert!(SignatureFrame::try_new(&bytes, &mut offset).is_err());
    }

    #[test]
    fn test_u16_max_signatures() {
        let signatures = vec![Signature::default(); u16::MAX as usize];
        let bytes = serialize_short_vec(&signatures);
        let mut offset = 0;
        assert!(SignatureFrame::try_new(&bytes, &mut offset).is_err());
    }
}
