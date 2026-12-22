//! A random generator that hands out exactly the bytes drawn (or supplied) beforehand.
//!
//! Every operation draws its randomness from the operating system first, so that a generator
//! failure is [`crate::Error::RandomnessUnavailable`] before any cryptography runs, and so that
//! the `hazmat` variants can supply the same bytes for known-answer tests.
//!
//! Seal and export: hpke 0.15.2 draws 32 bytes for ML-KEM-1024 and then 48 bytes for the
//! P-384 ephemeral scalar. Drawing more means the 48 bytes were zero or at least the group
//! order (P-384 rejection sampling); that has probability below 2^-189, and the specification
//! then raises an exception too (draft-irtf-cfrg-concrete-hybrid-kems-04 §3.1.1). Signing:
//! ml-dsa draws the 32-byte `rnd`, ecdsa the 66-byte (one P-521 field element) RFC 6979 extra input. A draw beyond the
//! supplied bytes, or fewer bytes drawn than supplied ([`FixedRng::finish`]), is a broken
//! invariant of a pinned dependency and panics rather than yielding predictable bytes. The
//! HPKE-PQ A.6 known-answer test through `hazmat::seal_with_encap_seed` checks the seal order.

use core::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng, utils};

pub(crate) struct FixedRng<'a> {
    bytes: &'a [u8],
    used: usize,
}

impl<'a> FixedRng<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        FixedRng { bytes, used: 0 }
    }

    /// Panics unless every supplied byte was drawn.
    pub(crate) fn finish(self) {
        assert_eq!(self.used, self.bytes.len(), "randomness not fully consumed");
    }
}

impl TryRng for FixedRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        let end = self.used + dest.len();
        assert!(
            end <= self.bytes.len(),
            "randomness drawn beyond the supplied bytes"
        );
        dest.copy_from_slice(&self.bytes[self.used..end]);
        self.used = end;
        Ok(())
    }
}

impl TryCryptoRng for FixedRng<'_> {}
