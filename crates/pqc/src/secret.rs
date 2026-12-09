use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A fixed-size secret byte string that is wiped from memory when dropped.
///
/// `Debug` never prints the bytes. Copies the caller makes with [`Secret::as_bytes`] are
/// the caller's to wipe.
#[derive(Clone)]
pub struct Secret<const N: usize>([u8; N]);

/// The 32-byte private seed of a seal key pair (the X-Wing decapsulation key).
pub type KemSeed = Secret<32>;

/// The 64-byte private key of a signing key pair: ML-DSA-65 seed (32) || Ed25519 seed (32).
pub type SigPrivateKey = Secret<64>;

impl<const N: usize> Secret<N> {
    pub(crate) fn new(bytes: [u8; N]) -> Self {
        Secret(bytes)
    }

    pub(crate) fn as_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }

    /// The secret bytes.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> ZeroizeOnDrop for Secret<N> {}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret<{N}>(..)")
    }
}
