//! Hybrid post-quantum seal/open and sign/verify, bytes in and bytes out.
//!
//! This crate is the Rust core described in `docs/functional-design.md`:
//!
//! All built suites are security level 5 (FD decision D12): ML-KEM-1024 and ML-DSA-87, combined
//! with NIST P-384 (seal, export) and NIST P-521 (signatures, decision PQC-AF-31).
//!
//! * **Seal / open** (suite `0x0002`): HPKE (RFC 9180) base mode, single shot, with the
//!   MLKEM1024-P384 KEM (`0x0051`, draft-ietf-hpke-pq), HKDF-SHA384 and AES-256-GCM.
//! * **Sign / verify** (suite `0x0104`): composite ML-DSA-87 + ECDSA P-521 with SHA-512
//!   pre-hash (RFC 10073, `id-MLDSA87-ECDSA-P521-SHA512`): the bytes after the two-byte suite id
//!   are exactly the RFC 10073 signature. ML-DSA signing and ECDSA nonces are hedged; the
//!   ECDSA DER is parsed strictly (`docs/security.md`).
//! * **Shared-secret export** (suite `0x0004`): the HPKE exporter with the export-only AEAD
//!   id `0xffff`, same MLKEM1024-P384 keys ([`kem_encapsulate_export`],
//!   [`kem_decapsulate_export`]).
//! * **Public-key checks**: [`check_kem_public_key`], [`check_sig_public_key`]. A seal public
//!   key is `ML-KEM-1024 ek (1568) || P-384 uncompressed point (97)`.
//!
//! The suites `0x0001`, `0x0003`, `0x0101` (level 3) and `0x0103` (ML-DSA-87 + ECDSA P-384,
//! replaced by `0x0104`) are retired: their ids stay reserved and every operation on them
//! returns [`Error::UnsupportedSuite`].
//!
//! Private keys: a 32-byte seed for the KEM; 114 bytes for signatures (ML-DSA-87 seed ||
//! RFC 5915 `ECPrivateKey` DER, RFC 10073 §4). Every sealed message and signature starts
//! with a two-byte big-endian suite id. Every operation takes a `purpose` label (1 to 255
//! bytes of printable ASCII, `0x20..=0x7e`), which is bound into the cryptography.
//!
//! ```
//! let (seed, public_key) = pqc::kem_generate()?;
//! let sealed = pqc::seal(&public_key, b"example/doc/v1", b"header", b"hello")?;
//! let plaintext = pqc::open(seed.as_bytes(), b"example/doc/v1", b"header", &sealed)?;
//! assert_eq!(&plaintext[..], b"hello");
//!
//! let (private, public) = pqc::sig_generate()?;
//! let signature = pqc::sign(private.as_bytes(), b"example/doc/v1", b"message")?;
//! pqc::verify(&public, b"example/doc/v1", b"message", &signature)?;
//! # Ok::<(), pqc::Error>(())
//! ```
//!
//! # WebAssembly
//!
//! The crate builds for `wasm32-unknown-unknown` as is: on that target it enables
//! `getrandom`'s `wasm_js` feature itself, so randomness comes from
//! `crypto.getRandomValues` (a browser, or Node.js with `globalThis.crypto`). A downstream
//! `wasm-bindgen` crate needs nothing else to compile, and may copy the optional `--cfg` flags of
//! this workspace's `.cargo/config.toml` (`aes_backend="soft"`, `polyval_backend="soft"`,
//! `sha2_backend="soft"`, `keccak_backend="soft"`) into its own `.cargo/config.toml` or
//! `RUSTFLAGS`, because Cargo does not pass rustflags on to dependents. On wasm32 the dependencies already fall back to
//! portable code; the flags make that explicit. WebAssembly gives no constant-time
//! guarantee (see `docs/security.md`). The `wasm_js` backend imports from JavaScript, so on a
//! non-JavaScript WebAssembly host the module fails to instantiate (fail-closed).
//!
//! # Features
//!
//! * `hazmat`: deterministic variants for test vectors only (module `hazmat`). It does not
//!   change [`seal`] or [`sign`], but Cargo unifies features across a build: if any crate in
//!   a product's dependency graph enables `pqc/hazmat`, the module is callable from every
//!   crate in that build. Enable it in `[dev-dependencies]` only, and check
//!   `cargo tree -e normal,features -i pqc` (see `docs/security.md`, "Rules for callers").
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod error;
mod export;
mod kem;
mod purpose;
mod rng;
mod secret;
mod sig;
pub mod suites;

#[cfg(feature = "hazmat")]
pub mod hazmat;

pub use error::Error;
pub use export::{kem_decapsulate_export, kem_encapsulate_export};
pub use kem::{check_kem_public_key, kem_generate, kem_public_key, open, seal};
pub use secret::{KemSeed, Secret, SigPrivateKey};
pub use sig::{
    EcdsaSignatureFormat, PreparedSignature, check_sig_public_key, sig_generate,
    sig_mldsa_generate, sig_mldsa_public_key, sig_public_key, sig_public_key_from_parts, sign,
    sign_finish, sign_prepare, verify,
};

use sha2::{Digest, Sha256};

/// Key id of a public key: the SHA-256 of its raw bytes (FD §4.3).
///
/// Accepts a seal public key (1665 bytes) or a signature public key (2725 bytes); any
/// other length is [`Error::InvalidKey`]. The key's content is not otherwise checked.
pub fn key_id(public_key: &[u8]) -> Result<[u8; 32], Error> {
    match public_key.len() {
        suites::SEAL_PUBLIC_KEY_LEN | suites::SIG_PUBLIC_KEY_LEN => {
            Ok(Sha256::digest(public_key).into())
        }
        _ => Err(Error::InvalidKey),
    }
}

/// Fills `buf` from the operating system generator; a failure is an error, never a default.
fn os_random(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|_| Error::RandomnessUnavailable)
}
