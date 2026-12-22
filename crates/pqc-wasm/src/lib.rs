//! WebAssembly binding of the `pqc` core (`docs/functional-design.md` §8), built with
//! `wasm-bindgen` and wrapped by the TypeScript package `@jw-1980/pqc` (`packages/js`).
//!
//! This crate is deliberately thin: every function calls exactly one public function of
//! the core and converts bytes. It exports no deterministic or `hazmat` function (FD §3);
//! key generation from a seed is exported as `kemPublicKey`/`sigPublicKey`, which is how a
//! stored key is loaded.
//!
//! # Errors
//!
//! A failure throws a JavaScript `Error` whose `name` is the stable name of the core error
//! ([`pqc::Error::name`]: `InvalidPurpose`, `InvalidKey`, `UnsupportedSuite`, `Malformed`,
//! `OpenFailed`, `VerifyFailed`, `RandomnessUnavailable`, `InvalidLength`) and whose `message` is the core's
//! `Display` text. The TypeScript package turns it into a `PqcError`.
//!
//! # Secrets in memory
//!
//! Secret inputs (seeds, private keys, the plaintext of `seal`) are taken as owned
//! `Vec<u8>`: the `wasm-bindgen` glue copies the caller's `Uint8Array` into WebAssembly
//! memory and hands ownership to this crate, which wipes that copy before it is freed.
//! Secret outputs (generated private keys, the plaintext of `open`) are copied into a new
//! JavaScript `Uint8Array` and the Rust-side buffer is wiped. What this crate cannot wipe:
//! the caller's own `Uint8Array`s, the arrays it returns, and intermediate buffers that
//! dependency crates allocate and free inside WebAssembly linear memory without wiping.

#![deny(unsafe_code)]
#![deny(missing_docs)]

use js_sys::{Array, Uint8Array};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// Turns a core error into a JavaScript `Error` with `name` = the stable error name.
fn to_js(error: pqc::Error) -> JsValue {
    let js_error = js_sys::Error::new(&error.to_string());
    js_error.set_name(error.name());
    js_error.into()
}

/// Copies bytes into a fresh JavaScript `Uint8Array` (outside WebAssembly memory).
fn to_array(bytes: &[u8]) -> Uint8Array {
    Uint8Array::from(bytes)
}

/// Generates a seal key pair. Returns `[privateSeed (32), publicKey (1665)]`.
#[wasm_bindgen(js_name = kemGenerate)]
pub fn kem_generate() -> Result<Array, JsValue> {
    let (seed, public_key) = pqc::kem_generate().map_err(to_js)?;
    // `seed` is a `pqc::KemSeed`, wiped when dropped at the end of this function.
    Ok(Array::of2(
        &to_array(seed.as_bytes()),
        &to_array(&public_key),
    ))
}

/// Derives the 1665-byte seal public key from a 32-byte private seed.
#[wasm_bindgen(js_name = kemPublicKey)]
pub fn kem_public_key(seed: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let seed = Zeroizing::new(seed);
    pqc::kem_public_key(&seed).map_err(to_js)
}

/// Seals `plaintext` to `public_key` for `purpose`, authenticating `aad` (FD §4.1).
#[wasm_bindgen]
pub fn seal(
    public_key: &[u8],
    purpose: &[u8],
    aad: &[u8],
    plaintext: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    let plaintext = Zeroizing::new(plaintext);
    pqc::seal(public_key, purpose, aad, &plaintext).map_err(to_js)
}

/// Opens a sealed message with the recipient's 32-byte private seed.
#[wasm_bindgen]
pub fn open(
    seed: Vec<u8>,
    purpose: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Uint8Array, JsValue> {
    let seed = Zeroizing::new(seed);
    // The core returns `Zeroizing<Vec<u8>>`: wiped when dropped after the copy.
    let plaintext = pqc::open(&seed, purpose, aad, sealed).map_err(to_js)?;
    Ok(to_array(&plaintext))
}

/// Generates a signing key pair. Returns `[privateKey (114), publicKey (2725)]`.
#[wasm_bindgen(js_name = sigGenerate)]
pub fn sig_generate() -> Result<Array, JsValue> {
    let (private, public_key) = pqc::sig_generate().map_err(to_js)?;
    // `private` is a `pqc::SigPrivateKey`, wiped when dropped at the end of this function.
    Ok(Array::of2(
        &to_array(private.as_bytes()),
        &to_array(&public_key),
    ))
}

/// Derives the 2725-byte signature public key from a 114-byte private key.
#[wasm_bindgen(js_name = sigPublicKey)]
pub fn sig_public_key(private_key: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let private_key = Zeroizing::new(private_key);
    pqc::sig_public_key(&private_key).map_err(to_js)
}

/// Signs `message` for `purpose` with a 114-byte private key (FD §4.2, hedged).
#[wasm_bindgen]
pub fn sign(private_key: Vec<u8>, purpose: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
    let private_key = Zeroizing::new(private_key);
    pqc::sign(&private_key, purpose, message).map_err(to_js)
}

/// Verifies a composite signature. Returns nothing on success; throws `VerifyFailed` (or
/// another error) otherwise.
#[wasm_bindgen]
pub fn verify(
    public_key: &[u8],
    purpose: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), JsValue> {
    pqc::verify(public_key, purpose, message, signature).map_err(to_js)
}

/// SHA-256 of a 1665- or 2725-byte public key (FD §4.3).
#[wasm_bindgen(js_name = keyId)]
pub fn key_id(public_key: &[u8]) -> Result<Vec<u8>, JsValue> {
    pqc::key_id(public_key).map(|id| id.to_vec()).map_err(to_js)
}

/// Checks a 1665-byte seal public key without using it (the checks of `seal`). Returns
/// nothing if it is valid; throws `InvalidKey` otherwise.
#[wasm_bindgen(js_name = checkKemPublicKey)]
pub fn check_kem_public_key(public_key: &[u8]) -> Result<(), JsValue> {
    pqc::check_kem_public_key(public_key).map_err(to_js)
}

/// Checks a 2725-byte signature public key without using it. Throws `InvalidKey` if not.
#[wasm_bindgen(js_name = checkSigPublicKey)]
pub fn check_sig_public_key(public_key: &[u8]) -> Result<(), JsValue> {
    pqc::check_sig_public_key(public_key).map_err(to_js)
}

/// Establishes a shared secret of `length` (16 to 64) bytes with the holder of
/// `public_key` (suite `0x0004`). Returns `[encapsulation (1667), secret (length)]`.
#[wasm_bindgen(js_name = kemEncapsulateExport)]
pub fn kem_encapsulate_export(
    public_key: &[u8],
    purpose: &[u8],
    length: usize,
) -> Result<Array, JsValue> {
    let (encapsulation, secret) =
        pqc::kem_encapsulate_export(public_key, purpose, length).map_err(to_js)?;
    // `secret` is `Zeroizing<Vec<u8>>`, wiped when dropped after the copy.
    Ok(Array::of2(&to_array(&encapsulation), &to_array(&secret)))
}

/// Recovers the shared secret of `kemEncapsulateExport` with the recipient's 32-byte seed.
#[wasm_bindgen(js_name = kemDecapsulateExport)]
pub fn kem_decapsulate_export(
    seed: Vec<u8>,
    purpose: &[u8],
    encapsulation: &[u8],
    length: usize,
) -> Result<Uint8Array, JsValue> {
    let seed = Zeroizing::new(seed);
    let secret =
        pqc::kem_decapsulate_export(&seed, purpose, encapsulation, length).map_err(to_js)?;
    Ok(to_array(&secret))
}
