//! ML-DSA-verificatie (FIPS 204) voor WebAuthn/COSE (RFC 9964).
//!
//! COSE-algoritme-ids: ML-DSA-44 = -48, ML-DSA-65 = -49, ML-DSA-87 = -50.
//! Verificatie is "pure" ML-DSA met een lege context, zoals RFC 9964 voorschrijft.

use ml_dsa::{
    EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey,
};

/// Ondersteunde ML-DSA-parametersets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

/// Reden waarom verificatie niet kon slagen.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    UnsupportedAlgorithm(i64),
    InvalidPublicKey,
    InvalidSignature,
    /// De handtekening is goed gevormd maar klopt niet.
    VerificationFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::UnsupportedAlgorithm(a) => write!(f, "niet-ondersteund COSE-algoritme {a}"),
            Error::InvalidPublicKey => f.write_str("ongeldige publieke sleutel"),
            Error::InvalidSignature => f.write_str("ongeldig handtekeningformaat"),
            Error::VerificationFailed => f.write_str("handtekening klopt niet"),
        }
    }
}

impl std::error::Error for Error {}

impl Algorithm {
    pub fn from_cose(id: i64) -> Result<Self, Error> {
        match id {
            -48 => Ok(Self::MlDsa44),
            -49 => Ok(Self::MlDsa65),
            -50 => Ok(Self::MlDsa87),
            other => Err(Error::UnsupportedAlgorithm(other)),
        }
    }

    pub fn cose_id(self) -> i64 {
        match self {
            Self::MlDsa44 => -48,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
        }
    }
}

fn verify_with<P: MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let encoded =
        EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| Error::InvalidPublicKey)?;
    let key = VerifyingKey::<P>::decode(&encoded);
    let sig_bytes = signature.try_into().map_err(|_| Error::InvalidSignature)?;
    let sig = Signature::<P>::decode(&sig_bytes).ok_or(Error::InvalidSignature)?;
    if key.verify_with_context(message, &[], &sig) {
        Ok(())
    } else {
        Err(Error::VerificationFailed)
    }
}

/// Verifieert `signature` over `message` met een ruwe ML-DSA-publieke sleutel.
pub fn verify(
    alg: Algorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    match alg {
        Algorithm::MlDsa44 => verify_with::<MlDsa44>(public_key, message, signature),
        Algorithm::MlDsa65 => verify_with::<MlDsa65>(public_key, message, signature),
        Algorithm::MlDsa87 => verify_with::<MlDsa87>(public_key, message, signature),
    }
}

/// Zoals [`verify`], maar met een COSE-algoritme-id.
pub fn verify_cose(
    cose_alg: i64,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    verify(
        Algorithm::from_cose(cose_alg)?,
        public_key,
        message,
        signature,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::ExpandedSigningKey;

    fn keypair<P: MlDsaParams>(seed: u8) -> (ExpandedSigningKey<P>, Vec<u8>) {
        let sk = ExpandedSigningKey::<P>::from_seed(&[seed; 32].into());
        let pk = sk.verifying_key().encode().to_vec();
        (sk, pk)
    }

    fn roundtrip<P: MlDsaParams>(alg: Algorithm) {
        let (sk, pk) = keypair::<P>(7);
        let msg = b"authData||clientDataHash";
        let sig = sk.sign_deterministic(msg, &[]).unwrap().encode().to_vec();

        assert_eq!(verify(alg, &pk, msg, &sig), Ok(()));
        assert_eq!(
            verify(alg, &pk, b"andere boodschap", &sig),
            Err(Error::VerificationFailed)
        );

        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(verify(alg, &pk, msg, &bad).is_err());

        let (_, other_pk) = keypair::<P>(8);
        assert_eq!(
            verify(alg, &other_pk, msg, &sig),
            Err(Error::VerificationFailed)
        );

        assert_eq!(
            verify(alg, &pk[1..], msg, &sig),
            Err(Error::InvalidPublicKey)
        );
        assert_eq!(
            verify(alg, &pk, msg, &sig[1..]),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn ml_dsa_44() {
        roundtrip::<MlDsa44>(Algorithm::MlDsa44);
    }
    #[test]
    fn ml_dsa_65() {
        roundtrip::<MlDsa65>(Algorithm::MlDsa65);
    }
    #[test]
    fn ml_dsa_87() {
        roundtrip::<MlDsa87>(Algorithm::MlDsa87);
    }

    #[test]
    fn cose_ids() {
        for (id, a) in [
            (-48, Algorithm::MlDsa44),
            (-49, Algorithm::MlDsa65),
            (-50, Algorithm::MlDsa87),
        ] {
            assert_eq!(Algorithm::from_cose(id), Ok(a));
            assert_eq!(a.cose_id(), id);
        }
        assert_eq!(
            Algorithm::from_cose(-7),
            Err(Error::UnsupportedAlgorithm(-7))
        );
    }

    #[test]
    fn parameter_sets_do_not_cross_verify() {
        let (sk, pk) = keypair::<MlDsa44>(1);
        let sig = sk.sign_deterministic(b"m", &[]).unwrap().encode().to_vec();
        assert!(verify(Algorithm::MlDsa65, &pk, b"m", &sig).is_err());
    }
}
