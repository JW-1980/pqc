//! Elke ongeldige invoer (afgekapt, verlengd, bits omgezet, willekeurig) geeft een fout: geen
//! panic en geen acceptatie. Deterministisch, dus op elke machine dezelfde invoer.

use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use pqc_verify::{Algorithm, Error, verify};

/// splitmix64: alleen een bron van testinvoer, geen cryptografische generator.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

fn check<P: MlDsaParams>(alg: Algorithm) {
    let mut g = Gen(alg.cose_id() as u64);
    let sk = ExpandedSigningKey::<P>::from_seed(&[9; 32].into());
    let pk = sk.verifying_key().encode().to_vec();
    let message = b"authData||clientDataHash";
    let sig = sk.sign_deterministic(message, &[]).unwrap();
    let sig = sig.encode().to_vec();
    assert_eq!(verify(alg, &pk, message, &sig), Ok(()));

    for len in (0..sig.len()).chain([sig.len() + 1, 2 * sig.len()]) {
        let mut bad = sig.clone();
        bad.resize(len, 0);
        let result = verify(alg, &pk, message, &bad);
        assert_eq!(result, Err(Error::InvalidSignature), "{alg:?} {len}");
    }
    for len in (0..pk.len()).chain([pk.len() + 1, 2 * pk.len()]) {
        let mut bad = pk.clone();
        bad.resize(len, 0);
        let result = verify(alg, &bad, message, &sig);
        assert_eq!(result, Err(Error::InvalidPublicKey), "{alg:?} {len}");
    }
    // Elke bit van de hint (omega + k bytes aan het eind, FIPS 204 Algorithm 20).
    let hint = match alg {
        Algorithm::MlDsa44 => 84,
        Algorithm::MlDsa65 => 61,
        Algorithm::MlDsa87 => 83,
    };
    for bit in 0..8 * hint {
        let mut bad = sig.clone();
        bad[sig.len() - hint + bit / 8] ^= 1 << (bit % 8);
        assert!(verify(alg, &pk, message, &bad).is_err(), "{alg:?} {bit}");
    }
    for i in 0..300 {
        let mut bad = sig.clone();
        bad[g.below(sig.len())] ^= 1 << g.below(8);
        assert!(verify(alg, &pk, message, &bad).is_err(), "{alg:?} {i}");
        let mut bad = pk.clone();
        bad[g.below(pk.len())] ^= 1 << g.below(8);
        assert!(verify(alg, &bad, message, &sig).is_err(), "{alg:?} {i}");
        let random = g.bytes(sig.len());
        assert!(verify(alg, &pk, message, &random).is_err(), "{alg:?} {i}");
        let random = g.bytes(pk.len());
        assert!(verify(alg, &random, message, &sig).is_err(), "{alg:?} {i}");
    }
}

#[test]
fn ml_dsa_44() {
    check::<MlDsa44>(Algorithm::MlDsa44);
}

#[test]
fn ml_dsa_65() {
    check::<MlDsa65>(Algorithm::MlDsa65);
}

#[test]
fn ml_dsa_87() {
    check::<MlDsa87>(Algorithm::MlDsa87);
}
