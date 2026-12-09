<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

use Jw1980\Pqc\PqcError;
use Jw1980\Pqc\PqcException;
use ParagonIE\PQCrypto\Exception\MLKemInternalException;
use ParagonIE\PQCrypto\MLKem1024;

/**
 * Encapsulation of the hybrid KEM MLKEM1024-P384 (HPKE KEM id 0x0051), sender side only:
 * draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3 with the combiner of
 * draft-irtf-cfrg-hybrid-kems-12 §5.5 (CG):
 *
 *     ek  = ek_PQ (1568) || ek_T (97)          enc = ct_PQ (1568) || ct_T (97)
 *     (ct_PQ, ss_PQ) = ML-KEM-1024.Encaps(ek_PQ; m)            m = randomness[0..32]
 *     sk_e = randomness[32..80] as a scalar in [1, n-1]; ct_T = sk_e * G
 *     ss_T = x(sk_e * ek_T)
 *     ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")
 *
 * The order of the 80 bytes of randomness is that of draft-ietf-hpke-pq-05 Appendix A.6
 * (`ikmE`), which the tests reproduce. ML-KEM-1024 is paragonie/pqcrypto_compat 0.4.0 (pure
 * PHP, not audited: see README.md); P-384 is OpenSSL.
 *
 * @internal
 */
final class MlKem1024P384
{
    public const PUBLIC_KEY_LENGTH = 1665;
    public const ENC_LENGTH = 1665;
    public const RANDOMNESS_LENGTH = 80;
    public const MLKEM_EK_LENGTH = 1568;
    private const LABEL = 'MLKEM1024-P384';

    private function __construct() {}

    /**
     * @param callable(): string $randomness returns 80 bytes; called again (at most 4 times in
     *                                       all) if the P-384 part is not a scalar in [1, n-1],
     *                                       which happens with probability below 2^-189
     *
     * @return array{0: string, 1: string} enc (1665 bytes), shared secret (32 bytes)
     *
     * @throws PqcException InvalidKey (the caller checks the key first, so not expected)
     */
    public static function encapsulate(string $publicKey, callable $randomness): array
    {
        $ekPq = \substr($publicKey, 0, self::MLKEM_EK_LENGTH);
        $ekT = \substr($publicKey, self::MLKEM_EK_LENGTH);
        $peer = P384::publicKey($ekT);
        if (\strlen($publicKey) !== self::PUBLIC_KEY_LENGTH || $peer === null) {
            throw new PqcException(PqcError::InvalidKey);
        }
        for ($attempt = 0; ; ++$attempt) {
            $random = $randomness();
            if (\strlen($random) !== self::RANDOMNESS_LENGTH) {
                throw new \LogicException('encapsulation randomness must be 80 bytes');
            }
            $scalar = \substr($random, 32);
            if (P384::isScalar($scalar)) {
                break;
            }
            Wipe::all($random, $scalar);
            if ($attempt >= 3) {
                throw new \RuntimeException('no valid P-384 scalar in four draws of randomness');
            }
        }
        $m = \substr($random, 0, 32);
        try {
            $pq = MLKem1024::encapsulateInternal($ekPq, $m);
        } catch (MLKemInternalException $e) {
            throw new PqcException(PqcError::InvalidKey, $e);
        } finally {
            Wipe::all($random, $m);
        }
        [$ephemeral, $ctT] = P384::keyPair($scalar);
        Wipe::all($scalar);
        $ssT = P384::ecdh($ephemeral, $peer);
        $ssPq = $pq['sharedKey'];
        $sharedSecret = \hash('sha3-256', $ssPq . $ssT . $ctT . $ekT . self::LABEL, true);
        Wipe::all($ssPq, $ssT);

        return [$pq['ciphertext'] . $ctT, $sharedSecret];
    }
}
