<?php

declare(strict_types=1);

/*
 * TEST ONLY (EnvironmentTest): runs every public operation and prints, as JSON, the error
 * name each one throws ("ok" if none), plus Environment::problem(). Started with
 * `-d disable_functions=...` to remove a capability the package needs.
 */

use Jw1980\Pqc\Internal\Environment;
use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\PqcException;
use Jw1980\Pqc\Tests\Support\Repo;

require \dirname(__DIR__, 2) . '/vendor/autoload.php';

$kem = Repo::unhex(Repo::vectors()['kem_keys'][0]['public_key']);
$s = Repo::vectors()['signatures'][1];
[$sigKey, $purpose, $message, $signature] = [Repo::unhex($s['public_key']), Repo::unhex($s['purpose']), Repo::unhex($s['message']), Repo::unhex($s['signature'])];
$calls = [
    'seal' => static fn() => Pqc::seal($kem, 'pqc/test/v1', '', 'x'),
    'kemEncapsulateExport' => static fn() => Pqc::kemEncapsulateExport($kem, 'pqc/test/v1', 32),
    'verify' => static fn() => Pqc::verify($sigKey, $purpose, $message, $signature),
    'checkKemPublicKey' => static fn() => Pqc::checkKemPublicKey($kem),
    'checkSigPublicKey' => static fn() => Pqc::checkSigPublicKey($sigKey),
    'keyId' => static fn() => Pqc::keyId($kem),
];
$out = [];
foreach ($calls as $name => $call) {
    try {
        $call();
        $out[$name] = 'ok';
    } catch (PqcException $e) {
        $out[$name] = $e->errorName();
    } catch (\Throwable $e) {
        $out[$name] = 'escaped ' . $e::class;
    }
}
$out['problem'] = Environment::problem();
echo \json_encode($out, \JSON_THROW_ON_ERROR);
