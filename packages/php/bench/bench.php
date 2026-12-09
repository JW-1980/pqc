<?php

// Times Pqc::seal and Pqc::verify on this host: php bench/bench.php [iterations]
// Uses the keys and a signature of vectors/pqc-v1.json when run inside the repository.

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use Jw1980\Pqc\Pqc;

$iterations = max(1, (int) ($argv[1] ?? 20));
$vectors = json_decode((string) file_get_contents(__DIR__ . '/../../../vectors/pqc-v1.json'), true, 512, JSON_THROW_ON_ERROR);
$sealKey = hex2bin($vectors['kem_keys'][0]['public_key']);
$sig = $vectors['signatures'][1];
[$sigKey, $purpose, $message, $signature] = array_map('hex2bin', [$sig['public_key'], $sig['purpose'], $sig['message'], $sig['signature']]);

$time = static function (callable $op) use ($iterations): array {
    $op(); // warm-up (autoload, caches)
    $samples = [];
    for ($i = 0; $i < $iterations; ++$i) {
        $t = hrtime(true);
        $op();
        $samples[] = (hrtime(true) - $t) / 1e6;
    }
    sort($samples);

    return [array_sum($samples) / count($samples), $samples[intdiv(count($samples), 2)], $samples[0], end($samples)];
};

printf(
    "PHP %s, libsodium %s, opcache.enable_cli=%s, jit=%s, seal backend %s, %d iterations\n",
    PHP_VERSION,
    SODIUM_LIBRARY_VERSION,
    ini_get('opcache.enable_cli') ?: '0',
    (function_exists('opcache_get_status') && (opcache_get_status(false)['jit']['on'] ?? false)) ? 'on' : 'off',
    Pqc::sealBackend(),
    $iterations,
);
foreach ([
    'seal 32 B' => static fn() => Pqc::seal($sealKey, 'bench/seal/v1', '', str_repeat('k', 32)),
    'seal 64 KiB' => static fn() => Pqc::seal($sealKey, 'bench/seal/v1', '', str_repeat('k', 65536)),
    'verify' => static fn() => Pqc::verify($sigKey, $purpose, $message, $signature),
] as $name => $op) {
    [$mean, $median, $min, $max] = $time($op);
    printf("%-12s mean %7.2f ms  median %7.2f ms  min %7.2f ms  max %7.2f ms\n", $name, $mean, $median, $min, $max);
}
