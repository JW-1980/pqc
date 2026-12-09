<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests\Support;

use PHPUnit\Framework\TestCase;

/**
 * Runs the Rust core's `interop` example (crates/pqc/examples/interop.rs) as an oracle.
 * Requests are lines `op hex...` (`-` = empty); answers are `ok [hex]` or `error <Name>`.
 */
final class Interop
{
    public static function binary(): ?string
    {
        $path = \getenv('PQC_INTEROP_BIN');
        if (!\is_string($path) || $path === '') {
            $path = Repo::path('target/debug/examples/interop');
        }

        return \is_file($path) && \is_executable($path) ? $path : null;
    }

    public static function requireBinary(): string
    {
        $binary = self::binary();
        if ($binary === null) {
            TestCase::markTestSkipped(
                'Rust interop helper not built: run `cargo build -p pqc --example interop` '
                . 'in the repository root, or set PQC_INTEROP_BIN.',
            );
        }

        return $binary;
    }

    public static function hex(string $bytes): string
    {
        return $bytes === '' ? '-' : \bin2hex($bytes);
    }

    /**
     * @param list<list<string>> $requests each: operation followed by binary arguments
     * @return list<array{0: string, 1: string}> per request: status (`ok`/`error`), payload
     *                                         (binary output for ok, error name for error)
     */
    public static function run(array $requests): array
    {
        $binary = self::requireBinary();
        $input = '';
        foreach ($requests as $request) {
            $op = \array_shift($request);
            $input .= $op . ' ' . \implode(' ', \array_map(self::hex(...), $request)) . "\n";
        }
        $process = \proc_open([$binary], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!\is_resource($process)) {
            throw new \RuntimeException('cannot start the interop helper');
        }
        // Feed stdin and drain stdout at the same time: an answer can be larger than a pipe
        // buffer, so writing everything first would deadlock.
        \stream_set_blocking($pipes[0], false);
        \stream_set_blocking($pipes[1], false);
        $output = '';
        $offset = 0;
        $length = \strlen($input);
        $stdinOpen = true;
        while (true) {
            $read = [$pipes[1]];
            $write = $stdinOpen ? [$pipes[0]] : [];
            $except = null;
            if (\stream_select($read, $write, $except, 30) === false) {
                throw new \RuntimeException('stream_select failed');
            }
            if ($write !== []) {
                $written = \fwrite($pipes[0], \substr($input, $offset, 65536));
                if ($written === false) {
                    throw new \RuntimeException('cannot write to the interop helper');
                }
                $offset += $written;
                if ($offset >= $length) {
                    \fclose($pipes[0]);
                    $stdinOpen = false;
                }
            }
            if ($read !== []) {
                $chunk = \fread($pipes[1], 65536);
                if ($chunk === false || ($chunk === '' && \feof($pipes[1]))) {
                    break;
                }
                $output .= $chunk;
            }
        }
        $stderr = (string) \stream_get_contents($pipes[2]);
        \fclose($pipes[1]);
        \fclose($pipes[2]);
        $code = \proc_close($process);
        if ($code !== 0) {
            throw new \RuntimeException("interop helper exited with $code: $stderr");
        }
        $lines = \explode("\n", \rtrim($output, "\n"));
        if (\count($lines) !== \count($requests)) {
            throw new \RuntimeException('interop helper gave ' . \count($lines) . ' answers for ' . \count($requests) . ' requests');
        }
        $answers = [];
        foreach ($lines as $line) {
            $parts = \explode(' ', $line);
            $status = $parts[0];
            $payload = $parts[1] ?? '';
            if ($status === 'ok') {
                $answers[] = ['ok', $payload === '' || $payload === '-' ? '' : Repo::unhex($payload)];
            } elseif ($status === 'error') {
                $answers[] = ['error', $payload];
            } else {
                throw new \RuntimeException("interop helper did not understand a request: $line");
            }
        }

        return $answers;
    }
}
