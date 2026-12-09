<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests\Support;

/** Paths and JSON files of the repository the package lives in. */
final class Repo
{
    public static function path(string $relative): string
    {
        return \dirname(__DIR__, 4) . '/' . $relative;
    }

    /** @return array<mixed> */
    public static function json(string $relative): array
    {
        $text = \file_get_contents(self::path($relative));
        if ($text === false) {
            throw new \RuntimeException("cannot read $relative");
        }
        $data = \json_decode($text, true, 512, \JSON_THROW_ON_ERROR);
        if (!\is_array($data)) {
            throw new \RuntimeException("$relative is not a JSON object");
        }

        return $data;
    }

    /** @return array<mixed> */
    public static function vectors(): array
    {
        static $vectors = null;

        return $vectors ??= self::json('vectors/pqc-v2.json');
    }

    public static function unhex(string $hex): string
    {
        if ($hex === '') {
            return '';
        }
        $bin = \hex2bin($hex);
        if ($bin === false) {
            throw new \RuntimeException('bad hex');
        }

        return $bin;
    }
}
