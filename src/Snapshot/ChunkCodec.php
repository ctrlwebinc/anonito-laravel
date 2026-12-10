<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Snapshot;

use RuntimeException;

/**
 * Chunk format 1: one JSON line per record (array of values, in the manifest's column
 * order), all compressed with zlib. A string that is not valid UTF-8 (binary) is encoded
 * as `{"b64": "…"}`. Shared with the WordPress plugin.
 */
final class ChunkCodec
{
    public const int FORMAT = 1;

    /**
     * @param  list<mixed>  $values
     */
    public static function encodeRow(array $values): string
    {
        foreach ($values as $index => $value) {
            if (is_string($value) && ! mb_check_encoding($value, 'UTF-8')) {
                $values[$index] = ['b64' => base64_encode($value)];
            }
        }

        return json_encode($values, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR)."\n";
    }

    public static function compress(string $payload): string
    {
        $compressed = gzcompress($payload, 6);

        if ($compressed === false) {
            throw new RuntimeException('Unable to compress the chunk.');
        }

        return $compressed;
    }

    /**
     * @return \Generator<int, list<mixed>>
     */
    public static function decode(string $compressed): \Generator
    {
        $payload = gzuncompress($compressed);

        if ($payload === false) {
            throw new RuntimeException('Unreadable chunk (decompression failed).');
        }

        $offset = 0;
        $length = strlen($payload);

        while ($offset < $length) {
            $end = strpos($payload, "\n", $offset);
            $end = $end === false ? $length : $end;
            $line = substr($payload, $offset, $end - $offset);
            $offset = $end + 1;

            if ($line === '') {
                continue;
            }

            /** @var list<mixed> $values */
            $values = json_decode($line, true, 512, JSON_THROW_ON_ERROR);

            foreach ($values as $index => $value) {
                if (is_array($value) && isset($value['b64']) && is_string($value['b64'])) {
                    $values[$index] = base64_decode($value['b64'], true);
                }
            }

            yield $values;
        }
    }
}
