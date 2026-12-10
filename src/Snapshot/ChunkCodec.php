<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Snapshot;

use RuntimeException;

/**
 * Format 1 des blocs : une ligne JSON par enregistrement (tableau des valeurs, dans l'ordre
 * des colonnes du manifeste), le tout compressé en zlib. Une chaîne qui n'est pas de
 * l'UTF-8 valide (binaire) est encodée `{"b64": "…"}`. Partagé avec l'extension WordPress.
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
            throw new RuntimeException('Compression du bloc impossible.');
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
            throw new RuntimeException('Bloc illisible (décompression impossible).');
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
