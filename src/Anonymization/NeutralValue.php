<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

/**
 * Neutral value accepted by a NOT NULL column of a given type: 0, empty string, epoch date,
 * empty JSON object, and on PostgreSQL the nil UUID, an empty array or a zero address. Used
 * by anonymization (`null` on a NOT NULL column) and by restore (a column that is excluded
 * but required locally). The types are those Laravel reads from the schema.
 */
final class NeutralValue
{
    public const string NIL_UUID = '00000000-0000-0000-0000-000000000000';

    public static function for(string $type): string|int
    {
        $type = strtolower($type);

        return match (true) {
            str_ends_with($type, '[]') => '{}',
            str_starts_with($type, 'uuid') => self::NIL_UUID,
            str_starts_with($type, 'inet') => '0.0.0.0',
            str_starts_with($type, 'cidr') => '0.0.0.0/32',
            str_starts_with($type, 'macaddr') => '00:00:00:00:00:00',
            str_starts_with($type, 'interval') => '00:00:00',
            (bool) preg_match('/int|decimal|numeric|float|double|real|bit|bool|money/', $type) => 0,
            str_starts_with($type, 'datetime') || str_starts_with($type, 'timestamp') => '1970-01-01 00:00:00',
            str_starts_with($type, 'date') => '1970-01-01',
            str_starts_with($type, 'time') => '00:00:00',
            str_starts_with($type, 'year') => '1970',
            str_starts_with($type, 'json') => '{}',
            default => '',
        };
    }
}
