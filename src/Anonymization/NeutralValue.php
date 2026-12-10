<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

/**
 * Valeur neutre acceptée par une colonne NOT NULL d'un type donné : 0, chaîne vide, date
 * origine, objet JSON vide, et pour PostgreSQL UUID nul, tableau vide ou adresse nulle. Sert
 * à l'anonymisation (`null` sur une colonne NOT NULL) et à la restauration (colonne exclue
 * mais obligatoire en local). Les types sont ceux que Laravel lit dans le schéma.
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
