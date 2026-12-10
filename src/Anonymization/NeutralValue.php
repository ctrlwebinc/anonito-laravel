<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

/**
 * Valeur neutre acceptée par une colonne NOT NULL d'un type donné : 0, chaîne vide, date
 * origine ou objet JSON vide. Sert à l'anonymisation (`null` sur une colonne NOT NULL) et à
 * la restauration (colonne exclue mais obligatoire en local).
 */
final class NeutralValue
{
    public static function for(string $type): string|int
    {
        $type = strtolower($type);

        return match (true) {
            (bool) preg_match('/int|decimal|numeric|float|double|real|bit|bool/', $type) => 0,
            str_starts_with($type, 'datetime') || str_starts_with($type, 'timestamp') => '1970-01-01 00:00:00',
            str_starts_with($type, 'date') => '1970-01-01',
            str_starts_with($type, 'time') => '00:00:00',
            str_starts_with($type, 'year') => '1970',
            str_starts_with($type, 'json') => '{}',
            default => '',
        };
    }
}
