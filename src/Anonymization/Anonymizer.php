<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

use Stringable;

/**
 * Applique la règle d'une colonne à une valeur. Toutes les transformations sont
 * déterministes : même valeur, même résultat (jointures et déduplication des blocs gardées).
 * Une valeur NULL reste NULL, quelle que soit la stratégie (sauf `fixed`).
 */
final class Anonymizer
{
    public function __construct(
        private readonly Pseudonymizer $pseudonymizer,
        private readonly FakeValueGenerator $fakes = new FakeValueGenerator,
    ) {}

    public function apply(ColumnRule $rule, mixed $value): mixed
    {
        if ($rule->strategy === 'fixed') {
            return $rule->options['value'] ?? $this->emptyValue($rule);
        }

        if ($value === null || $rule->strategy === 'keep') {
            return $value;
        }

        $string = $this->stringify($value);

        return match ($rule->strategy) {
            'null' => $rule->nullable ? null : $this->emptyValue($rule),
            'hash' => $this->hash($rule, $string),
            'fake' => $this->fake($rule, $string),
            'mask' => $this->fit($rule, $this->mask($rule, $string)),
            default => null,
        };
    }

    /**
     * @param  list<ColumnRule>  $columns
     * @param  array<string, mixed>  $row
     * @return list<mixed> valeurs dans l'ordre des colonnes
     */
    public function row(array $columns, array $row): array
    {
        $values = [];

        foreach ($columns as $column) {
            $values[] = $this->apply($column, $row[$column->name] ?? null);
        }

        return $values;
    }

    private function hash(ColumnRule $rule, string $value): string|int
    {
        $domain = is_string($rule->options['domain'] ?? null) ? $rule->options['domain'] : 'hash';
        $digest = $this->pseudonymizer->digest($domain, $value);

        if ($this->isInteger($rule)) {
            return $this->integerFrom($rule, $digest);
        }

        $length = is_int($rule->options['length'] ?? null) ? $rule->options['length'] : 64;

        return $this->fit($rule, substr(bin2hex($digest), 0, max(8, min(64, $length))));
    }

    private function fake(ColumnRule $rule, string $value): string|int
    {
        $type = is_string($rule->options['fake_type'] ?? null) ? $rule->options['fake_type'] : 'text';
        $domain = is_string($rule->options['domain'] ?? null) ? $rule->options['domain'] : 'fake:'.$type;
        $digest = $this->pseudonymizer->digest($domain, $value);

        if ($this->isInteger($rule)) {
            return $this->integerFrom($rule, $digest);
        }

        return $this->fit($rule, $this->fakes->generate($type, new Seed($digest), $value));
    }

    /**
     * Garde `keep_start` et `keep_end` caractères, masque le reste. Si on garderait tout,
     * on masque tout.
     */
    private function mask(ColumnRule $rule, string $value): string
    {
        $keepStart = max(0, (int) ($rule->options['keep_start'] ?? 0));
        $keepEnd = max(0, (int) ($rule->options['keep_end'] ?? 0));
        $char = is_string($rule->options['mask_char'] ?? null) && $rule->options['mask_char'] !== '' ? mb_substr($rule->options['mask_char'], 0, 1) : '*';
        $length = mb_strlen($value);

        if ($keepStart + $keepEnd >= $length) {
            return str_repeat($char, $length);
        }

        return mb_substr($value, 0, $keepStart)
            .str_repeat($char, $length - $keepStart - $keepEnd)
            .($keepEnd > 0 ? mb_substr($value, -$keepEnd) : '');
    }

    /**
     * Valeur neutre pour une colonne NOT NULL : 0, chaîne vide ou date origine.
     */
    private function emptyValue(ColumnRule $rule): string|int|null
    {
        $type = strtolower($rule->type);

        return match (true) {
            $rule->nullable && $rule->strategy !== 'fixed' => null,
            (bool) preg_match('/int|decimal|numeric|float|double|real|bit|bool/', $type) => 0,
            str_starts_with($type, 'datetime') || str_starts_with($type, 'timestamp') => '1970-01-01 00:00:00',
            str_starts_with($type, 'date') => '1970-01-01',
            str_starts_with($type, 'time') => '00:00:00',
            str_starts_with($type, 'year') => '1970',
            str_starts_with($type, 'json') => '{}',
            default => '',
        };
    }

    private function isInteger(ColumnRule $rule): bool
    {
        return (bool) preg_match('/^(tiny|small|medium|big)?int(eger)?\b/i', $rule->type);
    }

    /**
     * Entier positif tiré de l'empreinte, borné à la plage de la colonne.
     */
    private function integerFrom(ColumnRule $rule, string $digest): int
    {
        /** @var array{1: int} $unpacked */
        $unpacked = unpack('N', $digest);
        $max = match (true) {
            (bool) preg_match('/^tinyint/i', $rule->type) => 127,
            (bool) preg_match('/^smallint/i', $rule->type) => 32767,
            (bool) preg_match('/^mediumint/i', $rule->type) => 8388607,
            default => 2147483647,
        };

        return ($unpacked[1] & 0x7FFFFFFF) % ($max + 1);
    }

    /**
     * Coupe une chaîne à la longueur déclarée (`varchar(20)`, `char(8)`), pour que la
     * restauration ne la refuse pas.
     */
    private function fit(ColumnRule $rule, string $value): string
    {
        if (preg_match('/^(?:var)?char\((\d+)\)/i', $rule->type, $matches) === 1) {
            return mb_substr($value, 0, (int) $matches[1]);
        }

        return $value;
    }

    private function stringify(mixed $value): string
    {
        return match (true) {
            is_string($value) => $value,
            is_bool($value) => $value ? '1' : '0',
            is_int($value), is_float($value) => (string) $value,
            $value instanceof Stringable => (string) $value,
            default => (string) json_encode($value),
        };
    }
}
