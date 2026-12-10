<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

use DateTimeImmutable;
use Illuminate\Support\Str;
use Throwable;

/**
 * Realistic, deterministic fake values (the `FakeValueType` types on the anonito side).
 * Reserved ranges everywhere: emails and URLs on example.com, phone numbers in 555-01xx,
 * IP addresses from the documentation blocks (RFC 5737). Adding a type requires the same
 * addition in the WordPress plugin and in anonito.
 */
final class FakeValueGenerator
{
    private const array FIRST_NAMES = [
        'Alice', 'Antoine', 'Béatrice', 'Camille', 'Charles', 'Chloé', 'David', 'Élise',
        'Émile', 'Florence', 'Gabriel', 'Hélène', 'Hugo', 'Isabelle', 'Jacob', 'Jade',
        'Julien', 'Léa', 'Louis', 'Lucie', 'Marc', 'Margot', 'Mathis', 'Maya', 'Nathan',
        'Noémie', 'Olivier', 'Rosalie', 'Samuel', 'Sophie', 'Thomas', 'Zoé',
    ];

    private const array LAST_NAMES = [
        'Bélanger', 'Bergeron', 'Bouchard', 'Boucher', 'Caron', 'Côté', 'Cloutier', 'Demers',
        'Dubé', 'Fortin', 'Gagné', 'Gagnon', 'Gauthier', 'Girard', 'Lapointe', 'Lavoie',
        'Leblanc', 'Lefebvre', 'Lemieux', 'Lévesque', 'Martin', 'Morin', 'Ouellet', 'Paquette',
        'Pelletier', 'Poirier', 'Roy', 'Simard', 'Thibault', 'Tremblay', 'Turcotte', 'Vachon',
    ];

    private const array STREETS = [
        'rue des Érables', 'rue Principale', 'boulevard du Lac', 'avenue des Pins',
        'chemin du Moulin', 'rue de l\'Église', 'rue Saint-Jean', 'avenue du Parc',
        'rue des Lilas', 'chemin de la Côte', 'rue Notre-Dame', 'boulevard des Rivières',
    ];

    private const array CITIES = [
        'Québec', 'Montréal', 'Lévis', 'Sherbrooke', 'Trois-Rivières', 'Gatineau', 'Saguenay',
        'Rimouski', 'Drummondville', 'Granby', 'Saint-Hyacinthe', 'Victoriaville',
    ];

    private const array COMPANY_WORDS = [
        'Boréal', 'Horizon', 'Laurentides', 'Nordik', 'Phare', 'Sommet', 'Cèdre', 'Fleuve',
        'Aurore', 'Granit', 'Vigie', 'Mosaïque',
    ];

    private const array COMPANY_SUFFIXES = ['inc.', 'ltée', 'Solutions', 'Groupe', 'Services', 'Conseil'];

    private const array WORDS = [
        'lorem', 'ipsum', 'dolor', 'sit', 'amet', 'consectetur', 'adipiscing', 'elit', 'sed',
        'do', 'eiusmod', 'tempor', 'incididunt', 'ut', 'labore', 'et', 'dolore', 'magna',
        'aliqua', 'enim', 'ad', 'minim', 'veniam', 'quis', 'nostrud', 'exercitation',
    ];

    /**
     * @param  string  $type  a FakeValueType value
     */
    public function generate(string $type, Seed $seed, string $original): string
    {
        return match ($type) {
            'name' => $this->firstName($seed).' '.$this->lastName($seed),
            'first_name' => $this->firstName($seed),
            'last_name' => $this->lastName($seed),
            'email' => $this->slug($this->firstName($seed).'.'.$this->lastName($seed)).'.'.$seed->hex(12).'@example.com',
            'username' => $this->slug($this->firstName($seed)).'_'.$seed->hex(12),
            'phone' => '+1 555-01'.$seed->digits(2).'-'.$seed->digits(4),
            'street_address' => (string) (1 + $seed->int(9999)).', '.$seed->pick(self::STREETS),
            'city' => $seed->pick(self::CITIES),
            'postal_code' => $this->postalCode($seed),
            'company' => $seed->pick(self::COMPANY_WORDS).' '.$seed->pick(self::COMPANY_SUFFIXES),
            'url' => 'https://example.com/'.$seed->hex(12),
            'ip_address' => $seed->pick(['192.0.2', '198.51.100', '203.0.113']).'.'.(1 + $seed->int(254)),
            'date' => $this->date($seed, $original),
            'text' => $this->text($seed, mb_strlen($original)),
            default => throw new UnknownFakeTypeException($type),
        };
    }

    private function firstName(Seed $seed): string
    {
        return $seed->pick(self::FIRST_NAMES);
    }

    private function lastName(Seed $seed): string
    {
        return $seed->pick(self::LAST_NAMES);
    }

    private function slug(string $value): string
    {
        return strtolower((string) preg_replace('/[^A-Za-z0-9.]+/', '', Str::ascii($value)));
    }

    /**
     * Plausible Canadian postal code (letters excluding D, F, I, O, Q, U).
     */
    private function postalCode(Seed $seed): string
    {
        $letters = str_split('ABCEGHJKLMNPRSTVWXYZ');

        return $seed->pick(['G', 'H', 'J']).$seed->digits(1).$seed->pick($letters)
            .' '.$seed->digits(1).$seed->pick($letters).$seed->digits(1);
    }

    /**
     * Shifts the original date by at most six months (keeping its format), or draws one.
     */
    private function date(Seed $seed, string $original): string
    {
        $offset = $seed->int(366) - 183;

        foreach (['Y-m-d H:i:s', 'Y-m-d'] as $format) {
            try {
                $date = DateTimeImmutable::createFromFormat('!'.$format, $original);
            } catch (Throwable) {
                $date = false;
            }

            if ($date instanceof DateTimeImmutable && $date->format($format) === $original) {
                return $date->modify(($offset >= 0 ? '+' : '').$offset.' days')->format($format);
            }
        }

        return (new DateTimeImmutable('1970-01-01'))->modify('+'.$seed->int(20000).' days')->format('Y-m-d');
    }

    /**
     * Filler text of a length close to the original (keeping nothing from it).
     */
    private function text(Seed $seed, int $length): string
    {
        $target = max(3, min($length, 2000));
        $text = '';

        while (mb_strlen($text) < $target) {
            $text .= ($text === '' ? '' : ' ').$seed->pick(self::WORDS);
        }

        return ucfirst(mb_substr($text, 0, $target));
    }
}
