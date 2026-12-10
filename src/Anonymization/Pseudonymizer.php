<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

use InvalidArgumentException;
use SensitiveParameter;

/**
 * HMAC-SHA256 avec la clé de pseudonymisation (ANONITO_KEY), qui ne quitte jamais le
 * serveur source. Le domaine (ex. `email`) sépare les usages tout en gardant les jointures :
 * une même valeur donne la même empreinte dans toutes les tables du même domaine.
 */
final class Pseudonymizer
{
    private readonly string $key;

    public function __construct(#[SensitiveParameter] string $key)
    {
        $decoded = str_starts_with($key, 'base64:') ? base64_decode(substr($key, 7), true) : $key;

        if (! is_string($decoded) || strlen($decoded) < 32) {
            throw new InvalidArgumentException('ANONITO_KEY doit contenir au moins 256 bits (format base64:…).');
        }

        $this->key = $decoded;
    }

    /**
     * Empreinte binaire (32 octets) de la valeur dans le domaine donné.
     */
    public function digest(string $domain, string $value): string
    {
        return hash_hmac('sha256', $domain."\0".$value, $this->key, true);
    }

    /**
     * Identifiant court et public de la clé, porté par le manifeste : il change quand la
     * clé change (la synchronisation suivante renvoie alors tout), sans rien révéler d'elle.
     */
    public function keyId(): string
    {
        return substr(hash_hmac('sha256', 'anonito:key-id', $this->key), 0, 16);
    }

    /**
     * Clé de 256 bits dérivée (HKDF-SHA256) pour un autre usage, séparée de la
     * pseudonymisation par son étiquette : la clé des blocs chiffrés de bout en bout, par
     * exemple. Elle change avec ANONITO_KEY.
     */
    public function deriveKey(string $purpose): string
    {
        return hash_hkdf('sha256', $this->key, 32, 'anonito:'.$purpose);
    }

    /**
     * @return array{}
     */
    public function __debugInfo(): array
    {
        return [];
    }
}
