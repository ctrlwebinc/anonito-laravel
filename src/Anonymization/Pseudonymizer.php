<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

use InvalidArgumentException;
use SensitiveParameter;

/**
 * HMAC-SHA256 with the pseudonymization key (ANONITO_KEY), which never leaves the source
 * server. The domain (e.g. `email`) separates uses while preserving joins: the same value
 * gives the same hash in every table of the same domain.
 */
final class Pseudonymizer
{
    private readonly string $key;

    public function __construct(#[SensitiveParameter] string $key)
    {
        $decoded = str_starts_with($key, 'base64:') ? base64_decode(substr($key, 7), true) : $key;

        if (! is_string($decoded) || strlen($decoded) < 32) {
            throw new InvalidArgumentException('ANONITO_KEY must contain at least 256 bits (base64:… format).');
        }

        $this->key = $decoded;
    }

    /**
     * Binary hash (32 bytes) of the value in the given domain.
     */
    public function digest(string $domain, string $value): string
    {
        return hash_hmac('sha256', $domain."\0".$value, $this->key, true);
    }

    /**
     * Short, public identifier of the key, carried by the manifest: it changes when the key
     * changes (the next sync then uploads everything), without revealing anything about it.
     */
    public function keyId(): string
    {
        return substr(hash_hmac('sha256', 'anonito:key-id', $this->key), 0, 16);
    }

    /**
     * 256-bit key derived (HKDF-SHA256) for another purpose, kept separate from
     * pseudonymization by its label: the key of end-to-end encrypted chunks, for example.
     * It changes with ANONITO_KEY.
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
