<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

use Ctrlweb\Anonito\Support\EnvironmentFile;

/**
 * Paire de clés X-Wing d'un environnement de test (poste ou serveur de test) : la clé
 * secrète (graine de 32 octets) reste dans le `.env` (ANONITO_SECRET_KEY), la clé publique
 * est déclarée à anonito pour que la source y enveloppe la clé des blocs.
 */
final class WorkstationKey
{
    public const string ENV = 'ANONITO_SECRET_KEY';

    public function __construct(
        private readonly Kem $kem,
        private readonly EnvironmentFile $env,
    ) {}

    /**
     * La paire enregistrée, ou null si ce poste n'en a pas encore.
     */
    public function current(): ?KeyPair
    {
        $configured = config('anonito.encryption.secret_key');

        if (! is_string($configured) || $configured === '') {
            return null;
        }

        $seed = str_starts_with($configured, 'base64:') ? base64_decode(substr($configured, 7), true) : false;

        if (! is_string($seed) || strlen($seed) !== Kem::SECRET_KEY_BYTES) {
            throw new EncryptionException(self::ENV.' est illisible : 32 octets en base64 attendus (base64:…).');
        }

        return $this->kem->keyPairFromSeed($seed);
    }

    public function generate(): KeyPair
    {
        return $this->kem->generateKeyPair();
    }

    /**
     * Enregistre la clé secrète dans le `.env` et dans la configuration en cours.
     */
    public function save(KeyPair $keyPair): void
    {
        $encoded = 'base64:'.base64_encode($keyPair->secretKey);

        $this->env->set(self::ENV, $encoded);
        config()->set('anonito.encryption.secret_key', $encoded);
    }

    public function publicKey(KeyPair $keyPair): string
    {
        return PublicKeyFormat::encode($keyPair->publicKey);
    }

    /**
     * Ouvre la clé des blocs d'une version enveloppée pour ce poste.
     */
    public function unwrapChunkCipher(string $wrappedKey): ChunkCipher
    {
        $keyPair = $this->current();

        if ($keyPair === null) {
            throw new EncryptionException("Ce poste n'a pas de clé de chiffrement (".self::ENV.') : lancez php artisan anonito:key.');
        }

        return new ChunkCipher((new KeyWrapper($this->kem))->unwrap($wrappedKey, $keyPair->secretKey));
    }
}
