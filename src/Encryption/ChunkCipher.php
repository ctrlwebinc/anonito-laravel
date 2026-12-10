<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Chiffrement des blocs de bout en bout : AES-256-GCM **déterministe**.
 *
 * Le nonce est tiré du bloc clair (HMAC-SHA256 tronqué à 96 bits, avec une clé distincte de
 * celle du chiffrement) : un bloc inchangé donne exactement les mêmes octets, donc la même
 * empreinte, et la déduplication entre versions est conservée. Un nonce ne se répète que
 * pour un même bloc clair, qui donne alors le même chiffré : anonito apprend seulement
 * quels blocs n'ont pas changé, ce que la déduplication lui montre déjà.
 *
 * Format v1 : `ANE1` | nonce (12 octets) | chiffré | étiquette GCM (16 octets).
 */
final class ChunkCipher
{
    public const string MAGIC = 'ANE1';

    private const int NONCE_BYTES = 12;

    private const int TAG_BYTES = 16;

    private readonly string $encryptionKey;

    private readonly string $nonceKey;

    public function __construct(#[\SensitiveParameter] string $contentKey)
    {
        if (strlen($contentKey) !== 32) {
            throw new EncryptionException('La clé des blocs doit faire 32 octets.');
        }

        $this->encryptionKey = hash_hkdf('sha256', $contentKey, 32, 'anonito:chunk:aead');
        $this->nonceKey = hash_hkdf('sha256', $contentKey, 32, 'anonito:chunk:nonce');
    }

    public static function isEncrypted(string $bytes): bool
    {
        return str_starts_with($bytes, self::MAGIC);
    }

    public function encrypt(string $plaintext): string
    {
        $nonce = substr(hash_hmac('sha256', $plaintext, $this->nonceKey, true), 0, self::NONCE_BYTES);
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $this->encryptionKey, OPENSSL_RAW_DATA, $nonce, $tag, self::MAGIC, self::TAG_BYTES);

        if ($ciphertext === false) {
            throw new EncryptionException('Chiffrement du bloc impossible.');
        }

        return self::MAGIC.$nonce.$ciphertext.$tag;
    }

    public function decrypt(string $bytes): string
    {
        $header = strlen(self::MAGIC) + self::NONCE_BYTES;

        if (! self::isEncrypted($bytes) || strlen($bytes) < $header + self::TAG_BYTES) {
            throw new EncryptionException("Ce bloc n'est pas chiffré au format attendu.");
        }

        $nonce = substr($bytes, strlen(self::MAGIC), self::NONCE_BYTES);
        $ciphertext = substr($bytes, $header, -self::TAG_BYTES);
        $tag = substr($bytes, -self::TAG_BYTES);
        $plaintext = openssl_decrypt($ciphertext, 'aes-256-gcm', $this->encryptionKey, OPENSSL_RAW_DATA, $nonce, $tag, self::MAGIC);

        if ($plaintext === false) {
            throw new EncryptionException('Bloc indéchiffrable : clé incorrecte ou bloc altéré.');
        }

        return $plaintext;
    }

    /**
     * @return array{}
     */
    public function __debugInfo(): array
    {
        return [];
    }
}
