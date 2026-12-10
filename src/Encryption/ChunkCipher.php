<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * End-to-end chunk encryption: **deterministic** AES-256-GCM.
 *
 * The nonce is derived from the plaintext chunk (HMAC-SHA256 truncated to 96 bits, with a key
 * distinct from the encryption key): an unchanged chunk yields exactly the same bytes, hence
 * the same hash, and deduplication across snapshots is preserved. A nonce only repeats for
 * the same plaintext chunk, which then yields the same ciphertext: anonito only learns which
 * chunks have not changed, which deduplication already reveals.
 *
 * Format v1: `ANE1` | nonce (12 bytes) | ciphertext | GCM tag (16 bytes).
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
            throw new EncryptionException('The chunk key must be 32 bytes long.');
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
            throw new EncryptionException('Unable to encrypt the chunk.');
        }

        return self::MAGIC.$nonce.$ciphertext.$tag;
    }

    public function decrypt(string $bytes): string
    {
        $header = strlen(self::MAGIC) + self::NONCE_BYTES;

        if (! self::isEncrypted($bytes) || strlen($bytes) < $header + self::TAG_BYTES) {
            throw new EncryptionException('This chunk is not encrypted in the expected format.');
        }

        $nonce = substr($bytes, strlen(self::MAGIC), self::NONCE_BYTES);
        $ciphertext = substr($bytes, $header, -self::TAG_BYTES);
        $tag = substr($bytes, -self::TAG_BYTES);
        $plaintext = openssl_decrypt($ciphertext, 'aes-256-gcm', $this->encryptionKey, OPENSSL_RAW_DATA, $nonce, $tag, self::MAGIC);

        if ($plaintext === false) {
            throw new EncryptionException('Unable to decrypt the chunk: wrong key or tampered chunk.');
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
