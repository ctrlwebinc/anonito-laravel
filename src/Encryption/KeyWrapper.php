<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Wraps the chunk key for a recipient with their X-Wing public key.
 *
 * The X-Wing shared secret yields, through HKDF-SHA256, an AES-256-GCM key that encrypts the
 * chunk key; the X-Wing ciphertext is used as associated data. Format v1: `xwing1:` followed,
 * in base64, by X-Wing ciphertext (1120 bytes) | nonce (12) | encrypted key (32) | tag (16).
 */
final class KeyWrapper
{
    public const string PREFIX = 'xwing1:';

    private const int NONCE_BYTES = 12;

    private const int TAG_BYTES = 16;

    private const int KEY_BYTES = 32;

    public function __construct(private readonly Kem $kem) {}

    public function wrap(#[\SensitiveParameter] string $contentKey, string $publicKey): string
    {
        if (strlen($contentKey) !== self::KEY_BYTES) {
            throw new EncryptionException('The key to wrap must be 32 bytes long.');
        }

        $encapsulation = $this->kem->encapsulate($publicKey);
        $nonce = random_bytes(self::NONCE_BYTES);
        $tag = '';
        $wrapped = openssl_encrypt($contentKey, 'aes-256-gcm', $this->wrappingKey($encapsulation->sharedSecret), OPENSSL_RAW_DATA, $nonce, $tag, $encapsulation->ciphertext, self::TAG_BYTES);

        if ($wrapped === false) {
            throw new EncryptionException('Unable to wrap the key.');
        }

        return self::PREFIX.base64_encode($encapsulation->ciphertext.$nonce.$wrapped.$tag);
    }

    public function unwrap(string $wrapped, #[\SensitiveParameter] string $secretKey): string
    {
        $bytes = str_starts_with($wrapped, self::PREFIX) ? base64_decode(substr($wrapped, strlen(self::PREFIX)), true) : false;

        if ($bytes === false || strlen($bytes) !== Kem::CIPHERTEXT_BYTES + self::NONCE_BYTES + self::KEY_BYTES + self::TAG_BYTES) {
            throw new EncryptionException('Unreadable wrapped key: expected the xwing1 format.');
        }

        $kemCiphertext = substr($bytes, 0, Kem::CIPHERTEXT_BYTES);
        $nonce = substr($bytes, Kem::CIPHERTEXT_BYTES, self::NONCE_BYTES);
        $encryptedKey = substr($bytes, Kem::CIPHERTEXT_BYTES + self::NONCE_BYTES, self::KEY_BYTES);
        $tag = substr($bytes, -self::TAG_BYTES);

        $sharedSecret = $this->kem->decapsulate($secretKey, $kemCiphertext);
        $contentKey = openssl_decrypt($encryptedKey, 'aes-256-gcm', $this->wrappingKey($sharedSecret), OPENSSL_RAW_DATA, $nonce, $tag, $kemCiphertext);

        if ($contentKey === false) {
            throw new EncryptionException('This key was not wrapped for this workstation, or it has been tampered with.');
        }

        return $contentKey;
    }

    private function wrappingKey(#[\SensitiveParameter] string $sharedSecret): string
    {
        return hash_hkdf('sha256', $sharedSecret, 32, 'anonito:wrap:v1');
    }
}
