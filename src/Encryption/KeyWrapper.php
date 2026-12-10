<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Enveloppe la clé des blocs pour un destinataire avec sa clé publique X-Wing.
 *
 * Le secret partagé X-Wing donne, par HKDF-SHA256, une clé AES-256-GCM qui chiffre la clé
 * des blocs ; le chiffré X-Wing sert de données associées. Format v1 : `xwing1:` puis, en
 * base64, chiffré X-Wing (1120 octets) | nonce (12) | clé chiffrée (32) | étiquette (16).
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
            throw new EncryptionException('La clé à envelopper doit faire 32 octets.');
        }

        $encapsulation = $this->kem->encapsulate($publicKey);
        $nonce = random_bytes(self::NONCE_BYTES);
        $tag = '';
        $wrapped = openssl_encrypt($contentKey, 'aes-256-gcm', $this->wrappingKey($encapsulation->sharedSecret), OPENSSL_RAW_DATA, $nonce, $tag, $encapsulation->ciphertext, self::TAG_BYTES);

        if ($wrapped === false) {
            throw new EncryptionException('Enveloppement de la clé impossible.');
        }

        return self::PREFIX.base64_encode($encapsulation->ciphertext.$nonce.$wrapped.$tag);
    }

    public function unwrap(string $wrapped, #[\SensitiveParameter] string $secretKey): string
    {
        $bytes = str_starts_with($wrapped, self::PREFIX) ? base64_decode(substr($wrapped, strlen(self::PREFIX)), true) : false;

        if ($bytes === false || strlen($bytes) !== Kem::CIPHERTEXT_BYTES + self::NONCE_BYTES + self::KEY_BYTES + self::TAG_BYTES) {
            throw new EncryptionException('Clé enveloppée illisible : format xwing1 attendu.');
        }

        $kemCiphertext = substr($bytes, 0, Kem::CIPHERTEXT_BYTES);
        $nonce = substr($bytes, Kem::CIPHERTEXT_BYTES, self::NONCE_BYTES);
        $encryptedKey = substr($bytes, Kem::CIPHERTEXT_BYTES + self::NONCE_BYTES, self::KEY_BYTES);
        $tag = substr($bytes, -self::TAG_BYTES);

        $sharedSecret = $this->kem->decapsulate($secretKey, $kemCiphertext);
        $contentKey = openssl_decrypt($encryptedKey, 'aes-256-gcm', $this->wrappingKey($sharedSecret), OPENSSL_RAW_DATA, $nonce, $tag, $kemCiphertext);

        if ($contentKey === false) {
            throw new EncryptionException("Cette clé n'a pas été enveloppée pour ce poste, ou elle est altérée.");
        }

        return $contentKey;
    }

    private function wrappingKey(#[\SensitiveParameter] string $sharedSecret): string
    {
        return hash_hkdf('sha256', $sharedSecret, 32, 'anonito:wrap:v1');
    }
}
