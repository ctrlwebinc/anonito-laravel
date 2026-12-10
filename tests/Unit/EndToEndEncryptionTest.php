<?php

declare(strict_types=1);

use Ctrlweb\Anonito\Anonymization\Pseudonymizer;
use Ctrlweb\Anonito\Encryption\ChunkCipher;
use Ctrlweb\Anonito\Encryption\ContentKeyEpoch;
use Ctrlweb\Anonito\Encryption\EncryptionException;
use Ctrlweb\Anonito\Encryption\KeyWrapper;
use Ctrlweb\Anonito\Encryption\PhpXWing;

it('encrypts chunks deterministically so that unchanged chunks keep their hash', function (): void {
    $cipher = new ChunkCipher(str_repeat('k', 32));
    $chunk = gzcompress("[1,\"a@example.com\"]\n");

    $first = $cipher->encrypt($chunk);

    expect($cipher->encrypt($chunk))->toBe($first)
        ->and($first)->toStartWith(ChunkCipher::MAGIC)
        ->and($first)->not->toContain($chunk)
        ->and(ChunkCipher::isEncrypted($first))->toBeTrue()
        ->and(ChunkCipher::isEncrypted($chunk))->toBeFalse()
        ->and($cipher->decrypt($first))->toBe($chunk)
        ->and($cipher->encrypt($chunk.'x'))->not->toBe($first)
        ->and((new ChunkCipher(str_repeat('l', 32)))->encrypt($chunk))->not->toBe($first);
});

it('refuses a tampered chunk or the wrong key', function (): void {
    $cipher = new ChunkCipher(str_repeat('k', 32));
    $encrypted = $cipher->encrypt('chunk');
    $tampered = substr($encrypted, 0, -1).chr(ord($encrypted[-1]) ^ 1);

    expect(fn () => $cipher->decrypt($tampered))->toThrow(EncryptionException::class)
        ->and(fn () => (new ChunkCipher(str_repeat('l', 32)))->decrypt($encrypted))->toThrow(EncryptionException::class)
        ->and(fn () => $cipher->decrypt('not encrypted'))->toThrow(EncryptionException::class)
        ->and(fn () => new ChunkCipher('short'))->toThrow(EncryptionException::class);
});

it('wraps the content key for a recipient only', function (): void {
    $kem = new PhpXWing;
    $wrapper = new KeyWrapper($kem);
    $recipient = $kem->generateKeyPair();
    $other = $kem->generateKeyPair();
    $contentKey = random_bytes(32);

    $wrapped = $wrapper->wrap($contentKey, $recipient->publicKey);

    expect($wrapped)->toStartWith('xwing1:')
        ->and(strlen($wrapped))->toBeLessThan(8192)
        ->and($wrapper->wrap($contentKey, $recipient->publicKey))->not->toBe($wrapped)
        ->and($wrapper->unwrap($wrapped, $recipient->secretKey))->toBe($contentKey)
        ->and(fn () => $wrapper->unwrap($wrapped, $other->secretKey))->toThrow(EncryptionException::class)
        ->and(fn () => $wrapper->unwrap('xwing1:'.base64_encode('short'), $recipient->secretKey))->toThrow(EncryptionException::class)
        ->and(fn () => $wrapper->wrap('short', $recipient->publicKey))->toThrow(EncryptionException::class);
});

it('keeps the content key while recipients are only added, and rotates it when one leaves', function (): void {
    $path = sys_get_temp_dir().'/anonito-epoch-'.bin2hex(random_bytes(4)).'/encryption.json';
    $epoch = new ContentKeyEpoch($path, new Pseudonymizer(str_repeat('s', 32)));

    $first = $epoch->keyFor([3, 5]);
    $same = $epoch->keyFor([3, 5]);
    $added = $epoch->keyFor([3, 5, 8]);
    $removed = $epoch->keyFor([3, 8]);

    expect($first['rotated'])->toBeTrue()
        ->and(strlen($first['key']))->toBe(32)
        ->and($same)->toBe(['key' => $first['key'], 'rotated' => false])
        ->and($added)->toBe(['key' => $first['key'], 'rotated' => false])
        ->and($removed['rotated'])->toBeTrue()
        ->and($removed['key'])->not->toBe($first['key'])
        ->and(fileperms($path) & 0777)->toBe(0600);

    unlink($path);
    $lost = $epoch->keyFor([3, 8]);

    expect($lost['rotated'])->toBeTrue()
        ->and($lost['key'])->not->toBe($removed['key'])
        ->and($lost['key'])->not->toBe($first['key']);
});

it('derives the content key from ANONITO_KEY', function (): void {
    $path = sys_get_temp_dir().'/anonito-epoch-'.bin2hex(random_bytes(4)).'/encryption.json';
    $key = (new ContentKeyEpoch($path, new Pseudonymizer(str_repeat('s', 32))))->keyFor([1])['key'];
    $otherKey = (new ContentKeyEpoch($path, new Pseudonymizer(str_repeat('t', 32))))->keyFor([1])['key'];

    expect($otherKey)->not->toBe($key);
});
