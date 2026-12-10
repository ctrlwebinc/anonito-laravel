<?php

declare(strict_types=1);

use Ctrlweb\Anonito\Encryption\EncryptionException;
use Ctrlweb\Anonito\Encryption\ExtensionXWing;
use Ctrlweb\Anonito\Encryption\Kem;
use Ctrlweb\Anonito\Encryption\KemSelector;
use Ctrlweb\Anonito\Encryption\PhpXWing;
use Ctrlweb\Anonito\Encryption\PublicKeyFormat;
use Ctrlweb\Anonito\Encryption\SodiumXWing;
use ParagonIE\PQCrypto\XWing;

/**
 * Official test vectors from the draft-connolly-cfrg-xwing-kem draft
 * (github.com/dconnolly/draft-connolly-cfrg-xwing-kem, spec/test-vectors.json).
 *
 * @return list<array{seed: string, sk: string, pk: string, eseed: string, ct: string, ss: string}>
 */
function xwingVectors(): array
{
    /** @var list<array<string, string>> $vectors */
    $vectors = json_decode((string) file_get_contents(__DIR__.'/../Fixtures/xwing-test-vectors.json'), true, flags: JSON_THROW_ON_ERROR);

    return array_map(
        fn (array $vector): array => array_map(hex2bin(...), $vector),
        $vectors,
    );
}

/**
 * @return array<string, array{0: Closure(): Kem}>
 */
function xwingImplementations(): array
{
    return [
        'php' => [fn (): Kem => new PhpXWing],
        'sodium' => [function (): Kem {
            if (! SodiumXWing::isAvailable()) {
                test()->markTestSkipped('This PHP build does not provide X-Wing in sodium.');
            }

            return new SodiumXWing;
        }],
        'extension' => [function (): Kem {
            if (! ExtensionXWing::isAvailable()) {
                test()->markTestSkipped('The pqcrypto extension is not loaded.');
            }

            return new ExtensionXWing;
        }],
    ];
}

it('derives the official public keys from their seeds', function (Closure $make): void {
    $kem = $make();

    foreach (xwingVectors() as $vector) {
        $keyPair = $kem->keyPairFromSeed($vector['seed']);

        expect($keyPair->secretKey)->toBe($vector['sk'])
            ->and(bin2hex($keyPair->publicKey))->toBe(bin2hex($vector['pk']));
    }
})->with(xwingImplementations());

it('recovers the official shared secrets', function (Closure $make): void {
    $kem = $make();

    foreach (xwingVectors() as $vector) {
        expect(bin2hex($kem->decapsulate($vector['sk'], $vector['ct'])))->toBe(bin2hex($vector['ss']));
    }
})->with(xwingImplementations());

it('round-trips a random encapsulation with the expected sizes', function (Closure $make): void {
    $kem = $make();
    $keyPair = $kem->generateKeyPair();
    $encapsulation = $kem->encapsulate($keyPair->publicKey);

    expect(strlen($keyPair->secretKey))->toBe(Kem::SECRET_KEY_BYTES)
        ->and(strlen($keyPair->publicKey))->toBe(Kem::PUBLIC_KEY_BYTES)
        ->and(strlen($encapsulation->ciphertext))->toBe(Kem::CIPHERTEXT_BYTES)
        ->and(strlen($encapsulation->sharedSecret))->toBe(Kem::SHARED_SECRET_BYTES)
        ->and($kem->decapsulate($keyPair->secretKey, $encapsulation->ciphertext))->toBe($encapsulation->sharedSecret);
})->with(xwingImplementations());

it('rejects keys and ciphertexts of the wrong size', function (Closure $make): void {
    $kem = $make();

    expect(fn () => $kem->keyPairFromSeed(str_repeat("\0", 31)))->toThrow(EncryptionException::class)
        ->and(fn () => $kem->encapsulate(str_repeat("\0", 1215)))->toThrow(EncryptionException::class)
        ->and(fn () => $kem->decapsulate(str_repeat("\0", 32), str_repeat("\0", 1119)))->toThrow(EncryptionException::class);
})->with(xwingImplementations());

it('matches the official ciphertexts with the library deterministic encapsulation', function (): void {
    foreach (xwingVectors() as $vector) {
        $result = XWing::encapsulateDerandomized($vector['pk'], $vector['eseed']);

        expect(bin2hex($result['ciphertext']))->toBe(bin2hex($vector['ct']))
            ->and(bin2hex($result['sharedKey']))->toBe(bin2hex($vector['ss']));
    }
});

it('selects the implementation from the configuration', function (): void {
    expect(KemSelector::select(KemSelector::PHP))->toBeInstanceOf(PhpXWing::class)
        ->and(KemSelector::select(KemSelector::AUTO)->name())->toBe(match (true) {
            SodiumXWing::isAvailable() => 'sodium',
            ExtensionXWing::isAvailable() => 'extension',
            default => 'php',
        })
        ->and(fn () => KemSelector::select('rot13'))->toThrow(EncryptionException::class);

    config()->set('anonito.encryption.kem', 'php');

    expect(app(Kem::class))->toBeInstanceOf(PhpXWing::class);
});

it('refuses the extension when it is not loaded', function (): void {
    if (ExtensionXWing::isAvailable()) {
        $this->markTestSkipped('The pqcrypto extension is loaded.');
    }

    expect(fn () => KemSelector::select(KemSelector::EXTENSION))->toThrow(EncryptionException::class);
});

it('refuses native sodium when this PHP lacks it', function (): void {
    if (SodiumXWing::isAvailable()) {
        $this->markTestSkipped('This PHP build provides X-Wing in sodium.');
    }

    expect(fn () => KemSelector::select(KemSelector::SODIUM))->toThrow(EncryptionException::class);
});

it('interoperates between the available implementations', function (): void {
    $implementations = array_values(array_filter([
        new PhpXWing,
        SodiumXWing::isAvailable() ? new SodiumXWing : null,
        ExtensionXWing::isAvailable() ? new ExtensionXWing : null,
    ]));

    foreach ($implementations as $sender) {
        foreach ($implementations as $recipient) {
            $keyPair = $recipient->generateKeyPair();
            $encapsulation = $sender->encapsulate($keyPair->publicKey);

            expect($recipient->decapsulate($keyPair->secretKey, $encapsulation->ciphertext))
                ->toBe($encapsulation->sharedSecret, "{$sender->name()} to {$recipient->name()}");
        }
    }
});

it('encodes and decodes public keys in the xwing1 format', function (): void {
    $publicKey = xwingVectors()[0]['pk'];
    $encoded = PublicKeyFormat::encode($publicKey);

    expect($encoded)->toStartWith('xwing1:')
        ->and(PublicKeyFormat::decode($encoded))->toBe($publicKey)
        ->and(fn () => PublicKeyFormat::decode(base64_encode($publicKey)))->toThrow(EncryptionException::class)
        ->and(fn () => PublicKeyFormat::decode('xwing1:'.base64_encode('short')))->toThrow(EncryptionException::class)
        ->and(fn () => PublicKeyFormat::encode('short'))->toThrow(EncryptionException::class);
});
