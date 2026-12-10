<?php

declare(strict_types=1);

use Ctrlweb\Anonito\Encryption\PhpXWing;
use Ctrlweb\Anonito\Encryption\PublicKeyFormat;
use Ctrlweb\Anonito\Support\EnvironmentFile;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;

beforeEach(function (): void {
    config()->set('anonito.key', null);
    config()->set('anonito.token', '13|jeton-du-poste');

    $this->envPath = tempnam(sys_get_temp_dir(), 'anonito-env');
    file_put_contents($this->envPath, "APP_NAME=Boutique\n");
    $this->app->instance(EnvironmentFile::class, new EnvironmentFile($this->envPath));
});

afterEach(function (): void {
    @unlink($this->envPath);
});

function fakeKeyApi(string $role = 'workstation'): void
{
    Http::fake([
        'anonito.test/api/v1/environment/public-key' => Http::response(['data' => ['has_public_key' => true]]),
        'anonito.test/api/v1/environment' => Http::response(['data' => ['name' => 'Poste', 'role' => $role, 'has_public_key' => false]]),
        'anonito.test/api/v1/syncs' => Http::response(['data' => ['id' => 8, 'status' => 'pending']], 201),
    ]);
}

function declaredPublicKey(): ?string
{
    $sent = Http::recorded(fn (Request $request): bool => $request->method() === 'PUT' && str_ends_with($request->url(), '/environment/public-key'))->first();

    return $sent === null ? null : $sent[0]['public_key'];
}

it('generates, saves and declares a key for a workstation that has none', function (): void {
    fakeKeyApi();

    $this->artisan('anonito:key')
        ->expectsOutputToContain('Nouvelle clé de chiffrement enregistrée')
        ->assertSuccessful();

    preg_match('/^ANONITO_SECRET_KEY=base64:(\S+)$/m', (string) file_get_contents($this->envPath), $matches);
    $keyPair = (new PhpXWing)->keyPairFromSeed((string) base64_decode($matches[1] ?? '', true));

    expect(declaredPublicKey())->toBe(PublicKeyFormat::encode($keyPair->publicKey));
    Http::assertNotSent(fn (Request $request): bool => str_ends_with($request->url(), '/syncs'));
});

it('declares the existing key again without changing it', function (): void {
    $keyPair = (new PhpXWing)->generateKeyPair();
    config()->set('anonito.encryption.secret_key', 'base64:'.base64_encode($keyPair->secretKey));
    fakeKeyApi();

    $this->artisan('anonito:key')->assertSuccessful();

    expect(declaredPublicKey())->toBe(PublicKeyFormat::encode($keyPair->publicKey))
        ->and((string) file_get_contents($this->envPath))->not->toContain('ANONITO_SECRET_KEY');
});

it('rotates the key and requests a sync', function (): void {
    $keyPair = (new PhpXWing)->generateKeyPair();
    config()->set('anonito.encryption.secret_key', 'base64:'.base64_encode($keyPair->secretKey));
    fakeKeyApi();

    $this->artisan('anonito:key', ['--rotate' => true, '--sync' => true])
        ->expectsOutputToContain('Synchronisation demandée')
        ->assertSuccessful();

    expect(declaredPublicKey())->not->toBe(PublicKeyFormat::encode($keyPair->publicKey))
        ->and((string) file_get_contents($this->envPath))->toContain('ANONITO_SECRET_KEY=base64:');
    Http::assertSent(fn (Request $request): bool => $request->method() === 'POST' && str_ends_with($request->url(), '/syncs'));
});

it('replaces an unreadable key', function (): void {
    config()->set('anonito.encryption.secret_key', 'pas-une-cle');
    fakeKeyApi();

    $this->artisan('anonito:key')
        ->expectsOutputToContain('illisible')
        ->assertSuccessful();

    expect(declaredPublicKey())->toStartWith('xwing1:');
});

it('refuses to run on a source', function (): void {
    fakeKeyApi('source');

    $this->artisan('anonito:key')->assertFailed();

    config()->set('anonito.key', 'base64:'.base64_encode(str_repeat('s', 32)));
    $this->artisan('anonito:key')->assertFailed();

    expect(declaredPublicKey())->toBeNull();
});
