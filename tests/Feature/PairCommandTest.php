<?php

declare(strict_types=1);

use Ctrlweb\Anonito\Encryption\PhpXWing;
use Ctrlweb\Anonito\Encryption\PublicKeyFormat;
use Ctrlweb\Anonito\Support\EnvironmentFile;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;

beforeEach(function (): void {
    Sleep::fake();
    config()->set('anonito.token', null);

    $this->envPath = tempnam(sys_get_temp_dir(), 'anonito-env');
    file_put_contents($this->envPath, "APP_NAME=Boutique\n");
    $this->app->instance(EnvironmentFile::class, new EnvironmentFile($this->envPath));
});

afterEach(function (): void {
    @unlink($this->envPath);
});

function ticket(): array
{
    return ['data' => [
        'id' => '9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d',
        'code' => 'K7QF-M2XP',
        'secret' => 'pairing-secret',
        'status' => 'pending',
        'expires_at' => now()->addMinutes(10)->toIso8601String(),
        'poll_url' => 'https://anonito.test/api/v1/pairing/9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d',
    ]];
}

function approved(string $role): array
{
    return ['data' => [
        'status' => 'approved',
        'token' => '12|nouveau-jeton',
        'environment' => ['name' => 'Production', 'role' => $role, 'application' => ['name' => 'Boutique']],
    ]];
}

it('pairs a source, saves the token and generates the pseudonymization key once', function (): void {
    Http::fake([
        'anonito.test/api/v1/pairing' => Http::response(ticket(), 201),
        'anonito.test/api/v1/pairing/*' => Http::sequence()
            ->push(['data' => ['status' => 'pending']])
            ->push(approved('source')),
    ]);

    $this->artisan('anonito:pair', ['--name' => 'Production'])
        ->expectsOutputToContain('K7QF-M2XP')
        ->assertSuccessful();

    $env = (string) file_get_contents($this->envPath);
    expect($env)->toContain('ANONITO_TOKEN="12|nouveau-jeton"')
        ->and($env)->toMatch('/^ANONITO_KEY=base64:[A-Za-z0-9+\/=]{44}$/m')
        ->and($env)->toContain('APP_NAME=Boutique');

    Http::assertSent(fn (Request $request): bool => $request->url() === 'https://anonito.test/api/v1/pairing'
        && $request['name'] === 'Production'
        && ! $request->hasHeader('Authorization'));
    Http::assertSent(fn (Request $request): bool => str_contains($request->url(), '/pairing/9b1deb4d')
        && $request->header('X-Pairing-Secret') === ['pairing-secret']);
});

it('never generates a pseudonymization key on a test workstation', function (): void {
    Http::fake([
        'anonito.test/api/v1/pairing' => Http::response(ticket(), 201),
        'anonito.test/api/v1/pairing/*' => Http::response(approved('test')),
    ]);

    $this->artisan('anonito:pair')->assertSuccessful();

    expect((string) file_get_contents($this->envPath))->not->toContain('ANONITO_KEY');
});

it('stops when the code expires', function (): void {
    Http::fake([
        'anonito.test/api/v1/pairing' => Http::response(ticket(), 201),
        'anonito.test/api/v1/pairing/*' => Http::response(['data' => ['status' => 'expired']]),
    ]);

    $this->artisan('anonito:pair')
        ->expectsOutputToContain('expiré')
        ->assertFailed();

    expect((string) file_get_contents($this->envPath))->not->toContain('ANONITO_TOKEN');
});

it('waits while an owner approves a member\'s workstation, then warns about the token expiry', function (): void {
    Http::fake([
        'anonito.test/api/v1/pairing' => Http::response(ticket(), 201),
        'anonito.test/api/v1/pairing/*' => Http::sequence()
            ->push(['data' => ['status' => 'pending']])
            ->push(['data' => ['status' => 'awaiting_approval']])
            ->push(['data' => ['status' => 'awaiting_approval']])
            ->push(['data' => [
                'status' => 'approved',
                'token' => '13|jeton-du-poste',
                'environment' => [
                    'name' => 'Portable de Marc',
                    'role' => 'workstation',
                    'application' => ['name' => 'Boutique'],
                    'token_expires_at' => '2027-03-10T12:00:00+00:00',
                ],
            ]]),
    ]);

    $this->artisan('anonito:pair')
        ->expectsOutputToContain('un propriétaire du compte doit l\'approuver')
        ->expectsOutputToContain('2027-03-10')
        ->assertSuccessful();

    expect((string) file_get_contents($this->envPath))->toContain('ANONITO_TOKEN="13|jeton-du-poste"')
        ->not->toContain('ANONITO_KEY');
    Sleep::assertSleptTimes(3);
});

it('stops when an owner refuses the workstation', function (): void {
    Http::fake([
        'anonito.test/api/v1/pairing' => Http::response(ticket(), 201),
        'anonito.test/api/v1/pairing/*' => Http::sequence()
            ->push(['data' => ['status' => 'awaiting_approval']])
            ->push(['data' => ['status' => 'refused']]),
    ]);

    $this->artisan('anonito:pair')
        ->expectsOutputToContain('refusé')
        ->assertFailed();

    expect((string) file_get_contents($this->envPath))->not->toContain('ANONITO_TOKEN');
});

/**
 * Clé publique envoyée avec la demande d'appariement.
 */
function sentPublicKey(): ?string
{
    $sent = Http::recorded(fn (Request $request): bool => $request->url() === 'https://anonito.test/api/v1/pairing')->first();

    return $sent === null ? null : ($sent[0]['public_key'] ?? null);
}

it('declares a public key and keeps the secret key on a test environment', function (): void {
    Http::fake([
        'anonito.test/api/v1/pairing' => Http::response(ticket(), 201),
        'anonito.test/api/v1/pairing/*' => Http::response(approved('workstation')),
    ]);

    $this->artisan('anonito:pair')
        ->expectsOutputToContain('Clé de chiffrement de ce poste enregistrée')
        ->assertSuccessful();

    preg_match('/^ANONITO_SECRET_KEY=base64:(\S+)$/m', (string) file_get_contents($this->envPath), $matches);
    $keyPair = (new PhpXWing)->keyPairFromSeed((string) base64_decode($matches[1] ?? '', true));

    expect(sentPublicKey())->toBe(PublicKeyFormat::encode($keyPair->publicKey))
        ->and(config('anonito.encryption.secret_key'))->toBe('base64:'.$matches[1]);
});

it('does not keep the secret key on a source', function (): void {
    Http::fake([
        'anonito.test/api/v1/pairing' => Http::response(ticket(), 201),
        'anonito.test/api/v1/pairing/*' => Http::response(approved('source')),
    ]);

    $this->artisan('anonito:pair')->assertSuccessful();

    expect(sentPublicKey())->toStartWith('xwing1:')
        ->and((string) file_get_contents($this->envPath))->not->toContain('ANONITO_SECRET_KEY');
});

it('keeps the existing key when a workstation pairs again', function (): void {
    $keyPair = (new PhpXWing)->generateKeyPair();
    $secret = 'base64:'.base64_encode($keyPair->secretKey);
    config()->set('anonito.token', 'old');
    config()->set('anonito.encryption.secret_key', $secret);
    file_put_contents($this->envPath, "APP_NAME=Boutique\nANONITO_SECRET_KEY={$secret}\n");
    Http::fake([
        'anonito.test/api/v1/pairing' => Http::response(ticket(), 201),
        'anonito.test/api/v1/pairing/*' => Http::response(approved('workstation')),
    ]);

    $this->artisan('anonito:pair', ['--force' => true])
        ->doesntExpectOutputToContain('Clé de chiffrement de ce poste enregistrée')
        ->assertSuccessful();

    expect(sentPublicKey())->toBe(PublicKeyFormat::encode($keyPair->publicKey))
        ->and((string) file_get_contents($this->envPath))->toContain("ANONITO_SECRET_KEY={$secret}");
});

it('refuses to replace an existing token without --force', function (): void {
    config()->set('anonito.token', 'existing');

    $this->artisan('anonito:pair')->assertFailed();

    Http::assertNothingSent();
});
