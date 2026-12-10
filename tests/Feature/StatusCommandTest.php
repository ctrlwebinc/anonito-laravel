<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;

it('describes the paired environment with the token', function (): void {
    Http::fake([
        'anonito.test/api/v1/environment' => Http::response(['data' => [
            'name' => 'Marie\'s workstation',
            'role' => 'test',
            'application' => ['name' => 'Boutique', 'snapshot_encryption' => 'end_to_end'],
            'api_version' => '1',
        ]]),
    ]);

    $this->artisan('anonito:status')
        ->expectsOutputToContain('Marie\'s workstation')
        ->assertSuccessful();

    Http::assertSent(fn (Request $request): bool => $request->hasHeader('Authorization', 'Bearer env-token')
        && str_starts_with($request->header('User-Agent')[0] ?? '', 'anonito-laravel/'));
});

it('explains how to pair when there is no token', function (): void {
    config()->set('anonito.token', null);

    $this->artisan('anonito:status')
        ->expectsOutputToContain('anonito:pair')
        ->assertFailed();
});

it('relays the message of anonito on errors', function (): void {
    Http::fake(['anonito.test/*' => Http::response(['message' => 'Unauthenticated.'], 401)]);

    $this->artisan('anonito:status')
        ->expectsOutputToContain('Unauthenticated.')
        ->assertFailed();
});
