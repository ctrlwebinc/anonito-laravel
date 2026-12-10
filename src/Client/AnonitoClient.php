<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Client;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use SensitiveParameter;
use Throwable;

/**
 * Client de l'API v1 d'anonito (voir docs/api.md du service). Appels sortants seulement.
 * Les réponses sont renvoyées sans l'enveloppe `data`.
 */
class AnonitoClient
{
    public const string VERSION = '0.1.0';

    public function __construct(
        private readonly Factory $http,
        private readonly string $baseUrl,
        #[SensitiveParameter] private readonly ?string $token,
        private readonly int $timeout = 60,
        private readonly int $retries = 3,
    ) {}

    public function isConfigured(): bool
    {
        return $this->token !== null && $this->token !== '';
    }

    // --- Appariement (sans jeton) ---------------------------------------------------

    /**
     * @return array{id: string, code: string, secret: string, status: string, expires_at: string, poll_url: string}
     */
    public function startPairing(string $name, ?string $url = null, ?string $publicKey = null): array
    {
        /** @var array{id: string, code: string, secret: string, status: string, expires_at: string, poll_url: string} */
        return $this->data($this->anonymous()->post('pairing', array_filter([
            'name' => $name,
            'url' => $url,
            'public_key' => $publicKey,
        ], fn (?string $value): bool => $value !== null)));
    }

    /**
     * @return array{status: string, token?: string, environment?: array<string, mixed>}
     */
    public function pollPairing(string $id, #[SensitiveParameter] string $secret): array
    {
        /** @var array{status: string, token?: string, environment?: array<string, mixed>} */
        return $this->data($this->anonymous()->withHeaders(['X-Pairing-Secret' => $secret])->get('pairing/'.$id));
    }

    // --- Environnement ---------------------------------------------------------------

    /**
     * @return array<string, mixed>
     */
    public function environment(): array
    {
        return $this->data($this->authenticated()->get('environment'));
    }

    /**
     * @return array<string, mixed>
     */
    public function updatePublicKey(string $publicKey): array
    {
        return $this->data($this->authenticated()->put('environment/public-key', ['public_key' => $publicKey]));
    }

    /**
     * @return list<array{environment_id: int, name: string, public_key: string}>
     */
    public function recipients(): array
    {
        /** @var list<array{environment_id: int, name: string, public_key: string}> */
        return $this->data($this->authenticated()->get('recipients'));
    }

    // --- Schéma et règles (source) ---------------------------------------------------

    /**
     * @param  list<array<string, mixed>>  $tables
     * @return array<string, mixed>
     */
    public function declareSchema(array $tables): array
    {
        return $this->data($this->authenticated()->post('schema', ['tables' => $tables]));
    }

    /**
     * @return array{version: int, tables: list<array<string, mixed>>}
     */
    public function rules(): array
    {
        /** @var array{version: int, tables: list<array<string, mixed>>} */
        return $this->data($this->authenticated()->get('rules'));
    }

    // --- Synchronisations ------------------------------------------------------------

    /**
     * La synchronisation à faire (passée à `running`), ou null s'il n'y a rien.
     *
     * @return array<string, mixed>|null
     */
    public function claimSync(): ?array
    {
        $response = $this->send(fn (): Response => $this->authenticated()->post('syncs/claim'));

        return $response->status() === 204 ? null : $this->data($response);
    }

    /**
     * @return array<string, mixed>
     */
    public function requestSync(): array
    {
        return $this->data($this->authenticated()->post('syncs'));
    }

    /**
     * @return array<string, mixed>
     */
    public function sync(int $id): array
    {
        return $this->data($this->authenticated()->get('syncs/'.$id));
    }

    public function reportProgress(int $syncId, ?int $progress = null, ?string $message = null): void
    {
        $this->data($this->authenticated()->post('syncs/'.$syncId.'/progress', array_filter([
            'progress' => $progress,
            'message' => $message,
        ], fn (int|string|null $value): bool => $value !== null)));
    }

    /**
     * Aucune donnée réelle dans le message d'erreur : il est lisible dans anonito.
     */
    public function failSync(int $syncId, string $error): void
    {
        $this->data($this->authenticated()->post('syncs/'.$syncId.'/fail', ['error' => $error]));
    }

    // --- Envoi d'une version (source) ------------------------------------------------

    /**
     * @param  array<string, mixed>  $manifest
     * @return array{snapshot: array<string, mixed>, missing: list<string>}
     */
    public function sendManifest(int $syncId, array $manifest): array
    {
        /** @var array{snapshot: array<string, mixed>, missing: list<string>} */
        return $this->data($this->authenticated()->post('syncs/'.$syncId.'/snapshot', $manifest));
    }

    public function putChunk(int $snapshotId, string $hash, string $bytes): void
    {
        $this->send(fn (): Response => $this->authenticated()
            ->withBody($bytes, 'application/octet-stream')
            ->put('snapshots/'.$snapshotId.'/chunks/'.$hash));
    }

    /**
     * @return array<string, mixed>
     */
    public function commitSnapshot(int $snapshotId): array
    {
        return $this->data($this->authenticated()->post('snapshots/'.$snapshotId.'/commit'));
    }

    // --- Récupération d'une version (poste de test) ------------------------------------

    /**
     * @return list<array<string, mixed>>
     */
    public function snapshots(): array
    {
        /** @var list<array<string, mixed>> */
        return $this->data($this->authenticated()->get('snapshots'));
    }

    /**
     * La version demandée (ou la dernière) avec son manifeste, ou null s'il n'y en a pas.
     *
     * @return array<string, mixed>|null
     */
    public function snapshot(?int $id = null): ?array
    {
        $response = $this->send(
            fn (): Response => $this->authenticated()->get($id === null ? 'snapshots/latest' : 'snapshots/'.$id),
            allowNotFound: true,
        );

        return $response->status() === 404 ? null : $this->data($response);
    }

    /**
     * @param  list<string>  $hashes
     * @return array{urls: array<string, string>, unknown: list<string>, expires_at: string}
     */
    public function chunkUrls(int $snapshotId, array $hashes): array
    {
        /** @var array{urls: array<string, string>, unknown: list<string>, expires_at: string} */
        return $this->data($this->authenticated()->post('snapshots/'.$snapshotId.'/chunk-urls', ['hashes' => $hashes]));
    }

    /**
     * Télécharge un bloc depuis son URL temporaire (Object Storage ou route signée) : sans
     * jeton, l'URL porte l'autorisation.
     */
    public function downloadChunk(string $url): string
    {
        return $this->send(fn (): Response => $this->http->timeout($this->timeout)
            ->retry($this->retries, 500, fn (Throwable $e): bool => $e instanceof ConnectionException, throw: false)
            ->get($url))->body();
    }

    // --- Plomberie -------------------------------------------------------------------

    private function anonymous(): PendingRequest
    {
        return $this->http->baseUrl(rtrim($this->baseUrl, '/').'/api/v1/')
            ->acceptJson()
            ->asJson()
            ->withUserAgent('anonito-laravel/'.self::VERSION)
            ->timeout($this->timeout)
            ->retry($this->retries, 500, fn (Throwable $e): bool => $e instanceof ConnectionException, throw: false);
    }

    private function authenticated(): PendingRequest
    {
        if (! $this->isConfigured()) {
            throw AnonitoApiException::notConfigured();
        }

        return $this->anonymous()->withToken((string) $this->token);
    }

    /**
     * @return array<mixed>
     */
    private function data(Response $response): array
    {
        if ($response->failed()) {
            throw AnonitoApiException::fromResponse($response);
        }

        $payload = $response->json();

        if (! is_array($payload)) {
            return [];
        }

        return is_array($payload['data'] ?? null) ? $payload['data'] : $payload;
    }

    /**
     * @param  callable(): Response  $call
     */
    private function send(callable $call, bool $allowNotFound = false): Response
    {
        $response = $call();

        if ($response->failed() && ! ($allowNotFound && $response->status() === 404)) {
            throw AnonitoApiException::fromResponse($response);
        }

        return $response;
    }
}
