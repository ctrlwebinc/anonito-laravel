<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Client;

use Illuminate\Http\Client\Response;
use RuntimeException;

/**
 * Réponse d'erreur du service anonito. Le message vient du service quand il en donne un.
 */
final class AnonitoApiException extends RuntimeException
{
    /**
     * @param  array<string, mixed>  $payload
     */
    public function __construct(
        string $message,
        public readonly int $status,
        public readonly array $payload = [],
    ) {
        parent::__construct($message, $status);
    }

    public static function fromResponse(Response $response): self
    {
        /** @var array<string, mixed> $payload */
        $payload = (array) ($response->json() ?? []);
        $message = is_string($payload['message'] ?? null) && $payload['message'] !== ''
            ? $payload['message']
            : 'Réponse inattendue d\'anonito (HTTP '.$response->status().').';

        return new self($message, $response->status(), $payload);
    }

    public static function notConfigured(): self
    {
        return new self('Ce poste n\'est pas apparié : lancez `php artisan anonito:pair`.', 0);
    }
}
