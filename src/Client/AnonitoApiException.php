<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Client;

use Illuminate\Http\Client\Response;
use RuntimeException;

/**
 * Error response from the anonito service. The message comes from the service when it provides one.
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
            : 'Unexpected response from anonito (HTTP '.$response->status().').';

        return new self($message, $response->status(), $payload);
    }

    public static function notConfigured(): self
    {
        return new self('This workstation is not paired: run `php artisan anonito:pair`.', 0);
    }
}
