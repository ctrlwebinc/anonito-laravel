<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Commands;

use Ctrlweb\Anonito\Client\AnonitoApiException;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Illuminate\Console\Command;

/**
 * Vérifie la connexion à anonito et décrit l'environnement apparié.
 */
class StatusCommand extends Command
{
    protected $signature = 'anonito:status';

    protected $description = 'Vérifie la connexion à anonito et décrit l\'environnement apparié';

    public function handle(AnonitoClient $client): int
    {
        try {
            $environment = $client->environment();
        } catch (AnonitoApiException $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }

        /** @var array<string, mixed> $application */
        $application = is_array($environment['application'] ?? null) ? $environment['application'] : [];
        $role = (string) ($environment['role'] ?? '');

        $this->components->twoColumnDetail('Environnement', (string) ($environment['name'] ?? ''));
        $this->components->twoColumnDetail('Rôle', $role);
        $this->components->twoColumnDetail('Application', (string) ($application['name'] ?? ''));
        $this->components->twoColumnDetail('Chiffrement', (string) ($application['snapshot_encryption'] ?? ''));
        $this->components->twoColumnDetail('Version de l\'API', (string) ($environment['api_version'] ?? ''));

        if ($role === 'source') {
            $this->components->twoColumnDetail('Clé de pseudonymisation', filled(config('anonito.key')) ? 'présente' : '<fg=red>absente</>');
        }

        return self::SUCCESS;
    }
}
