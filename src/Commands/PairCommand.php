<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Commands;

use Ctrlweb\Anonito\Client\AnonitoApiException;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Support\EnvironmentFile;
use Illuminate\Console\Command;
use Illuminate\Support\Carbon;
use Illuminate\Support\Sleep;

/**
 * Apparie ce serveur ou ce poste à une application anonito : affiche un code à usage
 * unique, attend qu'un propriétaire l'approuve, puis enregistre le jeton dans le `.env`.
 * Sur une source, génère aussi la clé de pseudonymisation (ANONITO_KEY), qui ne quitte
 * jamais ce serveur.
 */
class PairCommand extends Command
{
    protected $signature = 'anonito:pair
        {--name= : Nom affiché dans anonito (défaut : nom de l\'application et de la machine)}
        {--force : Remplacer le jeton existant}';

    protected $description = 'Apparie ce serveur ou ce poste à une application anonito';

    public function handle(AnonitoClient $client, EnvironmentFile $env): int
    {
        if ($client->isConfigured() && ! $this->option('force')) {
            $this->components->warn('Ce poste est déjà apparié (ANONITO_TOKEN). Relancez avec --force pour le remplacer.');

            return self::FAILURE;
        }

        $name = $this->option('name') !== null && $this->option('name') !== ''
            ? (string) $this->option('name')
            : trim(config()->string('app.name', 'Laravel').' — '.(gethostname() ?: 'poste'));

        try {
            $ticket = $client->startPairing($name, $this->applicationUrl());
        } catch (AnonitoApiException $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }

        $this->newLine();
        $this->line('  Code d\'appariement : <options=bold>'.$ticket['code'].'</>');
        $this->line('  Dans anonito, ouvrez l\'application, onglet « Environnements », « Apparier un package », et saisissez ce code.');
        $this->line('  Il expire à '.Carbon::parse($ticket['expires_at'])->setTimezone(config()->string('app.timezone', 'UTC'))->format('H:i').'.');
        $this->newLine();

        $result = $this->waitForApproval($client, $ticket['id'], $ticket['secret']);

        if ($result === null) {
            return self::FAILURE;
        }

        $env->set('ANONITO_TOKEN', $result['token']);
        $role = is_string($result['environment']['role'] ?? null) ? $result['environment']['role'] : '';

        $this->components->info(sprintf(
            'Apparié : « %s » (%s), application « %s ». Jeton enregistré dans .env (ANONITO_TOKEN).',
            (string) ($result['environment']['name'] ?? $name),
            $role,
            (string) (is_array($result['environment']['application'] ?? null) ? ($result['environment']['application']['name'] ?? '') : ''),
        ));

        if ($role === 'source') {
            $this->ensurePseudonymizationKey($env);
        }

        return self::SUCCESS;
    }

    /**
     * @return array{token: string, environment: array<string, mixed>}|null
     */
    private function waitForApproval(AnonitoClient $client, string $id, string $secret): ?array
    {
        $interval = max(0, (int) config('anonito.pairing.poll_interval', 3));

        while (true) {
            try {
                $status = $client->pollPairing($id, $secret);
            } catch (AnonitoApiException $exception) {
                $this->components->error($exception->getMessage());

                return null;
            }

            if ($status['status'] === 'approved' && isset($status['token'], $status['environment'])) {
                return ['token' => $status['token'], 'environment' => $status['environment']];
            }

            if ($status['status'] !== 'pending') {
                $this->components->error(match ($status['status']) {
                    'expired' => 'Le code a expiré sans être approuvé : relancez la commande.',
                    'claimed' => 'Ce code a déjà servi : relancez la commande.',
                    default => 'Appariement interrompu ('.$status['status'].').',
                });

                return null;
            }

            Sleep::for($interval)->seconds();
        }
    }

    /**
     * La clé n'est générée qu'une fois : la changer rend toutes les valeurs pseudonymisées
     * différentes (la synchronisation suivante renvoie tout).
     */
    private function ensurePseudonymizationKey(EnvironmentFile $env): void
    {
        if (filled(config('anonito.key')) || $env->has('ANONITO_KEY')) {
            return;
        }

        $env->set('ANONITO_KEY', 'base64:'.base64_encode(random_bytes(32)));

        $this->components->warn('Clé de pseudonymisation générée (ANONITO_KEY dans .env). Sauvegardez-la avec vos autres secrets : elle ne quitte jamais ce serveur et anonito ne peut pas la retrouver.');
    }

    private function applicationUrl(): ?string
    {
        $url = config('app.url');

        return is_string($url) && $url !== '' && ! str_contains($url, 'localhost') ? $url : null;
    }
}
