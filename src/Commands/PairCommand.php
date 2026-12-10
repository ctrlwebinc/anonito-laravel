<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Commands;

use Ctrlweb\Anonito\Client\AnonitoApiException;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Encryption\EncryptionException;
use Ctrlweb\Anonito\Encryption\KeyPair;
use Ctrlweb\Anonito\Encryption\WorkstationKey;
use Ctrlweb\Anonito\Support\EnvironmentFile;
use Illuminate\Console\Command;
use Illuminate\Support\Carbon;
use Illuminate\Support\Sleep;

/**
 * Apparie ce serveur ou ce poste à une application anonito : affiche un code à usage
 * unique, attend qu'un propriétaire l'approuve, puis enregistre le jeton dans le `.env`.
 * Sur une source, génère aussi la clé de pseudonymisation (ANONITO_KEY), qui ne quitte
 * jamais ce serveur. Sur un environnement de test, garde la clé secrète X-Wing
 * (ANONITO_SECRET_KEY) dont la clé publique a été déclarée avec la demande.
 */
class PairCommand extends Command
{
    protected $signature = 'anonito:pair
        {--name= : Nom affiché dans anonito (défaut : nom de l\'application et de la machine)}
        {--force : Remplacer le jeton existant}';

    protected $description = 'Apparie ce serveur ou ce poste à une application anonito';

    public function handle(AnonitoClient $client, EnvironmentFile $env, WorkstationKey $keys): int
    {
        if ($client->isConfigured() && ! $this->option('force')) {
            $this->components->warn('Ce poste est déjà apparié (ANONITO_TOKEN). Relancez avec --force pour le remplacer.');

            return self::FAILURE;
        }

        $name = $this->option('name') !== null && $this->option('name') !== ''
            ? (string) $this->option('name')
            : trim(config()->string('app.name', 'Laravel').' — '.(gethostname() ?: 'poste'));

        $keyPair = $this->keyPair($keys);

        try {
            $ticket = $client->startPairing($name, $this->applicationUrl(), $keys->publicKey($keyPair));
        } catch (AnonitoApiException $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }

        $this->newLine();
        $this->line('  Code d\'appariement : <options=bold>'.$ticket['code'].'</>');
        $this->line('  Dans anonito, ouvrez l\'application, onglet « Environnements », et saisissez ce code :');
        $this->line('  « Apparier mon poste » pour votre poste de développement, « Apparier un package » pour un serveur.');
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

        $expiresAt = $result['environment']['token_expires_at'] ?? null;

        if (is_string($expiresAt) && $expiresAt !== '') {
            $this->components->warn('Ce jeton expire le '.Carbon::parse($expiresAt)->setTimezone(config()->string('app.timezone', 'UTC'))->format('Y-m-d').' : renouvelez-le dans anonito avant cette date.');
        }

        if ($role === 'source') {
            $this->ensurePseudonymizationKey($env);
        } else {
            $this->saveEncryptionKey($keys, $keyPair);
        }

        return self::SUCCESS;
    }

    /**
     * La paire déjà enregistrée sur ce poste (réappariement), ou une nouvelle.
     */
    private function keyPair(WorkstationKey $keys): KeyPair
    {
        try {
            return $keys->current() ?? $keys->generate();
        } catch (EncryptionException) {
            $this->components->warn(WorkstationKey::ENV.' est illisible : une nouvelle clé de chiffrement sera générée.');

            return $keys->generate();
        }
    }

    /**
     * Un environnement de test garde sa clé secrète X-Wing : elle ouvre les versions
     * chiffrées de bout en bout. Une source n'en a pas besoin, elle ne la garde pas.
     */
    private function saveEncryptionKey(WorkstationKey $keys, KeyPair $keyPair): void
    {
        try {
            $current = $keys->current();
        } catch (EncryptionException) {
            $current = null;
        }

        if ($current?->secretKey === $keyPair->secretKey) {
            return;
        }

        $keys->save($keyPair);

        $this->components->info('Clé de chiffrement de ce poste enregistrée ('.WorkstationKey::ENV.' dans .env) et déclarée à anonito. Elle ne quitte jamais ce poste.');
    }

    /**
     * Interroge anonito jusqu'à l'approbation. Le poste d'un membre attend ensuite l'accord
     * d'un propriétaire (jusqu'à 24 h) : on interroge alors moins souvent.
     *
     * @return array{token: string, environment: array<string, mixed>}|null
     */
    private function waitForApproval(AnonitoClient $client, string $id, string $secret): ?array
    {
        $interval = max(0, (int) config('anonito.pairing.poll_interval', 3));
        $awaitingInterval = max(0, (int) config('anonito.pairing.awaiting_poll_interval', 15));
        $announced = false;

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

            if ($status['status'] === 'awaiting_approval') {
                if (! $announced) {
                    $this->components->info('Demande envoyée : un propriétaire du compte doit l\'approuver (il est prévenu par courriel). Laissez cette commande ouverte.');
                    $announced = true;
                }

                Sleep::for($awaitingInterval)->seconds();

                continue;
            }

            if ($status['status'] !== 'pending') {
                $this->components->error(match ($status['status']) {
                    'expired' => $announced
                        ? 'Aucun propriétaire n\'a approuvé la demande à temps : relancez la commande.'
                        : 'Le code a expiré sans être approuvé : relancez la commande.',
                    'refused' => 'Un propriétaire a refusé la demande de ce poste.',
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
