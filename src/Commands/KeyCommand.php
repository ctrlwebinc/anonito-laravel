<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Commands;

use Ctrlweb\Anonito\Client\AnonitoApiException;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Encryption\EncryptionException;
use Ctrlweb\Anonito\Encryption\WorkstationKey;
use Illuminate\Console\Command;

/**
 * (Test) Déclare à anonito la clé publique X-Wing de ce poste, en la générant si besoin.
 * Pour un poste apparié avant le chiffrement de bout en bout, après la perte de
 * ANONITO_SECRET_KEY, ou pour changer de clé (`--rotate`). Une version n'est lisible que
 * si la clé du poste était déclarée quand la source l'a envoyée : `--sync` demande une
 * nouvelle synchronisation (quota du forfait).
 */
class KeyCommand extends Command
{
    protected $signature = 'anonito:key
        {--rotate : Générer une nouvelle clé même si ce poste en a une}
        {--sync : Demander ensuite une synchronisation (quota du forfait)}';

    protected $description = '(Test) Déclare la clé de chiffrement de bout en bout de ce poste';

    public function handle(AnonitoClient $client, WorkstationKey $keys): int
    {
        if (filled(config('anonito.key'))) {
            $this->components->error('ANONITO_KEY est définie : ce serveur est une source, il ne reçoit pas de versions.');

            return self::FAILURE;
        }

        try {
            $environment = $client->environment();

            if (($environment['role'] ?? null) === 'source') {
                $this->components->error('Ce jeton appartient à un environnement source : il ne reçoit pas de versions.');

                return self::FAILURE;
            }

            try {
                $current = $this->option('rotate') ? null : $keys->current();
            } catch (EncryptionException $exception) {
                $this->components->warn($exception->getMessage().' Une nouvelle clé est générée.');
                $current = null;
            }

            $keyPair = $current ?? $keys->generate();
            $client->updatePublicKey($keys->publicKey($keyPair));

            if ($current === null) {
                $keys->save($keyPair);
                $this->components->info('Nouvelle clé de chiffrement enregistrée ('.WorkstationKey::ENV.' dans .env) et déclarée à anonito.');
            } else {
                $this->components->info('Clé de chiffrement de ce poste déclarée à anonito.');
            }

            if ($this->option('sync')) {
                $client->requestSync();
                $this->components->info('Synchronisation demandée : la source l\'exécutera dans les prochaines minutes, puis lancez php artisan anonito:pull.');
            } else {
                $this->line('  Les versions envoyées avant cette déclaration restent illisibles pour ce poste : la prochaine synchronisation l\'inclura (anonito:key --sync pour en demander une).');
            }
        } catch (AnonitoApiException $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }

        return self::SUCCESS;
    }
}
