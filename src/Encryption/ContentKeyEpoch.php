<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

use Ctrlweb\Anonito\Anonymization\Pseudonymizer;
use RuntimeException;

/**
 * Époque de la clé des blocs (source) : la clé est dérivée d'ANONITO_KEY et d'un
 * identifiant d'époque aléatoire, gardé dans le dossier de travail.
 *
 * Tant que les destinataires ne font que s'ajouter, l'époque reste la même et les blocs
 * inchangés gardent leur empreinte. Dès qu'un destinataire d'une version précédente
 * disparaît (poste révoqué, environnement supprimé), une nouvelle époque est tirée : il ne
 * peut pas lire les blocs suivants, et la synchronisation renvoie tout. Si le fichier se
 * perd, une nouvelle époque est tirée aussi : jamais de retour à une ancienne clé.
 */
final class ContentKeyEpoch
{
    public function __construct(
        private readonly string $path,
        private readonly Pseudonymizer $pseudonymizer,
    ) {}

    /**
     * La clé des blocs pour ces destinataires, après rotation si l'un des précédents manque.
     *
     * @param  list<int>  $recipientIds
     * @return array{key: string, rotated: bool}
     */
    public function keyFor(array $recipientIds): array
    {
        $state = $this->read();
        $missing = $state === null ? [] : array_diff($state['recipients'], $recipientIds);
        $rotated = $state === null || $missing !== [];
        $epoch = $rotated ? bin2hex(random_bytes(16)) : $state['epoch'];

        $this->write($epoch, $recipientIds);

        return ['key' => $this->pseudonymizer->deriveKey('content-key:'.$epoch), 'rotated' => $rotated];
    }

    /**
     * @return array{epoch: string, recipients: list<int>}|null
     */
    private function read(): ?array
    {
        $contents = is_file($this->path) ? @file_get_contents($this->path) : false;
        $state = is_string($contents) ? json_decode($contents, true) : null;

        if (! is_array($state) || ! is_string($state['epoch'] ?? null) || ! is_array($state['recipients'] ?? null)) {
            return null;
        }

        return [
            'epoch' => $state['epoch'],
            'recipients' => array_values(array_map(intval(...), array_filter($state['recipients'], is_numeric(...)))),
        ];
    }

    /**
     * @param  list<int>  $recipientIds
     */
    private function write(string $epoch, array $recipientIds): void
    {
        $directory = dirname($this->path);

        if (! is_dir($directory) && ! @mkdir($directory, 0700, true) && ! is_dir($directory)) {
            throw new RuntimeException('Création du dossier impossible : '.$directory);
        }

        $temporary = $this->path.'.'.bin2hex(random_bytes(4)).'.tmp';
        $json = json_encode(['epoch' => $epoch, 'recipients' => array_values(array_unique($recipientIds))], JSON_THROW_ON_ERROR);

        if (file_put_contents($temporary, $json) === false || ! chmod($temporary, 0600) || ! rename($temporary, $this->path)) {
            @unlink($temporary);

            throw new RuntimeException("Écriture de l'époque de chiffrement impossible : ".$this->path);
        }
    }
}
