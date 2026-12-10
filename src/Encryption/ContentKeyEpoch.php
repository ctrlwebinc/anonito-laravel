<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

use Ctrlweb\Anonito\Anonymization\Pseudonymizer;
use RuntimeException;

/**
 * Epoch of the chunk key (source): the key is derived from ANONITO_KEY and a random epoch
 * identifier, kept in the working directory.
 *
 * As long as recipients are only added, the epoch stays the same and unchanged chunks keep
 * their hash. As soon as a recipient of a previous snapshot is gone (revoked workstation,
 * deleted environment), a new epoch is drawn: that recipient cannot read the following
 * chunks, and the sync sends everything again. If the file is lost, a new epoch is drawn as
 * well: there is never a return to an older key.
 */
final class ContentKeyEpoch
{
    public function __construct(
        private readonly string $path,
        private readonly Pseudonymizer $pseudonymizer,
    ) {}

    /**
     * The chunk key for these recipients, rotated if one of the previous ones is missing.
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
            throw new RuntimeException('Unable to create the directory: '.$directory);
        }

        $temporary = $this->path.'.'.bin2hex(random_bytes(4)).'.tmp';
        $json = json_encode(['epoch' => $epoch, 'recipients' => array_values(array_unique($recipientIds))], JSON_THROW_ON_ERROR);

        if (file_put_contents($temporary, $json) === false || ! chmod($temporary, 0600) || ! rename($temporary, $this->path)) {
            @unlink($temporary);

            throw new RuntimeException('Unable to write the encryption epoch: '.$this->path);
        }
    }
}
