<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Snapshot;

use RuntimeException;

/**
 * Blocs sur le disque local, rangés par empreinte : blocs à envoyer (source) ou cache des
 * blocs téléchargés (poste de test). Un bloc est immuable : une empreinte, un contenu.
 */
final class ChunkStore
{
    public function __construct(private readonly string $directory) {}

    public function put(string $bytes): string
    {
        $hash = hash('sha256', $bytes);
        $path = $this->path($hash);

        if (! is_file($path)) {
            $this->ensureDirectory(dirname($path));
            $temporary = $path.'.'.bin2hex(random_bytes(4)).'.tmp';

            if (file_put_contents($temporary, $bytes) === false || ! rename($temporary, $path)) {
                @unlink($temporary);

                throw new RuntimeException('Écriture du bloc impossible dans '.$this->directory.'.');
            }
        }

        return $hash;
    }

    public function has(string $hash): bool
    {
        return is_file($this->path($hash));
    }

    public function get(string $hash): string
    {
        $bytes = @file_get_contents($this->path($hash));

        if ($bytes === false) {
            throw new RuntimeException('Bloc absent du cache local : '.$hash);
        }

        return $bytes;
    }

    public function delete(string $hash): void
    {
        @unlink($this->path($hash));
    }

    /**
     * Efface tous les blocs du dossier.
     */
    public function purge(): void
    {
        if (! is_dir($this->directory)) {
            return;
        }

        $files = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($this->directory, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        );

        foreach ($files as $file) {
            /** @var \SplFileInfo $file */
            $file->isDir() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
        }

        @rmdir($this->directory);
    }

    private function path(string $hash): string
    {
        if (preg_match('/^[a-f0-9]{64}$/', $hash) !== 1) {
            throw new RuntimeException('Empreinte de bloc invalide.');
        }

        return $this->directory.'/'.substr($hash, 0, 2).'/'.$hash;
    }

    private function ensureDirectory(string $directory): void
    {
        if (! is_dir($directory) && ! @mkdir($directory, 0700, true) && ! is_dir($directory)) {
            throw new RuntimeException('Création du dossier impossible : '.$directory);
        }
    }
}
