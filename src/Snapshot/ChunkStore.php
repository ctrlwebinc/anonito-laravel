<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Snapshot;

use RuntimeException;

/**
 * Chunks on the local disk, stored by hash: chunks to upload (source) or cache of
 * downloaded chunks (test workstation). A chunk is immutable: one hash, one content.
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

                throw new RuntimeException('Unable to write the chunk to '.$this->directory.'.');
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
            throw new RuntimeException('Chunk missing from the local cache: '.$hash);
        }

        return $bytes;
    }

    public function delete(string $hash): void
    {
        @unlink($this->path($hash));
    }

    /**
     * Deletes every chunk in the directory.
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
            throw new RuntimeException('Invalid chunk hash.');
        }

        return $this->directory.'/'.substr($hash, 0, 2).'/'.$hash;
    }

    private function ensureDirectory(string $directory): void
    {
        if (! is_dir($directory) && ! @mkdir($directory, 0700, true) && ! is_dir($directory)) {
            throw new RuntimeException('Unable to create the directory: '.$directory);
        }
    }
}
