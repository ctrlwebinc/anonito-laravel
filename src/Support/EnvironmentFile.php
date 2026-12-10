<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Support;

use RuntimeException;
use SensitiveParameter;

/**
 * Writes variables to the application's `.env` (like `key:generate`): replaces the
 * existing line or appends it at the end.
 */
final class EnvironmentFile
{
    public function __construct(private readonly string $path) {}

    public function has(string $key): bool
    {
        return is_file($this->path) && preg_match($this->pattern($key), (string) file_get_contents($this->path)) === 1;
    }

    public function set(string $key, #[SensitiveParameter] string $value): void
    {
        if (preg_match('/^[A-Z][A-Z0-9_]*$/', $key) !== 1) {
            throw new RuntimeException('Invalid variable name: '.$key);
        }

        $contents = is_file($this->path) ? (string) file_get_contents($this->path) : '';
        $line = $key.'='.$this->quote($value);

        if (preg_match($this->pattern($key), $contents) === 1) {
            $contents = (string) preg_replace_callback($this->pattern($key), fn (): string => $line, $contents, 1);
        } else {
            $contents = rtrim($contents, "\n").($contents === '' ? '' : "\n").$line."\n";
        }

        if (file_put_contents($this->path, $contents) === false) {
            throw new RuntimeException('Unable to write to '.$this->path.'.');
        }
    }

    private function pattern(string $key): string
    {
        return '/^'.preg_quote($key, '/').'=.*$/m';
    }

    private function quote(string $value): string
    {
        return preg_match('/^[A-Za-z0-9_\-:.\/+=]*$/', $value) === 1 ? $value : '"'.addcslashes($value, '"\\$').'"';
    }
}
