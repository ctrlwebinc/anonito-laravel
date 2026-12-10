<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

/**
 * Sequence of integers drawn from an HMAC hash: the fake value generator never uses
 * randomness, only this sequence, so it stays identical from one run to the next.
 */
final class Seed
{
    private int $counter = 0;

    public function __construct(private readonly string $digest) {}

    /**
     * Integer in [0, $max).
     */
    public function int(int $max): int
    {
        if ($max <= 1) {
            return 0;
        }

        $bytes = hash('sha256', $this->digest.pack('N', $this->counter++), true);
        /** @var array{1: int} $unpacked */
        $unpacked = unpack('N', $bytes);

        return ($unpacked[1] & 0x7FFFFFFF) % $max;
    }

    /**
     * @template T
     *
     * @param  non-empty-list<T>  $items
     * @return T
     */
    public function pick(array $items): mixed
    {
        return $items[$this->int(count($items))];
    }

    /**
     * Hexadecimal fragment of the hash, to keep values unique (emails, usernames).
     */
    public function hex(int $length): string
    {
        return substr(bin2hex($this->digest), 0, $length);
    }

    public function digits(int $count): string
    {
        $digits = '';

        for ($i = 0; $i < $count; $i++) {
            $digits .= (string) $this->int(10);
        }

        return $digits;
    }
}
