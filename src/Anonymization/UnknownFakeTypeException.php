<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

use RuntimeException;

/**
 * Fake value type unknown to this version of the package: update the package.
 */
final class UnknownFakeTypeException extends RuntimeException
{
    public function __construct(public readonly string $type)
    {
        parent::__construct(sprintf('Unknown fake value type: "%s". Update ctrlwebinc/anonito.', $type));
    }
}
