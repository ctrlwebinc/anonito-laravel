<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

use RuntimeException;

/**
 * Type de fausse valeur inconnu de cette version du package : mettre le package à jour.
 */
final class UnknownFakeTypeException extends RuntimeException
{
    public function __construct(public readonly string $type)
    {
        parent::__construct(sprintf('Type de fausse valeur inconnu : « %s ». Mettez à jour ctrlwebinc/anonito.', $type));
    }
}
