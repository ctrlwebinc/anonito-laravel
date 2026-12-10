<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Restore;

use RuntimeException;

/**
 * Restauration impossible (version illisible, bloc corrompu, poste non autorisé…).
 */
final class RestoreFailure extends RuntimeException {}
