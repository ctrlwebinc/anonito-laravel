<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Sync;

use RuntimeException;

/**
 * Échec attendu dont le message, sans aucune donnée, peut être montré dans anonito.
 */
final class SyncFailure extends RuntimeException {}
