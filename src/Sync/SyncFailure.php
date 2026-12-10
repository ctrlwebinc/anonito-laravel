<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Sync;

use RuntimeException;

/**
 * Expected failure whose message, free of any data, can be shown in anonito.
 */
final class SyncFailure extends RuntimeException {}
