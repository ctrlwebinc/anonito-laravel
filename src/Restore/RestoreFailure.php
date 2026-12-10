<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Restore;

use RuntimeException;

/**
 * Restore impossible (unreadable snapshot, corrupted chunk, unauthorized workstation…).
 */
final class RestoreFailure extends RuntimeException {}
