<?php

declare(strict_types=1);

use Ctrlweb\Anonito\Tests\TestCase;
use Illuminate\Support\Facades\Http;

pest()->extend(TestCase::class)->in('Feature', 'Unit');

pest()->beforeEach(function (): void {
    Http::preventStrayRequests();
})->in('Feature', 'Unit');
