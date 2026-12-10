<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Tests;

use Ctrlweb\Anonito\AnonitoServiceProvider;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\TestCase as Orchestra;

/**
 * Base class of the package tests. Uses in-memory SQLite by default; `DB_CONNECTION=mysql`
 * (with `DB_HOST`, `DB_DATABASE`, `DB_USERNAME`, `DB_PASSWORD`) runs them on MySQL or
 * MariaDB, as in CI. Tests create their own tables: on a real database, they are dropped
 * before each test.
 */
abstract class TestCase extends Orchestra
{
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        if (DB::connection()->getDriverName() !== 'sqlite') {
            Schema::dropAllTables();
        }
    }

    /**
     * @return list<class-string>
     */
    #[\Override]
    protected function getPackageProviders($app): array
    {
        return [AnonitoServiceProvider::class];
    }

    #[\Override]
    protected function defineEnvironment($app): void
    {
        $app['config']->set('anonito.url', 'https://anonito.test');
        $app['config']->set('anonito.token', 'env-token');
        $app['config']->set('anonito.pairing.poll_interval', 0);
        $app['config']->set('anonito.http.retries', 1);
    }
}
