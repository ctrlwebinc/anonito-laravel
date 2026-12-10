<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Tests;

use Ctrlweb\Anonito\AnonitoServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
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
