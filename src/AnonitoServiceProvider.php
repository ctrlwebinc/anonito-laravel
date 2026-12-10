<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito;

use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Commands\PairCommand;
use Ctrlweb\Anonito\Commands\StatusCommand;
use Ctrlweb\Anonito\Support\EnvironmentFile;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\ServiceProvider;

class AnonitoServiceProvider extends ServiceProvider
{
    #[\Override]
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/anonito.php', 'anonito');

        $this->app->bind(AnonitoClient::class, fn (): AnonitoClient => new AnonitoClient(
            http: $this->app->make(Factory::class),
            baseUrl: config()->string('anonito.url'),
            token: is_string(config('anonito.token')) ? config('anonito.token') : null,
            timeout: (int) config('anonito.http.timeout', 60),
            retries: (int) config('anonito.http.retries', 3),
        ));

        $this->app->bind(EnvironmentFile::class, fn (): EnvironmentFile => new EnvironmentFile(
            $this->app->environmentFilePath(),
        ));
    }

    public function boot(): void
    {
        if (! $this->app->runningInConsole()) {
            return;
        }

        $this->publishes([
            __DIR__.'/../config/anonito.php' => config_path('anonito.php'),
        ], 'anonito-config');

        $this->commands([
            PairCommand::class,
            StatusCommand::class,
        ]);
    }
}
