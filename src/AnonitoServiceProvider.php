<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito;

use Ctrlweb\Anonito\Anonymization\Pseudonymizer;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Commands\KeyCommand;
use Ctrlweb\Anonito\Commands\PairCommand;
use Ctrlweb\Anonito\Commands\PullCommand;
use Ctrlweb\Anonito\Commands\SchemaCommand;
use Ctrlweb\Anonito\Commands\StatusCommand;
use Ctrlweb\Anonito\Commands\SyncCommand;
use Ctrlweb\Anonito\Encryption\Kem;
use Ctrlweb\Anonito\Encryption\KemSelector;
use Ctrlweb\Anonito\Encryption\KeyWrapper;
use Ctrlweb\Anonito\Encryption\WorkstationKey;
use Ctrlweb\Anonito\Schema\SchemaReader;
use Ctrlweb\Anonito\Support\EnvironmentFile;
use Ctrlweb\Anonito\Sync\SyncRunner;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\ServiceProvider;
use Psr\Log\LoggerInterface;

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

        $this->app->bind(SchemaReader::class, fn (): SchemaReader => new SchemaReader(
            connections: $this->app->make('db'),
            connectionName: is_string(config('anonito.connection')) ? config('anonito.connection') : null,
            ignoredTables: array_values(array_filter((array) config('anonito.schema.ignore', []), 'is_string')),
        ));

        $this->app->bind(Kem::class, fn (): Kem => KemSelector::select(config()->string('anonito.encryption.kem', KemSelector::AUTO)));

        $this->app->bind(WorkstationKey::class, fn (): WorkstationKey => new WorkstationKey(
            $this->app->make(Kem::class),
            $this->app->make(EnvironmentFile::class),
        ));

        $this->app->bind(Pseudonymizer::class, fn (): Pseudonymizer => new Pseudonymizer(config()->string('anonito.key')));

        $this->app->bind(SyncRunner::class, fn (): SyncRunner => new SyncRunner(
            client: $this->app->make(AnonitoClient::class),
            schema: $this->app->make(SchemaReader::class),
            pseudonymizer: $this->app->make(Pseudonymizer::class),
            workDirectory: config()->string('anonito.storage_path'),
            logger: $this->app->make(LoggerInterface::class),
            keyWrapper: new KeyWrapper($this->app->make(Kem::class)),
            chunking: (array) config('anonito.chunking', []),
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
            KeyCommand::class,
            PairCommand::class,
            PullCommand::class,
            SchemaCommand::class,
            StatusCommand::class,
            SyncCommand::class,
        ]);

        $this->callAfterResolving(Schedule::class, function (Schedule $schedule): void {
            if (! config('anonito.schedule.enabled', true) || ! filled(config('anonito.key')) || ! filled(config('anonito.token'))) {
                return;
            }

            $schedule->command('anonito:sync')
                ->everyFiveMinutes()
                ->withoutOverlapping(360)
                ->runInBackground();
        });
    }
}
