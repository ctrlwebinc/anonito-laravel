<?php

declare(strict_types=1);

use Ctrlweb\Anonito\Anonymization\Anonymizer;
use Ctrlweb\Anonito\Anonymization\ColumnRule;
use Ctrlweb\Anonito\Anonymization\Pseudonymizer;
use Ctrlweb\Anonito\Anonymization\TableRules;
use Ctrlweb\Anonito\Snapshot\Chunk;
use Ctrlweb\Anonito\Snapshot\ChunkCodec;
use Ctrlweb\Anonito\Snapshot\ChunkStore;
use Ctrlweb\Anonito\Snapshot\TableExtractor;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Pdo\Mysql;

/**
 * Une table sans clé primaire se lit d'un seul passage : en flux, pour ne jamais charger
 * toute la table en mémoire (curseur serveur sous PostgreSQL, requête sans tampon sous
 * MySQL et MariaDB).
 */
beforeEach(function (): void {
    Schema::create('events', function (Blueprint $table): void {
        $table->string('label');
    });

    DB::table('events')->insert(array_map(fn (int $index): array => ['label' => 'évènement '.$index], range(1, 5)));

    $this->store = new ChunkStore(sys_get_temp_dir().'/anonito-extract-'.bin2hex(random_bytes(4)));
    $pseudonymizer = new Pseudonymizer(str_repeat('k', 32));
    $this->extractor = new TableExtractor(DB::connection(), new Anonymizer($pseudonymizer), $pseudonymizer, $this->store, batchSize: 2);
    $this->rules = new TableRules('events', [new ColumnRule('label', 'varchar(255)', 'keep')]);
});

/**
 * @param  list<Chunk>  $chunks
 * @return list<string>
 */
function labelsOf(array $chunks, ChunkStore $store): array
{
    $labels = [];

    foreach ($chunks as $chunk) {
        foreach (ChunkCodec::decode($store->get($chunk->hash)) as $values) {
            $labels[] = (string) $values[0];
        }
    }

    sort($labels);

    return $labels;
}

it('reads every row of a table without a primary key, and leaves the connection usable', function (): void {
    $result = $this->extractor->extract($this->rules);

    expect($result['rows'])->toBe(5)
        ->and(labelsOf($result['chunks'], $this->store))->toBe(array_map(fn (int $index): string => 'évènement '.$index, range(1, 5)))
        ->and(DB::table('events')->count())->toBe(5)
        ->and(DB::transactionLevel())->toBe(0);
});

it('fetches a table without a primary key through a server-side cursor on PostgreSQL', function (): void {
    if (DB::connection()->getDriverName() !== 'pgsql') {
        $this->markTestSkipped('Curseur propre à PostgreSQL.');
    }

    $queries = [];
    DB::listen(function (QueryExecuted $query) use (&$queries): void {
        $queries[] = $query->sql;
    });

    $this->extractor->extract($this->rules);

    expect(collect($queries)->filter(fn (string $sql): bool => str_starts_with($sql, 'fetch forward 2 from'))->count())->toBe(3);
});

it('reads a table without a primary key unbuffered on MySQL and MariaDB, then buffers again', function (): void {
    if (! in_array(DB::connection()->getDriverName(), ['mysql', 'mariadb'], true)) {
        $this->markTestSkipped('Lecture sans tampon propre à MySQL et MariaDB.');
    }

    $attribute = class_exists(Mysql::class) ? Mysql::ATTR_USE_BUFFERED_QUERY : PDO::MYSQL_ATTR_USE_BUFFERED_QUERY;
    $buffered = [];

    foreach ((new ReflectionMethod(TableExtractor::class, 'rows'))->invoke($this->extractor, 'events', ['label'], []) as $row) {
        $buffered[] = (bool) DB::connection()->getReadPdo()->getAttribute($attribute);
    }

    expect($buffered)->toBe([false, false, false, false, false])
        ->and((bool) DB::connection()->getReadPdo()->getAttribute($attribute))->toBeTrue();
});
