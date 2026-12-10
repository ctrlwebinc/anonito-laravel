<?php

declare(strict_types=1);

use Ctrlweb\Anonito\Anonymization\Anonymizer;
use Ctrlweb\Anonito\Anonymization\ColumnRule;
use Ctrlweb\Anonito\Anonymization\Pseudonymizer;
use Ctrlweb\Anonito\Anonymization\TableRules;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Restore\SnapshotRestorer;
use Ctrlweb\Anonito\Snapshot\Chunk;
use Ctrlweb\Anonito\Snapshot\ChunkCodec;
use Ctrlweb\Anonito\Snapshot\ChunkStore;
use Ctrlweb\Anonito\Snapshot\TableExtractor;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Aller-retour d'une table PostgreSQL : extraction anonymisée sur la source, puis
 * restauration dans la même table, avec les types propres à PostgreSQL (booléen, uuid,
 * bytea, jsonb, tableau, inet, horodatage avec fuseau).
 */
beforeEach(function (): void {
    if (DB::connection()->getDriverName() !== 'pgsql') {
        $this->markTestSkipped('Types propres à PostgreSQL.');
    }

    Schema::create('people', function (Blueprint $table): void {
        $table->id();
        $table->string('email', 40);
        $table->string('name', 10);
        $table->boolean('active');
        $table->boolean('verified');
        $table->uuid('external_id');
        $table->uuid('token');
        $table->uuid('api_token');
        $table->binary('avatar')->nullable();
        $table->jsonb('settings');
        $table->ipAddress('ip');
        $table->timestampTz('created_at');
    });
    DB::statement('alter table people add column tags text[] not null');

    $this->avatar = "\x89PNG\r\n\x1a\n\x00\xff";

    DB::table('people')->insert([
        'id' => 7,
        'email' => 'vraie.personne@exemple.test',
        'name' => 'Vraie Pers',
        'active' => true,
        'verified' => true,
        'external_id' => '0f8fad5b-d9cb-469f-a165-70867728950e',
        'token' => '7c9e6679-7425-40de-944b-e07fc1f90ae7',
        'api_token' => '16fd2706-8baf-433b-82eb-8c7fada847da',
        'avatar' => '\x'.bin2hex($this->avatar),
        'settings' => '{"theme": "sombre", "langue": "fr"}',
        'ip' => '203.0.113.9',
        'created_at' => '2026-12-10 10:00:00+00',
        'tags' => '{client,vip}',
    ]);

    $types = collect(Schema::getColumns('people'))->pluck('type', 'name');
    $rule = fn (string $name, string $strategy, array $options = []): ColumnRule => new ColumnRule($name, (string) $types[$name], $strategy, $options, nullable: $name === 'avatar');

    $this->rules = new TableRules('people', [
        $rule('id', 'keep'),
        $rule('email', 'fake', ['fake_type' => 'email']),
        $rule('name', 'hash'),
        $rule('active', 'keep'),
        $rule('verified', 'null'),
        $rule('external_id', 'hash'),
        $rule('token', 'null'),
        $rule('api_token', 'exclude'),
        $rule('avatar', 'keep'),
        $rule('settings', 'keep'),
        $rule('ip', 'null'),
        $rule('created_at', 'keep'),
        $rule('tags', 'null'),
    ], ['id']);

    $this->store = new ChunkStore(sys_get_temp_dir().'/anonito-pg-'.bin2hex(random_bytes(4)));
});

function roundTrip(TableRules $rules, ChunkStore $store): void
{
    $pseudonymizer = new Pseudonymizer(str_repeat('k', 32));
    $extractor = new TableExtractor(DB::connection(), new Anonymizer($pseudonymizer), $pseudonymizer, $store);
    $result = $extractor->extract($rules);

    $snapshot = [
        'id' => 1, 'format' => ChunkCodec::FORMAT, 'encryption' => 'server_side',
        'tables' => [[
            'name' => 'people',
            'columns' => array_map(fn (ColumnRule $column): string => $column->name, $rules->extractedColumns()),
            'chunks' => array_map(fn (Chunk $chunk): array => ['hash' => $chunk->hash], $result['chunks']),
        ]],
    ];

    (new SnapshotRestorer(resolve(AnonitoClient::class), DB::connection(), $store))
        ->restore($snapshot, [], function (string $message): void {});
}

it('extracts and restores the PostgreSQL types', function (): void {
    roundTrip($this->rules, $this->store);

    $person = DB::table('people')->first();
    $avatar = is_resource($person->avatar) ? stream_get_contents($person->avatar) : $person->avatar;

    expect($person->id)->toBe(7)
        ->and($person->email)->not->toBe('vraie.personne@exemple.test')
        ->and(mb_strlen($person->email))->toBeLessThanOrEqual(40)
        ->and(mb_strlen($person->name))->toBe(10)
        ->and($person->active)->toBeTrue()
        ->and($person->verified)->toBeFalse()
        ->and($person->external_id)->toMatch('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/')
        ->and($person->external_id)->not->toBe('0f8fad5b-d9cb-469f-a165-70867728950e')
        ->and($person->token)->toBe('00000000-0000-0000-0000-000000000000')
        ->and($person->api_token)->toBe('00000000-0000-0000-0000-000000000000')
        ->and($avatar)->toBe($this->avatar)
        ->and(json_decode($person->settings, true))->toEqualCanonicalizing(['langue' => 'fr', 'theme' => 'sombre'])
        ->and($person->ip)->toBe('0.0.0.0')
        ->and($person->tags)->toBe('{}')
        ->and(DB::table('people')->whereRaw("created_at = '2026-12-10 10:00:00+00'")->count())->toBe(1);
});

it('pseudonymizes a uuid the same way on every sync', function (): void {
    roundTrip($this->rules, $this->store);
    $first = DB::table('people')->value('external_id');

    DB::table('people')->update(['external_id' => '0f8fad5b-d9cb-469f-a165-70867728950e']);
    roundTrip($this->rules, $this->store);

    expect(DB::table('people')->value('external_id'))->toBe($first);
});
