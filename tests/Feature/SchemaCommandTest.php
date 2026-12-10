<?php

declare(strict_types=1);

use Ctrlweb\Anonito\Schema\SchemaReader;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;

beforeEach(function (): void {
    Schema::create('users', function (Blueprint $table): void {
        $table->id();
        $table->string('email')->unique();
        $table->string('first_name');
        $table->string('last_name')->nullable();
        // PostgreSQL 17 n'a que des colonnes générées stockées, et concat() n'y est pas
        // immuable ; MySQL lit || comme un OU logique.
        match (Schema::getConnection()->getDriverName()) {
            'sqlite' => $table->string('full_name')->nullable()->virtualAs("first_name || ' ' || last_name"),
            'pgsql' => $table->string('full_name')->nullable()->storedAs("first_name || ' ' || last_name"),
            default => $table->string('full_name')->nullable()->virtualAs("concat(first_name, ' ', last_name)"),
        };
    });

    Schema::create('role_user', function (Blueprint $table): void {
        $table->unsignedBigInteger('role_id');
        $table->unsignedBigInteger('user_id');
        $table->primary(['role_id', 'user_id']);
    });

    Schema::create('logs', function (Blueprint $table): void {
        $table->text('line');
    });

    Schema::create('telescope_entries', function (Blueprint $table): void {
        $table->id();
    });
});

it('reads tables, columns and primary keys, never generated columns nor ignored tables', function (): void {
    config()->set('anonito.schema.ignore', ['telescope_*']);

    $tables = collect(resolve(SchemaReader::class)->tables())->keyBy('name');

    expect($tables->keys()->all())->toBe(['logs', 'role_user', 'users'])
        ->and($tables['users']->columnNames())->toBe(['id', 'email', 'first_name', 'last_name'])
        ->and($tables['users']->primaryKey)->toBe(['id'])
        ->and($tables['role_user']->primaryKey)->toBe(['role_id', 'user_id'])
        ->and($tables['logs']->primaryKey)->toBeNull()
        ->and($tables['users']->toArray()['columns'][3])->toMatchArray(['name' => 'last_name', 'nullable' => true]);
});

it('estimates the row count from the engine statistics on MySQL and MariaDB', function (): void {
    if (! in_array(Schema::getConnection()->getDriverName(), ['mysql', 'mariadb'], true)) {
        $this->markTestSkipped('Estimation propre à MySQL et MariaDB.');
    }

    $tables = collect(resolve(SchemaReader::class)->tables())->keyBy('name');

    expect($tables['users']->rowEstimate)->toBeInt()
        ->and($tables['logs']->rowEstimate)->toBeInt();
});

it('estimates the row count from the PostgreSQL statistics, once the table was analyzed', function (): void {
    if (Schema::getConnection()->getDriverName() !== 'pgsql') {
        $this->markTestSkipped('Estimation propre à PostgreSQL.');
    }

    Schema::getConnection()->table('users')->insert([
        ['email' => 'a@exemple.test', 'first_name' => 'A'],
        ['email' => 'b@exemple.test', 'first_name' => 'B'],
    ]);
    Schema::getConnection()->statement('analyze users');

    $tables = collect(resolve(SchemaReader::class)->tables())->keyBy('name');

    expect($tables['users']->rowEstimate)->toBe(2)
        ->and($tables['logs']->rowEstimate)->toBeNull();
});

it('declares the structure to anonito, without any row', function (): void {
    Schema::getConnection()->table('users')->insert(['email' => 'vraie@personne.test', 'first_name' => 'Vraie']);

    Http::fake([
        'anonito.test/api/v1/schema' => Http::response(['data' => [
            'tables' => 4, 'columns' => 8, 'changed' => true,
            'added_tables' => ['logs', 'role_user', 'telescope_entries', 'users'],
            'missing_tables' => [], 'added_columns' => [], 'missing_columns' => [], 'changed_columns' => [],
        ]]),
    ]);

    $this->artisan('anonito:schema')
        ->expectsOutputToContain('Schéma déclaré')
        ->expectsOutputToContain('restent exclues')
        ->assertSuccessful();

    Http::assertSent(function (Request $request): bool {
        $users = collect($request['tables'])->firstWhere('name', 'users');

        return $request->method() === 'POST'
            && $users['primary_key'] === ['id']
            && ! str_contains($request->body(), 'vraie@personne.test');
    });
});

it('shows the structure without sending it on --dry-run', function (): void {
    $this->artisan('anonito:schema', ['--dry-run' => true])
        ->expectsOutputToContain('role_user')
        ->assertSuccessful();

    Http::assertNothingSent();
});
