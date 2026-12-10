<?php

declare(strict_types=1);

use Ctrlweb\Anonito\Encryption\ChunkCipher;
use Ctrlweb\Anonito\Encryption\KeyPair;
use Ctrlweb\Anonito\Encryption\KeyWrapper;
use Ctrlweb\Anonito\Encryption\PhpXWing;
use Ctrlweb\Anonito\Snapshot\ChunkCodec;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;

/**
 * @param  list<list<mixed>>  $rows
 */
function chunkOf(array $rows): string
{
    return ChunkCodec::compress(implode('', array_map(ChunkCodec::encodeRow(...), $rows)));
}

/**
 * Faux anonito côté récupération : sert un manifeste et ses blocs, compte les téléchargements.
 *
 * @param  array<string, string>  $chunks  octets par empreinte
 * @param  array<string, mixed>  $overrides
 */
function serveSnapshot(array $tables, array $chunks, array $overrides = [], string $role = 'test'): object
{
    $calls = new class
    {
        /** @var list<string> */
        public array $downloaded = [];
    };

    Http::fake(function (Request $request) use ($tables, $chunks, $overrides, $role, $calls) {
        $path = (string) parse_url($request->url(), PHP_URL_PATH);

        if (str_starts_with($request->url(), 'https://storage.test/')) {
            $hash = basename($path);
            $calls->downloaded[] = $hash;

            return Http::response($chunks[$hash] ?? '', 200);
        }

        return match (true) {
            $path === '/api/v1/environment' => Http::response(['data' => ['name' => 'Poste', 'role' => $role]]),
            $path === '/api/v1/snapshots/latest' => Http::response(['data' => [
                'id' => 41, 'version' => 3, 'status' => 'ready', 'format' => 1, 'encryption' => 'server_side',
                'committed_at' => '2026-12-10T10:00:00+00:00', 'wrapped_key' => null, 'tables' => $tables,
                ...$overrides,
            ]]),
            $path === '/api/v1/snapshots/41/chunk-urls' => Http::response(['data' => [
                'urls' => collect($request['hashes'])->mapWithKeys(fn (string $hash): array => [$hash => 'https://storage.test/chunks/'.$hash])->all(),
                'unknown' => [],
                'expires_at' => '2026-12-10T11:00:00+00:00',
            ]]),
            default => Http::response(['message' => 'Route inconnue : '.$path], 500),
        };
    });

    return $calls;
}

beforeEach(function (): void {
    config()->set('anonito.key', null);
    config()->set('anonito.storage_path', sys_get_temp_dir().'/anonito-pull-'.bin2hex(random_bytes(4)));

    Schema::create('users', function (Blueprint $table): void {
        $table->id();
        $table->string('email');
        $table->string('name');
        $table->string('password');
        $table->string('api_secret');
    });
    Schema::create('orders', function (Blueprint $table): void {
        $table->id();
        $table->foreignId('user_id')->constrained();
        $table->decimal('total', 10, 2);
    });

    DB::table('users')->insert(['email' => 'ancien@local.test', 'name' => 'Ancien', 'password' => 'x', 'api_secret' => 'y']);

    $this->users = chunkOf([
        [1, 'alice.1a2b@example.com', 'Alice Roy', '$2y$12$test'],
        [2, 'marc.3c4d@example.com', 'Marc Côté', '$2y$12$test'],
    ]);
    $this->orders = chunkOf([[1, 1, '10.00'], [2, 2, '25.50'], [3, 1, '7.25']]);

    $this->tables = [
        ['name' => 'users', 'primary_key' => ['id'], 'columns' => ['id', 'email', 'name', 'password'], 'rows' => 2,
            'chunks' => [['hash' => hash('sha256', $this->users), 'size' => strlen($this->users), 'rows' => 2]]],
        ['name' => 'orders', 'primary_key' => ['id'], 'columns' => ['id', 'user_id', 'total'], 'rows' => 3,
            'chunks' => [['hash' => hash('sha256', $this->orders), 'size' => strlen($this->orders), 'rows' => 3]]],
    ];
    $this->chunks = [hash('sha256', $this->users) => $this->users, hash('sha256', $this->orders) => $this->orders];
});

it('replaces the local tables with the latest version and fills excluded NOT NULL columns', function (): void {
    serveSnapshot($this->tables, $this->chunks);

    $this->artisan('anonito:pull', ['--force' => true])->assertSuccessful();

    expect(DB::table('users')->orderBy('id')->pluck('email')->all())->toBe(['alice.1a2b@example.com', 'marc.3c4d@example.com'])
        ->and(DB::table('users')->where('id', 1)->value('api_secret'))->toBe('')
        ->and(DB::table('orders')->count())->toBe(3)
        ->and((float) DB::table('orders')->where('id', 2)->value('total'))->toBe(25.5);
});

it('downloads only the chunks missing from the local cache', function (): void {
    $calls = serveSnapshot($this->tables, $this->chunks);

    $this->artisan('anonito:pull', ['--force' => true])->assertSuccessful();
    expect($calls->downloaded)->toHaveCount(2);

    $this->artisan('anonito:pull', ['--force' => true])->assertSuccessful();
    expect($calls->downloaded)->toHaveCount(2);
});

it('refuses a chunk whose content does not match its hash, and leaves the base untouched', function (): void {
    $chunks = $this->chunks;
    $chunks[hash('sha256', $this->users)] = $this->orders;
    serveSnapshot($this->tables, $chunks);

    $this->artisan('anonito:pull', ['--force' => true])
        ->expectsOutputToContain('Bloc corrompu')
        ->assertFailed();

    expect(DB::table('users')->value('email'))->toBe('ancien@local.test');
});

it('restores only the requested tables', function (): void {
    serveSnapshot($this->tables, $this->chunks);

    $this->artisan('anonito:pull', ['--force' => true, '--tables' => ['users']])->assertSuccessful();

    expect(DB::table('users')->count())->toBe(2)
        ->and(DB::table('orders')->count())->toBe(0);
});

it('writes a local login on the first account, in the local base only', function (): void {
    serveSnapshot($this->tables, $this->chunks);

    $this->artisan('anonito:pull', ['--force' => true, '--login' => 'dev@ctrlweb.test', '--password' => 'secret-local'])
        ->assertSuccessful();

    $user = DB::table('users')->where('id', 1)->first();

    expect($user->email)->toBe('dev@ctrlweb.test')
        ->and(Hash::check('secret-local', $user->password))->toBeTrue()
        ->and(DB::table('users')->where('id', 2)->value('email'))->toBe('marc.3c4d@example.com');

    Http::assertNotSent(fn (Request $request): bool => str_contains($request->body(), 'dev@ctrlweb.test'));
});

it('asks for confirmation before replacing the tables', function (): void {
    serveSnapshot($this->tables, $this->chunks);

    $this->artisan('anonito:pull')
        ->expectsConfirmation('Les tables de la version seront vidées puis remplies dans la base locale. Continuer ?', 'no')
        ->assertFailed();

    expect(DB::table('users')->value('email'))->toBe('ancien@local.test');
});

it('refuses to run on a source, in production, or with a source token', function (): void {
    config()->set('anonito.key', 'base64:'.base64_encode(str_repeat('s', 32)));
    $this->artisan('anonito:pull', ['--force' => true])->assertFailed();

    config()->set('anonito.key', null);
    app()->detectEnvironment(fn (): string => 'production');
    $this->artisan('anonito:pull', ['--force' => true])->assertFailed();

    app()->detectEnvironment(fn (): string => 'testing');
    serveSnapshot($this->tables, $this->chunks, role: 'source');
    $this->artisan('anonito:pull', ['--force' => true])->assertFailed();

    expect(DB::table('users')->value('email'))->toBe('ancien@local.test');
});

/**
 * Version chiffrée de bout en bout pour ce poste : blocs chiffrés avec une clé des blocs,
 * elle-même enveloppée pour la clé publique du poste.
 *
 * @return array{tables: list<array<string, mixed>>, chunks: array<string, string>, wrapped_key: string}
 */
function encryptedVersion(KeyPair $workstation, string $users, string $orders): array
{
    $contentKey = random_bytes(32);
    $cipher = new ChunkCipher($contentKey);
    $encryptedUsers = $cipher->encrypt($users);
    $encryptedOrders = $cipher->encrypt($orders);

    return [
        'tables' => [
            ['name' => 'users', 'primary_key' => ['id'], 'columns' => ['id', 'email', 'name', 'password'], 'rows' => 2,
                'chunks' => [['hash' => hash('sha256', $encryptedUsers), 'size' => strlen($encryptedUsers), 'rows' => 2]]],
            ['name' => 'orders', 'primary_key' => ['id'], 'columns' => ['id', 'user_id', 'total'], 'rows' => 3,
                'chunks' => [['hash' => hash('sha256', $encryptedOrders), 'size' => strlen($encryptedOrders), 'rows' => 3]]],
        ],
        'chunks' => [hash('sha256', $encryptedUsers) => $encryptedUsers, hash('sha256', $encryptedOrders) => $encryptedOrders],
        'wrapped_key' => (new KeyWrapper(new PhpXWing))->wrap($contentKey, $workstation->publicKey),
    ];
}

it('decrypts an end-to-end version with the key of this workstation', function (): void {
    $workstation = (new PhpXWing)->generateKeyPair();
    config()->set('anonito.encryption.secret_key', 'base64:'.base64_encode($workstation->secretKey));
    $version = encryptedVersion($workstation, $this->users, $this->orders);
    serveSnapshot($version['tables'], $version['chunks'], ['encryption' => 'end_to_end', 'wrapped_key' => $version['wrapped_key']]);

    $this->artisan('anonito:pull', ['--force' => true])->assertSuccessful();

    $cached = (string) file_get_contents(config('anonito.storage_path').'/cache/'.substr(array_key_first($version['chunks']), 0, 2).'/'.array_key_first($version['chunks']));

    expect(DB::table('users')->orderBy('id')->pluck('email')->all())->toBe(['alice.1a2b@example.com', 'marc.3c4d@example.com'])
        ->and(DB::table('orders')->count())->toBe(3)
        ->and(ChunkCipher::isEncrypted($cached))->toBeTrue();
});

it('leaves the base untouched when the version was wrapped for another key', function (): void {
    $kem = new PhpXWing;
    config()->set('anonito.encryption.secret_key', 'base64:'.base64_encode($kem->generateKeyPair()->secretKey));
    $version = encryptedVersion($kem->generateKeyPair(), $this->users, $this->orders);
    serveSnapshot($version['tables'], $version['chunks'], ['encryption' => 'end_to_end', 'wrapped_key' => $version['wrapped_key']]);

    $this->artisan('anonito:pull', ['--force' => true])
        ->expectsOutputToContain('anonito:key --sync')
        ->assertFailed();

    expect(DB::table('users')->value('email'))->toBe('ancien@local.test');
});

it('asks for a key when this workstation has none', function (): void {
    $version = encryptedVersion((new PhpXWing)->generateKeyPair(), $this->users, $this->orders);
    serveSnapshot($version['tables'], $version['chunks'], ['encryption' => 'end_to_end', 'wrapped_key' => $version['wrapped_key']]);

    $this->artisan('anonito:pull', ['--force' => true])
        ->expectsOutputToContain('anonito:key')
        ->assertFailed();

    expect(DB::table('users')->value('email'))->toBe('ancien@local.test');
});

it('explains what to do when anonito has no key for this workstation', function (bool $hasPublicKey, string $message): void {
    Http::fake([
        'anonito.test/api/v1/environment' => Http::response(['data' => ['name' => 'Poste', 'role' => 'workstation', 'has_public_key' => $hasPublicKey]]),
        'anonito.test/api/v1/snapshots/latest' => Http::response(['message' => 'Cette version est chiffrée de bout en bout sans clé pour ce poste.'], 409),
    ]);

    $this->artisan('anonito:pull', ['--force' => true])
        ->expectsOutputToContain($message)
        ->assertFailed();
})->with([
    'key declared after the version' => [true, 'chiffrée avant que la clé de ce poste soit déclarée'],
    'no key declared' => [false, 'ce poste n\'a pas déclaré de clé'],
]);

it('refuses an encrypted chunk in a version encrypted at rest', function (): void {
    $cipher = new ChunkCipher(random_bytes(32));
    $encrypted = $cipher->encrypt($this->users);
    $tables = [['name' => 'users', 'primary_key' => ['id'], 'columns' => ['id', 'email', 'name', 'password'], 'rows' => 2,
        'chunks' => [['hash' => hash('sha256', $encrypted), 'size' => strlen($encrypted), 'rows' => 2]]]];
    serveSnapshot($tables, [hash('sha256', $encrypted) => $encrypted]);

    $this->artisan('anonito:pull', ['--force' => true])
        ->expectsOutputToContain('ne l\'annonce pas')
        ->assertFailed();
});

it('purges the restored tables and the chunk cache', function (): void {
    serveSnapshot($this->tables, $this->chunks);
    $this->artisan('anonito:pull', ['--force' => true])->assertSuccessful();

    $this->artisan('anonito:pull', ['--purge' => true, '--force' => true])->assertSuccessful();

    expect(DB::table('users')->count())->toBe(0)
        ->and(DB::table('orders')->count())->toBe(0)
        ->and(is_dir(config('anonito.storage_path').'/cache'))->toBeFalse();
});

/**
 * Entrée de manifeste d'une table à un seul bloc.
 *
 * @param  list<string>  $columns
 * @return array<string, mixed>
 */
function tableEntry(string $name, array $columns, string $chunk, int $rows): array
{
    return ['name' => $name, 'primary_key' => ['id'], 'columns' => $columns, 'rows' => $rows,
        'chunks' => [['hash' => hash('sha256', $chunk), 'size' => strlen($chunk), 'rows' => $rows]]];
}

function skipUnlessPostgres(): void
{
    if (DB::connection()->getDriverName() !== 'pgsql') {
        test()->markTestSkipped('Comportement propre à PostgreSQL.');
    }
}

it('restores tables in the order of the manifest, a referencing table before its parent', function (): void {
    serveSnapshot(array_reverse($this->tables), $this->chunks);

    $this->artisan('anonito:pull', ['--force' => true])->assertSuccessful();

    expect(DB::table('users')->count())->toBe(2)
        ->and(DB::table('orders')->count())->toBe(3);
});

it('restores a table that references itself, children before their parent', function (): void {
    Schema::create('categories', function (Blueprint $table): void {
        $table->id();
        $table->foreignId('parent_id')->nullable()->constrained('categories');
    });

    $categories = chunkOf([[1, 2], [2, null]]);
    serveSnapshot([tableEntry('categories', ['id', 'parent_id'], $categories, 2)], [hash('sha256', $categories) => $categories]);

    $this->artisan('anonito:pull', ['--force' => true])->assertSuccessful();

    expect(DB::table('categories')->where('id', 1)->value('parent_id'))->toBe(2);
});

it('lets the local application create rows after a restore', function (): void {
    serveSnapshot($this->tables, $this->chunks);
    $this->artisan('anonito:pull', ['--force' => true])->assertSuccessful();

    $id = DB::table('users')->insertGetId(['email' => 'nouveau@local.test', 'name' => 'Nouveau', 'password' => 'x', 'api_secret' => 'y']);

    expect($id)->toBe(3);
});

it('leaves the base untouched when a partial restore would orphan local rows', function (): void {
    skipUnlessPostgres();

    DB::table('users')->insert(['id' => 9, 'email' => 'neuf@local.test', 'name' => 'Neuf', 'password' => 'x', 'api_secret' => 'y']);
    DB::table('orders')->insert(['id' => 1, 'user_id' => 9, 'total' => '1.00']);
    serveSnapshot($this->tables, $this->chunks);

    $this->artisan('anonito:pull', ['--force' => true, '--tables' => ['users']])
        ->expectsOutputToContain('clé étrangère')
        ->assertFailed();

    expect(DB::table('users')->orderBy('id')->pluck('email')->all())->toBe(['ancien@local.test', 'neuf@local.test'])
        ->and(DB::table('orders')->value('user_id'))->toBe(9);
});

it('restores the identifiers of a GENERATED ALWAYS identity column, and keeps it so', function (): void {
    skipUnlessPostgres();

    Schema::create('tags', function (Blueprint $table): void {
        $table->bigInteger('id')->generatedAs()->always()->primary();
        $table->string('label');
    });

    $tags = chunkOf([[5, 'rouge'], [7, 'vert']]);
    serveSnapshot([tableEntry('tags', ['id', 'label'], $tags, 2)], [hash('sha256', $tags) => $tags]);

    $this->artisan('anonito:pull', ['--force' => true])->assertSuccessful();

    expect(DB::table('tags')->orderBy('id')->pluck('id')->all())->toBe([5, 7])
        ->and(DB::table('tags')->insertGetId(['label' => 'bleu']))->toBe(8)
        ->and(fn () => DB::table('tags')->insert(['id' => 20, 'label' => 'gris']))->toThrow(QueryException::class);
});

it('keeps the foreign keys of the local base as they were', function (): void {
    skipUnlessPostgres();

    serveSnapshot($this->tables, $this->chunks);
    $this->artisan('anonito:pull', ['--force' => true])->assertSuccessful();

    expect(DB::table('pg_catalog.pg_constraint')->where('contype', 'f')->where('condeferrable', true)->count())->toBe(0);
});

it('does not empty other local tables that reference the purged ones', function (): void {
    Schema::create('notes', function (Blueprint $table): void {
        $table->id();
        $table->foreignId('user_id')->nullable()->constrained();
        $table->string('text');
    });
    DB::table('notes')->insert(['text' => 'locale']);

    serveSnapshot($this->tables, $this->chunks);
    $this->artisan('anonito:pull', ['--force' => true])->assertSuccessful();
    $this->artisan('anonito:pull', ['--purge' => true, '--force' => true])->assertSuccessful();

    expect(DB::table('notes')->count())->toBe(1);
});
