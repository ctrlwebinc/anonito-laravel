<?php

declare(strict_types=1);

use Ctrlweb\Anonito\Encryption\ChunkCipher;
use Ctrlweb\Anonito\Encryption\EncryptionException;
use Ctrlweb\Anonito\Encryption\KeyPair;
use Ctrlweb\Anonito\Encryption\KeyWrapper;
use Ctrlweb\Anonito\Encryption\PhpXWing;
use Ctrlweb\Anonito\Encryption\PublicKeyFormat;
use Ctrlweb\Anonito\Snapshot\ChunkCodec;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;

/**
 * Faux service anonito : répond aux appels d'une synchronisation et garde ce qu'il reçoit.
 */
final class FakeAnonito
{
    /** @var array<string, mixed>|null */
    public ?array $manifest = null;

    /** @var array<string, string> octets reçus par empreinte */
    public array $chunks = [];

    public ?string $failure = null;

    public bool $committed = false;

    /** @var list<string>|null empreintes à demander (null : toutes) */
    public ?array $missing = null;

    public string $encryption = 'server_side';

    public ?int $pendingSync = 7;

    /** @var list<array{environment_id: int, name: string, public_key: string}> */
    public array $recipients = [];

    /** Clé des blocs, pour relire des blocs chiffrés de bout en bout. */
    public ?ChunkCipher $cipher = null;

    /**
     * @param  list<array<string, mixed>>  $rules
     */
    public function __construct(public array $rules) {}

    public function install(): void
    {
        Http::fake(function (Request $request) {
            $path = (string) parse_url($request->url(), PHP_URL_PATH);

            return match (true) {
                $path === '/api/v1/syncs/claim' => $this->pendingSync === null
                    ? Http::response(null, 204)
                    : Http::response(['data' => ['id' => $this->pendingSync, 'status' => 'running', 'rules_version' => 3]]),
                $path === '/api/v1/environment' => Http::response(['data' => [
                    'name' => 'Production', 'role' => 'source',
                    'application' => ['name' => 'Boutique', 'snapshot_encryption' => $this->encryption],
                ]]),
                $path === '/api/v1/recipients' => Http::response(['data' => $this->recipients]),
                $path === '/api/v1/schema' => Http::response(['data' => ['tables' => 3, 'columns' => 9, 'changed' => false]]),
                $path === '/api/v1/rules' => Http::response(['data' => ['version' => 3, 'tables' => $this->rules]]),
                str_ends_with($path, '/progress') => Http::response(['data' => []]),
                str_ends_with($path, '/fail') => $this->fail($request),
                str_ends_with($path, '/snapshot') => $this->receiveManifest($request),
                str_contains($path, '/chunks/') => $this->receiveChunk($request, $path),
                str_ends_with($path, '/commit') => $this->commit(),
                default => Http::response(['message' => 'Route inconnue du faux service : '.$path], 500),
            };
        });
    }

    /**
     * @return list<string>
     */
    public function hashes(string $table): array
    {
        $entry = collect($this->manifest['tables'] ?? [])->firstWhere('name', $table);

        return array_column($entry['chunks'] ?? [], 'hash');
    }

    /**
     * @return list<list<mixed>>
     */
    public function rows(string $table): array
    {
        $rows = [];

        foreach ($this->hashes($table) as $hash) {
            $bytes = $this->cipher === null ? $this->chunks[$hash] : $this->cipher->decrypt($this->chunks[$hash]);

            foreach (ChunkCodec::decode($bytes) as $row) {
                $rows[] = $row;
            }
        }

        return $rows;
    }

    private function receiveManifest(Request $request): mixed
    {
        $this->manifest = $request->data();
        $all = collect($this->manifest['tables'])->flatMap(fn (array $table): array => array_column($table['chunks'], 'hash'))->all();

        return Http::response(['data' => ['snapshot' => ['id' => 41], 'missing' => $this->missing ?? $all]]);
    }

    private function receiveChunk(Request $request, string $path): mixed
    {
        $hash = basename($path);
        expect(hash('sha256', $request->body()))->toBe($hash);
        $this->chunks[$hash] = $request->body();

        return Http::response(null, 201);
    }

    private function commit(): mixed
    {
        $this->committed = true;

        return Http::response(['data' => ['id' => 41, 'status' => 'ready', 'version' => 1]]);
    }

    private function fail(Request $request): mixed
    {
        $this->failure = (string) $request['error'];

        return Http::response(['data' => []]);
    }
}

function shopRules(array $overrides = []): array
{
    return [
        ['name' => 'users', 'primary_key' => ['id'], 'columns' => [
            ['name' => 'id', 'type' => 'integer', 'strategy' => 'keep'],
            ['name' => 'email', 'type' => 'varchar', 'strategy' => 'fake', 'options' => ['fake_type' => 'email']],
            ['name' => 'name', 'type' => 'varchar', 'strategy' => 'fake', 'options' => ['fake_type' => 'name']],
            ['name' => 'password', 'type' => 'varchar', 'strategy' => 'fixed', 'options' => ['value' => '$2y$12$test']],
            ['name' => 'notes', 'type' => 'text', 'strategy' => 'exclude', 'classified' => false],
            ...($overrides['users'] ?? []),
        ]],
        ['name' => 'orders', 'primary_key' => ['id'], 'columns' => [
            ['name' => 'id', 'type' => 'integer', 'strategy' => 'keep'],
            ['name' => 'user_id', 'type' => 'integer', 'strategy' => 'keep'],
            ['name' => 'total', 'type' => 'numeric', 'strategy' => 'keep'],
        ]],
        ['name' => 'sessions', 'primary_key' => ['id'], 'columns' => [
            ['name' => 'id', 'type' => 'varchar', 'strategy' => 'exclude'],
            ['name' => 'payload', 'type' => 'text', 'strategy' => 'exclude'],
        ]],
    ];
}

beforeEach(function (): void {
    config()->set('anonito.key', 'base64:'.base64_encode(str_repeat('s', 32)));
    config()->set('anonito.storage_path', sys_get_temp_dir().'/anonito-tests-'.bin2hex(random_bytes(4)));

    Schema::create('users', function (Blueprint $table): void {
        $table->id();
        $table->string('email');
        $table->string('name');
        $table->string('password');
        $table->text('notes')->nullable();
    });
    Schema::create('orders', function (Blueprint $table): void {
        $table->id();
        $table->unsignedBigInteger('user_id');
        $table->decimal('total', 10, 2);
    });
    Schema::create('sessions', function (Blueprint $table): void {
        $table->string('id')->primary();
        $table->text('payload');
    });

    foreach (range(1, 60) as $i) {
        DB::table('users')->insert([
            'email' => "client{$i}@vraie-entreprise.ca",
            'name' => "Client Réel {$i}",
            'password' => '$2y$12$realhash'.$i,
            'notes' => "Note confidentielle {$i}",
        ]);
        DB::table('orders')->insert(['user_id' => $i, 'total' => $i * 10]);
    }

    DB::table('sessions')->insert(['id' => 'abc', 'payload' => 'secret-session']);
});

it('anonymizes on site, sends the manifest, then the chunks, and commits the version', function (): void {
    $anonito = new FakeAnonito(shopRules());
    $anonito->install();

    $this->artisan('anonito:sync')->assertSuccessful();

    expect($anonito->committed)->toBeTrue()
        ->and($anonito->failure)->toBeNull()
        ->and($anonito->manifest['format'])->toBe(1)
        ->and($anonito->manifest['rules_version'])->toBe(3)
        ->and($anonito->manifest['key_id'])->toMatch('/^[a-f0-9]{16}$/')
        ->and(array_column($anonito->manifest['tables'], 'name'))->toBe(['users', 'orders'])
        ->and($anonito->manifest['tables'][0]['columns'])->toBe(['id', 'email', 'name', 'password'])
        ->and($anonito->manifest['tables'][0]['rows'])->toBe(60);

    $users = $anonito->rows('users');
    $everything = implode('', array_map(fn (string $bytes): string => (string) gzuncompress($bytes), $anonito->chunks));

    expect($users)->toHaveCount(60)
        ->and($users[0][0])->toBe(1)
        ->and($users[0][1])->toEndWith('@example.com')
        ->and($users[0][3])->toBe('$2y$12$test')
        ->and($everything)->not->toContain('vraie-entreprise')
        ->not->toContain('Client Réel')
        ->not->toContain('realhash')
        ->not->toContain('Note confidentielle')
        ->not->toContain('secret-session')
        ->and(array_slice($anonito->rows('orders')[4], 0, 2))->toBe([5, 5])
        ->and((float) $anonito->rows('orders')[4][2])->toBe(50.0);
});

it('sends only the chunks anonito asks for', function (): void {
    config()->set('anonito.chunking', ['min_bytes' => 300, 'max_bytes' => 2000, 'boundary_mask' => 3, 'batch_size' => 7]);
    $anonito = new FakeAnonito(shopRules());
    $anonito->missing = [];
    $anonito->install();

    $this->artisan('anonito:sync')->assertSuccessful();

    expect(count($anonito->hashes('users')))->toBeGreaterThan(2)
        ->and($anonito->chunks)->toBe([])
        ->and($anonito->committed)->toBeTrue();
});

it('cuts chunks on content so that an insertion only changes its neighbourhood', function (): void {
    config()->set('anonito.chunking', ['min_bytes' => 300, 'max_bytes' => 4000, 'boundary_mask' => 3, 'batch_size' => 7]);
    $anonito = new FakeAnonito(shopRules());
    $anonito->install();

    $this->artisan('anonito:sync')->assertSuccessful();
    $before = $anonito->hashes('users');

    $this->artisan('anonito:sync')->assertSuccessful();
    expect($anonito->hashes('users'))->toBe($before);

    DB::table('users')->where('id', 30)->delete();
    $this->artisan('anonito:sync')->assertSuccessful();
    $after = $anonito->hashes('users');

    expect(count($before))->toBeGreaterThan(4)
        ->and(count(array_intersect($before, $after)))->toBeGreaterThanOrEqual(count($before) - 2);
});

it('fails the sync with a message that carries no data', function (): void {
    $anonito = new FakeAnonito(shopRules(['users' => [
        ['name' => 'notes', 'type' => 'text', 'strategy' => 'fake', 'options' => ['fake_type' => 'iban']],
    ]]));
    $anonito->install();

    $this->artisan('anonito:sync')->assertFailed();

    expect($anonito->committed)->toBeFalse()
        ->and($anonito->failure)->toContain('voir le journal du serveur source')
        ->and($anonito->failure)->not->toContain('Note confidentielle');
});

/**
 * @return array{environment_id: int, name: string, public_key: string}
 */
function recipient(int $id, KeyPair $keyPair): array
{
    return ['environment_id' => $id, 'name' => 'Poste '.$id, 'public_key' => PublicKeyFormat::encode($keyPair->publicKey)];
}

it('encrypts the chunks end to end and wraps the key for each test environment', function (): void {
    $kem = new PhpXWing;
    $laptop = $kem->generateKeyPair();
    $staging = $kem->generateKeyPair();
    $anonito = new FakeAnonito(shopRules());
    $anonito->encryption = 'end_to_end';
    $anonito->recipients = [recipient(12, $laptop), recipient(14, $staging)];
    $anonito->install();

    $this->artisan('anonito:sync')->assertSuccessful();

    $wrappedKeys = collect($anonito->manifest['wrapped_keys'])->keyBy('environment_id');
    $wrapper = new KeyWrapper($kem);
    $contentKey = $wrapper->unwrap($wrappedKeys[12]['key'], $laptop->secretKey);
    $anonito->cipher = new ChunkCipher($contentKey);
    $raw = implode('', $anonito->chunks);

    expect($anonito->committed)->toBeTrue()
        ->and($wrappedKeys->keys()->all())->toBe([12, 14])
        ->and($wrapper->unwrap($wrappedKeys[14]['key'], $staging->secretKey))->toBe($contentKey)
        ->and(collect($anonito->chunks)->every(fn (string $bytes): bool => ChunkCipher::isEncrypted($bytes)))->toBeTrue()
        ->and(@gzuncompress($raw))->toBeFalse()
        ->and($raw)->not->toContain('example.com')
        ->and($anonito->rows('users'))->toHaveCount(60)
        ->and($anonito->rows('users')[0][1])->toEndWith('@example.com');
});

it('keeps the chunk hashes from one end-to-end version to the next', function (): void {
    $kem = new PhpXWing;
    $anonito = new FakeAnonito(shopRules());
    $anonito->encryption = 'end_to_end';
    $anonito->recipients = [recipient(12, $kem->generateKeyPair())];
    $anonito->install();

    $this->artisan('anonito:sync')->assertSuccessful();
    $before = $anonito->hashes('users');

    $anonito->recipients[] = recipient(14, $kem->generateKeyPair());
    $this->artisan('anonito:sync')->assertSuccessful();

    expect($anonito->hashes('users'))->toBe($before)
        ->and($anonito->manifest['wrapped_keys'])->toHaveCount(2);
});

it('changes the chunk key when a test environment loses access', function (): void {
    $kem = new PhpXWing;
    $laptop = $kem->generateKeyPair();
    $anonito = new FakeAnonito(shopRules());
    $anonito->encryption = 'end_to_end';
    $anonito->recipients = [recipient(12, $laptop), recipient(14, $kem->generateKeyPair())];
    $anonito->install();

    $this->artisan('anonito:sync')->assertSuccessful();
    $before = $anonito->hashes('users');
    $revokedKey = (new KeyWrapper($kem))->unwrap(collect($anonito->manifest['wrapped_keys'])->firstWhere('environment_id', 12)['key'], $laptop->secretKey);

    $anonito->recipients = [$anonito->recipients[1]];
    $this->artisan('anonito:sync')
        ->expectsOutputToContain('Nouvelle clé de chiffrement')
        ->assertSuccessful();

    $hash = $anonito->hashes('users')[0];

    expect(array_intersect($anonito->hashes('users'), $before))->toBe([])
        ->and(fn () => (new ChunkCipher($revokedKey))->decrypt($anonito->chunks[$hash]))->toThrow(EncryptionException::class);
});

it('fails an end-to-end sync when no test environment has declared its key', function (): void {
    $anonito = new FakeAnonito(shopRules());
    $anonito->encryption = 'end_to_end';
    $anonito->install();

    $this->artisan('anonito:sync')->assertFailed();

    expect($anonito->failure)->toContain('clé publique')
        ->and($anonito->manifest)->toBeNull();
});

it('sends no wrapped keys for an application encrypted at rest', function (): void {
    $anonito = new FakeAnonito(shopRules());
    $anonito->install();

    $this->artisan('anonito:sync')->assertSuccessful();

    expect($anonito->manifest)->not->toHaveKey('wrapped_keys')
        ->and(collect($anonito->chunks)->contains(fn (string $bytes): bool => ChunkCipher::isEncrypted($bytes)))->toBeFalse();
});

it('does nothing when no sync is pending', function (): void {
    $anonito = new FakeAnonito(shopRules());
    $anonito->pendingSync = null;
    $anonito->install();

    $this->artisan('anonito:sync')
        ->expectsOutputToContain('Aucune synchronisation')
        ->assertSuccessful();
});

it('refuses to run without a pseudonymization key', function (): void {
    config()->set('anonito.key', null);

    $this->artisan('anonito:sync')->assertFailed();

    Http::assertNothingSent();
});

it('schedules the sync every five minutes on a paired source only', function (): void {
    $events = collect(app(Schedule::class)->events())
        ->filter(fn ($event): bool => str_contains((string) $event->command, 'anonito:sync'));

    expect($events)->toHaveCount(1)
        ->and($events->first()->expression)->toBe('*/5 * * * *');
});
