<?php

declare(strict_types=1);

use Ctrlweb\Anonito\Anonymization\Anonymizer;
use Ctrlweb\Anonito\Anonymization\ColumnRule;
use Ctrlweb\Anonito\Anonymization\Pseudonymizer;
use Ctrlweb\Anonito\Anonymization\RuleSet;
use Ctrlweb\Anonito\Anonymization\UnknownFakeTypeException;

beforeEach(function (): void {
    $this->key = 'base64:'.base64_encode(str_repeat('k', 32));
    $this->anonymizer = new Anonymizer(new Pseudonymizer($this->key));
});

function rule(string $strategy, array $options = [], string $type = 'varchar(255)', bool $nullable = true): ColumnRule
{
    return new ColumnRule('col', $type, $strategy, $options, $nullable);
}

it('keeps values and NULLs as they are', function (): void {
    expect($this->anonymizer->apply(rule('keep'), 'Montréal'))->toBe('Montréal')
        ->and($this->anonymizer->apply(rule('fake', ['fake_type' => 'email']), null))->toBeNull()
        ->and($this->anonymizer->apply(rule('hash'), null))->toBeNull();
});

it('fakes deterministically, with the same fake for the same value in every table', function (): void {
    $email = rule('fake', ['fake_type' => 'email']);
    $first = $this->anonymizer->apply($email, 'marie.tremblay@gmail.com');

    expect($first)->toMatch('/^[a-z.]+\.[a-f0-9]{12}@example\.com$/')
        ->and($first)->not->toContain('marie.tremblay')
        ->and($this->anonymizer->apply($email, 'marie.tremblay@gmail.com'))->toBe($first)
        ->and($this->anonymizer->apply(new ColumnRule('billing_email', 'varchar(191)', 'fake', ['fake_type' => 'email']), 'marie.tremblay@gmail.com'))->toBe($first)
        ->and($this->anonymizer->apply($email, 'jean@gmail.com'))->not->toBe($first);
});

it('depends on the pseudonymization key', function (): void {
    $other = new Anonymizer(new Pseudonymizer('base64:'.base64_encode(str_repeat('z', 32))));
    $email = rule('fake', ['fake_type' => 'email']);

    expect($other->apply($email, 'marie@gmail.com'))->not->toBe($this->anonymizer->apply($email, 'marie@gmail.com'));
});

it('produces every fake type', function (string $type, string $pattern): void {
    expect((string) $this->anonymizer->apply(rule('fake', ['fake_type' => $type]), 'Valeur réelle 2024-03-15'))->toMatch($pattern);
})->with([
    ['name', '/^\S+ \S+$/u'],
    ['first_name', '/^\S+$/u'],
    ['last_name', '/^\S+$/u'],
    ['username', '/^[a-z]+_[a-f0-9]{12}$/'],
    ['phone', '/^\+1 555-01\d{2}-\d{4}$/'],
    ['street_address', '/^\d+, .+$/u'],
    ['city', '/^\S+/u'],
    ['postal_code', '/^[GHJ]\d[A-Z] \d[A-Z]\d$/'],
    ['company', '/^\S+ \S+$/u'],
    ['url', '/^https:\/\/example\.com\/[a-f0-9]{12}$/'],
    ['ip_address', '/^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$/'],
    ['text', '/^[A-Z][a-z ]+$/'],
]);

it('shifts dates by at most six months and keeps their format', function (): void {
    $date = (string) $this->anonymizer->apply(rule('fake', ['fake_type' => 'date'], 'date'), '1985-06-20');
    $datetime = (string) $this->anonymizer->apply(rule('fake', ['fake_type' => 'date'], 'datetime'), '1985-06-20 14:30:00');

    expect($date)->toMatch('/^\d{4}-\d{2}-\d{2}$/')
        ->and(abs((new DateTime($date))->diff(new DateTime('1985-06-20'))->days))->toBeLessThanOrEqual(183)
        ->and($datetime)->toMatch('/^\d{4}-\d{2}-\d{2} 14:30:00$/');
});

it('refuses a fake type it does not know', function (): void {
    $this->anonymizer->apply(rule('fake', ['fake_type' => 'iban']), 'CA00');
})->throws(UnknownFakeTypeException::class);

it('hashes with the requested length, fits the column and handles integer columns', function (): void {
    expect($this->anonymizer->apply(rule('hash', ['length' => 16]), 'secret'))->toMatch('/^[a-f0-9]{16}$/')
        ->and($this->anonymizer->apply(rule('hash', [], 'varchar(10)'), 'secret'))->toHaveLength(10)
        ->and($this->anonymizer->apply(rule('hash', [], 'bigint unsigned'), '42'))->toBeInt()
        ->and($this->anonymizer->apply(rule('hash', [], 'tinyint'), '42'))->toBeLessThanOrEqual(127);
});

it('masks the middle of a value, or all of it when nothing would be hidden', function (): void {
    $mask = rule('mask', ['keep_start' => 2, 'keep_end' => 3, 'mask_char' => '•']);

    expect($this->anonymizer->apply($mask, '4510123456789012'))->toBe('45•••••••••••012')
        ->and($this->anonymizer->apply($mask, 'abcd'))->toBe('••••')
        ->and($this->anonymizer->apply(rule('mask', ['keep_start' => 1]), 'Éric'))->toBe('É***');
});

it('nulls a value, or gives a neutral value when the column is NOT NULL', function (): void {
    expect($this->anonymizer->apply(rule('null'), 'x'))->toBeNull()
        ->and($this->anonymizer->apply(rule('null', [], 'varchar(255)', false), 'x'))->toBe('')
        ->and($this->anonymizer->apply(rule('null', [], 'int', false), 7))->toBe(0)
        ->and($this->anonymizer->apply(rule('null', [], 'datetime', false), '2024-01-01 00:00:00'))->toBe('1970-01-01 00:00:00');
});

it('replaces every value with the fixed one, even NULL', function (): void {
    $fixed = rule('fixed', ['value' => '$2y$12$fixedtesthash']);

    expect($this->anonymizer->apply($fixed, '$2y$12$realhash'))->toBe('$2y$12$fixedtesthash')
        ->and($this->anonymizer->apply($fixed, null))->toBe('$2y$12$fixedtesthash');
});

it('treats an unknown strategy as exclude and only extracts classified columns', function (): void {
    $rules = RuleSet::fromArray(['version' => 4, 'tables' => [
        ['name' => 'users', 'primary_key' => ['id'], 'columns' => [
            ['name' => 'id', 'type' => 'bigint', 'strategy' => 'keep'],
            ['name' => 'email', 'type' => 'varchar(255)', 'strategy' => 'fake', 'options' => ['fake_type' => 'email']],
            ['name' => 'notes', 'type' => 'text', 'strategy' => 'exclude', 'classified' => false],
            ['name' => 'token', 'type' => 'text', 'strategy' => 'encrypt-later'],
        ]],
        ['name' => 'sessions', 'columns' => [['name' => 'payload', 'type' => 'text', 'strategy' => 'exclude']]],
    ]]);

    $users = $rules->tables['users'];

    expect($rules->version)->toBe(4)
        ->and(array_map(fn (ColumnRule $c): string => $c->name, $users->extractedColumns()))->toBe(['id', 'email'])
        ->and(array_map(fn ($t): string => $t->name, $rules->extractedTables()))->toBe(['users'])
        ->and($this->anonymizer->row($users->extractedColumns(), ['id' => 5, 'email' => 'a@b.c', 'notes' => 'secret', 'token' => 't']))
        ->toHaveCount(2)
        ->and($this->anonymizer->row($users->extractedColumns(), ['id' => 5, 'email' => 'a@b.c'])[0])->toBe(5);
});

it('refuses a key shorter than 256 bits and hides it from dumps', function (): void {
    expect(fn () => new Pseudonymizer('base64:'.base64_encode('short')))->toThrow(InvalidArgumentException::class)
        ->and(print_r(new Pseudonymizer($this->key), true))->not->toContain('kkkk')
        ->and((new Pseudonymizer($this->key))->keyId())->toMatch('/^[a-f0-9]{16}$/');
});
