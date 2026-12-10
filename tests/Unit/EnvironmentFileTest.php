<?php

declare(strict_types=1);

use Ctrlweb\Anonito\Support\EnvironmentFile;

beforeEach(function (): void {
    $this->path = tempnam(sys_get_temp_dir(), 'anonito-env');
    file_put_contents($this->path, "APP_NAME=Boutique\nANONITO_TOKEN=old\nDB_HOST=mysql\n");
    $this->env = new EnvironmentFile($this->path);
});

afterEach(function (): void {
    @unlink($this->path);
});

it('replaces an existing variable in place', function (): void {
    $this->env->set('ANONITO_TOKEN', 'new');

    expect(file_get_contents($this->path))->toBe("APP_NAME=Boutique\nANONITO_TOKEN=new\nDB_HOST=mysql\n");
});

it('appends a missing variable and quotes values that need it', function (): void {
    $this->env->set('ANONITO_URL', 'https://anoni.to');
    $this->env->set('ANONITO_NOTE', 'a $b "c"');

    expect(file_get_contents($this->path))
        ->toContain("ANONITO_URL=https://anoni.to\n")
        ->toContain('ANONITO_NOTE="a \$b \"c\""')
        ->and($this->env->has('ANONITO_URL'))->toBeTrue()
        ->and($this->env->has('ANONITO_KEY'))->toBeFalse();
});

it('refuses invalid variable names', function (): void {
    $this->env->set("BAD\nNAME", 'x');
})->throws(RuntimeException::class);
