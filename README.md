# anonito for Laravel

Laravel package for the [anonito](https://anoni.to) service: it anonymizes your production
database **in place**, sends anonito a snapshot that is already anonymized, and restores that
copy on development workstations and test environments.

- **No real data leaves your server**: anonymization happens before anything is sent.
- **No inbound port**: the package only makes outbound calls to anonito.
- **Deny by default**: a column nobody has classified is never sent.

> In development (milestone M2). The commands below land release by release.

## Requirements

- PHP 8.3 or later, with the `sodium`, `openssl`, `zlib` and `json` extensions (PHP 8.6 with
  libsodium 1.0.22 or later, or the `pqcrypto` extension, speeds up end-to-end encryption but
  is not required)
- Laravel 13
- MySQL, MariaDB or PostgreSQL (tested: MySQL 8.4, MariaDB 11.8, PostgreSQL 17)

On PostgreSQL, `anonito:pull` replaces the tables in a single transaction: it makes foreign
keys deferrable while the tables are filled, then checks them and restores them as they were.
The local database user must therefore own the tables, like the user that ran the
migrations. If the restored snapshot would leave orphaned rows (a partial restore with
`--tables`, for example), nothing is changed.

## Installation

```bash
composer require ctrlwebinc/anonito
php artisan anonito:pair
```

`anonito:pair` displays a one-time code. In anonito, open the application, go to the
"Environments" tab and enter the code:

- **server** (source or test): "Pair a package", restricted to account owners;
- **development workstation**: "Pair my workstation", open to every member. A plain member's
  workstation waits for an owner's approval (up to 24 hours, notified by email): leave the
  command running. A workstation token expires after 90 days; the command shows the date, and
  renewal happens in anonito.

The token is then saved to `.env` (`ANONITO_TOKEN`).

On the **source** server (production), pairing also generates `ANONITO_KEY`, the
pseudonymization key. **Back it up with your other secrets**: it never leaves this server, and
anonito cannot recover it.

## Commands

| Command | Purpose |
|---|---|
| `anonito:pair` | Pair this server or workstation with an anonito application |
| `anonito:status` | Check the connection and describe the paired environment |
| `anonito:schema` | (Source) Declare the database structure: names and types, never data. `--dry-run` prints it without sending it |
| `anonito:sync` | (Source) Run the pending sync: in-place anonymization, upload of new chunks only. `--request` requests one first |
| `anonito:pull` | (Test, workstation) Restore the latest anonymized snapshot into the local database. `--snapshot=`, `--tables=`, `--login=`, `--purge` |
| `anonito:key` | (Test, workstation) Declare this workstation's end-to-end encryption key, generating it if needed. `--rotate` to replace it, `--sync` to request a sync afterwards |

Tables listed in `anonito.schema.ignore` (`*` wildcards allowed) are never declared or
extracted. Generated columns are skipped: the database computes them again.

### Sync (source)

On a paired source, the package schedules `anonito:sync` every five minutes: all you need is
Laravel's scheduler running (`* * * * * php artisan schedule:run`). When anonito has not
requested a sync, this is a single lightweight call. Data is read table by table in primary
key order, anonymized in memory according to the rules, then packed into compressed chunks;
only the chunks anonito does not already have are uploaded. An unclassified column is never
extracted. When something fails, anonito only receives a generic message: the details stay in
this server's log.

### Pull (test environment, development workstation)

```bash
php artisan migrate                                   # the local schema must be up to date
php artisan anonito:pull                              # latest snapshot
php artisan anonito:pull --login=me@example.test      # + local login on the first account
php artisan anonito:pull --purge                      # delete the copy and the cache
```

`anonito:pull` refuses to run on a source (`ANONITO_KEY` set, source token) and when
`APP_ENV=production`. It empties and then fills the snapshot's tables; other local tables are
left alone. Only chunks missing from the local cache are downloaded, and the SHA-256 hash of
each one is checked. `--login` rewrites the email and password of an account (`--user-id`,
otherwise the first one) **in the local database only**: none of it goes back to anonito.

### End-to-end encryption

When the application is set to "end-to-end" in anonito, anonito cannot read the snapshots:

- each test environment (workstation or server) has an **X-Wing** key pair (post-quantum
  hybrid ML-KEM-768 + X25519). `anonito:pair` generates it, declares the public key and keeps
  the secret key in `.env` (`ANONITO_SECRET_KEY`), which never leaves the workstation. A
  workstation paired before end-to-end encryption runs `php artisan anonito:key --sync`;
- the source encrypts each chunk with AES-256-GCM using a key derived from `ANONITO_KEY`, then
  wraps that key for each test environment that has declared its own. Encryption is
  deterministic: an unchanged chunk is not uploaded again. When an environment loses access,
  the key changes and the next sync uploads everything;
- `anonito:pull` unwraps the key with `ANONITO_SECRET_KEY` and decrypts the chunks. The local
  cache keeps them encrypted. A snapshot uploaded before the workstation declared its key
  stays unreadable to it: the command explains what to do.

X-Wing goes through sodium when PHP provides it (PHP 8.6 built with libsodium 1.0.22 or
later), otherwise through the Rust [`pqcrypto`](https://github.com/paragonie/ext-pqcrypto)
extension if it is loaded, otherwise through pure PHP (`paragonie/pqcrypto_compat`). All three
are checked against the official test vectors and interoperate; `ANONITO_KEM` forces a choice.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `ANONITO_URL` | `https://anoni.to` | Service URL |
| `ANONITO_TOKEN` | | Environment token (written by `anonito:pair`) |
| `ANONITO_KEY` | | Pseudonymization key (source only) |
| `ANONITO_SECRET_KEY` | | This workstation's X-Wing secret key (test only, written by `anonito:pair` or `anonito:key`) |
| `ANONITO_KEM` | `auto` | X-Wing implementation: `auto`, `sodium`, `extension` or `php` |
| `ANONITO_CONNECTION` | default connection | Database to anonymize or restore |
| `ANONITO_STORAGE_PATH` | `storage/anonito` | Chunk cache and local state |
| `ANONITO_SCHEDULE` | `true` | Schedule `anonito:sync` on a source |
| `ANONITO_LOCAL_LOGIN` | | Local login email applied by `anonito:pull` |
| `ANONITO_LOCAL_PASSWORD` | `password` | Local login password |

To publish the configuration file:

```bash
php artisan vendor:publish --tag=anonito-config
```

## Package development

```bash
composer install
composer check   # Pint, Larastan (level 6), Pest
```

Tests run on in-memory SQLite. To run them on MySQL, MariaDB or PostgreSQL (CI does so on
MySQL 8.4, MariaDB 11.8 and PostgreSQL 17), point them at a **test-only** database: its
tables are dropped before each test. For PostgreSQL: `DB_CONNECTION=pgsql` and `DB_PORT=5432`.

```bash
DB_CONNECTION=mysql DB_HOST=127.0.0.1 DB_DATABASE=anonito_package_test \
DB_USERNAME=anonito_test DB_PASSWORD=anonito_test composer test
```

## License

Open-source software licensed under the MIT license, © 2026 Contrôle Web Inc. (ctrlweb). See
[LICENSE](LICENSE). The package is the client of the anonito service: using it requires an
account on [anoni.to](https://anoni.to).
