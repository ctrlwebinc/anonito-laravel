# anonito pour Laravel

Package Laravel du service [anonito](https://anoni.to) : il anonymise la base de
production **sur place**, envoie à anonito un instantané déjà anonymisé, et restaure cette
copie sur les postes de développement et les environnements de test.

- **Aucune donnée réelle ne quitte votre serveur** : l'anonymisation se fait avant l'envoi.
- **Aucun port entrant** : le package ne fait que des appels sortants vers anonito.
- **Refus par défaut** : une colonne que personne n'a classée n'est jamais envoyée.

> En développement : jalon M2. Les commandes ci-dessous arrivent au fil des versions.

## Prérequis

- PHP 8.3 ou plus, extensions `sodium`, `openssl`, `zlib` et `json` (PHP 8.6 avec
  libsodium 1.0.22 ou plus, ou l'extension `pqcrypto`, accélèrent le chiffrement de bout en
  bout, sans être requis)
- Laravel 13
- MySQL, MariaDB ou PostgreSQL (testés : MySQL 8.4, MariaDB 11.8, PostgreSQL 17)

Sous PostgreSQL, `anonito:pull` remplace les tables dans une seule transaction : il rend les
clés étrangères reportables le temps du remplissage, puis les vérifie et les remet en état.
L'utilisateur de la base locale doit donc être propriétaire des tables, comme celui qui a
lancé les migrations. Si la version restaurée laisse des lignes orphelines (restauration
partielle avec `--tables`, par exemple), rien n'est modifié.

## Installation

```bash
composer require ctrlwebinc/anonito
php artisan anonito:pair
```

`anonito:pair` affiche un code à usage unique. Dans anonito, ouvrez l'application, onglet
« Environnements », et saisissez le code :

- **serveur** (source ou test) : « Apparier un package », réservé aux propriétaires du compte ;
- **poste de développement** : « Apparier mon poste », ouvert à tout membre. Celui d'un
  simple membre attend l'approbation d'un propriétaire (jusqu'à 24 h, prévenu par
  courriel) : laissez la commande ouverte. Le jeton d'un poste expire après 90 jours ; la
  commande affiche la date, et le renouvellement se fait dans anonito.

Le jeton est ensuite enregistré dans `.env` (`ANONITO_TOKEN`).

Sur le serveur **source** (production), l'appariement génère aussi `ANONITO_KEY`, la clé
de pseudonymisation. **Sauvegardez-la avec vos autres secrets** : elle ne quitte jamais ce
serveur, et anonito ne peut pas la retrouver.

## Commandes

| Commande | Rôle |
|---|---|
| `anonito:pair` | Apparie ce serveur ou ce poste à une application anonito |
| `anonito:status` | Vérifie la connexion et décrit l'environnement apparié |
| `anonito:schema` | (Source) Déclare la structure de la base : noms et types, jamais de données. `--dry-run` pour l'afficher sans l'envoyer |
| `anonito:sync` | (Source) Exécute la synchronisation en attente : anonymisation sur place, envoi des seuls blocs nouveaux. `--request` en demande une d'abord |
| `anonito:pull` | (Test, poste) Restaure la dernière version anonymisée dans la base locale. `--snapshot=`, `--tables=`, `--login=`, `--purge` |
| `anonito:key` | (Test, poste) Déclare la clé de chiffrement de bout en bout de ce poste, en la générant si besoin. `--rotate` pour en changer, `--sync` pour demander ensuite une synchronisation |

Les tables listées dans `anonito.schema.ignore` (motifs `*` permis) ne sont jamais
déclarées ni extraites. Les colonnes générées sont ignorées : la base les recalcule.

### Synchronisation (source)

Sur une source appariée, le package planifie `anonito:sync` toutes les cinq minutes : il
suffit que le planificateur de Laravel tourne (`* * * * * php artisan schedule:run`).
Sans synchronisation demandée par anonito, c'est un seul appel léger. Les données sont
lues table par table dans l'ordre de la clé primaire, anonymisées en mémoire selon les
règles, puis rangées en blocs compressés ; seuls les blocs qu'anonito n'a pas déjà sont
envoyés. Une colonne non classée n'est jamais extraite. En cas d'erreur, anonito ne reçoit
qu'un message générique : le détail reste dans le journal de ce serveur.

### Récupération (test, poste de développement)

```bash
php artisan migrate                                   # le schéma local doit être à jour
php artisan anonito:pull                              # dernière version
php artisan anonito:pull --login=moi@exemple.test     # + connexion locale sur le premier compte
php artisan anonito:pull --purge                      # efface la copie et le cache
```

`anonito:pull` refuse de tourner sur une source (`ANONITO_KEY` définie, jeton source) et
quand `APP_ENV=production`. Il vide puis remplit les tables de la version ; les autres
tables locales ne sont pas touchées. Seuls les blocs absents du cache local sont
téléchargés, et l'empreinte SHA-256 de chacun est vérifiée. `--login` réécrit le courriel
et le mot de passe d'un compte (`--user-id`, sinon le premier) **dans la base locale
seulement** : rien de cela ne remonte vers anonito.

### Chiffrement de bout en bout

Quand l'application est réglée « de bout en bout » dans anonito, anonito ne peut pas lire
les versions :

- chaque environnement de test (poste ou serveur) a une paire de clés **X-Wing** (hybride
  post-quantique ML-KEM-768 + X25519). `anonito:pair` la génère, déclare la clé publique
  et garde la clé secrète dans `.env` (`ANONITO_SECRET_KEY`), qui ne quitte jamais le poste.
  Un poste apparié avant le bout en bout lance `php artisan anonito:key --sync` ;
- la source chiffre chaque bloc en AES-256-GCM avec une clé dérivée d'`ANONITO_KEY`, puis
  enveloppe cette clé pour chaque environnement de test qui a déclaré la sienne. Le
  chiffrement est déterministe : un bloc inchangé n'est pas renvoyé. Quand un
  environnement perd l'accès, la clé change et la synchronisation suivante renvoie tout ;
- `anonito:pull` désenveloppe la clé avec `ANONITO_SECRET_KEY` et déchiffre les blocs. Le
  cache local les garde chiffrés. Une version envoyée avant la déclaration de la clé du
  poste reste illisible pour lui : la commande indique quoi faire.

X-Wing passe par sodium quand PHP le fournit (PHP 8.6 compilé avec libsodium 1.0.22 ou
plus), sinon par l'extension Rust [`pqcrypto`](https://github.com/paragonie/ext-pqcrypto)
si elle est chargée, sinon par du PHP pur (`paragonie/pqcrypto_compat`). Les trois sont
vérifiées sur les vecteurs de test officiels et interopèrent ; `ANONITO_KEM` force un choix.

## Configuration

| Variable | Défaut | Rôle |
|---|---|---|
| `ANONITO_URL` | `https://anoni.to` | Adresse du service |
| `ANONITO_TOKEN` | | Jeton de l'environnement (écrit par `anonito:pair`) |
| `ANONITO_KEY` | | Clé de pseudonymisation (source seulement) |
| `ANONITO_SECRET_KEY` | | Clé secrète X-Wing de ce poste (test seulement, écrite par `anonito:pair` ou `anonito:key`) |
| `ANONITO_KEM` | `auto` | Implémentation X-Wing : `auto`, `sodium`, `extension` ou `php` |
| `ANONITO_CONNECTION` | connexion par défaut | Base à anonymiser ou à restaurer |
| `ANONITO_STORAGE_PATH` | `storage/anonito` | Cache des blocs et état local |
| `ANONITO_SCHEDULE` | `true` | Planifier `anonito:sync` sur une source |
| `ANONITO_LOCAL_LOGIN` | | Courriel de connexion locale appliqué par `anonito:pull` |
| `ANONITO_LOCAL_PASSWORD` | `password` | Mot de passe de connexion locale |

Pour publier le fichier de configuration :

```bash
php artisan vendor:publish --tag=anonito-config
```

## Développement du package

```bash
composer install
composer check   # Pint, Larastan (niveau 6), Pest
```

Les tests tournent sur SQLite en mémoire. Pour les faire tourner sur MySQL, MariaDB ou
PostgreSQL (la CI le fait sur MySQL 8.4, MariaDB 11.8 et PostgreSQL 17), pointez-les vers une
base **dédiée aux tests** : ses tables sont effacées avant chaque test. Pour PostgreSQL :
`DB_CONNECTION=pgsql` et `DB_PORT=5432`.

```bash
DB_CONNECTION=mysql DB_HOST=127.0.0.1 DB_DATABASE=anonito_package_test \
DB_USERNAME=anonito_test DB_PASSWORD=anonito_test composer test
```

## Licence

Logiciel libre sous licence MIT, © 2026 Contrôle Web Inc. (ctrlweb). Voir [LICENSE](LICENSE).
Le package est le client du service anonito : son utilisation demande un compte sur
[anoni.to](https://anoni.to).
