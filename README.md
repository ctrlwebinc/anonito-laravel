# anonito pour Laravel

Package Laravel du service [anonito](https://anoni.to) : il anonymise la base de
production **sur place**, envoie à anonito un instantané déjà anonymisé, et restaure cette
copie sur les postes de développement et les environnements de test.

- **Aucune donnée réelle ne quitte votre serveur** : l'anonymisation se fait avant l'envoi.
- **Aucun port entrant** : le package ne fait que des appels sortants vers anonito.
- **Refus par défaut** : une colonne que personne n'a classée n'est jamais envoyée.

> En développement : jalon M2. Les commandes ci-dessous arrivent au fil des versions.

## Prérequis

- PHP 8.3 ou plus, extensions `sodium`, `zlib` et `json`
- Laravel 11, 12 ou 13
- MySQL ou MariaDB

## Installation

```bash
composer require ctrlwebinc/anonito
php artisan anonito:pair
```

`anonito:pair` affiche un code à usage unique. Dans anonito, ouvrez l'application, onglet
« Environnements », « Apparier un package », et saisissez le code. Le jeton est ensuite
enregistré dans `.env` (`ANONITO_TOKEN`).

Sur le serveur **source** (production), l'appariement génère aussi `ANONITO_KEY`, la clé
de pseudonymisation. **Sauvegardez-la avec vos autres secrets** : elle ne quitte jamais ce
serveur, et anonito ne peut pas la retrouver.

## Commandes

| Commande | Rôle |
|---|---|
| `anonito:pair` | Apparie ce serveur ou ce poste à une application anonito |
| `anonito:status` | Vérifie la connexion et décrit l'environnement apparié |
| `anonito:schema` | (Source) Déclare la structure de la base : noms et types, jamais de données. `--dry-run` pour l'afficher sans l'envoyer |

Les tables listées dans `anonito.schema.ignore` (motifs `*` permis) ne sont jamais
déclarées ni extraites. Les colonnes générées sont ignorées : la base les recalcule.

## Configuration

| Variable | Défaut | Rôle |
|---|---|---|
| `ANONITO_URL` | `https://anoni.to` | Adresse du service |
| `ANONITO_TOKEN` | | Jeton de l'environnement (écrit par `anonito:pair`) |
| `ANONITO_KEY` | | Clé de pseudonymisation (source seulement) |
| `ANONITO_CONNECTION` | connexion par défaut | Base à anonymiser ou à restaurer |
| `ANONITO_STORAGE_PATH` | `storage/anonito` | Cache des blocs et état local |

Pour publier le fichier de configuration :

```bash
php artisan vendor:publish --tag=anonito-config
```

## Développement du package

```bash
composer install
composer check   # Pint, Larastan (niveau 6), Pest
```
