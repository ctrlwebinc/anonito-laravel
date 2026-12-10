# CLAUDE.md — package Laravel d'anonito (`ctrlwebinc/anonito`)

> Brief de l'agent pour ce dépôt. Les conventions d'agence de `~/Work/CLAUDE.md` et du
> service (`~/Work/anonito/CLAUDE.md`) s'appliquent.

## Sources de vérité

- **`~/Work/anonito/PLANNING.md`** : vision, décisions d'architecture (format des
  instantanés, blocs, cryptographie, postes de développement) et jalons (M2 = ce package).
- **`~/Work/anonito/TASKS.md`** : items en cours et changelog.
- **`~/Work/anonito/docs/api.md`** : contrat de l'API v1 que ce package consomme. Tout
  écart se règle côté service d'abord.

## Règles propres au package

- **PHP 8.3+**, Laravel 11 à 13 : pas de syntaxe propre à 8.4 ou 8.5 dans `src/`.
- **Aucune donnée réelle** ne sort du serveur source : tout est anonymisé avant l'envoi,
  y compris les messages d'erreur remontés à anonito.
- **Refus par défaut** : une colonne non classée n'est jamais extraite.
- `ANONITO_KEY` ne quitte jamais le serveur source (ni anonito, ni les postes de test).
- Dépendances : les ajouter seulement avec l'accord de Daniel (la bibliothèque ML-KEM est
  approuvée).

## Commandes

Dans le conteneur `workspace` de Laradock :

```
docker exec -u laradock -w /var/www/anonito-laravel work-workspace-1 composer check
```

`composer check` (Pint, Larastan niveau 6, Pest) doit passer avant tout commit.

## Git

- Branches `feat/…`, `fix/…`, `chore/…`, fusionnées en avance rapide dans `develop`.
- Jamais de push par l'agent : il propose la commande à Daniel.
- Aucune mention de Claude ou d'Anthropic dans l'historique.
