# CLAUDE.md — anonito Laravel package (`ctrlwebinc/anonito`)

> Agent brief for this repository. The agency conventions in `~/Work/CLAUDE.md` and the
> service's (`~/Work/anonito/CLAUDE.md`) apply. Code, comments, messages and documentation in
> this repository are written in **English** (public package); talk to Daniel in French.

## Sources of truth

- **`~/Work/anonito/PLANNING.md`**: vision, architecture decisions (snapshot format, chunks,
  cryptography, development workstations) and milestones (M2 = this package).
- **`~/Work/anonito/TASKS.md`**: work in progress and changelog.
- **`~/Work/anonito/docs/api.md`**: contract of the v1 API this package consumes. Any
  mismatch is settled on the service side first.

## Package rules

- **PHP 8.3+**, Laravel 13: no syntax specific to PHP 8.4 or 8.5 in `src/`.
- **No real data** leaves the source server: everything is anonymized before it is sent,
  including error messages reported to anonito.
- **Deny by default**: an unclassified column is never extracted.
- `ANONITO_KEY` never leaves the source server (not to anonito, not to test workstations).
- Dependencies: add one only with Daniel's approval (the ML-KEM library is approved).

## Commands

In the Laradock `workspace` container:

```
docker exec -u laradock -w /var/www/anonito-laravel work-workspace-1 composer check
```

`composer check` (Pint, Larastan level 6, Pest) must pass before every commit.

## Git

- `feat/…`, `fix/…`, `chore/…` branches, fast-forward merged into `develop`; releases are
  tagged on `master`.
- The agent never pushes: it suggests the command to Daniel.
- No mention of Claude or Anthropic in the history.
