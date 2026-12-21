# authz-kit project guidelines

Pure authorization primitives: ordered role ladders, a typed per-scope action policy, scope-role inheritance, an env-allowlist admin resolver, account-admin mutation decisions and the canonical `memberships` DDL. Its sibling `auth-kit` answers who the user is.

## Commands and gates

Run everything through `lane run --repo authz-kit --lane default -- <cmd>` (`~/proj/CLAUDE.md`, *Tests and lanes*); the pre-push hook below runs bare, as the fast kit packages do.

| Command | What it does |
|---|---|
| `npm ci` | install from the lockfile |
| `npm run hooks` | once per clone: `git config core.hooksPath .githooks` |
| `npm run typecheck` | `tsc --noEmit -p tsconfig.typecheck.json` |
| `npm test` | `vitest run` (one file: `npx vitest run src/__tests__/<name>.test.ts`) |
| `npm run compile` | `tsc` into the committed `dist/` |
| `npm run verify:dist-fresh` | fails when `dist/` is stale against `src/` |
| `npm run verify:pack` | packs the tarball, installs it in a throwaway project, checks CJS and ESM named exports |
| `npm run verify` | the typecheck, test, compile, `verify:dist-fresh` and `verify:pack` rows above in one chain, then `npm audit --omit=dev --audit-level=high`; the gate before calling work done |

`.githooks/pre-push` runs `npm install --prefer-offline` (fails if the lockfile changes), `deploy-kit verify-pins`, then `npm run verify`. `git push --no-verify` is the only bypass; use it for a WIP or docs-only branch, never to get past a red check.

Release: a change touching `src/` ships a fragment (`npm run release:note -- --kind <kind> --slug <slug> --summary "..."`; `npm run release:hygiene -- --base origin/main` checks it); `npm run release:cut` bumps the version and `CHANGELOG.md`. Steps in `RELEASING.md`.

## Architecture rules

- No store seam, no cache, no I/O, no `process.env` reads: consumers re-read role rows on every request, and a store seam here would undercut that guarantee.
- Fail closed at every branch: an unknown role normalizes to the lowest, an unknown action or missing scoped role denies, `authorize` and `evaluateAccountAdminMutation` never throw on bad runtime input.
- Programmer errors (empty ladder, duplicate role, bad alias, `min` not on its ladder) throw at definition time, not at decision time.
- `authorize` reads `policy.actions` by own property only, so validation and lookup agree.
- A role is only ever compared against its own scope's ladder; cross-scope isolation is structural.
- `min` is checked against `ladder.roles`, never `isKnown`, because an alias would rank 0 and fail open.
- `templates/membership.prisma` is a copy-once template shipped in the package, not a dependency; apps own their migrations.

## Conventions

- TypeScript, `src/` compiled to `dist/` with `tsc`; `dist/` is committed and `verify:dist-fresh` enforces it, so run `npm run compile` after any `src/` edit.
- Tests live in `src/__tests__/*.test.ts` (vitest).
- Every export is a compatibility commitment: add it to `src/index.ts`, and to the README `## API` in the same change.

## Pointers

- Public API, defaults and errors: `README.md` `## API` (source: `src/index.ts`).
- `CONTRIBUTING.md`, `RELEASING.md`, `.changes/README.md`: contribution and release mechanics.
- Fleet boundaries and catalog entry: `packages-meta`; code standards: `agent_brain/knowledge/shared-package-standards.md`.
- Personal workflow standards load from `~/proj/CLAUDE.md`; this file does not restate them.
