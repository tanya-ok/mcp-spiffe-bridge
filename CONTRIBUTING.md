# Contributing

## Setup

Requires Node.js 26 and the pnpm version pinned in `package.json`.

```fish
pnpm install --frozen-lockfile
lefthook install   # pre-commit: biome on staged files and a staged gitleaks scan
```

`lefthook` and `gitleaks` are standalone binaries (for example
`brew install lefthook gitleaks`).

## Rules

- English only. Use plain hyphens, not em dashes or en dashes.
- Synthetic identities, certificates and data only. Never commit keys, tokens
  or real trust bundles.
- Biome is the only linter and formatter.
- Commits use `type(scope): Subject`, subject capitalized, no trailing period,
  about 50 to 72 characters. Type is one of feat, fix, docs, ci, chore, refactor,
  test, security (never sec), perf.
- Never bypass hooks.

## Before a pull request

```fish
pnpm exec biome ci .
pnpm typecheck
pnpm test
pnpm build
pnpm run check:package
```

Changes to federation, rotation, readiness or audit delivery should also pass
the real SPIRE bench, `pnpm run bench:spire` (Lima, see
[docs/spire-bench.md](docs/spire-bench.md)). Update the docs when behavior
changes and check them with `zensical build --strict` (see
`requirements-docs.txt`).

## Releasing (maintainer)

1. Set the version in `package.json`, add the version and its date to
   `CHANGELOG.md`, and merge to `main`.
2. Create a GitHub release with the tag `v<version>`. The release workflow
   checks the tag, runs the full checks and packs the tarball.
3. Approve the `npm` environment. The workflow stages the checked tarball on
   npm with provenance.
4. Review the staged version with `npm stage list mcp-spiffe-bridge` and
   `npm stage view <stage-id>`, then publish it with
   `npm stage approve <stage-id>`, which asks for 2FA.
