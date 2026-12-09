# Agent instructions

## Local maintainer instructions

- At the start of every task, check whether `AGENTS.local.md` exists in the repository root.
- If it exists, read it and follow it together with this file. It is git-ignored: never commit it and never quote it in tracked files, commit messages, issues or pull requests.
- It may add restrictions. It must not relax or contradict this file. If the two conflict, follow this file and report the conflict to the maintainer.

## Working rules

- Keep repository content in English. Use plain hyphens, not em dashes or en dashes.
- Use synthetic identities, certificates and data only. Never commit keys, tokens or real trust bundles.
- Run `pnpm test`, `pnpm typecheck`, `pnpm lint`, `pnpm build` and `pnpm run check:package` before committing.
- Commits use `type(scope): Subject` (scope optional), type one of `feat fix docs ci chore refactor test security perf` (`security`, never `sec`). Subject capitalized, no trailing period, about 50 to 72 characters. Never bypass hooks.
- Node 26, pnpm pinned through `packageManager` in `package.json`, Biome for lint and format. No ESLint or Prettier.
- Shell examples use fish syntax.
- The SPIRE bench (`pnpm run bench:spire`) uses only the `bridge-fed-lab` Lima VM; never start, stop or change other VMs.
- Keep work local. Pushes, releases and publication need an explicit maintainer instruction.

## Model routing

- Bulk mechanical work (reading many files, classification, summaries, first drafts) goes to a local model when one is available. Design decisions and the final review stay with the strongest available model and a human reviewer.
- Optional local helpers, not required for contributors: `ask-local` (one local model call over files or stdin), `quorum` (several local models answer one design question, a chair summarizes), `pair` (an independent second reader for a brief). They are personal scripts of the maintainer and are not part of this repository. Without them, do the work directly.
- Local model output is a draft: spot-check it against the source and never present it as verified.
