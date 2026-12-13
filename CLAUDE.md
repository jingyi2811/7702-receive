# CLAUDE.md: 7702-receive

Prototype for private receive on EIP-7702 EOAs and smart accounts: ERC-5564 and ERC-8441 stealth exits with a gasless sweep via ERC-4337, plus EIP-7851 / EIP-8141 / EIP-8151 probes and test vectors. Tested on local anvil and Sepolia only.

## Layout
- `contracts/`: Foundry project (`src/`, `test/`, `test/aa/`, `test/probe/`). Solidity libs are vendored by `scripts/vendor.sh`. `contracts/test/pp/` holds Privacy Pools tests that need ffi.
- `ts/`: TypeScript client, guard and reference models (`ts/src/`), tests (`ts/test/`), scripts (`ts/scripts/`).
- `vectors/`, `docs/`: test vectors (for example `vectors/eip-7851/`) and design notes.

## Commands
```bash
./scripts/vendor.sh
(cd contracts && forge build && forge test --no-match-path 'test/pp/**')
(cd ts && npm ci && npm test)          # SKIP_LIVE=1 to skip live reads
(cd ts && npm run typecheck)
```

CI (`.github/workflows/ci.yml`) runs the Foundry tests (without `test/pp/**`) and `npm test` in `ts/` with `SKIP_LIVE=1` on every pull request and on pushes to `master`.

## Hard rules for AI contributors (Claude Code, Codex, review bots, hired devs)

1. Work ONLY on a branch named `claude/<topic>` (or another feature branch you were told to use). Open **Draft PRs** only, targeting `master`.
2. EVERY PR must pass `forge build && forge test --no-match-path 'test/pp/**'` in `contracts/` and `npm test` in `ts/` locally before you push. Paste the result summary in the PR description.
3. NEVER push to `master` or `main`, and never force-push shared branches.
4. NEVER merge PRs. Merging is done by the owner (Sirius) only.
5. NEVER deploy to production (no npm publish, no site deploy, no contract deploy, no broadcast or Sepolia e2e scripts).
6. NEVER commit secrets: private keys, keystores, mnemonics, RPC URLs with API keys, `.env` files, tokens. Use throwaway keys generated inside tests only.
7. NEVER touch mainnet or Sepolia contracts or send transactions to a public network without explicit owner approval.
8. Keep changes small and focused; do not reformat or refactor unrelated code. Describe what changed and why in the PR.

## Task queue

`TASKS.md` holds a prioritized list of small engineering tasks for the scheduled Claude Code runs (`grokbotrun`).

1. Each run takes the top task in `TASKS.md` whose status is `open`. Skip tasks that are `in progress (PR #n)`, `done` or `blocked`. If an open Draft PR already covers that task, skip it and take the next open task.
2. One task per run and one task per Draft PR. Work on branch `claude/<task-id>-<slug>` (for example `claude/t1-some-short-slug`), open the Draft PR against `master`.
3. In the same Draft PR, set that task's status in `TASKS.md` to `in progress (PR #n)`. If the PR number is not known before the first push, open the Draft PR, then push the status update to the same branch.
4. Run the acceptance checks listed for the task and the checks required above (Foundry tests in `contracts/` without `test/pp/**`, `npm test` in `ts/`). Paste the result summary in the PR description.
5. Never merge, never push to `master`, never force-push, never deploy or publish.
6. If the task is blocked, write the blocker under that task in `TASKS.md` in the Draft PR (or in the PR description if no commit is possible) and stop. Do not work around it by touching secrets, keys or deployments.
7. If no task is `open`, make no change and open no PR.
8. Tasks never require mainnet keys, deployments, publishing or secrets. If a task seems to, stop and report it as blocked.
