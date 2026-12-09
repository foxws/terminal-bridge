---
name: ship-step
description: How a change goes from a branch to main in terminal-bridge - the checks to run locally exactly as CI runs them, the branch, the commit, the PR description, waiting for CI and the squash merge. Use when starting, finishing or merging a step of the build plan (issue #1) or any other PR here.
---

# Shipping a step

Each step of issue #1 is one PR with its tests, merged once CI is green. AGENTS.md has the rules, and this is the order of work.

## 1. Branch

From an up-to-date `main`, named after the commit type and the package: `feat/token`, `feat/session`, `fix/callback-retry`, `chore/tooling`.

## 2. Run the checks as CI does

`.github/workflows/tests.yml` is the source of truth: when it changes, change this list.

```sh
gofmt -l .                                   # must print nothing
go vet ./...
golangci-lint run ./...                      # v2.15.0, .golangci.yml
govulncheck ./...                            # v1.9.0; or: go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
go test -race -count=1 ./...
```

- Run a package with timers or goroutines many times before calling it stable: `go test -race -count=10 ./internal/<pkg>`.
- CI installs fish and zsh, and the session tests fail there if a shell is missing. Locally they're skipped when not installed (an older devcontainer image).
- errcheck flags a bare `<-ch` on a `chan error` and staticcheck flags `_ = <-ch`: receive into a named value and discard it with a comment saying why.

## 3. Modules

A module added to `go.mod`, direct or indirect, gets a row in `THIRD_PARTY_LICENSES.md` with its license. Read the `LICENSE` in `go list -m -f '{{.Dir}}' <module>` rather than assuming it.

## 4. Commit and PR

Commit and push only when the user has asked to.

- One Conventional Commit per step: `feat: verify tickets and accept each jti once`. The PR takes the same title.
- The PR body says which step of #1 it is, what the code does (the behaviour, not a file list), what the tests cover, and what is **not** covered or was worked around. Name a gap rather than leaving it to be found later.

## 5. Merge

When the user agrees, after `gh pr checks <n> --watch` passes (checks can take a few seconds to appear after the push):

```sh
gh pr merge <n> --squash --delete-branch
git switch main && git pull --ff-only
```

## The contract

A change to the token, the frames or the callback goes through the `terminal-contract` skill first, and is made in laravel-terminal in step.
