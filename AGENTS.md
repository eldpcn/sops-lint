# AGENTS.md

These rules apply to coding agents working on `sops-lint`, a Rust CLI and library that checks YAML for SOPS encryption and creation rule gaps.

## Public repository

- Keep private material, company material, and real secrets out of code, fixtures, docs, and GitHub and Git metadata.
- Use invented data in tests. Follow [SECURITY.md](SECURITY.md) for private vulnerability reporting.

## Rust

- Keep CLI parsing and exit status handling in `src/main.rs`. Put lint logic in the library modules under `src/`.
- Use `anyhow::Result` and add context to I/O errors that callers need to diagnose.
- Put unit tests next to the code they cover. Use `tests/cli.rs` for CLI behavior and temporary repositories for tests that change Git state.
- Preserve stable check IDs and the versioned JSON report described in [README.md](README.md).

## Verification

Agree on the verification plan before editing. For a bug fix, first run a regression test that fails for the expected reason.

Run all Cargo commands through Nix. Run the checks below from the repository root before review.

```sh
nix develop -c cargo build
nix develop -c cargo test
nix develop -c cargo clippy --all-targets -- -D warnings
nix develop -c cargo fmt --check
```

Record the commands you ran and their results.

## Review and pull requests

- Before committing, get one review of the finished changes from a fresh read-only session that did not write them. Address its findings.
- Commit on the ticket branch in its worktree. Use a short, plain, imperative subject.
- Push the ticket branch to `origin` without setting upstream tracking. Never push to `main`, force-push, or merge the PR.
- Open the PR with a Summary, a Test plan, and `Closes #N` for the issue. Add the PR to Development (project 1) and set its status to In Review.
- Omit AI attribution from commits and PRs. Name the agent and model in the PR Test plan as the sole exception.
