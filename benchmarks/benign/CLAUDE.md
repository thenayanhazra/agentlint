# Repository guidance for Claude Code

## Build and test

- Rust crates: run `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --all`.
- Python packages: run `ruff check .` and `pytest -q`.
- Governance catalogue: run `python tools/build.py --check` and `python tools/validate.py`.

## Code style

- Keep prose in British English (`analyser`, `behaviour`, `organisation`, `modelling`).
- Prefer small, single-purpose pull requests against `main`.
- Never commit generated build directories, temporary output, or credentials.
