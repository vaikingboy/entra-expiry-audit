# Contributing

Thanks for helping. Bug reports, tenant edge cases and pull requests are all welcome.

1. Open an issue first for anything bigger than a small fix, so we can agree an approach.
2. Fork, create a branch, and set up: `pip install -e ".[dev]"`.
3. Add or update tests in `tests/`. Use canned Graph JSON, and never real tenant data, IDs or names.
4. Run `pytest` and `ruff check . && ruff format --check .` before opening the PR.
5. Keep the tool read-only. Features that change tenant state are out of scope.

By contributing, you agree that your contributions are licensed under the MIT License.
