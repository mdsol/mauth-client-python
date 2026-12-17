# Contributing

GitHub Actions runs the automated checks for pull requests and publishes releases to PyPI.

For local development, use mise to install the configured tools and run the project's sync, lint, and test tasks. The test suite runs against all supported Python versions in CI.

## Cloning the Repo

This repo contains the submodule `mauth-protocol-test-suite` so requires a flag when initially cloning in order to clone and init submodules:
```sh
git clone --recurse-submodules git@github.com:mdsol/mauth-client-python.git
```

If you have already cloned before the submodule was introduced, then run:
```sh
cd tests/mauth-protocol-test-suite
git submodule update --init
```

to init the submodule.

## Installation

1. Install mise, see: https://mise.jdx.dev/getting-started.html
1. From the repository root, install the configured tools and dependencies:
   ```bash
   mise install
   mise run sync
   ```

## Unit Tests

1. Make any changes, update the tests and then run tests with `mise run test`.
1. To run tests with coverage, use `mise run test -- --cov --cov-report=html`. Open the report with `open htmlcov/index.html`.
1. To run a specific test file, use `mise run test -- <SOME_FILE>`.
