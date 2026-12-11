# Contributing

## Development

You need [golangci-lint](https://golangci-lint.run) at the version pinned in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

- `make check` builds, vets, lints and tests. Run it before opening a pull request.
- `make fmt` formats the code.

Tests use the standard `testing` package only. Add a test for behaviour that matters or for a regression, not for coverage.

Commits and pull request titles follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).

## Compatibility rules

A change must keep what the [Compatibility](README.md#compatibility) section of the README promises. Beyond that, what the package accepts and refuses changes only to follow upstream, in the same change that updates the test vectors. The package never writes what the upstream release it tracks refuses.

Refused values and key material stay out of error messages, formatted output and logs.

The module depends on the standard library and the modules required directly in `go.mod`. Discuss a new dependency in an issue first.

## Updating the test vectors

`testdata/vectors.json` and `testdata/claims-vectors.json` are copies of the files of the same name in `packages/keysmith/test` of [FilOzone/synapse-sdk](https://github.com/FilOzone/synapse-sdk). Never edit them by hand. To move to a newer upstream release:

1. Copy both files, unmodified, from the upstream commit of that release.
2. Update the two SHA-256 constants in `vectors_test.go`.
3. Update the upstream version and commit in the Compatibility section of the README.

## License

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in go-keysmith by you, as defined in the Apache-2.0 license, shall be dual licensed as described in the README, without any additional terms or conditions.
