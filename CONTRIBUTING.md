# Contributing

## Development

You need [golangci-lint](https://golangci-lint.run) at the version pinned in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

- `make check` builds, vets, lints and tests. Run it before opening a pull request.
- `make fmt` formats the code.

Tests use the standard `testing` package only. Add a test for behaviour that matters or for a regression, not for coverage.

Commits and pull request titles follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).

## Interoperability

Run `make test-interop` with Go 1.26.8 or later, npm and Node.js with Unicode 17.0 (tested with Node.js 26.3.0). It checks the published Keysmith 0.3.1 package, Curio v1.29.5's verifier and go-fee v0.6.0 using local samples. Each peer uses its own dependency lock. The first run needs network access to populate the package caches. Repeat offline with `GOPROXY=off npm_config_offline=true make test-interop`.

For the full NFC checks, set `KEYSMITH_UCD_DIR` to a directory containing `15.0.0/NormalizationTest.txt` and `17.0.0/NormalizationTest.txt` from the corresponding [Unicode Character Database](https://www.unicode.org/Public/) releases and run `go test -run TestNFCConformance`. To regenerate the tables, put `UnicodeData.txt`, `DerivedAge.txt` and `CompositionExclusions.txt` in the same `17.0.0` directory and run `go generate`. The generator and tests check the file hashes.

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
