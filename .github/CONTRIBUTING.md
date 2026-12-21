# Contributing

## Development

Run commands from the repository root. Use the [golangci-lint](https://golangci-lint.run) version pinned in [the CI workflow](workflows/ci.yml).

- `make check` builds, vets, lints and tests. Run it before opening a pull request.
- `make fmt` formats the code.

Use only the standard `testing` package. Test meaningful behaviour and regressions.

Commits and pull request titles follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).

## Interoperability

Run `make test-interop` with Go 1.26.8 or later, npm and Node.js with Unicode 17.0. The tests use local samples and pin [Keysmith](../interop/typescript/package.json), [Curio's verifier](../interop/curio/go.mod) and [go-fee](../interop/fee/go.mod) independently.

The first run populates the package caches over the network. Repeat offline with `GOPROXY=off npm_config_offline=true make test-interop`.

For the full NFC checks, set `KEYSMITH_UCD_DIR` to the absolute path of a directory containing `15.0.0/NormalizationTest.txt` and `17.0.0/NormalizationTest.txt` from the corresponding [Unicode Character Database](https://www.unicode.org/Public/) releases. Run `go test -count=1 -v -run '^TestNFCConformance$' ./internal/nfc` and check that both versions pass. To regenerate the tables, put `UnicodeData.txt`, `DerivedAge.txt` and `CompositionExclusions.txt` in the same `17.0.0` directory and run `go generate ./internal/nfc`. The generator and tests check the file hashes.

## Compatibility rules

Preserve the [README's compatibility guarantees](../README.md#compatibility). Change which inputs the package accepts only to match upstream, and update the test vectors in the same change. Never write data the tracked upstream release refuses.

Refused values and key material stay out of error messages, formatted output and logs.

The module depends on the standard library and the modules required directly in [`go.mod`](../go.mod). Discuss a new dependency in an issue first.

## Updating the test vectors

Never edit [`vectors.json`](../testdata/vectors.json) or [`claims-vectors.json`](../testdata/claims-vectors.json) by hand.

1. At the release commit in [FilOzone/synapse-sdk](https://github.com/FilOzone/synapse-sdk), copy both files unchanged from `packages/keysmith/test/` into this repository's `testdata/`.
2. Update the two SHA-256 constants in [`vectors_test.go`](../vectors_test.go).
3. Update the upstream version and commit in the [Compatibility section](../README.md#compatibility) of the README.

## License

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in go-keysmith by you, as defined in the Apache-2.0 license, shall be dual licensed as described in the [README](../README.md#license), without any additional terms or conditions.
