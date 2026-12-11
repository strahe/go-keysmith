# Security Policy

## Supported versions

Security fixes are made to the latest v0 release.

## Reporting a vulnerability

Report a vulnerability privately through [GitHub's vulnerability reporting](https://github.com/strahe/go-keysmith/security/advisories/new). Do not open a public issue.

Never put a real wallet signature, private key or password in a report: a wallet's signature for a group key is enough to derive its keys. Reproduce the problem with the development keys in `testdata`.

Reports are handled on a best-effort basis, with no guaranteed response time. A fix is published as a new release together with a GitHub Security Advisory.

## Scope

In scope:

- output for format 2 that differs from the upstream release named in the README;
- key, signature or password material exposed through an error, formatted output or a log value;
- a signature, label or commitment accepted that the documented checks should refuse;
- `OpenPiece` returning a key for labels the group key does not cover.

Out of scope:

- problems in the keysmith format itself, which belong to [FilOzone/synapse-sdk](https://github.com/FilOzone/synapse-sdk);
- the development keys in `testdata`, which are public on purpose.
