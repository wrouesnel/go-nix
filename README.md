# go-nix - Nix library for Go

[![Go Reference](https://pkg.go.dev/badge/github.com/wrouesnel/go-nix.svg)][reference docs]

A Go library for working with [Nix][] store objects, binary caches and derivations.

It began as a fork of [zombiezen.com/go/nix][zombiezen], itself a streamlined fork of
[github.com/nix-community/go-nix][nix-community]. It is developed independently,
to fix problems and add features at the pace the tools built on it need.

[Nix]: https://nixos.org/
[zombiezen]: https://github.com/zombiezen/go-nix
[nix-community]: https://github.com/nix-community/go-nix
[reference docs]: https://pkg.go.dev/github.com/wrouesnel/go-nix

## Packages

- `github.com/wrouesnel/go-nix`: store paths and directories, hashes, content addresses,
  `.narinfo` files (`NARInfo`, keeping fields it does not know so files can be rewritten),
  `nix-cache-info` files (`CacheInfo`), signing keys and key files, and signing, re-signing
  and verifying `.narinfo` files.
- `nar`: reading, writing and listing NAR archives, an `io/fs` view of a NAR (`NewFS`),
  and dumping file systems to NAR. `Writer.Skip`, `Writer.Truncate` and the `WithWriterFunc`
  dump option let callers supply file contents themselves, for example with
  `sendfile`/`splice`, or by allocating sparse space and filling it in later.
- `derivation`: reading, writing and validating `.drv` files, and computing their
  store paths and output paths.
- `nixbase32`: Nix's base-32 encoding.
- `cmd/gonix`: a command-line tool exercising the library.

## Install

```shell
go get github.com/wrouesnel/go-nix
```

## License

[Apache 2.0](LICENSE)

The derivation test fixtures in `derivation/testdata` come from
[github.com/nix-community/go-nix][nix-community], also licensed under Apache 2.0.
