[![Go Reference](https://pkg.go.dev/badge/github.com/wrouesnel/go-nix.svg)][reference docs]

# go-nix - Nix library for Go

This repository is a fork of `zombiezen.com/go/nix` which itself is a fork of
[github.com/nix-community/go-nix][] for the purposes of supporting my own self
developed Nix tools.

There are no plans to upstream these changes.

[Nix]: https://nixos.org/
[zombiezen.com/go/nix]: https://github.com/nix-community/go-nix
[github.com/nix-community/go-nix]: https://github.com/nix-community/go-nix
[reference docs]: https://pkg.go.dev/zombiezen.com/go/nix

## Notable Features

* a modified NAR `Writer` implementation which allows writing NAR files using io.Copy 
  sendfile/splice functionality

## Install

```shell
go get github.com/wrouesnel/go-nix
```

## License

[Apache 2.0](LICENSE)
