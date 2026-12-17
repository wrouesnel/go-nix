# Derivation fixtures

The `.drv` files, their `nix show-derivation` output (`.drv.json`), the `.nix` files they were
instantiated from and `build-fixtures.go` (which regenerates them; it needs Nix) come from
`test/testdata` in [github.com/nix-community/go-nix](https://github.com/nix-community/go-nix)
at commit 4bdde67, licensed under Apache 2.0.

Each `.drv` file is named after the store path Nix wrote it to, which the tests use to check
`DrvPath` and, where all inputs are present, `CalculateOutputPaths`.
