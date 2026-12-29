# Development setup

What you need to build, test and change the product. CI is the gate; what is here
finds a failure before CI does. How a change is made and reviewed is in
[CONTRIBUTING.md](../../CONTRIBUTING.md).

## Required

- **Go 1.27.5**, the version `go.mod` names and every workflow pins. An older `go`
  with `GOTOOLCHAIN=auto` fetches it.
- **bash** and **Make**.

```bash
git clone https://github.com/vault-genome/vaultgenome-core
cd vaultgenome-core
make all                  # format, vet, build and unit tests; the programs are in bin/
```

## Tools for single checks

`make vault-gate` needs the first three.

| Tool | For | Install |
|---|---|---|
| `golangci-lint` | `make lint` | https://golangci-lint.run/usage/install/, v2.14.0, the version the gate pins |
| `govulncheck` | `make vuln` | `go install golang.org/x/vuln/cmd/govulncheck@latest` |
| `gitleaks` | `make secrets` | `brew install gitleaks` on macOS |
| `syft` | `make sbom` | `curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh \| sh -s -- -b /usr/local/bin` |
| `benchstat` | `make bench-compare`: two benchmark runs, compared | `go install golang.org/x/perf/cmd/benchstat@latest` |
| `go-mutesting` | `make mutation` ([Mutation testing](../testing/mutation_testing.md)) | the version `.github/workflows/mutation.yml` installs |
| `cosign` | the signatures of a release ([Supply chain](../security/supply_chain.md)) | `go install github.com/sigstore/cosign/v2/cmd/cosign@latest` |

## Targets

| Target | When to run it |
|---|---|
| `make all` | before every commit |
| `make test-doctrine` | after a change under `internal/` or `test/doctrine/` |
| `make license-headers` | after adding a source file |
| `make terminology` | after changing prose |
| `make bench-quick` | before a pull request that touches a hot path |
| `make verify-reproducible` | after a change to the build |
| `make vault-gate` | before pushing: 17 of the gate's 22 checks ([policy](../doctrine/ci-security-policy.md), §1) |

## Change a dependency

```bash
go get github.com/some/dep@v1.2.3
go mod tidy
make vault-gate
```

A new direct dependency also needs its page, `docs/dependencies/<name>.md`, and its
line in `scripts/dep_allowlist.txt` ([policy](../doctrine/ci-security-policy.md),
§3).

## Editors

`.editorconfig` sets UTF-8, LF line endings, a final newline and no spaces at the
end of a line; tabs in `.go` files and the `Makefile`; two spaces in `.yml`,
`.yaml`, `.json`, `.md` and `.sh`. Most editors read it by themselves; VS Code needs
the [EditorConfig extension](https://marketplace.visualstudio.com/items?itemName=EditorConfig.EditorConfig).
Set the editor's Go formatter to `gofmt` and its linter to `golangci-lint`.

## CI fails and your machine does not

- **A cached result.** `go test` without `-count=1` may answer from its cache. The
  `make` targets pass it.
- **A stale module cache.** `go clean -modcache; go mod download`.
- **Files left from another build.** `make clean` removes `bin/` and `dist/`.
- **Another version of a tool.** `.github/workflows/vault-gate.yml` names those of
  the gate.
