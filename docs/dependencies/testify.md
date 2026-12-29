# github.com/stretchr/testify

| | |
|---|---|
| License | MIT |
| Used in | `_test.go` files only; it is in no program |
| Brings with it | `go.yaml.in/yaml/v3`, `github.com/stretchr/objx` |
| Version | the one in `go.mod`; upgrades as for [bbolt](bbolt.md#upgrades) |

## What it is for

The tests compare nested structures, and the standard library's `testing` says
little about where two of them differ. testify's `require` prints the difference
and stops the test. The tests use `require`, and `assert`, which it wraps. The
`mock` package is not used: the stand-ins are written by hand against the product's
interfaces.

## Alternatives

| Alternative | Why not |
|---|---|
| `testing` alone | no readable difference between nested structures |
| gotest.tools | fewer users |
| gocheck | its authors have deprecated it |

## What comes with it

- `go.yaml.in/yaml/v3`: the YAML parser behind `YAMLEq`. It is compiled into test
  binaries, because `require` wraps `assert`; no test here calls it.
- `github.com/stretchr/objx`: for `mock` only. It is in the module graph and never
  compiled.

`scripts/dep_allowlist.txt` lists direct dependencies only; the depth cap of the
[policy](../doctrine/ci-security-policy.md) (§3.2) governs these two.
