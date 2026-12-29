# AMD's certificates and revocation lists

As AMD's Key Distribution Service (`https://kdsintf.amd.com`) serves them. Test
fixtures: the roots the product pins are in `internal/shared/tee/amd_roots.go`.

Under the key of each chip (VCEK), the intermediate then the root:

| File | Address | Root | SHA-256 of the root | Fetched |
| - | - | - | - | - |
| `kds-Milan-cert_chain.pem` | `/vcek/v1/Milan/cert_chain` | `CN=ARK-Milan` | `69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd` | 2026-10-15 |
| `kds-Genoa-cert_chain.pem` | `/vcek/v1/Genoa/cert_chain` | `CN=ARK-Genoa` | `4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1` | 2026-10-15 |
| `kds-Turin-cert_chain.pem` | `/vcek/v1/Turin/cert_chain` | `CN=ARK-Turin` | `1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a` | 2026-10-15 |

The same three fingerprints are those of the roots in Google's `go-sev-guest`
(`verify/trust/ask_ark_{milan,genoa,turin_vcek}.pem`, v0.15.1), of
[Milan's chain](https://github.com/vault-genome/evidence/blob/main/runs/gcp-sev-snp/keybind/20260913T222343Z/kds-vcek-cert_chain.pem)
as a Google Cloud machine fetched it, and of
[Genoa's](https://github.com/vault-genome/evidence/blob/main/runs/azure-sev-snp/20261015T042715Z/thim-cert-chain.pem)
as Azure serves it to a machine.

Under the keys AMD loads for a cloud provider (VLEK):

| File | Address | Fetched |
| - | - | - |
| `kds-vlek-Milan-cert_chain.pem` | `/vlek/v1/Milan/cert_chain` | 2026-10-29 |
| `kds-vlek-Genoa-cert_chain.pem` | `/vlek/v1/Genoa/cert_chain` | 2026-09-30 |
| `kds-vlek-Turin-cert_chain.pem` | `/vlek/v1/Turin/cert_chain` | 2026-09-30 |

What AMD has revoked:

| File | Address | Revoked | Fetched |
| - | - | - | - |
| `kds-Milan-crl.der` | `/vcek/v1/Milan/crl` | nothing | 2026-12-26 |
| `kds-Genoa-crl.der` | `/vcek/v1/Genoa/crl` | the first intermediate, serial 0x20001, on 2022-10-31 | 2026-12-26 |
| `kds-Turin-crl.der` | `/vcek/v1/Turin/crl` | nothing | 2026-12-26 |
