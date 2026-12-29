# Vault Genome

[![Release](https://img.shields.io/github/v/release/vault-genome/vaultgenome-core?display_name=tag&color=2ea44f)](https://github.com/vault-genome/vaultgenome-core/releases)
[![vault-gate](https://github.com/vault-genome/vaultgenome-core/actions/workflows/vault-gate.yml/badge.svg)](https://github.com/vault-genome/vaultgenome-core/actions/workflows/vault-gate.yml)
[![CodeQL](https://github.com/vault-genome/vaultgenome-core/actions/workflows/codeql.yml/badge.svg)](https://github.com/vault-genome/vaultgenome-core/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/vault-genome/vaultgenome-core/badge)](https://scorecard.dev/viewer/?uri=github.com/vault-genome/vaultgenome-core)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15491/badge)](https://www.bestpractices.dev/projects/15491)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](docs/operator/05_release_procedure.md)
[![proof clock](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/vault-genome/proof-clock/main/badge.json)](https://github.com/vault-genome/proof-clock)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)

**A fine-tuned AI model that goes on working when the server it runs on is
lost.** It comes back on the next server that proves what it is, under a
policy its operator signed once, and only after a signed check that it
answers as it did.

Vault Genome keeps a model as a *genome*: the hash of its base model, the
fine-tune as an encrypted delta, and the recipe that made it. A model of
988 MB travels as 2.2 MB, and its base is checked by its hash where it
arrives. The genome's key is held in shares by three custodians, who give it
back only to a machine whose chip proves that it is on the operator's list.
Every decision is in a signed log before it takes effect.

![From one window a person checks, moves and stops the model. The model works on one server of a fleet, and goes on at the next one when that is lost. Three custodians hold its key in shares, and two of them give it back to a server that has proved its chip. Every decision is in a signed log.](docs/diagrams/architecture-overview.svg)

## Measured on hardware

| What happens | What was measured | Claim |
| - | - | - |
| The server at work is destroyed, three times in a row | five servers and three custodians in three clouds, nobody acting: at work again in **45.9 s** and **50.3 s**, EXACT; one stop holds everything until it is lifted | [C64](VERIFIABLE-CLAIMS.md#c64) |
| A model is attacked while it runs | its last clean generation goes on at another server after **16.81 s**, EXACT | [C8](VERIFIABLE-CLAIMS.md#c8) |
| … at an NVIDIA H100, across the Internet | **24.99 s**, EQUIVALENT | [C18](VERIFIABLE-CLAIMS.md#c18) |
| … at an Intel TDX machine | **24.09 s** | [C21](VERIFIABLE-CLAIMS.md#c21) |
| A server goes dark without a word | **25.97 s** and **26.24 s** in two runs, 15 s of it the silence waited out | [C35](VERIFIABLE-CLAIMS.md#c35) |
| A machine is lost in the middle of training | training goes on elsewhere after **40.30 s** and arrives at the same files, bit for bit | [C61](VERIFIABLE-CLAIMS.md#c61) |
| A custodian is lost together with the server | the two that stay give the key back: **43.14 s** and **42.41 s**, twice in a row, EXACT; a reserve takes the lost one's place by itself | [C63](VERIFIABLE-CLAIMS.md#c63) |
| A 32B model on one confidential H100 | a genome of 33.6 MB, restored EXACT, 16 of 16 | [C26](VERIFIABLE-CLAIMS.md#c26) |
| The console, on a person's own computer | verifies the server's chip, sets the stop, and moves a model from Ohio to Ireland in **0.60 s**, EXACT | [C60](VERIFIABLE-CLAIMS.md#c60) |

EXACT is every output byte for byte. EQUIVALENT is the same answers within a
declared tolerance, on another kind of device.

Every [claim](VERIFIABLE-CLAIMS.md) names its record and the command that
repeats it. The records are in
[`vault-genome/evidence`](https://github.com/vault-genome/evidence). A
[public clock](https://github.com/vault-genome/proof-clock) deploys the latest
release on confidential VMs every day and publishes what came of it.

## Try it

Five minutes, no cloud, no special hardware; Go 1.27.5:

```bash
git clone https://github.com/vault-genome/vaultgenome-core.git
cd vaultgenome-core
go run ./cmd/acp-demo
```

The demo runs the platform's own code on a simulated chip: a genome is sealed,
received, restored and proven EXACT; a restore on other hardware is
EQUIVALENT; a corrupted genome is refused. Your own file:
`go run ./cmd/acp-demo --model ./your-model.safetensors`.

## Deploy

| | |
| - | - |
| Google Cloud: AMD SEV-SNP or Intel TDX | [![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://shell.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/vault-genome/vaultgenome-core&cloudshell_git_branch=main&cloudshell_workspace=deploy/gcp&cloudshell_tutorial=tutorial.md) or [`deploy/gcp/`](deploy/gcp/README.md) |
| AWS: AMD SEV-SNP | [![Launch Stack](https://s3.amazonaws.com/cloudformation-examples/cloudformation-launch-stack.png)](https://us-east-2.console.aws.amazon.com/cloudformation/home?region=us-east-2#/stacks/create/review?templateURL=https://s3.us-east-2.amazonaws.com/vaultgenome-deploy/template.json&stackName=vaultgenome) or [`deploy/aws/`](deploy/aws/README.md) |
| Azure: AMD SEV-SNP | [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fvault-genome%2Fvaultgenome-core%2Fmain%2Fdeploy%2Fazure%2Fazuredeploy.json) or [`deploy/azure/`](deploy/azure/README.md) |
| A laptop, on a simulated chip | [`deploy/compose/`](deploy/compose/README.md) |
| Your own servers, step by step | [First deployment](docs/operator/09_first_deployment.md) |
| A fleet in several clouds | [A fleet](docs/operator/11_fleet.md) |

A button takes the signed release, verifies it before anything runs, seals the
keys to the server's chip, runs a first job and leaves the deployment at work,
its audit log verified.

## Download and verify a release

The console, for the computer you sit at:

| Your computer | Open this |
| - | - |
| Mac | `Vault-Genome-<tag>.dmg` |
| Windows 10 and 11 | `Vault-Genome-<tag>-setup.exe` |
| Debian and Ubuntu | `vault-genome_<version>_amd64.deb`, or `_arm64.deb` |

The programs, each a file by itself:

| Your machine | Files |
| - | - |
| Linux x86-64, a server | `sagvd`, `acp-compute`, `acp-bootstrap`, `acpctl`, `acp-keygen`, `vgconsole-linux-amd64`; `<name>-fips` on the certified module |
| Linux arm64 | `acpctl-linux-arm64`, `acp-keygen-linux-arm64`, `vgconsole-linux-arm64` |
| macOS, Apple silicon | `acpctl-darwin-arm64`, `acp-keygen-darwin-arm64`, `vgconsole-darwin-arm64` |
| macOS, Intel | `acpctl-darwin-amd64`, `acp-keygen-darwin-amd64`, `vgconsole-darwin-amd64` |
| Windows x64 | `acpctl-windows-amd64.exe`, `acp-keygen-windows-amd64.exe`, `vgconsole-windows-amd64.exe` |
| Windows Arm | `acpctl-windows-arm64.exe`, `acp-keygen-windows-arm64.exe`, `vgconsole-windows-arm64.exe` |

`brew install vault-genome/tap/vaultgenome` installs `acpctl` and `acp-keygen`.
`pip install vaultgenome` is the auditor's own verifier of the audit log.

Check a download before you run it:

```bash
sha256sum -c --ignore-missing checksums-<tag>.txt      # your files against the signed list
cosign verify-blob --new-bundle-format --bundle checksums-<tag>.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums-<tag>.txt
slsa-verifier verify-artifact sagvd --provenance-path multiple.intoto.jsonl \
  --source-uri github.com/vault-genome/vaultgenome-core --source-tag <tag>
```

Every file has a signature, a Sigstore bundle that verifies with no network
([air-gapped hosts](docs/operator/runbooks/air_gap.md)) and SLSA level 3
provenance; every program rebuilds byte for byte from the tag.
[What each check proves](docs/security/supply_chain.md).

## How it works

1. **Seal.** A sentinel beside the running model seals each new state of it
   and has the server's chip vouch for the record.
2. **Watch.** Each custodian counts the server's silence by its own clock and
   verifies any word of an attack.
3. **Choose.** Each scores the servers the policy names by what it verified
   itself; two that agree are enough.
4. **Release.** Each gives its share of the key to the server chosen, sealed
   to a key that the server's chip vouches for.
5. **Prove.** The server restores the model, puts the genome's own questions
   to it and sets it to work only on a verdict that its chip signs.
6. **Stop.** One signed stop halts all of it until the operator lifts it.

| Program | What it is |
| - | - |
| `sagvd` | the authority, or one of the custodians that hold its key in shares: verifies machines, releases keys, gates restores, keeps the signed log |
| `acp-compute` | the worker that restores a genome in memory and answers its reference questions |
| `acp-bootstrap` | a server that receives a key and a genome, runs the model and seals it |
| `acpctl` | the operator's command line: genomes, policies, stops, audit |
| `acp-keygen` | the keys a deployment starts from |
| `vgconsole` | the console a person without a terminal opens |
| `acp-demo` | the demo above |

## What it runs on

| Chip | Where | As |
| - | - | - |
| AMD SEV-SNP | Google Cloud, Azure, Amazon EC2 | authority, custodian, worker, server of a fleet |
| Intel TDX | Google Cloud | authority, worker, destination |
| NVIDIA H100, confidential computing | Azure | destination, worker |
| AWS Nitro Enclaves | Amazon EC2 | destination of a key |

## Where it ends today

- Losses are survived one after another. Two servers lost at once, or two of
  three custodians, are beyond it.
- What a model did since its last seal is lost with the server.
- Failover is measured with a 0.5B model; the largest model measured is 32B,
  on one GPU.
- A fleet moves the model, not the network address people ask it at.
- Float inference is not byte-identical between CPUs and GPUs. The integer
  door is.
- No outside firm has audited the security.

Every limit in force: [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md). What comes next:
[`ROADMAP.md`](ROADMAP.md).

## Documentation

| | |
| - | - |
| [Claims](VERIFIABLE-CLAIMS.md) | each number, its record, the command that repeats it |
| [Continuity drill](docs/CONTINUITY-DRILL.md) | how a drill is judged, the eleven drills, how to run one |
| [Operator's guide](docs/operator/00_overview.md) | deployment, failover, the console, a fleet, upgrades, runbooks |
| [Decisions](docs/adr/README.md) | why it is built this way |
| [Security](docs/security/threat_model.md) | threat model, assurance case, supply chain |
| [Compliance](docs/compliance/README.md) | the control catalogue, and what each control answers of a bank's requirements |
| [Command line](docs/reference/cli.md), [REST API](docs/reference/api.md) | every command, flag, call and error |
| [Protocol](docs/spec/draft-vault-genome-tap-00.md) | the TEE-agnostic attestation protocol, a draft |

## Contributing, security, license

[`CONTRIBUTING.md`](CONTRIBUTING.md) says how a change is made,
[`SUPPORT.md`](SUPPORT.md) where to ask, [`SECURITY.md`](SECURITY.md) how to
report a vulnerability in private.

[AGPL-3.0-or-later](LICENSE), or a [commercial license](COMMERCIAL-LICENSE.md)
for the same code. The conformance corpus and its tools
([`test/corpus/sev-snp`](test/corpus/sev-snp/),
[`tools/corpus-harness`](tools/corpus-harness/),
[`pkg/teeconformance`](pkg/teeconformance/)) are Apache-2.0. To cite:
[`CITATION.cff`](CITATION.cff). Prior art and attribution:
[`docs/prior-art-and-attribution.md`](docs/prior-art-and-attribution.md).
