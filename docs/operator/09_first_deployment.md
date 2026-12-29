# First deployment

From a signed release to the first model that is gated, on confidential machines
of your own. Every step names what the project's reference deployment saw there,
so that yours has something to be compared with.

One command does all of this page on one machine of
[Google Cloud](../../deploy/gcp/README.md), [AWS](../../deploy/aws/README.md) or
[Azure](../../deploy/azure/README.md). Follow the page for every other case, and
for two machines.

The reference is the kit
[`scripts/hardware-test/release-deploy`](../../scripts/hardware-test/release-deploy/README.md).
It verifies a release, rebuilds it from its tag, and runs it on a fresh AMD
SEV-SNP machine, with nothing that is not a file of the release. Its record of
`v0.16.0` is
[`runs/release-deploy/20261229T035220Z`](https://github.com/vault-genome/evidence/tree/main/runs/release-deploy/20261229T035220Z);
the files named below are in it. A deployment that sees something else has found
a reason to stop. To make a record of your own takes a project at Google Cloud,
about fifteen minutes, and one `n2d-standard-4`, which the run creates and
deletes:

```bash
./scripts/hardware-test/release-deploy/run.sh <gcp-project> v0.16.0
```

## 1. Verify the release

Nothing of a release runs before this. Needed: a clean machine with `cosign`,
`slsa-verifier` and `git`, all files of the release, and for the tag a clone of
the repository with `main` checked out.

1. The signed list of checksums, then every file against it:

   ```bash
   cosign verify-blob --new-bundle-format --bundle checksums-v0.16.0.txt.sigstore.json \
     --certificate-identity-regexp '^https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums-v0.16.0.txt
   sha256sum -c checksums-v0.16.0.txt
   ```

2. The same `cosign verify-blob` for each program you will run, for the worker
   package `genome-worker-<tag>.tar.gz`, and for each `*.sbom.spdx.json`.
3. The provenance of the list and of each file you will run:

   ```bash
   slsa-verifier verify-artifact sagvd --provenance-path multiple.intoto.jsonl \
     --source-uri github.com/vault-genome/vaultgenome-core --source-tag v0.16.0
   ```

4. The tag, against the keys pinned on `main`, never against keys in the tagged
   tree:

   ```bash
   git -c gpg.ssh.allowedSignersFile=.github/allowed_signers verify-tag v0.16.0
   ```

Each signature is there twice: as a Sigstore bundle (`sagvd.sigstore.json`), and
as a signature and a certificate
(`--signature sagvd.sig --certificate sagvd.cert` in place of the bundle's two
flags). On a machine with no route, add `--trusted-root trusted_root.json` to
the check of a bundle. `cosign initialize` on a connected machine writes that
file to `~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/`. `--offline` is
not enough: with it cosign 2.6.5 still asks the TUF mirror
([air gap](runbooks/air_gap.md)).

| Check | What the reference saw | File of the record |
| - | - | - |
| The signed list | the 33 files it names, `OK` | `verify/checksums.txt` |
| cosign | 67 times `Verified OK` by signature and certificate, and 67 by the bundles with no network | `verify/cosign.txt`, `verify/cosign-bundle-nonet.txt` |
| SLSA | 34 times `PASSED: SLSA verification passed` | `verify/slsa.txt` |
| The tag | `Good "git" signature` by the ED25519 key of `.github/allowed_signers` | `verify/tag.txt` |
| The hashes of the 277 files | yours are the same, or you have other files | `verify/assets.sha256` |
| Rebuilt from the tag on another machine | 29 files, byte for byte. The disk image for macOS, the installer for Windows and the two Debian packages are signed and attested, not rebuilt | `verify/rebuild.txt` |

[05](05_release_procedure.md), §5.4, rebuilds a release by hand.
[The supply chain](../security/supply_chain.md) says what each check proves.

## 2. Choose the hosts

A daemon attests with the chip it runs on, and does not start on one it cannot
attest with.

| Host | `tee.provider` | Measured in |
| - | - | - |
| Google Cloud `n2d`, AMD SEV-SNP (Milan) | `gcp-sev-snp` | the reference; [C8](../../VERIFIABLE-CLAIMS.md#c8), [C14](../../VERIFIABLE-CLAIMS.md#c14), [C22](../../VERIFIABLE-CLAIMS.md#c22), [C24](../../VERIFIABLE-CLAIMS.md#c24), [C25](../../VERIFIABLE-CLAIMS.md#c25) |
| The same, with the boot in the guest's vTPM | `gcp-sev-snp-vtpm` | [C53](../../VERIFIABLE-CLAIMS.md#c53) |
| EC2 `m6a`, `c6a` or `r6a`, started with AMD SEV-SNP | `aws-sev-snp` | [C58](../../VERIFIABLE-CLAIMS.md#c58), [C59](../../VERIFIABLE-CLAIMS.md#c59) |
| Azure `DCas_v5`, AMD SEV-SNP under the paravisor | `azure-sev-snp` | [C36](../../VERIFIABLE-CLAIMS.md#c36), [C54](../../VERIFIABLE-CLAIMS.md#c54), [C57](../../VERIFIABLE-CLAIMS.md#c57) |
| Google Cloud `c3`, Intel TDX | `gcp-tdx` | [C15](../../VERIFIABLE-CLAIMS.md#c15); as the authority, [C23](../../VERIFIABLE-CLAIMS.md#c23) |
| Azure NCC H100 v5, AMD SEV-SNP (Genoa) and a confidential H100 | `azure-cgpu` | [C17](../../VERIFIABLE-CLAIMS.md#c17), [C18](../../VERIFIABLE-CLAIMS.md#c18), [C20](../../VERIFIABLE-CLAIMS.md#c20), [C26](../../VERIFIABLE-CLAIMS.md#c26) |

`tee.provider: "auto"` lets the daemon find its own family: from the kernel's
configfs-tsm (`sev_guest` or `tdx_guest`; EC2 by the machine's DMI vendor), or
on Azure from the HCL report in the vTPM. Its identity, logs and audit records
name what it found. The names `sev-snp` and `tdx` are taken too. The peer's
family is never `auto`: a pin says what the other side must be.

`simulated` is for development, and both daemons refuse it without
`tee.insecure_simulation: true`. An AWS Nitro enclave runs neither daemon; it
receives keys, with `acp-bootstrap` in it ([06](06_cross_cloud_restore.md),
[C52](../../VERIFIABLE-CLAIMS.md#c52)). For a deployment on the certified
cryptographic module take the programs that end in `-fips`
([ADR 0030](../adr/0030-the-fips-140-3-build.md)). What each family can pin and
what it cannot is in [KNOWN_ISSUES.md](../../KNOWN_ISSUES.md#chips-and-clouds).

The worker's host also needs Python 3.12, the worker package, its runtime from
the hash-pinned locks, and the public base model that the genome names, at the
pinned revision, on a local disk:

```bash
mkdir -p /opt/vaultgenome/worker
tar xzf genome-worker-v0.16.0.tar.gz -C /opt/vaultgenome/worker
python3.12 -m venv /opt/vaultgenome/venv
/opt/vaultgenome/venv/bin/pip install --require-hashes --only-binary=:all: \
  --index-url https://pypi.org/simple -r /opt/vaultgenome/worker/genome/requirements-ci.lock
/opt/vaultgenome/venv/bin/pip install --require-hashes --only-binary=:all: --no-deps \
  --index-url https://download.pytorch.org/whl/cpu -r /opt/vaultgenome/worker/genome/requirements-torch-cpu.lock
```

A host with a GPU takes two locks in place of the last one:
`requirements-cuda.lock` from PyPI, then `requirements-torch-cu126.lock` from
`https://download.pytorch.org/whl/cu126`
([runbook](runbooks/real-tee-azure-cgpu.md)). The reference installed the
runtime in 95 s, and most of that is the package mirror's: a standby that
matters keeps its runtime installed.

## 3. Prepare the hosts

### Step 1. The chip is reachable

| Host | What is there |
| - | - |
| AMD SEV-SNP | `configfs-tsm` is mounted, and `/dev/sev-guest` exists |
| Intel TDX | `/dev/tdx_guest` |
| Azure | the vTPM, with the HCL report at NV index `0x1400001` |

The [runbook of the family](00_overview.md) shows how the report chains to the
vendor's root. Where the vTPM will hold the key files (Intel TDX, Azure), also
install `tpm2-tools` and restart the machine once: the first boot of an image
grows its disk, which the vTPM measures. Seal the files and start the daemons
after `systemd-pcrphase.service`: the vTPM opens a file only in the phase of a
boot that it was sealed in.

### Step 2. Provision

`acpctl provision` makes the deployment with the release's own programs, which
it finds in `--bin-dir`, beside itself, or on `PATH`.

Keep the keys before they are sealed. Once they are, the host has the only copy
of the authority's keys, and no other host opens it. (On EC2 any machine of the
same launch measurement and guest policy does.) Where the vTPM seals, a new
kernel does not open it either. So provision with `--skip-seal`, copy
`<out>/secrets/` to a safe place off the host, and then seal. With that copy the
same authority can be brought back
([disaster recovery](runbooks/disaster_recovery.md), scenario 4).

Both daemons on one host (leave out `--fetch-amd-chain` on Intel TDX):

```bash
acpctl provision --out /etc/acp --provider auto --fetch-amd-chain milan --skip-seal \
  --door-python /opt/vaultgenome/venv/bin/python3 --base-model /srv/models/base \
  --worker-package /opt/vaultgenome/worker/genome
# copy /etc/acp/secrets off this host, then:
sagvd seal-keys -config /etc/acp/sagvd.json
acp-compute seal-keys -config /etc/acp/acp-compute.json
```

The authority on one host and its worker on another, in the same cloud or
another ([ADR 0028](../adr/0028-provisioning-across-two-hosts.md),
[C39](../../VERIFIABLE-CLAIMS.md#c39)):

```bash
# 1. on the authority's host
acpctl provision authority --out /etc/acp --provider auto --worker-provider gcp-sev-snp \
  --vault-listen 0.0.0.0:9443 --vault-address vault.example.com:9443 \
  --fetch-amd-chain milan --fetch-own-amd-chain milan --skip-seal
sagvd seal-keys -config /etc/acp/sagvd.json      # after /etc/acp/secrets is copied off the host
# 2. on the worker's host, with worker-bundle.tar brought from /etc/acp
acpctl provision join --bundle worker-bundle.tar --out /etc/acp \
  --door-python /opt/vaultgenome/venv/bin/python3 --base-model /srv/models/base \
  --worker-package /opt/vaultgenome/worker/genome
# 3. on the authority's host again, with the worker's identity brought back
acpctl provision pin-worker --out /etc/acp --identity acp-compute-identity.json
```

The bundle holds the worker's private keys, which leave the authority's host
with it. Carry it once, over a channel you trust, and delete it after `join`.
`join` refuses a bundle that differs from its manifest, and a host of another
family than the authority named. Pins are read at start, so start `sagvd` after
`pin-worker`.

| Flag | What it is for |
| - | - |
| `--provider` | this host's family: `gcp-sev-snp`, `aws-sev-snp`, `gcp-tdx`, `azure-sev-snp`, `auto`, or `simulated` with `--insecure-simulation`. `gcp-sev-snp-vtpm` and `azure-cgpu` are set up by their runbooks |
| `--fetch-amd-chain`, `--fetch-own-amd-chain` | AMD's chain for the other side's chip, and for this host's: `milan`, `genoa` or `turin`, or several (`milan,genoa`) where the cloud chooses the chip, as Azure does. Refused for a side on TDX |
| `--accept-without` | on Azure: the AMD bulletins whose fixes its hosts do not show, without which [the chip is refused](../../deploy/azure/README.md#the-chip-azure-gives) |
| `--device cuda` | the model is restored on the GPU |
| `--sealer` | `tee.sealer` of the daemons on this host: `auto` (the chip's own key where there is one, else the TPM 2.0), `tee`, `tpm2` or `both` ([01](01_preflight.md), §3) |
| `--console-listen` | an address for the console ([10](10_console.md)) |

What it leaves in `--out`:

| Path | What it is |
| - | - |
| `sagvd.json`, `acp-compute.json` | the configurations the daemons start with |
| `secrets/` | the key material from `acp-keygen` |
| `genomes/`, `audit/`, `queue/` | `genome.bundle_dir`; the audit log (`audit.log_path`), which closes into segments; the job queue (`queue.path`), which a restart goes on from and where finished jobs expire ([ADR 0027](../adr/0027-the-audit-log-in-closed-segments.md)) |
| `pins/`, `sagvd-identity.json`, `acp-compute-identity.json` | each daemon's identity, read from its chip, and the other side's pin of it |
| `operator/api_token`, `operator/audit_public_key.pem` | the operator's copies |
| `provision.json` | what was written and learned, without a secret; `next` lists the commands that follow |

The same work by hand:

```bash
acp-keygen -out /etc/acp/secrets -private
acpctl tee fetch-amd-chain --product milan --out /etc/acp/amd-chain.pem
head -c 48 /dev/zero | tee /etc/acp/peer-vault.measurement > /etc/acp/peer-worker.measurement
sagvd identity -config /etc/acp/sagvd.json
acp-compute identity -config /etc/acp/acp-compute.json
sagvd seal-keys -config /etc/acp/sagvd.json
acp-compute seal-keys -config /etc/acp/acp-compute.json
```

- [`deploy/compose`](../../deploy/compose/README.md) lists every file that
  `acp-keygen` writes, and has a configuration of each daemon to begin from.
- The signing keys are Ed25519, unless `-signature-suite` says
  `ecdsa-p384-sha384` or `ml-dsa-87`; both configurations then name the suite as
  `keys.<name>.suite`.
- `seal-keys` seals the API token too. Take the operator's copy first.
- `fetch-amd-chain` writes a chain only when it ends in a root the program pins.
  For a peer on EC2 add `--signer vlek`.
- `identity` and `seal-keys` ask for a whole configuration, the pin of the peer
  included, which nobody has yet. So both `tee.peer.measurement_path` begin as
  the 48 zero bytes above, and `pcr_digests`, where the family has it, as 64
  zeros. No machine has such a measurement. Step 3 puts the true ones there.
- A plaintext escrow key is refused on real hardware; `sagvd escrow-provision`
  makes a sealed one ([06](06_cross_cloud_restore.md)).

Before a host loses its route to the vendors, fill its verifiers' caches and see
what they hold and until when ([air gap](runbooks/air_gap.md)):

```bash
acpctl tee prefetch --config /etc/acp/sagvd.json
acpctl tee cache-status --config /etc/acp/sagvd.json
```

### Step 3. Identities and pins

`acpctl provision` has done this. By hand, take `tee_measurement_hex` from each
daemon's `identity` and write its bytes to the file that the other side's
`tee.peer.measurement_path` names, with what the family needs besides:

| Peer | Also in `tee.peer` |
| - | - |
| AMD SEV-SNP | `amd_cert_chain_path`, the chain of every product line the chip may be of |
| on EC2 | `csp_ids`, from `aws_sev_snp.csp_id` of the peer's identity |
| `gcp-sev-snp-vtpm`, Azure | `pcr_digests`, from `vtpm.pcr_digest_hex` of the peer's identity |
| Intel TDX | `pcs_cache_dir`, Intel's documents |
| the confidential GPU | NVIDIA's key set ([runbook](runbooks/real-tee-azure-cgpu.md)) |

Keep `audit_public_key_pem` of `sagvd identity` off the host. An auditor
verifies the log with it.

## 4. Seal a genome, start, and prove it

1. Seal a genome: the directory that `python -m vg_genome finetune` wrote
   ([the worker](../../workers/genome/README.md)). The key goes to a file of
   mode `0600`, never to a command line:

   ```bash
   acpctl genome seal --content-dir /srv/models/genome \
     --output /etc/acp/genomes/gen-0.genome --key-out /etc/acp/genomes/gen-0.key
   ```

2. Start `sagvd`. It listens on the Return Path (`vault.listen_address`) under
   mutual TLS 1.3 (`vault.tls`), on the REST API behind the token of
   `http_api.bearer_token_file`, and on its health address. It does not start
   with either of the first two open to the network without authentication
   ([01](01_preflight.md), §7). `/readyz` answers when it is up:

   ```bash
   sagvd -config /etc/acp/sagvd.json
   curl -s http://127.0.0.1:9081/readyz
   ```

3. See a refusal first: it takes a minute and proves that the pins are live.
   Start a worker with the right keys and the wrong chip: the key files as they
   were before sealing, `tee.provider: "simulated"`,
   `tee.insecure_simulation: true`, and `tee.seed_path` on the `tee_seed` that
   `acp-keygen` wrote. `sagvd` logs `sagvd return-path handshake failed`, and
   the refusal is on the audit record.
4. Start the worker. It dials `vault.address` with its client certificate, and
   `genome.door.command` names the `vg_genome` door. `sagvd` logs
   `sagvd session opened`, and `TRUST_EVALUATED` is on the record:

   ```bash
   acp-compute -config /etc/acp/acp-compute.json
   ```

5. Give it a gate job, and read what came of it:

   ```bash
   TOKEN=$(cat /etc/acp/operator/api_token)
   curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     --data '{"genome":{"bundle":"gen-0.genome","key_file":"gen-0.key"},"deadline_seconds_from_now":300}' \
     http://127.0.0.1:9080/v1/jobs
   curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9080/v1/jobs/<id>
   ```

   On the runtime and the kind of processor the genome was made with, a model
   gates EXACT ([C4](../../VERIFIABLE-CLAIMS.md#c4)). On another kind it gates
   EQUIVALENT, and the verdict says so ([C5](../../VERIFIABLE-CLAIMS.md#c5)).
6. Stop both daemons and verify the log. `<kid>` is `audit_kid` of
   `sagvd identity`:

   ```bash
   acpctl audit verify --audit /etc/acp/audit/returnpath-audit.db \
     --audit-pubkey /etc/acp/operator/audit_public_key.pem --audit-kid <kid> --json
   acpctl audit query --audit /etc/acp/audit/returnpath-audit.db --limit 0 --json
   ```

   A log that does not verify stops every key release and the daemon's next
   start ([03](03_incident_response.md); [04](04_observability.md), §2).

| Step | What the reference saw | File of the record |
| - | - | - |
| The wrong chip | refused at the handshake | `results/rogue-worker.log` |
| The sealed key files, read without the chip | the worker does not start: `sealed to gcp-sev-snp, this host is simulated` | `results/rogue-sealed-worker.log` |
| The gate job | `succeeded`, `release_authorized`, EXACT at rung 0, 6 of 6 fixtures, `max_abs_err` 0, signed by the authority; 5.1 s by its own stamps | `results/job.json` |
| The log | `ok: true`, 17 events: one refusal and the sixteen of the job | `results/audit-verify.json`, `results/audit-events.jsonl` |

For any other outcome, find the line you see in the
[triage table](triage_table.md).

## 5. What to keep, and what comes next

Keep off the host:

- the key material as it was before sealing (§3, step 2). Without it, the loss
  of the host is the loss of the authority
- the audit public key, both measurements, and the tip of the verified log
- the hashes of the release, and what the checks of §1 printed

| Next | Where |
| - | - |
| The preflight checklist, every month | [01](01_preflight.md) |
| The metrics and the audit chain in your monitoring | [04](04_observability.md) |
| A failover policy, and its drill before you rely on it | [07](07_failover.md), [the drill](../CONTINUITY-DRILL.md) |
| A destination in a second cloud | [06](06_cross_cloud_restore.md) |
| The next release, verified as in §1 | [08](08_upgrading.md) |
