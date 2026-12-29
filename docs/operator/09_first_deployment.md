# First deployment

**When to read this:** before the first deployment of a release on a real
host. **Who:** the Vault operator, with the compute-plane operator for the
worker host. **What it gives:** a deployment whose every step is compared
with the reference deployment the project keeps — a signed release,
verified, run on real SEV-SNP and recorded — so that the first deployment
has something to be measured against, not only instructions to follow.

The reference is `scripts/hardware-test/release-deploy/`: one command
downloads a release's assets, verifies every signature, the SLSA provenance
and the tag, rebuilds the binaries from the tag and requires the hashes to
equal the released files, then runs the Return Path on a fresh SEV-SNP
Confidential VM with the released daemons and records what the guest did.
Its record of `v0.15.0` is
[`runs/release-deploy/20261129T222448Z`](https://github.com/vault-genome/evidence/tree/main/runs/release-deploy/20261129T222448Z)
— nothing from the source tree: the key helper, the worker package and
the AMD chain are the release's too; the numbers below are that record's
(the record of `v0.7.0`, the first of this kind, is
[`runs/release-deploy/20261021T164732Z/README.md`](https://github.com/vault-genome/evidence/blob/main/runs/release-deploy/20261021T164732Z/README.md)). A first deployment that reproduces them is on the
reference path; one that does not has found something worth stopping for.

---

## 1. Verify the release before it runs anywhere

Nothing from a release runs until its assets verify. Download all the
assets of the release — 245 for 0.15.0: the five binaries, their five
`-fips` variants on the certified module, the tools for the other
platforms (`acpctl` and `acp-keygen` for five, and the console
`vgconsole` for those and Linux x86-64), the worker package, the Python
distribution's wheel and sdist, an SBOM of each, a signature, a
certificate and a Sigstore bundle for each artifact and each SBOM, the
checksums list with its three, the SLSA provenance, and the images job's
eight — the list of the four images with its three signature files and
the four image SBOMs; 197 for 0.12.0 to 0.14.0, 97 for 0.11.0, 55 for
0.7.0, 49 before the images, 37 for 0.4.2, which has no bundles — to a
clean machine. First the whole download against the signed
list — `sha256sum -c checksums-<tag>.txt`, every binary, the package,
the wheel and the sdist `OK` — then, for the list itself and for each of
`sagvd`, `acp-compute`, `acpctl`, `acp-bootstrap`, `acp-keygen`, each
`-fips` variant, each `<tool>-<os>-<arch>`, the worker package
`genome-worker-<tag>.tar.gz`, the wheel and the sdist:

```bash
cosign verify-blob --signature sagvd.sig --certificate sagvd.cert \
  --certificate-identity-regexp '^https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com sagvd
slsa-verifier verify-artifact sagvd --provenance-path multiple.intoto.jsonl \
  --source-uri github.com/vault-genome/vaultgenome-core --source-tag v0.15.0
```

and the same `cosign verify-blob` for each `*.sbom.spdx.json` with its
`.sbom.sig` and `.sbom.cert`. The bundle checks the same thing from one
file, and does it with no route at all when the Sigstore trust root is a
file beside it (`cosign initialize` on a connected machine fetches it
into `~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json`;
carry it in): `cosign verify-blob --new-bundle-format --bundle
sagvd.sigstore.json --trusted-root trusted_root.json` with the same two
identity flags — the check an air-gapped site runs
([runbooks/air_gap.md](runbooks/air_gap.md)); not `--offline`, which on
cosign 2.6.5 still reaches for the TUF mirror. Then the tag, against the
keys pinned on `main`, never against keys in the tagged tree:

```bash
git -c gpg.ssh.allowedSignersFile=.github/allowed_signers verify-tag v0.15.0
```

| Check | What the reference saw for `v0.15.0` | Where |
| - | - | - |
| the signed list | `checksums-v0.15.0.txt` verified like any asset, then `sha256sum -c`: 29 of 29 artifacts `OK` (the twenty-six binaries, the package, the wheel, the sdist; 23 for `v0.14.0`) | `verify/checksums.txt` |
| cosign, artifacts and SBOMs | fifty-nine `Verified OK` from the pairs, and the same fifty-nine from their Sigstore bundles with `--trusted-root` and the network denied (forty-seven for `v0.14.0`, twenty-two for `v0.11.0`, twelve for `v0.7.0`, eight for `v0.4.1`, which had four artifacts) | `verify/cosign.txt`, `verify/cosign-bundle-nonet.txt` |
| slsa-verifier, the artifacts | thirty `PASSED: SLSA verification passed` (twenty-four for `v0.14.0`, eleven for `v0.11.0`, six for `v0.7.0`, four for `v0.4.1`) | `verify/slsa.txt` |
| the tag | `Good "git" signature` with the ED25519 key of `.github/allowed_signers` | `verify/tag.txt` |
| the assets' hashes | 245 lines — the sixteen tools for the other platforms' 128, the Python distribution's 16 and the checksums list's four among them (197 for `v0.14.0`, 97 for `v0.11.0`, 55 for `v0.7.0`, 49 for `v0.6.0`, 37 for `v0.4.2`, 25 for `v0.4.1`) | `verify/assets.sha256` |
| rebuilt from the tag on another machine | every sha256 equal to the released file's: the five binaries, their five `-fips` variants (`GOFIPS140=v1.0.0`), the sixteen tools for the other platforms (`acpctl`, `acp-keygen` and the console), the worker package repacked with GNU tar and GNU gzip, and the wheel and the sdist by `scripts/build_python_dist.sh` | `verify/rebuild.txt` |
| uploaded to the guest | five files, every one a release asset: `sagvd`, `acp-compute`, `acpctl`, `acp-keygen` (as `keygen`) and the worker package; the AMD chain fetched on the guest by the released `acpctl` and checked against the pinned root (`results/amd-chain.txt`) | `verify/uploaded.sha256`, `verify/tools.txt` |

The hashes in `verify/assets.sha256` are the hashes of the files you
downloaded, or you have different files. The rebuild is the release
procedure's §5.4 ([05](05_release_procedure.md)); the kit does it by
itself, and an operator with a Go toolchain can repeat it from a checkout
of the tag. `docs/security/supply_chain.md` says what each check proves.
If you have a GCP project, run the kit itself and compare its record with
the one in the tree:

```bash
./scripts/hardware-test/release-deploy/run.sh <gcp-project> v0.15.0
```

About fifteen minutes and one `n2d-standard-4`, created and deleted by the
run.

## 2. Choose the host

The daemons attest with the TEE they run on, and refuse to run on hardware
they cannot attest. What a release can run on today
([KNOWN_ISSUES.md](../../KNOWN_ISSUES.md) #1):

| Host | `tee.provider` | Proven by |
| - | - | - |
| GCP `n2d` Confidential VM, AMD SEV-SNP (Milan) | `gcp-sev-snp` | the reference deployment; `gcp-sev-snp/returnpath-e2e`; the failover drills (C8, C14, C22, C24, C25) |
| GCP `n2d` Confidential VM, AMD SEV-SNP with the boot in the guest's vTPM | `gcp-sev-snp-vtpm` | C53 |
| EC2 `m6a`, `c6a` or `r6a` started with AMD SEV-SNP (the provider's VLEK) | `aws-sev-snp` | C58; the button, C59 |
| Azure `DCas_v5` Confidential VM, AMD SEV-SNP under the paravisor | `azure-sev-snp` | C36, C54; the button, C57 |
| GCP `c3` Confidential VM, Intel TDX | `gcp-tdx` | `gcp-tdx/returnpath-e2e` (C15); a TDX authority with its escrow key in the vTPM (C23) |
| Azure NCC H100 v5, AMD SEV-SNP (Genoa) + the confidential H100 | `azure-cgpu` | `azure-cgpu` (C17, C20, C26), `failover-cgpu` (C18) |

A daemon on a Linux confidential VM need not name its hardware:
`tee.provider: "auto"` reads which family the kernel's configfs-tsm
serves (`sev_guest`, told from Google's on EC2 by the machine's DMI vendor,
or `tdx_guest`), or on Azure the HCL report in the vTPM, when the
configuration is loaded, and runs as that family — its identity, its logs
and its audit records name it, and the start log names the kernel's answer.
The family names `sev-snp` and `tdx` are accepted beside the names above
(ADR 0025).
The peer's provider is still named: a pin says what the other side must
be.

A simulated TEE runs anywhere and is for development: both daemons refuse
to start with it unless the config says `tee.provider: "simulated"` with
`tee.insecure_simulation: true`, and a first deployment on real hardware
sets neither. Intel SGX is measured by its kit
(`scripts/hardware-test/azure-sgx`) and refused by the daemons' verifier
registry. An AWS Nitro enclave runs neither daemon: it is a destination of a
key release, with `acp-bootstrap` in it (`aws-nitro`, C49–C52). An Azure
SEV-SNP Confidential VM without a GPU
attests as `azure-sev-snp` ([runbooks/real-tee-azure-sev-snp.md](runbooks/real-tee-azure-sev-snp.md)).

The worker host needs Python 3.12 and the worker package from the release
(`genome-worker-<tag>.tar.gz`: `vg_genome`, its locks and examples), with
the runtime from the hash-pinned locks inside it — `requirements-ci.lock` from PyPI,
then the torch wheel for the host from the PyTorch index that carries it
(`requirements-torch-cpu.lock`; a GPU host adds the CUDA libraries and the
cu126 wheel from their own locks), each lock from its own index with
`pip --require-hashes --only-binary=:all:` — and the public base model the
genome names, at the pinned revision, on local disk. The reference guest
installed the runtime in 84 s (`results/timeline.txt`); on a fresh image
that step is the package mirror's to decide, which is why a standby that
matters keeps its runtime installed.

## 3. Prepare the host

In the order the reference guest script does it
(`scripts/hardware-test/gcp-sev-snp/returnpath-e2e/cvm-returnpath.sh`):

1. **The chip is reachable.** On SEV-SNP, `configfs-tsm` is mounted and
   `/dev/sev-guest` exists; on TDX, `/dev/tdx_guest`; on the Azure host, the
   vTPM's HCL report at NV index `0x1400001`. The real-TEE runbooks
   ([SEV-SNP](runbooks/real-tee-sev-snp.md), [TDX](runbooks/real-tee-tdx.md),
   [Azure cGPU](runbooks/real-tee-azure-cgpu.md)) show the report chained
   to the vendor's root before anything else is trusted.
2. **Provision — one command, or by hand.** On Google Cloud the whole
   of this page is one button: [`deploy/gcp`](../../deploy/gcp/README.md)
   verifies the release as §1 does, creates the Confidential VM, and its
   guest does §3 and §4 with `acpctl provision` and leaves both daemons
   running as services, the record in hand. By hand, `acpctl provision --out
   /etc/acp --provider <family> --fetch-amd-chain <milan|genoa|turin>
   --door-python <python> --base-model <dir> --worker-package <dir>`
   does steps 2 and 3 with the release's own binaries (found beside
   `acpctl`, in `--bin-dir`, or on PATH): `acp-keygen` writes the secrets
   tree, the two configurations are written for the family named
   (`gcp-sev-snp`, `aws-sev-snp`, `gcp-tdx`, `azure-sev-snp`, `auto`, or
   `simulated` with `--insecure-simulation`; `gcp-sev-snp-vtpm` and
   `azure-cgpu` are set up by their runbooks), each daemon's `identity`
   reads its measurement from the hardware and the other side pins it, the
   operator's copy of the REST token and the audit public key go under
   `<out>/operator/`, and each daemon's `seal-keys` seals its key files in
   place; `<out>/provision.json` records what was written and learned
   (never a secret), and `<out>/sagvd.json`, `<out>/acp-compute.json` are
   the configurations to start the daemons with. (`--fetch-amd-chain` and
   `--fetch-own-amd-chain` are for AMD's chips: they are refused for a side
   that is on TDX.) **Keep the keys before they are sealed.** From then on
   the host holds the only copy of the authority's keys: no other host opens
   it (but on EC2, where any of the same launch measurement does), and where
   the vTPM is the sealer neither does this one after a new kernel. To be
   able to bring the same authority back
   ([disaster recovery](runbooks/disaster_recovery.md), scenario 4), pass
   `--skip-seal`, copy `<out>/secrets/` to your safe off the host, and then
   run the `seal-keys` commands that `provision.json` lists under `next`.
   That is both daemons on one host.

   **Two hosts are three commands** (ADR 0028; across two clouds and two
   chips on real hardware: C39): on the authority's host `acpctl
   provision authority --out /etc/acp --provider <family>
   --worker-provider <the worker's family> --vault-listen 0.0.0.0:9443
   --vault-address <this host>:9443 --fetch-amd-chain <the worker's
   product> --fetch-own-amd-chain <this chip's product>` writes
   everything but the worker's pin and `/etc/acp/worker-bundle.tar` — the
   worker's secrets, the CA, the authority's measurement and chain under
   a manifest of hashes; the worker's secrets then leave the authority's
   host. Carry the bundle to the worker's host once, over a channel you
   trust, and run `acpctl provision join --bundle worker-bundle.tar --out
   /etc/acp --door-python <python> --base-model <dir> --worker-package
   <dir>`: it refuses a bundle that does not match its manifest or a host
   of another family than the authority named, writes
   `acp-compute.json` for the authority the bundle names, reads the
   worker's identity from its chip into `/etc/acp/acp-compute-identity.json`
   and seals its key files; delete the bundle. Carry the identity back and
   run `acpctl provision pin-worker --out /etc/acp --identity
   acp-compute-identity.json`; the deployment is complete, and `sagvd`
   started after it admits the worker at the first handshake (pins are
   read at start). By hand, the same steps
   are (the command on real SEV-SNP is C37, kit
   `scripts/hardware-test/gcp-sev-snp/provision-e2e`): provision the key
   material with the release's `acp-keygen`
   (`acp-keygen -out <dir> -private`; stdlib-only, signed and attested like
   the daemons): the private CA and the two TLS identities, the session
   sealing key, the signing keys, the REST token, the worker registry
   (`deploy/compose/README.md` lists every file). The signing keys are
   Ed25519 unless `-signature-suite ecdsa-p384-sha384` or `ml-dsa-87` is
   passed (ADR 0031); a deployment on another suite names it in both
   daemons' configs as `keys.<name>.suite`, and the key files are the
   suite's form under the same names. The AMD chain the
   verifiers need comes from `acpctl tee fetch-amd-chain --product
   <milan|genoa|turin> --out <file>`, which verifies it against the roots
   the binary pins before writing it (ADR 0024). Where the cloud chooses
   the chip a machine gets, as Azure does, name every product line it may
   be of (`--product milan,genoa`): one file holds their chains, and each
   chip is held to its own. On Azure pass `acpctl provision` also
   `--accept-without`, with the AMD bulletins whose fixes its hosts do not
   show yet: the verifier refuses the chip otherwise ([the chip Azure
   gives](../../deploy/azure/README.md#the-chip-azure-gives)). A host that will lose its route to the
   vendors fills its verifiers' caches now — `acpctl tee
   prefetch --config <daemon config>` for each daemon, `acpctl tee
   cache-status` for what is there and until when
   ([runbooks/air_gap.md](runbooks/air_gap.md)). Then seal the key files
   in place on the host — `sagvd seal-keys`, `acp-compute
   seal-keys` (ADR 0023): each file is sealed to the chip's derived key on
   SEV-SNP (on EC2 the fleet's, which every guest there of the same launch
   measurement and guest policy derives: [KNOWN_ISSUES](../../KNOWN_ISSUES.md)
   19), to the vTPM on TDX and on the Azure host, and opened at start;
   `tee.sealer` chooses — `auto` takes the TEE's own key where there is
   one and the TPM 2.0 otherwise, `tpm2` takes the host's TPM on any
   hardware — and every sealed file names the sealer it was made with
   (ADR 0025, step 1b).
   A plaintext escrow key is refused on a hardware TEE; `sagvd
   escrow-provision` makes it sealed (ADR 0016).
3. **Identities and pins.** `sagvd identity -config sagvd.json` and
   `acp-compute identity -config worker.json` read each daemon's launch
   measurement from the chip; each goes into the other's
   `tee.peer.measurement_path`, with the vendor chain the provider needs
   (the AMD chain of each product line the chip may be of, Intel's PCS
   cache, NVIDIA's key set). `sagvd identity` also prints the audit public key
   (`audit_public_key_pem`): keep it off the host — it is what an auditor
   verifies the log with.
4. **A genome to gate.** Seal one with `acpctl genome seal --content-dir
   <genome> --output <bundle> --key-out <key file>`; the key file is `0600`
   and never on a command line. The reference sealed a tiny fine-tune made
   on the guest (10 s); a real model's genome seals the same way (C1–C4).

## 4. Start it, and prove it the way the reference did

1. **`sagvd`** with its config: the Return Path on `vault.listen_address`
   under mutual TLS 1.3 (`vault.tls`), the REST API with its bearer token
   (`http_api.bearer_token_file`), the health listener, `genome.bundle_dir`,
   `audit.log_path`, and `queue.path` for the job store a restart resumes
   from (ADR 0026) — with the bounds `acpctl provision` writes: segments
   of the audit log and a window on finished jobs (ADR 0027). Off loopback it refuses to start with either listener
   unauthenticated ([01](01_preflight.md) §8). `GET /readyz` answers once
   it is up.
2. **The refusal first.** Before the real worker, the reference starts a
   worker that is *not* the pinned identity — the same certificate and
   sealing key, a simulated TEE in place of the chip — and expects it
   refused at the Return Path handshake with the refusal on the record
   (`results/rogue-worker.log`: refused after 1 s; `sagvd return-path
   handshake failed` in the log). A first deployment can do the same; it
   costs a minute and proves the pins are live.
3. **`acp-compute`** with its config: `vault.address`, its client
   certificate, `genome.door.command` naming the `vg_genome` door with
   `--base <base model dir>` and the device. The handshake succeeds when
   both pins match (`sagvd` logs the admission; `TRUST_EVALUATED` on the
   audit record).
4. **A gate job** over the REST API:

   ```bash
   curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     --data '{"genome":{"bundle":"gen-0.genome","key_file":"gen-0.key"},"deadline_seconds_from_now":300}' \
     http://127.0.0.1:9080/v1/jobs
   curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9080/v1/jobs/<id>
   ```

   The reference's `results/job.json`: `status: succeeded`, decision
   `release_authorized`, gate **EXACT** at rung 0, 6 of 6 fixtures,
   `max_abs_err` 0, the verdict signed by the authority's key; 6.5 s from
   submission to the sealed audit event. A genome of a real model on the
   pinned runtime gates EXACT (C4); across hardware it gates EQUIVALENT and
   the verdict says which (C5, [KNOWN_ISSUES.md](../../KNOWN_ISSUES.md) #13).
5. **The record.** Stop both daemons and verify the log with the key from
   step 3.3:

   ```bash
   acpctl audit verify --audit <audit.log_path> --audit-pubkey audit.pem --audit-kid <keys.audit_signing.kid> --json
   acpctl audit query --audit <audit.log_path> --limit 0 --json
   ```

   The reference: `ok: true`, 17 events — the refusal of the worker that is
   not the pinned identity, then the sixteen of the job —, every decision in
   order (`results/audit-verify.json`, `results/audit-events.jsonl`). A log
   that does not verify stops every key release and the daemon's next start
   ([03](03_incident_response.md), [04](04_observability.md) §2).

## 5. What to keep, and what comes next

Keep, off the host: the key material as it was before it was sealed (§3
step 2: without it the loss of the host is the loss of the authority), the
release's hashes and your verification output (§1), the audit public key,
the two measurements, the verified audit log's tip. The last four are what
the next person compares with.

Then: the preflight checklist monthly ([01](01_preflight.md)); the metrics
and the audit chain in your monitoring ([04](04_observability.md)); the
failover policy and its drill before you rely on it
([07](07_failover.md), `docs/CONTINUITY-DRILL.md`); a cross-cloud destination
when a second cloud is wanted ([06](06_cross_cloud_restore.md)); the next
release along [08](08_upgrading.md), verified as in §1 before it runs.
