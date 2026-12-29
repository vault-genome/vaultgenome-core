# Runbook: real AMD SEV-SNP attestation (production TEE mode)

Without hardware the platform runs with the **simulated** TEE backend
(`ProviderSimulated`) — good for local testing and the `cmd/acp-demo`
walkthrough, and never silent: `sagvd`, `acp-compute` and `acp-bootstrap`
each refuse to start on it unless their config sets
`"tee": { "provider": "simulated", "insecure_simulation": true }`, and
`sagvd`'s verifier registry accepts a simulated destination only with
`"crosscloud": { "insecure_simulated_destinations": true }`. All three attest
with the chip on a SEV-SNP guest (`"tee": { "provider": "gcp-sev-snp" }`; EC2
and the vTPM's boot have runbooks of their own, named at the end of §E).
This runbook brings up **real AMD SEV-SNP**
attestation on a confidential VM, on either **GCP** or **Azure** — both proven
end to end and chained to the AMD root of trust (`ADR 0007`, `0009`;
`internal/shared/tee/{gcp,azure}_sev_snp_verify*.go`).

The verify path is identical for both clouds: parse the 1184-byte SNP report →
verify its ECDSA-P384 signature under the VCEK → chain VCEK → ASK → ARK-Milan via
the AMD KDS. The clouds differ only in **how the raw report is obtained**.

---

## A. GCP — direct SEV-SNP guest report

1. Launch an AMD-Milan confidential VM:

   ```bash
   gcloud compute instances create vg-sevsnp \
     --project <PROJECT> --zone us-central1-b \
     --machine-type n2d-standard-2 --min-cpu-platform "AMD Milan" \
     --confidential-compute-type SEV_SNP \
     --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
     --maintenance-policy TERMINATE
   ```

2. Inside the guest, request a report whose `REPORT_DATA` binds your workload
   key. (The cross-cloud protocol binds its per-handshake X25519 key by quoting
   over `kms.RecipientChallenge(pubkey, nonce)`, ADR 0009; the standalone probe
   below binds a key with the raw layout `SHA-512(pubkey_DER ‖ nonce)`.) GCP
   exposes the guest device directly, so the kernel `configfs-tsm` interface
   returns a raw report:

   ```bash
   D=/sys/kernel/config/tsm/report/vg
   sudo mkdir -p $D
   printf '<64-byte REPORT_DATA>' | sudo tee $D/inblob >/dev/null
   sudo cat $D/outblob > report.bin       # 1184-byte SNP report
   ```

   ([`runs/gcp-sev-snp/keybind/probe-vaultgenome.sh`](https://github.com/vault-genome/evidence/blob/main/runs/gcp-sev-snp/keybind/probe-vaultgenome.sh),
   run as the VM's startup script, automates the key-bind capture — through the
   `/dev/sev-guest` ioctl rather than configfs-tsm, with the nonce taken from
   the `vg-nonce` instance metadata attribute — and emits the capture over the
   serial console.)

## B. Azure — SEV-SNP via the vTPM/HCL report

Azure mediates SNP through the paravisor and the **vTPM**, so there is **no
`/dev/sev-guest`** and the `configfs-tsm` provider does not apply. The AMD-signed
report is embedded in the **HCL report** stored in vTPM NV index `0x1400001`.
The shipping daemons take this path as `tee.provider: "azure-sev-snp"`
([real-tee-azure-sev-snp.md](real-tee-azure-sev-snp.md)) — the HCL report
from the vTPM and a TPM quote by the vTPM's attestation key binding the
handshake's challenge — and, on an NCC H100 v5, as `"azure-cgpu"` (ADR
0019, [real-tee-azure-cgpu.md](real-tee-azure-cgpu.md)), which adds
NVIDIA's tokens for the GPU.

1. Launch a confidential VM (only the `jammy` CVM image is offered in East US):

   ```bash
   az group create -n vg-cvm-rg -l eastus
   az vm create -g vg-cvm-rg -n vg-sevsnp --size Standard_DC4as_v5 \
     --image "Canonical:0001-com-ubuntu-confidential-vm-jammy:22_04-lts-cvm:latest" \
     --security-type ConfidentialVM --enable-vtpm true --enable-secure-boot true \
     --os-disk-security-encryption-type VMGuestStateOnly \
     --admin-username azureuser --generate-ssh-keys --public-ip-sku Standard
   ```

2. Read the HCL report from the vTPM, with the **owner hierarchy** auth
   (`-C o`), not index auth — the index has `ownerread`; index auth or
   `-C <index>` returns `TPM_RC_BAD_AUTH`. The index is 2900 bytes, and one
   read takes it whole:

   ```bash
   sudo apt-get install -y tpm2-tools
   sudo tpm2_nvread -C o 0x1400001 -o hcl.bin
   ```

3. Extract the SNP report — it starts at offset **32** of the HCL blob (a 32-byte
   `HCLA` header precedes it; runtime data follows):

   ```bash
   dd if=hcl.bin of=report.bin bs=1 skip=32 count=1184 2>/dev/null
   ```

   Azure sets `REPORT_DATA` to bind the HCL **runtime data** (the vTPM AK), not an
   arbitrary key; the daemons bind the handshake's challenge through that AK, with
   a TPM quote. The report is genuine (`version 3`, `signing_key = VCEK`,
   `mask_chip_key = 0`).

---

## C. Verify the report chains to AMD

Two tests run the real verifier against committed captures; where each looks
for its input differs:

- **Azure** — `TestRealSEVSNP_VerifiesGenuineAzureReport` reads
  [`runs/azure-sev-snp/live/report.bin`](https://github.com/vault-genome/evidence/blob/main/runs/azure-sev-snp/live/report.bin). It takes the
  VCEK and cert chain from `vcek.bin` and `cert_chain.pem` next to the report,
  and if they are missing fetches them from AMD KDS and writes them there (with
  `-short` and no cache it skips).
- **GCP** — `TestRealSEVSNP_VerifiesGenuineHardwareReport` reads the first
  directory, in lexical order, matching
  `report-vaultgenome.bin` of each run in [`runs/gcp-sev-snp/keybind`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp/keybind),
  and from the same directory `cert-VCEK.bin`, `kds-vcek-cert_chain.pem`,
  `x25519-pub.der` and `vg-nonce.hex` — the files the probe above produces. It
  runs offline and also checks `REPORT_DATA = SHA-512(pubkey ‖ nonce)`.

```bash
go test ./internal/shared/tee/ -run 'TestRealSEVSNP_VerifiesGenuine' -v
```

A PASS means the report parsed, its signature verified under the genuine VCEK,
and the VCEK chained to AMD ARK-Milan — real hardware attestation, not the
simulator. (The committed captures for GCP and Azure already prove this
offline.)

## D. Run the key-release destination on real SEV-SNP

`acp-bootstrap` requests its reports through configfs-tsm (Linux 6.7 or later,
e.g. the Ubuntu 24.04 image in section A), so on a SEV-SNP Confidential VM of
Google Cloud it attests with the chip instead of the simulator. On Azure it
reads the report from the vTPM (section B) as `"azure-sev-snp"`, or as
`"azure-cgpu"` with the H100; on EC2 it is `"aws-sev-snp"`. On Google Cloud:

```json
"tee": { "provider": "gcp-sev-snp", "workload_descriptor": "acp-bootstrap-destination-v1" }
```

No seed is configured — the chip signs. `acp-bootstrap identity -config …` then
prints the guest's 48-byte launch measurement. On the source, register the
family in `sagvd`'s verifier registry with the AMD chain the VCEK must chain to
(AMD KDS serves it at `/vcek/v1/Milan/cert_chain`; the committed capture in
[`runs/gcp-sev-snp/keybind`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp/keybind) holds a copy):

```json
{ "verifiers": [ {
  "provider": "gcp-sev-snp",
  "expected_measurement_hex": "<measurement_hex from acp-bootstrap identity>",
  "amd_cert_chain_path": "/etc/acp/crosscloud/amd-milan-cert_chain.pem",
  "vcek_cache_dir": "/var/lib/acp/vcek-cache",
  "min_reported_tcb": 0,
  "sev_snp": { "chip_ids": [ "<chip_id_hex from the destination's record>" ] }
} ] }
```

`sev_snp` is optional (ADR 0033). Without it the verifier holds the chip to
every SEV-SNP bulletin of AMD's that prints a value a report shows, as the
bulletins stood on the day they were read
(`docs/compliance/sev-snp-tcb-floors.md`; `identity` prints `sev_snp_policy`
with that day): the versions of the boot loader, the SNP firmware and the
microcode, in the current, reported, committed and launch TCB; the bits of the
mitigation vector, current and at launch; `ALIAS_CHECK_COMPLETE` and `ECC_EN`
of the platform. It also refuses a guest policy with a migration agent. A
refusal names every bulletin asked for whose fix the report does not show.
`accept_without` names the bulletins a chip is accepted without; every other
one still holds.
`tcb_floor_by_variant` puts a version of your own in the place of the
bulletins' for the chips of one variant and each component it names:
`{"Genoa": {"microcode": 92}}`. `tcb_floor` does it for every chip at once, and
AMD counts the versions of each line apart, so it is for a destination whose
chips are all of one line. Either needs `accept_below_bulletin: true` where it
is below theirs. The records say which floor a chip was held to and what it was
accepted without. `chip_ids` names the only chips the destination may be;
`require_smt_disallowed`, `require_iommu_write_safe` and
`require_page_swap_disable` add the predicates their names say. A chip the
table does not name (a stepping AMD has not printed a floor for) is refused
unless `tcb_floor` names both its `snp` and its `microcode`; a report older than
version 3 names no chip at all, and is always refused.

`vcek_cache_dir` keeps every VCEK fetched from AMD KDS (`<chip id>-<tcb>.der`),
checked against the pinned chain on every use like a fresh one. A host that
will lose its route to KDS fills it first — `acpctl tee prefetch --config
<daemon config>` verifies this host's own report as the peer verifier would,
with KDS reachable — and `acpctl tee cache-status --config` says what is
there and until when ([air_gap.md](air_gap.md)).

Set `vcek_cache_dir`: AMD KDS answers bursts with HTTP 429, and every
`crosscloud-restore` run is a new process. With the cache each chip's VCEK is
fetched once; a cached certificate is still checked against the pinned chain on
every use. The verifier waits out a 429 a few times (honouring `Retry-After`)
before failing closed.

and put the same measurement on the allow-list under `"gcp-sev-snp"`. The
verifier fetches each chip's VCEK from AMD KDS, checks
the ECDSA-P384 signature and the VCEK → ASK → ARK chain, and refuses a report
that is not VCEK-signed, comes from a DEBUG-enabled guest, was requested at a
VMPL other than 0, carries a TCB below `min_reported_tcb`, shows no fix for one of
AMD's bulletins the policy does not accept it without (ADR 0033), allows a
migration agent,
comes from a chip `chip_ids` does not name, or does not bind the ADR 0009
key-binding challenge; what it read is on the record (`sev_snp` in the detail).

With a `genome` section in its config (`bundle_dir`, `restore_dir`; see
[06](../06_cross_cloud_restore.md)) the SEV-SNP destination also restores a
sealed genome by itself once its key arrives, and has the chip sign a receipt
that `sagvd crosscloud-confirm` verifies before recording the restore
(ADR 0011).

This exact configuration has run end to end on a GCP SEV-SNP Confidential VM —
release to the attested guest, the guest restoring the genome and the chip
signing the receipt `crosscloud-confirm` accepted, and refusal once the guest
is off the allow-list or under an operator stop:
[`scripts/hardware-test/gcp-sev-snp/keyrelease-e2e/`](../../../scripts/hardware-test/gcp-sev-snp/keyrelease-e2e/README.md)
(`run.sh <project>` reproduces it).

## E. Run the Return Path on real SEV-SNP

`sagvd` and `acp-compute` attest with the chip the same way (ADR 0014). Each
names its own provider and pins the other's launch measurement:

```json
"tee": {
  "provider": "gcp-sev-snp", "workload_descriptor": "sagvd-v1",
  "peer": { "provider": "gcp-sev-snp",
            "measurement_path": "/etc/acp/pins/worker.measurement",
            "amd_cert_chain_path": "/etc/acp/crosscloud/amd-milan-cert_chain.pem",
            "vcek_cache_dir": "/var/lib/acp/vcek-cache" } }
```

`sagvd identity` and `acp-compute identity` print each side's 48-byte
`tee_measurement_hex`; write the bytes to the other side's
`tee.peer.measurement_path` (48 raw bytes). No seed, no attestation key file:
the chip signs, and the verifier fetches the VCEK from AMD KDS (cached in
`vcek_cache_dir`), checks the ECDSA-P384 signature, the VCEK → ASK → ARK
chain, no DEBUG, VMPL 0, the TCB floor, and REPORT_DATA binding the
handshake's transcript challenge. A peer whose Evidence does not verify never
receives a job, and the refusal is on `audit.log_path`. A site that runs one
RATS Verifier for its estate can delegate this appraisal to it and keep the
pin here — `tee.peer.verifier.mode: rats`,
[delegated-verifier.md](delegated-verifier.md).

This exact configuration has run end to end on a GCP SEV-SNP Confidential VM
— both daemons on the chip, the real `vg_genome` door, a genome fine-tuned on
the guest, a signed verdict and a verified audit log:
[`scripts/hardware-test/gcp-sev-snp/returnpath-e2e/`](../../../scripts/hardware-test/gcp-sev-snp/returnpath-e2e/README.md)
(`run.sh <project>` reproduces it).

The SEV-SNP sealer is real since ADR 0016: a key the firmware derives for
this chip, launch measurement and guest policy (`SNP_GET_DERIVED_KEY` on
`/dev/sev-guest`), which seals the authority's escrow key (`sagvd
escrow-provision`) and, since ADR 0023, every secret file the daemons
read — seeds, TLS keys, tokens (`sagvd seal-keys`, `acp-compute
seal-keys`, `acp-bootstrap seal-keys`, `acpctl sentinel seal-key` — run
once after provisioning; the kits do).

The registry and the daemons take these families too: Intel TDX
([real-tee-tdx.md](real-tee-tdx.md)), SEV-SNP with the boot held to the vTPM
([real-tee-gcp-sev-snp-vtpm.md](real-tee-gcp-sev-snp-vtpm.md)), EC2
([real-tee-aws-sev-snp.md](real-tee-aws-sev-snp.md)), the Azure SEV-SNP
Confidential VM ([real-tee-azure-sev-snp.md](real-tee-azure-sev-snp.md)) and
the Azure confidential GPU VM
([real-tee-azure-cgpu.md](real-tee-azure-cgpu.md)). An AWS Nitro enclave is a
destination of a key release and nothing else (`acp-bootstrap`), and Intel SGX
is refused.

## Cleanup (cost hygiene)

Confidential VMs bill per hour — destroy them after capture:

```bash
gcloud compute instances delete vg-sevsnp --zone us-central1-b --quiet     # GCP
az group delete -n vg-cvm-rg --yes --no-wait                               # Azure
```

---

_Document history: 2026-09-14 — checked line by line against the code; commands and names the binaries do not have were removed._
