# gcp-sev-snp/boot-chain: what the chip and the vTPM say of a boot

On Compute Engine the chip's launch measurement is Google's firmware, and it
stays the same under another kernel. This kit shows that on one Confidential
VM over four boots, and shows what the `gcp-sev-snp-vtpm` family adds: the
verifier accepts the pinned boot and the same boot after a reboot, and refuses
another kernel on the same chip; a key file sealed to the chip and the boot
opens after the reboot and not under the other kernel
([C53](../../../../VERIFIABLE-CLAIMS.md#c53),
[ADR 0037](../../../../docs/adr/0037-the-boot-chain-on-sev-snp-without-a-paravisor.md)).

## What it needs

- A Google Cloud project with room for one `n2d-standard-4` Confidential VM
  (AMD Milan, SEV-SNP, with its vTPM) for about 15 minutes.
- `gcloud`, signed in; Go, `git` and `python3`.

## Run it

```bash
scripts/hardware-test/gcp-sev-snp/boot-chain/run.sh <project> [zone]        # us-central1-c unless given
scripts/hardware-test/gcp-sev-snp/boot-chain/decode.sh <serial> <evidence>  # again, on a saved serial capture
```

## What it does

`run.sh` builds the probe, boots the VM (Ubuntu 24.04), reads its serial
console as it grows, and deletes the VM and the bucket, also when a step has
failed.

| Boot | What happens |
| - | - |
| A | the image's first boot: captured. It grows the root partition, which moves PCR 5, so nothing is pinned or sealed yet |
| B | the same kernel: captured. A text is sealed with the chip's derived key, and with the vTPM under three PCR selections. The producer quotes, the verifier pins this boot and checks it, the chip-and-vTPM sealer seals |
| C | a plain reboot: captured. Every seal is opened, and the verifier checks the boot against B's pin |
| D | another kernel, the newest other `-gcp` build in Ubuntu's archive, made GRUB's default: the same |

A capture holds the kernel and its command line; the vTPM's EK and AK
certificates and templates; the AK, made in the endorsement hierarchy from
Google's template and compared with the key its certificate names; a quote by
it over sha256:0-14, checked with `tpm2_checkquote`; the PCRs and the event
log; and the chip's report, with REPORT_DATA = SHA-256(nonce) ||
SHA-256(AK public key).

The probe ([`probe/`](probe/)) runs the code that ships:
`tee.NewGCPSEVVTPMProducer`, `tee.NewGCPSEVVTPMVerifier`,
`tee.NewSEVSNPVTPMSealer`.

Another kernel moves PCRs 8, 9 and 10. PCRs 0 to 7 do not hold it: a seal under
those alone opens under any kernel.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-sev-snp/boot-chain`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp/boot-chain).

`run.txt`, which the kit prints at its end, has each boot's kernel, measurement
and results, the PCRs that moved between boots, and twelve checks. The run has
passed when its last line is `RESULT: PASS`. `A/` to `D/` hold the captures and
`instance.yaml` the machine. Each boot's files cross the serial console twice, and
are kept only when their SHA-256 matches. The console itself stays outside the
tree, under `.cache/vaultgenome/boot-chain` in your home directory or where
`VG_E2E_RAW_DIR` points.
