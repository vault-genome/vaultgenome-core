# Upgrading

Which releases are supported, what changed between them that an operator
has to act on, and how to move a deployment from one to the next. The
per-release facts come from [`CHANGELOG.md`](../../CHANGELOG.md), whose
"Compatibility" paragraphs are the authority; this page is the operator's
index of them.

## What is supported

While the major version is 0, the latest release is the supported one:
fixes land on `main` and ship in the next release, nothing is backported
to an older minor. An operator on an older release upgrades along this
page; the formats below make that a binary swap so far, not a migration.

## The compatibility ledger

| Release | Bundle format | Audit schema | Policy schema | What an operator must know |
| - | - | - | - | - |
| 0.1.0 (2026-09-14) | genome v3 | v6 | v1 | first release; `release_decision` schema v1 |
| 0.2.0 (2026-09-17) | v3, unchanged | v6, unchanged; two new optional payload fields (`peer_detail`, `destination_detail`) | unchanged | `release_decision` is schema v2, a v1 decision is a valid v2 decision. New config fields are optional (`tee.sev_guest_device`, `tee.vtpm_seal_pcrs`, `gpu_policy.revocation`, `gpu_policy.ocsp_url`, `runtime.max_payload_bytes`); `gpu_policy.evaluation: "own"` is admitted. Key files may be sealed (`vault-genome/sealed-secret/v1`), bare files still load. **Return Path frame cap 16 MiB → 128 MiB: both ends of a Return Path must run 0.2.0 or later for a genome over 16 MiB.** Go directive 1.26. |
| 0.2.1 (2026-09-17) | unchanged | unchanged | unchanged | fixes only |
| 0.3.0 (2026-09-17) | unchanged | unchanged | unchanged | the code of 0.2.1 under the module path `github.com/vault-genome/vaultgenome-core`: `go install` paths change, nothing else. The 0.3.0 tag has no release assets (the pipeline failed on it; the tag stays, 0.3.1 explains) |
| 0.3.1, 0.3.2 (2026-09-17) | unchanged | unchanged | unchanged | release pipeline fixes; signatures on cosign 2.x (`KNOWN_ISSUES.md` #15) |
| 0.4.0 (2026-10-14) | unchanged | unchanged | unchanged | Go 1.27.2; the worker's Python runtime is torch 2.14.1 / transformers 5.19.0, installed by hash from two locks; the integer door reads a config's rotary base with no default. A deployment that raises the worker runtime re-measures its fidelity record before it relies on EXACT (`KNOWN_ISSUES.md` #14) |
| 0.4.1 (2026-10-15) | unchanged | unchanged | unchanged | hardening and evidence; no operator action |
| 0.4.2 (2026-10-15) | unchanged | unchanged | unchanged | **The AMD roots are pinned in the binary (ADR 0024):** `amd_cert_chain_path` must end in ARK-Milan, ARK-Genoa or ARK-Turin, or `sagvd` and `acp-compute` refuse to start — a chain taken from AMD KDS or Azure THIM is unaffected; `acpctl tee fetch-amd-chain` writes one. A release has 36 assets: five binaries (`acp-keygen` is new; the former `deploy/compose/keygen` module is gone, `make demo-certs` runs the binary) and the worker package `genome-worker-<tag>.tar.gz`, each signed, with an SBOM and in the provenance; verification commands cover six artifacts (README, `05_release_procedure.md` §5) |
| 0.4.3 (2026-10-16) | unchanged | unchanged | unchanged | **New configuration keys, all optional:** `queue.path` (ADR 0026: the job store on disk — a job in flight survives a restart and, in the replica, a lost host; without it the queue is in memory as before), `tee.provider: "auto"` (ADR 0025: the family from the kernel's configfs-tsm), `tee.sealer` (`auto`, the default, is what earlier releases did — the chip's derived key on SEV-SNP, the vTPM on TDX and Azure; `tee` and `tpm2` are new choices; every sealed file now names its sealer, and a file from before opens as it did). **A release has 48 signed assets and the provenance:** a Sigstore bundle (`<asset>.sigstore.json`, the new bundle format) beside each `.sig` + `.cert`; where there is no route, verify with `cosign verify-blob --new-bundle-format --bundle … --trusted-root trusted_root.json` (`09_first_deployment.md`, `runbooks/air_gap.md`), not `--offline`. New `acpctl tee prefetch` and `cache-status` for a host that will lose its route (`runbooks/air_gap.md`); the authority-loss drill's numbers are in the DR runbook's scenario 4. |
| 0.5.0 (2026-10-16) | unchanged | unchanged | unchanged | **The Return Path wire is 1.1 (ADR 0025, step 2a): both daemons move together** — a 1.0 peer is refused at the first frame, naming both versions; the evidence fields carry a RATS record with the family's media type. **New configuration keys, all optional:** `runtime.max_sessions` (sessions in parallel; 1 as before), `tee.peer.verifier` (`mode: rats` delegates the appraisal to a Verifier; `builtin` as before), `tee.provider` / `tee.peer.provider` `azure-sev-snp` (an Azure SEV-SNP Confidential VM without a GPU; the vTPM is its sealer). `acpctl provision` stands up a deployment. Files sealed by 0.4.x open as before; the audit chain reopens on the same store and keeps only its tip in memory; the authority's memory no longer grows with the jobs served (KNOWN_ISSUES #18), the two bbolt files on disk do (48–52 KB a job, nothing rotates them yet). |
| 0.6.0 (2026-10-17) | unchanged | **v7** — one kind added (`AUDIT_SEGMENT_CLOSED`, ADR 0027), no field changed: the first change of the audit schema since 0.1.0; a chain from any earlier release verifies under 0.6.0, and a chain 0.6.0 wrote verifies under an earlier `acpctl` (hashes and signatures do not depend on the kind, which it reports as a name it does not know) | unchanged | **New configuration keys, all optional and off:** `audit.segment_events`, `audit.segment_max_age_seconds`, `audit.archive_dir` (ADR 0027: the live audit file closes into archived segments, which the daemon never deletes; `acpctl audit verify --archive-dir`, `--from-tip`; `query`, `status` and `lineage` read the archives), `queue.retain_finished_seconds` (finished jobs expire from the job store; the store is indexed once, when 0.6.0 first opens it). `acpctl provision` writes them (100 000 events or a day; thirty days); `acpctl provision authority\|join\|pin-worker` stands a deployment up across two hosts (ADR 0028). `acpctl` opens audit logs read-only, and a mistyped `--audit` path is refused rather than created. Files sealed by 0.5.0 open as before; the Return Path wire stays 1.1. |
| 0.7.0 (2026-10-21) | unchanged | unchanged (v7; the `KEY_RELEASE_AUTHORIZED` payload gains `crypto_profile` and its `delivery_mode` is the suite id) | unchanged | **Both daemons move together (ADR 0029):** the cross-cloud wire is schema 2 — `kem_suites` in the handshake request, `recipient_key_suite` in the answer, `suite` beside each wrapped key in the token — and a request or an answer that names no suite is refused; a 0.6.x authority and a 0.7.0 destination, or the reverse, release nothing. The escrow documents are v2 and name their suite; the v1 envelopes, sealed keys and recovery envelopes of earlier releases still open with the same X25519 key, and raw 32-byte key files still read. New configuration section `crypto` on both daemons (`profile`: `general` by default — X25519 written, every suite accepted; `fips`; `cnsa`; `kem_suites` narrows); `acpctl escrow keygen`/`recovery-keygen` take `--suite` and write PEM private keys; `acpctl escrow recover` prints a PEM; `sagvd identity`, `acp-bootstrap identity` and `sagvd crosscloud-restore` report the profile and the suite. Under `general` a deployment behaves as before, with the suite on its records |
| 0.6.1 (2026-10-21) | unchanged | unchanged | unchanged | Go 1.27.3 (GO-2026-6809); the release carries two container images signed by digest — `deploy/compose/README.md` says how to run them and what a container needs to reach the chip (root, the whole configfs, `apparmor=unconfined`, the two devices); the RATS Verifier client speaks TLS 1.3 only, a Verifier capped at 1.2 gets `verifier_unavailable`; the `verify` role of `vg_tee_attestation_*` is labelled with the peer's family (a dashboard that read the daemon's own family there changes); `tee.provider: auto` works on an Azure confidential VM |
| 0.8.0 (2026-10-21) | **v4** — the module-generated 12-byte nonce stored before each segment, the segment's index and last flag in the additional data; v3 bundles still open everywhere; every writer writes v4 | unchanged (the suite ids in `KEY_RELEASE_AUTHORIZED` are the v2 ones) | unchanged | **Both daemons move together (ADR 0030, 3f):** the KEM suites are v2 — HPKE export-only, the module's AES-256-GCM — and the profiles list v2 only, so a 0.7.0 authority and a 0.8 destination, or the reverse, meet on no suite and release nothing; the recipient keys are the same, 0.7.0's escrow documents and sealed key files open by the suite they record, v1 is read-only. **Readers before writers:** a reader of 0.7.0 or earlier cannot open a v4 bundle, so a deployment upgrades `acpctl`, `sagvd`, the sentinel and `acp-bootstrap` before anything seals a new genome; a v3 bundle sealed earlier opens on every release. AES-GCM everywhere is constructed with the module's own nonce generation and HKDF is the module's — every sealed file, token, session, escrow document and continuity proof is byte-identical, no re-seal needed. `identity` and `version` report `fips140` (enabled, enforced, the module version, the build setting). Under `fips140=only` (the assessment mode, not a production setting) the `general` profile is refused at startup and `x25519-kem-v1` names its refusal. **The release carries `-fips` variants** of the five binaries and the two images (`sagvd-fips`, `acp-compute-fips`), built on the certified Go Cryptographic Module **v1.0.0** (CMVP #5247) from the same commit by the same reproducible build; they run the module in its approved mode, `version` and `identity` print `fips140=on module=v1.0.0`, and the module version is named here and in the release notes, never an alias (ADR 0030, part three) |
| 0.9.0 (2026-10-22) | unchanged (v4) | **v8** — the optional `alg` field on every event, the suite it was signed under, absent for `ed25519` (ADR 0031); a v7 reader refuses a v8 event, a v8 reader verifies every earlier event as it did; `acpctl audit verify` reports `signature_suite` | unchanged | **Readers before writers (ADR 0031):** every signed record — audit events, verdicts, tokens, manifests, tree heads, the operator's stop list, the failover policy, the sentinel's records, the worker's frames (`worker_signature_alg`) — names its suite; a deployment that stays on `ed25519` writes the bytes it wrote before and every record ever written verifies as it did; a record signed under `ecdsa-p384-sha384` or `ml-dsa-87` is refused by a reader of an earlier release, so upgrade every `acpctl`, every destination and every standby before the authority moves to another suite. **A `cnsa` deployment re-keys and moves both daemons together:** `cnsa` signs with ECDSA P-384 and accepts ECDSA P-384 and ML-DSA-87, nothing under `ed25519` — the Ed25519 keys a 0.7.0 or 0.8.0 `cnsa` deployment holds stop the 0.9.0 authority at validation with the reason, and its registry refuses a worker pinned under `ed25519`; make the keys with `acp-keygen -signature-suite ecdsa-p384-sha384`, name the suite in `keys.<name>.suite` (`ed25519` when absent, never guessed from the file), and re-pin what is pinned by key: the worker registry (`suite` beside each key), the operator's stop key, the sentinel key a failover policy names (`sentinel_alg`), the source authority key `acp-bootstrap` pins. Under `general` and `fips` nothing changes unless `crypto.signature_suite` picks another suite the profile accepts; `identity` prints `signature_suite` and `signature_suites`. ML-DSA-87 is the standard library's and unavailable on the `-fips` build (the module v1.0.0 carries no ML-DSA): a key of that suite is refused there with the module's reason. The Return Path handshake names a peer's disconnect (`peer_disconnected`), a passed deadline (`deadline_exceeded`) and any other connection failure (`transport_failure`) on the record instead of a raw socket error. The confidential-GPU path is under the module claim on the same terms as SEV-SNP (ADR 0030, part four; C44) |
| 0.10.0 (2026-10-23) | unchanged (v4) | unchanged (v8; the optional `destination_detail` of `CROSS_CLOUD_ATTESTATION_VERIFIED` and `peer_detail` of `TRUST_EVALUATED` gain `sev_snp` — the SEV-SNP report read whole and the floor it was held to, ADR 0033 — and `destination_detail` gains `nitro` — the enclave's module, timestamp, PCRs and pins, ADR 0036) | unchanged | **A SEV-SNP chip is held to AMD's floors (ADR 0033):** a report whose SNP firmware or microcode is below the level AMD's bulletins set for its variant, or whose variant the floor table does not name (Turin is not on record), is refused at admission and at release — `tee.peer.sev_snp.tcb_floor` (and `sev_snp.tcb_floor` on a registry destination) sets a floor, `accept_below_bulletin: true` accepts a lower one on the record, `chip_ids` names the machines a peer may be; the chips on record pass the default policy, and `identity` prints the policy in force. **AWS Nitro Enclaves is a destination (ADR 0036):** `aws-nitro` in the verifier registry with PCR0 as the measurement and `nitro.pcrs` pins; `acp-bootstrap` runs in an enclave with `http.listen_vsock_port`, `tee.aws_kms`, `tee.secret_files_vsock_port` and `log.vsock_port`, its key files sealed for the image by `seal-keys -pcr0 -root` (runbook 06). Every other new configuration key is optional. `make differential`, the published corpus and `tools/auditor` are for verifiers and auditors; nothing to deploy. Every refusal prints its cause once: a log filter that matched a doubled message matches it once now. |
| 0.11.0 (2026-10-24) | unchanged (v4) | unchanged (v8; the optional `peer_detail` and `destination_detail` gain `gce_instance` — the Compute Engine instance a `gcp-sev-snp-vtpm` attestation key names — beside the vTPM's PCR selection and digest) | unchanged | **An Azure peer or destination names its boot (ADR 0037):** an `azure-sev-snp` or `azure-cgpu` peer or registry entry without `pcr_digests` no longer starts; take the digest from the peer's `identity` (`vtpm.pcr_digest_hex`) after its last reboot, one per host — two VMs of one image measured different boots (C54). `acpctl provision` writes the boots itself; a worker bundle that 0.10.0 wrote for an Azure authority names no boot and `join` refuses it: provision the authority again. **`gcp-sev-snp-vtpm` is new (ADR 0037):** a Compute Engine SEV-SNP host whose boot the vTPM's quote holds, `pcr_digests` required, `tee.sealer: both` its default (runbook `real-tee-gcp-sev-snp-vtpm.md`; `acpctl provision` points there). `gcp-sev-snp` is unchanged, and its measurement is Google's firmware, not the kernel: a deployment that must hold the kernel moves to the new family. Every other new key is optional. |
| 0.12.0 (2026-10-28) | unchanged (v4) | unchanged (v8) | unchanged | **Nothing changes for a running deployment: the release carries more files, not different daemons.** `acpctl` and `acp-keygen` for `linux-arm64`, `darwin-amd64`, `darwin-arm64`, `windows-amd64` and `windows-arm64` (`<tool>-<os>-<arch>`, `.exe` on Windows); the wheel and the sdist of `pip install vaultgenome` (the auditor's verifier of the audit log; `[genome]` adds the worker on its pinned runtime); and `checksums-<tag>.txt`, every artifact's SHA-256, signed like the rest — `sha256sum -c` over a download first, then the signatures as before. The Linux x86-64 binaries keep their names, so a script that fetches `sagvd` or `acpctl` by name needs no change; a release has 197 assets (97 before). Homebrew on macOS and Linux: `brew install vault-genome/tap/vaultgenome`. |
| 0.13.0 (2026-10-28) | unchanged (v4) | unchanged (v8) | unchanged | **Nothing changes for a running deployment on Google Cloud or on a host configured by hand.** On Azure (`azure-sev-snp`, `azure-cgpu`) `tee.vtpm_quote_pcrs` now applies — optional, the default, PCRs 0 to 14, unchanged, so a host configured by hand keeps its pins and its seals — and `acpctl provision` writes `tee.vtpm_quote_pcrs` and `tee.vtpm_seal_pcrs` as `sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14`, the boot without IMA's PCR 10, which the Ubuntu 24.04 Confidential VM image moves within a boot, so the pinned boot and the sealed key files hold across a restart (ADR 0037, amended). An Azure host provisioned by 0.11.0 or 0.12.0 did not survive a restart: re-provision it with this release's `acpctl` (or set both fields, run `seal-keys` again and re-pin the peer from `identity`), and seal and start after `systemd-pcrphase.service` (the Azure runbooks). `acpctl provision` and `pin-worker` refuse a daemon whose identity quoted another selection than its configuration names: the release's binaries go together. One button deploys this release on a Google Cloud Confidential VM (`deploy/gcp`; SEV-SNP, or TDX with `--platform tdx`), and the kit `scripts/hardware-test/gcp-deploy` keeps the record of that deployment on each release. |
| 0.14.0 (2026-10-29) | unchanged (v4) | unchanged (v8; the optional `peer_detail` of `TRUST_EVALUATED` and `destination_detail` of `CROSS_CLOUD_ATTESTATION_VERIFIED` carry, in `sev_snp`, `signing_key` (`vcek` or `vlek`) and `report_id_hex`, and under `aws-sev-snp` a `vlek` object — the certificate's CSP_ID, product, TCB, validity and fingerprint; ADR 0038) | unchanged | **Nothing changes for a running deployment.** A new family, `aws-sev-snp` — an EC2 instance on AMD SEV-SNP, whose reports the provider's VLEK signs and which names no chip: `tee.provider: "auto"` resolves to it on EC2 by the machine's DMI vendor; its policy key is `tee.peer.csp_ids` (the VLEK's CSP_ID, one per region, `CN=cc-us-east-2.amazonaws.com` for Ohio), and `sev_snp.chip_ids`, `vcek_cache_dir`, `amd_kds_url`, a VCEK chain in `amd_cert_chain_path`, `tee.sealer tpm2`/`both` and a delegated `tee.peer.verifier` are refused for it at start; `acpctl tee fetch-amd-chain --signer vlek` fetches its ASVK+ARK chain and `acpctl provision --provider auto` sets a host up and pins each side's CSP_ID. Its sealer is the firmware's derived key, which on EC2 is the fleet's (KNOWN_ISSUES 19; the runbook `real-tee-aws-sev-snp.md`). The other families are as in 0.13.0. |
| 0.15.0 (2026-11-29) | unchanged (v4; a genome may carry the state of training, `genome.json`'s `training` section, which an earlier release reads past) | **v11** — v9 (`CONSOLE_ACTION`, ADR 0039), v10 (`CHAIN_CONTINUED`, ADR 0041) and v11 (nine kinds of a custodian's log and a host's start under a policy, ADR 0042) add kinds and change no field: a v11 reader verifies every earlier event, a reader of an earlier release refuses the new kinds | **v4** — v2 (the standby's sentinel, ADR 0041), v3 (custodians, a threshold, a reserve, ADR 0042), v4 (the sentinel's arming, ADR 0043); a policy without those sections is the v1 it was, to the byte; an authority of an earlier release refuses v2 to v4 | **Upgrade the authority — and the custodians, where a policy names them — before the primary (ADR 0043):** a sentinel of this build names its arming in every heartbeat (`heartbeat/v3`) and compromise report (`compromise/v2`), which an earlier authority does not read. An outbox of an earlier release holds no arming record, and the sentinel of this build does not start in it: stop the sentinel, install this build, `acpctl sentinel rearm`, name the digest in the next policy (`acpctl failover issue --sentinel-arming`), start. Under custodians (ADR 0042) each custodian is a release host with `crosscloud.custody` configured (`07_failover.md`, "Under a policy that names custodians"); a token of shares is key release token schema 3, which a destination of an earlier release refuses, and the receipt of an assembled key is `restore-receipt/v2` — a single authority's tokens and receipts are the same bytes as before. New and optional: `genome.after_restore`, a destination that goes on by itself (ADR 0041); `vg-genome finetune --continue` and `vg-genome answer` (ADR 0040, 0041); the console, `vgconsole` (ADR 0039). Go 1.27.4. |
| 0.16.0 (2027-01-03) | unchanged (v4) | unchanged (v11); under a policy that names a fleet the records of a move carry its `turn`, and `FAILOVER_DECIDED` the server, every server's score with the facts behind it, and `open_until`; a `CONSOLE_ACTION` of the stop holds the signed list whole and names the one it took the place of, each has the key it was done under (`by_key_hex`) and names the stop list then in force and who signed it (`stop_serial`, `stop_sha256`, `stop_key_id`, `stop_key_sha256`; so do the records of releases and jobs), and `AUDIT_SEGMENT_CLOSED` carries the newest stop list: 0.15.0 reads such a log and passes these over | **v5** — a policy that names a fleet and a rule in place of the one standby (ADR 0044, ADR 0045) and goes on with the ring of the policy before it; a policy of one standby is the v1 to v4 it was, to the byte; an earlier release refuses v5 | **A deployment with one standby changes nothing, but may have to fetch AMD's chain for Genoa anew:** a chain through the intermediate AMD revoked on 2022-10-31 (serial 0x20001) is refused at start, and `acpctl tee fetch-amd-chain` writes the one in its place; `amd_cert_chain_path` may hold the chains of several product lines in one file. Its machines may go over one after another, in any order, and back the same way ([below](#a-deployment-with-a-standby-one-machine-after-another)). **A SEV-SNP chip is held to AMD's bulletins as they stood on 2026-12-25 (ADR 0033, amended):** the hosts of Google Cloud and Amazon EC2 on our record show every fix that is asked for; a deployment on Azure names the four its hosts do not show, or its chips are refused ([below](#a-deployment-on-azure-four-bulletins-named)); one that `acpctl provision` made on Amazon EC2 has the provider's name to add ([below](#a-deployment-on-ec2-the-provider-pinned)); a `tcb_floor` below the new floors needs `accept_below_bulletin: true`, and speaks for the components it names alone; one for the chips of one line stands in `tcb_floor_by_variant`. **A setting of a chip's policy that nobody held is refused at start** ([below](#settings-that-nobody-held)). **So many jobs wait and no more:** 1000, and the next submission is answered 429; an authority where more wait at once sets `queue.max_waiting` (ADR 0026), which 0.15.0 does not know. **A stop outlives its file** (ADR 0010, amended): a host goes by the newest list on its signed log, and an older one put in its place by hand, or none, is refused, and nothing is released; sign the next one with a higher serial. **A new key of the stop takes a new key ID**, on every host: a list that another key signed under the name on the log is refused ([06](06_cross_cloud_restore.md#rotating-what-you-trust)). **The lists of a server with a console have a name of their own**, and are taken from the holder of the stop alone: one that was put in its place by hand under the plain key ID, and is newer than the newest on the log, is refused until its holder brings it at the console, or signs the next one there ([10](10_console.md#when-something-is-wrong)); 0.15.0 does not read a list under that name, so going back takes a step of its own ([below](#a-server-with-a-console-and-its-stop)). **No console under `cnsa`:** a configuration with both is refused at start, for that profile accepts no Ed25519 key, and a person's console has no other. **New and optional: a fleet** ([11](11_fleet.md)) — its servers run `acp-bootstrap` with `genome.ring`, its custodians `sagvd failover`, and all of them this release. The console shows a fleet on one screen and stops it, and comes as an application for macOS, Windows, Debian and Ubuntu ([10](10_console.md)). Go 1.27.5. |

No release has changed the bundle format or the policy schema: a genome
sealed by 0.1.0 is a valid 0.8.0 genome, a policy file from 0.1.0 loads.
The audit schema changed once, in 0.6.0, by one kind added: an audit
chain written by 0.1.0 verifies under 0.6.0, and the chain's hashes and
signatures do not depend on the kinds, so a 0.6.0 chain verifies under an
earlier `acpctl` as well. Where the two sides of a wire must agree, the
ledger says so (the Return Path cap in 0.2.0, the wire 1.1 in 0.5.0).

0.9.0 changes the audit schema to v8 for the signature suite
(ADR 0031): every signed record — audit events, verdicts, tokens,
manifests, tree heads, the operator's lists and policies, the sentinel's
records — carries `alg`, the suite it was signed under, absent for
`ed25519`. A deployment that stays on `ed25519` writes the bytes it
wrote before, and every record ever written verifies as it did; a
record signed under `ecdsa-p384-sha384` or `ml-dsa-87` is refused by a
reader of an earlier release, so readers go first: upgrade every
`acpctl`, every destination and every standby before the authority
moves to another suite, and move both daemons of a `cnsa` deployment
together — `cnsa` signs with ECDSA P-384 and accepts nothing under
`ed25519`. The suite a daemon signs with is the profile's unless
`crypto.signature_suite` picks another the profile accepts; its keys
(`keys.<name>.suite`) must be of that suite, or the daemon does not
start.

## How to upgrade a deployment

1. **Read the release's Compatibility paragraph** in `CHANGELOG.md` and
   the ledger row above; note any wire requirement that binds the two ends.
2. **Verify the release** before it runs anywhere: the signatures, SBOMs,
   provenance and tag, as in the README's "Verify a release"
   ([`05_release_procedure.md`](05_release_procedure.md) §5).
3. **Upgrade the deployment in one window**: `sagvd`, `acp-compute`,
   `acp-bootstrap` and `acpctl` are released together and tested
   together; the Return Path is the one wire contract between the
   authority and its workers, and its compatibility across releases is
   stated in the ledger, not assumed. Stop accepting jobs, let the queue
   drain, replace the binaries (or the images), start the authority, then
   the workers.
4. **Run the preflight** ([`01_preflight.md`](01_preflight.md)) against
   the upgraded deployment before relying on it.
5. **Confirm the record continues**: the audit chain verifies across the
   upgrade boundary ([`04_observability.md`](04_observability.md)), and a
   genome sealed before the upgrade opens after it.

Going back is the same procedure with the previous release's verified
binaries; the formats being unchanged, nothing written by the newer
release is unreadable by the older one except where the ledger says
otherwise.

### A deployment on Azure: four bulletins named

From 0.16.0 a SEV-SNP chip has to show the fixes of AMD's bulletins as
they stood on 2026-12-25, and no host of Azure's on our record shows those
of four ([the table](../compliance/sev-snp-tcb-floors.md)). Name the four in
every configuration that verifies a chip on Azure — `tee.peer` of `sagvd`
and of `acp-compute`, and each `azure-sev-snp` and `azure-cgpu` entry of a
verifier registry:

```json
"sev_snp": { "accept_without": ["AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3059", "AMD-SB-3061"] }
```

A daemon of 0.15.0 does not know the field and refuses the file that has
it, so write it between the old program's end and the new one's start, and
take it out again to go back. The list as it stands now is in
`deploy/azure/accept-without.txt`, and a deployment made by this release's
template has it already.

### A deployment on EC2: the provider pinned

On EC2 a chip's report is signed with the key that AMD issues to the
provider, and a peer is admitted under any provider's key that AMD's root
answers for, unless `csp_ids` names whose it has to be (ADR 0038). `acpctl
provision` of 0.14.0 and 0.15.0 writes that name into `provision.json`
(`vlek_csp_id`) and into neither configuration, and `pin-worker` leaves it
out; only a worker that joined from a bundle has the authority's. From 0.16.0
on the command pins it on both sides. In a deployment made before, put it into
`tee.peer` of `sagvd.json` and of `acp-compute.json`, each side the other's,
and start the daemons again:

```json
"csp_ids": ["CN=cc-us-east-2.amazonaws.com"]
```

0.14.0 and 0.15.0 know the field and hold a peer to it, so this need not wait
for the new release.

### Settings that nobody held

0.15.0 takes these settings and holds nothing to them. 0.16.0 refuses each
at start and names the field:

- `sev_snp`, `min_reported_tcb` or `acceptable_tcb_statuses` of `tee.peer`
  beside `verifier.mode: rats`. The outside Verifier appraises the chip
  under a policy of its own
  ([delegated-verifier](runbooks/delegated-verifier.md)): put the floors
  there, and take the fields out here.
- In a verifier registry, a field that its entry's kind of TEE does not
  read, such as `sev_snp` on `gcp-tdx`, and a second entry for one kind: of
  two, the later one counted. Keep one entry for each kind.
- A `tcb_floor` that names no version. In 0.15.0 it takes the floors of
  AMD's bulletins away and puts none in their place.
- A name given twice in one object, also where the two differ in case, and
  anything after the last brace, in the configuration of `sagvd`,
  `acp-compute` and `acp-bootstrap`, a verifier registry, the list of
  measurements a key may go to and the registry of workers. 0.15.0 goes by
  the last of the two and says nothing of the first. Keep the one that is
  meant.
- In `gpu_policy`, `rim_service_url`, `rim_cache_dir`,
  `nvidia_device_root_path` and `nvidia_rim_root_path` where `evaluation` is
  `nras` or is not set, and `ocsp_url` beside `revocation: off`.
- An empty file named by `nvidia_device_root_path` or
  `nvidia_rim_root_path`. 0.15.0 takes it for none, and goes by NVIDIA's own
  root, which is in the binary.

`acpctl provision` refuses in the same way a flag that would come to
nothing: the AMD chain of a chip that is not AMD's, `--pcs-cache-dir` for one
that is not Intel's, a chain both named and fetched, `--kds-url` where
nothing is fetched. Take it out of the script that has it.

Two kinds of chip that 0.15.0 admits under any `tcb_floor` are refused as
well: one whose report is older than version 3, and so does not say which
chip it is of, and one that is not in
[the table](../compliance/sev-snp-tcb-floors.md), unless `tcb_floor` names
both its `snp` and its `microcode`.

### A server with a console, and its stop

Going over asks nothing where the list in force was made at the console. A
stop stays in force, and its holder lifts it or presses it as before, from a
computer that still has the application of 0.15.0 too. A list that somebody
put by hand in the place of one made there, with nothing pressed at the
console since, is neither under this server's name nor on its record: 0.16.0
refuses it, and releases nothing until the holder presses **Emergency stop**
or **Lift the stop**.

Going back takes a step, once the stop was pressed or lifted under 0.16.0.
That list carries the server's own name, which 0.15.0 does not read: it
releases nothing, and its console takes no order. So before `sagvd` of 0.15.0
is started, the holder signs the next list by hand, under the plain key ID of
the configuration:

```bash
acpctl stop issue --key identity.seed --kid console-operator-stop --serial 9 --out stop_list.json
```

`--key` is `identity.seed` from the directory of the holder's console. The
number is above the one in force (`serial` in the file at
`operator_stop.list_path`). `--all` keeps a stop that stands, and what the
list in force revokes is named again. Put the file in that place: 0.15.0 goes
by it, and its console works again. Going over later is as the first time.

### A deployment with a standby: one machine after another

The custodians, the standby and the primary's sentinel of
[07](07_failover.md) need no window: each of them works with the release
before on the others. Put the new programs on one machine, end its program
(SIGTERM) and start it as it was started, and go on to the next once its
log says `failover armed` (a custodian), `acp-bootstrap ready` (the
standby) or `sentinel started` (the primary). One at a time: a failover
needs the standby and the policy's threshold of custodians at work. Going
back is the same.

A new image is not that. It is measured, and a custodian whose measurement
changes is a lost custodian, replaced by a machine with keys of its own
([07](07_failover.md)).

`make test-upgrade` holds it: the live tests of a standby and its
custodians, with the programs of the release before on the custodians
alone, on the other machines alone, on every second one, and on each
machine until it is started again, or from then on. From 0.15.0 to 0.16.0
they pass (2026-12-25), but for one test, which asks of a custodian of
0.15.0 what 0.16.0 mended: a machine of the reserve that came into its
place under a later policy keeps, in 0.15.0, the shares it was dealt of the
chains before. It takes a server with a console over, back and over again as
well, as the part before this one has it, and has the application of 0.15.0
work with servers of 0.16.0 (2026-12-26).

## When a format changes

A release that changes the bundle format, the audit schema or the policy
schema will say so in its Compatibility paragraph with the migration
steps, and this page's ledger will carry the row. Until then, this
section is empty on purpose.
