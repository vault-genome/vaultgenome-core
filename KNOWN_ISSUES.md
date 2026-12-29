# Known Issues

Two kinds of entry live here. First, tests that were skipped with
`t.Skip("KNOWN: …")` and the reason — none remain as of 2026-09-16; the
record of the eight that were, and what each one turned out to be, is kept
below so the intent behind them is not lost. Second, the known limitations
and security caveats of the shipped code, listed candidly in the section
that follows — they are real and openly tracked, not hidden.

## Skipped tests: none

Every test in the tree runs. `go test ./...` reports no `KNOWN:` skips; the
only conditional skips left are for hardware evidence that is not present,
a worker that is not installed, or a fuzz input that is out of range.

### The eight that were skipped, and what they were (resolved 2026-09-16)

| # | Test | What was wrong | What changed |
|---|---|---|---|
| 1 | `continuity_proof` `TestContinuityProof_Verify_TamperedSTHRejected` | The test zeroed the STH's `TreeHash`; an all-zero hash for a non-empty tree is a value the STH's shape rules exclude before anything is verified, so the refusal is Structural, as for a wrong-length hash. Shape gates run before cryptographic ones throughout the contracts, on purpose | The test now tampers as an adversary would (a hash of the right shape that does not reconstruct: Integrity) and names the degenerate all-zero case as the Structural refusal it is |
| 2 | `continuity_proof` `TestContinuityProof_Verify_NilResolverRejected` | A real defect: `Verify(nil)` dereferenced the nil resolver and panicked | Every contract's `VerifySignature`, and `ContinuityProof.Verify`, refuse a nil resolver up front as Structural (`required_field_missing`) |
| 3 | `witness` `TestWitnessReceipt_Verify_RoundTrip` | The fixture stamped the STH at the base time while the entries it covered were stamped one second apart after it; the receipt validator is right to refuse a head that predates what it commits to | The fixture stamps an STH at its newest covered entry (`coverTime`) |
| 4 | `witness` `TestWitnessReceipt_UnmarshalJSON_RoundTrip` | Same fixture | Same |
| 5 | `witness` `TestWitnessReceipt_Validate_TamperedInclusionPath` | Same fixture: the timestamp check fired (Structural) before the tampered path reached the Merkle reconstruction (Integrity) | Same; the test reaches the Merkle gate and asserts Integrity |
| 6 | `witness` `TestWitnessReceipt_Validate_ChainHeadMismatchAtTail` | Same | Same |
| 7 | `genome/witness` `TestReceipt_RoundTripVerify` | A real defect: the in-memory log stamped every STH with `clock.Now()`, so a log whose entries carried caller-supplied timestamps ahead of its clock issued heads that predated the entries they covered, and its own receipts failed the receipt contract | `headLocked` stamps an STH at the later of the clock and the newest covered entry; the `Log` interface says so |
| 8 | `genome/witness` `TestInMemoryLog_ConcurrentReadsStayConsistent` | Same defect, seen by concurrent readers | Same |

The classification question the first entry raised is settled as the
contracts already behave: a value the shape rules exclude is Structural; a
well-formed value that does not verify is Integrity. No verifier runs over
input it has not first found well formed.

## What covers these paths besides the unit tests

- **Integration scenarios** in `internal/integration/` —
  `TestVerticalSlice` and `TestRoundtripSlice` exercise the same
  cryptographic primitives and error-classification pipelines.
- **Doctrinal invariants** in `test/doctrine/` — the architectural
  invariants enforced at build / test time, contract shapes among them.
- **Live daemons** in `test/integration/` — `sagvd`, `acp-compute` and
  `acp-bootstrap` run as real processes over mutual TLS: gate-job round
  trips with the verdict signed, a model that misses its references
  refused, cross-cloud key release, failover, and the refusals (wrong
  token, wrong genome key, untrusted certificate, unpinned worker, unlisted
  or impostor destination).
- **The refusals on hardware** — `scripts/hardware-test/failover-negatives`
  (VERIFIABLE-CLAIMS C22): an expired policy, an RPO bound, a quarantine,
  an operator stop, a foreign standby, a corrupted replica bundle, a spent
  policy and a stranger's signature, each refused by the shipping binaries
  on live SEV-SNP chips, six of them on one verified audit log.

## Known limitations & security caveats (2026-09-13 honest-reference audit)

Product-level gaps and defects, openly tracked. Where these conflict
with "production-ready" language on the website or in older ADRs, the
statements here are the accurate ones and take precedence. All are being
addressed on the `honest-reference` branch (honesty pass → defect fixes
→ real SEV-SNP attestation wiring).

1. **Hardware TEE attestation is wired for AMD SEV-SNP, Intel TDX and the
   Azure confidential GPU VM only (2026-09-14; TDX and azure-cgpu
   2026-09-16).** By the names a configuration takes: `gcp-sev-snp`,
   `gcp-sev-snp-vtpm` (the same chip with its boot held to the vTPM, ADR 0037,
   C53), `aws-sev-snp` (ADR 0038, C58), `azure-sev-snp` (C36), `gcp-tdx`,
   `azure-cgpu`, and in `acp-bootstrap` alone `aws-nitro` (ADR 0036, C52).
   The SEV-SNP producer requests reports through the kernel's configfs-tsm
   and `acp-bootstrap` can run on it (`tee.provider: "gcp-sev-snp"`); the
   verifier checks the ECDSA-P384 signature, the VCEK → ASK → ARK chain, the
   four TCB versions against per-chip floors from AMD's bulletins, the
   platform's alias check, the mitigation vector, the guest policy (no
   DEBUG, no migration agent), VMPL and the challenge binding (ADR 0033),
   and is proven offline against genuine GCP and Azure reports and on GCP
   Milan hosts in both kits (2026-10-22, C46). Azure's hosts do not show the
   fixes of four of AMD's bulletins of 2026-11-10; a deployment there accepts
   the chip without them by name, on the record
   (`deploy/azure/accept-without.txt`). The TDX producer and
   verifier (ADR 0018, `tee.provider: "gcp-tdx"`) do the same for a TDX
   quote: the attestation key and the PCK chain to the pinned Intel SGX Root
   CA, Intel's signed TCB info and QE identity verified before use, the
   platform, TDX-module and QE TCB statuses, no DEBUG, the challenge binding
   — proven offline against a genuine GCP c3 quote. TDX gives a guest no
   sealing key; since ADR 0022 the escrow key is sealed to the guest's vTPM
   under a policy of this boot's PCRs (tpm2-tools; proven on a c3 Trust
   Domain, `scripts/hardware-test/failover-tdx-authority`).
   Since 2026-10-15 the sealer is the operator's choice by what the host
   has (`tee.sealer`, ADR 0025 step 1b): the TEE's own key, the host's TPM
   2.0 — virtual or discrete, on any TEE or none — or the simulated key;
   every sealed file names its sealer. Since 2026-10-16 (ADR 0025 step
   2a, wire 1.1) the Evidence on the Return Path names its format: a CMW
   record (RFC 9999) whose type is the family's media type — ratsd's TSM
   report for SEV-SNP and TDX, the certificate table beside the SEV-SNP
   report — and a peer of another family is refused by name before any
   verifier runs. Since 2026-10-16 (step 2b) the appraisal can be
   delegated: `tee.peer.verifier.mode: rats` sends the record to a RATS
   Verifier (Veraison's API) and judges the returned EAR; the pin and
   the family stay the daemon's; proven on the bench against the test
   double with the simulated family, against a live Veraison with a real
   GCP SEV-SNP report (C30), and on real SEV-SNP with the Verifier on a
   VM of its own, both daemons delegating by name over mutual TLS (C31,
   `delegated-verifier.md`).
   The Azure confidential GPU adapter (ADR 0019, `tee.provider:
   "azure-cgpu"`, NCC H100 v5) carries the SEV-SNP report from the vTPM's
   HCL report, a TPM quote by the vTPM's attestation key binding the
   challenge, and NVIDIA's signed attestation tokens for the H100; the
   verifier checks the chip to AMD (Genoa), the quote under the key the
   chip named, and NVIDIA's tokens under NVIDIA's key set with a claims
   policy — proven offline against a genuine capture and live on the
   Return Path. Since 2026-09-16 (ADR 0021) the verifier also evaluates
   the GPU's report itself when `gpu_policy.evaluation` is `both`: the
   SPDM report's structure, nonce and signature, the chain to the NVIDIA
   Device Identity CA pinned in the binary, the firmware id, and every
   runtime measurement against the driver and VBIOS reference manifests
   fetched from NVIDIA's RIM service (their chains verified to the pinned
   NVIDIA CoRIM signing root, their bytes to the service's SHA-256) —
   proven offline on the captured H100 report and manifests
   (`internal/shared/tee/testdata/nvidia`). Since later that day the
   manifests' XML signatures are verified too — an enveloped signature
   over Canonical XML 1.1, ECDSA-SHA384, under the certificate chained to
   the pinned CoRIM root; the canonicaliser is goxmldsig
   (`docs/dependencies/goxmldsig.md`), the trusted certificate this
   verifier's — and `own`, the verdict on this verifier's evaluation
   alone with no NVIDIA service on the path, is admitted (ADR 0021,
   amended). Since later that day the evaluation also asks NVIDIA's OCSP
   responder about the chain (`gpu_policy.revocation`, default `ocsp`
   under `both` and `own`): the BROM certificate, the Provisioner ICA and
   the GH100 Identity CA each by its issuer, with a nonce, the answer's
   delegated responder certificate verified under the issuer, answers
   cached a day; the per-GPU leaf is not served by the responder and its
   issuers' status stands for it. What it still trusts NVIDIA for: under
   `own` the secure-boot and debug-mode claims, which only NVIDIA's
   tokens carry — `both` asserts them, `own` does not. The boot is pinned
   in every policy: the vTPM's PCR digest (`pcr_digests`, required, a
   per-boot digest — the launch measurement covers Azure's paravisor and
   firmware, not the OS; ADR 0037). The escrow key on that
   host is sealed to the same vTPM under the same PCRs (ADR 0022). Since
   2026-10-28 the PCRs quoted are the operator's for both Azure families
   (`tee.vtpm_quote_pcrs`): the default `sha256:0-14` includes PCR 10,
   IMA's runtime log, which the Ubuntu 24.04 Confidential VM image extends
   within a boot, so a pin or a seal over it did not survive a restart;
   `acpctl provision` writes `sha256:0-9,11-14` for the quote and the seal
   (ADR 0037, amendment of 2026-10-28). A key
   release to the confidential-GPU destination has run on
   hardware (`scripts/hardware-test/failover-cgpu`, 2026-09-16: a failover
   from a GCP SEV-SNP primary to the Azure H100 host, the boot pinned, the
   gate EQUIVALENT on the GPU), and so has a key release to a TDX
   destination (`scripts/hardware-test/failover-tdx`, 2026-09-16: the same
   failover to a GCP c3 Trust Domain, its quote verified to Intel's root
   with Intel's TCB word, the gate EQUIVALENT on its CPUs). Since
   2026-09-16 (ADR 0021, amended) what the `azure-cgpu` verifier checked
   is on the audit record itself — `peer_detail` on `TRUST_EVALUATED`,
   `destination_detail` on `CROSS_CLOUD_ATTESTATION_VERIFIED`: the chip,
   the quote's PCRs, each GPU and who vouched for it, the verifier's own
   evaluations check by check — proven in process and on a live record
   from the H100 host ([`runs/azure-cgpu/20260917T012834Z-returnpath`](https://github.com/vault-genome/evidence/tree/main/runs/azure-cgpu/20260917T012834Z-returnpath),
   the `TRUST_EVALUATED` event that admitted the worker; the cross-cloud
   drill's `CROSS_CLOUD_ATTESTATION_VERIFIED` record likewise,
   [`runs/failover-cgpu/20260916T233717Z`](https://github.com/vault-genome/evidence/tree/main/runs/failover-cgpu/20260916T233717Z)).
   **Amended 2026-09-22 (ADR 0035):** the AWS Nitro *verifier* is now real
   — a CBOR/COSE_Sign1 codec written from RFC 8949/9052 and AWS's document
   specification, the chain anchored at the pinned AWS Nitro Enclaves Root
   G1, ES384 checked over the Sig_structure — and proven offline on the
   four production-mode documents of the May 2026 cohort at their capture
   time (VERIFIABLE-CLAIMS C49; one raw document is in the repository at
   `internal/shared/tee/testdata/aws-nitro/`, the reports on all four at
   `07-go-verifier-audit.json` of each machine in [`runs/aws-nitro`](https://github.com/vault-genome/evidence/tree/main/runs/aws-nitro),
   `acpctl attest nitro`). Its NSM producer, written from the device's
   interface, attests itself in a production-mode enclave, the KMS
   sealer (its signature accepted by KMS itself, C50) opens there a secret
   sealed to the image through KMS itself (C51), and a SEV-SNP authority
   has released a genome key across clouds into a production-mode enclave
   running `acp-bootstrap`, the restore confirmed from the enclave's
   NSM-signed receipt, the allow-list, a pinned PCR, the operator stop and
   a debug-mode enclave refused on the record (ADR 0036, C52). The family
   runs in the registry and in `acp-bootstrap`. Once, in us-east-2 on an
   m5.xlarge, the image unsigned (no PCR8 pin), the general profile, a 16
   MiB genome with no gate in the enclave; the Nitro corpus against two
   outside readings (ADR 0036, part five) is not yet built.
   Still scaffolding: the Azure SGX and Intel SGX DCAP adapters —
   `sagvd`'s verifier registry and `acp-bootstrap` refuse those families
   rather than trust them. `sagvd` and `acp-compute` attest with SEV-SNP,
   TDX or the Azure confidential GPU VM the same way since ADR 0014, 0018
   and 0019 (each pinning the other's measurement); off hardware they run the simulated TEE, whose sealing key
   is intentionally weak (recoverable from the measurement), and refuse to
   start unless their config says `tee.provider: "simulated"` with
   `tee.insecure_simulation: true`; a simulated cross-cloud destination is
   trusted only with `crosscloud.insecure_simulated_destinations: true`. A
   cross-cloud key release, and the restore of a sealed genome with the
   released key, have run end to end on a GCP SEV-SNP Confidential VM with
   the shipping binaries (`scripts/hardware-test/gcp-sev-snp/keyrelease-e2e/`),
   and so has a gate job over the Return Path with both daemons on the chip
   (`scripts/hardware-test/gcp-sev-snp/returnpath-e2e/`), on a TDX Trust
   Domain (`scripts/hardware-test/gcp-tdx/returnpath-e2e/`) and on an Azure
   confidential GPU VM with the door on the H100
   (`scripts/hardware-test/azure-cgpu/`); the older captures under
   `evidence/` were produced by standalone tooling.
   The path to every other hardware — providers named after families, not
   clouds; the family taken from the kernel's configfs-tsm; the Verifier as
   a RATS role that can be delegated to a Verifier the customer runs; a
   TPM 2.0 floor for servers without a TEE — is ADR 0025; its first step is in the tree:
   Since 2026-10-15 a daemon need not name its hardware: `tee.provider:
   "auto"` takes the family from the kernel's configfs-tsm `provider`
   attribute (`sev_guest`, `tdx_guest`; `arm_cca_guest` is recognised and
   refused by name until a producer exists), and the family names
   `sev-snp` and `tdx` are accepted beside `gcp-sev-snp` and `gcp-tdx`
   (ADR 0025, step 1). Since 2026-10-17 a host without configfs-tsm is
   asked a second way: an Azure confidential VM keeps its SEV-SNP report
   in the vTPM's NV index, and `auto` reads it there (`azure-sev-snp`);
   an HCL report of another type is refused by its number.
2. **RESOLVED (ADR 0013, 2026-09-15).** The acp-compute worker's
   "reconstruction" was a placeholder: SHA-256 digest expansion (V1), then a
   byte-level order-3 Markov chain (V2), both self-documented as "not a
   neural-network inference". The Markov backend is deleted. A job now names
   a sealed model genome; `sagvd` opens it, keeps the fixtures' references and
   ships the model side sealed over the Return Path; `acp-compute` restores
   the model in memory through the `vg_genome` door (`workers/genome`) —
   nothing of the genome touches its disk — and answers the genome's own
   prompts; `sagvd` holds the answers to the references through the
   determinism ladder and records a signed verdict on the job. Live over
   mutual TLS in `test/integration` (a door that speaks the protocol), and
   with the real fine-tune, real torch, in the `genome-worker` workflow
   (`TestGenomeReconstructor_RealDoor`: EXACT on the runtime that sealed it).
   The deterministic V1 backend remains only as a test fixture behind the
   frozen R-11 interface; no binary builds it. (The worker attests with the
   chip since ADR 0014: #1.) What is still not done: a job carries at most one
   Return Path frame of adapter (~11 MiB; `runtime.max_payload_bytes`), so a
   full-weight fine-tune goes by key release (ADR 0011), not by job. The older
   "byte-identical restore" in `evidence/` is a seal→unseal round-trip, not
   model regeneration.
3. **RESOLVED (2026-09-16): the 40-probe byte-statistics library is
   removed.** It computed statistics on the raw blob
   (`internal/validation/behavioral/probes`, nothing imported it) and
   could be mistaken for a behavioral evaluation of the model. What runs
   the model is the equivalence gate over a genome's fixtures (`acpctl
   genome gate`, `acp-bootstrap` `genome.gate`, ADR 0011, and every
   `sagvd` gate job, ADR 0013): logits at the reference top-k tokens,
   recomputed where the model was restored, and greedy continuations in
   `vg_genome measure`. Since ADR 0015 a `sagvd` gate job's validation
   records the gate on both dimensions — semantic: top-1 agreement at
   every reference position; behavioral: the determinism ladder. The
   probe-shaped validator (`internal/validation/behavioral`) stays: it is
   the scoring rule the gate's dimensions are recorded under.
4. **RESOLVED (ADR 0009, 2026-09-14).** Cross-cloud key wrap was symmetric and
   insecure — the wrap key was derived from the destination measurement, a
   public value (defect b). An earlier fix added an X25519 KEM to the library
   only; both daemons still used the symmetric wrap. Now the symmetric wrap is
   deleted: `acp-bootstrap` generates an X25519 key per handshake and quotes over
   a challenge binding that key to the source's nonce, and `sagvd
   crosscloud-restore` encapsulates DEKs only to a key whose Evidence verifies
   under that challenge. Proven in unit tests (substitution, replay, single use,
   expiry, defect-(b) regression) and live (`test/integration/crosscloud_test.go`).
   `acp-bootstrap` runs on real SEV-SNP (`gcp-sev-snp`) or, only when its
   config says `insecure_simulation`, on the simulator (see #1).
5. **RESOLVED (ADR 0007).** Measurements were truncated 48→32 bytes and could not
   pin real SEV-SNP/Nitro hardware (defect a). `tee.Measurement` is now
   variable-length `[]byte` carrying full 48-byte digests without truncation.
   The last 32-byte assumptions — in the key-release token, the handshake
   request, the allow-list policy and the daemons' measurement loaders — were
   removed on 2026-09-14; until then a 48-byte destination could not be
   allow-listed.
6. **RESOLVED (2026-09-14).** The `sagvd` REST API was unauthenticated by
   default. Both network-facing daemons now fail closed, refusing to start
   otherwise: beyond loopback, `sagvd`'s Return Path requires mTLS and its REST
   API a bearer token of at least 32 characters; `acp-bootstrap` requires TLS
   1.3 plus a client certificate or such a token.
7. **RESOLVED (2026-09-14).** `genome seal` stored the key that sealed a
   bundle inside the bundle, so anyone holding it could open it. Bundles are
   now written in the v3 format (`internal/genome/bundle`, ADR 0011): sealed
   under a fresh 32-byte key that goes to a 0600 key file and nowhere else,
   in 1 MiB segments each authenticated before use. Cross-cloud, the key
   reaches only an attested, allow-listed destination (`sagvd
   crosscloud-restore -key-file`, never on a command line). v2 bundles still
   open, but only with `--allow-v2`, so they can be resealed.
8. **`evidence/` posture:** AWS Nitro (production cohort) and GCP SEV-SNP
   (3 real chips) attestation captures are genuine and offline-verifiable.
   The Azure SGX cohort of May 2026 ran in **DEBUG mode**
   (`x-ms-sgx-is-debuggable: true`); since 2026-10-15 the kit's binding
   enclave is signed as a release enclave (`Debug=0`; the quote's attributes
   `INIT | MODE64BIT`, no `DEBUG`) and the run of 03:58Z
   ([`runs/azure-sgx/20261015T035830Z`](https://github.com/vault-genome/evidence/tree/main/runs/azure-sgx/20261015T035830Z)) carries
   MAA's `x-ms-sgx-is-debuggable: false` with the token's claims checked
   against the quote's own bytes. The kit's Intel QVL caller reported
   `0xE03A` (TCB-info chain) through the Azure DCAP client's collateral;
   since the run of 04:36Z the same day
   ([`runs/azure-sgx/20261015T043607Z`](https://github.com/vault-genome/evidence/tree/main/runs/azure-sgx/20261015T043607Z)) the kit
   uses Intel's quote provider as Microsoft documents it for Azure and both
   local verifiers validate the chain — the QVL with Intel's current TCB
   status for the platform (`SW_HARDENING_NEEDED`, an advisory), `oeverify`
   two of two — next to MAA's token.
   Cross-Cloud Phase 4 is fully **simulated** (`provider: "simulated"`).
   The GCP "four physical chips" is actually 3 distinct chips (two captures
   share a CHIP_ID).
9. **RESOLVED (2026-09-14).** Cross-cloud releases were audited in memory
   only. They now go to a durable, signed, hash-linked log
   (`crosscloud.audit_log_path`, `keys.audit_signing`) that is verified end to
   end on every open — a log that does not verify stops all releases — and that
   auditors check offline with `acpctl audit verify`. A cut-off tail still
   verifies; compare the tip with the `audit_tip` recorded from a report.
   Refusals are recorded too (`KEY_RELEASE_DENIED`, ADR 0010), and every
   release is gated by the operator's signed stop list, which cannot be rolled
   back.
10. **RESOLVED (2026-09-14).** Released keys were registered at the
    destination and not used. With a `genome` section, `acp-bootstrap` now
    finds the bundle a released key opens, restores it all or nothing with the
    key where it lies in its keystore, and signs a receipt with its TEE;
    `sagvd crosscloud-confirm` verifies that receipt against the recorded
    release and the operator's bundle before it records the restore
    (`CROSS_CLOUD_RESTORE_COMPLETED`, ADR 0011). Live in
    `test/integration/genome_drill_test.go`.
11. **PARTLY RESOLVED (2026-09-16): the escrow key is sealed to the release
    host's TEE; the other key files are not.** The authority's escrow private
    key is made inside `sagvd escrow-provision` and written only sealed to
    the host's TEE — on SEV-SNP with a key the firmware derives for that
    chip, launch measurement and guest policy (`SNP_GET_DERIVED_KEY`), never
    stored — and unsealed in memory at start; a plaintext key at
    `key_escrow_path` is refused on a hardware TEE (ADR 0016). It survives
    its chip through the operator's recovery envelope
    (`acpctl escrow recovery-keygen`, `acpctl escrow recover` piped into
    `sagvd escrow-provision -stdin`). Proven on hardware in the failover
    drill (`scripts/hardware-test/gcp-failover`). What remains:
    - *Resolved 2026-09-16 (ADR 0023):* the authority's signing seed, audit
      seed and session-sealing key, and the worker's signing seed, are
      sealed to the host in place by `sagvd seal-keys` and `acp-compute
      seal-keys` (the chip's derived key on SEV-SNP, the vTPM on TDX and
      the Azure confidential GPU host), each bound to its name, and opened
      at start; the kits seal them before the first start. Since later
      that day the sentinel's seed on the primary is sealed too
      (`acpctl sentinel seal-key`, ADR 0023 amended; its word was already
      bounded by the chip's report, ADR 0017), and so are the TLS keys
      and the tokens — `sagvd`'s server key, cross-cloud client key and
      REST token, `acp-compute`'s client key, `acp-bootstrap`'s server key
      and bearer token (`acp-bootstrap seal-keys`). Still a file: a
      `-key-file` given to `crosscloud-restore`, the operator's input for
      one command.
    - The unsealed escrow key sits in the process's memory for its lifetime
      (Go's `ecdh` keeps its own copy; zeroization on exit covers the
      keystore, not that object). The host is a confidential VM for that
      reason.
    - A restart that lands on another chip fails closed until the operator
      runs the recovery ceremony, and so does a new image or kernel where the
      key is sealed to the boot as well (`tee.sealer: both`, the default of
      `gcp-sev-snp-vtpm`, ADR 0037, C53); the chip's key alone binds the
      launch measurement, which on a Compute Engine host is Google's UEFI.
      Nothing re-provisions itself. At the destination a released genome key is wiped from memory
      once its restore is signed for, as before.
    Since 2026-09-16 (ADR 0022) a `gcp-tdx` or `azure-cgpu` host seals the
    escrow key too — to the guest's vTPM under a policy of the pinned
    boot's PCRs, proven on a TDX Trust Domain as the authority of a
    failover (`scripts/hardware-test/failover-tdx-authority`). What that
    rests on: the cloud provider's vTPM inside the confidential VM and its
    hierarchy seed staying with the VM, not the TEE's own key.
12. **REDUCED (2026-09-16): the primary's word is bounded (ADR 0017), and a
    root intruder inside the primary's TEE is still caught only by the
    wires.** Failover (ADR 0012, proven on hardware: two AMD SEV-SNP
    Confidential VMs, `scripts/hardware-test/gcp-failover`, a real fine-tune
    attacked on the primary and restored on the standby with the gate EXACT)
    now takes the primary's word only with its chip's report on it: the
    sentinel attests every record it writes (`acpctl sentinel watch --tee`),
    a policy that pins the primary's TEE (`--primary-kind`,
    `--primary-measurement`) ignores every record without a verifying report
    at a pinned measurement, so a stolen sentinel seed used off the chip is
    silence, and silence is a trigger; `stopped` stands the authority down
    only for the policy's grace (`--stopped-grace`); and nothing past the
    generation the trigger's own record names is restored. Proven on
    hardware: a rogue sentinel with the stolen seed on the standby's real
    SEV-SNP chip, declined on the record. The limits that remain:
    - An intruder with root inside the primary's guest holds the seed and
      the chip. They can keep heartbeating, with the chip's word, until a
      wire fires. They cannot send a genome anywhere the policy does not
      name, and cannot decrypt one. Detection outside the primary (cloud
      monitoring, the operator) has to be able to move the model too; the
      manual path is `sagvd crosscloud-restore -key-escrow`.
    - The sentinel seals whatever the state directory holds. It cannot tell
      tampering from training: the tripwires, the policy's quarantine window
      and the standby's gate are the defences.
    - The RPO covers only generations that reached the authority's replica of
      the outbox; whoever writes the replica can hide generations, never add
      one, and the trigger record's last word bounds what is restored.
    - Whoever writes the replica can let it run late. The silence is counted
      from when a heartbeat comes, and not from when it was written, so that no
      clock moves a failover: the primary's loss, and its report of a
      compromise, is seen later by as much as the replica is late. Once that is
      longer than the heartbeat timeout the authority says so in its log, and
      moves nothing: from there a late replica and two clocks that are apart
      look the same, and one who can set the primary's clock as well is not
      noticed. A replica cut off is silence, and a trigger. Under a policy that
      names a fleet the model does not work on meanwhile: the primary halts
      itself once too few custodians hear it within the lease (ADR 0045).
    - A verifier that cannot verify (the VCEK cache empty, AMD KDS
      unreachable) makes every heartbeat silence and fails over on a healthy
      primary; the runbook says to fill the cache at arm time.
    - The lost-heartbeat trigger alone has run twice on hardware
      (`scripts/hardware-test/failover-region-loss`, VERIFIABLE-CLAIMS C35):
      a primary switched off from inside without a word, the failover on
      15 s of silence to the attested H100, RTO 25.97 s and 26.24 s. Silence cannot tell
      a primary that died from one cut off from the replica: after such a
      failover the primary may still hold and run its copy, and fencing it is
      the operator's (that policy moves the model at most once, and only to
      the standby it names). Under a policy that names a fleet the primary
      halts itself when it does not hear the custodians (ADR 0045).
    - An attested GPU standby has run once
      (`scripts/hardware-test/failover-cgpu`, ADR 0019: the chip, the vTPM
      and the H100 in one evidence, in the release and in the receipt): RTO
      24.99 s across the Internet, the gate EQUIVALENT on the H100. What
      remains: the GPU's evaluation is NVIDIA's (#1), and that standby holds
      no sealed escrow key, so it cannot itself become an authority (#11).
13. **The float door's tolerance is a float32 one; a bfloat16 genome fails
    it across devices (2026-09-16).** The genome's recipe now records the
    device and dtype the base computed in, and a 7B model trains in bfloat16
    on a 24 GB GPU (`scripts/hardware-test/gpu-7b/`, VERIFIABLE-CLAIMS C16).
    On the pinned runtime it is EXACT and its recipe replays bit for bit; on
    another device its logits differ by one or two bfloat16 quanta (up to
    0.5 at the logits' magnitude) while the top-1 token and the greedy
    continuation are the same on every fixture — and the native-float rung's
    default tolerance (`atol` 1e-2, `rtol` 1e-3, set where float32 came back
    within 1.9e-4) fails it closed. Since 2026-09-16 the operator may set
    `genome.gate.bfloat16 {atol, rtol}` in `sagvd` — the tolerance a genome
    whose recipe computed in bfloat16 is held to, chosen by the genome's
    `recipe.dtype` and part of the policy version every session is pinned
    to — and `acpctl genome gate --atol/--rtol` for a local gate; nothing
    is relaxed by default. Since 2026-09-16 the byte-portable route
    exists for the real model: the integer door (ADR 0020,
    `workers/genome/vg_genome/integer.py`), held to references the genome
    seals, opened EXACT on an L4 at zero tolerance where both float doors
    failed, and byte-identical CPU↔GPU at 0.5B and 7B
    (`scripts/hardware-test/integer-door`, VERIFIABLE-CLAIMS C19). What
    remains honest about it: the integer door is a *different model*
    (int8 weights, 14-bit activations, its own exponential) whose
    fidelity to the float model is measured and recorded, not assumed —
    on the two genomes measured the top-1 token was the same on every
    fixture and the logits differed by up to 2.7 (0.5B) and 1.3 (7B) on
    fine-tunes that drove them to magnitudes of tens; an operator who
    relies on it across hardware relies on that fidelity, which the
    gate's semantic dimension (top-1 agreement) checks. A bfloat16 genome
    across devices is therefore **FAIL** under the float32 tolerance,
    EQUIVALENT under a bfloat16 tolerance the operator signed for, or
    EXACT through the integer door — each the honest reading of the
    tensors, not a defect of the gate.

14. **The worker's Python runtime was raised on 2026-10-13; the cross-hardware
   measurements made on the previous runtime are re-measured before a
   release claims them for the new one.**
   `workers/genome/requirements.txt` pinned `torch==2.7.1`,
   `transformers==4.53.2`, `tokenizers==0.21.2`, `safetensors==0.5.3` and
   `numpy==2.3.1` because the determinism the genome path claims — EXACT on
   the pinned runtime, the recipe replaying bit for bit (C16), the same
   bytes across CPU and GPU (C19) — was measured on exactly that runtime.
   Queried on 2026-09-17, OSV listed 10 advisories against `torch` 2.7.1 and
   16 against `transformers` 4.53.2; by 2026-10-13 the count was 10 and 18,
   among them remote code execution in `transformers` model loading paths
   (GHSA-29pf-2h5f-8g72, GHSA-fgcw-684q-jj6r, fixed in 5.3.0 and 5.5.0) and
   a path traversal in `save_pretrained` (GHSA-xrqw-3rrv-vx5w, fixed in
   5.10.0). The worker loads local files only (`local_files_only=True`, no
   `trust_remote_code`, adapters as safetensors) and opens no network
   listener, so none of the loading-path advisories was reachable as the
   worker is deployed; the pins were still raised, to `torch==2.14.1`,
   `transformers==5.19.0`, `tokenizers==0.23.3`, `safetensors==0.8.0`,
   `numpy==2.5.4`, against which OSV lists nothing (queried 2026-10-13).
   The worker's own suite passes on the new runtime (35 tests, CPU). C19
   (the integer door's identical bytes on a Xeon and an L4) is re-measured
   on it: [`runs/integer-door/20261014T020420Z`](https://github.com/vault-genome/evidence/tree/main/runs/integer-door/20261014T020420Z)
   — the same bytes at 0.5B and 7B, the fidelity where September had it.
   The first run on the new runtime (`20261014T012445Z`) held byte
   identity while the door computed the wrong model: transformers 5 keeps
   a config's rotary base in `rope_parameters`, and the door's reader had
   defaulted it to 10 000; the fidelity record showed it, the reader now
   has no default and the door checks its tables against the model's. C16
   (bit-for-bit replay of the recipe on one GPU) is re-measured too:
   [`runs/gpu-7b/20261014T022551Z`](https://github.com/vault-genome/evidence/tree/main/runs/gpu-7b/20261014T022551Z) — the 7B recipe
   replays bit for bit on the L4 under torch 2.14.1 (which warns that
   flash attention's backward may not be deterministic under `warn_only`;
   the replay measured that it was, at these shapes), the gate EXACT on
   the pinned runtime, and on the host CPU EXACT at rung 2 through the
   integer door. C6 (where CPU↔GPU float divergence enters a real model)
   too: [`runs/gpu-exact/20261014T032040Z`](https://github.com/vault-genome/evidence/tree/main/runs/gpu-exact/20261014T032040Z), the
   same table to the rounding and the same integer bytes. C1–C5 (the
   measurement leg of the drill, SEV-SNP to GPU) too:
   [`runs/gcp-drill/20261014T032714Z`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-drill/20261014T032714Z), bit for bit
   on the pinned runtime, equivalent on the L4 and the Intel CPU, the gate
   saying which. C8, C14 and C24–C25 (the failover drill on two SEV-SNP
   guests) too: [`runs/gcp-failover/20261014T034337Z`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-failover/20261014T034337Z),
   generation 1 restored and gated EXACT in 18.69 s, both negatives
   refused; C11's record is the worker workflow on the pinned runtime,
   which runs green on the raised one. C22 (the negatives drill) too:
   [`runs/failover-negatives/20261014T035731Z`](https://github.com/vault-genome/evidence/tree/main/runs/failover-negatives/20261014T035731Z), the
   same seven refusals and the one move. C21 (the failover to a TDX Trust
   Domain) too: [`runs/failover-tdx/20261014T041150Z`](https://github.com/vault-genome/evidence/tree/main/runs/failover-tdx/20261014T041150Z),
   EQUIVALENT on the Trust Domain, RTO 20.42 s. C23 (the authority itself a
   Trust Domain, its escrow key in the vTPM) too:
   [`runs/failover-tdx-authority/20261014T042457Z`](https://github.com/vault-genome/evidence/tree/main/runs/failover-tdx-authority/20261014T042457Z),
   EQUIVALENT, RTO 20.42 s. C17, C20 and C26 (the confidential H100: the
   capture, the Return Path under `both`, the 32B genome) too:
   [`runs/azure-cgpu/20261014T113334Z`](https://github.com/vault-genome/evidence/tree/main/runs/azure-cgpu/20261014T113334Z) and its
   `-returnpath` — the day's driver 595.91.07, its manifests fetched during the
   handshake, the 32B genome EXACT on the H100 in 238 s. C18 (the
   cross-cloud failover to the H100) too:
   [`runs/failover-cgpu/20261014T121030Z`](https://github.com/vault-genome/evidence/tree/main/runs/failover-cgpu/20261014T121030Z), generation
   1 restored on the H100 under driver 595.91.07 and gated EQUIVALENT, RTO
   19.86 s. No record names the previous runtime any more: every kit has run
   on the raised one, and each claim cites both records. CI and the acp-compute image install the runtime from the
   hash-pinned locks — `requirements-ci.lock` from PyPI, the torch wheel in
   `requirements-torch-cpu.lock` from the PyTorch CPU index — each with its
   own `--index-url` under `pip --require-hashes`, every wheel checked
   against its sha256 and no index standing in for another; since
   2026-10-15 so do the hardware kits, a GPU host adding the CUDA 12.6
   libraries from `requirements-cuda.lock` (PyPI, the same files NVIDIA
   publishes on its own index) and the torch cu126 wheel with its triton
   from `requirements-torch-cu126.lock` (the PyTorch cu126 index), proven
   on the drill's two legs, the Return Path guest and the confidential
   H100 that day. The AWS Nitro
   kit is the one kit the runtime raise does not reach: its records
   ([`runs/aws-nitro`](https://github.com/vault-genome/evidence/tree/main/runs/aws-nitro), May 2026) are attestation
   documents and certificate chains, not the worker's arithmetic. Its own
   toolchain was brought to the release's on 2026-10-14 — Go 1.27.2 on the
   parent host and in the enclave builder, images pinned by digest,
   `vsock-attest` on current dependencies with a committed `go.sum` (the
   indirect `golang.org/x/net` 0.10.0 and `x/sys` 0.8.0 had carried 23 OSV
   advisories, none reachable from the helper's code by govulncheck) — and
   an enclave image built from this tree measures differently (PCR0–PCR2)
   from the May 2026 cohort's. The kit ran on this tree on 2026-10-14
   ([`runs/aws-nitro/2026-10-14`](https://github.com/vault-genome/evidence/tree/main/runs/aws-nitro/2026-10-14), one m5.xlarge in
   us-east-2a): a production-mode document over vsock with PCR0–PCR2 equal
   to the built image's, the chain to AWS Nitro Root CA G1, the seal/open/
   verify round trip, the tamper refusal, the chain of six and byte-identical
   inference, as in May.
   Advisories came out since (queried 2026-12-26): 44 against `filelock`
   4.1.1 and one against `setuptools` 84.0.0, two helpers in the lock, and one
   against `transformers` 5.19.0. The helpers are raised, to `filelock==4.7.0`
   and `setuptools==84.2.1`: the runtime a genome's record names has neither of
   them, and neither has a part in the arithmetic. `transformers` stays where
   it is, for every record above stands on that version. Its advisory
   (GHSA-p9cj-vqc4-6qf6, fixed in 5.25.0) is of the server that `transformers
   serve` starts, and nothing here starts it; `workers/genome/osv-scanner.toml`
   ignores it by id until 2027-03-31, and the version is raised together with
   the measurements. Since the same day the gate reads every list of packages
   in the tree (`docs/doctrine/ci-security-policy.md` §5); before, it read two
   Go modules.

15. **Release signatures are the `.sig` + `.cert` pair, on cosign 2.x pinned
   (2026-09-17).**
   cosign 3 signs a blob into one Sigstore bundle by default and ignores the
   flags that write the pair; the 0.3.0 release run failed on it after the
   installer moved to v4. `release.yml` pins cosign 2.6.5, so the assets and
   every documented `cosign verify-blob --signature … --certificate …`
   (README, `docs/security/supply_chain.md`, the disaster-recovery runbook,
   the release procedure, vaultgenome.com) stay valid. The move to bundles
   (`--bundle <asset>.sigstore.json`, `cosign verify-blob --bundle`) changes
   the assets and all of those documents together and is made as one
   release, not in passing.
   **RESOLVED (2026-10-15, from 0.4.3):** `release.yml` writes a Sigstore
   bundle in the new bundle format (`<asset>.sigstore.json`: the
   signature, the certificate and the Rekor entry in one file) beside
   each `.sig` + `.cert` pair — 48 signed assets and the provenance. The
   check that needs no route is `cosign verify-blob --new-bundle-format
   --bundle <asset>.sigstore.json --trusted-root trusted_root.json`, the
   trust root a file from `cosign initialize`'s cache on a connected
   machine; `--offline` is not it — on cosign 2.6.5 it still updates TUF
   from the mirror and fails without a route (measured on the rehearsal
   `v0.4.3-rc1`, whose bundles were the old format). The rehearsal
   `v0.4.3-rc2` verified all twelve bundles with the network denied, and
   on the air-gap drill's guest with egress denied; the README, the
   first-deployment guide, the release procedure §5, the supply-chain
   page, the disaster-recovery runbook and the release-deploy kit give the
   bundle check beside the pair. cosign stays pinned at 2.6.5.
18. **The authority's memory grew with every job served, about 110 KB a
   job, without bound — found by the soak and fixed the same day
   (2026-10-16).** The soak (C33) ran one sagvd at
   `runtime.max_sessions: 3` with three workers for an hour: its
   resident memory went from 16 to 280 MB over 2429 jobs on TDX (108 KB
   a job) and from 17 to 205 MB over 1607 jobs on SEV-SNP (117 KB a
   job), linearly, while its open descriptors stayed at 13–14 and the
   workers' memory at 39–51 MB. Three things kept every job. The
   in-memory job map (`cmd/sagvd/job_queue.go`, `jobs`) held each
   finished job's flow, verdict and candidate so that `GET /v1/jobs/{id}`
   could answer from memory, although the store on disk already kept the
   view (ADR 0026) and `GetRaw` already read it; now a finished job
   leaves the map as soon as the store has accepted its view, and `GET`
   answers from disk (a view the store refuses keeps the job in memory;
   without `queue.path` nothing changes, and the daemon's warning at
   start says so). The persistent audit chain
   (`internal/audit/chain/persistent.go`) appended every sealed event to
   an in-memory slice and loaded every stored event when it opened; now
   it keeps its tip and its length, the store gained `Walk` and `At`,
   opening and `Verify` walk the store one event at a time, `EventAt`
   and `Events` read it. The session issuer
   (`internal/vault/session/issuer.go`) kept every session it ever
   issued, about a kilobyte each, with nothing to drop it — found by the
   two-hour soaks after the first two fixes, which still rose that much
   a job; now a session is forgotten once it has been expired for as
   long as it lived. Proven by the same soak run for two hours on the
   finished code (C34): the authority's anonymous memory — its heap and
   stacks — went from 6.5 to 12.2 MB over 4901 jobs on TDX and never
   above 14.6 MB, from 6.0 to 11.4 MB over 3223 jobs on SEV-SNP and
   never above 13.8 MB, the last hour within 10–15 MB on both: flat
   within the garbage collector's swing, where the first soak would have
   put 540 MB. What still grows is on disk, by design: the audit log at
   about 34 KB a job (sixteen events of 2.1 KB) and the job views at
   about 14 KB a job, 48–52 KB a job in all, 2.8 GB a day at 40 jobs a
   minute; the pages of those two bbolt files that the daemon has
   touched show in its resident set as file-backed memory (10 → 103 MB
   over the two hours on TDX) and are the kernel's to reclaim, not the
   process's to keep. Since ADR 0027 the audit log closes into segments
   — the live file moves into `audit.archive_dir` at
   `audit.segment_events` events or `audit.segment_max_age_seconds`,
   its closing on the record as the next segment's first event, and
   nothing in the daemon deletes an archive — and finished jobs expire
   from the job store after `queue.retain_finished_seconds` (that file
   plateaus at the window's high-water mark; bbolt reuses its pages).
   Both are off unless set; `acpctl provision` sets them. `acpctl audit
   verify` walks the archives and the live file as one chain and checks
   every archive against the record that closed it. Measured on SEV-SNP
   (C38): with segments of 5000 events and a window of twenty minutes,
   an hour of 1609 jobs left five archives of 16 MiB, a live file of
   0.25–16 MiB and a views file flat at 16 MiB from the 22nd minute; the
   six files verified as one chain in 2.5 s.

17. **A burst of attestation requests on one GCP SEV-SNP guest is
   rate-limited by the host: all but the first wait about 10 s
   (2026-10-16).** Every Return Path session makes the authority quote
   once (its report over the session's challenge) and the worker quote
   once; a daemon's start makes one for its identity. Measured in
   `scripts/hardware-test/gcp-sev-snp/returnpath-parallel` (run
   `20261016T122044Z`, C32): with three workers starting at the same
   second, their identity reports all came 10.3 s later; with three
   sessions opening at once, one handshake took 49 ms and two 10.3 s;
   the authority's quote histogram shows the same (one 10.2-s quote of
   seven, two slow of nine). Spaced out, a handshake costs about 25 ms.
   The kernel's sev-guest driver retries the host's «busy» answer on
   its own schedule and logs nothing; the host's exact policy is not
   published in our library. Consequence: `runtime.max_sessions`
   parallelises the authority's work, but a burst of N handshakes on one
   SEV-SNP guest still serialises on the chip at about 10 s per
   throttled request. Spread the workers' dials
   (`dial_backoff_initial_ms`, `idle_between_jobs_ms`) and expect the
   first handshake after a quiet period to be the fast one. Intel TDX on
   GCP does not throttle this way: the kit's TDX twin (run
   `20261016T123114Z`, c3-standard-8) opened three sessions at once at
   90–165 ms each and the authority's nine quotes took 0.52 s together.
   Over an hour under steady load (the soak, C33: three workers dialing
   as fast as they finish, 27 handshakes a minute) 767 of the authority's
   1609 handshakes waited between one and seven seconds (p50 58 ms, p90
   6.16 s, two of 10.3 s; 2610 s of waiting in the hour across the three
   workers), and the host did 1607 jobs where the TDX twin did 2429.
   Not yet known: Azure's SEV-SNP hosts; whether a quote could cover
   several sessions is a wire question for ADR 0025's successor.

16. **The job queue is in memory: a job in flight when the authority's
   host is lost is lost with it (2026-10-15).**
   `sagvd` keeps accepted jobs in memory (`cmd/sagvd/job_queue.go`); the
   audit log is on disk. The authority-loss drill
   (`scripts/hardware-test/authority-loss`) deleted the authority's VM in
   the middle of a job on real SEV-SNP, three times: a fresh host became
   the same authority — its key material from the operator's safe sealed
   to the new chip, its escrow key through the recovery ceremony, its
   audit chain continued from the replica — and signed the next verdict
   49–50 s after the host had its runtime, in all three runs (236 s, 237 s
   and 489 s from the deletion with the host created on demand, the third
   on a slow package mirror); the job in flight had to be resubmitted,
   and the audit events the old host appended for it after its last
   replica died with the host. The disaster-recovery runbook's scenario 4
   carries the procedure and the numbers.
   **REDUCED (2026-10-15, ADR 0026):** with `queue.path` the queue is on
   disk, and a restarted `sagvd` admits again what it had queued or in
   flight by itself, on the record; what the host loses is what its last
   replica lacks. The drill's next run replicates the job store beside
   the audit log, so that the new host resumes the lost job instead of an
   operator resubmitting it; a continuous replica is the remaining step.
   **The host-loss case proven (2026-10-15, run `20261015T204339Z`):**
   the drill replicates the job store the moment a job is accepted; the
   new host's `sagvd` admitted the lost job again by itself (`resumed`,
   attempt 2, the same job id and request id) and signed its verdict
   EXACT 49.1 s after its runtime was ready, 233.5 s from the deletion;
   nothing was resubmitted, and the chain ran on from the replica's 81
   events to 113, verified offline. What remains is a continuous replica
   in place of the drill's per-job copies.

19. **EC2 on AMD SEV-SNP (`aws-sev-snp`, ADR 0038) names no machine, and its
   sealing key is the fleet's.** The report is signed by the provider's VLEK
   and carries no CHIP_ID (sixty-four zero bytes), so a policy cannot pin an
   EC2 machine (`sev_snp.chip_ids` is refused for the family); it pins the
   provider instead (`tee.peer.csp_ids`, the VLEK's CSP_ID, one per region;
   `acpctl provision` writes it on both sides from 0.16.0 on, and a deployment
   made before has it only where somebody wrote it in:
   [upgrading](docs/operator/08_upgrading.md))
   and the record carries REPORT_ID per boot. The firmware's derived key —
   the sealer on SEV-SNP — gave the same bytes on three EC2 hosts in two
   zones and across a reboot and two stop/starts (the first capture,
   2026-10-29): a key file sealed on EC2 opens on any EC2 SEV-SNP guest of
   the same launch measurement and guest policy, not on one machine. There
   is no vTPM on EC2 in this build, so the boot after AWS's UEFI is not in
   the measurement and not pinned (`tee.sealer tpm2`/`both` refused), and
   the delegated Verifier (`tee.peer.verifier`) does not read the VLEK
   beside the report yet. A customer who needs a machine or a boot pinned
   has GCP and Azure for that; the claim for EC2 (C58) is a deployment
   attested under AMD's root through the provider's key, gated EXACT, the
   audit log verified — once, in one region, on one instance type, from
   the tree's binaries, without a reset; the one-button deployment on EC2,
   with a stop and a start, is C59.

20. **The console (ADR 0039) is one person's hands, on what a deployment already
   does.** One holder of the stop and of the right to order a move: no second
   person, no login to a bank's identity provider; a person's key is a 0600 file
   on their computer, so their account there is their access, and an Ed25519 key,
   so the `cnsa` profile has no console yet. A pass carries the pin it is checked
   against, so whoever can replace a pass before it is opened can point a person
   at another server; a table of known measurements in the binary would narrow
   that. A move needs the old server alive and the same base model on both; it
   does not switch the bank's clients, and the sealed model travels whole, with no
   resume. The page reads the live segment of the journal; closed segments stay
   `acpctl`'s. Updating a server is not on the page: `08_upgrading.md` is still a
   person with a terminal. The macOS and Windows files are not yet signed by a
   Developer ID or an Authenticode certificate, so those systems warn before the
   first opening. On a Linux that is not Debian or Ubuntu the page opens in the
   browser.

   Of a fleet (ADR 0046) it shows one at a time: one data directory keeps the
   pass of one. The key that stops the fleet is the key its policy is signed
   with, so the operator's computer holds both. Every machine of the custody
   keeps its own list of people, so an invitation or a removal is done on each,
   and the operator asks again one that was away. An invitation nobody has used
   cannot be taken back, at a daemon's console either: it ends by its own time,
   three days unless another was given.

21. **Under a policy that names one standby the model moves once (ADR 0012, ADR 0041),
   and training continues to the bit only where the arithmetic is the same (ADR
   0040).** A policy that names a fleet has no such end (23). With
   `genome.after_restore` configured and its sentinel named in the policy, a
   standby trains on after a failover, seals what it trains under its own
   sentinel and answers, and the authority records the chain it continues
   ([C62](VERIFIABLE-CLAIMS.md#c62)). It does not move again under that policy:
   one serial performs one failover (ADR 0012), so the standby that became the
   primary is watched, its loss is declined on the record, and a second hop
   needs a new policy and an operator's signature first — that refusal is held
   by the live test on the release binaries, not by a run on hardware. What
   goes on is one command of the operator's, run once per restore whose
   required gate passed: whether its services come back after the standby
   reboots is the command's business (the kit's transient units do not), and
   whoever can edit the destination's configuration decides what runs. The
   answers and the training share the machine's cores: `vg-genome answer` has
   its idle threads sleep, so the training keeps most of its speed beside the
   questions (on the record 51.0 s against 38.9 s alone for eighty
   steps, 323 s against 261 s for the training command as a whole) and
   an answer waits behind the training's threads (10.9 s against 3.2 s);
   where answers must be quick while training runs, give them cores of
   their own. `vg-genome answer` is a process, not a serving stack:
   plain HTTP behind a bearer token, greedy decoding without a cache, no
   accounts, limits or TLS; the stop list stops keys and gate jobs, not a
   training process, a sentinel or `answer` that already run. A sentinel
   attests its records, and a policy pins a TEE, on SEV-SNP on Compute Engine
   and the simulated TEE only. Of training itself: the continued genome is the
   recipe byte for byte on a machine with the source's arithmetic, and only
   `replay` on that machine says it is one (an EXACT gate compares the model's
   outputs, not the kernels training uses); where the float kernels differ in
   their last bits it is the recipe within that difference, which `replay`
   reports and nothing bounds in advance. What a machine trained after its
   last sealed generation — a standby's first steps after a restore among
   them — is lost with it and is taken again from that generation. Going on
   means the same recipe: new data or other hyper-parameters start a recipe,
   they do not continue one. The optimizer is AdamW; on `mps` the device's
   generator is not carried. A genome written by a release before this one
   carries no state and cannot be continued. On hardware it has run with a
   0.5B base on the CPU, on AMD Milan machines in two clouds, which took the
   recipe to the same bits ([C61](VERIFIABLE-CLAIMS.md#c61), and again on the
   standby of [C62](VERIFIABLE-CLAIMS.md#c62), started by the destination
   while the model answered); a CPU of another family and a GPU have not been
   measured, and bfloat16 is held by the tests' tiny model only.
22. **The release authority is a set of custodians (ADR 0042): two of three give a key
   back, and losses are survived one after another, for as long as the reserve
   lasts.** With 2 of 3 one custodian may be lost or compromised; from a loss until
   every member of the new set holds its share of the new sharing, both that remain
   must work correctly. Two lost at once is beyond 2 of 3 — the one left gives no
   key —: a larger set (the same formats, stage 5 of the plan) or a new policy signed
   by the operator. When the policy's reserve is used up the operator signs a policy
   with more. Where the policy names one standby the set is made whole with no person,
   and the next failover takes the operator's next policy (ADR 0012) — on the record
   ([C63](VERIFIABLE-CLAIMS.md#c63)) the operator signed it once, between the two
   losses; where it names a fleet the model moves on without one (23). A custodian
   the others cannot reach is held lost though
   it lives, and a primary that k custodians cannot see is failed over though it
   lives (C35); if the decisions of those k run out before the standby has restored
   and the primary is then seen again, nobody confirms that restore, and moving on
   takes a new policy. If two custodians are lost one over the other while a
   replacement is half accepted, the set goes on by its old shares, a restore still
   works, and the operator's next policy makes it whole (the reserve's rank, an
   accepted limit). Custodians of one chip family share that family's flaws: the
   policy can name custodians on AMD SEV-SNP and on Intel TDX (ADR 0022), and does
   not require it; on the record all three are AMD SEV-SNP — Milan on Compute Engine
   and EC2, Genoa on Azure. On Azure the cloud places the machine, and a host whose
   chip firmware is under AMD's floor is refused by the release's verifier before
   anything is made: the run is placed anew (10 times in the runs of the record). No
   test shows the order of two replacements of one rank — the rule of one side
   decides first —, and no exercise builds a custodian's log as its host wires it
   when it follows the reserve after a restart. ADR 0042, "What it assumes, and its
   limits", has the whole list.
23. **A fleet moves the model from server to server by itself, one loss after another
   (ADR 0044, ADR 0045).** Under a policy that names a fleet each turn of the ring has
   its move, and nobody signs between two of them. What it does not do yet:
   - *Two losses in a row.* A new primary lost before another server holds whole what it
     sealed first leaves no server to go to. The custodians decline the move and say
     why; nothing is destroyed; the model stands until that server is back.
   - *A state that restores on no server.* Each server the rule allows is tried once in a
     decision's life; no custodian goes back to an older state by itself.
   - *A fleet changed on the run.* Another server, custodian or rule is the operator's next
     policy, and every daemon is started again under it, one after another, in the order
     guide 11 gives; the ring goes on in its turn.
   - *Old states are not cleared away.* A server keeps the sealed file of every state it
     took. Nobody can open one once the custodians have destroyed its shares, and the
     disk fills: guide 11 has the command that removes them, and a rule can ask for room.
   - *The address people ask the model at.* The fleet moves the model, not the address.
   - *What the model starts elsewhere.* The hand stops the processes it started and
     theirs. A container of an engine's, or a unit of the service manager's, is not one.
   On EC2 the chip's report names no machine: a server there is told from another by its
   sentinel's key. A stop in the middle of a move, and a move that came to nothing after a
   share was released, can hold the next one back for a decision's life (15 minutes unless
   the policy says otherwise). The consoles show one fleet at a time.
