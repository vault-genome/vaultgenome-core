# The Continuity Drill

One question, asked of real hardware: **if the machine running your model is
taken, does the model survive — and can you prove the thing that came back is
the same model?**

This document is the answer we can defend. It is a narrative of eleven
drills that ran on live confidential machines — AMD SEV-SNP guests on Google
Cloud, EC2 and Azure, an Intel TDX Trust Domain and an Azure confidential GPU VM
as standbys — with every number
copied from the record of its run in
[`vault-genome/evidence`](https://github.com/vault-genome/evidence). Nothing here is simulated
except the adversary and, from the seventh on, the loss of power,
and both only ever touched our own machines.

Every claim below is indexed in [VERIFIABLE-CLAIMS.md](../VERIFIABLE-CLAIMS.md)
with the file that proves it and the command that reproduces it.

---

## Why a drill and not a benchmark

Backups are measured by whether they restore. AI systems are not, because
restoring the bytes of a model is the easy half. The hard half is the question
a regulator, an insurer or a board will actually ask: *is what came back the
same model, and who authorised it to come back there?*

So the drill has to end in a **verdict**, not a checksum. That is what the
equivalence gate produces, and it is why the interesting number in this
document is not a restore time but the line where our own gate **refuses** to
say EXACT.

---

## Drill I — A fine-tune is born in a TEE and survives the hardware

*Run `20260914T234359Z`. Evidence:
[`runs/gcp-drill/20260914T234359Z`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-drill/20260914T234359Z)*

### 1. Something worth losing

Inside an AMD SEV-SNP confidential VM on GCP, `workers/genome` fine-tunes
**Qwen2.5-0.5B-Instruct** with LoRA, deterministically: pinned seeds, pinned
dependencies, a recorded recipe. Training loss falls **5.325 → 0.00090** over
**75.8 s**, producing **540,672** adapter parameters.

This is the point of the exercise: from here on, there is a real artifact whose
loss would be a real loss.

### 2. It is sealed as a genome, not copied as weights

The platform does not back up the model. It seals the **genome**: the base
model's content digest, the fine-tune as a sealed LoRA delta, and the recipe
that produced it.

| | bytes |
| - | - |
| Base weights (`model.safetensors`) | 988,097,824 |
| **Sealed genome bundle** | **2,208,446** |
| Ratio | **1 : 447** |

The bundle is AES-256-GCM in 1 MiB segments under a **fresh key that is not
inside the file**. The key is escrowed to the release authority at seal time,
so the sealing machine keeps nothing that can open it. Key ID
`genome-fe5271f12d8c-g0-86a89c199469`.

That last sentence is the security property that makes the rest possible: the
bundle can be replicated anywhere — object storage, another cloud, a tape —
because possessing it is not possessing the model.

### 3. It is moved to hardware that has never seen it

The bundle and the escrowed key are delivered to a second machine in another
region. Opening authenticates **every segment before a byte of it is used**,
restores into staging, checks each file against the sealed snapshot, and only
then moves the tree into place:

> 5 files, 2,202,926 bytes, `tree_sha256: 5fe536b0…9503`,
> `restored_verify: "ok: every file matches its recorded digest"`.

### 4. The gate delivers a verdict — including against us

The restored model is replayed against 16 sealed reference fixtures. The gate
walks a **determinism ladder**, trying the strictest door first:

| Destination | door 0 `pinned-replay` | door 1 `native-float` | max abs Δ logit | Verdict |
| - | - | - | - | - |
| Source AMD CPU (the pinned runtime) | **EXACT** | — | **0** | 16/16 bit-identical |
| **NVIDIA L4**, another region | **FAIL** | EQUIVALENT | 1.907e-4 | 16/16 same top-1, same greedy continuation |
| **Intel CPU** | **FAIL** | EQUIVALENT | 1.450e-4 | 16/16 same top-1, same greedy continuation |

Read the middle column again. On foreign hardware **our own gate fails its own
strictest door**, writes that failure into the signed verdict, and only then
falls through to the door whose tolerance was declared in advance (`atol 1e-2`,
`rtol 1e-3` — the measured error is ~50× inside it).

A system that reported "EXACT" here would be easier to sell and impossible to
trust. The `attempts` array in
[`gate-gpu.json`](https://github.com/vault-genome/evidence/blob/main/runs/gcp-drill/20260914T234359Z/gpu/gate-gpu.json)
is the receipt.

### 5. And the recipe replays bit for bit

On the pinned runtime, re-running the sealed recipe reproduces the adapter
exactly — `max_abs_diff 0.0`, every training loss identical. The genome is not
just restorable; it is *re-derivable*.

---

## Drill II — The machine is taken, and the model moves on a signature given in advance

*Run `20260915T021334Z`. Two live SEV-SNP VMs. Evidence:
[`runs/gcp-failover/20260915T021334Z`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-failover/20260915T021334Z)*

### 1. A sentinel keeps the running model sealed

On the primary, `acpctl sentinel watch` runs a loop: check tripwires **first**,
then seal the settled new state as the next generation with its key escrowed to
the authority, then emit a signed heartbeat. Generations accumulate as a chain.

Order matters. Checking before sealing is what prevents a compromised state
from ever becoming a sealed generation.

### 2. The intrusion

We tamper with a canary path on our own primary. The sentinel's next tick sees
it:

```
wire: path   target: /root/canary
want: e91a347f…da7d      got: 45bb3701…2170
```

It **does not seal**. It signs a compromise report and exits 3. The last clean
sealed state is **generation 1**, sealed 9.0 s before the intrusion.

### 3. The authority decides — because an operator signed for it in advance

The authority observes the compromise report **2.53 s** later and evaluates it
against a **failover policy the operator signed beforehand**, which pins the
sentinel's public key, names exactly one standby with its expected measurement,
lists the triggers, and caps the acceptable RPO.

The decision is written to the signed, hash-chained audit log
(`FAILOVER_DECIDED`) **before any key moves**:

> `decision: failover` — *"compromise-report under failover policy serial 1:
> restore generation 1 on the standby"*

### 4. The key goes to attested hardware, and only there

The key for generation 1 is released to a destination that presented a valid
SEV-SNP attestation whose measurement the policy admits:

> `destination_kind: gcp-sev-snp`,
> `destination_measurement_hex: 7dc7c12e…125acc`,
> `policy_version: failover-policy-v1;failover=1;revocation=1`

### 5. The standby restores, gates, and signs a receipt

| Phase | Measured |
| - | - |
| Detect — tripwire → authority observes | **2.53 s** |
| **RPO** — data at risk | **9.00 s** |
| Key release | 0.27 s |
| Restore — 5 files, 2,202,926 B | **13.2 ms** |
| Gate on the standby | 13.54 s |
| **RTO — intrusion → gated, confirmed, running model** | **16.81 s** |

What came back matters more than how fast:

- **generation 1** — the clean state, *not* the tampered one;
- gate level **EXACT**, 16 fixtures, `max_abs_err: 0`, against a policy that
  required only `EQUIVALENT`;
- audit chain of 5 events, verified, tip `6f9ca6ea…626c`;
- a TEE-signed restore receipt the source verifies before recording the move.

Roughly seventeen seconds after an intrusion, the model is running on different
hardware, and there is a signed, hash-chained record of who authorised it, what
was released, where it went, and proof that it behaves identically.

---

## Drill III — The standby is a confidential GPU in another cloud

*Run `20260916T150456Z`. A GCP SEV-SNP primary and authority, an Azure NCC
H100 v5 standby. Evidence:
[`runs/failover-cgpu/20260916T150456Z`](https://github.com/vault-genome/evidence/tree/main/runs/failover-cgpu/20260916T150456Z)*

Drill II again, with one thing changed: the machine the model comes back on
is not another CPU confidential VM in the same project but an Azure
confidential GPU VM on the other side of the Internet — an AMD SEV-SNP guest
under Azure's paravisor with an H100 in confidential-computing mode,
attesting as `azure-cgpu` (ADR 0019): the chip's report from the vTPM, a TPM
quote per challenge with the boot pinned, and NVIDIA's signed tokens for the
GPU.

### 1. The operator names the GPU in advance

The policy (serial 1) pins the primary's sentinel key and chip, and the
standby: kind `azure-cgpu`, its endpoint, its launch measurement
`aa7c9da5…0eef`; the authority's verifier registry pins the vTPM's boot as
well (`pcr_digests: 92fe2c20…26e2`) and holds the Milan anchors it verifies
the primary's reports with. The authority's escrow key is sealed to its own
SEV-SNP chip, as in Drill II.

### 2. The intrusion, and the primary's attested word

The primary fine-tunes two generations; the sentinel seals each with the
chip's report on every record. The attack lands at 15:12:32Z: the tripwire
fires, the sentinel reports `compromised` naming generation 1 as the last
good state, and exits. The authority takes that report only with the primary
chip's report on it.

### 3. The key goes to the GPU — on the chip's, the vTPM's and NVIDIA's word together

> `destination_kind: azure-cgpu`,
> `destination_measurement_hex: aa7c9da5…0eef`,
> `policy_version: failover-policy-v1;failover=1;revocation=1`

Before the key left the authority, the handshake's Evidence was verified
under one nonce: the SEV-SNP report to AMD's Genoa root, the TPM quote under
the attestation key the chip named, its PCR digest matching the pin, and
NVIDIA's ES384 tokens under NVIDIA's key set with the claims policy
(`GH100`, secure boot, no debug, signed manifests, measurements matched).

### 4. The model comes back on the H100, and the gate says so

| Phase | Measured |
| - | - |
| Detect — tripwire → authority observes | **5.59 s** |
| **RPO** — data at risk | **12.00 s** |
| Key release — across the Internet, mTLS | 1.30 s |
| Restore — 5 files, 2,202,999 B | **11.4 ms** |
| Gate on the H100 | 12.11 s |
| **RTO — intrusion → gated, confirmed, running model on the GPU** | **24.99 s** |

- **generation 1** — the clean state, not the tampered one;
- gate level **EQUIVALENT**, door native float on `cuda`, 16 fixtures,
  `max_abs_err: 1.52e-4` against atol 1e-2 — the honest level for a model
  trained on CPUs and proven on a GPU; EXACT is a same-device property
  (Drill II had it on the pinned runtime);
- the receipt signed by the standby carries the same `azure-cgpu` Evidence,
  and the key was erased on the standby after the restore;
- audit chain of 5 events, verified, tip `d46be63a…943a`.

One second slower than Drill II, one cloud further — and the machine that
took the model is one whose GPU signed for its own firmware and driver.

---

## Drill IV — The standby is the other CPU TEE family

*Run `20260916T181528Z`. A GCP SEV-SNP primary and authority, a GCP `c3` Intel TDX
Trust Domain as the standby. Evidence:
[`runs/failover-tdx/20260916T181528Z`](https://github.com/vault-genome/evidence/tree/main/runs/failover-tdx/20260916T181528Z)*

Drill II once more, with the machine the model comes back on a Trust
Domain — Intel's confidential VM, not AMD's: `acp-bootstrap` attesting as
`gcp-tdx` (ADR 0018), a TDX quote per challenge that the authority
verifies to Intel's root through the PCK chain, with Intel's signed word
on the platform, the TDX module and the Quoting Enclave. One operator
policy, two roots of trust.

### 1. The operator names the Trust Domain in advance

The policy (serial 1) pins the primary's sentinel key and chip
(`69da361d…c790`) and the standby: kind `gcp-tdx`, its endpoint on the VPC, its
measurement `ed70198a…177b` — the image's MRTD and three RTMRs folded into one
word. The authority's registry holds the `gcp-tdx` entry beside the Milan
anchors it verifies the primary's records with; the TCB documents it
fetched from Intel, and verified, are in the evidence.

### 2. The intrusion, and the primary's attested word

At 18:27:18.85Z the tripwire fires; the sentinel's compromise report
carries the primary chip's report, the authority observes it 10.11 s
later and decides at 18:27:28.96Z: generation 1, the last sealed before
the attack.

### 3. The key goes to Intel's silicon, on Intel's word

The handshake across the VPC: the authority's challenge, the Trust
Domain's quote for it — the attestation key and the PCK chain to the
pinned Intel SGX Root CA, Intel's signed TCB info and QE identity current
for the platform, no DEBUG, the measurement the policy pinned — verified
at 18:27:30.04Z, and the key released 1.09 s after the decision.

### 4. The model comes back on Intel CPUs, and the gate says so

| Phase | Measured |
| - | - |
| Detect — tripwire → authority observes | **10.11 s** |
| **RPO** — data at risk | **12.00 s** |
| Key release — across the VPC, mTLS | 1.09 s |
| Restore — 5 files, 2,210,917 B | **11.6 ms** |
| Gate on the Trust Domain's CPUs | 10.87 s |
| **RTO — intrusion → gated, confirmed, running model on Intel silicon** | **24.09 s** |

- **generation 1** — the clean state, not the tampered one;
- gate level **EQUIVALENT**, door native float on `cpu`, 16 fixtures,
  `max_abs_err: 1.45e-4` against atol 1e-2 — the references were sealed
  on AMD Milan cores and the model proven on Intel Sapphire Rapids cores,
  and float32 is not byte-identical across CPU vendors either: the same
  order of difference as CPU↔GPU in Drill III (1.52e-4). EXACT is a
  pinned-runtime property (Drill II had it); the integer door is the
  byte-portable route;
- the receipt signed by the standby carries its TDX quote as Evidence,
  and the key was erased on the standby after the restore;
- audit chain of 5 events, verified, tip `03758aa2…4cb3`.

One policy, two vendors' roots of trust: the machine that lost the model
was AMD's word, the machine that took it Intel's, and the operator signed
for the move before either had happened.

*Since ADR 0022 the authority itself can be a Trust Domain: in
[`failover-tdx-authority`](../scripts/hardware-test/failover-tdx-authority/README.md)
(run `20260916T200841Z`) the authority's escrow key is sealed to the guest's vTPM
under a policy of the pinned boot, re-provisioned through the recovery
ceremony on TDX, and the same failover runs with RTO 20.27 s — the
authority, the primary and the standby on three different roots of
trust.*

---

## Drill V — The authority says no

*Run `20260916T191033Z`. The failover drill's two GCP SEV-SNP machines, one attack,
eight policies. Evidence:
[`runs/failover-negatives/20260916T191033Z`](https://github.com/vault-genome/evidence/tree/main/runs/failover-negatives/20260916T191033Z)*

Drills II to IV each asked the authority one question and got one yes.
This drill asks eight against the same compromise report and expects
seven refusals, each for a different reason, each decided where the code
decides it: on the audit record for a trigger that reaches the policy
engine, at the door for a policy that cannot be admitted at all.

### 1. Seven ways to say no

| # | The operator's policy | The answer |
| - | - | - |
| 1 | stood 45 s; armed before the attack, expired when the report came | declined on the record — *failover: policy serial 1 expired at 2026-09-16T19:14:30Z* |
| 2 | allows at most 1 s of lost state | declined — *the newest trustworthy genome, generation 1, was sealed 11.996s before the trigger; the policy allows at most 1s* |
| 3 | quarantines a day | declined — *no genome in the verified chain was sealed by 2026-09-15T19:21:48.792219003Z and checks out* |
| 4 | a good policy, under an operator stop | decided, hand-shake, **the chip verified** — and the release **denied** — *operator stop in force (revocation serial 2): incident review* |
| 5 | pins another machine as the standby | decided, hand-shake, **the chip verified** — and **denied** — *failover policy serial 5 releases only to its standby (gcp-sev-snp, measurement [69da361d…c790]); gcp-sev-snp 21199b36…9546 is not it* |
| 7 | policy 6 again, after its move | refused at the door — *failover: policy serial 6 already carried out a failover (audit event xcc-evt-…000c); moving again needs a new policy* |
| 8 | signed by a stranger | refused at the door — *failover: signature does not verify under the operator key* |

Runs 4 and 5 are the ones to read twice. The standby is genuine: its SEV-SNP
report verified under the authority's nonce
(`CROSS_CLOUD_ATTESTATION_VERIFIED`). The key still did not move, because the
operator's stop list said stop, and because the policy named another machine.
Hardware says who you are; the operator says whether you may.

### 2. The one move, and what it refused to carry

Policy 6 is a good policy, and the replica it acts on has been reached by the
intruder: one byte of `gen-000001.genome` flipped (`addaaf0c…be7d` →
`640046c8…5671`). The chooser reads the sentinel's signed record for
generation 1, hashes the bundle, and sets it aside on the record — *sentinel:
gen-000001.genome hashes to 640046c8…5671 (2216819 bytes), the record says
addaaf0c…be7d (2216819 bytes)* — then takes generation 0, the newest state
whose bytes match the sentinel's word:

| Phase | Measured |
| - | - |
| **RPO** — the attack less generation 0's seal | **270.0 s** |
| Key release | 0.04 s |
| Restore — 5 files, 2,209,723 B | **12.7 ms** |
| Gate on the standby | 11.80 s |
| Failover — trigger observed → confirmed | 12.06 s |

Generation 0 came back **EXACT** (16 fixtures, `max_abs_err: 0`) on the same
runtime. Four and a half minutes of training given up rather than one
corrupted byte restored — and the record says which byte, in which bundle,
against which signed hash.

### 3. One record

Sixteen events on one hash-chained audit log, verified offline, tip
`05a015c1…7161`: three declines, two decisions that ended in
`KEY_RELEASE_DENIED` after the chip verified, and one that ended in
`CROSS_CLOUD_RESTORE_COMPLETED`. Runs 7 and 8 left nothing on it, on purpose:
a spent or unsigned policy is refused before the authority acts on its behalf.
The stop list, the policies and the audit log share one operator key — which
is why a stranger's policy, issued under the operator's key id, is refused at
the door.


---

## Drill VI — The authority is lost

*Runs `20261015T171848Z`, `20261015T173009Z`, `20261015T174115Z`. Two GCP SEV-SNP
machines, one after the other. Evidence:
[`runs/authority-loss`](https://github.com/vault-genome/evidence/tree/main/runs/authority-loss)*

Drills II to V lose a primary and watch the authority move the model.
This one loses the **authority** — `sagvd`, the process that signs every
verdict and holds the escrow key — and asks how long until a fresh
machine *is* that authority again, and what of it comes back.

### 1. What an authority is made of

Before the first job, machine A does what an operator does before relying
on an authority. The key material `acp-keygen -private` made — the signing
seeds, the TLS identities, the API token, the worker registry — goes to
the **operator's safe** before the host seals its own copies to its chip
(`sagvd seal-keys`, `acp-compute seal-keys`,
[ADR 0023](adr/0023-the-daemons-key-files-sealed-to-the-host.md)); in the
drill the safe is an object in the run's private bucket, the model of a
secrets manager. The escrow key is made inside `sagvd`, sealed to the chip,
and wrapped to the operator's recovery key
([ADR 0016](adr/0016-escrow-key-sealed-to-the-release-host.md)); the
envelope goes to the safe. Then A fine-tunes a tiny model, seals it, and
runs gate jobs over the Return Path in a loop — a job every eight seconds,
5.3 s each, sixteen audit events each — replicating its state after every
job: the audit log and the genomes, as one tar in the bucket, with the
job's tip in a manifest.

### 2. The deletion

The runner waits until A has completed three jobs, then deletes the VM
while a job is in flight. The guest gets no warning: `gcloud compute
instances delete`, issued at a moment the runner records. In the three
runs A had completed four, five and four jobs; the job submitted
after the last completed one was never done. Its audit events, appended
on A after the last replica, died with A.

### 3. A fresh machine becomes the authority

Machine B is created the moment A's deletion is issued. It reads nothing
of A but the safe and the replica:

1. the key material from the safe, sealed to **B's** chip (`sagvd
   seal-keys`, `acp-compute seal-keys`) — the same seeds, so the same
   signing key, the same audit key, the same certificate, the same token;
2. the replica of the audit log and the genomes; `acpctl audit verify`
   on the replica before anything appends to it: `ok: true`, 64, 80 and
   64 events, with the tip A's last manifest named;
3. the escrow key through the recovery ceremony — `acpctl escrow recover
   | sagvd escrow-provision -stdin` — sealed to B's chip: the key tag A's
   provisioning printed (`ced42a93…`, `ad0f082e…`, `a08e386a…`) comes out
   of the ceremony on B;
4. `sagvd identity` and `acp-compute identity` on B: each daemon reads
   its launch measurement from the chip and pins the other's (on the same
   image, the same value A had: `7dc7c12e…25acc`);
5. `sagvd` starts over the replica — `sagvd audit log open … events=64
   tip=75b63362…` in its log (the third run) — the worker connects, and B finds from A's
   markers which job was lost, submits it again, and signs the first
   verdict after the loss: EXACT 6/6, sealing the next event on A's chain.

### 4. The numbers

| Phase (run `…174115Z`; the other two runs' values are in the kit's README) | Measured |
| - | - |
| A's deletion issued → B created | 33.6 s |
| B's boot until its first line | 74.8 s |
| the worker's runtime from the hash-pinned locks | 330.2 s |
| the replica restored | 1.1 s |
| identities, the replica verified, both daemons' key files sealed | 10.5 s |
| the recovery ceremony | 10.3 s |
| both daemons up, the session open | 22.2 s |
| the first verdict after the loss | 5.4 s |
| **RTO cold** — deletion issued → first verdict, B created on demand | **489.3 s** |
| **RTO warm** — the runtime in place → first verdict | **49.5 s** |

Three runs: RTO warm 49.7 s, 49.3 s, 49.5 s — the procedure does not
move; RTO cold 235.8 s, 237.2 s, 489.3 s — the third run's fresh VM took
330 s for the runtime from the locks against 78–80 s in the other two, a
package mirror's day, not the product's. The runner checks four facts from the two records
(`timeline.txt`): the authority signing key and the audit key the same on
A and B; the escrow key the same after the ceremony; the replica's chain
intact before B appends to it; the final chain — A's events and B's in
one file — intact under the one audit key (the third run; the first two
runs' stop step signalled the daemons' subshells and left `sagvd` holding
the file's lock, a bug of the kit, fixed and recorded in its README).

### 5. What it says

The authority is not the machine: it is the key material in the safe, the
escrow envelope, and the audit log's replica. Given those three, a machine
nobody had seen before is the authority in fifty seconds, and the chain of
decisions does not break. What the drill lost in its first three runs was
the job in flight, because the queue was in memory
([KNOWN_ISSUES.md](../KNOWN_ISSUES.md) #16); with the job store on disk
(ADR 0026) and in the replica from the moment a job is accepted, the
fourth run (`20261015T204339Z`) lost nothing: the new host's `sagvd`
admitted the lost job again by itself — the same job id, the same request
id, `resumed` on its audit record — and signed it EXACT 49.1 s after its
runtime was ready. What the cold number is mostly made of is not the
product: a VM's boot and a package mirror's speed. A standby with the
runtime and the binaries in place is the warm number; a continuous
replica in place of the drill's per-job copies is the remaining piece.

---

---

## Drill VII — The region goes dark

*Run `20260930T194321Z`. A GCP SEV-SNP primary in us-central1, the authority
in europe-west4, the Azure NCC H100 v5 standby of Drill III in West Europe.
Evidence:
[`runs/failover-region-loss/20260930T194321Z`](https://github.com/vault-genome/evidence/tree/main/runs/failover-region-loss/20260930T194321Z)*

Drills II to V begin with an intruder the sentinel catches. This one begins
with nothing: no intruder, no tripwire, no report. The primary is switched
off in the middle of its work and deleted, the way a strike or a total loss
of power would take it, and the only sign the authority ever gets is that
the heartbeat stops.

### 1. The operator signs for silence

The policy (serial 1) pins the primary's sentinel and chip and the GPU
standby as in Drill III, and has one trigger: **no heartbeat for 15 s**. A
compromise report would not count. The authority runs in another region
from the primary; the replica it reads lives in a bucket in that region too.

### 2. The primary goes dark

The primary seals generation 1 at 20:01:36Z and starts training generation 2.
Its last heartbeat to leave the machine, #209 at 20:01:57Z, says `watching`,
newest sealed generation 1, signed, with the chip's report. At 20:02:02Z it
switches itself off through the kernel's sysrq trigger — no shutdown, no
signal to the sentinel, no `stopped`. Generation 2 dies at step 11 of 160,
unsealed.

Google's API went on reporting the machine `RUNNING` for another 53 seconds;
its audit log records the guest's termination at 20:02:55Z. The operator then
deleted the machine and its disk, and Google answered that it did not exist.

### 3. Fifteen seconds of silence, then the policy

| Phase | Measured |
| - | - |
| Detect — the heartbeat's last rise → the authority acts | **15.01 s** (the policy's timeout) |
| **RPO** — generation 2's unsealed training | **21.01 s** |
| Key release — the H100 host attested, across the Internet | 2.87 s |
| Restore — 5 files, 2,210,917 B | **9.8 ms** |
| Gate on the H100 | 6.75 s |
| **RTO — last heartbeat seen → gated, confirmed, running model on the GPU** | **25.97 s** |

- **generation 1** — the last state the primary sealed; generation 2 never
  existed as far as the authority is concerned;
- gate level **EQUIVALENT** on the H100, 16 fixtures, `max_abs_err: 1.52e-4`
  — the same honest level as Drill III;
- the key released only after the standby's chip, vTPM and GPU verified
  under one nonce, and erased on the standby after the restore;
- audit chain of 5 events, tip `3488b31c…153f`, verified again offline from
  the log file itself.

Measured from the primary's own record of the power-off, the model was back
26.14 s later — and confirmed on the H100 27 seconds before Google's own
audit log recorded that the machine had stopped. The failover did not wait
for anyone to say the primary was dead. Its silence was enough, because the
operator had signed for it in advance.

### 4. The same drill, sixteen days later

*Run `20261016T210544Z`, on the tree of 16 October, the same three machines.
Evidence:
[`runs/failover-region-loss/20261016T210544Z`](https://github.com/vault-genome/evidence/tree/main/runs/failover-region-loss/20261016T210544Z)*

| Phase | Measured |
| - | - |
| Detect — the heartbeat's last rise → the authority acts | **15.01 s** (the policy's timeout) |
| **RPO** — generation 2's unsealed training | **21.00 s** |
| Key release — the H100 host attested, across the Internet | 3.13 s |
| Restore — 5 files | **11.8 ms** |
| Gate on the H100 | 6.82 s |
| **RTO — last heartbeat seen → gated, confirmed, running model on the GPU** | **26.24 s** |

The same shape to the hundredth of a second where the policy sets it, and
within a third of a second elsewhere: EQUIVALENT on the H100 again
(`max_abs_err: 2.48e-4`), five audit events, tip `16f6058b…c896`, verified
offline. The model was confirmed back 24.74 s after the power-off by the
primary's own clock, and 5.4 s before Google's audit log recorded that the
guest had terminated; Google's API showed the machine `RUNNING` for 29 s
after it had switched itself off. Generation 1 was already on the standby
when the power went: the copy loop that raced the primary's uploads in the
first run had the bundle in place this time.

## Drill VIII — The machine is lost, and training goes on

*Run `20261111T135725Z`. Two GCP SEV-SNP guests of one machine type
(n2d-standard-8, AMD EPYC 7B13) in us-central1; the standby hosts the
authority and the destination, as in Drill II. Evidence:
[`runs/training-continuity/20261111T135725Z`](https://github.com/vault-genome/evidence/tree/main/runs/training-continuity/20261111T135725Z)*

Until this drill, a model that came back was proven — and at rest. Where a
primary "kept training" in the drills above, it ran a second recipe from the
base. This drill asks what a team in the middle of a training run would ask:
the machine is gone — does the *training* go on somewhere else, and does it
arrive where it would have arrived?

### 1. A genome that knows where training stood

A genome now carries, beside the adapter, the state training stood in: the
optimizer's moments and step counts, the place in the data, the generators
(ADR 0040) — 4.4 MB beside a 2.2 MB adapter, sealed with it. The primary
takes the recipe's first 80 steps and the sentinel seals generation 0. It
then goes on *from its own genome* to step 160 — the state read back from
the genome's files, nothing kept in memory — and the sentinel seals
generation 1 at 14:16:15Z. `replay` runs the whole recipe from the base, 160
steps, on that chip, and compares: the adapter is the same to the bit, the
160 losses are equal.

### 2. The machine is lost while it trains

The primary goes on toward step 240. At 14:18:04.2Z by its own clock, with
steps being taken and the sentinel beating, it switches itself off through
the kernel's sysrq trigger. No shutdown, no report, no `stopped`. Google's
API goes on saying `RUNNING` for 56 seconds; then the operator's script sees
it terminated and deletes it. Everything after step 160 dies unsealed.

### 3. Thirty seconds of silence, and a gate that must say EXACT

The policy (serial 1) acts on the sentinel's silence alone — no heartbeat
for 30 s; a compromise report would not count — and, unlike the policies of
the drills before it, requires the standby's gate to say **EXACT**: a
standby whose arithmetic differed in its last bits would be declined.

| Phase | Measured |
| - | - |
| Detect — the heartbeat's last rise → the authority acts | **30.02 s** (the policy's timeout) |
| **RPO** — how long generation 1 had been sealed when the heartbeat stopped | **105.0 s** |
| Key release — the standby attested | 0.25 s |
| Restore — 8 files, 6,594,672 B, the state among them | **44 ms** |
| Gate on the standby — 16 fixtures, pinned replay | 9.86 s, **EXACT**, max abs err 0 |
| **RTO — last heartbeat seen → gated, confirmed model on the standby** | **40.30 s** |

What came back is, file by file, what the primary sealed: seven of seven.
Five audit events, tip `cf8179ad…8512`, verified offline.

### 4. Training goes on

0.16 s after the authority confirmed the restore — 40.2 s after the
primary's power went, while Google's API still showed it running — the
standby took the restored genome from step 160 to 240. It was told one
thing: the number 240. The recipe, the data, the optimizer's state and the
place in the data were the genome's. Eighty steps took 36.6 s. The genome it
wrote names the two it came from: `continued_from: [80, 160]`.

### 5. Is it the model it would have been?

Three answers, all on the standby's chip:

- **`replay`** ran the recipe from the base, 240 steps, and compared the
  adapter with the continued one: the same to the bit, `max_abs_diff: 0.0`,
  the 240 losses equal.
- **The recipe in one go**, 240 steps on the standby with no stop at all,
  gave the same seven files — the adapter `0041a292…44bd`, its config, the
  fixtures, the data, the optimizer's state, the cursor, the generators —
  and the same 240 losses.
- **The gate** judged the continued genome EXACT.

A training run interrupted twice — once by its own schedule, once by the
loss of its machine — and finished on another machine is the run that was
never interrupted.

### 6. Twice, and in another cloud

*Runs `20261111T132834Z` and, on EC2, `20261111T143104Z`. Evidence:
[`runs/training-continuity/20261111T132834Z`](https://github.com/vault-genome/evidence/tree/main/runs/training-continuity/20261111T132834Z),
[`runs/training-continuity/aws/20261111T143104Z`](https://github.com/vault-genome/evidence/tree/main/runs/training-continuity/aws/20261111T143104Z)*

The drill had run half an hour earlier on two other guests: thirteen checks
of thirteen, RTO 41.29 s, and every digest — generation 1's seven files and
the continued genome's — the same as in the run above. Four guests, one
result.

Then one EC2 instance with AMD SEV-SNP in Ohio, an AMD EPYC 7R13 under
another hypervisor and another kernel, ran the recipe stopped at steps 80
and 160 and continued to 240. There too it is the recipe in one go, `replay`
exact. And its digests, at step 160 and at step 240, are Compute Engine's:
seven files of seven each. No failover ran there; the measurement is of the
arithmetic. A genome sealed in one of these clouds and continued in the
other arrives at the same bits.

---

## Drill IX — The standby goes on by itself

*Run `20261118T014101Z`. Three GCP SEV-SNP guests: the primary and the
standby of one machine type (n2d-standard-8, AMD EPYC 7B13) in
europe-west4-a, and the authority alone on a third (n2d-standard-4) in
us-central1-c. Evidence:
[`runs/closed-turn/20261118T014101Z`](https://github.com/vault-genome/evidence/tree/main/runs/closed-turn/20261118T014101Z)*

In Drill VIII the model came back and training went on — because the
drill's script said so. No sentinel sealed what the standby trained, and
nobody could ask the model anything. A standby like that is a copy, not a
primary. This drill asks for the rest: the machine is gone and nobody is
at a keyboard — does the standby train on, protect what it trains, and
answer, and does the authority know?

### 1. What is decided before the failure

Three things, all before anything goes wrong (ADR 0041).

The standby makes a sentinel key of its own, seals it to its chip, and
hands the public half to the operator. The operator's policy — a v2
policy, serial 1 — names it beside the primary's: the key the standby's
sentinel will sign under, and the measurement every record it signs must
be attested at. The primary and the standby boot one image and attest one
measurement, so the key, sealed to one chip, is what tells them apart.

The standby's `acp-bootstrap` is given one command to run after a restore
its required gate passed. The command moves no key.

And the authority is alone on its machine, in another region: it is not
lost with the primary, and it does not live on the machine that becomes
one.

### 2. The primary answers, and is lost

The primary takes 80 steps, then goes on from its own genome to 160; the
sentinel seals generations 0 and 1, and `replay` holds generation 1 to the
whole recipe on that chip. Then it is asked a question, one of the facts
the recipe teaches. At 01:55:05Z it answers from generation 1 — nine
tokens, 3.2 s: *"The drill site is called Harbor Lantern."* — and the
answer names the adapter it came from and the step training stood at.

It goes on toward step 240. At 01:55:26Z by its own clock, at step 161,
it switches itself off. The operator's script sees it terminated and
deletes it.

### 3. Thirty seconds of silence

| Phase | Measured |
| - | - |
| Detect — the heartbeat's last rise → the authority acts | **30.03 s** (the policy's timeout) |
| **RPO** — how long generation 1 had been sealed when the heartbeat stopped | **111.0 s** |
| Key release — the standby attested | 0.59 s |
| Restore — 8 files, 6,594,672 B | **47 ms** |
| Gate on the standby — 16 fixtures, pinned replay | 9.82 s, **EXACT**, max abs err 0 |
| **RTO — last heartbeat seen → gated, confirmed model on the standby** | **40.85 s** |

What came back is, file by file, what the primary sealed.

### 4. Nobody does anything

At 01:56:04Z the receipt is signed, and `acp-bootstrap` runs its one
command. In 5.1 s it has put the restored genome where the model lives
and started three services: the standby's own sentinel, with the restored
bundle as its parent; the model's answers; and the training, from the
state the genome carries to step 240. The drill's script on the standby
starts none of this. From here on it only looks, and asks.

It asks the primary's question again and again while training runs, two
seconds after each answer. Twenty-six answers come from step 160, each
naming generation 1's adapter, each the nine tokens the primary gave
21 seconds before it was lost. The model did not stop answering
because its machine did.

The two share the standby's eight cores. The answers' idle threads sleep
rather than spin, so the questions do not take the cores from the
training: its eighty steps took 51.0 s beside them, where the primary's
took 38.9 s alone, and the command as a whole — the model loaded, the
steps, the genome's fixtures recorded — 323 s against 261 s. An answer
while it ran took 10.9 s.

### 5. The chain goes on, under a key named in advance

At 02:01:31Z the training command is done — step 240 reached, the genome
written — and its result takes the model's place. The next answer comes
from step 240 and says so. At 02:01:40Z
the standby's sentinel seals it as **generation 2**: signed with the
standby's key, carrying a report of the standby's chip, and naming the
primary's generation 1 as its parent. It sealed nothing from the state as
it was restored; its outbox holds that one generation.

The authority did not exit after the failover. It reads the standby's
outbox, holds the record to the policy — the key, the measurement, the
parent, the bundle, the escrow — and at 02:01:44Z writes
`CHAIN_CONTINUED` to its audit log, the sixth event of ten. Then it goes
on watching the standby as it watched the primary. The two machines'
bundles are one chain of three generations.

### 6. An answer that can be checked

With the authority still watching, generation 2 is opened again: an
ordinary attested release of its escrowed key back to the standby, which
restores it beside the running model — gate EXACT — in 11.1 s. The second
restore's command finds the machine already going on and starts nothing.

The question is put to that sealed generation without the listener. The
tokens are the ones the listener gave. An answer names an adapter and a
step; the generation that holds them is sealed; whoever is released its
key can compute the answer again.

### 7. Is it the model it would have been?

On the standby's chip, as in Drill VIII: `replay` from the base, 240
steps — the same adapter to the bit, the 240 losses equal; and the recipe
run there in one go — the same seven files and 240 losses.

They are also Drill VIII's. The continued genome's seven digests, the
adapter `0041a292…44bd` among them, are those of the standby of a week
before — other machines, another region, a script there and the product
here, and this time with the model answering all the while.

When the operator's script tells the authority to stop, at 02:09Z, it is
still watching, and leaves with 0. Twenty-eight checks of twenty-eight.

### 8. A standby that cannot prove the model

*Run `20261118T012234Z`. Evidence:
[`runs/closed-turn/negative/20261118T012234Z`](https://github.com/vault-genome/evidence/tree/main/runs/closed-turn/negative/20261118T012234Z)*

Three machines of the same kinds in the same zones, and one byte more in
the standby's copy of the base model. The genome names its base by
content, so the gate's backend refuses to load it. The restore fails. No
receipt is signed, the command is not run, and the files the restore had
written are removed: 45 s later there is no model directory, no outbox,
no service, no listener, and nothing under the restore directory. Nothing
was started, and nothing was left to start from.

The authority is told so when it asks for the receipt. It does not wait:
4.6 s after it released the key it leaves with 1, a failover decided and
not completed, and its report says what happened in the standby's own
words — a failed restore, and why. No restore and no chain are on its
log.

The standby's daemon had also been given something to find when it
started: a tree with no receipt beside it, as a restore leaves one when
the daemon is stopped before it signs. It was gone before the daemon took
a key.

### 9. What the drill changed in the product

The kit's first runs on these machines found three things of ours, and
each was fixed before the runs above were made. Answers and training took
the cores from each other, an order of magnitude on both sides; the
answers now wait without spinning. A failed restore came back to the
authority named an invalid signature; the standby now says it in a form
the authority reads. And a restore that failed after its files were
written left them on the disk; a tree now stands only beside its signed
receipt.


---

## Drill X — The authority is a set of custodians

*Run `20261128T171901Z` (`replace`, three clouds), from commit `6717f570`.
The primary A, its standby B and the next standby C on Compute Engine
(n2d-standard-8, AMD EPYC 7B13): A in europe-west4-a, B in us-central1-c, C
in europe-west4-a once A was gone. Three custodians in three clouds:
custodian 1 on Compute Engine (n2d-standard-2, EPYC 7B13, europe-west4-a),
custodian 2 on EC2 (m6a.large, EPYC 7R13, us-east-2), custodian 3 on Azure
(Standard_DC4as_v5, EPYC 9V74, westeurope zone 1). The reserve, machine 4, on
Compute Engine (n2d-standard-2, EPYC 7B13, europe-west3-a). A postman with no
chip (e2-small) carries the store to the two custodians outside Google.
Evidence:
[`runs/authority-quorum/three-clouds/replace/20261128T171901Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/three-clouds/replace/20261128T171901Z)*

Until this drill one machine — the release authority — held what opens
every genome. Drill IX kept it in a region of its own so that it would not
be lost with the primary; nothing kept it from being lost. Here the
authority is three custodians in three clouds, two of which are enough
(ADR 0042), and the drill loses, twice in a row, a primary and a custodian
at the same moment.

### 1. What is decided before the failure

The operator's policy — v4, serial 1 — names three custodians on three
families of chip, a threshold of two, the primary's chip, and a reserve of
one machine in a place of its own. It names what verifies a report of each
family (`gcp-sev-snp`, `gcp-sev-snp-vtpm`, `aws-sev-snp`, `azure-sev-snp`),
and of no other. Every machine held its own chip to the release's verifier
before anything was asked of it, and was admitted. Each custodian named, in
a word signed under its chip's report, a key for each share it would hold.
At 17:30:11Z the three had heard each other, each under the key the policy
names and the report of its chip; machine 4 was armed as the reserve.

### 2. Shares, never the key

The primary sealed generations 0, 1 and 2. Each key was dealt 2 of 3, each
share to the key its custodian had named for it — three generations, three
keys a custodian. No bundle went to a custodian: each holds records and
shares. Once the standby held a later generation whole, custodians 2 and 3
destroyed the key of generation 0 on its word, and no other.

### 3. The primary and custodian 1 are lost at once

At 17:44:20Z the primary and custodian 1 are lost at the same moment,
seen dead in Google's API, then deleted. Custodian 1 decides nothing and
releases nothing. Custodians 2 and 3 each decide by itself, on the
heartbeat's silence, and release its share of generation 2 to the standby;
the standby checks each share, assembles the key from the two, keeps no
share, and restores.

| Phase (custodian 3, by its report) | Measured |
| - | - |
| Detect — the sentinel's last word → custodian 3 sees the silence | **30.0 s** (the policy's timeout) |
| **RPO** — how long generation 2 had been sealed before that word | **177.0 s** |
| Release — after it saw the silence | 0.7 s |
| Restore on the standby — 8 files | 47 ms |
| Restore confirmed — after it saw the silence | 11.8 s |
| **In all — the last word → the restore confirmed** | **41.8 s** |

The gate the policy requires, EXACT, is on the restore each custodian
confirmed. The receipt, signed in the standby's TEE, names the two releases
the key was assembled from. What came back is, file by file, what the
primary sealed; asked the primary's question, it answers with the
primary's tokens: *"The drill site is called Harbor Lantern."*

### 4. Nobody does anything: the set is made whole

Two custodians are enough to give a key, and not enough to lose another.
By its own log each that stayed holds custodian 1 lost — custodian 2 after
5 questions unanswered over 140 s, custodian 3 after 4 over 120 s; the
policy says 120 s. Then, with no person, the two bring machine 4 into
place 1: every share of generations 1 and 2 is dealt anew, in one new
sharing for the three, and the keys of the old shares are destroyed, each
record naming the re-dealing in force — the lost machine's share opens
nothing with another. No key is assembled for it.

| By the clocks of the machines | Measured |
| - | - |
| The loss → custodian 1 held lost | 161.1 s and 155.3 s |
| The loss → the re-dealing standing for all three | 173.5 s |
| The loss → all of it on every log | 491 s |

### 5. The standby goes on, for the set in force

Training on the standby waits until machine 4 has seen the restore of its
own decision confirmed — at 17:47:52Z it is let go. The standby's own
sentinel seals generation 3 under the report of its chip, for the set in
force: machines 2, 3 and 4 each hold a share of it. `replay` on the
standby holds generation 3 to the whole recipe, exact; the model answers
from step 320, after step 240 on the primary.

### 6. The next policy, and a second loss

The operator signs the next policy, serial 2: B, which went on, is its
primary; C its standby; the set in force its custodians, machine 4 in
place 1. B seals generation 4 for them. At 18:01:09Z B and custodian 2 are
lost at once. Machines 4 and 3 each decide by itself on B's silence and
release its share to C; C restores generation 4 as B sealed it, gated
EXACT, its receipt naming the releases of places 1 and 3 — the machine that
came in gives its share on par with one that stayed.

| Phase (machine 4, by its report) | Measured |
| - | - |
| Detect — B's last word → machine 4 sees the silence | **30.0 s** |
| Release — after it saw the silence | 0.1 s |
| Restore at C | 0.0 s |
| Gate at C | 10.45 s, **EXACT** |
| What was lost | **33.0 s** of training |

Two primaries and two custodians lost in one run, and the key given back
each time by two custodians, assembled nowhere but on the standby that
restored.

### 7. One alone gives nothing; a machine no policy names is not heard

The same commit, the runs that show what the program refuses.

In three clouds (`alone`, run `20261128T194935Z`), custodian 2 is away when
the primary is lost. Custodian 3 decides alone and releases its share; the
standby holds one share, and one share is no key. The decision runs out its
life — the policy's 300 s — with no restore confirmed; the standby, done
with that share, holds none, restores nothing, and has no receipt to give.
Custodian 3 is a custodian still. Killed in the middle of a failover and
started again, it goes on with the decision it finds on its own log; when
custodian 2 comes back and gives the second share, the key comes: EXACT,
the receipt naming custodians 2 and 3.

In one cloud — the rehearsal's layout, where the kit runs what part two
refuses — custodian 2 is left alone under a reserve (`replace-alone`, run
`20261129T012108Z`). It holds custodians 1 and 3 lost by its own log, and
its program finds neither decided lost: held lost by this custodian and 0
of the others, and the threshold is 2. It opens no re-dealing; the reserve
is never asked in; nothing is restored.

Then a stranger (`replace-stranger`, run `20261129T015539Z`). Machine X
stands where the reserve's path leads, on a chip of the family the policy
pins for the reserve, with the reserve's key taken before it was sealed —
and signs under a key the policy names for no machine. Custodians 2 and 3
refuse every answer it gives for the reserve and say why; of the 312
parcels it asks for it is given nothing but what anybody may have. Once the
path leads to machine 4, the re-dealing stands for it 26.3 s later.

### 8. A thief with the sentinel's seed

On the same commit the failover kit (`gcp-failover`, run
`20261128T181026Z`) steals the sentinel's seed off the pinned chip and runs
a second sentinel with it. The thief's arming, heartbeat and generation 2
are written — and refused by the chip, by its measurement; its failover is
declined (exit 3). The sentinel's sealed seed file, taken off the primary,
does not open on another chip (exit 2).

### 9. What the drill changed in the product

Run on servers before the merge, the drill found what was then fixed,
each in a commit that says how it was found (#235). In the product: the
receipt named no release refused after its assembly (330); the keepers
were not told of what the run records after a failover (331); a custodian
alone cut its own rounds short between decisions (334); under the next
policy every custodian refused to start — its registry held the next
policy's anchors alone, and it tends the chain of the policy before (340).
In the kit: a lost machine answered at once where a server answers nothing
(335); the dry run sealed no key and spoke no TLS (338); a word was taken
20 ms before it was in force (341); a custodian of another cloud, lost,
powered off before its record was taken (344), and the clouds' records of
those machines were taken after one was lost (347). And CodeQL, on the PR,
found a name from the network that reached the disk unchecked (349).

## Drill XI — The ring: three losses in a row, and one signature

*Run `20261227T055351Z` (`ring`, three clouds), from commit `d34174e7`. Five
servers: on Compute Engine in europe-west4, us-central1 and europe-west3
(n2d-standard-8, AMD EPYC 7B13), on EC2 in us-east-2 (m6a.2xlarge, AMD
EPYC 7R13), on Azure in westeurope (Standard_DC8as_v5, AMD EPYC 9V74). Three
custodians: on Compute Engine (n2d-standard-2, europe-west4), on EC2
(m6a.large, us-east-2), on Azure (Standard_DC4as_v5, westeurope). The operator
sat at the console, on a computer of their own. Evidence:
[`runs/fleet-ring/three-clouds/ring/20261227T055351Z`](https://github.com/vault-genome/evidence/tree/main/runs/fleet-ring/three-clouds/ring/20261227T055351Z)*

Every drill before this one ended with a signature: the policy named one
standby, one serial moved the model once, and the next hop waited for a
person. In a war, or in a week of outages, the person may be the one who is
missing. Here the operator signs a list of five servers and a rule to choose
by, once (ADR 0044), and the drill destroys the primary three times in a row.

### 1. What is decided before the failure

The operator's policy — v5, serial 1 — names each server by what its machine
printed of itself: the measurement, the key of its sentinel, what the
sentinel's tripwires were armed with, its chip — or on EC2, whose reports name
none, its provider. It names three custodians, two of whom are enough, and the
rule: a server is fit if it answers, if its copy of the model is not more than
two minutes behind, if it has what the model needs and has not been
compromised; among the fit the best by the size of its lag, how fast it
answers, how much room it has, and its processor. The five servers hold each
other's sealed generations; nobody but the custodians holds what opens them,
and each of those a share.

### 2. The first loss

At 06:28:26Z server 1 was destroyed. Each custodian counted the silence by
itself, chose by its own board, and released its share to server 5.

| Phase (turn 0) | Measured |
| - | - |
| The primary destroyed → each custodian decided | 30.9 to 31.5 s |
| → the key assembled on server 5 | 31.7 s |
| → the genome restored, file by file, and gated **EXACT** | 42.4 s |
| **→ the model at work on server 5** | **45.9 s** |
| The model's work since its last seal, lost with the primary | 9 s |

The server the boards would have put first was not chosen, and the decision of
every custodian says why: its copy had been held back by the kit, and was
4 min 18 s behind. That server was sound; it would have brought back an older
model.

### 3. The second loss, with nobody at a keyboard

Server 5 had gone on under a key of its own that the policy named before any
loss, and had sealed what it did. At 06:31:18Z it was destroyed too. Another
program held the memory of the server that was next in the order; the rule
asks for 4 GiB free, and it had 2.0 GiB. Every custodian left it out, and the
model was at work on server 2 after **50.3 s**, EXACT.

### 4. The third loss, and the stop in the middle of it

At 06:38:58Z server 2 was destroyed. The custodians had decided and released
their shares when the operator pressed **Stop everything**. Each custodian
verified the list under the operator's key, closed its decision and wrote that
on its log. Server 4 had the key by then; it finished restoring the genome
under the stop, and did not start the model. Nothing moved for the 120 s
watched, nor until the lift, at 06:41:42Z. After the lift each custodian
decided anew once the life of the closed decision had run out — no share is
released twice while a server may still hold the first —, and the model went
on on server 4, 13 min 1 s after the lift.

### 5. What the operator saw

The console asked every custodian once a second and showed what enough of them
said alike. What it showed was kept, and held afterwards to the machines' and
the custodians' logs: the server the model was on, every step of each move at
its time, the count down to each decision, why a server was not ready, and
each press of the button on every custodian's log. All of it agreed.

### 6. The other modes

At the same commit, in the same three clouds, each a run of its own:

| Mode | What happened |
| - | - |
| `cut` — the primary cut off from the custodians | it halted by itself, 10.7 s before any of them decided: a cut network left one copy at work, not two |
| `stop` — the primary destroyed under the operator's stop | every custodian recorded the alarm as not acted on, and nothing moved |
| `lift` — the stop and its lift | the model stood, and went on on the same server, in the same turn |
| `split` — two shares released to two servers | neither opened anything; the custodians brought them together on one |
| `stranger` — another chip at a server's address | no custodian took what it said |
| `stale` — the best server's copy behind | left out, with the reason |
| `replace` — a custodian lost between two moves | the reserve came into its place with nobody's help, and released its share in the next move |
| `renew` — the operator's next policy while the model works | the model stood once, for 5.6 s, while its own server started again; the next loss was met under the new policy |

### 7. What the drill changed in the product

The ring ran on machines from its first rehearsal on Compute Engine to this
record, and what those runs found was fixed, each in a commit that says how it
was found. In the product: a custodian's run ended in the middle of the third
move because another act held its audit log for longer than a moment
(`262e1c6c`); every reading of that log asked the chip for a report, and the
one report in three hundred that failed ended the program (`9e3988d7`); a
custodian at work, on its log or on a replacement, gave no word meanwhile: the
primary halted, not heard, and twice the ring left a server that was sound
(`825bd3fa`, `893ad2d5`); a question from custodian to custodian met a
connection the other side was closing (`2ef7ed46`); an alarm declined under
the stop was decided 42 s later than it could be (`631c9f38`).

The records of the first runs that passed were then read line by line, and the
code beside them. A custodian, a server or a chip's maker that is gone or slow
holds up no other (`84713afb`, `98d5ea7d`, `56967b57`, `30cf50f2`); a move
that comes to nothing on its server goes to another at once (`6081c03d`); the
model stops when the lease ends, whatever its disk does, and with the daemon
that runs it (`bebdedbe`, `b9cd1e0a`); and the operator's next policy goes on
with the ring, where it had begun a new one and left a stretch in which the
loss of the primary was the loss of the model (`37914f8c`, `ecbac88f`).

Last, everything a pull request runs ran on GitHub's machines before there was
one. The race detector named a race no run elsewhere had: a move that ends
closed the custodian's log while its copier was at it (`61dc3fca`). CodeQL and
Semgrep named nine places that the main branch does not have, two of which
logged why a failover ended without the filter the project's rule asks for
(`b91921eb`).

The record of an earlier run, of 25 December, showed what no test had. One of
its nine moves was decided 53 s after the primary's last heartbeat, the other
eight after 30 to 32: a holder asked the other servers for that heartbeat only
once its own question to the lost one had run out, and the custodians count
the silence from it. All the others are asked now as soon as an answer is late
(`9637d117`). And AMD had published nine bulletins for these chips on 10
November, after the verifier's table was read: a chip is held to each of them
now, and accepted without one by its name alone (`3361f68e`).

In the kit: the boot PCRs of an Azure machine were written in a form the
programs do not take (`74edb28b`); a host whose chip's firmware is below the
floor, refused by the programs as it should be, ended the run, where another
is asked for now (`ce2cb253`); a chip that could not be read was reported
without its reason (`4a3b024d`).

The runs of that night showed the last two. The operator's console brought the
first stop list, which stops nothing, to a custodian that had not said yet
which list it holds, and that one's log has an act of the operator's that the
operator did not do; such a list waits for the answer now (`2560f0f2`). And
one host of Azure's had firmware so old that its chip's report does not say
which chip it is of. The kit took the report for one it could not read, and
ended the run; such a host is given up now, and another is asked for
(`887cec59`).

## The line we will not cross

A system that relocates itself to new hardware when it detects a threat is one
design decision away from being a worm. That decision is the most important one
in this project, so it is stated plainly and enforced in code:

| Invariant | Where it lives |
| - | - |
| A key is released **only** to an attested, allow-listed measurement | `internal/vault/failover/gate.go`, ADR 0009 |
| **The operator's signed policy decides**, never the software | `internal/vault/failover/policy.go`, ADR 0012 |
| **The model moves only where the operator signed for it to** — to the one standby the policy names, once for one serial; or, under a policy that names a fleet, among the servers of its list, one move for each loss | `internal/vault/failover/gate.go`, `ring.go`; ADR 0012, ADR 0044 |
| The operator **stop list is a global halt** that overrides any policy | ADR 0010 |
| Every decision is audited **before** any key moves | audit schema v6, `FAILOVER_DECIDED` |

The composition is literal:
`revocation.NewGate(failover.NewGate(allowList, policy), stopList)` — revocation
wraps failover, so a stop is checked outermost and no policy can outrun it.

This software moves a model **because a human signed for it to**, and only to
machines they named in advance: to one standby, once; or among the servers of a
fleet, a move for each loss, for as long as the policy stands — thirty days,
unless they say otherwise. No machine can add a machine to that list, choose
outside it, or move a model alone: more than half of the custodians must each
decide it. And one press of the operator's stops all of it, the running model
too. That is the difference between continuity infrastructure and malware, and
we treat it as the project's primary safety requirement rather than a feature.

Consistent with that: the drill's adversary only ever runs on machines we own,
and neither the attack path nor the cross-device converter is described in any
outreach material.

---

## What the drills do not show

The drills are strong evidence for a narrow claim, and the narrowness is the
point.

- **0.5B in the drills.** Every number here is Qwen2.5-0.5B. A
  7B run through the same path exists
  ([gpu-7b](../scripts/hardware-test/gpu-7b/README.md)): EXACT on the pinned
  L4, its recipe replaying bit for bit, and the float door failing closed
  across devices in bfloat16 while the answers stay the same. The largest
  model through the genome path is 32B, restored and gated EXACT on the
  confidential H100 outside a failover
  ([C26](../VERIFIABLE-CLAIMS.md#c26)).
- **The GPU leg twice, at 0.5B.** The standby of Drills III and VII is an
  attested confidential GPU, each run once with the 0.5B model. In Drill III
  its GPU measurements were NVIDIA's evaluation, verified by NVIDIA's
  signature; the verifier now evaluates the report itself as well (ADR 0021,
  `both`), and in Drill VII it did — the driver's and the VBIOS's signed
  manifests verified, 64 measurements each matched; what stays NVIDIA's word
  is revocation.
  In Drill III the standby held no sealed escrow key; since ADR 0022 a
  host of either family seals the key to its vTPM under a policy of the
  pinned boot, and can be an authority.
- **SEV-SNP, TDX and the Azure confidential GPU only.** Nitro and SGX have
  adapter dispatch (ADR 0002) but no shipped offline verifier. A TDX host
  and an Azure confidential GPU host seal to their vTPM (ADR 0022) — a root
  the cloud provider virtualises, not the TEE's own. The GPU standby
  (Drills III and VII) has taken two key releases and the TDX Trust Domain
  (Drill IV) one, all at 0.5B.
- **Silence cannot tell dead from cut off.** Drill VII's only trigger is a
  lost heartbeat, and a primary that is alive but cut off from the replica
  looks the same. That policy moves the model at most once and only to the
  standby it names, so the risk is a second running copy, not a leak;
  fencing the primary is the operator's. Under a policy that names a fleet
  the primary halts itself when it does not hear the custodians (Drill XI).
  Drill VII's primary was one machine switched off from inside, not a region
  lost.
- **One hop, and then a signature, where the policy names one standby.** In
  Drill IX the standby goes on by itself, and that is where it stops: one
  policy serial performs one failover (Drill XI's names a fleet), so the standby that became the primary is watched and not
  moved from until an operator signs the next policy. Its loss in its turn
  is declined on the record — shown by the live test on the release
  binaries, not on hardware. What it starts are services of that boot; a
  standby that reboots does not start them again. The drill asked one
  question on loopback, and the two generations answer it with the same
  sentence: what tells the answers apart is the adapter each one names.
- **Exactly where the arithmetic is the same.** Every machine that took
  the recipe's steps in Drills VIII and IX is AMD's Milan on one set of
  pinned libraries; on another CPU family or a GPU the continued genome is
  the recipe within the difference of their kernels, which `replay` there
  reports. The gate's EXACT compares the model's outputs, not the kernels
  training uses: that the steps taken on the standby are the recipe's
  rests on `replay`.
- **Byte-identical inference across devices is unavailable, and we proved it
  against ourselves.** A dedicated probe on an L4 found the CPU↔GPU divergence
  entering at the **first transformer block**, on every fixture, in both float32
  and float64 — a property of the devices' kernels, not of depth, and double
  precision only shrinks it ~16×. Top-1 tokens and top-64 ordering agree 16/16
  regardless. The only byte-portable route is the integer door, which is
  byte-identical by construction and computes its own arithmetic — built
  for the real model since ADR 0020 and measured: the same bytes on a Xeon
  and an L4 at 0.5B and 7B, EXACT at zero tolerance where the float doors
  fail ([integer-door](../scripts/hardware-test/integer-door/README.md)).
  See also [`scripts/hardware-test/gpu-exact/README.md`](../scripts/hardware-test/gpu-exact/README.md).
- **No external security review** has been performed on this code.

The complete list of limits is [KNOWN_ISSUES.md](../KNOWN_ISSUES.md) and
[What we do not claim](../VERIFIABLE-CLAIMS.md#what-we-do-not-claim).

---

## Run it yourself

Each script boots its own VMs, harvests evidence to `evidence/<stamp>/`, and
deletes every VM and bucket on exit — including on failure.

```bash
bash scripts/hardware-test/gcp-drill/run.sh    <gcp-project>   # Drill I   (~30 min)
bash scripts/hardware-test/gcp-failover/run.sh <gcp-project>   # Drill II  (~25 min)
bash scripts/hardware-test/failover-cgpu/run.sh <gcp-project> [gcp-zone] [azure-rg]   # Drill III (~25 min; GCP + an Azure NCC H100 v5)
bash scripts/hardware-test/failover-tdx/run.sh <gcp-project> [n2d-zone] [tdx-zone]     # Drill IV  (~15 min; two GCP n2d SEV-SNP CVMs + a c3 TDX Trust Domain)
bash scripts/hardware-test/failover-negatives/run.sh <gcp-project> [zone]          # Drill V   (~15 min; two GCP n2d SEV-SNP CVMs)
bash scripts/hardware-test/authority-loss/run.sh <gcp-project> [zone]              # Drill VI  (~10 min; two GCP n2d SEV-SNP CVMs, one after the other)
bash scripts/hardware-test/failover-region-loss/run.sh <gcp-project> [primary-zone] [azure-rg]   # Drill VII (~25 min; a GCP n2d SEV-SNP primary, an authority in another region + an Azure NCC H100 v5)
bash scripts/hardware-test/training-continuity/run.sh <gcp-project> [zone]         # Drill VIII (~30 min; two GCP n2d-standard-8 SEV-SNP CVMs)
bash scripts/hardware-test/closed-turn/run.sh <gcp-project>                        # Drill IX (~31 min; three GCP SEV-SNP CVMs in two regions)
bash scripts/hardware-test/closed-turn/run.sh <gcp-project> negative               # Drill IX, the standby that cannot prove the model (~18 min)
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> replace three-clouds       # Drill X (~51 min; Compute Engine, EC2 and Azure: aws and az signed in beside gcloud)
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> alone three-clouds         # Drill X, one custodian alone gives no key (~39 min)
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> replace-alone one-cloud    # Drill X, one alone brings no machine in (~35 min)
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> replace-stranger one-cloud # Drill X, a machine no policy names is not heard (~40 min)
VG_GCP_PROJECT=<gcp-project> bash scripts/hardware-test/fleet-ring/run.sh ring three-clouds  # Drill XI (~65 min; Compute Engine, EC2 and Azure: aws and az signed in beside gcloud)
bash scripts/hardware-test/gpu-exact/run.sh    <gcp-project>   # the CPU↔GPU probe (~20 min)
```

Neither cloud nor TEE hardware is needed to see the shape of it:

```bash
go run ./cmd/acp-demo
```

Evidence bundles contain measurements, digests, public identities and logs —
**no keys, seeds, tokens or configuration**. Key material never enters an
evidence bundle.
