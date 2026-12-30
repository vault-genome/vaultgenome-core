# Known limits

What Vault Genome does not do today, by subject. What comes next is in
[ROADMAP.md](ROADMAP.md); what has been measured is in
[VERIFIABLE-CLAIMS.md](VERIFIABLE-CLAIMS.md).

## Maturity

- Nobody outside the project has reviewed the code or tested it for
  penetration, and no deployment outside the project is in production.
- While the version is 0.x, flags and formats can change between minor
  versions. [CHANGELOG.md](CHANGELOG.md) names each change and
  [Upgrading](docs/operator/08_upgrading.md) says what to do.

## Chips and clouds

| Family | What a policy can pin | What it cannot | Where the host's key files are sealed |
| --- | --- | --- | --- |
| `gcp-sev-snp` | the launch measurement, the chip | what starts after Google's firmware, which is all the measurement covers | to the chip, this measurement and the guest policy |
| `gcp-sev-snp-vtpm` | the same, and the boot | — ; the vTPM is Google's software, outside the chip | to the chip and the vTPM together |
| `aws-sev-snp` | the launch measurement, the region's AWS key (`csp_ids`) | the machine: the report names none; the boot | to a key AMD's firmware derives alike for every EC2 guest of one measurement and guest policy |
| `azure-sev-snp` | the chip, Azure's firmware, the boot | — ; the vTPM is Azure's | to the vTPM, under this boot |
| `gcp-tdx` | the Trust Domain's measurement, Intel's word on the platform | the machine; the vTPM is Google's | to the vTPM, under this boot: TDX gives a guest no key of its own |
| `azure-cgpu` | the same as `azure-sev-snp`, and the NVIDIA H100 | — | to the vTPM, under this boot |
| `aws-nitro` | the enclave's image and signer | the hypervisor's version; that the sealed file its parent hands in is the newest | by AWS KMS, to the image |

- `aws-nitro` receives keys and restores genomes; the authority and the workers
  do not run in an enclave. It has run on one type of machine in one region,
  with an image that carries no signature.
- Intel SGX and Arm CCA are not supported.
- Hosts on Azure do not show the fixes of four of AMD's bulletins
  (`deploy/azure/accept-without.txt`). A deployment there accepts them by
  name, on the audit log.
- Of the hardware families, `gcp-sev-snp` and `gcp-tdx` alone can have their
  appraisal delegated to another Verifier (`tee.peer.verifier`).
- Whether a GPU started securely and is out of debug mode is said by NVIDIA's
  tokens alone. They are read under `gpu_policy.evaluation: nras`, the default,
  and `both`; under `own` nothing checks the two.
- `simulated` proves nothing. It is for tests, and a daemon takes it only with
  `insecure_simulation: true`.

## Keys

- The escrow key is in the authority's memory, in clear, while it runs. That
  is why the authority belongs on a confidential machine.
- Where key files are sealed to a chip or a boot, another chip, image, kernel
  or firmware cannot open them. The firmware is the cloud's, and a machine that
  was stopped may start on a newer one. The operator's recovery ceremony puts
  the authority on its feet again; nothing does so by itself. A set of
  custodians does not need it: a reserve takes the place of the one lost.

## Models

- The largest model measured is of 32 billion parameters, on one confidential
  GPU. Every failover measured moved a model of half a billion.
- A gate job carries a genome of less than 96 MiB: one frame of the Return Path
  is at most 128 MiB, with the genome in base64. `runtime.max_payload_bytes`
  sets the bound, 4 MiB by default. A larger genome goes by key release.
- The same bytes on different processors come only from the integer door, which
  is a model of its own: int8 weights, 14-bit activations. How close it is to
  the float model is measured and recorded for each genome.
- In bfloat16 a model restored on another kind of processor fails the default
  tolerance. The operator may set one for it (`genome.gate.bfloat16`), and it is
  part of what the verdict is signed over.
- Training goes on with the recipe it began with; other data or other settings
  begin another recipe. The optimizer is AdamW. A continued model equals the
  recipe byte for byte on a machine with the same arithmetic, measured on AMD
  Milan processors in two clouds; elsewhere it differs as much as the two
  machines' kernels do, and `vg-genome replay` says by how much.
- `vg-genome answer` serves plain HTTP behind a token, one greedy answer at a
  time. It is no serving stack.
- The worker runs on `transformers` 5.19.0, the version its measurements stand
  on. One advisory is open against it, GHSA-p9cj-vqc4-6qf6, on the server that
  `transformers serve` starts. Nothing here starts that server.

## One standby

A policy that names one standby (`acpctl failover issue`).

- It moves the model once. The next move needs a policy the operator signs.
- It pins the primary's launch measurement, not its chip. Machines of one type
  and firmware share that measurement, and among them only the sentinel's key
  tells the primary: with the bare key another such machine could speak for it.
  Keep the key sealed to the primary's chip
  ([how](docs/operator/07_failover.md#1-keys)). A fleet's policy pins each
  server's chip as well, and on EC2 its provider.
- Silence does not tell a server that died from one that was cut off. After
  such a failover the old server may still run its copy, and stopping it is the
  operator's. A server of a fleet stops itself.
- An intruder with root on the primary can keep its heartbeats coming until a
  tripwire fires. They can send no genome to a machine the policy does not
  name, and open none.
- The sentinel seals what the state directory holds and cannot tell tampering
  from training. The tripwires, the quarantine window and the standby's gate
  are for that.
- What had not reached the authority's replica when the primary was lost is
  lost. A replica that comes late makes a loss seen as much later; the
  authority says so in its log once the delay passes the heartbeat timeout. A
  late replica and two clocks that are apart look the same to it: whoever delays
  the copy and sets the primary's clock too is not noticed.
- An authority with no certificate for the primary's chip in its cache, and AMD's
  key service out of reach, counts no heartbeat: it waits for the first and sees
  neither a loss nor an intrusion. Where it has counted some, a chip that comes
  back at another firmware is taken for silent. Fill the cache when the policy is
  armed: run `acpctl tee prefetch` on the primary's machine ([how](docs/operator/runbooks/air_gap.md#2-before-the-route-goes-fill-the-caches)),
  and copy the certificate into the `vcek_cache_dir` of its entry in the
  authority's registry.
- The operator's stop keeps every key where it is. It does not end a training
  process, a sentinel or an `answer` that already runs, on the primary or on the
  one standby. In a fleet it halts the model.
- `acpctl sentinel` attests its records on Google Cloud's SEV-SNP machines.

## Fleets

- Two losses in a row: when the new server is lost before another one holds
  what it sealed first, there is no server to go to. The custodians say so,
  destroy nothing, and the model stands until that server is back.
- A state that restores on no server the rule allows stays where it is. The
  custodians do not go back to an older one.
- Another server, custodian or rule is a new policy. Every daemon takes it by a
  restart, one after another, while the ring goes on.
- Sealed states stay on the servers' disks after nobody can open them any
  more. [The fleet's guide](docs/operator/11_fleet.md) has the command that removes
  them, and a rule can require room.
- The fleet moves the model, not the address people reach it at.
- A server's hand stops the processes it started and theirs. A container or a
  system service that the operator's command starts is neither.
- A stop in the middle of a move, or a move that failed after a share was given
  out, can hold the next one back for the life of a decision: 15 minutes unless
  the policy sets it.

## Custodians

- With two of three, one custodian may be lost or compromised, and losses one
  after another are made good from the reserve for as long as it lasts. Two lost
  at once leave one, and one gives no key. Larger sets (3 of 5) are taken by the
  policy and have not run on machines.
- A custodian the others cannot reach is held to be lost, also when it lives.
- Custodians run on AMD SEV-SNP alone. A policy that names one on Intel TDX is
  signed, and no program runs under it.
- The operator's own key cannot be changed at the custodians.

[ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md) has what the
set assumes.

## Console

- It shows one deployment or one fleet at a time. One person holds the stop and
  the order to move; there is no second approval and no sign-in through a
  company's identity provider.
- A person's key is a file on their computer, so who has their account there has
  their access. The key is Ed25519: a deployment under the `cnsa` profile has no
  console.
- A pass carries what the server is checked against. Who can replace a pass
  before it is opened can lead a person to another server.
- An invitation cannot be taken back. It ends by its own time, three days unless
  another was given.
- Every custodian keeps its own list of people, so an invitation or a removal is
  made at each.
- A move ordered at the console needs the old server alive and the same base
  model on both.
- It reads the current segment of the journal. `acpctl audit verify` reads the
  closed ones.
- The applications for macOS and Windows are not signed with Apple's or
  Microsoft's certificates, and both systems warn at the first start. On Linux
  other than Debian and Ubuntu the console opens in the browser.

## Load

- On Google Cloud's SEV-SNP machines the host answers one request for a report
  at once and lets others wait up to about 10 seconds. Workers that dial one
  after another do not meet it. Intel TDX shows nothing of the kind.
- The audit log grows by about 34 KB for each job and the store of jobs by about
  14 KB. `audit.segment_events` closes the log into segments, and
  `queue.retain_finished_seconds` lets finished jobs expire; `acpctl provision`
  sets both.
- Without `queue.path` accepted jobs are in memory only, and are lost with the
  process.
- `audit verify` cannot see that the end of a log was cut off. Compare the tip
  with one recorded elsewhere.
