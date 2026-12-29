# Vault Genome — STRIDE threat model

| Last updated | 2026-12-28 (reviews: [October](review-2026-10.md), [December](review-2026-12.md)) |
|--------------|------------|
| Owner        | The maintainers (`GOVERNANCE.md`) |
| Audience     | Enterprise security teams, regulators, auditors |
| Methodology  | STRIDE per platform + Vault Genome control plane (Microsoft 2002) |
| Shipped backends | `gcp-sev-snp`, `gcp-sev-snp-vtpm`, `gcp-tdx`, `aws-sev-snp`, `azure-sev-snp`, `azure-cgpu`; `aws-nitro` as a key-release destination; `simulated` for tests only. Azure SGX and Intel SGX bare metal are measurement kits (`scripts/hardware-test/`), not shipped verifiers (`VERIFIABLE-CLAIMS.md`); `azure-sev-snp` is the `azure-cgpu` section without its GPU rows |

This document is the formal threat model for Vault Genome. Each
section identifies:

1. **Trust boundaries** for the platform under analysis.
2. **Assets** that cross those boundaries.
3. **Threats** per STRIDE category (Spoofing, Tampering, Repudiation,
   Information disclosure, Denial of service, Elevation of privilege).
4. **Mitigations** mapped to specific Vault Genome controls
   (`VG-NNN` from [`compliance/controls.md`](../compliance/controls.md))
   or to the underlying TEE primitive.

## Table of contents

- [Vault Genome control plane](#vault-genome-control-plane)
- [The custodians of a genome's key](#the-custodians-of-a-genomes-key)
- [A fleet under one rule, and the stop](#a-fleet-under-one-rule-and-the-stop)
- [The person's console](#the-persons-console)
- [AWS Nitro Enclaves (aws-nitro)](#aws-nitro-enclaves-aws-nitro)
- [Azure Confidential Computing — SGX (azure-sgx)](#azure-confidential-computing--sgx-azure-sgx)
- [GCP Confidential VMs — SEV-SNP (gcp-sev-snp, gcp-sev-snp-vtpm)](#gcp-confidential-vms--sev-snp-gcp-sev-snp-gcp-sev-snp-vtpm-with-the-boot-chain)
- [AWS EC2 — SEV-SNP under a VLEK (aws-sev-snp)](#aws-ec2--sev-snp-under-a-vlek-aws-sev-snp)
- [Intel SGX bare metal (intel-sgx-dcap)](#intel-sgx-bare-metal-intel-sgx-dcap)
- [GCP Confidential VMs — Intel TDX (gcp-tdx)](#gcp-confidential-vms--intel-tdx-gcp-tdx)
- [Azure confidential GPU VM (azure-cgpu, azure-sev-snp)](#azure-confidential-gpu-vm--sev-snp-vtpm-and-an-h100-azure-cgpu)
- [Simulated backend (simulated)](#simulated-backend-simulated)
- [Cross-platform residual risks](#cross-platform-residual-risks)

---

## Vault Genome control plane

This section covers threats above the TEE layer: the authority, the
custodians, the servers a model runs on, the audit log, the validation, and
what a person does from their own computer.

### Trust boundaries

```
   a person's computer                       the operator's own files
  ┌───────────────────────────┐             ┌──────────────────────────┐
  │ vgconsole                 │             │ policy, stop list, orders│
  └────────────┬──────────────┘             └────────────┬─────────────┘
               │ TLS 1.3, the person's key;              │ signed with the
               │ each answer is verified there first     │ operator's key
  ┌────────────▼─────────────────────────────────────────▼─────────────┐
  │ sagvd: the authority, or one custodian of a set                    │  ← TEE measurement
  │  ├── REST API and job queue                                        │
  │  ├── return-path listener                                          │
  │  ├── a custodian's listener: its word, its board, its copies       │
  │  ├── a console's listener                                          │
  │  ├── validation pipeline                                           │
  │  ├── audit log (bbolt, append-only, hash-chained)                  │
  │  └── key files (seal-keys seals them to the chip or its vTPM)      │
  └────────────┬─────────────────────────────────────────┬─────────────┘
               │ attestation both ways,                  │ shares, words, receipts:
               │ then a key of the handshake             │ signed; a word and a receipt
               │                                         │ carry the chip's report too
  ┌────────────▼──────────────┐             ┌────────────▼─────────────┐
  │ acp-compute: a worker     │             │ acp-bootstrap: a standby,│  ← TEE measurement
  │                           │             │ or a server of a fleet,  │
  │                           │             │ with its sentinel        │
  └───────────────────────────┘             └──────────────────────────┘
```

Assets crossing each boundary: session secrets, model weights, the audit
event chain, attestation evidence, sealed material, the shares of a genome's
key, and the operator's signed policy, stop list and orders.

### The listeners

Every port a program of the product opens. The machines and people's consoles
speak to one another over TLS 1.3 wherever another host can reach the port,
and a daemon whose configuration says otherwise does not start. The REST API,
the model's answers and the health listeners have no TLS settings: off the
loopback, what they carry is on the network as it is, and that network is the
deployer's to protect. A port that a program opens, or a setting that gives it
one, and that no row here names, fails `test/doctrine/listeners_test.go`.

| Listener | Who calls it | What guards it | Opened in |
|----------|--------------|----------------|-----------|
| `sagvd`, the Return Path (`vault.listen_address`) | the workers of the registry | off the loopback, mutual TLS 1.3 with the client's certificate verified against `vault.tls.client_cas`; then attestation both ways, and every later frame bound to that handshake | `cmd/sagvd/daemon.go` |
| `sagvd`, the REST API (`http_api.listen_address`, `127.0.0.1:9080` by default) | the operator's own programs | plain HTTP. Off the loopback a bearer token of at least 32 characters is required and compared in constant time, and whoever is on the path can read it: it stays on the loopback, or behind TLS of the deployer's ([`disaster_recovery.md`](../operator/runbooks/disaster_recovery.md), scenario 9) | `cmd/sagvd/http_api.go` |
| `sagvd`, a console's (`console.listen_address`; empty, the default, opens none) | the people on this server's list, and for the time of a move the server that hands it a model | TLS 1.3; the caller's own key is looked up on the list, and a key that is not there gets nothing but the way in for a single-use code | `cmd/sagvd/console_door.go` |
| `sagvd`, a custodian's (`crosscloud.custody.listen_address`) | the primary's sentinel, the other custodians, the standby or the servers of the fleet | TLS 1.3 off the loopback; what is taken and given there is held by its signature, and by its sender's chip where it admits a machine, not by the connection | `cmd/sagvd/custodian_host.go` |
| `sagvd`, a custodian's console (`crosscloud.custody.console.listen_address`) | the people on this custodian's list | as a console's | `cmd/sagvd/console_door.go` |
| `acp-bootstrap` (`http.listen_address`, or `http.listen_vsock_port` in a Nitro enclave) | the authority or the custodians, and in a fleet its other servers | off the loopback, TLS 1.3 with a client certificate or a bearer token of at least 32 characters; then what each document says of itself: a signature, and a chip's report where it admits a machine | `cmd/acp-bootstrap/main.go`, `internal/shared/vsock/vsock_linux.go` |
| the model's answers (`python -m vg_genome answer --listen`), where the operator's command on a standby or on a server of a fleet starts it | those who ask the model | plain HTTP. Off the loopback it does not start without a token, which is compared in constant time; a body is held to a size before it is read, and a caller gives a prompt and a length, never a file or the name of a model. TLS, accounts and a rate limit for people outside the machine are the deployment's (ADR 0041) | `workers/genome/vg_genome/answer.py` |
| health and metrics of the daemons (`health.listen_address`, the loopback by default) | the deployer's monitoring | plain HTTP: states and counters, no secret and no model material | `internal/observability/health/health.go`, `cmd/acp-bootstrap/main.go` |
| `vgconsole` | the page in the person's own browser or window | the loopback only, a token (drawn at random for the run, unless `--token` gives one), and the Host header held to that address | `cmd/vgconsole/main.go` |

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | Attacker presents a forged worker certificate to sagvd | mutual TLS off the loopback, and the worker's entry in the registry (VG-002, VG-014); attestation in the handshake, its challenge fresh (VG-002, VG-008); the launch measurement pinned, and the boot where the family has one to pin (VG-026) |
| **S** Spoofing | Attacker spoofs an operator API call | the REST API is on the loopback unless the deployer moves it, and off the loopback a bearer token of at least 32 characters is required (`cmd/sagvd/http_api.go`, `internal/shared/exposure`); it speaks plain HTTP, so the network it is moved to is the deployer's to protect; every job it takes is on the record (VG-004) |
| **T** Tampering | Attacker modifies audit log entries | append-only bbolt with a hash chain, each event signed, verified by a tool with nothing of the product in it (VG-004, VG-041) |
| **T** Tampering | Attacker tampers with sealed key material | AAD-bound sealing to the host's chip or its vTPM (VG-003, VG-023); a daemon does not start on a sealed file that does not open |
| **T** Tampering | Attacker modifies a frame of the Return Path | off the loopback the session runs inside mutual TLS 1.3; every frame after the handshake carries an HMAC-SHA-256 that binds it to that handshake (`internal/compute/returnpath/transport/session.go`) — its key comes from the handshake's own numbers, so it is as secret as the TLS keeps them, and the models say what each of the two gives (ADR 0032, part two); the candidate is signed by the worker besides, and that signature is checked before the candidate is read |
| **T** Tampering | Attacker modifies a validation result or a gate's verdict | both are signed objects, verified under the key they name before they are used (VG-019, VG-029) |
| **R** Repudiation | Operator denies submitting a job they actually submitted | the request is on the append-only log before the job exists, with who it says is asking (VG-004); the REST API's callers share one token, so what a named person does goes through a console, under a key of their own (VG-043) |
| **R** Repudiation | Worker denies producing a candidate output they actually produced | the candidate is signed under the key the worker's registry entry names, in a session whose attestation is on the record (VG-002) |
| **I** Information disclosure | Operator-side secrets leak via logs | the logger is given identifiers and counts, never key material: held by review of the governed paths (`docs/security/assurance_case.md`, §4); `TestInvariant_07b_DisclosurePackageImports` keeps `os`, `net` and `log` out of `internal/vault/disclosure` |
| **I** Information disclosure | The text of a refusal tells whoever was refused about this host | whoever is at the other end of a door between machines hears the reason without where a file is, and without what is meant for this host's own log (`internal/shared/errors/peer.go`); the whole text is in that log and, where the refusal is recorded, on the record |
| **I** Information disclosure | Genome plaintext leaks through a sink outside the vault | `TestInvariant_07_NoRawExport` refuses a write sink outside the paths it allows, over `internal/` and the three daemons' own commands (VG-005) |
| **I** Information disclosure | Side-channel from sagvd memory (cold boot, swap) | the TEE encrypts the guest's memory (per platform); keys are zeroed at the end of the daemon (`Daemon.Zeroize`); the deploy buttons' services run with `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome` and `PrivateTmp` |
| **D** DoS | Attacker floods `/v1/jobs` | off the loopback nobody submits without the operator's token; a body is at most 64 KiB; `queue.max_waiting` jobs may wait (1000 unless set), and the next submission is answered 429 before its genome is opened or anything of it is on the record (`TestHTTPAPI_PostJobs_PastTheBoundIs429`); finished jobs expire where `queue.path` and `queue.retain_finished_seconds` are set, as `acpctl provision` sets them, to 30 days (VG-022). A rate limit is the deployer's |
| **D** DoS | A job is made to hang | a session has a time limit, and at its end the connection is closed and the job is given up (`cmd/sagvd/daemon.go`, `internal/compute/returnpath/server/session.go`); the process that computes a gate has a limit of its own (`internal/validation/reconstruction/batched.go`) |
| **D** DoS | Attacker makes sagvd allocate for large evidence or frames | a frame is at most 128 MiB and its length is read before it is (`transport.MaxFrameSize`); a Nitro document is at most 64 KiB; a listener gives up a caller that does not send its header in seconds |
| **E** Elevation of privilege | Worker compromises sagvd through a bug in what it decodes | Go throughout, no C in the daemon; a frame's type is read before its body, and the body is decoded into that type alone (`internal/compute/returnpath/transport/codec.go`); fuzz targets over that codec, the evidence of each chip and the other parsers written here, their seeds run with the tests of every change (VG-010) |
| **E** Elevation of privilege | Operator gains worker-level capability | one-way trust: sagvd can issue jobs to workers and cannot execute their code; workers attest into sagvd, not the other way round |

### Since 2026-05-06

Decisions that moved the control plane's boundary, each with its record:

| Change | Boundary it touches | Record |
|--------|---------------------|--------|
| Every Return Path decision is on an append-only record before it takes effect; a log that cannot take an event stops the decision | authority ↔ worker; the audit chain | [ADR 0014](../adr/0014-return-path-on-the-record-and-on-hardware.md) |
| The sentinel and policy-driven failover: a policy that names one standby authorises at most one move, the operator's stop list overrides any policy, the primary's word is bounded by the chip's report | authority ↔ standby; the operator | [ADR 0012](../adr/0012-sentinel-and-policy-driven-failover.md), [0017](../adr/0017-limits-on-the-primarys-word.md) |
| The escrow key sealed to the release host's TEE, or to the vTPM where the TEE gives no sealing key | authority ↔ its storage | [ADR 0016](../adr/0016-escrow-key-sealed-to-the-release-host.md), [0022](../adr/0022-the-escrow-key-sealed-to-the-vtpm.md) |
| A daemon's key files can be sealed to the host (`acpctl seal-keys`; `acpctl provision` and the deploy buttons have it done), the key's name in the AEAD's associated data | authority and worker ↔ their storage | [ADR 0023](../adr/0023-the-daemons-key-files-sealed-to-the-host.md) |
| A session refused and a release refused are recorded, with the peer, the phase and the reason; a call that the REST API or a console turned away is not | authority ↔ worker; authority ↔ destination | [ADR 0010](../adr/0010-operator-stop-and-recorded-refusals.md) |
| The worker restores the genome and computes through the integer door; the gate's verdict is signed | worker ↔ authority | [ADR 0013](../adr/0013-worker-restores-the-genome.md), [0020](../adr/0020-the-integer-door-for-the-lora-worker.md), [0008](../adr/0008-equivalence-gate.md) |
| A Verifier outside the daemon may appraise the evidence of three families; its signed answer is held to the policy | authority ↔ the deployment's Verifier | [ADR 0025](../adr/0025-any-hardware-rats-roles-not-cloud-adapters.md) |
| A deployment is provisioned across two hosts: the authority writes the worker's bundle, the worker joins, the authority pins what came back | authority ↔ worker, before the first session | [ADR 0028](../adr/0028-provisioning-across-two-hosts.md) |
| A chip's firmware is held to AMD's bulletins, and what the chip said is on the record | every SEV-SNP machine that is admitted | [ADR 0033](../adr/0033-the-attack-record-in-the-policy.md) |
| A Nitro enclave receives keys | authority ↔ destination | [ADR 0036](../adr/0036-the-nitro-enclave-as-a-key-release-destination.md) |
| The boot after the firmware is held beside the chip's measurement | every machine of a family whose boot can be held | [ADR 0037](../adr/0037-the-boot-chain-on-sev-snp-without-a-paravisor.md) |
| EC2 on AMD SEV-SNP under the provider's key, where a report names no machine | every EC2 machine that is admitted | [ADR 0038](../adr/0038-ec2-sev-snp-under-a-vlek.md) |
| A person's console checks the chip on the person's own computer, and brings the stop under the operator's key; `sagvd` answers only the keys its operator let in | person ↔ authority | [ADR 0039](../adr/0039-the-console-a-persons-hands-verified-on-their-computer.md) |
| A standby goes on by itself after a gated restore, and seals under a key of its own that the policy named before the loss | standby ↔ authority | [ADR 0041](../adr/0041-a-standby-goes-on-by-itself.md) |
| A policy may name custodians, and the release authority is then a set of them: no machine holds what opens a genome, more than half of them each decide a release, and a lost one is replaced from the reserve the operator named, by the rest | authority ↔ its storage; custodian ↔ custodian; custodian ↔ standby | [ADR 0042](../adr/0042-the-authority-is-a-set-of-custodians.md) |
| What the sentinel's tripwires were armed with is on the record, and a policy may name it: under one that does, a sentinel armed anew on a tampered machine is not believed | primary ↔ authority | [ADR 0043](../adr/0043-the-sentinels-arming-is-on-the-record.md) |
| One signature may name a fleet and a rule: the genome moves among the servers of that list and no others, one move for each loss, and each custodian chooses by what it asked and measured itself, never by another's word alone | operator ↔ custodians; custodian ↔ server; server ↔ server | [ADR 0044](../adr/0044-a-fleet-and-a-rule-the-ring.md) |
| Under a policy that names a fleet the operator's stop halts the running model and every move, and a primary that does not hear enough custodians within its lease halts itself, so that a cut network leaves one copy at work and not two | operator ↔ every machine; custodian ↔ primary; the daemon ↔ the model's processes | [ADR 0045](../adr/0045-the-stop-halts-the-ring.md) |
| The console of a fleet asks every custodian, and shows the turn, the server the model is on and the steps of a move under way as enough of them say | person ↔ custodians | [ADR 0046](../adr/0046-a-persons-console-asks-the-fleets-custodians.md) |
| A host holds the operator's stop list to the newest one that its own signed log names, and the log holds whole the one a person put in force at a console: an older list put back in its place undoes no stop | operator ↔ every host; the host ↔ its storage | [ADR 0010](../adr/0010-operator-stop-and-recorded-refusals.md), [0039](../adr/0039-the-console-a-persons-hands-verified-on-their-computer.md) |
| The stop lists of a server with a console are signed under a name of its own, and its console takes them from the holder of the stop alone: one signed for another server lifts nothing | operator ↔ authority; person ↔ authority | [ADR 0010](../adr/0010-operator-stop-and-recorded-refusals.md), [0039](../adr/0039-the-console-a-persons-hands-verified-on-their-computer.md) |
| The stop list is asked before each step of what is under way: a gate job's disclosures and its answer, the key of a model that moves, what a custodian does to replace another | operator ↔ every host | [ADR 0010](../adr/0010-operator-stop-and-recorded-refusals.md), [0042](../adr/0042-the-authority-is-a-set-of-custodians.md) |

---

## The custodians of a genome's key

Under a policy that names custodians no machine holds what opens a sealed
genome ([ADR 0042](../adr/0042-the-authority-is-a-set-of-custodians.md)).
The key of each generation is dealt among them in shares, and the machine
that is to restore assembles it from the shares of as many custodians as
the policy asks for: 2 of 3 in the records below, always more than half. The primary's sentinel watches
the genome and what it was armed with
([ADR 0043](../adr/0043-the-sentinels-arming-is-on-the-record.md)).
Proven on machines of three clouds: VERIFIABLE-CLAIMS C63.

### Trust boundaries

```
  the primary                                       the operator's policy, signed:
 ┌──────────────────────────────┐                   who the custodians are, how many
 │ the model · its sentinel     │                   must agree, which chip and which
 │ seals; deals the key in      │                   measurement each machine is
 │ shares; keeps nothing that   │                               │
 │ opens what it sealed         │                               │ held by everyone below
 └───┬──────────┬──────────┬────┘                               ▼
     │ a share, wrapped to │ each custodian's own key of that share
 ┌───▼─────┐ ┌──▼──────┐ ┌─▼───────┐   ┌─────────┐
 │custodian│ │custodian│ │custodian│ … │ reserve │   ← each a machine of its own with
 │    1    │◄►    2    │◄►    3    │   │         │     a TEE of its own, its keys
 └───┬─────┘ └──┬──────┘ └─────────┘   └─────────┘     sealed there
     │ a share  │ a share, after the standby's chip proved itself
 ┌───▼──────────▼───────────────┐
 │ the standby: assembles the   │   ← the only place the whole key exists after
 │ key, restores, runs the gate │     the sentinel erased it, and no longer than
 └──────────────────────────────┘     the custodians' decisions stand
```

Assets: the shares and the keys that open them, the sentinel's signing
key, each custodian's signing key, the operator's policy and stop list,
the sealed generations with their records, each custodian's audit log.

### STRIDE table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | A machine says it is a custodian | the policy names each custodian's signing key and its measurement; its word carries both the signature and a report of its chip made for that word, and is taken on both (VG-046) |
| **S** Spoofing | A machine says it is the standby | a custodian releases its share after the standby's evidence, to its own fresh challenge, passed the policy's pin (VG-002, VG-007), wrapped to a key that evidence commits to (VG-003) |
| **S** Spoofing | Whoever holds the sentinel's signing key outside the primary writes records and heartbeats | where the policy pins the primary's chip, a record or a heartbeat counts only with that chip's report over it (VG-042, VG-047) |
| **T** Tampering | A share is changed on its way, or a custodian gives a wrong one | each share is held to the commitments the sentinel signed into the generation's record; one that does not check is refused, put on record against the custodian that signed it, and the others are enough (VG-046) |
| **T** Tampering | An older generation is put in the place of the newest | a custodian vouches for no generation older than the sentinel's last word lets it, and takes that word from its own copy and from the standby's, whichever is later; a policy names how old a state may be |
| **T** Tampering | What the sentinel watches by is changed while it is stopped | what it was armed with is on its record, the policy names that arming, and a start on another is refused (VG-047) |
| **R** Repudiation | A custodian denies what it released or destroyed | every decision, release, refusal and destruction is on its own append-only log before it takes effect, and the receipt of the restore names each release by its custodian, its decision and its token (VG-004, VG-046) |
| **I** Information disclosure | One custodian is taken, or its disk is | one share of three says nothing about the key; the key that opens the share is sealed to that custodian's chip or its vTPM, and goes when the generation has aged out (VG-023, VG-046). On EC2 and in a Nitro enclave a sealed key opens on any machine of the same image, so a policy that names as many of those as its threshold is refused |
| **I** Information disclosure | Old shares are gathered one custodian at a time | a lost custodian is replaced from the reserve by the rest, with new shares that do not combine with the old ones, and the old ones are destroyed (VG-046) |
| **D** DoS | A custodian is lost | while a threshold of them is left they go on releasing, and where the policy names a reserve they put a machine of it in the lost one's place with no person (VERIFIABLE-CLAIMS C63) |
| **D** DoS | The copy of the primary's outbox is let run late, so that its loss, or its report of a compromise, is seen later by as much | the silence is counted by the custodian's own clock, so that no other clock moves a failover; a heartbeat that comes further from the time it gives than the policy lets the primary be silent is said in the custodian's log, and moves nothing: from there it looks as two clocks that are apart do (ADR 0012, KNOWN_ISSUES #12). In a fleet the model does not work on meanwhile: the primary halts once too few custodians hear it within the lease (ADR 0045) |
| **D** DoS | A custodian keeps refusing, or keeps reporting faults, to stall the rest | the standby goes on with the others; a fault makes the sentinel seal anew once, and the next one of that custodian waits: a minute, and twice as long after each, up to a day, until that custodian has been quiet for two or the sentinel starts anew (ADR 0042, decision 4) |
| **D** DoS | One signer floods the standby with handshakes | each signer has a number of handshakes outstanding there, past which its own oldest gives way; none takes the place of another's (ADR 0042, decision 6) |
| **E** Elevation of privilege | One custodian decides alone, or two halves decide apart | a policy that asks for one custodian, or for no more than half of them, is refused: any two sets that can give a key have a custodian in common (VG-046) |
| **E** Elevation of privilege | A policy is replayed for a second move | one policy serial spends one move, or one a turn under a fleet's rule (VG-007, VG-048) |
| **E** Elevation of privilege | Custodians go on replacing one of them after the operator's stop | each asks the stop list before every step of it, and gives nothing out of what it had dealt while the stop stands (ADR 0042, decision 8; VG-025) |

### Residual risks specific to the custodians

- **One at a time.** With 2 of 3, one custodian may be lost or in an
  attacker's hands at any moment, and another after it was replaced; two at
  once are the key.
- **A primary taken whole.** Whoever is root in the primary's guest while
  the model works has the model in memory. What stays out of their reach is
  everything after: where the genome may go, and what the standby takes
  without a gate.
- **Chips of one family share that family's flaws.** A policy can name
  custodians on AMD SEV-SNP and on Intel TDX; it does not have to.
- **An old generation while a machine is away.** The custodians destroy no
  key the standby could still need, so while it does not answer, keys live
  longer than the policy's count.

---

## A fleet under one rule, and the stop

A policy can name a fleet: up to 255 servers in ranked order, and one
signed rule for the moves between them
([ADR 0044](../adr/0044-a-fleet-and-a-rule-the-ring.md)). When the server
at work is lost, the custodians choose the next one, and the model goes on
there; so turn after turn, with no person. The operator's stop halts it
all, the model with the rest
([ADR 0045](../adr/0045-the-stop-halts-the-ring.md)). Proven on machines of
three clouds: VERIFIABLE-CLAIMS C64.

### Trust boundaries

```
        the operator: one signed policy, one signed stop list
                             │
  ┌──────────────────────────▼──────────────────────────┐
  │ the custodians: each asks every server with a fresh │   ← each decides by its
  │ number, keeps its own board, and gives its word to  │     own clock, its own copy
  │ one server a turn                                   │     and its own log
  └───┬─────────────────┬─────────────────┬─────────────┘
      │ all of it signed; a statement and a word carry their sender's chip's report
  ┌───▼─────┐       ┌───▼─────┐       ┌───▼─────┐
  │server 1 │ copies│server 2 │ copies│server 3 │ …         ← each pinned by the policy:
  │primary  ├──────►│waits    ├──────►│waits    │             chip, measurement, firmware
  └───┬─────┘       └─────────┘       └─────────┘
      │ on each server the daemon runs its sentinel, the training and the
      │ answering, each under a guard: none outlives the daemon
```

Assets: the operator's policy and stop list; each custodian's word; the
statements a server makes of itself; the copies of the sealed generations
on every server; the lease the model runs under.

### STRIDE table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | A machine says it is a server of the fleet | the policy names each server's sentinel key, its chip or its provider and its measurement, and a statement is taken only with the report of that chip over the asker's own fresh number (VG-048) |
| **S** Spoofing | A server that was lost comes back and works on as the primary | it needs the words of as many custodians as give a key back, for its turn and for a heartbeat it wrote no longer ago than the lease, 20 seconds unless the policy says otherwise; they answer the primary of the turn they are in and no other (VG-049) |
| **T** Tampering | A server or a custodian lies to be chosen, or to have another chosen | what a copy is and how old it is are read from the custodian's own record, not from the server's word; the order is the median of the custodians' boards, which one of three does not move past what the others saw (VG-048) |
| **T** Tampering | A copy of a generation is changed on its way or on a server's disk | a file is kept only when the sentinel's signed record names its digest; copying adds files and removes none (VG-048) |
| **T** Tampering | An older stop list, or none, is put in the place of the newest | the list is the operator's signed document, and each machine holds the one in its place to the newest it went by, which its own signed log names, and holds whole where a person put it in force at a console: an older one put back undoes nothing (ADR 0010). A custodian that can read no valid list releases nothing and passes no server (VG-049) |
| **T** Tampering | A server whose sentinel reported an intrusion is chosen again, because its report cannot be read or its chip's maker does not answer | a report that is there holds its server for every move until the custodian can tell what it is; the board and the custodian's log say so (VG-048) |
| **R** Repudiation | Nobody can say why the model moved there | each decision is on the custodian's log before anything moves, with every server's score, every filter it failed and every board it counted; the server's own statement closes a decision that was left (VG-048) |
| **I** Information disclosure | The copies on the servers that wait give the model away | they are ciphertext; the key is in shares at the custodians, and a server gets one only once it is chosen (VG-046) |
| **D** DoS | A server fails at the move, or is made to | it says so under its chip, or its silence is counted by time; the turn is decided anew at once, without that server for a while (VG-048) |
| **D** DoS | The links between the server at work and the custodians are cut | the server stops the model by itself within the lease, before the custodians take the silence for a loss: two do not work at once. The model comes back where the custodians are heard (VG-049) |
| **D** DoS | Whoever holds one custodian stops the fleet | a stop is the operator's signature; a custodian can bring one and cannot make one (VG-049) |
| **E** Elevation of privilege | Two servers go on in one turn | a custodian gives its word to one server a turn, and it takes a majority to go on; with one custodian an attacker's, two work only until they hear each other, and the words they hold name that custodian (VG-048, VG-049) |
| **E** Elevation of privilege | A model started on a server outlives the stop | the command runs under a guard, the daemon's own program; the guard kills what it holds when the daemon stops it, ends or stands still, each process the moment it is seen and until two looks in a row find none, however fast the model starts more; what a guard held that was killed comes to the daemon, which ends it (VG-049) |

### Residual risks specific to a fleet

- **On EC2 the report names no chip.** The entry of a server there names
  the provider and a floor under the firmware; what tells that server from
  another of the same image is its sentinel's key.
- **The stop is as fast as the custodians are heard.** The word carries it
  to the server at work; one that hears none stops by the lease.
- **Whoever is root on the server at work can kill the daemon and a guard at
  one and the same moment.** What of the model had left the guard's group
  ends with the service then, or with its container.
- **What an operator starts beside the daemon is not the daemon's to
  stop:** a container of an engine's, a unit of the service manager's.
- **Two servers lost one right after the other.** Until a server that waits
  holds the new primary's first generation whole, there is none to move to,
  and the model stands until the primary is back.

---

## The person's console

`vgconsole` is what a person who runs no terminal sees the product through
([ADR 0039](../adr/0039-the-console-a-persons-hands-verified-on-their-computer.md),
[ADR 0046](../adr/0046-a-persons-console-asks-the-fleets-custodians.md)).
It runs on that person's computer. What a server says is worth something
only when the one who relies on it checks it. Of one server the console
verifies the chip, there, before it shows anything. Of a fleet it asks no
chip: it holds each custodian's answer to the key that the operator's signed
policy names for it, and shows what enough of them say. Proven on hardware:
VERIFIABLE-CLAIMS C60 for one server, C64 for a fleet.

### Trust boundaries

```
  the person's computer
 ┌───────────────────────────────────────────┐
 │ the page, in a browser or the program's   │
 │ own window                                │
 │   │ the loopback, a token of this run,    │
 │   │ the Host header held to the address   │
 │ ┌─▼───────────────────────────────────┐   │
 │ │ vgconsole: verifies what a machine  │   │   ← the person's own key,
 │ │ answers, and its records            │   │     a file of theirs (0600)
 │ └─┬───────────────────────────────────┘   │
 └───┼───────────────────────────────────────┘
     │ TLS 1.3 both ways: the server's certificate is the one the pass pins, or
     │ the one the machine issued under the key the policy names for it
 ┌───▼───────────────────────────────────────┐
 │ sagvd's console listener, or a custodian's│   ← the list of people and their
 │ roles are held here, not on the page      │     roles, on this machine
 └───────────────────────────────────────────┘
```

Assets: a person's key and pass, the operator's key where a person holds
it, the list of people, the stop list, an order to move a model, the
record a person reads.

### STRIDE table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | Another machine answers in the server's place | of one server the pass pins the listener's certificate, and the chip's evidence over the console's own challenge and that certificate is verified on the person's computer before anything is shown; of a fleet the operator's signed policy names the key under which each custodian's certificate is issued and its answer, over the console's own number, is signed (VG-043) |
| **S** Spoofing | Somebody opens a pass that was meant for another | a pass carries a single-use code: whoever opens it first is let in under their own key, the person it was meant for finds it used, and the record names the key (VG-043) |
| **S** Spoofing | A site the person visits speaks to the console's page | the page answers on the loopback under a token drawn for the run, and a request under another host name is refused (`cmd/vgconsole/web.go`) |
| **T** Tampering | A server shows a record with something left out | the console checks each record's signature and its link to the one before; the journal has to go as far as the chip's answer said, with the last record that answer named, and never becomes shorter than this computer has verified it (VG-004, VG-043). Of a long journal it reads the last 2000 records and says how many it did not |
| **T** Tampering | A stop list that its holder signed for one of their servers is put at another, or brought there | the lists of a server with a console are signed under a name of its own, the key ID with the listener's certificate, and its console takes one from the holder of the stop alone; one under another server's name is refused, and nothing is released (ADR 0010, VG-025) |
| **T** Tampering | One custodian tells the console something untrue of the fleet | the turn, the server the model is on and the steps of a move under way are shown when as many custodians say so as give a key back; a silence is what as many have counted, and a score the median of theirs (VG-043). What one of them alone can put on the screen is the reason of a move, and that the model runs again before the others have heard it |
| **R** Repudiation | A person denies what they did | what a person changes is on the server's record, with their name and the key they acted under, before it takes effect (`CONSOLE_ACTION`); a stop is in force on a custodian first, and on its record as soon as that can be written (VG-043) |
| **I** Information disclosure | The console's listener gives away the model or a key | it answers with states, records and evidence. A move, on the operator's signed order, sends the sealed model and last its key, wrapped to a key that the other server's chip answered for, at the moment that server takes it and only where the stop list still lets it (VG-003, VG-025, VG-043) |
| **D** DoS | A listener is flooded | a key on no list gets nothing past the door, a question is at most 64 KiB, and a custodian counts its view at most once a second, whoever asks (ADR 0046, decision 3) |
| **D** DoS | A stop is lost on its way: the page is closed, the server does not answer, its chip cannot be verified just then | the program on the person's computer carries the stop out, sends it again for two minutes and says on every page what came of it; a stop waits for no proof of the server, and a lift does (ADR 0039) |
| **E** Elevation of privilege | A person does more than their role | the server holds the roles and refuses; the page only hides what would be refused (VG-043) |
| **E** Elevation of privilege | Whoever holds the server lifts the stop, or moves the model, in a person's name | the stop list and an order to move are signed on a person's computer with a key no server has; an order is for one model, one server and its pin, for fifteen minutes and one move, after a restart of the server too (VG-043) |

### Residual risks specific to the console

- **The person's key is a file.** Whoever can read it as that person is
  that person to the server, until an owner takes the key off the list. The
  key that signs the stop cannot be taken off there: it goes when the
  operator puts another in its place on the server, under a key ID of its
  own.
- **No second person.** The holder of the operator's key stops, and orders a
  move, alone. Asking two is not in the product.
- **A pass is a way in until it is opened or its time is over,** 72 hours
  unless the invite says otherwise. It is to be sent as a password is.

---

## AWS Nitro Enclaves (`aws-nitro`)

A key-release destination ([ADR 0035](../adr/0035-the-aws-nitro-verifier-from-the-specification.md),
[0036](../adr/0036-the-nitro-enclave-as-a-key-release-destination.md); proven
across clouds, VERIFIABLE-CLAIMS C50, C51, C52): `acp-bootstrap` runs in a
production-mode enclave and receives a genome key from a source `sagvd`
that verified the enclave's attestation document against its policy.
`sagvd` and `acp-compute` do not run in an enclave.

### Trust boundaries

```
┌──────────────────────────────────────────────────────────────┐
│ AWS account                                                  │
│  ┌──────────────────────────────────────────────────────────┐│
│  │ Parent EC2 instance                                      ││  ← untrusted: forwards bytes, holds the role's credentials
│  │  ├── TCP ↔ vsock forwarder to acp-bootstrap's API        ││  ← carries TLS; sees ciphertext
│  │  ├── vsock proxy to AWS KMS                              ││  ← carries TLS; sees ciphertext
│  │  └── ┌──────────────────────────────────────────────────┐││
│  │      │ Nitro Enclave (production mode)                  │││  ← PCR0 = SHA-384 of the image, pinned by the source
│  │      │  ├── /dev/nsm: attestation documents             │││  ← signed under the AWS Nitro Enclaves Root CA G1
│  │      │  ├── acp-bootstrap: TLS ends here (AF_VSOCK)     │││
│  │      │  └── TLS key, bearer token: released by KMS      │││
│  │      │      to this image only (aws-kms-attested)       │││
│  │      └──────────────────────────────────────────────────┘││
│  └──────────────────────────────────────────────────────────┘│
│ AWS KMS: Decrypt only for a document whose image the key     │
│ policy names (kms:RecipientAttestation:ImageSha384)          │
└──────────────────────────────────────────────────────────────┘
  Source: sagvd on another TEE — verifies the document, releases
  the key, confirms the restore from the enclave's receipt
```

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | Something other than a Nitro enclave presents a document | the document is a COSE_Sign1 envelope whose protected header names ES384 and no `crit` parameter; its signing certificate chains, at the verifier's clock and without revocation as AWS specifies, to the AWS Nitro Enclaves Root CA G1 pinned in the binary (`aws_nitro_roots.go`), and `cabundle[0]` must be that root (`verifyNitroCertChain`); the ECDSA P-384 signature is checked over the Sig_structure (`verifyCOSESignature`) |
| **S** Spoofing | A debug-mode enclave of the same image | refused by its all-zero PCR0 (`isDebugAttestation`); pins on PCR3 and PCR4 cannot stand in for PCR0, because a debug-mode enclave keeps its parent's (ADR 0036, decision 5; C51) |
| **S** Spoofing | A captured document replayed | the challenge is mandatory: a document without the challenger's nonce, or with another, is refused (`nonceMatches`); the document's timestamp must lie within the skew of the verifier's clock (five minutes by default, `nitro.max_clock_skew_seconds`) |
| **T** Tampering | Bytes crafted to attack the parser | the CBOR and COSE codec is written in the tree from AWS's specification and RFC 9052 (`aws_nitro_cbor.go`, `aws_nitro_cose.go`): the document's subset only, at most 64 KiB, nesting 8 and 4096 items, a closed set of fields; anything else is a refusal before a signature is checked (ADR 0035) |
| **T** Tampering | The enclave image rebuilt with other code | PCR0 is the measurement: the source's registry entry and allow-list name it (`expected_measurement_hex`), and the policy may pin PCR1, 2, 3, 4 and 8 besides (`nitro.pcrs`, `AWSNitroPolicyConfig`); a pin narrows what PCR0 admits and never replaces it |
| **T** Tampering | The parent swaps the genome bundle on its way in | the bundle travels sealed, the key comes only from the release, and the enclave's receipt names the bundle's digest, which the source holds to its own (ADR 0011; ADR 0036, decision 3) |
| **T** Tampering | The KMS key policy is loosened | the condition `kms:RecipientAttestation:ImageSha384` binds Decrypt to the image; the data key's encryption context names the image and the secret, so a file sealed for one image or one secret does not open as another (`aws_nitro_sealer.go`); the policy is the account owner's, and CloudTrail records every call (C51) |
| **R** Repudiation | A release or a restore is denied | `sagvd` writes what it read of the document — the PCRs, the module id, the timestamp (`AttestationDetail.nitro`) — on the admission and release records before the release takes effect; the restore receipt is signed in the enclave with the NSM and verified by `sagvd crosscloud-confirm` against the release (C52) |
| **I** Information disclosure | The parent reads the enclave's traffic | TLS terminates inside the enclave for its API and for KMS; the parent's forwarder and proxy carry ciphertext (ADR 0036, decision 2; `internal/shared/vsock`, `internal/shared/awskms`) |
| **I** Information disclosure | The parent reads the enclave's memory | the Nitro hypervisor isolates the enclave's memory; accepted as AWS's design (residual) |
| **I** Information disclosure | The enclave's secrets at rest | the enclave has no disk: the TLS server key and the bearer token come in as sealed files — AES-256-GCM under a KMS data key — and open only in the enclave, through KMS Decrypt with the enclave's own document as the recipient; KMS answers in CMS that only the enclave's ephemeral key opens (`aws_nitro_sealer.go`, `internal/shared/cms`; C50, C51) |
| **I** Information disclosure | Side channels | accepted residual risk (cross-platform table) |
| **D** DoS | The parent stops forwarding, or KMS or the NSM does not answer | the enclave cannot be reached or cannot open its secrets, and receives no key: a refusal, not a pass; the producer attests itself at start — a document over a random nonce, verified whole by the shipping verifier — and stops before it serves when the device answers wrongly (ADR 0036, decision 1) |
| **E** Elevation of privilege | The parent's role credentials used against KMS | the enclave signs its KMS requests (Signature Version 4, `internal/shared/awssigv4`) with credentials the parent holds anyway; the key policy protects: Decrypt answers only for a recipient document whose image it names, and sealing (`kms:GenerateDataKey`) is the operator's role's, not the instance's (ADR 0036, decision 4; C51) |
| **E** Elevation of privilege | The hypervisor or the Nitro firmware compromised | the platform's: its version is not in the document and is not held (C52 scope); trusted with the AWS root |

### Trust assumptions specific to AWS Nitro

- **Trusted**: the Nitro hypervisor and the NSM, the AWS Nitro Enclaves
  Root CA G1 (pinned), AWS KMS's evaluation of the key policy.
- **Untrusted**: the parent EC2 instance — its operating system, its
  forwarder and proxy, the credentials of its role.
- **Not held**: the hypervisor's version; an older sealed file of the
  same secret for the same image, which the parent can hand the enclave
  (ADR 0036, part three; C51, C52 scope).

---

## Azure Confidential Computing — SGX (`azure-sgx`)

> **Kit, not product.** The tree ships no verifier for this backend
> (`VERIFIABLE-CLAIMS.md`, "What we do not claim"); the section states the
> boundary and the properties a verifier would have to establish, and is
> what the measurement kit under `scripts/hardware-test/azure-sgx` is checked
> against.

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | Attacker forges an SGX quote | quote signed by platform's PCK chained to Intel SGX Root CA; verified locally (DCAP) or via MAA JWT signed by Microsoft (MAA mode) |
| **S** Spoofing | MAA endpoint impersonation | TLS to `*.attest.azure.net` with HSTS; JWT verification against MAA's published JWKS pinned in config |
| **T** Tampering | Attacker rebuilds enclave with malicious code | MRENCLAVE changes; verifier's `AcceptableMRENCLAVES` set rejects unpinned values; `MRSIGNER` enforced if non-empty |
| **T** Tampering | Attacker swaps Quoting Enclave (QE) for malicious one | QE identity verified as part of DCAP collateral; PCCS-served collateral pinned to Intel-published QE identities |
| **R** Repudiation | Workers in different DCsv2 regions claim the same identity | MRENCLAVE alone is insufficient — Vault Genome combines MRENCLAVE with Microsoft-issued attestation token's `x-ms-policy-hash` claim |
| **I** Information disclosure | Side-channel against SGX (Spectre, Foreshadow, MDS, Plundervolt) | Intel publishes microcode + ISVSVN updates; verifier's `MinISVSVN` floor rejects revoked enclave versions; operators must update the floor on each Intel TCB Recovery Event |
| **I** Information disclosure | Operator-side memory dump of the worker process leaks SGX-derived keys | impossible — SGX sealing key is in protected memory; the only externally-visible bytes are sealed ciphertext |
| **D** DoS | MAA endpoint unavailable | DCAP fallback mode (offline verification) supported; verifier mode set per-deployment via `AzureSGXVerifierConfig.Mode` |
| **D** DoS | PCCS unavailable in DCAP mode | operator's responsibility to mirror collateral; refresh interval `CollateralRefreshInterval` tuneable; cached collateral usable until expiry |
| **E** Elevation of privilege | Attacker leverages a known SGX TCB vulnerability | enforce minimum TCB via `MinISVSVN`; revocation visible through MAA `x-ms-tcb-status` claim; verifier rejects "OutOfDate" or "Revoked" status |

---

## GCP Confidential VMs — SEV-SNP (`gcp-sev-snp`; `gcp-sev-snp-vtpm` with the boot chain)

On Compute Engine the chip's launch MEASUREMENT is Google's UEFI — Google
precomputes it per vCPU count and signs it in its launch endorsement — and the
operating system is read from the disk after launch, so the boot after the
firmware is not in it. `gcp-sev-snp-vtpm` (ADR 0037) holds that boot too: the
vTPM's quote of GRUB, the kernel, its command line and initrd, by an
attestation key Google certifies for the instance and the chip's report names.
Trusted: AMD (the chip, its firmware at the attack record's floors) and Google
(its UEFI, which the chip measures; under `gcp-sev-snp-vtpm`, its vTPM, which
measures the boot and is software outside the TEE).

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | Attacker forges a SEV-SNP report | report signed by VCEK (per-CPU AMD-issued cert); VCEK chains to AMD Root CA (ARK); `verifyAMDChain` checks against pinned `AMDRootPEM` |
| **S** Spoofing | Attacker presents a stale report | `REPORT_DATA[:32] = SHA-256(nonce)` binds report to challenger nonce; verifier checks `nonceMatchesReportDataSEV` |
| **T** Tampering | Attacker rebuilds VM image with malicious code | `gcp-sev-snp-vtpm`: the boot the vTPM measured — GRUB, the kernel, its command line and initrd in PCRs 8–9 — must be one the policy names (`pcr_digests`, required), and the key files are sealed to the chip and to that boot (`tee.sealer` both), so another kernel gets no key and opens no file on the same chip (C53). The launch MEASUREMENT (SHA-384 of the guest pages at launch, `AcceptableMeasurements`) holds the firmware: Google's UEFI under `gcp-sev-snp`, the same whatever the disk holds; HOST_DATA pinning available for hypervisor-set context |
| **S** Spoofing | Another instance's vTPM quote presented beside this chip's report | `REPORT_DATA[32:] = SHA-256` of the attestation key that signs the quote; the key's certificate chains to Google's pinned EK/AK root and names the instance, its project (`gce_project_ids`) and that it is production |
| **T** Tampering | The vTPM's boot measurement is forged | the vTPM is Google's: it is trusted for the boot as Google is for the firmware the chip measures; against everyone else, its quotes carry the challenger's nonce and are signed by the key Google certified |
| **T** Tampering | Attacker swaps the VCEK for an attacker-controlled one | the certificate must chain to AMD's pinned root through an intermediate AMD has not revoked, and be the report's own: its hardware id is the report's CHIP_ID, its SPLs the REPORTED_TCB, its validity holds at the verifier's clock (`checkVCEK`; ADR 0024, amendment) |
| **R** Repudiation | Two VMs with same image claim different chip IDs | CHIP_ID is unique per AMD CPU + VM instance UUID; sagvd records CHIP_ID + REPORT_ID per session on the signed, hash-chained audit log (VG-004), kept in closed segments the daemon never deletes (VG-021); where the archives are copied and for how long is the deployer's |
| **I** Information disclosure | Hypervisor reads guest memory | SEV-SNP hardware encrypts guest memory under per-VM key derived from chip; HV cannot decrypt |
| **I** Information disclosure | Side-channel via shared L3 cache between guests | AMD publishes SEV-SNP security model; we accept "AMD is honest" trust assumption; for stricter isolation deploy on Intel SGX bare metal with PRMRR or AWS Nitro with dedicated CPU |
| **D** DoS | AMD KDS unavailable when fetching VCEK | per-CHIP_ID + per-TCB cache (`vcekCache`), which keeps a certificate once a report has verified under it, so forged reports fill nothing; a site that cannot reach AMD names a mirror of it (`tee.peer.amd_kds_url`, `acpctl provision --kds-url`) or fetches the certificates beforehand (`acpctl tee prefetch`) |
| **D** DoS | Attacker triggers CPU PRECONDITIONS via flood of report requests | `/dev/sev-guest` rate-limited at kernel level; per-Quote producer mutex serialises calls |
| **E** Elevation of privilege | SEV-SNP TCB rollback to vulnerable firmware | each of AMD's SEV-SNP bulletins is held by default against the report's four TCBs, its mitigation vectors and the platform's word (ADR 0033, [the table](../compliance/sev-snp-tcb-floors.md)); an operator raises the floor of a chip's variant with `sev_snp.tcb_floor_by_variant`, or of every chip with `sev_snp.tcb_floor`; a report that shows no fix is refused with an Integrity error that names the bulletins, and so is one that does not say which chip it is of |

---

## AWS EC2 — SEV-SNP under a VLEK (`aws-sev-snp`)

An EC2 instance on AMD SEV-SNP (`m6a`, `c6a`, `r6a`; ADR 0038) runs the same
chip firmware as Compute Engine, held to the same attack record (ADR 0033)
and the same pinned AMD root (ADR 0024), with three differences a reader of
the record must know. The report is signed by a **VLEK** — the key AMD issues
to the provider for a product line and a TCB, loaded on every host of the
fleet — not by the chip's VCEK; the host shows the VLEK beside the report and
the evidence carries it, since no key server serves it. **CHIP_ID is zero:**
the report names the provider (the VLEK's CSP_ID, `CN=cc-<region>.amazonaws.com`),
not a machine; REPORT_ID names the boot. And the firmware's **derived key is
the fleet's**, not a chip's: a sealed file opens on any EC2 SEV-SNP guest of
the same launch measurement and guest policy. The launch measurement is AWS's
published UEFI per vCPU count, computable from the binary; the operating
system is not in it, and this build offers no vTPM on EC2 to pin the boot.
Trusted: AMD (the chip, its firmware at the floors, its issuance of the VLEK
to AWS), and AWS (its UEFI, which the chip measures; its custody of the VLEK;
its fleet, within which a sealed file is portable).

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | Attacker forges a report | the report is signed by the VLEK the evidence carries; the VLEK chains VLEK ← ASVK (`SEV-VLEK-<product>`) ← ARK to the pinned root (`realVerifyAMDChainVLEK`); an ASK chain is refused by name |
| **S** Spoofing | A VLEK of another product, TCB or provider beside the report | the VLEK's AMD extensions are held to the report: product name, the four SPLs equal to REPORTED_TCB, no hardware id; its CSP_ID is held to `tee.peer.csp_ids` when set, as `acpctl provision` sets it, and recorded always; validity checked |
| **S** Spoofing | A VCEK-signed report presented as this family, or the reverse | FLAGS.SIGNING_KEY must be 1 here and 0 under `gcp-sev-snp`; the sealed-file header names the family (`tee: aws-sev-snp`) |
| **T** Tampering | Attacker edits the report | ECDSA P-384 under the VLEK over report[:0x2A0]; the signature block's reserved bytes must be zero, as under the VCEK |
| **R** Repudiation | Two guests claim to be one machine, or one guest denies a session | no machine identity exists (CHIP_ID zero) — the record says so, carrying `signing_key: vlek`, the VLEK's facts and REPORT_ID per boot; the policy names the provider, not a chip (residual: a machine cannot be pinned on EC2) |
| **I** Information disclosure | Hypervisor reads guest memory | SEV-SNP encrypts guest memory; the host is outside the trust boundary, as on GCP |
| **I** Information disclosure | A sealed key file taken to another EC2 host | opens there when the launch measurement and guest policy match — the derived key is the fleet's; the file does not leave the fleet (residual, on the record and in KNOWN_ISSUES 19); an operator who needs host binding runs GCP or Azure |
| **D** DoS | AMD KDS unavailable | not consulted at verification: the VLEK travels with the report; the ASVK+ARK chain is the operator's file, fetched once |
| **E** Elevation of privilege | TCB rollback to vulnerable firmware | the attack record's floors per variant (ADR 0033), the mitigation vector, ALIAS_CHECK_COMPLETE, `MinReportedTCB` — as under `gcp-sev-snp`; a new TCB is a new VLEK from AWS |
| **E** Elevation of privilege | A guest with DEBUG, or at another VMPL | refused as under `gcp-sev-snp` |

## Intel SGX bare metal (`intel-sgx-dcap`)

> **Kit, not product.** The tree ships no verifier for this backend
> (`VERIFIABLE-CLAIMS.md`, "What we do not claim"); the section states the
> boundary and the properties a verifier would have to establish, and is
> what a measurement kit for this backend would be checked against. The tree
> has none yet; `scripts/hardware-test/azure-sgx` measures SGX on Azure.

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | Attacker presents a quote from a non-attested SGX system | DCAP local verification chains to Intel SGX Root CA (`IntelRootPEM`); failed chain validation returns Integrity error |
| **S** Spoofing | Attacker uses an unsigned enclave | MRSIGNER pinning rejects unblessed signers; `AcceptableMRSIGNERS` is the operator's policy |
| **T** Tampering | Operator with physical access reads SGX-sealed data | hardware-defended; even with physical access the sealing key is bound to the chip's fuses and PRMRR. Defence-in-depth: wrap the SGX-sealed blob with HSM key (`hsmWrap` / `IntelSGXSealer.hsmSlot`) |
| **T** Tampering | PCCS serves stale collateral | `CollateralRefreshInterval` enforces freshness; operators must mirror Intel's published TCB info + QE identity + PCK CRL on schedule |
| **R** Repudiation | Operator denies an enclave produced a particular output | quote includes ISVPRODID + ISVSVN + REPORT_DATA; sagvd's audit log records every release with the verified MRENCLAVE |
| **I** Information disclosure | Side-channel attacks (Foreshadow, RIDL, ZombieLoad, MDS, Plundervolt) | enforce minimum TCB via `MinISVSVN`; operators required to disable SMT for high-risk deployments (banking config); HSM-wrap defence-in-depth |
| **I** Information disclosure | Cold-boot attack on RAM | SGX integrity tree validates RAM contents on each access; PRMRR-protected pages encrypted with chip-resident key |
| **D** DoS | PCCS down → no fresh collateral | operator runs PCCS locally (sovereign deployment requirement); cached collateral usable until configured expiry |
| **D** DoS | SGX driver wedge under high load | per-Producer mutex serialises ECALLs; daemon health probe surfaces stuck Quote calls (operator alerts via Prometheus `vg_tee_attestation_total{result="error"}`) |
| **E** Elevation of privilege | Privileged OS user calls into the enclave with crafted parameters | enclave EDL declares parameter directions explicitly (`[in]`, `[out]`, `[user_check]`); no `[user_check]` in our enclave; ECALL signature verified by SGX SDK |

### Trust assumptions specific to Intel SGX bare metal

- **Trusted**: Intel SGX hardware, Intel SGX Root CA, operator's
  PCCS server, operator's HSM (if HSM-wrap enabled).
- **Untrusted**: BIOS / firmware (verified at boot via TXT/measured
  boot, deployment responsibility), OS kernel (relative to the
  enclave's running code).
- **Compromised at deployment time**: an attacker with bare-metal
  physical access who has not yet observed an enclave run can
  potentially extract sealing keys via cold-boot or chip-decap
  attacks — operators with this threat model must combine SGX with
  HSM-wrap (`IntelSGXSealer.hsmSlot`) and physical security controls
  (locked cage, intrusion sensors).

---

## GCP Confidential VMs — Intel TDX (`gcp-tdx`)

Added 2026-10-14 ([ADR 0018](../adr/0018-intel-tdx-on-the-return-path.md),
shipped 2026-09-16; proven on a Trust Domain, VERIFIABLE-CLAIMS C21, C23).

### Trust boundaries

```
┌─────────────────────────────────────────────────────────────┐
│ GCP project                                                  │
│  ┌────────────────────────────────────────────────────────┐ │
│  │ Trust Domain (confidential VM, Intel TDX)               │ │  ← TD memory encrypted; host hypervisor untrusted
│  │  ├── MRTD ‖ RTMR0..3 = the measurement the peer pins    │ │
│  │  ├── configfs-tsm (tdx_guest): quotes for REPORTDATA    │ │  ← quote signed by the host's Quoting Enclave
│  │  ├── vTPM: the escrow key and key files sealed (0022/23)│ │
│  │  └── sagvd / acp-compute / acp-bootstrap                │ │
│  └────────────────────────────────────────────────────────┘ │
│  Intel PCS (or a PCCS mirror): TCB info, QE identity         │  ← signed documents, cached
└─────────────────────────────────────────────────────────────┘
```

Assets crossing the boundaries: the handshake nonce and the quote; the
measurement pin; Intel's TCB and QE documents; the escrow key and the
daemons' key files (sealed, ADR 0022/0023).

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | A machine that is not a Trust Domain presents a quote | the quote (version 4, ECDSA-P256 attestation key) is signed by the host's Quoting Enclave; the attestation key is certified by the platform's PCK certificate, whose chain the verifier checks to the Intel SGX Root CA; the QE report's binding of the attestation key is checked (`gcp_tdx_quote.go`, `TestTDXVerifierRefusesWhatItShould`) |
| **S** Spoofing | A stale or replayed quote | `REPORTDATA = SHA-256(nonce) ‖ 32 zero bytes`, the same binding as SEV-SNP's REPORT_DATA; the verifier checks the nonce of this handshake |
| **T** Tampering | The guest image or boot chain is rebuilt | the measurement is `SHA-384(MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2 ‖ RTMR3)`: firmware, configuration, kernel, initrd and command line in one value; the peer pins it (`tee.peer.measurement_path`; `expected_measurement_hex` in a registry's entry), and the producer refuses to serve a quote whose registers differ from its first |
| **T** Tampering | Forged or stale TCB info or QE identity from the PCS path | both documents are signed by Intel; signatures are verified before use (`gcp_tdx_pcs.go`, `TestTDXPCSDocumentsAreVerifiedBeforeUse`); a PCCS mirror is reached through, not trusted |
| **R** Repudiation | A peer denies a handshake or a release | the quote's REPORTDATA, the measurement and the verdict are on the Return Path's append-only record before the decision takes effect (ADR 0014) |
| **I** Information disclosure | The host reads the Trust Domain's memory | TDX encrypts TD memory under a per-TD key; the hypervisor is outside the boundary by design |
| **I** Information disclosure | Keys at rest on the guest's disk | no sealing key from TDX itself: the escrow key and every daemon key file are sealed to the vTPM under a policy of the pinned boot (`vtpm_sealer.go`, ADR 0022/0023); another boot or machine does not open them |
| **I** Information disclosure | Side channels not yet public | accepted residual risk (cross-platform table); TCB status floors raise with Intel's advisories |
| **D** DoS | Intel PCS unavailable | TCB and QE documents cached (`pcs_cache_dir`); the operator may run a PCCS mirror; a missing document is a refusal, not a pass |
| **E** Elevation of privilege | A TCB rolled back to a vulnerable level | the TCB status of the quote is evaluated against the documents (`TestTDXTCBEvaluation`); a status below the policy's floor is refused |

---

## Azure confidential GPU VM — SEV-SNP, vTPM and an H100 (`azure-cgpu`)

Added 2026-10-14 ([ADR 0019](../adr/0019-a-confidential-gpu-worker-on-azure.md),
[0021](../adr/0021-the-verifiers-own-evaluation-of-the-gpu.md),
[0022](../adr/0022-the-escrow-key-sealed-to-the-vtpm.md); shipped
2026-09-16; proven on the NCC H100 v5, VERIFIABLE-CLAIMS C17, C18, C20, C26).

### Trust boundaries

```
┌───────────────────────────────────────────────────────────────┐
│ Azure subscription                                             │
│  ┌──────────────────────────────────────────────────────────┐ │
│  │ Confidential VM (AMD SEV-SNP under Azure's paravisor)     │ │  ← guest memory encrypted; host untrusted
│  │  ├── vTPM: HCL report (SNP report issued at boot, VCEK-   │ │
│  │  │        signed, REPORT_DATA = SHA-256(runtime data) that │ │
│  │  │        names the vTPM's attestation key)                │ │  ← paravisor trusted (residual)
│  │  ├── TPM quote by that key over PCRs 0–14, extraData =    │ │
│  │  │        SHA-256(nonce): the handshake's binding          │ │
│  │  ├── NVIDIA H100 in confidential mode: SPDM report signed  │ │  ← a second root of trust
│  │  │        by a per-device key under NVIDIA's device CA     │ │
│  │  ├── operator-installed tools run as processes: NVIDIA's   │ │
│  │  │        local verifier (gpu_attest_command), tpm2-tools  │ │  ← the host's integrity
│  │  └── sagvd / acp-compute / acp-bootstrap                   │ │
│  └──────────────────────────────────────────────────────────┘ │
│  NVIDIA NRAS (verdict tokens), RIM service (reference          │
│  manifests), OCSP (revocation) — reached through, verified      │  ← roots pinned in the binary
│  AMD KDS (VCEK), through Azure                                   │
└───────────────────────────────────────────────────────────────┘
```

Assets crossing the boundaries: the nonce, the three-part evidence
(`vault-genome/azure-cgpu-evidence/v1`: HCL report, TPM quote, NVIDIA
tokens, and the GPU's SPDM report and certificate chain when the policy
asks for them); the pins (launch measurement, the vTPM's PCRs the quote
selects — 0–14 by default, 0–9 and 11–14 where `acpctl provision` wrote
the configuration, IMA's PCR 10 left out since it moves within a boot
(ADR 0037, amendment of 2026-10-28) — the GPU model, driver and VBIOS);
the escrow key and key files sealed to the vTPM under the same PCRs.

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | A forged SEV-SNP report | the HCL report's SNP report is signed by the chip's VCEK, whose chain is verified to AMD's root (`verifyAMDChain`, as on GCP); the report's REPORT_DATA is the SHA-256 of the runtime data that names the vTPM's attestation key (`azure_cgpu_hcl.go`) |
| **S** Spoofing | A report from boot replayed for a later handshake | the handshake is bound by a TPM quote under the key the report vouches for, over the selected PCRs, with `SHA-256(nonce)` in `extraData` (`azure_cgpu_tpm.go`); the report alone proves nothing about this handshake |
| **S** Spoofing | A forged GPU verdict | NVIDIA's tokens (Entity Attestation Tokens) are verified against NRAS's keys and carry the handshake's nonce (`nvidia_eat.go`); under `gpu_policy.evaluation: both` the verifier also evaluates the GPU's own SPDM report: its signature (ECDSA P-384) under the device certificate, that certificate's chain to the NVIDIA Device Identity CA pinned in the binary, the firmware id in the certificate's DICE extension (`nvidia_gpu_report.go`, `TestGPUReport_ChainToThePinnedNVIDIARootAndFirmwareID`) |
| **T** Tampering | The guest image or boot is changed | the SNP launch measurement (what Azure measures of the paravisor and firmware) is pinned; the vTPM's selected PCRs (the OS and the driver; 0–14 by default, without IMA's PCR 10 where `acpctl provision` configured the host) are pinned as the boot, required in every peer and registry entry (`pcr_digests`; a policy without it is refused, ADR 0037) and in the seal (`tee.vtpm_seal_pcrs`) |
| **T** Tampering | The GPU's driver or VBIOS is swapped | NVIDIA's verdict names driver and VBIOS and the operator may pin them (`gpu_policy`); the verifier's own evaluation checks every runtime measurement against NVIDIA's reference manifests for those versions, the manifests hashed to the service's SHA-256 and signed under the NVIDIA CoRIM root pinned in the binary (`nvidia_rim.go`, `TestRIM_ParsesNVIDIAsManifests`); `both` refuses a report NVIDIA's verdict disagrees with |
| **T** Tampering | A revoked GPU certificate | OCSP for the device chain with a nonce, answers checked for the nonce in the response extensions (`nvidia_ocsp.go`, `gpu_policy.revocation`, ADR 0021 amendment) |
| **R** Repudiation | A host denies what it attested or what the GPU ran | the evaluation of every check is on the audit record with the verdict (`GPUEvaluation`, ADR 0021 amendment; ADR 0014) |
| **I** Information disclosure | The host reads guest or GPU memory | SEV-SNP encrypts the guest; the H100 in confidential mode encrypts its memory and protects transfers (NVIDIA); both accepted as the vendors' word (residual) |
| **I** Information disclosure | Keys at rest on the guest's disk | the escrow key and every daemon key file are sealed to the vTPM under a policy of the pinned boot (ADR 0022/0023); a new boot or image does not open them, and the operator re-provisions through the recovery ceremony |
| **I** Information disclosure | Side channels in the GPU or the chip | accepted residual risk; NVIDIA's verdict and the TCB floors follow the vendors' advisories |
| **D** DoS | NRAS, the RIM service or OCSP unavailable | NRAS and RIM responses cached (`nras_cache_dir`, the RIM cache) with refresh; the policy decides what a missing answer means, and the default is a refusal |
| **E** Elevation of privilege | A compromised paravisor | Azure's paravisor issues the HCL report and holds the vTPM; it is trusted as the chip's intermediary, a residual risk named here because no measurement of ours covers it |
| **E** Elevation of privilege | The operator-installed tools (NVIDIA's local verifier, `tpm2-tools`) replaced on the host | they run as processes, outside the binary and its dependency policy; their integrity is the host's, whose OS is in the pinned PCRs; the GPU's report and NVIDIA's tokens are verified by the daemon, not taken from the tools' word |

---

## Simulated backend (`simulated`)

The simulated backend is **explicitly NOT a TEE**. It exists for
doctrinal demonstration, CI testing, and as a reference for the
contract suite.

| STRIDE | Threat | Status |
|--------|--------|--------|
| All categories | Every TEE protection is simulated only — Ed25519 sig over (measurement, nonce); AES-GCM with measurement-derived sealing key | **NOT MITIGATED** — production deployments MUST NOT use this backend |

The hardware backends are the production path: `gcp-sev-snp` (AMD
SEV-SNP through configfs-tsm; ADR 0009, 0014, 0016) and `gcp-sev-snp-vtpm`
(the boot beside it; ADR 0037), `gcp-tdx` (Intel TDX; ADR 0018),
`aws-sev-snp` (EC2 under the provider's key; ADR 0038), `azure-sev-snp` and
`azure-cgpu` (Azure's confidential VM, and the same with an H100; ADR 0019),
each proven on live machines (VERIFIABLE-CLAIMS C7, C12–C17, C53, C54, C58). The simulated backend is refused unless
the configuration says `tee.insecure_simulation: true`, and is gated by
the daemon's startup `Capability` check + a runtime warning:
`simulated TEE is not for production`.

---

## Cross-platform residual risks

These threats apply regardless of which TEE backend is selected. They
are documented here so an enterprise security team can confirm that
their procurement scope accepts them or asks for additional controls.

| # | Residual risk | Why we accept it | Compensating control |
|---|---------------|-------------------|---------------------|
| 1 | Vendor compromise of the TEE silicon (AWS Nitro / Intel SGX / AMD SEV-SNP / Azure SGX) | Root-of-trust transitively requires the silicon vendor to be honest; Vault Genome cannot verify silicon below the attestation root | Multi-cloud deployment lets a customer migrate when a vendor's TCB drops below acceptable; the frozen contract makes migration a config change |
| 2 | Side-channel attacks not yet publicly known | New side-channels are discovered annually (Spectre, Foreshadow, Downfall, …) | Monitor Intel/AMD/AWS TCB advisories; no release goes out on a reading of AMD's bulletins older than 14 days (`make bulletins-fresh`), and between releases an operator raises `sev_snp.tcb_floor_by_variant` on each event; an Intel TDX chip is held to the status Intel gives its firmware that day (`acceptable_tcb_statuses`) |
| 3 | TEE attestation root rotation during a long session | Root rotations may cause mid-session attestations to fail | A daemon that is started again attests anew, under the roots its configuration and its release name; what is sealed to a chip is opened by the same measurement on it, whatever the vendor's root |
| 4 | Insider threat at The Capital Index LLC | Founders + future engineers have CI commit access | Doctrinal invariants enforced by tests (VG-013); reproducible builds let buyers verify (VG-011); SLSA L3 provenance for every release; cosign keyless removes the "compromise the signing key" attack class |
| 5 | Supply-chain attack via a Go module update | go.mod allowlist + dep-depth limits; govulncheck + osv-scanner on every PR | Buyer can re-build from source on their own infrastructure and confirm byte equivalence (VG-011) |
| 6 | Quantum cryptanalysis of Ed25519 / ECDSA-P384 / X25519 / AES-256 | NIST PQC standards finalised 2024-2025 (FIPS 203/204/205); NIST IR 8547 deprecates the quantum-vulnerable algorithms after 2030 and disallows them after 2035 | Key encapsulation is post-quantum where the profile says so: the suites of ADR 0029 include ML-KEM-768 and the hybrid MLKEM1024-P384, the only one the `cnsa` profile takes, on record on SEV-SNP (C40). The records' signatures are where `crypto.signature_suite` names ML-DSA-87 (ADR 0031), in the default build, for the certified module has no such service yet; where nothing is named the `general` and `fips` profiles sign with Ed25519 and `cnsa` with ECDSA P-384. The channel is post-quantum in its secrecy everywhere: the key of every TLS connection between the daemons and with a person's console is agreed by ML-KEM-768 beside X25519, in both builds (`TestDaemon_TheReturnPathsKeyIsAgreedByAHybrid`), and what is recorded on the wire today is not opened later by breaking X25519; under `cnsa` it is the same hybrid, not ML-KEM-1024, and the key that is released goes through it under the profile's own suite. What stays quantum-vulnerable: the certificates of the TLS connections (ECDSA P-256 as `acp-keygen` makes them, Ed25519 on a console), the signatures of the chips' makers, and every record signed under a classical suite |

## Maintenance

This threat model is reviewed quarterly by the maintainers, and the
review is a record under `docs/security/` ([October 2026](review-2026-10.md)
is the first). The next scheduled review is **2027-03-26**. A material
change to the threat surface (a new TEE backend, a new listener, a new key
release path, a new cryptographic primitive) triggers a review attached to
the ADR that makes the change, and the ADR is not accepted without it
([December 2026](review-2026-12.md): the custodians, the console, the
fleet). The review of 2026-08-06 was not held; the October record says so.
What this page names — a test, a file, a control, a claim, a decision — is
held to the tree by `test/doctrine/catalogue_test.go`.
