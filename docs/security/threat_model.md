# Threat model

STRIDE over the control plane of Vault Genome and each platform it runs on.
Every threat stands beside what answers it: a control (`VG-NNN`,
[controls](../compliance/controls.md)), a decision, a test, or the platform's
own protection. **S** is spoofing, **T** tampering, **R** repudiation, **I**
information disclosure, **D** denial of service, **E** elevation of privilege.

| | |
|---|---|
| Shipped backends | `gcp-sev-snp`, `gcp-sev-snp-vtpm`, `gcp-tdx`, `aws-sev-snp`, `azure-sev-snp`, `azure-cgpu`; `aws-nitro` as a key-release destination; `simulated` for tests only. Intel SGX and Arm CCA are not supported |

Contents: [Control plane](#control-plane),
[Custodians](#the-custodians-of-a-genomes-key),
[Fleet](#a-fleet-under-one-rule-and-the-stop), [Console](#the-persons-console),
[AWS Nitro](#aws-nitro-enclaves), [AMD SEV-SNP](#amd-sev-snp),
[Intel TDX](#intel-tdx), [Azure](#azure-confidential-vms-and-the-h100),
[Simulated](#simulated), [Residual risks](#cross-platform-residual-risks).

## Control plane

### Trust boundaries

```
 vgconsole, on a person's computer          the operator's own files
          │ B7: TLS 1.3, the person's key             │ B1: signed policy, stop list, orders
 ┌────────▼───────────────────────────────────────────▼────────┐
 │ sagvd: the authority, or one custodian of a set             │
 │ B4: its audit log and key files                             │
 └────────┬───────────────────────────────────────────┬────────┘
          │ B2: attestation both ways                 │ B6: signed shares, words, receipts
 acp-compute, a worker                acp-bootstrap, a standby or a fleet's server
```

B3 is each machine and its own chip, vTPM and GPU; B5, from source to binary, is
[Supply chain](supply_chain.md). The [assurance case](assurance_case.md) says
what crosses each boundary and what guards it. A Verifier outside the daemon may
appraise the evidence of `gcp-sev-snp`, `gcp-tdx` and `simulated`; its signed
answer is held to the policy (VG-028, ADR 0025).

Assets: model weights, session secrets, attestation evidence, sealed material,
audit logs; the shares of a genome's key; the signing keys of the sentinel and
the custodians; the operator's policy, stop list and orders; a person's key and
pass.

The decisions behind them: B1
[0010](../adr/0010-operator-stop-and-recorded-refusals.md),
[0012](../adr/0012-sentinel-and-policy-driven-failover.md),
[0017](../adr/0017-limits-on-the-primarys-word.md); B2
[0008](../adr/0008-equivalence-gate.md),
[0013](../adr/0013-worker-restores-the-genome.md),
[0014](../adr/0014-return-path-on-the-record-and-on-hardware.md),
[0020](../adr/0020-the-integer-door-for-the-lora-worker.md),
[0028](../adr/0028-provisioning-across-two-hosts.md); B3
[0025](../adr/0025-any-hardware-rats-roles-not-cloud-adapters.md),
[0033](../adr/0033-the-attack-record-in-the-policy.md),
[0037](../adr/0037-the-boot-chain-on-sev-snp-without-a-paravisor.md),
[0038](../adr/0038-ec2-sev-snp-under-a-vlek.md); B4
[0016](../adr/0016-escrow-key-sealed-to-the-release-host.md),
[0022](../adr/0022-the-escrow-key-sealed-to-the-vtpm.md),
[0023](../adr/0023-the-daemons-key-files-sealed-to-the-host.md); B6
[0036](../adr/0036-the-nitro-enclave-as-a-key-release-destination.md),
[0041](../adr/0041-a-standby-goes-on-by-itself.md),
[0042](../adr/0042-the-authority-is-a-set-of-custodians.md),
[0043](../adr/0043-the-sentinels-arming-is-on-the-record.md),
[0044](../adr/0044-a-fleet-and-a-rule-the-ring.md),
[0045](../adr/0045-the-stop-halts-the-ring.md); B7
[0039](../adr/0039-the-console-a-persons-hands-verified-on-their-computer.md),
[0046](../adr/0046-a-persons-console-asks-the-fleets-custodians.md).

### The listeners

Every port the product opens. One between machines, or to a person's console,
speaks TLS 1.3 wherever another host can reach it, or its daemon does not start.
The REST API, the model's answers and the health ports speak plain HTTP: off the
loopback their network is the deployer's to protect. Tokens are compared in
constant time. A port without a row here fails
`test/doctrine/listeners_test.go`.

| Listener | Who calls it | What guards it | Opened in |
|---|---|---|---|
| `sagvd`, the Return Path (`vault.listen_address`) | the registry's workers | off the loopback mutual TLS 1.3 (`vault.tls.client_cas`); attestation both ways; every later frame bound to that handshake | `cmd/sagvd/daemon.go` |
| `sagvd`, the REST API (`http_api.listen_address`, `127.0.0.1:9080` by default) | the operator's programs | off the loopback a token of at least 32 characters, which anyone on the path can read: put your own TLS before it ([Disaster recovery](../operator/runbooks/disaster_recovery.md), scenario 9) | `cmd/sagvd/http_api.go` |
| `sagvd`, a console's (`console.listen_address`, none by default) | the people on this server's list; in a move, the server handing it a model | TLS 1.3; a key not on the list gets only the way in for a single-use code | `cmd/sagvd/console_door.go` |
| `sagvd`, a custodian's (`crosscloud.custody.listen_address`) | the sentinel, other custodians, the standby or the fleet's servers | TLS 1.3 off the loopback; each document by its signature and, where it admits a machine, its sender's chip | `cmd/sagvd/custodian_host.go` |
| `sagvd`, a custodian's console (`crosscloud.custody.console.listen_address`) | the people on this custodian's list | as a console's | `cmd/sagvd/console_door.go` |
| `acp-bootstrap` (`http.listen_address`; `http.listen_vsock_port` in a Nitro enclave) | the authority or the custodians, a fleet's other servers | off the loopback TLS 1.3 with a client certificate or a token of at least 32 characters; then as at a custodian's | `cmd/acp-bootstrap/main.go`, `internal/shared/vsock/vsock_linux.go` |
| the model's answers (`python -m vg_genome answer --listen`), if the operator's command starts them | those who ask the model | off the loopback a token; a bounded body; a prompt and a length, never a file or a model's name. TLS, accounts and a rate limit are the deployment's (ADR 0041) | `workers/genome/vg_genome/answer.py` |
| health and metrics (`health.listen_address`, the loopback by default) | the deployer's monitoring | states and counters, no secret, no model material | `internal/observability/health/health.go`, `cmd/acp-bootstrap/main.go` |
| `vgconsole` | the page in the person's browser or window | the loopback only; a token, random for the run unless `--token` gives one; the Host header held to that address | `cmd/vgconsole/main.go` |

### Threats

| Threat | Answer |
|---|---|
| **S** A forged worker certificate | mutual TLS and the registry entry, pinned at provisioning (VG-002, VG-014, ADR 0028); attestation over a fresh challenge (VG-008); the measurement, and the boot where the family has one (VG-026) |
| **S** A spoofed call of the operator's API | the loopback, or the token and the deployer's network (`internal/shared/exposure`); every job it takes is recorded (VG-004) |
| **T** Audit log entries changed | append-only bbolt, hash-chained, every event signed, verified by a tool with nothing of the product in it (VG-004, VG-041) |
| **T** Sealed key material changed | sealed to the host's chip or vTPM, its name in the associated data (VG-003, VG-023); a daemon does not start on a file that does not open |
| **T** A frame of the Return Path changed | mutual TLS 1.3 off the loopback; an HMAC-SHA-256 under a key of the handshake, as secret as the TLS keeps it (`internal/compute/returnpath/transport/session.go`, ADR 0032); a candidate's own signature, checked before it is read |
| **T** A validation result or a gate's verdict changed | the authority makes both and records each, signed, before the signed decision that cites it (VG-019, VG-029); a standby's verdict stands in the receipt its TEE signs |
| **T** An older stop list put back | a host holds it to the newest one its own signed log names, and asks it before each step under way; it overrides any policy (ADR 0010, 0012, VG-036) |
| **R** An operator denies a job | the request, with who it says is asking, is recorded before the job exists; a log that cannot take an event stops the decision (VG-004). The API's callers share one token; named people act through a console (VG-043) |
| **R** A worker denies a candidate, or a peer that it was refused | a candidate is signed under the registry entry's key, in a session whose attestation is recorded (VG-002, VG-010); a refused session or release is recorded with peer, phase and reason (ADR 0010), a call the REST API or a console turned away is not |
| **I** Secrets in the logs | the logger is given identifiers and counts, held by review ([assurance case](assurance_case.md), §4); `TestInvariant_07b_DisclosurePackageImports` keeps `os`, `net` and `log` out of `internal/vault/disclosure` |
| **I** A refusal tells the refused about this host | they hear the reason without paths or this host's own notes (`internal/shared/errors/peer.go`); the log has it whole |
| **I** A genome's plaintext leaves through another sink | `TestInvariant_07_NoRawExport` refuses a write sink outside the allowed paths, in `internal/` and the three daemons' commands (VG-005) |
| **I** The memory of `sagvd` read (cold boot, swap) | the TEE encrypts it; keys are zeroed at the end (`Daemon.Zeroize`); the deploy buttons' services have `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp` |
| **D** `/v1/jobs` flooded | a body of at most 64 KiB; past `queue.max_waiting` (1000 by default) a 429 before the genome is opened or anything recorded (`TestHTTPAPI_PostJobs_PastTheBoundIs429`); finished jobs expire where `queue.path` and `queue.retain_finished_seconds` are set (VG-022); a rate limit is the deployer's |
| **D** A job made to hang | time limits on the session (`internal/compute/returnpath/server/session.go`) and the gate's process (`internal/validation/reconstruction/batched.go`) |
| **D** Large evidence or frames | a frame's length is read first, at most 128 MiB (`transport.MaxFrameSize`); a caller that sends no header is dropped in seconds |
| **E** A bug in what `sagvd` decodes from a worker | Go, no C; a frame's body is decoded into the one type its name says (`internal/compute/returnpath/transport/codec.go`); fuzz targets over it, each chip's evidence and the other parsers written here (VG-010) |
| **E** An operator gains a worker's powers | `sagvd` issues jobs and cannot run a worker's code |

## The custodians of a genome's key

Under a policy that names custodians (B6) no machine holds what opens a sealed
genome ([ADR 0042](../adr/0042-the-authority-is-a-set-of-custodians.md);
[C63](../../VERIFIABLE-CLAIMS.md#c63)). The primary deals each generation's key
in shares, one wrapped to each custodian's own key, and keeps nothing that opens
what it sealed. The standby assembles it from the shares of as many as the
policy asks for: 2 of 3 on record, always more than half. Only there does the
whole key exist after the sentinel erased it, and only while the custodians'
decisions stand. After a gated restore the standby goes on, sealing under a key
of its own that the policy named before the loss (ADR 0041). The operator's
signed policy names each machine, the reserve's too, by its signing key, its kind
of TEE and its measurement; each keeps its keys sealed to a TEE of its own.

| Threat | Answer |
|---|---|
| **S** A false custodian | the policy names its signing key and measurement; its word needs that signature and its chip's report over it (VG-046) |
| **S** A false standby | its evidence over the custodian's own challenge passes the policy's pin (VG-002, VG-025); the share is wrapped to a key that evidence commits to (VG-003) |
| **S** The sentinel's key used away from the primary | where the policy pins the primary's measurement, a record or a heartbeat counts only with a chip's report of it, and a fleet's policy pins the chip as well (VG-025, VG-047, ADR 0017, ADR 0044) |
| **T** A share changed, or a wrong one given | held to commitments the sentinel signed; one that fails is refused and recorded against its signer, and the others are enough (VG-046) |
| **T** An older generation in the newest one's place | a custodian vouches for none older than the sentinel's last word allows, by its own copy or the standby's, whichever is later; a policy limits a state's age |
| **T** What the sentinel watches by changed while it is stopped | its arming is recorded and the policy names it; a start on another is refused (VG-047) |
| **R** A custodian denies a release or a destruction | each is on its own log before it takes effect; the restore's receipt names every release by custodian, decision and token (VG-004, VG-046) |
| **I** One custodian, or its disk, taken | one share says nothing about the key; what opens it is sealed to that chip or vTPM and goes when the generation ages out (VG-023, VG-046). On EC2 and Nitro a sealed key opens on any machine of the image: a policy that names as many of those as its threshold is refused |
| **I** Old shares gathered one custodian at a time | a lost custodian is replaced with new shares that do not combine with the old, which are destroyed (VG-046) |
| **D** A custodian lost | the threshold that is left goes on releasing and, with no person, puts a machine of the reserve in its place (C63) |
| **D** A late copy of the primary's outbox delays word of its loss or compromise | silence is counted by the custodian's own clock; a heartbeat later than the policy allows is logged and moves nothing (ADR 0012). In a fleet the primary halts once too few custodians hear it |
| **D** A custodian keeps refusing or reporting faults | the standby goes on with the others. A fault makes the sentinel seal anew once; that custodian's next waits a minute, doubling up to a day, until it was quiet for two (ADR 0042, decision 4) |
| **D** One signer floods the standby with handshakes | past a signer's own limit its own oldest gives way (ADR 0042, decision 6) |
| **E** One custodian decides alone, or two halves apart | a threshold of one, or of no more than half, is refused (VG-046) |
| **E** A policy replayed for a second move | a serial spends one move, or one a turn under a fleet's rule (VG-036, VG-048) |
| **E** A replacement goes on after the stop | each asks the stop list before every step, and gives nothing out while it stands (ADR 0042, decision 8; VG-036) |

What remains, beside the [known limits](../../KNOWN_ISSUES.md#custodians):

- With 2 of 3, two custodians taken at once are the key. Chips of one family
  share its flaws.
- Root in the primary's guest has the model while it works, but no say in where
  the genome may go.
- While the standby does not answer, keys live longer than the policy's count:
  the custodians destroy none it could still need.

## A fleet under one rule, and the stop

A policy can name up to 255 servers in ranked order and one signed rule for the
moves between them ([ADR 0044](../adr/0044-a-fleet-and-a-rule-the-ring.md);
[C64](../../VERIFIABLE-CLAIMS.md#c64)). When the server at work is lost the
custodians choose the next, turn after turn, with no person: each asks every
server itself, keeps its own board, and decides by its own clock and log.
Servers copy sealed generations from one another. The daemon runs the sentinel,
the training and the answering under guards. The operator's stop halts it all,
the model too ([ADR 0045](../adr/0045-the-stop-halts-the-ring.md)).

| Threat | Answer |
|---|---|
| **S** A false server | the policy names its sentinel key, chip or provider, measurement and firmware; a statement needs that chip's report over the asker's number (VG-048). On EC2 the sentinel's key alone tells servers of one image apart |
| **S** A lost server back at work as the primary | it needs the words of as many custodians as give a key back, for its turn and a heartbeat within the lease, 20 seconds by default; they answer only the primary of their turn (VG-049) |
| **T** A server or a custodian lies about the choice | copies and their age are read from the custodian's own record; the order is the boards' median, which one of three cannot move past what the others saw (VG-048) |
| **T** A copy of a generation changed | a file is kept only when the sentinel's signed record names its digest; copying removes none (VG-048) |
| **T** An older stop list, or none, put in place | as on every host; a custodian that reads no valid list releases nothing and passes no server (VG-049) |
| **T** A server that reported an intrusion is chosen | a report holds it back, also one that cannot be read or checked, until the custodian can tell what it is; the board and the log say so (VG-048) |
| **R** Nobody can say why the model moved | before anything moves the log has every server's score, every filter it failed and every board counted; a server's own statement closes a decision that was left (VG-048) |
| **I** The waiting copies give the model away | they are ciphertext; a server gets shares only once chosen (VG-046) |
| **D** A server fails at the move, or is made to | it says so under its chip, or its silence is timed; the turn is decided anew, without it for a while (VG-048) |
| **D** The server at work cut off from the custodians | it stops the model within the lease, before they take the silence for a loss: two do not work at once. The model comes back where they are heard (VG-049) |
| **D** Whoever holds one custodian stops the fleet | a stop is the operator's signature; a custodian can bring one, not make one (VG-049) |
| **E** Two servers go on in one turn | going on takes a majority's words, and a custodian gives one a turn. With one custodian an attacker's, two work only until they hear each other, and their words name it (VG-048, VG-049) |
| **E** A model outlives the stop | its guard, the daemon's own program, kills each process it holds when the daemon stops it, ends or stands still, until two looks in a row find none; what a killed guard held the daemon ends (VG-049) |

What remains, beside the [known limits](../../KNOWN_ISSUES.md#fleets):

- The stop is as fast as the custodians are heard; a server that hears none
  stops by the lease.
- Root on the server at work can kill the daemon and a guard at one moment. What
  had left the guard's group then ends with the service or its container.

## The person's console

`vgconsole` runs on a person's computer (B7,
[ADR 0039](../adr/0039-the-console-a-persons-hands-verified-on-their-computer.md)).
It shows one server after verifying its chip there
([C60](../../VERIFIABLE-CLAIMS.md#c60)), and a fleet as enough of its custodians
say ([ADR 0046](../adr/0046-a-persons-console-asks-the-fleets-custodians.md);
[C64](../../VERIFIABLE-CLAIMS.md#c64)). The person's key is a file of theirs
(0600); people and roles are listed on the server.

| Threat | Answer |
|---|---|
| **S** Another machine answers in the server's place | the pass pins the server's certificate; the chip's evidence over it and the console's challenge is verified first. Of a fleet no chip is asked: each custodian's certificate, and its answer to the console's number, are held to the policy's keys (VG-043) |
| **S** Somebody opens a pass meant for another | its code works once, for 72 hours by default: the first is let in under their own key, which the record names, and the other finds it used (VG-043). Send a pass as you would a password |
| **S** A web site speaks to the page | the run's token; a request under another host name is refused (`cmd/vgconsole/web.go`) |
| **T** A record shown with a gap | each signature and link is checked; the journal must reach the last record the chip's answer named, and never gets shorter than this computer verified (VG-004, VG-043). It reads the last 2000 records and says how many it did not |
| **T** Another server's stop list | a server with a console takes lists under a name of its own, the key ID with its certificate, from the holder of the stop alone; under another name one is refused, and nothing is released (ADR 0010, VG-036) |
| **T** One custodian lies about the fleet | the turn, the model's server, a move's steps and a silence need as many custodians as give a key back; a score is their median (VG-043). One alone can show a move's reason, and that the model runs again before the others heard it |
| **R** A person denies what they did | it is recorded with their name and key before it takes effect (`CONSOLE_ACTION`); a stop is in force first, and recorded as soon as it can be (VG-043) |
| **I** The listener gives away the model or a key | it gives states, records and evidence. A move, on the operator's signed order, sends the sealed model and last its key, wrapped to one the other server's chip answered for, if the stop list lets it (VG-003, VG-025, VG-043) |
| **D** A listener flooded | a key on no list gets nothing; a question is at most 64 KiB; a custodian counts its view at most once a second (ADR 0046, decision 3) |
| **D** A stop lost: the page closed, the server or its chip silent | the program sends it for two minutes and says on every page what came of it; a stop waits for no proof of the server, a lift does (ADR 0039) |
| **E** A person does more than their role | the server holds the roles and refuses (VG-043) |
| **E** The server lifts the stop or moves the model in a person's name | both need a signature no server can make; an order is for one model, one server and its pin, one move within fifteen minutes, a restart included (VG-043) |

What remains, beside the [known limits](../../KNOWN_ISSUES.md#console): an owner
can take a person's key off the list, but not the key that signs the stop. The
operator puts another in its place on the server, under a key ID of its own.

## AWS Nitro Enclaves

`aws-nitro`: `acp-bootstrap` in a production-mode enclave receives a genome key
from a `sagvd` on another TEE that verified the enclave's attestation document
([ADR 0035](../adr/0035-the-aws-nitro-verifier-from-the-specification.md),
[ADR 0036](../adr/0036-the-nitro-enclave-as-a-key-release-destination.md);
[C50](../../VERIFIABLE-CLAIMS.md#c50), [C51](../../VERIFIABLE-CLAIMS.md#c51),
[C52](../../VERIFIABLE-CLAIMS.md#c52)). `sagvd` and `acp-compute` do not run in
one.

- Trusted: the hypervisor and the NSM, the AWS Nitro Enclaves Root CA G1
  (pinned), AWS KMS's evaluation of the key policy.
- Not trusted: the parent EC2 instance, its forwarder and proxy, its role's
  credentials.
- Not held: the hypervisor's version, which the document does not have; an older
  sealed file of the same secret and image, which the parent can hand the
  enclave.

| Threat | Answer |
|---|---|
| **S** A document from no enclave | a COSE_Sign1 envelope under ES384 with no `crit`, its P-384 signature checked (`verifyCOSESignature`); the certificate chains to the pinned root, which `cabundle[0]` must be, at the verifier's clock and without revocation, as AWS specifies (`verifyNitroCertChain`, `aws_nitro_roots.go`) |
| **S** A debug-mode enclave of the same image | its all-zero PCR0 is refused (`isDebugAttestation`); PCR3 and PCR4 do not stand in for PCR0, since such an enclave keeps its parent's (ADR 0036, decision 5) |
| **S** A captured document replayed | the challenger's nonce (`nonceMatches`), and a timestamp within five minutes of the verifier's clock (`nitro.max_clock_skew_seconds`) |
| **T** Bytes crafted against the parser | a codec for the document's subset (`aws_nitro_cbor.go`, `aws_nitro_cose.go`): at most 64 KiB, nesting 8, 4096 items, a closed set of fields; the rest is refused before a signature is checked |
| **T** The image rebuilt with other code | PCR0 is the measurement the source names (`expected_measurement_hex`); `nitro.pcrs` may pin PCR1, 2, 3, 4 and 8 besides, never instead |
| **T** The parent swaps the genome bundle | it is sealed, its key comes only from the release, and the receipt names its digest, held to the source's own (ADR 0011; ADR 0036, decision 3) |
| **T** The KMS key policy loosened | `kms:RecipientAttestation:ImageSha384` binds Decrypt to the image; the encryption context names image and secret, so a file sealed for one does not open as another (`aws_nitro_sealer.go`). The policy is the account owner's; CloudTrail records every call |
| **R** A release or a restore denied | the document's PCRs, module id and timestamp are recorded before the release takes effect (`AttestationDetail.nitro`); `sagvd crosscloud-confirm` holds the receipt, signed in the enclave with the NSM, to the release |
| **I** The parent reads the traffic or the memory | TLS ends inside, for the API and for KMS (`internal/shared/vsock`, `internal/shared/awskms`); the hypervisor isolates the memory, as AWS designed it |
| **I** The enclave's secrets at rest | it has no disk: the TLS key and the token come in sealed under a KMS data key, and Decrypt answers the enclave's own document in CMS that only its ephemeral key opens (`internal/shared/cms`) |
| **D** The parent, KMS or the NSM unavailable | no key is received. At its start the enclave verifies a document of its own, and stops when the device answers wrongly (ADR 0036, decision 1) |
| **E** The parent's role credentials used against KMS | the enclave signs its requests (`internal/shared/awssigv4`) with credentials the parent holds anyway; Decrypt answers only a document whose image the policy names; sealing (`kms:GenerateDataKey`) is the operator's role's, not the instance's (ADR 0036, decision 4) |
| **E** The hypervisor or the firmware compromised | trusted with the AWS root |

## AMD SEV-SNP

`gcp-sev-snp`, `gcp-sev-snp-vtpm`, `aws-sev-snp`, and under Azure's paravisor
`azure-sev-snp` and `azure-cgpu` ([C7](../../VERIFIABLE-CLAIMS.md#c7),
[C12](../../VERIFIABLE-CLAIMS.md#c12), [C14](../../VERIFIABLE-CLAIMS.md#c14)).
Trusted: AMD, for the chip, its certificates and its firmware at the attack
record's floors ([ADR 0033](../adr/0033-the-attack-record-in-the-policy.md));
the cloud, for the firmware the chip measures and for the vTPM, which is
software outside the TEE.

| Threat, on every cloud | Answer |
|---|---|
| **S, T** A forged or edited report | ECDSA P-384 under the chip's VCEK, on EC2 the provider's VLEK, whose chain is held to AMD's root pinned in the binary (`verifyAMDChain`, ADR 0024); the signature block's reserved bytes are zero |
| **S** A stale report | REPORT_DATA's first half is the SHA-256 of the challenger's nonce (`nonceMatchesReportData`); on Azure the vTPM's quote carries it |
| **T** The VCEK swapped for an attacker's | it is the report's own: its hardware id is the CHIP_ID, its SPLs the REPORTED_TCB; it is valid now, through an intermediate AMD has not revoked (`checkVCEK`) |
| **R** Two VMs of one image claim different chips | CHIP_ID and the boot's REPORT_ID are on the signed log (VG-004), whose closed segments the daemon never deletes (VG-021); keeping the archives is the deployer's |
| **I** The hypervisor reads guest memory | SEV-SNP encrypts it under a key the hypervisor does not have |
| **D** AMD's KDS unavailable | a certificate that verified a report is kept (`vcekCache`), so forged reports fill nothing; a site without a route names a mirror (`tee.peer.amd_kds_url`, `acpctl provision --kds-url`) or fetches ahead (`acpctl tee prefetch`). On EC2 it is not asked: the ASVK and ARK chain is the operator's file |
| **D** A flood of report requests | the producer asks for one at a time |
| **E** The TCB rolled back to vulnerable firmware | the report's four TCBs, mitigation vectors and platform word are held to each of AMD's bulletins ([table](../compliance/sev-snp-tcb-floors.md)); a report that shows no fix is refused with their names, and so is one that does not say its chip. `sev_snp.tcb_floor`, `sev_snp.tcb_floor_by_variant` and `min_reported_tcb` raise the floors |
| **E** A guest with DEBUG, or at another VMPL | refused |

### On Compute Engine

The launch MEASUREMENT covers Google's UEFI, which Google signs for each vCPU
count, and not the operating system, read from the disk later.
`gcp-sev-snp-vtpm` holds that boot too, by the vTPM's quote of GRUB, the kernel,
its command line and initrd
([ADR 0037](../adr/0037-the-boot-chain-on-sev-snp-without-a-paravisor.md);
[C53](../../VERIFIABLE-CLAIMS.md#c53)).

| Threat | Answer |
|---|---|
| **S** Another instance's vTPM quote beside this chip's report | REPORT_DATA's second half is the SHA-256 of the quote's key, whose certificate chains to Google's pinned EK/AK root and names the instance, its project (`gce_project_ids`) and that it is production |
| **T** The image rebuilt with other code | the boot in PCRs 8–9 must be one the policy names (`pcr_digests`, required), and key files are sealed to chip and boot (`tee.sealer` both). Under `gcp-sev-snp` nothing holds the image |
| **T** A forged boot measurement | the vTPM is trusted as Google's firmware is; against others, the quote has the challenger's nonce and Google certified its key |

### On EC2

On `m6a`, `c6a` and `r6a` ([ADR 0038](../adr/0038-ec2-sev-snp-under-a-vlek.md);
[C58](../../VERIFIABLE-CLAIMS.md#c58)) the report is signed by a VLEK, which AMD
issues to the provider for a product line and a TCB and the evidence carries.
CHIP_ID is zero: the report names the provider, not a machine. The measurement
is AWS's UEFI for a vCPU count; no vTPM pins the boot. AWS is trusted with that
UEFI, the VLEK and its fleet.

| Threat | Answer |
|---|---|
| **S** A VLEK of another product, TCB or provider | its product name and SPLs are the report's, and it has no hardware id; it chains through the ASVK (`SEV-VLEK-<product>`), never an ASK (`realVerifyAMDChainVLEK`). Its CSP_ID (`CN=cc-<region>.amazonaws.com`) is always recorded, and held to `tee.peer.csp_ids` where that is set, as `acpctl provision` sets it |
| **S** A VCEK-signed report shown as this family, or the reverse | FLAGS.SIGNING_KEY is 1 here and 0 under `gcp-sev-snp`; a sealed file's header names the family |
| **R** Two guests claim to be one machine | the record says there is no machine identity (`signing_key: vlek`, the VLEK's facts, REPORT_ID); a policy cannot pin one |
| **I** A sealed key file taken to another EC2 host | the derived key is the fleet's: it opens under the same measurement and guest policy ([Known limits](../../KNOWN_ISSUES.md#chips-and-clouds)) |

## Intel TDX

`gcp-tdx`, a Trust Domain on Compute Engine
([ADR 0018](../adr/0018-intel-tdx-on-the-return-path.md);
[C15](../../VERIFIABLE-CLAIMS.md#c15), [C21](../../VERIFIABLE-CLAIMS.md#c21),
[C23](../../VERIFIABLE-CLAIMS.md#c23)). The host's hypervisor is not trusted;
its Quoting Enclave signs the quotes. TDX gives a guest no sealing key.

| Threat | Answer |
|---|---|
| **S** A quote from no Trust Domain | the PCK certificate certifies the quote's ECDSA P-256 key through the QE report, and chains to the pinned Intel SGX Root CA (`gcp_tdx_quote.go`, `TestTDXVerifierRefusesWhatItShould`) |
| **S** A stale or replayed quote | `REPORTDATA = SHA-256(nonce) ‖ 32 zero bytes`, held to this handshake's nonce |
| **T** The image or the boot rebuilt | the pin is `SHA-384(MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2 ‖ RTMR3)`: firmware, configuration, kernel, initrd, command line (`tee.peer.measurement_path`, `expected_measurement_hex`); the producer serves no quote whose registers differ from its first |
| **T** Forged or stale TCB info or QE identity | Intel signs both, and the signatures are verified before use (`gcp_tdx_pcs.go`, `TestTDXPCSDocumentsAreVerifiedBeforeUse`); a PCCS mirror is not trusted |
| **R** A peer denies a handshake or a release | its provider, its measurement and the outcome are recorded before the decision takes effect (VG-004) |
| **I** The host reads the domain's memory | TDX encrypts it under a key of the domain's |
| **I** Keys at rest on the disk | the escrow key and key files are sealed to Google's vTPM under the pinned boot (`vtpm_sealer.go`; ADR 0022, ADR 0023): another boot or machine does not open them |
| **D** Intel's PCS unavailable | documents are cached (`pcs_cache_dir`), and a mirror may serve; a missing one is a refusal |
| **E** The TCB rolled back | the quote's status is evaluated against Intel's documents (`TestTDXTCBEvaluation`) and refused where the policy does not accept it |

## Azure confidential VMs and the H100

`azure-cgpu`, a SEV-SNP guest under Azure's paravisor with an NVIDIA H100, and
`azure-sev-snp`, the same without the GPU
([ADR 0019](../adr/0019-a-confidential-gpu-worker-on-azure.md),
[ADR 0021](../adr/0021-the-verifiers-own-evaluation-of-the-gpu.md),
[ADR 0022](../adr/0022-the-escrow-key-sealed-to-the-vtpm.md);
[C17](../../VERIFIABLE-CLAIMS.md#c17), [C18](../../VERIFIABLE-CLAIMS.md#c18),
[C20](../../VERIFIABLE-CLAIMS.md#c20), [C26](../../VERIFIABLE-CLAIMS.md#c26),
[C54](../../VERIFIABLE-CLAIMS.md#c54)).

- The evidence (`vault-genome/azure-cgpu-evidence/v1`) is the vTPM's HCL report
  with the SEV-SNP report made at boot, a TPM quote, NVIDIA's tokens and, where
  the policy asks, the GPU's SPDM report with its certificates.
- The quote covers PCRs 0–14; 0–9 and 11–14 where `acpctl provision` wrote the
  configuration, since IMA's PCR 10 moves within a boot (ADR 0037).
- Trusted besides AMD: the paravisor and its vTPM, and NVIDIA, a second root of
  trust. The GPU's certificates, OCSP's answers and the manifests (RIM) are held
  to NVIDIA's roots pinned in the binary, NRAS's tokens to the keys NVIDIA
  publishes over TLS.

| Threat | Answer |
|---|---|
| **S** The report from boot replayed later | it vouches for the vTPM's key, named in its REPORT_DATA (`azure_cgpu_hcl.go`); that key signs a quote over the PCRs with `SHA-256(nonce)` in `extraData` (`azure_cgpu_tpm.go`) |
| **S** A forged GPU verdict | NVIDIA's tokens are verified under NRAS's keys and carry the nonce (`nvidia_eat.go`). Under `gpu_policy.evaluation: both` the verifier also evaluates the SPDM report: its P-384 signature, the chain to the pinned NVIDIA Device Identity CA, the firmware id (`nvidia_gpu_report.go`, `TestGPUReport_ChainToThePinnedNVIDIARootAndFirmwareID`) |
| **T** The image or the boot changed | the launch measurement (paravisor, firmware) is pinned, and the PCRs (OS, driver) in every peer and registry entry (`pcr_digests`, required) and in the seal (`tee.vtpm_seal_pcrs`) |
| **T** The GPU's driver or VBIOS swapped | the operator may pin both (`gpu_policy`); the verifier's own evaluation holds every runtime measurement to NVIDIA's manifests, signed under the pinned CoRIM root (`nvidia_rim.go`, `TestRIM_ParsesNVIDIAsManifests`); `both` refuses where the two disagree |
| **T** A revoked GPU certificate | under `both` and `own` NVIDIA's OCSP is asked, with a nonce, about the certificates between the GPU's own, which it does not serve, and the root (`nvidia_ocsp.go`, `gpu_policy.revocation`) |
| **R** A host denies what it attested or what the GPU was | the evaluation of every check is on the record (`GPUEvaluation`, VG-004) |
| **I** The host reads guest or GPU memory | SEV-SNP encrypts the guest, the H100 in confidential mode its own memory and transfers: the vendors' word |
| **I** Keys at rest on the disk | sealed to the vTPM under the pinned boot and a storage key of that vTPM's own, of the endorsement hierarchy (ADR 0022); after another boot, firmware or image the escrow key comes back by the recovery ceremony, every other file from the operator's copy |
| **T** A key that somebody knows, put in the storage key's place in the TPM | it is not used: its attributes and its qualified name must show that this TPM derived it from its endorsement seed and that it cannot leave (`isStorageKey`) |
| **D** NRAS, the RIM service or OCSP unavailable | the verifier keeps NRAS's keys, the manifests and OCSP's answers (`nras_cache_dir`, `gpu_policy.rim_cache_dir`); a missing one is a refusal. The host with the GPU gets a token from NRAS for each handshake, and does not attest without it |
| **E** A compromised paravisor | trusted as the chip's intermediary: no measurement of ours covers it |
| **E** The operator's tools on the host replaced (`tpm2-tools`, the GPU's `gpu_attest_command`) | their integrity is the host's, whose OS is in the pinned PCRs; the daemon verifies the report and the tokens itself |

## Simulated

`simulated` is not a TEE: an Ed25519 signature over measurement and nonce, and
AES-GCM under a key derived from the measurement. It answers none of these
threats and is never for production. A daemon takes it only with
`tee.insecure_simulation: true`, and warns
`SIMULATED TEE: no hardware isolation`.

## Cross-platform residual risks

| # | Risk, and why it is accepted | What compensates |
|---|---|---|
| 1 | The silicon's vendor compromised: nothing below the attestation root can be verified | several clouds; behind the frozen contract another vendor is a change of configuration |
| 2 | Side channels of the chips and the GPU, through a cache guests share or not yet public: new ones appear every year | no release on a reading of AMD's bulletins older than 14 days (`make bulletins-fresh`); in between the operator raises the floors; a TDX chip is held to Intel's status of that day (`acceptable_tcb_statuses`) |
| 3 | A vendor's root rotates during a long session: attestations may fail in the middle | the roots are in the binary (ADR 0024), and the release that pins the new one brings it; NVIDIA's, and Google's for its vTPM, can be named by configuration. What is sealed to a chip still opens under the same measurement |
| 4 | An insider at The Capital Index LLC: maintainers can commit and run CI | invariants as tests (VG-013); builds a buyer repeats (VG-011); SLSA Level 3 provenance; release files signed without a standing key |
| 5 | An attack through a Go module's update: dependencies are needed | an allow-list and a depth limit; `govulncheck` and `osv-scanner` on every pull request; the buyer's own rebuild (VG-011) |
| 6 | Quantum cryptanalysis of Ed25519, ECDSA P-384, X25519, AES-256: NIST IR 8547 deprecates the vulnerable algorithms after 2030 and disallows them after 2035 | below |

Against a quantum computer:

- TLS between the daemons and to a console agrees its key by ML-KEM-768 beside
  X25519, in both builds and every profile
  (`TestDaemon_TheReturnPathsKeyIsAgreedByAHybrid`): breaking X25519 later opens
  no traffic recorded today. Under `cnsa` it is the same hybrid, not
  ML-KEM-1024.
- Key encapsulation is post-quantum where the profile or the operator says so
  (ADR 0029; [C40](../../VERIFIABLE-CLAIMS.md#c40)); `cnsa` takes only
  MLKEM1024-P384.
- Records are signed under ML-DSA-87 where `crypto.signature_suite` names it
  (ADR 0031), in the default build only, for the certified module has no such
  service. Otherwise `general` and `fips` sign with Ed25519, `cnsa` with ECDSA
  P-384.
- Still vulnerable: TLS certificates (ECDSA P-256 from `acp-keygen`, Ed25519 on
  a console), the chip makers' signatures, records under a classical suite.

## Maintenance

The maintainers ([`GOVERNANCE.md`](../../GOVERNANCE.md)) review this page every
quarter, on record
([October 2026](https://github.com/vault-genome/evidence/blob/main/reviews/2026-10.md),
[December 2026](https://github.com/vault-genome/evidence/blob/main/reviews/2026-12.md));
the next review is due on 26 March 2027. A decision that brings a new TEE
backend, listener, key release path or cryptographic primitive is not accepted
without a review of its own. `test/doctrine/catalogue_test.go` holds what this
page names to the tree.
