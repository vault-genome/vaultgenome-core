# Upgrading

How to take a deployment to the next release and back, and what each release
asks of an operator. What else a release changed is in
[CHANGELOG.md](../../CHANGELOG.md).

## What is supported

While the major version is 0, the latest release is the supported one. Fixes
land on `main` and ship in the next release. No older release gets them.

Every release opens the genomes, audit logs, policies, escrow documents and
sealed key files that earlier ones wrote. An older release reads what a newer
one wrote, except where [the ledger](#the-compatibility-ledger) says otherwise.

## How to upgrade

1. Read the ledger from the row after your release to the row you go to. It says
   which machines go together, and which go first.
2. Verify the release ([09](09_first_deployment.md), §1).
3. Submit no more jobs, and wait until `sagvd_queue_depth` is 0 and the last job
   has its answer. With `queue.path`, a job that was cut off is taken up again
   after the start.
4. End the daemons (SIGTERM), and replace the programs or the images of the
   whole deployment. `sagvd`, `acp-compute`, `acp-bootstrap` and `acpctl` are
   released together and tested together.
5. Change the configurations now, between the end of the old program and the
   start of the new one: a daemon does not start with a setting that its release
   does not know.
6. Start the authority, then the workers.
7. Go through the [preflight](01_preflight.md).
8. Confirm that the record goes on. The audit log verifies across the upgrade
   ([04](04_observability.md), §2), and a genome sealed before it opens after
   it.

To go back, take the same steps with the verified programs of the release
before, and take out of the configurations what that release does not know.

An audit log goes one way. A release reads no event of a newer schema, and its
daemon does not start on a log that has one. The schema changes with 0.6.0,
0.9.0 and 0.15.0. To go back over one of them, give the older daemon a new log
(`audit.log_path`, `crosscloud.audit_log_path`), keep the other for the newer
`acpctl`, and see that the newest stop list is in its place, because a new log
does not know it.

## From 0.17.0 to 0.17.1

The genome bundle, the policy and the audit log keep their formats.

| If the deployment has | Then |
| - | - |
| key files that a TPM seals, on Azure | Seal them again ([ADR 0022](../adr/0022-the-escrow-key-sealed-to-the-vtpm.md)). Until then count on the encryption of the VM's disk alone to guard them. Put the copies from before sealing in their places and run `seal-keys` ([Sealing the key files](01_preflight.md#sealing-the-key-files)). Without copies, as after the button, deploy anew |
| key files that a TPM seals elsewhere: on Google's Intel TDX, or by `tee.sealer` `tpm2` or `both` | They open as they did. 0.17.0 does not open what this release sealed: to go back, put the copies in their places first |
| a standby or a fleet | [One machine after another](#one-machine-after-another) |

## From 0.16.0 to 0.17.0

The genome bundle (v4), the policy (v5) and the audit log (v11) keep their
formats. Going back, take out `crosscloud.transport_bearer_token_file`, which
0.16.0 does not know.

| If the deployment has | Then |
| - | - |
| key files that a TPM seals: on Azure, on Google's Intel TDX, or by `tee.sealer` `tpm2` or `both` | They open as they did, and not while the TPM is locked by hard resets in a row ([Sealing the key files](01_preflight.md#sealing-the-key-files)). To free them from that, put the copies from before sealing in their place and run `seal-keys` again. 0.16.0 does not open what this release sealed: to go back, put the copies in their place first |
| a worker (`acp-compute`) on a host of its own | Upgrade it too, before or after its authority. One of 0.16.0 can end with status 0 when a call to its authority is not answered in time: until then give its unit `Restart=always` |
| a machine on Azure or on Google's Intel TDX that a deployment script set up | Hold its kernel and boot loader, and on Azure widen the TPM's guard, by the commands [there](01_preflight.md#sealing-the-key-files). The scripts do both by themselves from this release on |
| an NVIDIA H100 (`azure-cgpu`) | Before its driver goes to 595.112.13: put this release's [`gpu-token.py`](../../scripts/hardware-test/azure-cgpu/gpu-token.py) in the place of the old one, and let `gpu_attest_command` run it with `/usr/bin/python3`. It serves the older drivers and the daemons of 0.16.0 too. Under `gpu_policy.evaluation` `both` or `own` upgrade first the daemons that verify the GPU: those of 0.16.0 do not read the new driver's report |
| `azure-sgx` or `intel-sgx-dcap` in a configuration | It is refused at start: the two unfinished backends are gone |
| settings for NVIDIA's tokens beside `gpu_policy.evaluation: own` | `nras_jwks_url`, `nras_cache_dir`, `allow_secure_boot_off`, `allow_debug` and `allow_unsigned_rim` are refused at start. Nothing read them there: take them out |
| the dashboards of `deploy/grafana` | Import them again: the alert on time since the last success rang on a day without jobs |
| a standby or a fleet | [One machine after another](#one-machine-after-another) |

## From 0.15.0 to 0.16.0

The genome bundle (v4) and the audit log (v11) keep their formats, and a policy
that names one standby is the same to the byte. Going back, take out
`sev_snp.accept_without`, `sev_snp.tcb_floor_by_variant` and
`queue.max_waiting`, which 0.15.0 does not know.

| If the deployment has | Then |
| - | - |
| AMD's chain for Genoa | One through the intermediate that AMD revoked on 2022-10-31 (serial 0x20001) is refused at start. `acpctl tee fetch-amd-chain` writes the one in its place. `amd_cert_chain_path` may hold the chains of several product lines in one file |
| SEV-SNP hosts on Azure | [Four bulletins to name](#a-deployment-on-azure-four-bulletins-named), or their chips are refused. The hosts of Google Cloud and Amazon EC2 on the project's record show every fix that is asked for |
| hosts on EC2 that `acpctl provision` set up | [The provider to pin](#a-deployment-on-ec2-the-provider-pinned) |
| a `tcb_floor` | It speaks for the components it names, and the bulletins for the others. One below the bulletins' floors needs `accept_below_bulletin: true`. One for the chips of a single variant stands in `tcb_floor_by_variant` |
| settings that nothing reads | [They are refused at start](#settings-that-nobody-held) |
| more than 1000 jobs waiting at once | Set `queue.max_waiting`. Past it a submission is answered 429 (`queue_full`) |
| an operator's stop list | A host goes by the newest list on its signed log. An older one in its place, or none, is refused, and nothing is released: sign the next with a higher serial. A new stop key takes a new key ID on every host ([06](06_cross_cloud_restore.md#rotating-what-you-trust)). A log from before 0.16.0 names only the serial: until a release, a job or an act at a console is recorded under a list again, the host still takes another list of that serial, or a later one that another key signed |
| a console | [Its stop](#a-server-with-a-console-and-its-stop). With the profile `cnsa` a console is refused at start: a person's key is Ed25519, which that profile does not accept |
| a standby | [One machine after another](#one-machine-after-another) |

A [fleet](11_fleet.md) is new and optional, and so are the console's
applications for macOS, Windows, Debian and Ubuntu ([10](10_console.md)). All
machines of a fleet run 0.16.0.

### A deployment on Azure: four bulletins named

A SEV-SNP chip has to show the fixes of AMD's bulletins, those of November 2026
among them, and no Azure host on the project's record shows those of four
([the table](../compliance/sev-snp-tcb-floors.md)). Name the four in every
configuration that verifies a chip on Azure: `tee.peer` of `sagvd` and of
`acp-compute`, and each `azure-sev-snp` and `azure-cgpu` entry of a verifier
registry.

```json
"sev_snp": { "accept_without": ["AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3059", "AMD-SB-3061"] }
```

The present list is in `deploy/azure/accept-without.txt`. The template of 0.16.0
writes it by itself.

### A deployment on EC2: the provider pinned

On EC2 a chip's report is signed with the key that AMD issues to the provider.
Without `csp_ids` a peer is admitted under any provider's key that chains to
AMD's root ([ADR 0038](../adr/0038-ec2-sev-snp-under-a-vlek.md)).
`acpctl provision` pins the provider on both sides from 0.16.0 on. That of
0.14.0 and 0.15.0 wrote the name to `provision.json` only (`vlek_csp_id`), and
into the configuration of a worker that joined from a bundle. Put it into
`tee.peer` of `sagvd.json` and of `acp-compute.json`, each side the other's, and
start the daemons again:

```json
"csp_ids": ["CN=cc-us-east-2.amazonaws.com"]
```

0.14.0 and 0.15.0 hold a peer to it too, so this can be done before the upgrade.

### Settings that nobody held

0.15.0 takes these settings and holds nothing to them. 0.16.0 refuses each at
start and names it:

- `sev_snp`, `min_reported_tcb` or `acceptable_tcb_statuses` of `tee.peer`
  beside `verifier.mode: rats`. The outside Verifier appraises the chip under a
  policy of its own ([delegated Verifier](runbooks/delegated-verifier.md)): put
  the floors there.
- In a verifier registry, a field that the entry's kind of TEE does not read,
  such as `sev_snp` on `gcp-tdx`, and a second entry of one kind, of which
  0.15.0 goes by the later.
- A `tcb_floor` that names no version. In 0.15.0 it takes the bulletins' floors
  away and puts none in their place.
- A name given twice in one object, also where the two differ in case, and
  anything after the last brace. This holds for the configurations of `sagvd`,
  `acp-compute` and `acp-bootstrap`, a verifier registry, the list of
  measurements a key may go to, and the registry of workers. 0.15.0 goes by the
  last of the two.
- In `gpu_policy`, `rim_service_url`, `rim_cache_dir`, `nvidia_device_root_path`
  and `nvidia_rim_root_path` where `evaluation` is `nras` or not set, and
  `ocsp_url` beside `revocation: off`.
- An empty file named by `nvidia_device_root_path` or `nvidia_rim_root_path`.
  0.15.0 goes by NVIDIA's own root then, which is in the program.

`acpctl provision` refuses a flag that would come to nothing: the AMD chain of a
chip that is not AMD's, `--pcs-cache-dir` for one that is not Intel's, a chain
both named and fetched, and `--kds-url` where nothing is fetched. Take it out of
the script.

Two kinds of chip are refused that 0.15.0 admits under any `tcb_floor`: one
whose report is older than version 3 and so does not say which chip it is of,
and one that is not in [the table](../compliance/sev-snp-tcb-floors.md), unless
`tcb_floor` names both its `snp` and its `microcode`.

### A server with a console, and its stop

Going over takes no step where the stop list in force was made at the console. A
stop stays in force, and its holder lifts it or presses it again, also from a
computer that still has the application of 0.15.0. A list that somebody put
there by hand, with nothing pressed at the console since, is refused: nothing is
released until the holder presses "Emergency stop" or "Lift the stop"
([10](10_console.md#when-something-is-wrong)).

Going back takes one step, once the stop was pressed or lifted under 0.16.0.
That list carries the server's own name, which 0.15.0 does not read: it would
release nothing, and its console would take no order. Before `sagvd` of 0.15.0
starts, the holder signs the next list by hand, under the key ID of the
configuration:

```bash
acpctl stop issue --key identity.seed --kid console-operator-stop --serial 9 --out stop_list.json
```

- `--key` is `identity.seed` from the directory of the holder's console.
- `--serial` is above that of the list in force, which is in the file at
  `operator_stop.list_path`.
- `--all` keeps a stop that stands. What the list in force revokes is named
  again.

Put the new list in that place. 0.15.0 goes by it, and its console works. Going
over again later is as the first time.

## One machine after another

A deployment with a standby ([07](07_failover.md)) needs no window, and neither
does a fleet ([11](11_fleet.md)): its custodians, its servers and the primary's
sentinel work beside those of the release before, in any order, over and back.
On one machine at a time:

1. Put the new programs there, end its program (SIGTERM), and start it as it was
   started.
2. Wait for its log: `failover armed` (a custodian), `acp-bootstrap ready` (a
   standby or a server of a fleet) or `sentinel started` (the primary). Then go
   on to the next.

One at a time, because a failover needs a server to go to and the policy's
threshold of custodians at work. On the primary of a fleet the model ends with
the program and starts again with it. Where the program is not back within the
policy's heartbeat timeout, the model goes on on another server, as after a
loss.

An authority and a worker on a host of its own can be upgraded one after the
other too, in either order. Wait for the job under way first: a job whose worker
ends fails, and one whose authority ends is taken up again only with `queue.path`.

A new machine image is not such an upgrade. It is measured: a custodian whose
measurement changes is a lost custodian, and a machine with keys of its own takes
its place ([07](07_failover.md); a fleet:
[11](11_fleet.md#a-new-image-a-new-kernel)).

`make test-upgrade` tests this from the release before. It runs the live tests of
an authority and its workers, of a standby and of a fleet with that release's
programs on some of the machines, and takes a server with a console over, back
and over again. Between 0.15.0 and
0.16.0 one difference is left: under 0.15.0 a machine of the reserve that took a
custodian's place keeps the shares it was dealt of the earlier chains, where
0.16.0 destroys them. A fleet begins with 0.16.0.

## The compatibility ledger

Every row after your release applies to you, in this order. All new settings are
optional: without them a deployment works as before. A daemon of an earlier
release does not start with them. `peer_detail` and `destination_detail` are
what the audit log keeps of a peer's or a destination's evidence.

| Release | Formats | What to do | New settings |
| - | - | - | - |
| 0.1.0 | genome v3, audit log v6, policy v1, `release_decision` v1 | | |
| 0.2.0 | `release_decision` v2; a v1 decision is a valid v2. `TRUST_EVALUATED` has `peer_detail`, and `CROSS_CLOUD_ATTESTATION_VERIFIED` has `destination_detail` | Both ends of a Return Path run 0.2.0 or later before a genome over 16 MiB is sent: the limit of a frame is 128 MiB, and was 16. `acp-compute` needs `genome.door.command`. Key files may be sealed; bare ones still load | `genome` and `audit` of `sagvd`; `tee.provider`, with the hardware families; `tee.sev_guest_device`, `tee.vtpm_seal_pcrs`; `gpu_policy.revocation`, `gpu_policy.ocsp_url`, `gpu_policy.evaluation: "own"` |
| 0.2.1 | | Nothing | |
| 0.3.0, 0.3.1, 0.3.2 | | `go install` takes the path `github.com/vault-genome/vaultgenome-core`. 0.3.0 has no files: take 0.3.2 | |
| 0.4.0 | | The worker's runtime is torch 2.14.1 and transformers 5.19.0, from two hash-pinned locks. Install it, and measure your genomes' fidelity again before you rely on EXACT. The integer door refuses a base model whose config names no rotary base | |
| 0.4.1 | | Nothing | |
| 0.4.2 | | `amd_cert_chain_path` ends in ARK-Milan, ARK-Genoa or ARK-Turin, or the daemons do not start. A chain from AMD's or Azure's service does, and `acpctl tee fetch-amd-chain` writes one. `acp-keygen` takes the place of `deploy/compose/keygen`, and the worker package is a file of the release | |
| 0.4.3 | | On a machine with no route, verify a release by its bundles with `--trusted-root`, not `--offline` ([09](09_first_deployment.md), §1) | `queue.path`, `tee.provider: "auto"`, `tee.sealer` |
| 0.5.0 | Return Path wire 1.1 | The authority and its workers go together: a peer of wire 1.0 is refused at the first frame | `runtime.max_sessions`, `tee.peer.verifier`; the family `azure-sev-snp` |
| 0.6.0 | audit log v7: `AUDIT_SEGMENT_CLOSED` | Nothing. The first start indexes the job store once. `acpctl` refuses an `--audit` path that is not there | `audit.segment_events`, `audit.segment_max_age_seconds`, `audit.archive_dir`, `queue.retain_finished_seconds` |
| 0.6.1 | | An outside Verifier has to speak TLS 1.3; one that stops at 1.2 gives `verifier_unavailable`. The role `verify` of `vg_tee_attestation_*` is labelled with the peer's family: change a dashboard that read the daemon's own there | |
| 0.7.0 | cross-cloud wire schema 2, which names the KEM suites; escrow documents v2. `KEY_RELEASE_AUTHORIZED` has `crypto_profile`, and its `delivery_mode` is the suite | The authority and its destinations go together: with 0.6 on one side nothing is released. Escrow documents and raw 32-byte keys of before still open | `crypto.profile`, `crypto.kem_suites` |
| 0.8.0 | genome v4; KEM suites v2 | The authority and its destinations go together: 0.7.0 shares no suite with 0.8.0. Readers go before writers: put `acpctl`, `sagvd`, the sentinel and `acp-bootstrap` everywhere before anything seals a genome, because an earlier release does not open v4. Nothing has to be sealed again. `-fips` programs and images are new ([ADR 0030](../adr/0030-the-fips-140-3-build.md)) | |
| 0.9.0 | audit log v8; every signed record names its suite (`alg`), absent for `ed25519` | On `ed25519`: nothing. To sign with another suite, upgrade every `acpctl`, destination and standby before the authority. Under `cnsa`: [new keys](#a-cnsa-deployment-from-before-090). A failed handshake is on the record as `peer_disconnected`, `deadline_exceeded` or `transport_failure`, not as the socket's error | `crypto.signature_suite`, `keys.<name>.suite` |
| 0.10.0 | `sev_snp` in `peer_detail` and `destination_detail`, `nitro` in the latter | A SEV-SNP chip below AMD's floors, or not in the table, is refused at admission and at release. The floors in force are those of 0.16.0. A refusal prints its cause once: a log filter that matched it twice matches once | `tee.peer.sev_snp` (`tcb_floor`, `accept_below_bulletin`, `chip_ids`), also in a registry's entry; the destination `aws-nitro`: `nitro.pcrs`, `http.listen_vsock_port`, `tee.aws_kms`, `tee.secret_files_vsock_port`, `log.vsock_port` |
| 0.11.0 | `gce_instance` in `peer_detail` and `destination_detail` | On Azure a peer or a registry's entry without `pcr_digests` does not start. Take `vtpm.pcr_digest_hex` from the peer's `identity` after its last restart, one for each host. `join` refuses a worker bundle that 0.10.0 made for an authority on Azure: run `acpctl provision authority` again | the family `gcp-sev-snp-vtpm` |
| 0.12.0 | | Nothing | |
| 0.13.0 | | On Azure, a host that 0.11.0 or 0.12.0 provisioned does not come back after a restart: its key files do not open, and its peer refuses it. [Set its boot](#an-azure-host-provisioned-by-0110-or-0120). `provision` and `pin-worker` refuse an identity over other PCRs than the configuration names, so the programs of a release go together | `tee.vtpm_quote_pcrs` applies on Azure |
| 0.14.0 | `signing_key` and `report_id_hex` in `sev_snp` of `peer_detail` and `destination_detail`, and `vlek` on EC2 | Nothing | the family `aws-sev-snp`: `tee.peer.csp_ids` |
| 0.15.0 | audit log v11: `CONSOLE_ACTION`, `CHAIN_CONTINUED`, and nine kinds of a custodian's log and of a host's start under a policy; a genome may have a `training` section, which an earlier release reads past; policy v2 to v4; key release token schema 3 and `restore-receipt/v2` where custodians hold shares; `heartbeat/v3`, `compromise/v2` | The authority and the custodians go before the primary: an earlier authority does not read a sentinel that names its arming. Then [arm the sentinel again](#a-sentinel-from-before-0150). A destination that takes custodians' shares needs 0.15.0 | `crosscloud.custody`, `genome.after_restore`, `console` |
| 0.16.0 | policy v5, which names a fleet; audit log v11 with more fields, which 0.15.0 passes over: `stop_serial`, `stop_sha256`, `stop_key_id` and `stop_key_sha256` where a stop list was asked, `by_key_hex` on console actions, and `turn`, the servers' scores and `open_until` on a fleet's moves | [As above](#from-0150-to-0160) | `sev_snp.accept_without`, `sev_snp.tcb_floor_by_variant`, `queue.max_waiting`; the fleet: `genome.ring`, `crosscloud.custody.console` |
| 0.17.0 | key files sealed to a TPM in the form `vault-genome/vtpm-sealed/v2`, which no earlier release opens | [As above](#from-0160-to-0170) | `crosscloud.transport_bearer_token_file` |
| 0.17.1 | key files sealed to a TPM in the form `vault-genome/vtpm-sealed/v3`, which no earlier release opens | [As above](#from-0170-to-0171) | |

### A cnsa deployment from before 0.9.0

`cnsa` signs with ECDSA P-384, accepts ECDSA P-384 and ML-DSA-87, and nothing
under `ed25519`: the authority does not start with an Ed25519 key, and its
registry refuses a worker pinned under one. Move all daemons together.

1. Make the keys with `acp-keygen -signature-suite ecdsa-p384-sha384`.
2. Name the suite of each key in `keys.<name>.suite`. It is `ed25519` when
   absent and is never guessed from the file.
3. Pin the new keys where the old ones were: the registry of workers (`suite`
   beside each key), the operator's stop key, the sentinel's key in a failover
   policy (`sentinel_alg`), and the authority's key at each `acp-bootstrap`
   (`source_authority`).

ML-DSA-87 is not on the `-fips` programs.

### An Azure host provisioned by 0.11.0 or 0.12.0

Provision it again with the new `acpctl`, or do the same by hand:

1. Set `tee.vtpm_quote_pcrs` and `tee.vtpm_seal_pcrs` to
   `sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14`. That is the boot without PCR 10,
   which Azure's Ubuntu 24.04 image changes while it runs.
2. Put the operator's copies of the key files in their places and seal them
   (`seal-keys`): it passes over a file that is sealed already, and one sealed
   under another boot does not open. Without copies provision again. Then pin the
   peer again from its `identity`.
3. Seal and start after `systemd-pcrphase.service`.

A host configured by hand keeps its pins and its seals: the default is PCRs 0 to
14.

### A sentinel from before 0.15.0

Its outbox holds no arming record, and a newer sentinel does not start in it
([ADR 0043](../adr/0043-the-sentinels-arming-is-on-the-record.md)). Stop the
sentinel, install the release, run `acpctl sentinel rearm`, name the digest it
prints in the next policy (`acpctl failover issue --sentinel-arming`), and
start.
