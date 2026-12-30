# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the major version is `0`, the public surface — CLI flags, bundle format,
audit schema, policy schema — may change between minor versions. Bundle and
schema versions are stated explicitly below so an operator can tell what a
given release can still open.

## [Unreleased]

## [0.17.1] — 2026-12-30

A key file that a vTPM seals stands under a key that the vTPM keeps. On Azure,
seal the key files again. A deployment on Azure leaves a host that the verifier
refuses for another, and in West Europe it goes to the datacenter where most are
taken. The formats of a genome, a policy and the audit log are those of 0.17.0.
What to do on a machine: [Upgrading](docs/operator/08_upgrading.md).

### Added

- `deploy/azure/deploy.sh --zone`, and the parameter `zone` of the template behind
  the button on Azure. Azure's datacenters differ in the firmware of their hosts,
  and the verifier refuses the older ones: without `--zone` a deployment to West
  Europe goes to the datacenter where it takes most of them.
- A deployment on Azure leaves a host that the verifier refuses. `deploy.sh`
  redeploys the VM, which moves it to another host, and the guest provisions anew
  there; after a deployment from the portal a person presses Redeploy. It had to
  be destroyed and made again.
- `scripts/hardware-test/azure-hosts` reads the firmware of the hosts that Azure
  gives, by datacenter.

### Security

- A key file sealed to a vTPM stands under a storage key of the endorsement
  hierarchy, the one that a TPM is known by, and the TPM keeps that key: a file
  does not depend on how the TPM's program derives one
  ([ADR 0022](docs/adr/0022-the-escrow-key-sealed-to-the-vtpm.md)). The form is
  `vault-genome/vtpm-sealed/v3`. A file that an earlier release sealed opens as it
  did. On Azure [seal it again](docs/operator/08_upgrading.md#from-0170-to-0171);
  until then count on the encryption of the VM's disk alone to guard it.

### Fixed

- A release becomes the latest one when its files and images have their
  provenance. It was the latest as soon as it was made, and `deploy.sh` without
  `--tag` stopped in the minutes before the provenance came: at 0.16.0, eight.
- Of two deployments that begin in the same second from one checkout each has a
  record of its own. Both wrote into one directory.
- `scripts/check-records.sh` leaves out what git ignores. In a checkout from
  which `deploy.sh` had been run it read the record of that deployment, and
  failed.
- The last step of a deployment, on each cloud, waits for a session that the
  worker opens after the services were paused to read the audit log. It took one
  from before the pause, and a worker that did not come back would have passed.
- A deployment on Azure or Amazon keeps the record that came from the guest over
  ssh when the list in it names every file. A Mac's `sha256sum` takes a list with
  nothing in it, and such a copy would have been kept.

## [0.17.0] — 2026-12-30

The repository holds the product and its present state alone: the records of its
runs are in [`vault-genome/evidence`](https://github.com/vault-genome/evidence).
A worker whose authority does not answer calls it again, and a job goes only to a
worker that is there. A server whose key files a TPM seals opens them after hard
resets in a row, and one set up by a deployment script keeps the kernel its keys
are sealed to. An H100 under NVIDIA's newer driver is accepted. The formats of a
genome, a policy and the audit log are those of 0.16.0. What to do on a machine:
[Upgrading](docs/operator/08_upgrading.md).

### Added

- The gate makes the console's window for Ubuntu and for Windows, which is C and
  C++, once more with the compiler's checkers of memory in it, and tries that
  application like the others. Where the window reads or writes what is not its
  own, the change does not pass.
- `deploy/gcp/deploy.sh --subnet NAME` puts the machine into a network of the
  person's own; without it the machine stands in the project's network
  "default". The script says which before it asks, since that network's
  firewall rules say who reaches port 22.
- `crosscloud.transport_bearer_token_file` names a file that holds the token for
  the destinations, so that it need not stand in `sagvd.json`. `sagvd seal-keys`
  seals it, and in both daemons `seal-keys` seals the client key for an outside
  Verifier too (`tee.peer.verifier.client_key_path`).

### Changed

- **The records of the runs on hardware have a repository of their own,
  [`vault-genome/evidence`](https://github.com/vault-genome/evidence):** every
  file with its SHA-256, and a command that checks them. The product keeps
  the captures its tests read, in `test/captures`, and holds them to that
  repository. `make differential` reads it from `../evidence`, or from
  `RECORDS=<path>`.
- The deployments on AWS and Azure open port 22 to the machine that deploys
  them, or to the address given with `--ssh-from`, which the script for Azure
  takes now too. Where that machine's address is not to be had they stop, and
  open the port to nobody. The two buttons' templates ask who may reach it and
  have no answer ready. Nothing is made in Azure before the person says yes.
- Under `gpu_policy.evaluation: own` the daemons refuse the settings that only
  NVIDIA's tokens are held to: `nras_jwks_url`, `nras_cache_dir`, and
  `allow_secure_boot_off`, `allow_debug` and `allow_unsigned_rim` of
  `gpu_policy`. No token is read there, and they were taken without a word.
- The kits under `scripts/hardware-test` end with 0 only when the run has shown
  what the kit is for and its machines are gone. 21 more of them judge their own
  record and end with PASS or FAIL. The record says of each thing a kit waited for
  whether it came or the time ran out. What could not be deleted is named, and
  neither a second Ctrl-C nor a closed window ends the clean-up. A machine that is
  left goes by the one command that the kit prints. On Azure the kits open port 22
  to one address, as the deployments do.
- The product has one name, Vault Genome: `acpctl help` says it, and so does the
  certificate authority that `acp-keygen` makes.
- The repository's own checks of words, licence headers and records fail where
  they find nothing to read.
- The documents say what holds now, each thing once: the decisions, the
  operator's, security, compliance and kits' pages are written anew, the limits
  in force stand in `KNOWN_ISSUES.md`, and each claim has a page of its own in
  [`vault-genome/evidence`](https://github.com/vault-genome/evidence), which
  also keeps the two security reviews (`reviews/`) and the trial of 0.10.0
  (`releases/v0.10.0.md`).

### Fixed

- The console's page of single servers puts a limit on each thing it asks the
  program for: 5 seconds, or 95 where the program waits for a server. A question
  that the web engine lost was waited for without end, and the page went on
  showing what it had shown before.
- Deployments begun at once from one computer verify their release side by
  side: each gives cosign and slsa-verifier a home of its own, and a check
  that fails is made three times before the deployment stops.
- `deploy.sh` shows the step its guest is at, whole, while it waits for the
  guest's record. On AWS and Azure the line ended at its first letter r, and at
  Google nothing was shown any more.
- `sagvd seal-keys` and `sagvd escrow-provision` run under a configuration that
  names an escrow key which is not on the host yet, or no longer opens there:
  the key can be brought back to a new host, and after a new kernel, without
  changing `sagvd.json` first.
- `seal-keys` of all three daemons looks at every key file before it seals the
  first, and seals none where one is missing or is not what its setting wants.
  It refuses a file that two settings name: sealed for the one it did not open
  for the other, and the bare key was gone. Where a path is a link, the file it
  leads to is sealed; the link was replaced, and the bare key stayed behind it.
- The machines the deployments make on Azure, and at Google on Intel TDX or with
  `--sealer tpm2`, keep the kernel and the boot loader they were set up with: the
  image's own upgrades pass them over and go on with the rest. The key files are
  sealed to that boot, and after a kernel that came by itself the next reboot
  could not open them.
- A machine that `deploy/azure` makes starts after power cuts in a row. A TPM
  takes each for a wrong guess at a password, and at the third Azure's locked the
  key of the encrypted system disk: the machine started itself anew for 23
  minutes, until the TPM had forgotten one. The guest widens that guard before it
  seals anything: 32 in a row, one forgotten in ten minutes.
- Key files sealed to a TPM open after hard resets in a row. A TPM takes a hard
  reset for a wrong guess at a password, and after a few of them, on Compute
  Engine after the third, it locks for a time every key that it guards against
  guessing. The key above the sealed files was one of those, and no daemon
  started until the time was over. It is no longer: the sealed form is
  `vault-genome/vtpm-sealed/v2`. A file sealed by an earlier release opens as it
  did, and is free of the lock once it is sealed again from its copy; an earlier
  release does not open the new form. A refusal by a locked TPM says that it is
  locked. The kit `gcp-deploy` resets its machine four times in a row now, and
  `azure-deploy` cuts the power of its own.
- A worker goes on when its vault does not answer. A call that nobody answered
  in time, because the machine was off, the name was not resolved or the program
  said nothing, could end `acp-compute` with status 0, as if it had been told to
  stop, and systemd did not start it again. It calls again now, as after any
  other failure.
- `sagvd_queue_depth` says how many jobs wait at the moment it is read. It was
  set when a worker took a job, so with no worker there it stood still, and the
  alert on jobs that wait could stay silent.
- A job is given only to a worker that is there. `sagvd` did not see that a
  worker which waited for a job had hung up: the next job went to that connection
  and failed. The wait for a job and the job have `job_timeout_seconds` each now,
  on both sides; the job had what the wait had left of it. A session that ends
  without a job is no failure of the worker any more: no warning, no job counted,
  and no growing pause before the next call.
- `acpctl audit query --request` prints the whole record of a request. The events
  of disclosure, of validation and of an incident that a refused answer opens name
  only the request's session, and were left out. What the log holds is as before.
- A primary stopped by the operator names in its heartbeat the stop list it is
  stopped by. A lift that came while the heartbeat was being written was named in
  its place: until the next one the operator's screen said that the server was
  withdrawn, and a custodian's log said that the lift halts the primary.
- A custodian whose release got no answer says so. Its log said that no share was
  released, and its report left the key out, while its audit log had the release.
  What it does is as it was: it comes again under the same decision, until the
  standby's receipt names its release.
- An H100 with a newer driver, NVIDIA's 595.112.13, is accepted. That driver packs
  its report in another form, and NVIDIA's service confirms it only to a request
  for the claims of version 4.0. `gpu-token.py`, the command for
  `gpu_attest_command`, makes that request now, for every driver, and needs
  nothing but Python and the driver: put the new file on the machine before its
  driver is updated. Under `gpu_policy.evaluation` `both` and `own` both forms
  are read, and the report is held to the lowest security versions that NVIDIA's
  manifests name. Where NVIDIA does not confirm a GPU the refusal says why.
- After a refused host the deployment on AWS says what works: remove it and
  deploy again. A stop and a start leaves it half made.
- The base kits (`gcp-sev-snp`, `azure-sev-snp`, `azure-sgx`, `aws-nitro`)
  install one release of Ollama, 0.40.4, with that release's own installer. They
  took the installer that ollama.com gives, held it to a hash, and stopped when
  the site changed it.
- `azure-sgx` installs the one key for Intel's packages that it pins. The file at
  Intel's address holds two now, and the kit installed both.
- `aws-nitro/sealer-e2e` and `aws-nitro/crosscloud-e2e` run with Amazon's enclave
  tool from 1.5.3 on, which keeps its log from users other than root. They called
  it once without `sudo`, and ended there.
- `authority-loss` loses its machine in the middle of a job every time: the job's
  worker is held until the machine is gone. The machine could go between two jobs,
  and the run then ended with FAIL.
- `closed-turn` finds the second restore on the destination by the bundle's name.
  It looked for the bundle's path, which the destination has not told since
  0.15.0, and ended with FAIL.
- The dashboard's "Time since last success" is empty until a job has succeeded,
  and the alert beside it is about jobs that wait: it no longer rings on a day
  without jobs.

### Removed

- The unfinished backends `azure-sgx` and `intel-sgx-dcap`. A configuration that
  names one is refused at start like any other unknown family.
- `acpctl recover`. It opened a kind of envelope that no released program writes.
- Code that no program runs: packages and types that only their own tests called,
  and scripts that nothing calls.

## [0.16.0] — 2026-12-29

One signed policy now names a fleet. When the server at work is lost, the
custodians choose the next one and the model goes on there, loss after loss,
with nobody acting; one press stops all of it. An operator does both from an
application for macOS, Windows and Linux. How to move from 0.15.0, machine by
machine: [Upgrading](docs/operator/08_upgrading.md).

### Added

- **A fleet and a rule.** A policy (schema v5) may name servers in several
  clouds and the rule by which the custodians choose among them: how far behind
  a server's copy of the model may be, how much memory, disk and processors the
  server must have. Each custodian chooses by what it verified itself, and the
  choice and its reason are on its signed log.
  [A fleet](docs/operator/11_fleet.md),
  [ADR 0044](docs/adr/0044-a-fleet-and-a-rule-the-ring.md), measured in
  [C64](VERIFIABLE-CLAIMS.md#c64).
- **One stop for a whole fleet.** Under the operator's stop no custodian
  releases a share, no move is decided and the model at work halts, until the
  operator lifts it ([ADR 0045](docs/adr/0045-the-stop-halts-the-ring.md)).
- **The console as an application**: `.dmg` for macOS, `setup.exe` for
  Windows, `.deb` for Debian and Ubuntu, on Intel and Arm. It shows the fleet
  on one screen, each server verified on the person's own computer.
- `acpctl failover issue --after` signs the next policy of a running fleet;
  the model works on while it is brought.
- `accept_without` names, bulletin by bulletin, what a chip is accepted
  without; `tcb_floor_by_variant` sets a floor for the chips of one variant.
- `make fuzz` runs every fuzz target, those of the verifiers seeded with what
  real machines signed.

### Changed

- At most 1,000 jobs wait at an authority (`queue.max_waiting`); one more is
  answered 429 `queue_full`.
- A daemon refuses at start what it used to pass over: a setting given twice,
  text after the end of the file, a firmware floor it cannot hold a chip to, a
  GPU setting that nothing reads. `acpctl provision` refuses a flag about a chip
  that nothing would read.
- Go 1.27.5; `golang.org/x/crypto` 0.62.0, `golang.org/x/sys` 0.51.0,
  `go.etcd.io/bbolt` 1.5.1. The worker's images stand on the current Python
  image.

### Security

- **An operator's stop holds.** It outlives the file it was written to, a
  restart and an older list put back in its place; a list is of one server and
  is taken only under the key its log names; a stop reaches a job, a release
  and a move already under way.
- **A SEV-SNP chip is held to AMD's bulletins one by one**, twenty-four of
  them as read on 2026-12-25, for Milan, Genoa, Bergamo, Siena and Turin. A
  report that does not say which model of chip it is from is refused.
- On Amazon EC2 each side pins the provider whose key signs the other's
  reports.
- A console's pass is used up by the first person who opens it; its page runs
  its own script and no other; its record names the key that acted.
- Go 1.27.5 closes four advisories of its standard library: GO-2026-7038
  (CVE-2026-97050), GO-2026-7049 (CVE-2026-97053), GO-2026-7051
  (CVE-2026-97044) and GO-2026-7052 (CVE-2026-97047).

### Fixed

- Chips of several AMD product lines verify side by side, and a chip whose
  maker is slow to answer holds up no other.
- A file a program writes whole is on the disk before it has its name.
- A log that cannot be read is no longer taken for an empty one.
- `acpctl tee prefetch` fills the cache of an Azure confidential VM and reads
  a chip under the policy its configuration names.
- `vg` on a deployed host reads the audit log as its page says.

## [0.15.0] — 2026-11-29

Custodians hold a genome's key in shares: one alone cannot open the genome, and
the others give the key back when the primary and a custodian are lost together.
A standby goes on by itself after a restore, and a person without a terminal
stops and moves a model from a console. The authority goes to this release
before the primary, whose sentinel is then armed again:
[Upgrading](docs/operator/08_upgrading.md#a-sentinel-from-before-0150).

### Added

- **Custodians.** A failover policy may name custodians, a threshold of more
  than half of them and a reserve (`acpctl failover issue --custodian`,
  `--threshold`, `--reserve`). The sentinel deals them each generation's key in
  shares, and a threshold of them gives it back to the standby. They replace a
  lost custodian from the reserve with nobody acting; the operator removes one
  with `--remove-custodian` of `acpctl stop issue`. Each runs `sagvd failover`
  with `crosscloud.custody`, and the standby has a section `custody`
  ([Failover](docs/operator/07_failover.md),
  [ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md),
  [C63](VERIFIABLE-CLAIMS.md#c63)).
- **A standby that goes on by itself.** `genome.after_restore` of
  `acp-bootstrap` names a command that runs once, after a restore whose gate
  passed. A policy may name the standby's own sentinel, and the authority
  records the chain it continues
  ([ADR 0041](docs/adr/0041-a-standby-goes-on-by-itself.md),
  [C62](VERIFIABLE-CLAIMS.md#c62)).
- **Training goes on from a genome.** A genome carries the state its training
  stood in, twice the size of its adapter, and `vg-genome finetune --continue`
  goes on from there. An earlier release reads past that state, and its genomes
  have none
  ([ADR 0040](docs/adr/0040-a-genome-carries-the-state-training-stood-in.md),
  [C61](VERIFIABLE-CLAIMS.md#c61)).
- **The console**, `vgconsole`, for macOS, Windows and Linux. With it a person
  verifies the server's chip on their own computer, sets the stop and moves a
  model. `console.listen_address` turns it on, and `acpctl console invite` makes
  a person's pass ([The console](docs/operator/10_console.md),
  [ADR 0039](docs/adr/0039-the-console-a-persons-hands-verified-on-their-computer.md),
  [C60](VERIFIABLE-CLAIMS.md#c60)).
- `vg-genome answer` answers prompts from a genome, once or as a listener.
- `acpctl sentinel arm` records what the tripwires are armed with, and
  `acpctl failover issue --sentinel-arming` pins that record
  ([ADR 0043](docs/adr/0043-the-sentinels-arming-is-on-the-record.md)).

### Changed

- The audit log is v11: `CONSOLE_ACTION`, `CHAIN_CONTINUED`, eight kinds of a
  custodian's log and `POLICY_IN_FORCE`. An earlier release does not read it.
- A failover policy is v2 with a standby's sentinel, v3 with custodians and v4
  with a pinned arming, and an earlier release refuses these. Without them it is
  v1, to the byte.
- Under custodians a seal record, a restore receipt (`restore-receipt/v2`) and a
  stop list that removes one are v2, and the key release token is schema 3.
  Under one authority all are as before.
- A sentinel names its arming in `heartbeat/v3` and `compromise/v2`, which an
  earlier authority does not read. In an outbox of an earlier release it does
  not start until `acpctl sentinel rearm` writes an arming record.
- A hang-up in the TLS handshake of the Return Path is on the record as
  `peer_disconnected` or `deadline_exceeded`, not as `tls_handshake_failed`.
- `GET /v1/genome/restores` names bundles and trees without the host's paths.

### Security

- Go 1.27.4 closes GO-2026-6859 (CVE-2026-97054) of its standard library.
- A change made while the sentinel was down fires its tripwire at the next
  start. A path's tripwire covers the whole mode, the owner and, on Linux,
  capabilities and access-control lists.
- A sentinel runs alone in its outbox, and does not start in one that is behind
  its own last word or holds another's.
- A destination answers a handshake once, within five minutes of the time its
  signer gives: the two hosts' clocks have to agree to that. The authority
  follows no redirect of a destination.
- A signed policy or stop list that gives a field twice, or has anything after
  its end, is refused. So is a policy with a lower serial than one the host has
  run under.
- An X-Wing public key with an X25519 point of low order is refused.

### Fixed

- A restore that fails leaves nothing of the genome on the disk, and the
  standby's TEE signs that it failed (`restore_failed`). At its start
  `acp-bootstrap` removes a restored tree that has no signed receipt beside it.
- `sagvd failover` started again goes on from the last heartbeat it counted.
- `TRUST_EVALUATED` holds a peer's TCB exactly, also past 2^63.

## [0.14.0] — 2026-10-29

Vault Genome runs on Amazon EC2's AMD SEV-SNP machines, and one button deploys
it on AWS and on Azure. A running deployment needs no step.

### Added

- **`aws-sev-snp`.** On EC2 a report is signed with a key that AMD issues to the
  provider (a VLEK) and names no chip. `tee.peer.csp_ids` pins the provider, and
  `chip_ids` is refused. The provider `auto` finds the family,
  `acpctl tee fetch-amd-chain --signer vlek` fetches its chain and
  `acpctl provision` sets a host up
  ([runbook](docs/operator/runbooks/real-tee-aws-sev-snp.md),
  [ADR 0038](docs/adr/0038-ec2-sev-snp-under-a-vlek.md),
  [C58](VERIFIABLE-CLAIMS.md#c58)).
- On EC2 key files are sealed to a key that AMD's firmware derives alike for
  every SEV-SNP guest of one launch measurement and guest policy
  ([limits](KNOWN_ISSUES.md#keys)). `tee.sealer` `tpm2` and `both` are refused
  there.
- **One button on [AWS](deploy/aws/README.md) and on
  [Azure](deploy/azure/README.md)** ([C59](VERIFIABLE-CLAIMS.md#c59),
  [C57](VERIFIABLE-CLAIMS.md#c57)). It verifies the signed release on the
  machine before anything of it runs, seals the keys, gates a first genome and
  leaves the deployment at work.
- [A public clock](https://github.com/vault-genome/proof-clock) deploys the
  latest release on Google Cloud twice a day, once on AMD SEV-SNP and once on
  Intel TDX, and publishes each record.
- A SEV-SNP record says which key signed the report and which boot it was
  (`signing_key`, `report_id_hex`), and on EC2 what the VLEK's certificate says
  (`vlek`).

## [0.13.0] — 2026-10-28

One button deploys a signed release on Google Cloud, and a deployment on Azure
comes back after a restart. On Google Cloud, or configured by hand, an upgrade
needs no step.

### Added

- **[One button on Google Cloud](deploy/gcp/README.md).** `deploy.sh`, or Cloud
  Shell, verifies the signed release, creates a confidential VM on AMD SEV-SNP
  ([C55](VERIFIABLE-CLAIMS.md#c55)) or, with `--platform tdx`, on Intel TDX
  ([C56](VERIFIABLE-CLAIMS.md#c56)), provisions it, runs a gate job and verifies
  the audit log. `destroy.sh` removes it.

### Changed

- `acpctl provision` and `pin-worker` refuse an identity taken over other PCRs
  than the configuration names: the programs of a release go together.

### Fixed

- On Azure the pinned boot and the sealed key files hold across a restart.
  `tee.vtpm_quote_pcrs` applies there too, and `acpctl provision` writes it and
  `tee.vtpm_seal_pcrs` without PCR 10, which Ubuntu 24.04 changes while it runs.
  A host that 0.11.0 or 0.12.0 provisioned is
  [provisioned again](docs/operator/08_upgrading.md#an-azure-host-provisioned-by-0110-or-0120)
  ([ADR 0037](docs/adr/0037-the-boot-chain-on-sev-snp-without-a-paravisor.md)).

## [0.12.0] — 2026-10-28

The tools a person runs come for macOS, Windows and Linux on Arm, by download,
by Homebrew and by pip. The daemons and the formats are those of 0.11.0, and a
running deployment needs no step.

### Added

- `acpctl` and `acp-keygen` for `linux-arm64`, `darwin-amd64`, `darwin-arm64`,
  `windows-amd64` and `windows-arm64`, signed and reproducible byte for byte
  like the rest ([Releases](docs/operator/05_release_procedure.md)).
- `brew install vault-genome/tap/vaultgenome` installs both on macOS and Linux.
- `pip install vaultgenome` installs `vaultgenome-audit`, the auditor's own
  verifier of the audit log, with no dependencies. The extra `[genome]` adds
  `vg-genome`, the model side of a genome, on the worker's pinned runtime.
- `checksums-<tag>.txt`, signed, has the SHA-256 of every file: `sha256sum -c`
  checks a whole download.

## [0.11.0] — 2026-10-24

A policy can hold a machine's boot where the chip's measurement does not reach
it: on Google Cloud's SEV-SNP machines, whose launch measurement is Google's
firmware, and on Azure's.

### Added

- **`gcp-sev-snp-vtpm`** attests with the chip and the vTPM together.
  `pcr_digests` pins the boot: the kernel, its command line and the initrd. The
  vTPM's key is held to Google's root, which is in the programs, and to the
  projects in `gce_project_ids`, if any are named
  ([runbook](docs/operator/runbooks/real-tee-gcp-sev-snp-vtpm.md),
  [ADR 0037](docs/adr/0037-the-boot-chain-on-sev-snp-without-a-paravisor.md),
  [C53](VERIFIABLE-CLAIMS.md#c53)).
- `tee.sealer: both`, the default of that family: a key file opens only on this
  chip and under this boot.
- `gce_instance` in `peer_detail` and `destination_detail` names the Compute
  Engine instance.

### Changed

- On Azure a policy names the boot. A daemon does not start with an
  `azure-sev-snp` or `azure-cgpu` peer or registry entry that has no
  `pcr_digests`: take `vtpm.pcr_digest_hex` from each host's `identity` after
  its last restart ([C54](VERIFIABLE-CLAIMS.md#c54)).
- `acpctl provision` pins each side's boot on Azure. `join` refuses a worker
  bundle that 0.10.0 made for an authority there: run
  `acpctl provision authority` again.

## [0.10.0] — 2026-10-23

A genome's key can go into an AWS Nitro enclave, and a SEV-SNP chip below AMD's
firmware floors is refused. An auditor reads the audit log with a verifier that
shares no code with the product. The genome (v4), the audit log (v8) and the
policy keep their formats.

### Added

- **AWS Nitro Enclaves as a destination**, `aws-nitro` in the verifier registry.
  The measurement is the image's PCR0, `nitro.pcrs` pins further PCRs, and an
  enclave in debug mode is refused. `acp-bootstrap` runs inside
  (`http.listen_vsock_port`, `tee.secret_files_vsock_port`, `log.vsock_port`),
  and its key files open through AWS KMS for that image alone (`tee.aws_kms`,
  `acp-bootstrap seal-keys -pcr0`)
  ([Cross-cloud restore](docs/operator/06_cross_cloud_restore.md),
  [ADR 0036](docs/adr/0036-the-nitro-enclave-as-a-key-release-destination.md),
  [C52](VERIFIABLE-CLAIMS.md#c52)).
- `POST /v1/genome/bundles` takes a sealed genome at the destination, up to
  `genome.max_bundle_bytes`, 1 GiB by default.
- `acpctl attest nitro --doc FILE` verifies a Nitro document offline
  ([ADR 0035](docs/adr/0035-the-aws-nitro-verifier-from-the-specification.md),
  [C49](VERIFIABLE-CLAIMS.md#c49)).
- `tee.peer.sev_snp`, also in a registry's entry, sets another floor for the
  firmware (`tcb_floor`, `accept_below_bulletin`) and names the chips a peer may
  be (`chip_ids`). The audit log keeps the chip's report whole
  ([the floors](docs/compliance/sev-snp-tcb-floors.md),
  [ADR 0033](docs/adr/0033-the-attack-record-in-the-policy.md),
  [C46](VERIFIABLE-CLAIMS.md#c46)).
- [A verifier of the audit log](tools/auditor/README.md) in pure Python, for an
  auditor ([C48](VERIFIABLE-CLAIMS.md#c48)).
- [A corpus](test/corpus/sev-snp/README.md) of genuine SEV-SNP reports,
  [a harness](tools/corpus-harness/README.md) that holds any verifier to it, and
  the Go package `pkg/teeconformance`, under Apache-2.0
  ([ADR 0034](docs/adr/0034-the-differential-corpus.md),
  [C47](VERIFIABLE-CLAIMS.md#c47)).
- ProVerif models of the key release, the Return Path and the failover
  ([ADR 0032](docs/adr/0032-the-protocols-in-proverif.md),
  [C45](VERIFIABLE-CLAIMS.md#c45)).

### Changed

- A SEV-SNP chip below AMD's floors, or not in the table, is refused at
  admission and at release until the operator sets its floor.
- A refusal prints its cause once: a log filter that matched it twice matches
  once.

### Security

- A SEV-SNP report with a byte other than zero in the reserved part of its
  signature is refused.

## [0.9.0] — 2026-10-22

Every signed record names the suite it was signed under, and the profile decides
which. A deployment on Ed25519 keeps its keys; one under `cnsa` makes new ones.

### Added

- **The signature suite**: `ed25519`, `ecdsa-p384-sha384` or `ml-dsa-87`. The
  profiles `general` and `fips` sign with Ed25519, `cnsa` with ECDSA P-384, and
  `crypto.signature_suite` chooses within the profile
  ([ADR 0031](docs/adr/0031-the-signature-suite.md),
  [C43](VERIFIABLE-CLAIMS.md#c43)).
- `acp-keygen -signature-suite`, and `--signature-suite` of
  `acpctl sentinel keygen`, `stop keygen` and `failover issue`.
- `keys.<name>.suite` in the configurations and `suite` in the registry of
  workers name a key's suite. `identity` and `acpctl audit verify` print it.
- The confidential-GPU path runs on the certified module too
  ([C44](VERIFIABLE-CLAIMS.md#c44)).

### Changed

- The audit log is v8, with `alg` where an event is not under Ed25519. An
  earlier release does not read it, nor any record signed under another suite:
  upgrade every `acpctl`, destination and standby before an authority signs with
  one.
- `cnsa` accepts no Ed25519 key. Such a deployment gets
  [new keys](docs/operator/08_upgrading.md#a-cnsa-deployment-from-before-090),
  and its daemons go together.
- The `-fips` programs have no `ml-dsa-87`: the certified module carries none.
- A handshake that a hang-up, a deadline or the network ended is on the record
  as `peer_disconnected`, `deadline_exceeded` or `transport_failure`.

## [0.8.0] — 2026-10-21

The programs run on the certified Go Cryptographic Module v1.0.0 (CMVP #5247),
in variants of their own. The authority and its destinations go to this release
together, and what reads genomes goes before what seals them.

### Added

- `-fips` variants of the five programs and of both images
  ([ADR 0030](docs/adr/0030-the-fips-140-3-build.md),
  [C42](VERIFIABLE-CLAIMS.md#c42)).
- `version` and `identity` report the module (`fips140`).

### Changed

- The genome bundle is v4. Bundles of an earlier release still open; an earlier
  release does not open v4. Put `acpctl`, `sagvd`, the sentinel and
  `acp-bootstrap` of 0.8.0 everywhere before anything seals a genome
  ([Upgrading](docs/operator/08_upgrading.md)).
- The KEM suites are v2: `hpke-x25519-v2`, `hpke-p384-v2`, `hpke-mlkem768-v2`,
  `hpke-mlkem1024-p384-v2` and `hpke-xwing-v2`. A side on 0.7.0 knows none of
  them, and nothing is released between the two. Keys, escrow documents and
  sealed key files stay good.
- AES-GCM and HKDF are the module's in every build. Sealed files, tokens and
  escrow documents keep their form.
- Under `fips140=only` the profile `general` is refused at start, and a
  configuration that names no profile runs as `fips`.

## [0.7.0] — 2026-10-21

A deployment chooses its cryptography, and every record says which. The
authority and its destinations go to this release together.

### Added

- **KEM suites and a profile.** A genome's key travels under HPKE (RFC 9180)
  with X25519, P-384, ML-KEM-768, ML-KEM-1024 with P-384, or X-Wing.
  `crypto.profile` is `general`, the default, `fips` or `cnsa`, and
  `crypto.kem_suites` narrows it
  ([ADR 0029](docs/adr/0029-kem-suites-and-the-cryptographic-profile.md),
  [C40](VERIFIABLE-CLAIMS.md#c40)).
- `--suite` of `acpctl escrow keygen` and `recovery-keygen`, and `-suite` of
  `sagvd escrow-provision`.
- The suite is in `identity`, in the escrow documents and on the audit log
  (`crypto_profile`, `delivery_mode`).

### Changed

- The cross-cloud wire is schema 2, and a side that names no suite is refused:
  0.6.1 and 0.7.0 release nothing to each other.
- Escrow documents are v2, and a private key file is PEM. Documents and raw
  32-byte keys of an earlier release still open.

## [0.6.1] — 2026-10-21

A security release, and the first with container images. The formats are those
of 0.6.0.

### Added

- The images `ghcr.io/vault-genome/sagvd` and
  `ghcr.io/vault-genome/acp-compute`, built from the release's signed programs
  and signed by digest. `images-<tag>.txt` names them
  ([how to run them](deploy/compose/README.md)).
- `tee.provider: "auto"` finds an Azure confidential VM too.

### Security

- Go 1.27.3 closes GO-2026-6809 (CVE-2026-111943): a certificate chain through a
  known compromised intermediate is refused, also where NVIDIA's reference
  manifests are verified.
- The client of an outside Verifier speaks TLS 1.3 only. A Verifier that stops
  at 1.2 gives `verifier_unavailable`.

### Fixed

- `vg_tee_attestation_total` and `vg_tee_attestation_duration_seconds` label the
  role `verify` with the peer's family. A dashboard that reads the daemon's own
  family there has to change.

## [0.6.0] — 2026-10-17

The audit log closes into archived segments that verify as one chain, and three
commands set a deployment up across two hosts. A deployment works as before
until it takes the new settings.

### Added

- **The audit log in closed segments**, at a count (`audit.segment_events`) or
  an age (`audit.segment_max_age_seconds`), into `audit.archive_dir`. No daemon
  deletes an archive
  ([ADR 0027](docs/adr/0027-the-audit-log-in-closed-segments.md),
  [C38](VERIFIABLE-CLAIMS.md#c38)).
- `acpctl audit verify --archive-dir` verifies the archives and the live file as
  one chain, and `--from-tip` names the hash the oldest one continues from when
  those before it were moved away. `query`, `status` and `lineage` read the
  archives too, and `query --request` filters by a request.
- Finished jobs leave the job store after `queue.retain_finished_seconds`. The
  audit log keeps the decision.
- **A deployment across two hosts**: `acpctl provision authority`, `join` and
  `pin-worker` ([ADR 0028](docs/adr/0028-provisioning-across-two-hosts.md),
  [C39](VERIFIABLE-CLAIMS.md#c39)).
- The metrics `sagvd_audit_segments_closed_total`, `sagvd_audit_segment_events`
  and `sagvd_jobs_swept_total`.

### Changed

- The audit log is v7, with one kind more, `AUDIT_SEGMENT_CLOSED`. An earlier
  release does not read it.
- `acpctl provision` sets segments of 100,000 events or a day, and keeps
  finished jobs for thirty days.
- `acpctl` opens a log read-only and refuses an `--audit` path that is not
  there.
- The first start indexes the job store once.

## [0.5.0] — 2026-10-16

One command prepares a deployment, one authority serves several workers at once,
and the appraisal of a peer can be left to an outside Verifier. The authority
and its workers go to this release together.

### Added

- **`acpctl provision`** makes the keys, writes the configuration of both
  daemons, pins each side's chip and seals the key files
  ([First deployment](docs/operator/09_first_deployment.md),
  [C37](VERIFIABLE-CLAIMS.md#c37)).
- **`azure-sev-snp`**: an Azure confidential VM without a GPU attests with its
  chip and its vTPM
  ([runbook](docs/operator/runbooks/real-tee-azure-sev-snp.md),
  [C36](VERIFIABLE-CLAIMS.md#c36)).
- **An outside Verifier.** With `tee.peer.verifier.mode: rats` a daemon sends
  its peer's evidence to a RATS Verifier and judges the signed answer. The pin
  of the measurement stays the daemon's own
  ([runbook](docs/operator/runbooks/delegated-verifier.md),
  [C31](VERIFIABLE-CLAIMS.md#c31)).
- **Sessions in parallel**: `runtime.max_sessions`, one by default. A worker
  past the limit waits up to `handshake_timeout_seconds` for a place, then is
  closed as `busy` and dials again ([C32](VERIFIABLE-CLAIMS.md#c32)).
- The metrics `sagvd_sessions_active`, `sagvd_sessions_limit` and
  `sagvd_sessions_refused_total`.

### Changed

- The wire of the Return Path is 1.1, and evidence travels in a RATS record
  (RFC 9999). A peer of wire 1.0 is refused at the first frame.

### Fixed

- With `queue.path` set, the authority's memory does not grow with the jobs it
  has served ([C34](VERIFIABLE-CLAIMS.md#c34)).

## [0.4.3] — 2026-10-16

A deployment works on without a route to the Internet, and a job outlives the
loss of its authority. Every new setting is optional, and files that an earlier
release sealed open as before.

### Added

- **A host with no route.** `acpctl tee prefetch` fills the verifier's caches
  while there is a route, and `acpctl tee cache-status` says what they hold and
  until when ([Air gap](docs/operator/runbooks/air_gap.md),
  [C29](VERIFIABLE-CLAIMS.md#c29)).
- **A release verified offline.** Each file has a Sigstore bundle,
  `<asset>.sigstore.json`. On a machine with no route,
  `cosign verify-blob --new-bundle-format` takes it with
  `--trusted-root trusted_root.json`; `--offline` still reaches for the network.
- **A queue on disk.** With `queue.path` a restarted authority takes up again
  the jobs it had accepted, under the same job and request, at most
  `queue.max_resume_attempts` times each. `sagvd_jobs_resumed_total` and
  `sagvd_jobs_resume_failed_total` count them
  ([ADR 0026](docs/adr/0026-the-job-queue-on-disk.md),
  [C28](VERIFIABLE-CLAIMS.md#c28)).
- `tee.provider: "auto"` takes the chip's family from the kernel, on SEV-SNP and
  on TDX
  ([ADR 0025](docs/adr/0025-any-hardware-rats-roles-not-cloud-adapters.md)).
- `tee.sealer` says what key files are sealed to: `tee` is the chip's own key,
  `tpm2` a TPM 2.0, and `auto`, the default, the chip's key where it has one and
  the TPM elsewhere. Each sealed key file names its sealer.

## [0.4.2] — 2026-10-15

A first deployment needs the release and nothing from the source tree. The
formats are those of 0.4.1.

### Added

- `acp-keygen`, which makes a deployment's key material, is a program of the
  release, in place of `deploy/compose/keygen`
  ([First deployment](docs/operator/09_first_deployment.md)).
- The worker's package, `genome-worker-<tag>.tar.gz`, is a file of the release,
  signed and in the provenance.
- `acpctl tee fetch-amd-chain` fetches the certificate chain of an AMD product
  line and verifies it before it writes it.
- Hash-pinned locks for CUDA 12.6: `requirements-cuda.lock` and
  `requirements-torch-cu126.lock`.

### Security

- AMD's roots, ARK-Milan, ARK-Genoa and ARK-Turin, are pinned in the programs. A
  daemon does not start if the chain at `amd_cert_chain_path` ends in any other.
  The chains that AMD's and Azure's services give end in these
  ([ADR 0024](docs/adr/0024-vendor-trust-anchors-pinned-in-the-binary.md)).

### Fixed

- A cancelled job of the Return Path is reported in the phase the worker was in.

## [0.4.1] — 2026-10-15

A hardening release on the runtime of 0.4.0. An upgrade needs no step, and the
formats are the same.

### Added

- `make build DEBUG=1` keeps the symbols and the DWARF data for a debugger or a
  profiler. Such a build is as reproducible as the stripped one, which stays the
  default.
- Contributions are made under the Developer Certificate of Origin 1.1: each
  commit carries a `Signed-off-by` line ([Contributing](CONTRIBUTING.md)).

### Fixed

- The disclosure of a genome to a worker wipes every plaintext on every exit,
  also where it refuses before anything is sent.
- An equivalence verdict is always finite and can be signed: an answer that is
  infinite or not a number counts as the largest error there is.

## [0.4.0] — 2026-10-14

Go 1.27.2 and a newer Python runtime for the worker. An operator installs the
runtime and measures each genome's fidelity again before relying on EXACT. The
formats are those of 0.3.2.

### Changed

- The worker runs on torch 2.14.1, transformers 5.19.0, tokenizers 0.23.3,
  safetensors 0.8.0 and numpy 2.5.4. They are installed from two locks,
  `requirements-ci.lock` and `requirements-torch-cpu.lock`, every wheel checked
  by its hash ([First deployment](docs/operator/09_first_deployment.md)).
- The integer door reads the rotary base from the model's config and assumes
  none. It refuses a config that names no base, rotary embeddings that are
  scaled, partial or per layer, and any layer type but full attention
  ([ADR 0020](docs/adr/0020-the-integer-door-for-the-lora-worker.md)).
- `golang.org/x/crypto` 0.58.0 and `github.com/beevik/etree` 1.8.1.

### Security

- Go 1.27.2 closes ten advisories of its standard library that this code
  reaches: GO-2026-6603, 6604, 6605, 6607, 6608, 6610, 6611, 6612, 6613 and
  6617.
- OSV lists 28 advisories against the worker's Python packages of 0.3.2 and, as
  of 0.4.0, none against these.

## [0.3.2] — 2026-09-17

A program says which version it is, however it was built. Otherwise it is 0.3.1,
with the same formats.

### Added

- A program built without `make build` takes its version from what Go records in
  it: `go install github.com/vault-genome/vaultgenome-core/cmd/acpctl@v0.3.2`
  gives one that prints `v0.3.2`. One built from a git checkout prints the
  revision, marked `-dirty` where a file was changed.

### Changed

- The `Dockerfile` takes the build arguments `VERSION` and `COMMIT`, and still
  builds without them.

## [0.3.1] — 2026-09-17

The code of 0.3.0, with the files that 0.3.0 does not have: the four programs,
each with its signature, its certificate and its SBOM, and the provenance of all
of them.

### Changed

- The files are signed with cosign 2.6.5. Each has its signature and its
  certificate beside it, as the commands that verify a release expect
  ([Releases](docs/operator/05_release_procedure.md)).

## [0.3.0] — 2026-09-17

The Go module has the path it is published at. The code and the formats are
those of 0.2.1. The release has no files to download: take 0.3.2.

### Changed

- The module is `github.com/vault-genome/vaultgenome-core`, in place of
  `github.com/ai-continuity-platform/core`. `go install` and `go get` take the
  new path, and a program that imports the module changes its import paths.

## [0.2.1] — 2026-09-17

The code of 0.2.0 in static programs that anyone can rebuild. An upgrade from
0.2.0 needs no step.

### Changed

- The programs are built with `CGO_ENABLED=0`. They run on any `linux/amd64`
  host, whatever its C library, and rebuild byte for byte on any host that has
  the pinned Go ([Releases](docs/operator/05_release_procedure.md)).
- `github.com/beevik/etree` 1.8.0, `github.com/stretchr/testify` 1.12.1 and
  `go.etcd.io/bbolt` 1.5.0.

## [0.2.0] — 2026-09-17

The worker restores a fine-tuned model in memory and the authority judges its
answers, both on confidential machines. Key files can lie on disk sealed to
their host.

### Added

- **The gate job.** `POST /v1/jobs` names a sealed genome, a worker restores it
  and answers its reference prompts, and the authority signs EXACT, EQUIVALENT
  or FAIL ([ADR 0013](docs/adr/0013-worker-restores-the-genome.md),
  [C11](VERIFIABLE-CLAIMS.md#c11)). Every decision is on a signed log before it
  takes effect, and `operator_stop` holds for these jobs too
  ([ADR 0014](docs/adr/0014-return-path-on-the-record-and-on-hardware.md),
  [ADR 0015](docs/adr/0015-one-binary-drives-the-nine-stages.md),
  [C13](VERIFIABLE-CLAIMS.md#c13)).
- **AMD SEV-SNP and Intel TDX** under `sagvd` and `acp-compute`: `tee.provider`
  is `gcp-sev-snp` or `gcp-tdx`
  ([ADR 0018](docs/adr/0018-intel-tdx-on-the-return-path.md),
  [C15](VERIFIABLE-CLAIMS.md#c15)).
- **A confidential NVIDIA H100 on Azure**, as `azure-cgpu`, its boot pinned by
  `pcr_digests`
  ([ADR 0019](docs/adr/0019-a-confidential-gpu-worker-on-azure.md),
  [C17](VERIFIABLE-CLAIMS.md#c17)). With `gpu_policy.evaluation` at `own` or
  `both` the verifier checks the GPU's report itself, revocation included
  ([ADR 0021](docs/adr/0021-the-verifiers-own-evaluation-of-the-gpu.md),
  [C20](VERIFIABLE-CLAIMS.md#c20)).
- **The integer door** computes the model in whole numbers: the same bytes on a
  CPU and on a GPU
  ([ADR 0020](docs/adr/0020-the-integer-door-for-the-lora-worker.md),
  [C19](VERIFIABLE-CLAIMS.md#c19)).
- The escrow key is made and kept sealed to the chip or the vTPM
  (`sagvd escrow-provision`), with a recovery key for the operator
  (`acpctl escrow recovery-keygen`)
  ([ADR 0016](docs/adr/0016-escrow-key-sealed-to-the-release-host.md),
  [ADR 0022](docs/adr/0022-the-escrow-key-sealed-to-the-vtpm.md)).
- `seal-keys` of each daemon and `acpctl sentinel seal-key` seal the other key
  files to the host. Bare ones still load
  ([ADR 0023](docs/adr/0023-the-daemons-key-files-sealed-to-the-host.md)).
- The primary's chip signs each record of its sentinel (`--tee`), and a policy
  pins its measurement
  ([ADR 0017](docs/adr/0017-limits-on-the-primarys-word.md)).
- The audit log keeps what a peer's or a destination's evidence said
  (`peer_detail`, `destination_detail`).
- The worker's `finetune` takes `--device` and `--dtype`; `genome.gate.bfloat16`
  sets the tolerance of a genome computed in bfloat16.

### Changed

- A frame of the Return Path holds 128 MiB, up from 16: both ends run 0.2.0
  before a genome over 16 MiB is sent.
- `release_decision` is schema v2. A v1 decision is a valid v2.
- `POST /v1/jobs` takes no payload and returns `request_id` and `state`.
- `acp-compute` does not start without `genome.door.command`.
- A raw key at `key_escrow_path` is taken only under `tee.insecure_simulation`.

### Removed

- The placeholder reconstruction backends and the byte-statistics probes.

## [0.1.0] — 2026-09-14

The first public release. Four programs, `sagvd`, `acpctl`, `acp-bootstrap` and
`acp-compute`, come signed, each with an SBOM and SLSA provenance. The genome
bundle is v3, the audit log v6, the failover policy and the release decision v1.

### Added

- **The genome**: a fine-tuned model sealed under a fresh key that is not in the
  file, with `acpctl genome seal`, `rewind`, `chain` and `verify`
  ([ADR 0011](docs/adr/0011-genome-v3-and-attested-self-restore.md)).
- **Attested self-restore across clouds.** The authority releases a genome's key
  only to a destination whose chip proves a measurement on the operator's list.
  The destination restores the genome and signs a receipt with its TEE
  ([Cross-cloud restore](docs/operator/06_cross_cloud_restore.md)).
- **The sentinel and failover.** `acpctl sentinel watch` checks its tripwires
  before it seals each generation. `sagvd failover` moves the last clean one to
  the standby the operator signed for, once for each policy
  ([Failover](docs/operator/07_failover.md),
  [ADR 0012](docs/adr/0012-sentinel-and-policy-driven-failover.md)).
- **The equivalence gate.** A restored model is EXACT, EQUIVALENT or FAIL
  against its sealed reference answers, and the verdict is signed
  ([ADR 0008](docs/adr/0008-equivalence-gate.md)).
- **The operator's stop** overrides every policy, and each refusal is on the
  audit log ([ADR 0010](docs/adr/0010-operator-stop-and-recorded-refusals.md)).
- AMD SEV-SNP machines on Google Cloud and Azure are verified to AMD's root
  ([C7](VERIFIABLE-CLAIMS.md#c7)).
- Builds are reproducible, and a release is made only from a tag that a pinned
  key signed ([Releases](docs/operator/05_release_procedure.md)).
- `acp-demo` shows in one command, with no cloud and no TEE hardware, how a
  genome is sealed, restored and judged, and how a damaged one is refused.

[Unreleased]: https://github.com/vault-genome/vaultgenome-core/compare/v0.17.1...HEAD
[0.17.1]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.17.1
[0.17.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.17.0
[0.16.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.16.0
[0.15.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.15.0
[0.14.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.14.0
[0.13.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.13.0
[0.12.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.12.0
[0.11.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.11.0
[0.10.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.10.0
[0.9.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.9.0
[0.8.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.8.0
[0.7.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.7.0
[0.6.1]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.6.1
[0.6.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.6.0
[0.5.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.5.0
[0.4.3]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.4.3
[0.4.2]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.4.2
[0.4.1]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.4.1
[0.4.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.4.0
[0.3.2]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.3.2
[0.3.1]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.3.1
[0.3.0]: https://github.com/vault-genome/vaultgenome-core/tree/v0.3.0
[0.2.1]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.2.1
[0.2.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.2.0
[0.1.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.1.0
