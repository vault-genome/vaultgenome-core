# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the major version is `0`, the public surface — CLI flags, bundle format,
audit schema, policy schema — may change between minor versions. Bundle and
schema versions are stated explicitly below so an operator can tell what a
given release can still open.

## [Unreleased]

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
  locked. The kit `gcp-deploy` resets its machine four times in a row now.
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

The release in which a model moves by itself. The operator signs one
policy that names a fleet of servers, in more than one cloud, and a rule
for choosing among them. When the server the model runs on is lost, the
custodians choose the next one, each by what it verified itself, give the
key back there, and the model goes on; and again, as often as it is lost,
with no person and no new signature (ADR 0044, ADR 0045). On machines in
three clouds it was at work again 45.9 s and 50.3 s after a loss (C64).
One stop halts all of it, wherever it is: no model works, no key is
released, no copy of a key is destroyed, until the operator lifts it, and
then it goes on from where it stood (ADR 0045). The operator's next
policy goes on with the ring while the model works. The console shows the
fleet on one screen and stops it, and comes as an application for macOS,
Windows, Debian and Ubuntu (ADR 0046). Security: an operator's stop
outlives the file it was written to, and holds in the middle of a model's
move (ADR 0010, ADR 0039, amended); a SEV-SNP chip is held to AMD's
bulletins one by one, those of 10 November 2026 among them, one accepted
without a fix is accepted by the bulletin's name, on the record, and what
a file says of how a peer is verified is in force, or the file is refused
(ADR 0033, amended); AMD chips of several lines, each held to its own
chain, certificate, firmware and dates, and the intermediate AMD revoked
in 2022 refused; on Amazon EC2 each side pins the other's provider (ADR
0038); Go 1.27.5, for four advisories of the standard library.

Compatibility. The bundle format (v4) and the audit schema (v11) are
unchanged. The failover policy is v5 at most: v5 names a fleet and a
rule where the one standby stood; a policy that names one standby is
the v1 to v4 it was, to the byte, and an earlier release refuses v5.
What is signed in a turn of a fleet's ring has a schema of its own
(`heartbeat/v4`, `compromise/v3`, `seal-record/v3`, `custody-word/v2`,
`restore-receipt/v3`, key release token schema 4), and what is signed
under a policy with one standby is in the schema it was in: the
machines of such a deployment go over one after another, in any order,
and back the same way (`make test-upgrade`). A server with a console
goes over with its stop as it is; before it goes back, the holder
signs the next stop list by hand, for 0.15.0 reads none under the
server's own name (`08_upgrading.md`). A fleet is new, and every
machine of it runs this release. **A chain through the Genoa
intermediate AMD revoked on 2022-10-31 (serial 0x20001) is refused at
start: `acpctl tee fetch-amd-chain` writes the one in its place. A
deployment on Azure names the four bulletins whose fixes Azure's hosts
do not show yet (`sev_snp.accept_without`), or its chips are refused.
A setting that nobody held is refused at start: one beside an outside
Verifier, one that the peer's kind of TEE does not read, a second
entry of a kind, a floor that names no version, a name given twice in
one object of a file, an empty file in the place of a root of one's
own, a console under the `cnsa` profile.** A deployment that `acpctl
provision` of 0.14.0 or 0.15.0 made on EC2 starts as it is, and takes
the pin of the provider by hand (`tee.peer.csp_ids`). An authority
lets 1000 jobs wait unless `queue.max_waiting` says another number,
and answers a submission past it with 429 (`08_upgrading.md`).

### Security

- Go 1.27.5 and, in the AWS Nitro kit's `vsock-attest` module,
  `golang.org/x/net` 0.64.0. Four advisories of the standard library,
  published 2026-12-08, reach the tree's code: GO-2026-7038
  (CVE-2026-97050, `encoding/json`: errors a decoding does not use can
  take excessive memory; `receipt.Parse` and `kept.Redealing.Own` decode
  with it), GO-2026-7049 (CVE-2026-97053, `net/http`: an HTTP/2
  connection made through an HTTPS proxy is pooled under the target's
  authority), GO-2026-7051 (CVE-2026-97044, `net/http`: converting a
  long, invalid Unicode hostname to ASCII can take excessive CPU) and
  GO-2026-7052 (CVE-2026-97047, `net/http/httputil`: a backend that
  returns very many trailers can make a `ReverseProxy` spend excessive
  CPU). `govulncheck` traces the two of `net/http` through the NVIDIA
  RIM fetcher and the GCE vTPM producer's fetch of an intermediate
  certificate; nothing outside a test forwards through a
  `ReverseProxy`. `x/net` carries the last two as well, and the kit
  requires it through `mdlayher/vsock`.
  `go.mod`, the seven workflows and the three builder images move
  together; the next release's binaries are built with it.
- **A SEV-SNP chip is held to AMD's bulletins one by one, as they stood on
  2026-12-25** (`internal/shared/tee/sev_snp_bulletins.go`; ADR 0033,
  amended; `docs/compliance/sev-snp-tcb-floors.md`). AMD published nine more
  bulletins with a value a report shows on 2026-11-10, and the table of
  0.15.0 was read on 2026-10-22: it admits a chip without their fixes and
  does not say so. The binary now carries what each of twenty-four bulletins
  prints — the versions of the boot loader and the SNP firmware for a
  product line, the microcode of a chip, bits of the mitigation vector and
  of PLATFORM_INFO — and a chip has to show all of it, in its four TCB
  versions and in the mitigation vector at launch as well as in the current
  one; ECC has to be on. A refusal names every bulletin asked for whose fix
  the report does not show. The audit log says of a chip that is admitted or
  given a key which ones its report does not show and which the policy
  accepted it without (`bulletins`), and both daemons say it on the line of an
  opened session. On this repository's record the hosts of Google Cloud since
  2026-10-28 and of Amazon EC2 since 2026-10-29 show every fix the default
  policy asks for. No host of Azure's shows four of them (below, under
  "Changed").
- **AMD's revocation lists read anew on 2026-12-26.** They were issued on 24
  November 2026 and revoke the one intermediate the verifiers refuse already,
  Genoa's of serial 0x20001.
- **A firmware floor of the operator's own is held, or it is refused at
  start** (`internal/shared/tee`, `cmd/sagvd`, `cmd/acp-compute`; ADR 0033,
  amended). In 0.15.0 any `tcb_floor` admitted a report of version 2, which
  does not say which chip it is of, and a chip the table does not list: under
  `{"microcode": 225}` either came in with SNP firmware 0x05. A report that
  names no chip is now refused whatever the policy, a chip that is not listed
  needs a floor for both its SNP firmware and its microcode, and a floor that
  names no version does not start. Nor does a setting that no report would be
  held to, and that 0.15.0 took in silence: `sev_snp`, `min_reported_tcb` or
  `acceptable_tcb_statuses` beside an outside Verifier
  (`verifier.mode: rats`), which appraises the chip under a policy of its own;
  a field of a verifier registry's entry that its kind of TEE does not read; a
  second entry of one kind, of which the later one counted.
- **What a file says of how a peer is verified is in force, or the file is
  refused** (`internal/shared/safejson`, `internal/shared/tee`, the three
  daemons; ADR 0033, amended on 2026-12-26). Go's decoder goes by the last of
  two values under one name, also where the two differ in case, and says
  nothing of the first: in 0.15.0 a `min_reported_tcb` of 9 with one of 1
  further down was a floor of 1. What stood after the end of the document was
  not looked at. A name given twice in one object, at any depth, and anything
  after the end are refused now in the configurations of `sagvd`,
  `acp-compute` and `acp-bootstrap`, the verifier registry, the list of
  measurements a key may go to and the registry of workers.
- **No pass that the console could not hold the server to** (`acpctl console
  invite`, `internal/console`; ADR 0039, amended). The pin in a pass is made
  of the worker's `tee.peer`, and the command passed over what it did not
  know there: a misspelt setting, and a Verifier outside that appraises the
  authority (`verifier.mode: rats`), were left out of the pass without a
  word. It refuses both now, and a setting the authority's kind of TEE does
  not read, and builds the verifier from the pin before it writes anything.
  A console refuses a pin with such a setting as well.
- **Every list of packages in the tree is read for known vulnerabilities, the
  worker's Python runtime too** (`.github/workflows/vault-gate.yml`,
  `workers/genome`, `tools/oracle`; KNOWN_ISSUES 14). The gate read two Go
  modules and no other list, and the lists it did not read had advisories. Of
  the worker's lock two helpers are raised: `filelock` 4.1.1 to 4.7.0 (44
  advisories, of lock files where another user of the machine can write) and
  `setuptools` 84.0.0 to 84.2.1 (one, on Windows). So are the packages of the
  program that reads our reports with Google's library, `golang.org/x/crypto`
  0.17.0 to 0.62.0 and `golang.org/x/sys` 0.15.0 to 0.51.0, and of the step
  that checks Microsoft's token in two Azure kits, `pyjwt` 2.10.1 to 2.15.1
  and `cryptography` 46.0.3 to 51.0.1. One advisory stays, with its reason and
  a last day: GHSA-p9cj-vqc4-6qf6 against `transformers` 5.19.0. It is of a
  server that nothing here starts, and the version is the one every recorded
  measurement of the model stands on. A list that the scanner is not given
  fails `test/doctrine`.
- **How many jobs may wait is bounded** (`cmd/sagvd`, `queue.max_waiting`;
  ADR 0026, amended). Nothing bounded the queue of jobs: whoever held the
  API's token, or any program on the authority's own machine where the API
  asks for none, could fill its memory and its disk. 1000 jobs may wait unless
  the setting says otherwise, and the submission that comes past them is
  answered 429 (`queue_full`), before its genome is opened and before anything
  of it is on the record. A job accepted before a restart is admitted again
  whatever the number.
- **A workflow's token reads, and a job says what it writes**
  (`.github/workflows`, `test/doctrine`). Every job of the merge gate could
  ask for an identity token, and none does; the static analysis could write on
  pull requests, and does not; the benchmarks' right to do so stood over the
  whole file. At the top of a workflow a token only reads now, and each right
  to write stands at the one job that needs it. A test names every such right
  and what it is for, and fails on another.
- **On Amazon EC2 each side pins the provider whose key signs the other's
  reports** (`acpctl provision`, ADR 0038). The launch measurement there is
  AWS's published firmware's, the same for every customer, and a report is
  signed with the key that AMD issues to the provider. `provision` read the
  provider's name and put it on the record; into a configuration it wrote it
  on a worker that joined from a bundle alone, though the register and the
  button's page said that both sides had it, so a daemon without it admitted a
  peer of the pinned measurement under any provider's key that AMD's root
  answers for. It writes `tee.peer.csp_ids` on both sides now, `pin-worker`
  writes it on the authority, an identity that names no provider is refused,
  and the button says by the configurations whether the pin is there. A
  deployment that 0.14.0 or 0.15.0 made takes it by hand
  (`docs/operator/08_upgrading.md`).
- **An operator's stop outlives the file it was written to**
  (`internal/vault/revocation`, `cmd/sagvd`; ADR 0010 and ADR 0039, amended).
  Whoever could write one file on a server, and sign nothing, had a way round
  a stop that a person had pressed: the list from before it, put back in its
  file's place, undid it, while the daemon ran or at its next start. So did
  the operator's key file taken away, and a disk that did not take the new
  list left the stop on the record and out of force. A host has one reader of
  the list now, and its memory is the signed audit log: every record made
  under a list names it by its number, its digest and who signed it, the
  record of one that a person put in force holds it whole, and so does the
  record that opens each new segment of the log. Where the list's file is
  still what it was before the newest, the newest is in force from the record.
  Any other list that is not the newest is refused, a file that was taken away
  as well, and nothing is released. The first record of a segment that v0.15.0
  closed does not say which list was the newest: the closed segments are read
  for it at the start. In v0.15.0 a server with a console was open to all of
  this; a daemon without one could be started again on an older list since
  v0.2.0.
- **A stop list is of one server, and is taken from whoever holds its stop**
  (`internal/vault/revocation`, `internal/console`, `cmd/sagvd`; ADR 0010 and
  ADR 0039, amended). A list named no server, and a person signs for all of
  theirs with one key: one signed for another of their servers lifted the stop
  here where its number was higher, from the file or from the hands of any
  owner. The lists of a server with a console are signed under a name of their
  own now, the configured key ID with the listener's certificate, and its
  console takes them from the holder of the stop and from nobody else. One
  under the plain key ID, as v0.15.0 signed them, stays in force where the
  server's record names it, or names none. After an upgrade a list that was
  put in its place by hand under the plain name, and is newer than the newest
  on the record, is refused, and nothing is released until its holder brings
  it at the console, signs the next one there, or signs it under the server's
  name (`docs/operator/10_console.md`). v0.15.0 reads no list under a server's
  own name: before going back to it the holder signs the next one by hand
  under the plain key ID. A host without a console goes by its key ID as
  before. So it was in v0.15.0.
- **A stop list is taken under the key that its name has on the record**
  (`internal/vault/revocation`, `internal/vault/kms`, `cmd/sagvd`; ADR 0010
  and ADR 0039, amended). A host took its stop lists under whatever key the
  key file had: another key put in its place, with a list signed by it, lifted
  a stop. The audit log ties the key to the name of the lists now. On a server
  with a console the record of the first owner says whose they are, and on
  every host each record that names a list says who signed it, by the name and
  the SHA-256 of the key (`stop_key_id`, `stop_key_sha256`). No other key
  reads a list under that name: a new key takes a new key ID
  (`docs/operator/06_cross_cloud_restore.md`, and for a server with a console
  "Handing the stop on" in `10_console.md`). A server with a console puts a
  key file that is gone back itself, where it knows the key whole; where it
  does not, it gives the stop to nobody else while its people list has an
  owner. A `crosscloud-restore` that is run beside such a server, with its
  configuration, has the lists' name from the console's certificate together
  with its key, and releases nothing where either is gone. A host that was
  upgraded is bound from the first release, job or act on that it records
  under a list. So it was in v0.15.0.
- **A stop reaches what is under way** (`internal/vault/trust`,
  `internal/vault/orchestration`, `internal/vault/kms`,
  `internal/vault/failover`, `cmd/sagvd`; ADR 0010 and ADR 0042, amended). The
  list was asked once, when a gate job was admitted: after a stop one that had
  been admitted got the model's parts and gave its answer. It is asked again
  before the disclosures and before an answer is released, and a job that is
  stopped there ends as one that trust refused. A custodian asked before a
  round of another's replacement: a stop that came during the round did not
  end it, and the custodian went on giving what it had dealt. It asks before
  every step now, once it has waited for whatever it waits for, and gives
  nothing of it while the stop stands. A custodian that destroys a key asks
  with its log open: a stop that came while it waited for that log kept no
  key. No list comes into force between the question and the record of a
  release, so that in a host's log none stands after a stop. A daemon asked
  once for each job since v0.2.0.
- **A stop pressed in the middle of a move keeps the model's key**
  (`cmd/sagvd`, the console's moves; ADR 0039, amended). A move of a model to
  another server asked for the stop once, at its beginning. The model's file
  goes before its key and can take hours, and a stop pressed meanwhile did not
  keep the key. The key leaves now at the moment the new server takes it, and
  only where the list still lets it; its release is on the record before it. A
  stop ends the move under way and what is arriving, and where the key had
  left already the source says so. The list was asked for the stop alone: a
  model went to a machine whose measurement it revokes, and does not any more.
  A server takes no model in while its own stop is on or cannot be read. One
  signed order could move a model a second time once the server was started
  again, and is good for one move now. Where a move was stopped, or broke off,
  before the key left, the next order goes on from there: the server answered
  that the model was there already. So it was in v0.15.0.
- **The page's buttons act on the server that it shows** (`cmd/vgconsole`; ADR
  0039, amended). With two servers in the window, a press on the other one's
  tab changed at once which server the buttons acted on. The page went on
  showing the first one until the other had answered, which takes seconds the
  first time, and a minute where it does not answer; and an answer of the
  first that came late was shown again. An emergency stop pressed then went to
  the other server. While one server was slow to answer, or brought a model
  back, the stop was shut at both. What is shown and what is waited for is
  kept by server now, only a stop on its way shuts the stop's button, and with
  two servers the question before a stop names the one it is about. It had
  said that the model could then be brought back on no server; with two it
  says that the stop is of that one alone. An answer that tells of the time
  before a stop is not shown over the one after it. So it was in v0.15.0.
- **A stop outlives the page it was pressed on** (`cmd/vgconsole`; ADR 0039,
  amended). The page's request carried it: one that was closed, or loaded
  anew, before the server had answered took the stop with it. The application
  carries it out now. Its button is there from the start, for whoever held the
  stop when that was last known: there was none until a check had passed. To a
  server that does not answer it goes out again for two minutes, and it waits
  for no check of the chip, for all that a signed stop can do in anybody's
  hands is to stop. A lift goes to a server that has proved itself, and lifts
  the list that the person saw; a stop pressed over it goes out at once. No
  page waits for a server any more but with a pass, an invitation and an
  access that is closed, for a browser makes six requests at a time, and a
  stop would wait behind them. A check and a test of bringing the model back
  are the application's too, and every page shows how they go. An order that
  was refused, or not answered, is told on every page until the person closes
  the note, also after the application was started again. One whose answer was
  lost is told as one that the server may have taken, and not as refused. A
  stop that the server took was shown as not there where the check after it
  failed. A server of v0.15.0 whose disk is full goes on by the list before
  the stop, and says that the new one was not written: the window tells the
  person that the stop is not in force there, and numbers the next ones above
  all that were refused there. The first list of a server, which stops
  nothing, was signed only while the first owner's pass was being opened:
  where the server could not be checked just then it released nothing. It is
  signed at the first check that passes and shows that the server never had
  one. Where a server has lost its list the window says that there is no
  decision, and signs the next at a person's press alone. So it was in
  v0.15.0.
- **A page of the console runs its own script and no other**
  (`cmd/vgconsole`). The policy sent with a page let any script in it run, and
  names that page's one script by its hash now. A script that came in with a
  text would not run, nor one in an attribute, nor would rules by which a
  browser asks other addresses for pages ahead. No such way in is known: what
  a server says is put there as text. An answer that is no page may do
  nothing. v0.15.0 has the former policy.
- **The window says when records are missing from a server's journal**
  (`cmd/vgconsole`, `internal/audit/chain`; ADR 0039, amended). An older copy
  of the journal put back on the server was read as whole. The window keeps on
  the person's computer how far it has verified the journal, the number of
  records and the last one's hash, and holds it to that when it is started
  again too: one that became shorter, or another, is damaged, and the page
  says what is missing. It goes on saying so, whatever the server shows later,
  until the person opens a new pass for that server; one that was used up
  begins nothing anew. A journal that could not be read just then was called
  intact, and is called unread. After the server had closed a segment while
  nobody looked, the page called a journal with nothing wrong damaged, and
  went on saying so: it begins again at the live segment. The server names the
  number of records and the last one's hash at one moment. So it was in
  v0.15.0.
- **An authority says when the primary's word comes late**
  (`internal/vault/failover`; ADR 0012, amended). The silence of a primary is
  counted from when its heartbeats come, by the authority's own clock, and not
  from when they were written, so that no clock moves a failover. Whoever
  carries the copy of its outbox could let it run late, little by little, and
  have the loss of the primary, or its report of a compromise, seen later by
  as much, with nobody told: with a copy that ran at half the primary's pace,
  a primary lost after one hour was seen lost after two. The authority, and
  each custodian, says now when a heartbeat comes further from the time it
  gives than the policy lets the primary be silent, how far, and when that is
  over. From there a copy that runs late and two clocks that are apart look
  the same: it is said, and moves nothing. In a fleet the model does not work
  on behind such a copy: the primary halts once too few custodians hear it
  within the lease (ADR 0045). Every release with a failover counted so, and
  said nothing.
- **A daemon whose profile does not accept a person's key does not start with
  a console** (`cmd/sagvd`; ADR 0039, amended). A person's console signs with
  Ed25519, which `cnsa` does not accept, and the configuration took both. The
  first owner to join was given the stop, their key became the operator's, and
  from then on the server refused its own stop list and released nothing. The
  two are refused together at the start, on a server and on a custodian. So it
  was in v0.15.0.
- **A pass is used up by whoever opens it** (`cmd/sagvd`; ADR 0039, amended).
  One that somebody opened who was on the console's list already stayed good
  until it ran out, 72 hours unless said otherwise, for whoever else had read
  it. The answer says whether the pass was good until then (`used_up`), and
  the window begins no journal anew for one that was not. So it was in
  v0.15.0.
- **A console's record names the key that acted, and the stop list it acted
  under** (`internal/console`, `cmd/sagvd`; ADR 0039, amended). A
  `CONSOLE_ACTION` said who did it by a name and a role, and two people may be
  let in under one name. It has their key as well (`by_key_hex`), the stop
  pressed at a custodian and a model that another server sent among them, and
  the list that the host went by, by its number and its digest (`stop_serial`,
  `stop_sha256`). Earlier readers pass the new fields over.
- **The threat model, the assurance case, the control catalogue and the map
  for banks say what the code does, and are held to it** (`docs/security`,
  `docs/compliance`, `SECURITY.md`; `catalogue_test.go`, `listeners_test.go`
  and `tls_test.go` in `test/doctrine`). The threat model named protections
  that are not in the tree, among them two settings of the services' sandbox
  and a type that keeps keys out of the logs, and had nothing of the
  custodians, the fleet and the console; the others had fallen behind in the
  same way. What these pages name and what they count is held to the tree now,
  every decision has its place in the catalogue, and every port that a program
  opens has its row in the threat model. The key of every TLS connection
  between the daemons and with a person's console is agreed by ML-KEM-768
  beside X25519, where the map for banks said X25519 alone. What was found
  since October, and the review that the decisions of those weeks had to have,
  is `docs/security/review-2026-12.md`. `SECURITY.md` no longer offers an
  encryption key that had never been made: a report comes by GitHub's private
  form.

### Added

- **A fleet and a rule; the stop halts the ring: two decisions, proposed**
  (ADR 0044, ADR 0045; stage 4 of the plan). A policy of schema v5 names a
  fleet of the operator's servers and a rule for choosing among them; the
  custodians choose, each from what it verified itself, and the genome
  moves turn after turn with no new signature, one server going on a turn.
  The operator's stop reaches the sentinel and the model, and a primary
  that cannot hear the custodians halts itself. The text only: no code
  reads a fleet yet.
- **The ring, modelled before it is built** (ADR 0044, ADR 0045;
  `formal/README.md`, part nine): thirty-one models and 216 verdicts in
  six families — choosing a server and going on in one turn, a share
  released twice, the copies, the ring under the operator's stop, a later
  turn and the operator's next policy, and the lease. The recorded run is
  now of 150 models and 998 verdicts, the 119 before it with the same
  verdicts. With the fleet as the policy pins it the key stays secret, a
  share leaves a custodian only for a server the fleet names, and one
  server goes on a turn; each protection is taken away in a model of its
  own, and in each the tool finds the attack. The models changed ADR 0045:
  its lease counted a custodian's word from when it arrived, and a word
  kept back on the way, or given before the custodians moved, kept at
  work a primary they had moved from. A heartbeat now carries a number, a
  word names the heartbeat it answers, and the lease counts from that
  heartbeat; the bound that remains with one custodian in the attacker's
  hands is stated in decision 6.
- **A policy may name a fleet: schema v5** (ADR 0044, decision 1;
  `internal/vault/failover`). `fleet` stands where `standby` stood: three
  servers or more, in two places or more, each with a label, a place, its
  TEE and measurements, the pin its family gives — the chip where the
  report names one, the provider on EC2, a floor under the firmware — and
  a sentinel key of its own; the server the ring starts on; and the rule:
  how fresh a server's statement and its copy must be, what a server must
  have, what the parts of a score count for, and the lease, shorter than
  the heartbeat timeout by a third of it. A v5 policy names custodians,
  and neither a standby nor a sentinel nor a primary beside the fleet.
  `acpctl failover issue --fleet-server` signs one from the file each
  server's `acpctl sentinel identity` printed, and `failover verify`
  prints where the ring starts and what pins every server. A policy of
  schema v1 to v4 is what it was, to the byte: four policies signed
  before the change verify, and are written again as they were. Nothing
  carries a fleet policy out yet: the failover host, the destination and
  the sentinel under custodians refuse it by name.
- **A record names its turn** (ADR 0044, decision 2;
  `internal/genome/sentinel`). Under a policy that names a fleet a
  sentinel is started as the primary's of one turn of the ring, and says
  that turn in everything it writes: a seal record
  (`vault-genome/seal-record/v3`) and a heartbeat
  (`vault-genome/heartbeat/v4`) beside the policy their custodians are
  under, a compromise report (`vault-genome/compromise/v3`) with that
  policy. A custodian's word names the turn it is given in
  (`vault-genome/custody-word/v2`), and a sentinel takes a word of its
  own turn only. A server may be the primary of more than one turn, under
  one sentinel key: an outbox is of one turn, the sentinel of a later
  turn goes on from the generation restored on its server in an outbox of
  its own, and under the operator's next policy the ring begins again at
  turn 0. A record that names no turn is what it was, to the byte: the
  records, heartbeats, report and words that a sentinel and its
  custodians wrote before the change verify, and are written and signed
  again as they were. No command starts a sentinel in a turn yet.
- **A share is released in a turn, and the receipt names it** (ADR 0044,
  decision 2; `internal/contracts/key_release_token`,
  `internal/vault/kms`, `internal/bootstrap/crosscloud`,
  `internal/genome/receipt`). A custodian under a policy that names a
  fleet releases its share in a turn of the ring: the token is of
  schema 4 and names the policy and the turn under the custodian's
  signature, and the record of the release (`KEY_RELEASE_AUTHORIZED`)
  keeps both. A server of a fleet takes such a share only under the
  policy it stands under, assembles a key from shares of one turn — the
  latest that has as many as give the key back — and takes no share of a
  turn before one it assembled a key in; what it signs for the restore
  (`vault-genome/restore-receipt/v3`) names the turn, and so does the
  custodian's record of the restore. A custodian confirms a restore only
  by a receipt of the turn it released in, whether its share gave the key
  or came late. A token of shares and a receipt under a policy that
  names no fleet are what they were, to the byte: the bytes of a
  schema-3 token under its signature and on the wire are pinned, and
  every receipt recorded on servers reads and writes as it did. No
  destination is told that it is a server of a fleet yet.
- **A custodian reads the ring from its own log, and watches the primary
  of its turn** (ADR 0044, decision 2; `internal/vault/failover`,
  `ring.go`). Under a policy that names a fleet a decision
  (`FAILOVER_DECIDED`) names its turn and the fleet server its move goes
  to, a decision closed (`FAILOVER_NOT_COMPLETED`) its turn, and a
  continuation (`CHAIN_CONTINUED`) the turn it completes and the server
  the genome went to. `ReadProgress` reads the ring from them: the
  continuations in their order are the moves of turn 0, 1, 2 and so on,
  the turn the custodian is in is the one after the last, and its primary
  the server the last move went to — which may be one the ring was on
  before. What is left is that turn: one decision open at the most, and
  whether its restore is confirmed. A restore confirmed is not a move
  done: a decision whose life ran out before the server went on is closed,
  and the turn is still to be moved. A log that does not hold together is
  refused, record by record. `NewRingWatcher` watches the primary of a
  turn and counts what its sentinel says in that turn alone: a heartbeat
  or a compromise report of a turn before, under the same key and with a
  higher number, moves nothing, and a heartbeat kept from a turn before
  is not taken up. In turn 0 it counts the sentinel's last turn under the
  policy before as well (`Watcher.CountsBefore`). The records of a policy
  that names one standby name no turn, and are written as they were. No
  executor carries a fleet policy out yet.
- **A custodian keeps its shares by the turn** (ADR 0044, decision 2;
  `internal/vault/failover`, `keeper.go`). Under a policy that names a
  fleet a keeper tends the chain of one turn of the ring
  (`KeeperConfig.Turn`, `Server`): what that turn's primary's sentinel
  says and seals in the turn, and nothing its key signed in another turn,
  under another policy of the serial, or under none. Its word names the
  turn and offers a key the keeper made itself, so that no key is offered
  in two turns; the record of a share it takes (`KEY_SHARE_HELD`) and of a
  fault it finds (`CUSTODY_FAULT`) names the turn, and the word beside a
  share is held to the turn of the share's record. A keeper is of a turn
  by its custodian's own log: it tends the chain of the turn the ring is
  in; closed, the chain of a turn whose move is done, up to the generation
  that move restored; and the chain of the turn after, on the server the
  custodian's open decision moves to, once the restore there is
  confirmed — with a word that names the generation restored, given for as
  long as the decision stands open. A keeper whose turn is over gives no
  word. `Policy.RingSentinelCustody` gives a fleet server's sentinel the
  custody of its turn: in every turn it seals its first generation only
  once it holds the words of as many custodians as give a key back, so
  that no share of a turn goes to an escrow key of the policy its
  custodian may hold no more. Under a fleet a keeper destroys no key on the
  policy's count and takes no part in a re-dealing of its set, and is
  given nothing for them. The records of a policy that names one standby
  name no turn, and are written as they were.
- **A custodian carries out the move of a turn** (ADR 0044, decision 2;
  `internal/vault/failover`). Under a policy that names a fleet an
  executor is of the turn its custodian's log has the ring in, on that
  turn's primary: its copy of each fleet server's outbox in a turn comes
  by `Config.Fleet`, and the server a move goes to is chosen when a
  trigger is decided on (`Config.Chooser`). The decision names the turn
  and the server, and the share is released in the turn, under that
  decision and to that server alone: `NewRingGate` narrows a release to
  the decision open on the custodian's log in the turn the ring is in, so
  nothing is released to another server of the fleet, under a decision
  that was closed, or once the move of the turn is done. A restore
  confirmed is waited on for as long as the decision lives
  (`Executor.Continue`): the move is done by the first record of the turn
  after in that server's outbox — under the server's sentinel and chip,
  naming this policy and that turn, its parent the generation released,
  and beside its shares the words of as many custodians as give a key
  back, each of that turn and naming the generation restored. A server
  that restored and did not go on has not taken the turn: the decision is
  closed (`ErrDidNotGoOn`), and the custodian decides again on the alarm
  that stands. A custodian that released nothing, or whose decision moved
  elsewhere, follows by the same record on whichever server of the fleet
  it stands, and a custodian's log holds the move of a turn once. With
  the keeper of a turn, three moves in a row — from one server to a
  second, to a third and back to the first — are carried out in the
  package's tests with no new signature. No command carries a fleet
  policy out yet.
- **A custodian's copy of its chains is kept by the turn** (ADR 0044,
  decision 2; `internal/vault/failover`, `chaincopy.go`). A fleet
  server's sentinel seals a chain in each turn it is the primary of,
  under one key, and two of them may hold records of the same generation
  numbers. The custodian's own copy keeps the chain of a turn in a place
  of its own, named by the sentinel, the policy's serial and the turn,
  with the records the sentinel sealed in that turn and no other, and
  with the policy whose ring the turn is of; under the operator's next
  policy the chain is tended on from there, closed, as a chain before the
  policy in force is. A chain of a sentinel under a policy that names one
  standby is kept where it was.
- **A verifier pinned to one machine** (`internal/shared/tee`,
  `pinned.go`). `VerifierSpec.PinnedTo` holds a verifier to a list of
  measurements and to one machine (`MachinePin`): the chip whose
  identifier the report carries, on Compute Engine with and without the
  vTPM and on Azure; on EC2, where the report names no chip, the
  providers whose key may sign it; and a floor under that machine's
  firmware. The floor stands beside the floors of the security bulletins
  (`SEVSNPPolicy.AlsoAbove`) and never in their place: a report is held
  to both. The pin narrows what the anchors accept and widens nothing — a
  chip or a provider the anchors do not accept is refused when the
  verifier is built. Proven on the bytes each family's own tests stand
  on — the boot captured on Compute Engine, the first capture on EC2, the
  chip-and-vTPM fixture for Azure: the machine of the report verifies
  under its own pin, and not under the pin of another chip or of another
  provider; and the machine captured on Compute Engine not under a floor
  above its own firmware.
- **A fleet server is verified as the policy pins it** (ADR 0044,
  decision 1; `internal/vault/failover`, `internal/vault/kms`). An image
  is not a machine: another machine that runs a fleet server's image
  attests the same measurement. `Policy.FleetVerifiers` builds, from a
  server's entry and the anchors of whoever verifies, what verifies the
  reports of the server's own TEE and of its sentinel — each at the
  measurements the entry names for it, both on the one machine the entry
  pins: its chip, or its provider, and its firmware floor. A custodian's
  keeper, watcher and executor take anchors (`KeeperConfig.Anchors`,
  `Config.Anchors`, `NewRingWatcher`) and no verifier ready made. A share
  is released under the verifier of the server its decision names, and
  the receipt of the restore is held to the same verifier
  (`kms.CoordinationRequest.Verifier`, `kms.ConfirmRequest.Verifier`,
  which stand in the place of the registry's verifier for the family); an
  executor that holds no verifier of the server its move goes to releases
  nothing and takes no receipt. In the package's tests a fleet runs one
  image on every server, and the chip of another server answers at the
  endpoint of the one a move goes to: no custodian releases a share to
  it, and with the server's own chip there the move is carried out. A
  fleet server of a family this build pins no verifier for (`azure-cgpu`)
  is refused when the policy is read.
- **What a machine has, read from its system** (ADR 0044, decision 3;
  `internal/shared/machine`). A fleet server says in its statement what
  its machine has, and a custodian chooses a server by it. `machine.Read`
  reads it on Linux from the system's own account: the processors online
  and the model they name (`/proc/cpuinfo`), the memory in all and what a
  program started now could have without swapping (`MemTotal`,
  `MemAvailable`), the room on the file system a directory stands on
  (`statfs`), and the accelerators — the PCI functions whose class is a
  3D controller or a processing accelerator, each with its address,
  class, vendor and device. A VGA compatible controller is a display, and
  is not counted. Nothing is guessed: a list is read whole or the read
  fails, what is read is held to bounds a receiver applies again
  (`Resources.Validate`), and on a system that is not read `Read` returns
  `ErrNotRead`, so that a statement says nothing of the machine in the
  place of a number nobody read.
- **A fleet server's statement of itself: the documents** (ADR 0044,
  decision 3; `internal/genome/sentinel`, `statement.go`).
  `StatementQuery` is a question to one server of a fleet, signed under
  the key the policy names for who asks — a custodian's signing key, or
  the sentinel key of another server of the fleet — with a number of the
  asker's own. `Statement` is the answer: the policy and the server, the
  asker and the number, the latest turn a genome key was assembled on the
  server in, the serial of the stop list its sentinel holds, the newest
  generation it holds whole with the time it was sealed, and what its
  machine has; under the report of the server's TEE, and over the report
  the signature of the server's sentinel key. What a server does not know
  is absent from its statement. `ParseStatement` takes a statement only
  of the server that was asked, to this asker and this number, under that
  server's sentinel key and its chip: the key without the chip, or the
  chip without the key, makes none. No program asks or answers yet.
- **A fleet server answers with its statement, and those the policy names
  ask** (ADR 0044, decision 3; `internal/bootstrap/crosscloud`,
  `internal/vault/failover`, `internal/vault/kms`). A server of a fleet
  answers `POST /v1/crosscloud/statement` (`Custody.Statement`,
  `Receiver.HandleStatementQuery`): to a custodian of the set in force or
  to another server of the fleet, each no more often than once a second;
  with the latest turn a genome key was assembled on it in, the generation
  it holds whole and when it was sealed (`Restorer.HeldWhole`), and what
  its machine has where the system says it; under the report of its TEE
  and its sentinel's key. A question changes nothing on the server.
  `failover.StatementAsk` asks for one the policy names, over
  `kms.HTTPTransport.FetchStatement`, and takes a statement only when it
  is the server's own to this question: of the server as the policy pins
  it (`Policy.FleetVerifiers`), under the sentinel key the policy names
  for it, with the asker's number. It returns the statement with when the
  question was asked and how long the answer took, by the asker's clock.
  In the package's tests a custodian and another server of the fleet are
  answered; a key the policy does not name, another machine of the
  server's image at its endpoint with the server's sentinel key in its
  hands, an earlier statement given to a later question, and another
  server's statement are not taken. No command asks or answers yet: the
  daemons still refuse a fleet policy by name.
- **A fleet server's line on a custodian's board** (ADR 0044, decision 4;
  `internal/vault/failover`, `board.go`). `Policy.BoardLine` counts, for
  one server, the filters and the score from the last statement of the
  server the custodian verified and from what the custodian knows by
  itself (`BoardOwn`): its clock, its own records of the generations, its
  copy of the stop list, its log. A server that fails a filter has the
  score 0, and the line names the filter and the fact: the primary of
  the turn and a server whose sentinel reported a compromise first, then
  the statement and its age, the copy, the machine, the place and the
  stop list. The copy is held to the custodian's own record of the
  generation the server names, and the time of sealing is that record's.
  A server that passes is scored 1 to 100 by the rule's weights: how far
  its copy is behind, how long its answer took against `fresh_seconds`,
  what its machine has above what is asked, and whether its processor is
  the one the newest generation was sealed on. The line keeps what it
  stood on, for the record of a decision made by it.
- **A custodian's board of the fleet** (ADR 0044, decision 4;
  `internal/vault/failover`, `board_keep.go`). `Board` keeps, for every
  fleet server, the last statement of the server its custodian verified,
  and asks each at a pace of its own: `Tend` asks whoever is due — a
  third of `fresh_seconds` apart unless told otherwise —, waits for
  nobody, and gives a question up after `fresh_seconds`; `Ask` asks one
  server now. `View` counts the board as it stands: the turn and its
  primary by the custodian's own log, the generations by its own copy of
  that primary's outbox — read by the one rule a keeper reads its chain
  by —, the stop list as it reads now, and a compromise report by the
  decisions on its log, taken or declined. A statement that verified
  stays through a question that brought none, and once it is too old the
  board says what the last question came to. No program keeps a board
  yet.
- **A custodian's board as it is given** (ADR 0044, decision 4;
  `internal/vault/failover`, `board_document.go`). `BoardQuery` is one
  custodian's question for another's board: a number of its own, under
  its signing key (`SignBoardQuery`, `ParseBoardQuery`). `SignedBoard`
  answers that question and no other, under the signing key of the
  custodian whose board it is (`SignBoard`, `ParseBoard`): every fleet
  server's score, the filter a server did not pass, the turn and its
  primary — and nothing of why. A question is taken only from a
  custodian of the policy; a board, only under the policy, of the
  policy's fleet server by server, from the custodian asked and in
  answer to the question asked. Nothing asks for a board or gives one
  yet.
- **The custodians' boards, given and ranked** (ADR 0044, decision 4;
  `internal/vault/failover`, `board_order.go`). A `Board` that is given
  a way to the other custodians (`BoardConfig.Boards`; over HTTP,
  `HTTPCarrier.Board` to `BoardPath`, `/v1/custody/board`) asks each of
  them for its board at the pace it asks the servers at, and gives its
  own to the custodians of its policy (`Give`, `ServeBoard`), each no
  more often than once a second: 403 for a question that is not taken,
  429 for one asked too soon, 503 when it has no board to give now.
  `Order` ranks the servers that pass the custodian's own filters, and
  no others, by the median of their scores on the boards that count —
  its own, and each other custodian's board of the same turn and
  primary whose question is no older than `fresh_seconds` —: the lower
  of the two middle scores where the boards are even in number, ties to
  the lower index. The order keeps every board's score of each server,
  and why a board did not count. No program asks for a board or serves
  one yet.
- **The fleet's rule says how long a custodian waits for a server's
  answer at a trigger** (ADR 0044, decision 5; `fleet.rule.answer_seconds`
  in a v5 policy, `acpctl failover issue --fleet-answer`). Five seconds
  when the policy does not say, and no longer than `fresh_seconds`: a
  server that has not answered by then is not chosen on that trigger.
  `failover verify` prints it with the rule. A policy that does not say
  it is written as it was.
- **A fleet server's statement says what it assembles and what it gave
  up** (ADR 0044, decisions 3 and 5; `internal/genome/sentinel`,
  `statement.go`). `Statement.Assembling` names, for each genome key and
  turn of the ring the server holds a share of, the custodians whose
  shares those are and whether the key was assembled from them;
  `Statement.GaveUp`, the shares it gave up at their custodians' asking:
  whose, of which turn, under which decision. A custodian's question may
  carry `GiveUp` — its own share of a turn, released under a decision of
  its — under the question's signature; a fleet server's question may
  not. A statement or a question that says neither is written as it was.
- **A fleet server says what it holds of shares, and gives a share up at
  its custodian's asking** (ADR 0044, decisions 3 and 5;
  `internal/bootstrap/crosscloud`, `internal/vault/failover`). The
  server's statement names, by turn and key, the custodians whose shares
  it holds and whether a key was assembled from them. A custodian's
  question that asks its share to be given up (`StatementAsk.GiveUp`)
  has the server erase the share that custodian released to it under
  that decision — only one it has assembled no key with, whatever other
  custodians released to it —, mark the decision for as long as a share
  may be kept, and take no
  share under it while the mark stands, also one that was still on its
  way. The statement to that custodian says what was given up
  (`AskedStatement.GaveUp`). Such a question has a pace of its own. No
  program asks so yet.
- **At a trigger a custodian chooses by its board** (ADR 0044, decision
  5; `internal/vault/failover`, `board_choice.go`). `Board.Choose` takes
  the custodian's order and asks every server of it for a statement now
  — all at once, waiting no longer than `answer_seconds`; a server asked
  within the second before is not asked again, a question on its way is
  waited for, and a server that gives no statement is asked again while
  the time lasts, each time a second after its last question came back.
  It chooses among the servers whose statement is of now
  and that pass the custodian's filters as they stand then: the one that
  already holds another custodian's share of this turn, the lowest index
  of two, and otherwise the first in the order. What chooses for an
  executor (`Config.Chooser`; a custodian's board does) gives the choice
  with what it stood on, and `FAILOVER_DECIDED` keeps it
  (`chosen`): the order with every board's score, each server's line and
  whose shares of the turn it holds, the newest generation, the other
  custodians' boards, the server and the rule it was chosen by. A
  trigger on which no server could be chosen is declined with the same
  record. No program is given a board yet.
- **A custodian's decision moves within its turn on the first server's
  statement, and on nothing else** (ADR 0044, decision 5, "a share
  released twice"; `internal/vault/failover`, `ring_moves.go`). Beside
  the carrying out of its decision a custodian watches whether the turn
  comes together on another server (`Board.Elsewhere`): one of its order
  lower in index than the one its decision went to, that answers now,
  passes its filters and holds another custodian's share of the turn.
  The carrying out waits for no server but its own. When the custodian
  sees such a server it asks its own to give its share up
  (`Board.GiveUp`); on that server's statement that it did, the decision
  is closed with the statement as it came
  (`FAILOVER_NOT_COMPLETED.gave_up`) and taken anew on the same trigger
  to the other server (`FAILOVER_DECIDED.moved_from`, with what the
  choice stood on). Without the statement the decision stays where it
  went, and why is in the custodian's log once. The rule is held where
  the ring is read from the custodian's log: a log on which a decision of
  a turn was taken while another of that turn bound the custodian still —
  closed before its life ran out, with a share released under it, on no
  statement of its server under that server's sentinel key — is read by
  neither the gate of the custodian's releases nor its executor. A
  custodian that a closed decision binds so (`Progress.Bound`) declines
  an alarm, on its record, until that life has run out. No program is
  given a board yet.
- **The alarm a move was made on reaches the custodian that follows**
  (ADR 0044, decision 6; `internal/genome/sentinel`,
  `internal/vault/failover`). A custodian's word in the turn after a
  move names, beside the generation restored, the alarm the move was
  made on (`cause`: the kind of the trigger, the sentinel it came from,
  the SHA-256 of that sentinel's record) — by its own decision, or by
  the words it followed. A custodian that released nothing keeps what
  each word named in its record of the continuation
  (`CHAIN_CONTINUED.followed_by[].cause`), and its board names a server
  whose sentinel reported a compromise by such a word as it does by a
  decision of its own: one word is enough. A word that names no alarm
  is written as before.
- **A copy of an outbox takes a bundle under the record that names it**
  (ADR 0044, decision 7; `internal/genome/sentinel`, `copies.go`). What
  one holder of a copy of an outbox gives another under a fleet is its
  public files and its bundles (`IsCopyFile`), opened as they stand
  (`OpenCopyFile`). A bundle is taken beside the outbox's files under a
  name no reader of them looks at (`TakeBundle`), gone on with where a
  taking stopped, and put under the bundle's name only when all of it
  came and it is what the record describes — its SHA-256, its size, its
  header (`BundlePart.Keep`); what came whole and is not that is
  removed. Nothing takes a bundle so yet.
- **The question for a file of a chain** (ADR 0044, decision 7;
  `internal/genome/sentinel`, `copy_query.go`; `internal/vault/kms`).
  `CopyQuery` asks one fleet server for one file of a chain it holds a
  copy of — the chain by its sentinel and its turn, the file by its
  name, a bundle from the byte its taking stopped at — under the key the
  policy names for who asks; a custodian asks for no bundle.
  `HTTPTransport.OpenCopy` sends it (`POST /v1/fleet/copy`) and gives
  the answer to be read as it comes; a bundle's bytes go into the copy
  from there (`BundlePart.ReadFrom`). A question to a fleet server, for
  its statement or for a file, is held to who asks in one place. No
  server answers the question yet.
- **A fleet server gives the files of the copies it holds** (ADR 0044,
  decision 7; `internal/bootstrap/crosscloud`, `copies.go`;
  `internal/genome/sentinel`). With `Custody.Copies` a server of a fleet
  answers the question for a file (`Receiver.OpenCopy`,
  `POST /v1/fleet/copy`): to one its policy names, as its statement is
  given, within `CopyQuestionLife` (two minutes) of the time the
  question names; one file at a time to one asker, and no more than
  `BundlesAtOnce` bundles at once (two by default). The chains it holds
  are its host's to say (`CopiesConfig.Chain`). A file it does not hold
  is answered 404 (`ErrNoSuchCopy`). The file gives itself from the byte
  asked for (`sentinel.GivenFile`). No program gives copies yet.
- **A holder takes what it lacks of the chains of a fleet** (ADR 0044,
  decision 7; `internal/genome/copies`; `internal/vault/failover`,
  `fleet_copies.go`). A `copies.Copier` passes over the chains its host
  says — what a fleet server's sentinel sealed in a turn — and takes
  what the copy lacks: the newest heartbeat of the chain's turn, its
  compromise report, its records down to the chain's first generation,
  the shares each names, and for a fleet server the bundles of the
  generations a failover under the policy may restore, the newest
  first, going on with a bundle from where a taking stopped, on another
  server too. It asks the chain's own server first, then the others.
  What it keeps is under the sentinel's key, of the chain's turn, and
  reported on by the chip and the measurement the policy pins
  (`Policy.CopyChain`, the one place a chain is built from the policy);
  every other file by the digest a record names. What came and was not
  kept, and what no server gave, is said. No program runs a copier yet.
- **A board counts the compromise report its copies hold** (ADR 0044,
  decisions 6 and 7; `internal/vault/failover`, `board_keep.go`). Beside
  what its custodian's log names, a board reads the custodian's own copy
  of the chain of every turn of the ring — its primary's — and of the
  turn it is in: a compromise report there under that sentinel's key,
  armed as the policy counts arming, reported on by the chip and the
  measurement the policy pins, naming that turn under this policy, names
  its server so (`FilterCompromised`). A report written after the genome
  moved away counts too, whatever the move was made on; so does one a
  custodian whose decision named no alarm finds in its copy.
- **The sentinel says how many custodians' words it holds, and when it
  last beat** (ADR 0045, decision 1; `internal/genome/sentinel`).
  `WordsHeld` counts the words it took — held to their checks: after a
  failover each names the generation restored, under a fleet the
  sentinel's turn — and `LastHeartbeat` is when it last wrote a heartbeat,
  which a heartbeat the chip would not vouch for does not move: the
  sentinel as its custodians hear it. They are what the ring's hand reads.
- **The ring's hand** (ADR 0045, decision 1; `internal/bootstrap/hand`).
  It runs the server's sentinel and the operator's two command lines, the
  one that trains and the one that answers: the model starts once the
  sentinel holds the words of as many custodians as give a key back, and
  stops when the sentinel stops, ends or is not heard for longer than the
  policy's heartbeat timeout — each process asked first, with SIGTERM to
  the group it leads, and killed with it after the grace. When the daemon
  stops, or the sentinel is not heard, the model stops before the
  sentinel, so that it watches until the model is down. A process that
  fails is started again after a pause that doubles for each failure in a
  row, up to sixty first pauses; one that ends with status 0 is not; what
  a process leaves running when it ends is killed with it. Output goes on
  line by line under the process's name, and each exit keeps its last
  2 KiB.
- **A fleet server says what it is, and a primary shows the words it went
  on with** (ADR 0044, decision 3; `internal/genome/sentinel`,
  `internal/bootstrap/crosscloud`, `internal/vault/failover`,
  `internal/vault/kms`). A statement now says whether its server is the
  primary of its turn, standing by, or halted; a primary carries as many of
  the custodians' words its sentinel holds as give a key back, and says
  the turn its sentinel went on in. Whoever asks — a custodian, another
  fleet server — takes a server for the primary only when each word
  verifies as its custodian's, under the key and chip the policy pins, to
  that server's sentinel in that turn, each custodian once, all naming the
  generation the move restored (none in turn 0). A statement is read
  within a bound the policy's threshold sets (`StatementBytesFor`), in the
  transport too; a primary that holds fewer words says nothing. This is
  what a fleet server learns the ring's primary from (ADR 0045,
  decision 6).
- **A fleet server views its ring** (ADR 0044, decisions 3 and 7; ADR 0045,
  decision 6; `internal/vault/failover`, `RingView`). The custodians' logs
  say which turn the ring is in and which server is its primary; a fleet
  server learns it from its policy — the server the ring starts on is the
  primary of turn 0 —, from its own sentinel, and from what the other
  servers of the fleet say of themselves, asked as itself under its
  sentinel's key: a statement that says its server is the primary of a
  turn, taken on the custodians' words it carries. A view goes to a later
  turn, and in one turn to the server of the lower index, and never back;
  a server standing by shows nothing, whatever turn its records keep. A
  pass reports what each server said, and what was not taken. The
  three-turn drill holds every server's view to each move.
- **The TLS a daemon dials another with, in one place**
  (`internal/shared/tlsclient`). A client certificate and its key, the CA
  bundle the server's certificate is held to, the server's name, TLS 1.3:
  sagvd builds on it, with the same messages; a fleet server will dial the
  other servers of its fleet the same way.
- **A fleet server's receiving side** (ADR 0044; `internal/bootstrap/fleet`,
  `restorer.LastRingTurn`). It takes the move of the turn its view of the
  ring shows — the custodians' shares of that turn, the key of the newest
  generation it holds whole of that turn's primary's chain, restored from
  its copy — into a directory of that turn's own, says of itself and gives
  the copies it holds; when the view shows another turn, or another
  primary, it takes that move instead and stops the restorer of the one
  before. The latest turn a key was restored on it before a start it
  reads from the signed receipts of every turn of its policy's serial:
  under the next policy the ring begins again. The ring drills now run
  their fleet servers on it.
- **acp-bootstrap is a server of a fleet** (ADR 0044; `cmd/acp-bootstrap`,
  `genome.ring`). Under a policy that names a fleet, `genome.ring` says
  which of its servers this destination is: its index, the file of its
  sentinel's seed, the directory its copies of the ring's chains are kept
  in, and how it asks the other servers — the fleet's bearer token, its
  client certificate and the CA their certificates are held to — and how
  often. Before it serves it is held to the policy: the seed must give the
  sentinel key the policy names for that index, and a report of its TEE,
  on a nonce of its own, must verify under what the policy pins for that
  server — the image, the chip or the provider, the floor under the
  firmware. Then it views the ring, copies the chain of the turn its view
  shows — from that turn's primary first, then from the others, never
  from itself, with the bundles a failover may restore — and takes the
  move of that turn, saying of itself, under its sentinel's key, to the
  servers of the fleet that ask; the ring view, the copier and the
  receiving side above run in it. A fleet server needs custody and a gate
  that is required, and neither `genome.bundle_dir` nor
  `genome.after_restore`; a policy of a fleet with a reserve of
  custodians, a policy of a fleet with no `genome.ring`, and
  `genome.ring` under a policy of one standby are refused by name, and a
  fleet's sentinel keys are held to the crypto profile. `seal-keys` seals
  the sentinel's seed, the client key and the token. A chain's directory
  is named in one place (`copies.ChainName`). The ring's hand does not run
  in it yet.
- **A sentinel says the turn it went on in, and stands on the arming it is
  given** (ADR 0044, decisions 1 and 3; `internal/genome/sentinel`). `Went`
  is the turn of the ring the sentinel went on in — its first seal there,
  under the words of as many custodians as give a key back, or the chain
  it sealed there when started again — and those words as the custodians
  said them, in the order of their places: what a fleet server shows when
  it says it is the primary. Holding the words is not going on.
  `Config.Arming` is the signed arming record a sentinel stands on in an
  outbox it has not run in, in place of arming its tripwires on what it
  finds: a fleet server's sentinel is armed once, before the policy names
  its arming, and each turn of the ring has an outbox of its own; in
  every one it stands on that record, its tripwires held to it, and what
  changed since the arming fires at the first tick. A record of another
  key, or other tripwires, is not stood on; in an outbox that holds
  another record than the one given the sentinel does not start — the
  policy names the one given, and a sentinel on another reports what the
  custodians do not count —; `Arm` and `Rearm` make an arming and are
  given none.
- **A directory as the sentinel watches it, and a copy of one as a restore
  extracts it** (ADR 0045, decision 1; `internal/contentdir`). `Source` is
  a directory as a sentinel watches and seals it: acpctl's seal and
  sentinel take it, and so does the ring's hand. `Copy` puts a tree in a
  directory that is not there: the payload a seal of it captures,
  streamed into the extraction a restore makes, confined by `safetar`;
  the snapshot it returns names what was written, and its payload digest
  is the one a bundle sealed of the tree carries.
- **The latest restore of the ring whose gate passed** (ADR 0045,
  decision 1; `internal/bootstrap/restorer`, `LatestRingRestore`). Of the
  restores whose gate ran and passed, the one of the latest turn of the
  ring of the policy's serial, as its signed receipt says it — the tree,
  the generation, the digests of the bundle and of the payload: what the
  ring's hand goes on from. A restore whose gate failed, or that no gate
  looked at, is not.
- **The ring's hand on a fleet server** (ADR 0045, decision 1; ADR 0044,
  decision 3; `internal/bootstrap/fleet`, `Hand`). A fleet server follows
  its latest restore whose gate passed: it puts the genome restored in
  the model's directory — a copy held to the payload the receipt names,
  the restored tree kept — and runs the sentinel of the next turn over
  it, going on from the bundle the restore came from, and the operator's
  commands once the sentinel holds the words of as many custodians as
  give a key back; on the server the ring starts on, turn 0 over the
  model as provisioned; started again, the turn it was in — the genome
  not put again where its sentinel armed in that turn's outbox. A
  turn's hand is tried once in a run of the server: one whose sentinel
  ended, or could not be made, is not tried again, nor its genome copied
  again; a later turn's move stops the hand before it; a turn the view
  shows the ring went on past is not run. What the server says it is
  comes from its hand: the primary of the turn its sentinel went on in,
  with the words it holds, while the hand runs; halted once a hand it
  tried is not running — its sentinel stopped, or could not be made —;
  standing by before. The three-turn drill runs on the servers' hands:
  every move made by the hand of the server the ring moves to, under the
  custodians' words, its training sealing the turn's first generation;
  a server started again in a turn, before its first generation there
  and after it, goes on with that turn.
- **The custodians' client in one place, and an arming that says whether
  tripwires are its own** (`internal/genome/sentinel`).
  `CustodianClient` is the client a sentinel asks its custodians with —
  TLS 1.3, their certificates held to a CA bundle or the system's roots,
  no redirect followed —: acpctl's sentinel asks with it, and so does the
  ring's hand. `Arming.Fits` says whether tripwires are the ones an
  arming was armed with, as a start holds them to it, adopting nothing.
- **acp-bootstrap runs the ring's hand** (ADR 0045, decision 1;
  `cmd/acp-bootstrap`, `genome.ring`). `genome.ring` names the model's
  directory, the commands that train and answer, the grace a command is
  given to stop, and the sentinel: its pace, the custodians' CA, its
  tripwires and probes, and the arming record it stands on in every
  turn's outbox. The sentinel of each turn is made under the policy —
  the custodians of that turn, asked over TLS —, watches the model's
  directory under the server's sentinel key and chip, and goes on from
  the genome a move restored; the commands stop when it is not heard for
  the policy's heartbeat timeout. What the server is armed with is held
  when it starts: the record the policy names, of its sentinel's key, of
  the tripwires configured. The view of the ring takes the server for
  the primary of the turn it went on in.
- **The word answers the heartbeat, names the turn's primary, and
  carries the operator's stop list** (ADR 0045, decisions 2, 3 and 5;
  `internal/genome/sentinel`, `internal/vault/failover`). A heartbeat in
  a turn of a fleet's ring carries a number of its own, drawn at random
  for it, and may say the serial of the operator's stop list its
  sentinel holds and why it halted: under the list, the custodians not
  heard, or the ring moved on. A custodian's word in a turn carries the
  list as the custodian reads it — the operator's signed document,
  whole —, the index of the turn's primary, and the number of the
  newest heartbeat of that primary it holds; it is said anew for each
  heartbeat, and not at all while the list cannot be read. One reader
  of the list (`failover.StopList`) serves the keeper, the board and
  the word. The schemas of the ring's word (v2) and heartbeat (v4) are
  extended in place: neither is in a release yet.
- **The sentinel of a ring halts under the operator's stop, goes on
  under the lease, and ends when the ring moved on** (ADR 0045,
  decisions 3 to 6; `internal/genome/sentinel`,
  `internal/vault/failover`, `cmd/acp-bootstrap`). The sentinel holds
  the stop list a custodian's answer carries to the key the policy is
  signed with, keeps the highest serial in its outbox and refuses a
  lower one; while the list stops everything or revokes its server's
  measurement it seals the state once, settled from the halt, says
  in its heartbeats that it is stopped under that serial, and seals
  nothing more, until a later list lifts it. It goes on only while
  as many custodians as give a key back answer, in words that name its
  server the primary, a heartbeat it wrote within the rule's lease;
  with fewer it halts, the custodians not heard, and goes on when such
  words come again. Words of a later turn from as many custodians, or
  the hand's word that another server went on, end its run, its last
  heartbeat saying where the ring is. A heartbeat names a halt only
  while the sentinel runs halted, and when the ring moved on from it;
  its tripwires are armed again only after it ended. The policy gives
  its ring's sentinel the operator's key, the lease and the server's
  index; a custodian's keeper answers a primary's heartbeat before its
  first generation.
- **The hand stops the model while its sentinel is halted** (ADR
  0045, decisions 3, 4 and 6; `internal/bootstrap/hand`,
  `internal/bootstrap/fleet`). Under the operator's stop, or with its
  custodians not heard, the model is asked to stop and killed after
  the grace; when the sentinel goes on and holds the words, the model
  starts again on the same server and in the same turn, each process
  paused after a failure as at its first start. The hand's report says
  each halt and its lift. A fleet server whose view shows the ring went
  on elsewhere has its running hand's sentinel stand down; it says
  `halted` while its sentinel is halted and `standing_by` after the
  ring moved on from it, and its statement names the stop list its
  sentinel holds.
- **The custodians of a ring decide no move under the operator's stop**
  (ADR 0045, decisions 3, 5 and 7; `internal/vault/failover`,
  `internal/genome/sentinel`). While the stop list a custodian holds
  stops everything, or revokes the measurement the record of the
  turn's primary attests, a trigger is recorded once as not acted on,
  with the list's serial, and decided anew after the lift; a decision
  the stop comes in the middle of carrying out, before the restore is
  confirmed, is closed as not completed with the serial, nothing more
  is released under it, no restore is confirmed and the turn is not
  spent; every closing of a ring's decision under the stop names the
  serial, and a list that cannot be read stops the custodian at what
  it was doing. A sentinel of a ring that halted by itself — its
  custodians not heard, or the ring moved on — is silent
  to the custodians: no grace, the silence counted from its last
  heartbeat at work. The executor of a ring is made only with the
  reader of the stop list.
- **Under the operator's stop no word goes to the sentinel a move goes
  to** (ADR 0045, decision 7; `internal/vault/failover`). While the stop
  list is in force for the ring, the keeper of the turn after a restore
  its custodian confirmed withdraws its word, and gives it again after
  the lift; the executor closes the confirmed decision at once as not
  completed with the stop's serial, and the turn is not spent. The
  executor and the keeper hold the ring to one rule.
- **A restore whose move did not go on is destroyed when its decision
  ends** (ADR 0045, decision 7; `internal/bootstrap/fleet`,
  `internal/bootstrap/restorer`, `internal/bootstrap/crosscloud`,
  `internal/genome/receipt`). The receiver hands the end of the key's
  decision with the delivery and the restorer keeps it beside the
  restore; at that end a fleet server whose sentinel of the next turn
  sealed nothing stops that turn's hand, destroys the turn's outbox, the
  model's copy and the restored tree, and closes the restore: it is gone
  on from no more, and the server stands by. The receipt package writes
  the two records kept beside the restore, whole or not at all.
- **The ring's sentinel and hand are held to the policy's lease at the
  start** (ADR 0045, decisions 4 and 5; `cmd/acp-bootstrap`). A fleet
  server does not start when its sentinel's pace would lose the lease,
  or when the hand's grace would let the model answer past the heartbeat
  timeout; a grace not configured is what the window between the lease
  and the timeout leaves, thirty seconds at the most.
- **A primary lost under the operator's stop is moved after the lift**
  (ADR 0045, decisions 3 and 7; `internal/vault/failover`,
  `internal/genome/sentinel`). A sentinel halted under the stop list
  speaks on, and its custodians count its silence as a working
  sentinel's; they stand down for the stopped grace only before the
  operator's stop of the sentinel's process.
- **The ring's drills on the servers' hands** (ADR 0045, decisions 3 to
  7; `internal/vault/failover`). The operator's stop halts the ring, and
  its lift lets the same sentinel go on in the turn; a primary lost
  under the stop is moved after the lift; a primary cut off from its
  custodians halts before they move; and an attacker's word with an
  uninformed custodian's keeps a primary only until the new primary's
  statement comes.
- **A custodian's board counts what the fleet holds whole** (ADR 0044,
  decision 8; `internal/vault/failover`): the newest generation that
  servers in two places or more hold whole, by statements the custodian
  verified itself and held to its own records, the primary not counted.
  A line of a board and this count hold a statement to one rule.
- **Under a fleet a custodian destroys old shares** (ADR 0044, decision
  8; `internal/vault/failover`): its keeper of the turn the ring is in
  destroys a key the policy no longer keeps once servers in two places
  hold a later generation whole by its own board's count, over the
  chains of the turns before; nothing while a move of the turn is open
  or the operator's stop is in force for the ring.
- **A replacement the ring goes on with, modelled before it is built**
  (ADR 0044, decision 9; `formal/README.md`, part nine): seven models in
  a seventh family. The recorded run is now of 157 models and 1026
  verdicts, the 150 before it with the same verdicts. The set of
  custodians in force and its lineage outlive the turn: a custodian's
  handshake with a fleet server carries its lineage, the copies carry the
  one the primary's sentinel keeps, and the server that goes on deals to
  the set it shows; with the lost machine and one custodian of the set in
  force the attacker's, the next generation stays secret. The models
  changed ADR 0044: a ring whose turns each dealt to the set the policy
  names dealt the lost machine's place to the lost machine. Decision 9
  states the two limits that remain: the window of ADR 0042, and two
  machines of the set before the replacement against a server that holds
  nothing past it.
- **Under a fleet a reserve changes the set of custodians in force**
  (ADR 0044, decision 9; `acp-bootstrap`, `internal/bootstrap/fleet`): a
  policy of a fleet may name a reserve, and the receiver of every turn a
  fleet server takes the move of follows the set in force — the lineage
  its copy of the turn's primary's chain keeps, and the one a custodian
  carries in its handshake, kept in that copy before the set it shows is
  heard. The machine that was replaced is heard there no more.
- **The copies of a chain carry the lineage its heartbeat names** (ADR
  0044, decisions 7 and 9; `internal/genome/copies`,
  `internal/genome/sentinel`): the lineage of the set of custodians a
  sentinel deals to is one of the outbox's public files, bounded by what a
  lineage may be, and a holder takes, with a chain's newest heartbeat, the
  lineage that heartbeat names by its digest, and no other bytes under
  its name. A fleet server whose copies reach past a replacement holds
  the set it left in force.
- **The sentinel of a turn deals to the set its server held at the move**
  (ADR 0044, decision 9; `internal/bootstrap/fleet`): before the sentinel
  of a turn that goes on from a restore is made, the lineage kept beside
  the chain the move restored is held to the policy and put in the turn's
  outbox, so the turn's first generation goes to the set in force; on a
  lineage that does not hold no sentinel is made.
- **A re-dealing names the turn each generation's chain is of** (ADR
  0044, decision 2; `internal/vault/redeal`, `internal/vault/failover`):
  under a fleet a chain is a sentinel's in a turn of the ring, and a
  dealing, the records of a re-dealing and a keeper now name the turn
  beside the sentinel. A custodian of the ring could deal nothing anew
  before: the name it gave its chain was no sentinel's ID, which the
  form of a dealing asks for. A dealing under a policy of one standby
  is unchanged.
- **A keeper of a turn above 0 holds where its chain begins** (ADR 0044,
  decision 2; `internal/vault/failover`): by the record of the move
  into its turn on its custodian's log, which names the first
  generation the turn's sentinel sealed. The run of the key of that
  generation now shows whole once the sentinel deals to a later key —
  what the keeper of a turn after counts by, and what the key of a
  share a re-dealing replaced goes by; before, it never did.
- **Under a fleet a keeper tends a re-dealing, and the keeper of the
  ring's turn destroys what it leaves** (ADR 0044, decisions 8 and 9;
  `internal/vault/failover`): a keeper of a turn is given the place,
  the machines of re-dealings, the lineage it was shown and the shares
  a re-dealing made, and inherits no re-dealing of a policy before.
  What a re-dealing has a custodian destroy — a share kept past the
  count, the key of a share it replaced, the keys offered in it — the
  keeper of the turn the ring is in destroys, over the chains of the
  turns before, never while a decision of that turn is open or the
  operator's stop is in force for the ring; the records name the
  turn, and a share's the fleet's count.
- **sagvd hosts a custodian of the ring** (ADR 0044, ADR 0045;
  `cmd/sagvd`). Under a policy that names a fleet `sagvd failover` runs
  a custodian of the ring — and a machine of its reserve once a
  re-dealing brings it into the set — from turn to turn. It keeps its
  own copies of the fleet's outboxes, by the ring its log has, in
  `crosscloud.custody.keys_dir/fleet`; it keeps a board of the fleet and
  gives it to the other custodians at `POST /v1/custody/board`; it tends
  the keeper of the turn the ring is in, which counts by the board, with
  the keepers of the turns before closed beside it. On a trigger it
  decides, chooses the server by its board and releases under the
  ring's gate; once the restore there is confirmed it gives that
  server's sentinel its word for the turn after, waits for it with its
  log closed, and records the move. A move the others carried out it
  follows; a decision declined it decides anew once its board has asked
  the fleet again. Under a fleet `-outbox`, `-standby-outbox`,
  `-confirm-wait` and `-ask-standby-every` are refused.
- **A ring of built programs moves three times in a row**
  (`test/integration`): four fleet servers — acp-bootstrap in fleet
  mode, each on a simulated chip of its own, with a model that trains —
  and three custodians — sagvd failover under the policy that names the
  fleet. The primary of each turn is destroyed, and the custodians move
  the genome to a server their boards choose, which goes on under their
  words; three times, each on the primary the move before made.
- **The ring of built programs stands under the operator's stop in its
  third move** (`test/integration`): while the restore on the server
  chosen stands at its gate, the operator stops everything; every
  custodian closes its decision under the stop, and nothing moves until
  the lift, after which the trigger is decided anew and the move is done.
- **A stranger at an address of the ring's list** (`test/integration`):
  an acp-bootstrap on another chip refuses to start as a fleet server
  the policy pins, and a fleet server's machine answering at another's
  address has no place on any custodian's board; the move goes to a
  server where the policy has it.
- **A primary of the ring cut off from its custodians stops by itself**
  (`test/integration`): with the custodians and the primary behind relays
  the test cuts, the primary's sentinel, its lease not renewed, halts;
  every custodian decides after it, and the move goes to a server their
  boards choose once they are heard again.
- **A custodian of the ring replaced by the reserve mid-ring**
  (`test/integration`): a custodian lost in turn 0 is replaced by the
  machine of the reserve in its place, the sentinel of the turn deals to
  the new set, and the next move takes its key from that set's shares.
- **The shares of a move of the ring split and come together**
  (`test/integration`): with one share on each of two servers, the
  custodian whose share went to the server higher in index has it given
  up there and takes its decision anew to the lower; the key comes
  together on that one server.
- **A server of a fleet prints what its entry in the policy pins** (ADR
  0044, decision 1; `acp-bootstrap identity -fleet`): from the server's
  own configuration, the form `acpctl failover issue --fleet-server
  identity=` reads — its TEE and measurement, the attestation key of a
  simulated TEE, its sentinel's key under `-signature-suite` — and the
  CHIP_ID its reports name (`chip_id_hex`: gcp-sev-snp, gcp-sev-snp-vtpm,
  azure-sev-snp) or, on EC2, the provider whose VLEK signs them
  (`csp_id`). Every family a fleet admits is printed so, where `acpctl
  sentinel identity` runs gcp-sev-snp and simulated, and no command
  printed the chip a fleet entry pins. `acpctl sentinel identity` prints
  the chip too, and `--fleet-server` holds `chip=` and `csp=` to what the
  identity names. The ring's built servers are pinned by what they print.
- **The ring of built programs runs as it runs on machines**
  (`test/integration`): every custodian and machine of the reserve
  answers its word over TLS under its own deployment's CA, held to the
  bundle of those CAs by the others (`peer_ca`) and by every server's
  sentinel (`genome.ring.sentinel.custodian_ca`); each server's sentinel
  stands on the arming the policy names (`arming=`,
  `genome.ring.sentinel.arming`).
- **A copy behind is left out; the stop before an alarm**
  (`test/integration`): a server whose copy of the primary's chain fell
  behind by more than the rule's lag is left out by every custodian's
  board, and each decision says so; under the operator's stop the
  primary's sentinel halts and the hand stops the model, at the lift both
  go on in the same turn with nothing moved, and a primary lost under the
  stop is moved from only after the lift.
- **A kit for the ring, its dry run, and its run on machines** (ADR 0044,
  ADR 0045; `scripts/hardware-test/fleet-ring`). A fleet of five servers —
  the ring starts on the first — and three custodians, and eight modes,
  each a scenario the integration tests also run on the built programs:
  `ring` (three moves in a row, nobody acting between; before each the
  candidate the boards would choose first is made worse — its copy falls
  behind, or on machines its machine's memory is held — and every
  custodian leaves it out, saying why;
  the operator's stop in the middle of the third, and its lift), `stale`,
  `split`, `stranger`, `stop`, `cut`, `lift` and `replace`. The kit
  carries no copy and no word: it makes the machines, signs the policy and
  the stop lists, destroys, holds, takes from and cuts off a machine as a
  mode says, and reads the public records each machine leaves; `check.sh`
  holds the record to them. The policy is the one a run on machines signs
  — every server at the identity it printed of itself and the arming it
  was armed on, words over TLS, the rule by default. `dry-run.sh` runs a
  mode on one workstation, with a simulated TEE. `run.sh` runs every mode
  on machines of the clouds, each on its chip — every machine on Compute
  Engine, or the stage's fleet and
  custodians on Compute Engine, EC2 and Azure — with the same machine
  scripts, modes and `check.sh`; every machine and rule it makes it
  removes, on the record, and should the runner go down first each cloud
  ends the run's machines by itself (`VG_MAX_RUN`).
- **A person's console asks the fleet's custodians: a decision, proposed**
  (ADR 0046, which amends ADR 0039). Under a fleet there is no one server
  to ask. Each machine that keeps the fleet's keys answers a person's
  console at a listener of its own, with what it knows signed under its
  key; the console puts the answers together on that person's computer and
  shows what as many custodians say as give a key back. The stop of
  everything is one signature of the operator's there, brought to every
  machine. The application has a window of its own beside the browser's
  page.
- **What a custodian tells a person's console, signed under its key**
  (ADR 0046, decisions 2 and 3; `internal/vault/failover`,
  `internal/shared/crypto`). `vault-genome/fleet-view/v1` answers one
  question of one person's console, asked with a random number, and names
  the policy, the machine and its place, and that person's key. It carries
  the turn and its primary; the latest moves, eight at most, and the one
  under way, with the time of each step by the custodian's log; every
  server's line on the custodian's board, its score with the four parts it
  is made of or the filter it did not pass; the last heartbeat the
  custodian's watch counted, as the sentinel signed it, and since when it
  counts the silence; until when a closed decision still binds the
  custodian, which decides no move before (ADR 0044, decision 5); and the
  stop list in force, as the operator signed it. Its reader holds each of
  them to the policy (`ParseFleetView`, `RingSeen.Heard`,
  `StopSeen.InForce`); a machine under another policy than the reader's
  answers as that, under its key. The certificate of the
  listener a console calls is issued by the machine itself, under the
  signing key the policy names for it (`ConsoleCertificate`), and the
  policy gives a console that issuer and no other (`Policy.ConsoleIssuer`).
  No command gives a view yet.
- **One door for the consoles' listeners** (ADR 0046, decision 1;
  `cmd/sagvd`). What the daemon's console has of a listener — the
  certificate it shows, the people list, the single-use codes, the roles,
  and the record made before a person's change takes effect — is a part of
  its own now, which another command can have behind its own port. An owner
  may read the people list by itself (`GET /v1/console/people`). A
  deployment's directory, its people and the passes it gave are what they
  were.
- **A custodian answers the consoles of the fleet's people** (ADR 0046,
  decisions 1, 2, 3 and 6; `cmd/sagvd`). `crosscloud.custody.console`
  (`listen_address`, `dir`) opens a listener of its own in `sagvd failover
  custodian`, under a policy that names a fleet: on every custodian, and on
  a machine of the reserve before it has a place. `POST /v1/console/fleet`
  gives a person what the machine knows of the fleet. The ring is counted
  for it once a second at most, beside the custodian's acts: while one of
  them has the log, an older count is told for up to 15 seconds, with the
  moment it was made, and after that the machine says that it cannot tell.
  `PUT /v1/console/stop` takes the operator's next stop list. A stop is in
  force first and on the record after, so that no act on the log keeps it
  back; what is not recorded yet is kept beside, through a restart too. A
  lift is on the record first. The operator is an owner with no invitation,
  by the key that signs the policy and the list; a machine whose operator's
  key is not Ed25519 does not start a console. Off by default.
- **The pass of a fleet, and the fleet put together on a person's computer**
  (ADR 0046, decisions 4 and 5; `internal/console`, `cmd/acpctl`). `acpctl
  console fleet-pass` makes `vault-genome/fleet-pass/v1` from the signed
  policy and the operator's public key: what a console needs to ask the
  machines of the custody, each at its address and held to the key the
  policy names for it. `FleetPass.Take` verifies what one machine answered:
  its view, the primary's heartbeat, the stop list. `FleetPass.See` puts
  the answers together: the turn, a move and each of its steps once as many
  custodians say it as give a key back; the scores and the primary's
  silence as the median of theirs; how long it is until the custodians move
  the model, as each of them counts it: from the primary's last word, or,
  after a stop in the middle of a move, to the end of the decision that
  still binds them; "stopped" on the word of the primary's
  sentinel, or when it is silent for longer than its lease could last and
  the custodians hold the stop. Where they do not agree, or too few answer,
  that is the state.
- **The fleet on one screen, and the stop of everything** (ADR 0046,
  decisions 4, 5 and 6; `cmd/vgconsole`). A person who opens the pass of a
  fleet has one screen: the state in one word, every server with its score,
  which of them the model is on and which is next, a move with the time of
  each step, and, for whoever holds the operator's key, one button. The
  stop is one list signed on that computer. It waits for nobody's answer,
  and is brought to every machine of the custody, the reserve too, each on
  a connection of its own; the screen says how many have it, and that the
  model stands once its sentinel says so. A list the operator signed
  elsewhere, or that reached only a machine that is silent now, is found
  and signed over, so that nobody who did not know of a stop undoes it.
  Every list signed there is kept in its own bytes, and brought as it was
  signed after the program was started again. While the primary is silent
  the screen counts down to the move, or says that no server is ready to
  take the model.
  Beside the page the operator has `vgconsole key`, `invite`, `people` and
  `remove`. A pass opened while the program runs goes to the one that runs.
- **On macOS the console has a window of its own** (ADR 0046, decision 7;
  `deploy/console`). `make-macos-app.sh` makes `Vault Genome.app` for Apple
  silicon and Intel in one: the page in the system's WebKit, and
  `vgconsole` inside, which does all of the work. A double click on a pass
  opens it there. When the window is gone the program leaves by itself, and
  not while a stop signed there is on its way. The icon is drawn by a
  program of the tree (`deploy/console/icon`), for macOS, Windows and
  Linux.
- **The kit's operator sits at the console** (ADR 0046;
  `scripts/hardware-test/fleet-ring`). In every mode the operator now has
  `vgconsole` on their own computer, with the pass of the run's fleet and
  the operator's key, and presses Stop and Resume there; each custodian
  answers it on a listener for people, open to that computer alone, and
  has the list from nowhere else. `screen.py` asks the program once a
  second for what its page draws and keeps it in the record
  (`operator/screen.jsonl`), and `check.sh` holds that to what the machines
  and the custodians' logs say: the server the model was on, every step of
  each move at its time, the count down to each decision, why a candidate
  made worse was not ready, and each press on every custodian's log. The
  integration drill of a stop before an alarm and its lift presses at the
  same program (`TestLiveRing_TheStopBeforeAnAlarmAndItsLift`).
- **`acpctl failover issue --after` signs the next policy of a running
  fleet** (`cmd/acpctl`; ADR 0044, decision 2). `--after` names the policy
  before it, `--after-turn` the turn the ring is in, and `--fleet-primary`
  the server it is on. The three go together and none has a default: the
  operator reads the turn and the server in a custodian's report
  (`ring.turn`, `ring.primary`), and every machine holds what was signed to
  what it knows itself. `failover verify` says which ring a policy goes on
  with, in which turn and on which server. Guide 07 says what a report's
  `ring` holds.
- **The next policy of a ring, tried on the built programs**
  (`test/integration`; ADR 0044, decision 2). Four drills, each machine a
  process of its own. The next policy, with another machine in the place of a
  lost server, is brought while the ring runs, one machine after another, and
  the change is left as it is after each of them for longer than an alarm
  takes. It is brought to all of them under the operator's stop, in the other
  order, and gives the servers other numbers. The primary is lost once two
  custodians have the next policy, and its own server had not; and it is lost
  as the change begins, when one custodian has it. Each time the ring goes on
  with nobody's help, and what was sealed under the policy before is
  restored.
- **The ring's kit brings the operator's next policy** (`renew`;
  `scripts/hardware-test/fleet-ring/`; ADR 0044, decision 2). A policy stands
  for 30 days by default, so a fleet comes to its next one within a month of
  its first, while the model works. The operator signs the policy of serial 2,
  which goes on with the ring in turn 0, on server 1; each machine is started
  again under it, one after another, in the order the decision gives; the
  operator opens the new pass at the console that runs; and server 1 is
  destroyed. `check.sh` holds the record to it: every machine went over before
  the loss and no custodian decided anything meanwhile, server 1 sealed on in
  one line of generations across the two policies, each custodian spent, by
  the count, a key it took under the policy before, and the ring moved under
  serial 2.
- **The console is an application on Windows and Linux too** (ADR 0046,
  decision 7; `deploy/console`). For Windows 10 and 11 an installer, one file
  for x64 and Arm, that asks for no administrator; for Debian and Ubuntu a
  package for each of two processors; for macOS a disk image now. Each is a
  window on the engine the system has, WebView2, WebKitGTK or WebKit, around
  the same `vgconsole`, which does all of the work: a double click on a pass
  opens it there. It shows the program's page and nothing else, and asks
  nobody but the program for one. There is one window for a person: opened
  again on Windows or Linux, the application gives the pass to the window
  that stands, or is the window itself where that one is leaving. A page that
  lost its program, could not be loaded, or that the engine died under comes
  back by itself, and a pass waits until a page has answered for it. A file
  is saved where the person says; on Windows and macOS, which hide a file's
  kind at first, a name without one gets it. On Windows the engine's lookups
  at SmartScreen and its crash dumps, which would go to Microsoft, are off.
  The same tests watch the three from outside (`window_test.go`,
  `window_page_test.go`).
- **The console's applications are made on machines of their systems**
  (`.github/workflows/apps.yml`): built, installed as a person installs
  them, opened, watched and taken off, on every change as the gate's
  nineteenth check and again at a release. The same packages are then tried
  on other machines they are for: Windows on Arm, a later Ubuntu, an older
  macOS, and at a release a Mac with Apple silicon. The release holds the
  `vgconsole` inside each to the one it builds itself, and signs, lists and
  attests the four packages as every other file. The `release-deploy` kit
  checks them.
- **A chip accepted without the fix of a bulletin, by the bulletin's name**
  (`sev_snp.accept_without` of a peer and of a verifier registry's entry;
  `acpctl provision --accept-without AMD-SB-…,AMD-SB-…`; ADR 0033, amended).
  The clouds bring a fix to their hosts when they do, and until then the
  operator decides, bulletin by bulletin. What a named one prints is not
  asked for, what every other prints still is, and the record says which ones
  a chip was accepted without. A name that is no bulletin of the table
  is refused at start. Before this the only way was a lower `tcb_floor`,
  which let every bulletin above it go and named none. The daemons of an
  earlier release do not know the setting and refuse a configuration that has
  it; its `acpctl` reads past it.
- **`make bulletins-fresh`** holds the days AMD's bulletins and its
  revocation lists were read for this build to the last fourteen. The
  release's checklist asks it, and `release.yml` before it builds, so that no
  release goes out on an older reading.
- **A firmware floor for the chips of one variant**
  (`sev_snp.tcb_floor_by_variant`; ADR 0033, amended). AMD counts the versions
  of each product line apart, and `tcb_floor` is one number for every chip: the
  one that raises Genoa's microcode by one is far below Milan's, so it could
  only be written with `accept_below_bulletin`, which lowered Milan to it. A
  floor under a variant's name is for its chips alone, and goes before
  `tcb_floor` on what it names. The daemons of an earlier release refuse a
  configuration that has it, as with `accept_without`.
- **The line of an opened session says what the other side's chip showed**
  (`cmd/sagvd`, `cmd/acp-compute`): the firmware it reported, the floor it was
  held to, the bulletins whose fixes it does not show and the ones it was
  accepted without. A worker keeps no audit log, and its line had none of it.
- **A model moved from the console is on the record with the chip it went
  to** (`target_detail` of the `CONSOLE_ACTION` `model_released`; ADR 0033,
  amended). The source had verified the target's chip before it gave the key,
  and recorded its measurement alone. The record now has the chip's firmware,
  the floor it was held to and the bulletins it shows no fix for, as the
  record of a key released to another cloud does.
- **Eleven more fuzz targets, seeded with what real machines signed, and
  `make fuzz`** (`internal/shared/tee`,
  `internal/compute/returnpath/transport`, `internal/shared/safejson`,
  `scripts/fuzz.sh`). There were eleven, and of what a chip or its cloud signs
  the Nitro enclave's document alone had one. New are an SEV-SNP report under
  four policies and its certificate table, a TDX quote, a TPM quote, Azure's
  and NVIDIA's reports, Google's attestation key template, the Return Path's
  handshake from the server's side and its frames, and what every hand-written
  file goes through. Each holds a reader to what it must keep to, and not only
  to not falling: what passes shows what the policy asks, and nobody but the
  machine the verifier knows gets a session. `make fuzz` runs each for 20
  seconds.
- **The operator's page of a fleet** (`docs/operator/11_fleet.md`): the
  machines and their keys, whom each believes, the policy, the start, the
  stop, the next policy, a server in or out, an intrusion, and what to look
  at when the model does not move. The tests read what it has the operator
  write and run, and give it to the programs
  (`cmd/{acp-bootstrap,acpctl,sagvd}/fleet_page_test.go`); every command of
  the operator's pages is held to the programs' own help
  (`TestOperatorPages_NameWhatTheProgramsTake`).
- **An upgrade, machine by machine** (`make test-upgrade`,
  `scripts/upgrade_drill.sh`). The live tests of a standby and its
  custodians run with the programs of the release before on some of the
  machines, in five ways; from 0.15.0 the machines go over one after
  another, in any order, and back
  ([08](docs/operator/08_upgrading.md)).
- **The genome moves by itself, on hardware (C64, Drill XI)**: five servers
  and three custodians in three clouds under one policy, the primary
  destroyed three times in a row, the model at work again on the server the
  custodians chose, EXACT each time, and the operator's stop in the middle
  of the third move. The kit's other eight modes ran in the same clouds
  ([`runs/fleet-ring/three-clouds`](https://github.com/vault-genome/evidence/tree/main/runs/fleet-ring/three-clouds)). ADR 0044,
  0045 and 0046 are accepted.

### Changed

- **The rig's sentinel says what it did when a test fails**
  (`internal/vault/failover`). Its log went nowhere, and a failure that
  turned on what the sentinel did — a state sealed anew, a word not
  taken — left nothing to read it by: one test of a replacement failed
  so once under the race detector on a loaded machine. The log goes to
  a buffer now, and a test that fails prints it once the sentinel has
  stopped, as the integration tests print each daemon's output. Tests
  only.
- **The keeper's tests' rig waits for what the sentinel holds**
  (`internal/vault/failover`). The rig had the sentinel seal generation 0
  at once, and a sentinel deals a custodian's share to its escrow key in
  the policy until it holds that custodian's word: whenever it sealed
  before a word came in, the share of generation 0 went to that escrow
  key, where the tests mean the key of the word. One test of the count
  failed so under the race detector on GitHub's runner, and tests of the
  standby and of the words' keys on a loaded machine. The rig's sentinel
  seals generation 0 once it holds the word of every custodian whose
  keeper has one when it starts (`CustodyConfig.WordsBeforeFirstSeal`),
  for every test that does not deal otherwise, and the rig waits for a
  word by the sentinel's heartbeat, not by the word's file, which the
  sentinel writes before it holds the word. Tests only.
- **The integration test of the next policy waits for the state, not for
  the generation first sealed** (`test/integration`). A sentinel started
  under the operator's next policy may seal the same state anew for a
  custodian that destroyed the key the policy named before the sentinel
  held its word; the test waited for the generation first sealed, which
  that custodian could never hold. It waits for the state in one sharing
  now, and holds the sentinel to having said that it sealed anew. Tests
  only.
- **What carries a failover out reads the two ends of its move in one
  place** (`internal/vault/failover`, `ends.go`). A watcher, a keeper,
  the reader of a chain and the executor each read the primary's sentinel
  and the standby from the policy's own fields, and the standby's
  sentinel was watched through a copy of the policy with the standby's
  key written where the primary's stands. They read a sentinel as the
  policy pins it — its key, its TEE, its arming — and a destination now,
  both made from the policy in one place: the ends a policy that names a
  fleet gives turn by turn (ADR 0044, decision 2) are to be the same two
  values. No behaviour changed, and no test but the one that read the
  copy.
- **The keepers of one machine hold as one in `failover`, for the host
  and the ring's rig alike** (`internal/vault/failover`, `keepers.go`;
  `cmd/sagvd`). What a machine's keepers hold — of the chain it answers
  with and of the chains it tends closed beside it — it holds once: a
  round deals it, its opening names it, and a re-dealing asks a share
  or the sentinel's record of whichever keeper has it. The host's
  tending did that merging alone; it is `failover.Keepers` now, which
  the tending gives its keepers by, and the ring's rig will run a
  re-dealing over the keepers of two turns with. A machine with no
  keeper holds nothing, and gives no share. Nothing the host does
  changed. The tests moved with the merging, and the keepers of one
  machine are tested as the machine has them: two of one chain, and
  two of two turns of the ring, the later asked first and holding
  nothing of the earlier.
- **The ring's drill replaces a custodian in the middle of the ring**
  (`internal/vault/failover`, tests). The ring's rig takes a reserve,
  and the machines of a replacement under the ring hold by the keepers
  of the turns their logs have, as one. In turn 1 a custodian is lost;
  the first machine of the reserve, asked into its place, takes the
  dealings of turn 0's generations at once, and that of turn 1's after
  it has followed the ring's move — the record of that generation is
  turn 1's chain's. The replacement stands with every generation of
  both chains in force, and the sentinel of turn 1 seals the state anew
  for the set in force and deals the next generation to it. Only tests
  changed.
- **The ring's drill moves on to turn 2 with the set the replacement
  left** (`internal/vault/failover`, tests). The ring's fleet servers
  hear the set in force as acp-bootstrap has them under a policy that
  names a reserve. The sentinel of turn 1 is compromised; fleet server 3
  assembles the key from the shares of custodian 1 and of the machine
  that came in, in its place, as its receipt names them; custodian 2
  follows; the sentinel of turn 2 deals to the set in force. Only tests
  changed.
- **A board follows the set in force** (ADR 0044, decision 9;
  `internal/vault/failover`, `board_keep.go`, `board_order.go`,
  `board_document.go`). A machine of the policy's reserve that a
  re-dealing put in a place keeps its board there (`BoardConfig.Place`),
  and a board reads the set in force as its machine's keeper holds it
  (`BoardConfig.Set`, required under a policy that names a reserve): it
  is given to and taken from the members of that set, a board taken from
  a machine that holds its place no more is not counted, and the
  documents of boards are verified by the member at the place they name.
  A board asks under the key the policy names for its machine.
- **A primary's words, a closing and a fleet server's set follow the set
  in force** (ADR 0044, decision 9; `internal/vault/failover`,
  `statement.go`, `ring.go`, `ring_moves.go`, `set.go`;
  `cmd/acp-bootstrap`). The words in a primary's statement are held to
  the machine in each place of the set in force as the asker reads it
  (`StatementAsk.Set`, which a board now reads its set from): a machine
  of the reserve that took a place gives its word there. The closing of a
  decision is held to the statement said to the machine in its place in
  the set in force then, which the log itself shows. A fleet server hears
  the set by the lineage its copy of the turn's primary's chain keeps
  (`Policy.HeardSet`) and holds a primary's words to it.
- **The ring's drill of a replacement spends the re-dealing's keys by the
  ring's count** (`internal/vault/failover`, tests). The ring's rig takes
  the number of its fleet's servers, and the drill runs on four, so that
  in turn 2 — the primary on server 3, the sentinel of server 2
  compromised — servers in two places can hold its chain whole. Each
  machine of the set counts the fleet on a board of its own, and its
  keeper of turn 2, given the chains of the turns before as its host gives
  them, destroys the shares of the generations the re-dealing dealt anew
  once servers in two places hold the first generation of turn 2 whole,
  spending the keys it offered for them; the keys that stay go once a
  second generation of turn 2 is held whole. Each board holds the
  primary's statement of turn 2 with the word of the machine that came
  in. Only tests changed.
- **A custodian's host looks for the move of the ring outside its log**
  (`internal/vault/failover`). The words that let the server a move went
  to go on are acts on the custodian's log, and the executor of the ring
  waited for that server with the log open: a host that runs its keepers'
  acts on the same log could not have given them. The first record of
  the turn after is now looked for outside the log
  (`Policy.FindRingContinuation`), and so is the move to follow
  (`Policy.FindRingFollowing`); one look under the log records the move,
  or closes a decision whose life ran out with the server not gone on
  (`Executor.ContinueOnce`, `OpenDecision.Closes`). `Executor.Continue`
  and the executor's following go through the same code. A board counts
  nothing by a log it cannot read: its custodian's log is read with an
  error (`BoardConfig.Events`), for no log is no turn, and an empty one
  would be turn 0.
- **`acpctl tee prefetch` fills an Azure confidential VM's VCEK cache**
  (`cmd/acpctl`). On `azure-sev-snp` it takes the report the host's vTPM
  holds and verifies it as the configured peer verifier would, pinned to
  this host's own measurement and to the boot its vTPM measured
  (ADR 0037), with AMD reachable: the VCEK of this chip at its TCB is
  then in `tee.peer.vcek_cache_dir`. Before, prefetch covered Compute
  Engine's families alone, and an operator who fills the certificate of
  every chip a custodian verifies before arming (`07_failover.md`) had
  no way to fill an Azure chip's but to run the daemon once.
- **A package of the unit tests is given 45 minutes, and the longest
  takes less** (`Makefile`, `.github/workflows/vault-gate.yml`). Under
  the race detector `internal/vault/redeal/replace` and
  `internal/vault/failover` took 1284 s and 1246 s of the 1500 s a
  package had on a CI runner. Forty-one tests of the second, which carry
  re-dealings through and spend their time on the processor, run at once
  after the others: on four processors of one machine its 440 tests take
  552 s, where they took 770 s one after another. `UNIT_TIMEOUT` is 45
  minutes, under the 75 of the job that runs the tests.
- **Decided anew: the operator's next policy goes on with the ring**
  (ADR 0044, decision 2, and with it 4 to 9; ADR 0042, decisions 8 and
  11; ADR 0045, decision 1; `formal/`). The ring was to begin again at turn
  0 under the next policy, on a chain of its own from generation 0; the
  entries of this release that say so say how it was until here. A policy
  stands thirty days unless the operator says otherwise, so every fleet
  comes to that day, and in it the loss of the primary lost the model to
  the fleet: from the start of the second custodian under the new policy
  until the first generation sealed under it was held and whole on other
  servers. The next policy names the ring it goes on with now, and the turn
  that ring is in. A turn's number is used once in a ring's life, and a
  turn has one chain under every policy it stands under: nothing is sealed,
  dealt or copied anew for a signature. The machines go over one after
  another while the model works, a question for a file of a copy calls them
  by their keys, which no policy changes (decision 7), and in the order the
  decision gives the ring can move by itself at every moment of the change.
  Part nine of the formal models has the later turn and the next policy so,
  in nine models where there were six: the set is 160 models and 1035
  verdicts.
- **A custodian's report names the ring as it names the rest** (`sagvd
  failover -report`, `internal/vault/failover`). `ring` had the names of the
  code — `Turn`, `Primary`, `Moves` — where every other name of the report
  is in small letters. It has `turn`, `primary` and `moves`, and a move its
  `turn`, `from`, `to`, `decision_id`, `continued` and `cause`. The
  fleet-ring kit reads them so.
- **A running fleet is changed by a signature** (`internal/genome/sentinel`,
  `internal/genome/copies`, `internal/vault/failover`, `internal/bootstrap`,
  `internal/console`, `cmd/sagvd`, `cmd/acp-bootstrap`; ADR 0044, decision
  2). `fleet.goes_on` in a policy names the policy its ring began under, by
  serial and digest, and the turn the policy takes the ring up in. The
  primary's sentinel goes on in the outbox it has: the next generation, its
  parent the last, the heartbeats numbered on. Where the outbox holds no
  generation of that turn it does not start. A custodian holds the policy to
  its own log before anything else. One that begins a ring where the log has
  one, has it in a turn it has left, or on another server than the turn's,
  is refused, and the refusal says what to sign in its place. A custodian
  releases what was sealed under the policy before, and a decision left open
  under that one binds it until the decision's life is over (`open_until` in
  `FAILOVER_DECIDED`). A server runs the turn over the model it has, and
  closes a restore that a move under the policy before left open. The chains
  of the turns before are tended closed, from the custodian's own copy; a
  machine of the reserve that comes in takes them from the dealers, and what
  a replacement made under the policy before is inherited. While the machines
  go over one after another, those under the next policy take the primary's
  heartbeats and generations from its server under the policy before: a
  question for a file of a copy (`sentinel.CopyQuery`) names the server and
  who asks by their keys, and no policy and no number. The screen counts
  the turns on, and shows a last move once there is one under the policy. A
  custodian's report says in which turn the policy took the ring up
  (`since`).
- **`vgconsole check` asks the fleet too** (`cmd/vgconsole`,
  `internal/console`; ADR 0046, decision 7). With the pass of a fleet and of
  no server it asked nobody, printed nothing and exited 0. Now it asks every
  machine that keeps the fleet's keys, all of them at the same time, and
  prints what the page draws; it exits 0 only when each proved itself and the
  custodians agree on where the model is. With no pass at all it fails. The
  view names the `turn` beside the `primary`: the operator signs the fleet's
  next policy with both (`acpctl failover issue --after-turn`,
  `--fleet-primary`). A check keeps, signs and brings no stop list, which is
  the open page's to do.
- **What stands in the way of a copy or a question is in the log, once**
  (`internal/shared/trouble`, `internal/genome/copies`,
  `internal/vault/failover`, `internal/vault/kms`,
  `internal/bootstrap/crosscloud`). A fleet server that could not reach the
  others said so at debug only, and one that could not keep a file of a
  copy — its disk full, or read-only — said so at every pass, every two
  seconds. Each is now said at the level the daemons run at, with its
  reason, when it begins and when it has become something else; and that it
  is over is said once. Where a reason reads otherwise at every try, three
  lines are said at once and then one a minute. A custodian's lines on a
  server or a custodian that gives it nothing have the whole reason: they
  were cut to the room a word has for one, 256 bytes, which the address took,
  said twice. The board keeps how such a reason begins and how it ends. Three
  lines that came without end under a fleet are bounded too: why no key is
  destroyed yet, whose reason has how old a server's statement is, and a
  refused question for a copy, a statement or a holding keep to the same
  three and then one a minute; and a custodian's own word is a line for what
  is new in it, not for every heartbeat it answers.
- **A fleet's policy outlives no certificate of its machines**
  (`internal/vault/failover`, `cmd/acp-bootstrap`, `cmd/sagvd`; ADR 0044,
  decision 2). A machine reads its certificates as it starts, and under a
  policy it may run to that policy's end. On the day one ends every other
  machine turns this one away, and machines made ready on one day have
  certificates that end on one day: the words reach nobody, the lease runs
  out, and the model stands with no move left to decide. A fleet server and a
  custodian of a ring now refuse to start under a policy that stands longer
  than a certificate they present, or an authority's beside it in the file,
  and name the certificate and both days.
- **The live tests are given 70 minutes, and the CI job that runs the
  tests 90** (`Makefile`, `.github/workflows/vault-gate.yml`). With
  seventeen scenarios of a ring the package takes 1920 s on an Apple M4
  Pro, past half of the 60 minutes it had.
- **The ring's record holds each custodian's audit log itself**, with the
  public key it verifies under (`scripts/hardware-test/fleet-ring`), and
  `check.sh` replays it by `tools/auditor`, which has nothing of the product
  in it: its events, their count and its tip are held to what the machine
  read. The record had the events as `acpctl` listed them, and the word of
  the run that the log was whole.
- **A deployment on Azure names four bulletins its chip is accepted
  without** (`deploy/azure/accept-without.txt`; ADR 0033, amended). By
  2026-12-25 no host of Azure's on our record showed the fixes of
  AMD-SB-3037, AMD-SB-3038, AMD-SB-3059 and AMD-SB-3061. The template of the
  Deploy to Azure button has a parameter for them, `acceptWithout`, with
  these four as its default, `deploy.sh` a flag, `--accept-without`, and the
  project's own runs on Azure read the same file. A name goes from there when
  Azure's hosts show its fix. A deployment on Azure that was configured by an
  earlier release needs the four in its configuration before this one admits
  its chips.
- Actions: `setup-go` 7.1.0, `sbom-action` 0.24.4, `docker/login-action`
  4.8.0, `codeql-action` 4.39.7, `golangci-lint-action` 10.0.0,
  `osv-scanner-action` 2.8.1, `sticky-pull-request-comment` 4.0.2,
  `scorecard-action` 2.6.0 and `cosign-installer` 4.1.4 (the pins Dependabot
  proposed in #248 and #256, committed by hand so that each commit carries
  its sign-off).
- **The worker's images stand on today's Python image** (`deploy/image` and
  `deploy/compose`, `acp-compute`): Python 3.12.16 and Debian's fixes up to
  2026-12-19, OpenSSL's, glibc's and zlib's among them. From 0.6.1 to 0.15.0
  they stood on the image of October, by a digest that nothing asked to
  move. Dependabot looks at the bases of all five images every week from now
  on, within the version each of them has, and each image says itself that
  it runs as the user 65532.
- **`go.etcd.io/bbolt` 1.5.1, `golang.org/x/crypto` 0.62.0 and
  `golang.org/x/sys` 0.51.0.** The one advisory the gate's osv-scanner
  ignored by id, GO-2026-5932 on `golang.org/x/crypto/openpgp`, is gone with
  the update: the package left the module, and `osv-scanner.toml` ignores
  nothing. This tree never imported it.
- **GPU settings that nothing reads are refused at start** (`gpu_policy` of a
  peer and of a verifier registry's entry; ADR 0021, amended). Under
  `evaluation: nras`, the default, NVIDIA's tokens are the whole verdict:
  `rim_service_url`, `rim_cache_dir`, `nvidia_device_root_path` and
  `nvidia_rim_root_path` were taken beside it and read by nobody, and so was
  an `ocsp_url` beside `revocation: off`.
- **`acpctl provision` refuses a flag about a chip that nothing would read**
  (`provision authority` as well): an AMD chain for a chip that is not AMD's
  (`--amd-cert-chain`, `--fetch-amd-chain`, `--own-amd-chain`,
  `--fetch-own-amd-chain`), Intel's cache for one that is not Intel's
  (`--pcs-cache-dir`), a chain both named and fetched, of which the named one
  was dropped without a word, and `--kds-url` where nothing is fetched.
- **`floor_source` says of each number of a floor whose it is**
  (`peer_detail`, `destination_detail`, the line of an opened session): the
  operator's under `sev_snp.tcb_floor` or `sev_snp.tcb_floor_by_variant`, the
  bulletins' with the one that prints it, and before them the floor a fleet's
  policy pins for the machine, where that raises one. 0.15.0 wrote
  `tee.peer.sev_snp.tcb_floor` for the whole of a floor, also where the
  setting stood in a registry's entry.
- **What a program writes whole is on the disk before it has its name**
  (`internal/shared/durable`; `cmd/sagvd`, `cmd/acp-bootstrap`,
  `cmd/acp-compute`, `cmd/acpctl`, `cmd/vgconsole`). The keys sealed to a
  chip, the people a console lets in, the stop list, a sealed model that
  another server sent and a person's passes on their computer were written in
  place, or beside and renamed, and nothing had them on the disk first: a
  power cut could leave the name with an empty file. One writer does it for
  all of them, and flushes the file and its directory. The rule that no key
  and no opened genome is written raw (`test/doctrine`, invariant 07) reads
  the three daemons' own commands now as well as `internal/`.

### Fixed

- **`make build` builds what is in the tree.** The rules for the binaries
  named the command's directory as their only prerequisite, and a
  directory's time does not move when a source file is edited in place,
  nor for any change under `internal/`. With a `bin/` left by an earlier
  build, `make build`, `make build-fips` and `make build-cross` answered
  that there was nothing to be done and kept the old binaries, and
  `make cli-reference`, which builds first and then asks each binary for
  its usage, wrote the reference of the old ones. The rules now ask the
  Go tool every time; it compiles nothing again that did not change. A
  fresh checkout — CI, a release — has no `bin/` and was never affected.
- **A job is counted before it is seen completed.** `sagvd` completed a
  job in its queue and moved the job's counters after it
  (`sagvd_jobs_completed_total`, `sagvd_release_decisions_total`,
  `sagvd_last_success_unix`), in each of the four ways a job ends:
  released, refused, denied at trust admission, aborted. Whoever polled
  `GET /v1/jobs/{id}` to the end and then read `/metrics` could find the
  job finished and not yet counted. The counters now move first. Seen as
  a test that failed under load, `TestDaemon_ValidationRefusesWhatTheGatePassed`;
  a test now holds the queue at the moment a job is completed and finds
  the counters moved and the job still running.
- **The Azure deployment reads the guest's serial log as bytes**
  (`deploy/azure/deploy.sh`, `deploy/azure/make-template.sh`,
  `deploy/azure/azuredeploy.json`). `az vm boot-diagnostics get-boot-log`
  decodes the log whole and stops on a character the console split
  between two writers — the guest's and systemd's, each printing `—` or
  `…` —, and `deploy.sh` read nothing after that: on 0.15.0's first run on
  Azure a byte 0xe2 at 166271 left it without the guest's record for
  thirty minutes, with the guest provisioned and running. `deploy.sh`
  fetches the log by the address `get-boot-log-uris` gives and decodes it
  with what does not decode replaced; the command the template's outputs
  give a person reads it the same way.
- **C63 has its anchor** (`VERIFIABLE-CLAIMS.md`). The custodians' record
  on hardware was the one claim with no `<a id>` above its heading, and the
  seven links to it — from the README, `docs/STATUS.md`, `KNOWN_ISSUES.md`,
  the operator's documents 06 and 07, and two in the register — opened the
  register at its top. A test of the tree holds every claim to its anchor
  now, and every link into the register to a place it has
  (`test/doctrine/claims_test.go`).
- **The Azure runbooks name the boot PCRs as the daemons take them**
  (`docs/operator/runbooks`, `docs/operator/08_upgrading.md`, ADR 0022,
  ADR 0037). For an image that runs IMA they told an operator who
  configures a host by hand to write `sha256:0-9,11-14` as
  `tee.vtpm_quote_pcrs` and `tee.vtpm_seal_pcrs`; a selection is a list of
  single PCRs, as tpm2-tools take it, and every daemon refuses a range.
  They give the value `acpctl provision` writes,
  `sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14`. The fleet-ring kit had taken
  the short form from them, and its first run in three clouds ended at the
  Azure server's configuration; what the kit writes for every family of
  chip now goes through the programs' own tests.
- **A custodian of the ring renews its word beside its work**
  (`internal/vault/failover`, `internal/genome/sharekeys`, `cmd/sagvd`).
  Under a fleet the primary goes on only while its custodians' words
  answer its newest heartbeats, and a word was said by a pass of the
  custodian's keeper alone, at its end, on the custodian's log: the
  lease stood in line for whatever the custodian did there and in the
  re-dealings of its set, whose keys each go to the chip and its vTPM
  and back. In the run that replaced custodian 3 on machines and passed,
  a custodian gave no new word for 9.9 s; the sentinel had halted when
  every custodian's word paused for 10.8 to 12.3 s. What a pass finds
  the word to say now stands until the next one, and a renewal beside
  the passes gives it again for each newer heartbeat, the operator's
  stop list read anew: it takes no log, no key and nothing of the
  re-dealings. It vouches for no longer than the policy holds a silent
  custodian there, a word taken back is not renewed, and a custodian
  that has left its tending — as it does before it decides on a failover
  — renews none. While an act holds the log, the custodian copies the
  chains the log last had it copy: the heartbeats go on coming.
- **The cross-cloud keys are unsealed once, where a command starts**
  (`cmd/sagvd`). Every act on a custodian's audit log — each record of
  its keeper, of its hearing and of its re-dealings, and each reading on
  after a failover put something there — opened the cross-cloud
  materials anew, and each opening unsealed two keys: the audit-signing
  seed and the transport's client key. The custodians of the run that
  replaced custodian 3 sealed them to their chip and their vTPM; what
  read their logs beside the acts found a log held longer than a second,
  again and again, a custodian's word to the sentinel came up to 77 s
  apart against a lease of 20 s, and the ring moved three times off live
  servers. As ADR 0023 has a daemon's keys — in memory while it runs,
  unsealed at start, zeroed on exit — `sagvd failover` now unseals both
  where it starts and holds them with the authority's keys: every act
  opens the log with them and unseals nothing, the standby and the
  fleet are asked by the one transport, and the audit key is zeroed when
  the command ends. A key that does not open is known at the start. The
  commands of one act, `sagvd crosscloud restore` and `sagvd crosscloud
  confirm`, unseal theirs for that act and zero them after it.
- **A log that cannot be read is not read as an empty one**
  (`internal/audit/chain`, `internal/vault/failover`, `cmd/sagvd`). The
  persistent audit chain answered a store it could not read with no
  events (`Events`), and with an index out of range (`EventAt`), and its
  readers took that for what the log holds: on such a log a failover
  policy read as one that had carried out no failover, an operator's stop
  list as no older than the newest the log had applied, the progress of a
  ring as none, and the console as having put no stop list in force — the
  serial under which it refuses an older one. A closed store is such a
  log. Both now answer with the store's error, and so does the executor's
  `Config.Events`; every reader in the product takes it for the error it
  is, and decides nothing on a log it did not read. A fault of a share is
  recorded even when the log does not say whether it is on it: twice at
  worst, and never not at all.
- **A server holds an idle connection longer than the machines that ask
  it** (`internal/shared/idle`; `cmd/sagvd`, `cmd/acp-bootstrap`,
  `cmd/vgconsole`, `internal/genome/sentinel`,
  `internal/observability/health`, `internal/shared/awskms`,
  `internal/shared/tee`). The custodians' server named no time for a
  connection that carries nothing, and net/http held one for the server's
  ReadTimeout, 10 s; on servers the custodians asked each other every
  10 s, on a client that held a connection for 90 s. A question written
  on a connection as the other's server let go of it ended in EOF, and
  net/http does not send a POST again once it was written: in the run
  that replaced custodian 3, five questions of the custodians ended so,
  and a statement of a release posted to a fleet server, which held an
  idle connection for 60 s, on a client that held one with no limit.
  Every server of the product now holds an idle connection for
  `idle.Server`, 2 min; every transport it makes holds one for
  `idle.Asker`, 30 s, or none; net/http's own transport holds one for
  90 s. The doctrine tests hold every server and every transport of the
  product to it.
- **A custodian's word keeps its pace while a round of a re-dealing
  waits** (`cmd/sagvd`, `internal/vault/failover`; ADR 0042, decision 8;
  ADR 0045, decision 2). A custodian took its rounds after a pass of its
  keeper, and its next pass once the rounds were over; a round waits for
  a member as long as the policy's time for an answer, a sixth of the
  time after which a silent custodian is held lost. Under a fleet the
  word a pass makes answers the newest heartbeat of the turn's sentinel:
  on servers, while custodian 3 was replaced and a member of the
  re-dealing answered slowly, the custodians that stayed gave no new word
  for a minute, the sentinel of the turn halted, not heard, and the ring
  moved. While a round waits for the others — and while a custodian waits
  for the lineage of its set, for the others' word on one it holds lost,
  for the copies of the chains its dealers keep — the keeper's passes now
  go on, a poll apart, in the same goroutine (`failover.Meanwhile`): what
  a round reads of the keeper it still reads when no pass does. A test of
  the ring replaces a custodian while the machine of the reserve is held
  still, the time for an answer longer than the lease; as first built its
  sentinel halted.
- **A release the operator's stop comes at closes a move of the ring**
  (`internal/vault/failover`; ADR 0045, decision 7). A stop that came
  between a custodian's look at the list and its release had the release
  refused, and the refusal was taken for final: the custodian's run
  ended. Under a fleet the decision is now closed as one the stop came
  in the middle of, and the turn is still to be moved.
- **The keeper a custodian's failover holds by reads the log**
  (`cmd/sagvd`). It was made with no log to read, and under a fleet a
  keeper holds its turn to the log when it is made: an empty log is turn
  0, and a decision of a custodian of the ring in turn 1 ended its run.
  It reads the log through the failover's handle, and writes nothing
  there.
- **A holder keeps each chain, and its heartbeat, on runs of their own**
  (`internal/genome/copies`, `internal/bootstrap/crosscloud`; ADR 0044,
  decision 7). On the ring as built, with the primary of a turn
  destroyed, a holder's questions for files of its chain waited out the
  transport's timeout there, and the newest heartbeat of the sentinel the
  move went to reached a custodian's copy too late for its lease: the
  sentinel halted before it sealed the generation that does the move.
  Each chain's heartbeat and its other files are now taken on runs of
  their own, and a server gives one asker, of a chain, one file at a time
  and the chain's heartbeat beside it.
- **A copier makes the place of the copy it keeps**
  (`internal/genome/copies`). A fleet server's copier wrote the files of
  its copy of another server's chain into the directory its host named
  for that chain, and nothing made that directory: as built, the server
  would have kept no such copy. The ring's drills made it themselves. The
  copier now makes it at its first pass over the chain, a directory of the
  holder's alone; one it cannot make is said in the pass's report, and
  nothing of the chain is asked.
- **The hand's tests give a process that stops when asked the time to say
  so** (`internal/bootstrap/hand`, tests). A grace of 300 ms between the
  ask and the kill was less than a busy machine takes to run a process's
  trap, and a commit's run read that as a process that did not say it
  was asked. The rig's grace is three seconds, with its reason beside it;
  no rule of a test changed.
- **A custodian no longer comes to the standby again, in the last moments
  of its decision, for what the standby let go at the end of its own
  count** (`internal/vault/failover`). The standby holds a custodian's
  share or refusal from its answer to the handshake for what the decision
  had left when the custodian gave it, so its count ends before the
  custodian's decision does, by the time between the two. A custodian
  took a standby that held nothing of it in that gap for one started
  again, and came again: a handshake, and a refusal or a share the
  standby did not take, went on its record, and the close of its decision
  named that come-again's failure instead of its refusal. The live suite
  met it once in a full run
  (`TestLiveCustody_ASpoiledShareIsNamedAndTheOthersRestore`: the look
  fell 7 ms before the decision's end). A custodian now comes again — with
  a share the standby lacks, a refusal it does not count, or to a standby
  that names no key — only while the standby must still hold what it last
  gave, by a bound it takes from its own clock (`heldUntil`: the release's
  start, and what the decision had left at its end less the millisecond
  the open time is counted down by); what the standby held comes with the
  custodian's next decision. ADR 0042 says so. The tests widen the gap to
  300 ms, and hold a refusal, a share and a standby that names no key to
  it.
- **A fault found at a failover is on a custodian's log once**
  (`internal/vault/failover`, `keeper.go`). A share that does not open is
  recorded by whichever finds it first, the custodian's keeper at a pass
  or the custodian itself when it opens its envelope at a failover. The
  second kind is recorded with its reason whole, and a keeper that came
  after read that reason as another than the one a word carries: it
  recorded the same fault a second time, and one started again after it
  would have put a reason longer than a word takes into the custodian's
  word. The keeper now reads a fault back with the reason as a word
  carries it.
- **A server is let in again after its time on another's list ran out**
  (`cmd/sagvd`). For a move from the console the target lets the source in
  for an hour. A console that ended before it took the source off the list
  left its entry there, and the invitation of the next move was answered
  with that entry, whose time was over: the source was told it was in, and
  each of its requests was refused. A new invitation now takes the place of
  an entry whose time has run out.
- **An alarm a custodian declined is decided anew once it may be**
  (`internal/vault/failover`, `cmd/sagvd`; ADR 0044, decision 5). Under a
  fleet a custodian declines an alarm under the operator's stop, while a
  decision closed early still binds it, and with no server to go to. It
  then made its watch of the turn anew: it looked at nothing for a round
  of its board, counted the primary's silence from the start, and only
  then came to the alarm again. On machines in three clouds it decided 42 s
  after the life of the closed decision had run out, with 17 records of
  the one alarm declined on its log. The watch of a turn is one now, from
  the custodian's coming into the turn to the end of it. An alarm is on
  the record once for each thing it was declined for, and is decided anew
  within a poll of the end of that: another stop list in force, the life of
  the closed decision over, a server in the custodian's order again.
- **A restore that ended with its decisions is done anew for the
  decisions open then** (`internal/bootstrap/restorer`,
  `internal/bootstrap/fleet`, `internal/vault/kms`,
  `internal/vault/failover`, `cmd/sagvd`; ADR 0045, decision 7). The
  custodians of a turn do not decide in one moment, and a server destroys
  what it restored once the last of the decisions its key came under has
  ended and it did not go on. A custodian that had decided anew shortly
  before, on the same alarm, confirmed that restore under its new decision
  and lost it moments later: it waited for a server with nothing left to go
  on from until that decision had run out as well, 15 minutes by default;
  and a key that came to the server in those moments was taken for the one
  it had, and went with it. A server now tells of a restore only while the
  decisions it came of live, and restores a key given under newer ones
  anew, with a receipt of its own. A custodian that waits for its server to
  go on asks it whether the restore it confirmed stands, and brings its
  share again under the same decision when it does not.
- **A move that comes to nothing on its server goes to another**
  (`internal/vault/failover`, `internal/vault/kms`, `internal/bootstrap`,
  `cmd/sagvd`, `cmd/acp-bootstrap`; ADR 0044, decisions 4 and 5; ADR 0045,
  decision 7). Under a fleet a restore that failed on the server a turn
  went to, a verdict of its gate below the one the policy releases on, or
  a server that did not prove itself ended the custodian's program. A
  server that took no share, or whose hand could not go on, was waited out
  for the life of the decision and then chosen again, as the best by the
  board, for as long as it stood so and with others ready beside it. A
  custodian now leaves such a server: at once on what the server's TEE
  signed, and one that takes no share after `fresh_seconds`. The server
  lets go of a key whose restore failed and gives the shares up. The record
  that closes the decision names what the move came to there
  (`server_fault` in `FAILOVER_NOT_COMPLETED`), the turn is decided anew at
  once, and that server is left out of the custodian's choice for as long
  as a decision lives. No answer that nobody signed ends a custodian's run.
  On the built programs, with one custodian of three gone, the two others
  left a server whose gate could not run 0.27 s after they had decided for
  it, and had decided for the next within 0.06 s.
- **A server the operator withdraws in the middle of the move to it does
  not go on** (`internal/vault/failover`; ADR 0045, decision 7). A stop
  list that revoked the measurement of the server a move was going to, and
  not the primary's, came to that server's sentinel in the words that let
  it go on. It sealed one generation, then halted on the list: the ring was
  in the next turn on a server that stood stopped, and the custodians
  decide no move while such a list is in force. They now confirm no restore
  on that server and give its sentinel no word, and the turn goes to
  another.
- **A turn of the ring begins with what was restored**
  (`internal/genome/sentinel`; ADR 0044, decision 2). A move is done
  by the first generation the new server's sentinel seals in its turn,
  and the sentinel sealed nothing while the state was what the server
  had restored. A model that trains ended its move with its first new
  state, minutes after it was at work again; the server lost in
  between, the custodians waited its decision out. A model that only
  answers changes nothing: its move was never done, its server stopped
  it and destroyed what it had restored when the decision's life ran
  out, and the ring took it to the next server, and the next. The
  sentinel now seals what was restored as the turn's first generation,
  under a key of its own, as soon as its custodians hear it. One of
  them whose word is missing then is waited for, a quarter of the lease
  and no longer, so that its share goes to a key it holds.
- **After a move the copies wait for no server that is gone**
  (`internal/genome/copies`; ADR 0044, decision 7). A holder of a chain
  of a later turn asked, at every pass, for the generation before the
  chain's first: it did not know where the chain begins. No server has
  that generation in that chain, every server was asked for it, and the
  one the ring had just left did not answer: each pass waited for it, ten
  seconds, before the shares and the bundles of what is new. So a
  custodian recorded a move some ten seconds after the new server had
  gone on, and every copy of its chain lagged as much, for as long as the
  old server stayed gone. The custodians' words beside the shares say
  where the chain begins, and nothing before it is asked for. The first
  heartbeat of a new turn waited in the same way: the server that writes
  it is now asked beside the others, not after them. And a holder whose
  copy was behind when the primary was lost asked that server first for
  every file: a server that gave no answer is now asked after the others,
  until it answers again.
- **A chip whose maker is slow to answer holds up no other**
  (`internal/shared/tee`; ADR 0018). The verifier of AMD SEV-SNP reports
  held its lock while it asked AMD for the certificate of a chip it did
  not know, up to forty seconds, and the reports of every other chip
  waited for that. A certificate is now asked for with no lock held, and
  once, however many reports of that chip wait for it. And a verifier of
  Intel TDX quotes with no `pcs_cache_dir` asked Intel for two documents
  at every quote: it now keeps them in memory while they are current,
  each still checked like a fresh one on every use.
- **A machine that is gone holds up no other in a ring**
  (`internal/genome/sentinel`, `internal/vault/failover`,
  `cmd/acp-bootstrap`; ADR 0042, decision 4; ADR 0045, decision 5). The
  primary's sentinel asked its custodians for their words one after
  another, and waited ten seconds for one that did not answer. With two
  of five gone a round was as long as the lease, and the primary stopped
  the model, not heard, though three custodians were there and heard it.
  Each custodian is now asked beside the others. A server's view of the
  ring asked the other servers in a row too, and learned of a move ten
  seconds late for each that was gone: it now looks at each beside the
  others. The operator's stop is acted on as soon as a custodian's answer
  brings it, not at the sentinel's next look at the model, and a fleet
  server's sentinel asks every two seconds where `ask_every_seconds` says
  nothing; it was five.
- **The ring's kit says why a chip could not be read**
  (`scripts/hardware-test/fleet-ring`). A run on machines ended with
  "custodian-3's chip could not be read" and nothing else: neither the
  package manager's last word nor the vTPM's was kept, and a host whose
  chip is of a product the kit has no chain for ended the run in the same
  way. Such a host is now given up and another asked for; any other
  failure still ends the run, with its reason in `steps.txt`.
- **A server whose disk hangs stops its model when its lease runs out**
  (`internal/genome/sentinel`; ADR 0045, decisions 3 and 5). The hand
  learned that the lease had run out from the sentinel's run, at that
  run's next look at the model. Held up by a disk that did not answer, or
  by a state that took long to seal, the run said nothing, and the model
  answered until the heartbeat timeout and its own grace after it, when
  the custodians already move it to another server. The hand now reads the
  lease and the stop at each of its looks. The operator's stop is in force
  at the sentinel when an answer brings it, and in its outbox after: it
  used to wait for the disk, and a list that could not be written was not
  taken.
- **A server's model ends with the daemon that runs it**
  (`internal/bootstrap/hand`; ADR 0045, decision 1). When the daemon of
  a fleet's server was killed, crashed or stood still, nothing stopped
  the processes of its model: the model answered on with no sentinel,
  and after the heartbeat timeout the custodians moved it to another
  server beside it. Each command of the model now runs under a guard, a
  process of the daemon's own program between the two, which kills the
  command and whatever it started once the daemon is gone, or has not
  looked for half of the heartbeat timeout. On Linux a stop now also
  reaches the processes that left the command's group, as the workers of
  a training launcher do: they used to run on.
- **Chips of several AMD product lines verify side by side**
  (`internal/shared/tee`, `cmd/acpctl`; ADR 0024, amended). A cloud
  gives a machine the host it has, and the machines of one fleet stand
  on processors of more than one generation; `amd_cert_chain_path` held
  the chain of one product line, so the reports of the others were
  refused. It now holds one chain of each line that is accepted, which
  `acpctl tee fetch-amd-chain --product milan,genoa` writes as one file,
  and each chip is held to its own line's.
- **A chip's certificate is held to its report** (`internal/shared/tee`;
  ADR 0024, amended). The certificate a report is verified under was
  held to AMD's root, and not to the chip, the firmware and the time: a
  wrong or damaged file in `vcek_cache_dir` had every report of its chip
  refused and was never asked for anew, and what AMD's service gave was
  kept whatever the report it was asked for was worth. It must now be of
  the chip and of the TCB the report names, in its validity, and is kept
  once a report has verified under it.
- **Turin, Turin Dense, Bergamo and Siena chips are asked for as AMD's
  service has them** (`internal/shared/tee`). A Turin's certificate was
  asked for with a Milan's identity and parameters, and the reports of a
  Turin Dense, a Bergamo or a Siena were of no product line at all,
  though their TCB floors were on record.
- **An intermediate that AMD has revoked is refused**
  (`internal/shared/tee`; ADR 0024, amended;
  `docs/compliance/sev-snp-tcb-floors.md`). AMD revoked the first
  intermediate of its Genoa line on 2022-10-31, and a chain through it
  would have been accepted. The binary now carries what AMD's revocation
  lists name, as it carries AMD's roots, and refuses such a chain with a
  route to AMD or without.
- **A check that cannot read what it checks fails** (`scripts/`). The
  terminology, licence header and records checks printed PASS where the
  list of files could not be made, the first and the last also where a
  file could not be read, and the sign-off check for a range of commits
  git does not know. Each now fails and says so.
- **The commands' help says what a ring takes** (`acpctl`, `sagvd`,
  `acp-bootstrap`, `acp-compute`, `vgconsole`). `sagvd failover` told of an
  outbox that a custodian of a ring is not given, `acpctl` left out
  `sentinel arm` and three more, `acp-bootstrap` three of its routes, and
  `vgconsole` had no help. A daemon's command asked for its help no longer
  ends as a failure on the log. `docs/reference/cli.md` is held to the
  programs' own words by their tests, and has `acp-keygen` and `vgconsole`
  too.
- **A machine that came in destroys what it was dealt of the chains before**
  (`internal/vault/failover`, `cmd/sagvd`; ADR 0042, decision 11). A machine
  of the reserve that came into its place under a later policy than a
  chain's is dealt shares of that chain's generations, and it counted none
  of them: they stayed on it when the others destroyed theirs by the
  policy's count. It destroys them by the same count now. v0.15.0 has the
  fault, with one standby.
- **A machine named in the reserve again waits to be asked in**
  (`cmd/sagvd`). A replacement that came to nothing left the machine it had
  asked in with that re-dealing. Named in the reserve again by the
  operator's next policy, the machine took the place at its start, with
  nobody asking it. A place in the set is of the policy it was given under
  now. v0.15.0 has the fault.
- **What a server sealed that was lost before its move was done goes by the
  count** (`internal/vault/failover`; ADR 0044, decision 8). A server a move
  went to can seal the turn's first generation, and be lost once the
  custodians took their shares of it and before any of them has the move as
  done. The turn goes to another server, and no keeper counted what the
  first one had sealed: its shares stayed. The keeper of a turn counts the
  chains of every turn up to its own now, by what the custodian's log says
  of each generation.
- **A server that reported a compromise stays out under every policy of the
  ring** (`internal/vault/failover`; ADR 0044, decisions 4 and 6). It was
  left out of the custodians' choice under the policy its report was made
  under, and the next one, signed because its time had come, let it in
  again. The report counts under every policy the ring goes round under now,
  by the custodian's own log and by its own copies of the chains. It is of
  the sentinel by its key: a server the operator trusts again is named with
  a new one, and a new image, machine or arming alone takes no report back.
- **A holder of copies waits for a server that is gone once**
  (`internal/genome/copies`, `internal/bootstrap/crosscloud`,
  `internal/vault/kms`, `cmd/sagvd`, `cmd/acp-bootstrap`; ADR 0044, decision
  7). A holder's two runs over a chain could ask the new primary at one
  moment, for the chain's compromise report and for the shares of a
  generation, and the server refused the second. The holder took the refusal
  for silence, put that server after the ones that were gone, and waited for
  each of them for as long as a request may take, thirty seconds by default,
  for one file after another. In a drill one custodian of three stood 41
  seconds so after a move the other two had done, closed its decision as not
  completed and raised a false alarm. A chain's heartbeat and compromise
  report are counted apart from its other files now, and a refusal is an
  answer. A server that has not begun to answer within the rule's lease is
  waited for no longer, and for three times as long as it cost is asked for
  nothing but the heartbeat of its own chain.
- **A policy put back is refused from the first start under the next one**
  (`cmd/sagvd`, `internal/vault/failover`). A host records its start under a
  policy (`POLICY_IN_FORCE`), and refuses one of a lower serial from then on,
  however quiet it was under it. The record was made at the first alarm, and
  not at the start: a host that had met no alarm under the newer policy, and
  taken no share, took the older file for its policy again. The one release
  authority, a custodian, a machine of the reserve and a custodian of a ring
  put it on their log as they start, once the policy is found to stand there.
  v0.15.0 has the fault.
- **The help of `genome seal`, `genome gate` and `provision` names every flag
  they take** (`cmd/acpctl`). `genome seal -h` ended in `[...]` for five of
  its flags, `--json` among them, which guide 06 has a person use, and `genome
  gate -h` did not name `--timeout`. The help of `genome seal` also called the
  bundle it writes v3: it writes v4 (ADR 0030). `provision -h` showed its
  forms and no flags, and named `-h` as the place to find them; those of the
  form for one host stand below it now. `test/doctrine` holds every command
  that writes its own help to the flags it defines.
- **A share does not come again to a server whose restore failed**
  (`internal/vault/failover`; ADR 0044, decision 5). A custodian asked a server
  first whether its restore is done, and then what it holds. Where the restore
  failed between the two questions, the server held nothing any more, and the
  custodian brought its share again, only to have it given up a moment later.
  What the server says of itself is asked first now, and what its TEE signed
  after it, before a share is brought.
- **A custodian's log is not closed while somebody reads it** (`cmd/sagvd`).
  A custodian's board, its copier and its console take its log beside a
  failover through the handle the failover has it open by. When the failover
  ended it closed the log, whoever was at it: a reader found it gone, and in
  the moment between two instructions the program would have ended. The
  handle is taken back before that, once nobody is at the log through it.
  The race detector named it on GitHub's machines, where the branch was tried
  before its pull request.
- **A lost primary's last heartbeat reaches the custodians at once.**
  (`internal/genome/copies`; ADR 0044, decision 7.) In one of the nine moves
  the ring made on machines of three clouds the custodians decided 53 seconds
  after the primary's last heartbeat; in the other eight the first of them
  decided after 30 to 32, under a timeout of 30. The primary was lost with
  questions on their way, and a holder asked the other servers for its
  heartbeat only once its own question had run out: after up to the rule's
  lease, 20 seconds. The last heartbeat went then from the server that had
  heard it to another, and from that one to the custodians, who count the
  silence from the last heartbeat that comes to them. The others are asked now
  as soon as the answer is late by one pass, all of them, and the newest is
  kept.
- **A Turin Dense chip is known by its own CPUID** (`internal/shared/tee`).
  The table had it as model 0x10 of family 0x1A, where AMD's signature
  00B10F10 spells model 0x11, so a genuine one was refused as a chip not on
  record. No such chip has been on ours. The seven chips of the table are now
  made from the signatures AMD prints.
- **An operator's `tcb_floor` speaks for the components it names, and for no
  other** (`internal/shared/tee`; ADR 0033, amended). One that named the SNP
  firmware alone took the bulletins' microcode away with it, and the
  microcode was held to nothing; the other way round it was the same. The
  components it does not name now stay with the bulletins, and one it names
  below them still has to be said with `accept_below_bulletin`.
- **`acpctl tee prefetch` reads this host's chip under the policy its
  configuration names** (`cmd/acpctl`). It held the chip to the default
  policy, whatever `tee.peer.sev_snp` said, and so ended with a refusal on a
  host whose peers accept its chip under theirs. It reads the whole of
  `tee.peer` as the daemons do: a name they do not have, one given twice, a
  setting the peer's kind of TEE does not read and a Verifier outside are
  refused.
- **A worker holds an authority that has a GPU by the policy an authority
  holds a worker to** (`cmd/acp-compute`; ADR 0021, amended). Its own copy of
  `gpu_policy` was older than that decision's amendments: it refused
  `evaluation: own`, `revocation` and `ocsp_url`, which `sagvd` takes. Both
  read one type now.
- **`identity` prints the policy the daemon's verifier holds its peer to**
  (`cmd/sagvd`, `cmd/acp-compute`), with `min_reported_tcb`, which it left
  out. It had read the configuration a second time.
- **`acpctl tee cache-status` finds the cache of NVIDIA's manifests**
  (`tee.peer.gpu_policy.rim_cache_dir`). It looked for the directory under a
  name no configuration has, and said nothing of what is in it.
- **A release stops at a command that fails inside a pipe too**
  (`.github/workflows/release.yml`). The job that builds and signs named no
  shell, and GitHub then takes a pipe for good when its last command is: a
  console's application that was not there would have been left out of the
  release, and the packing of the worker and the list of the provenance's
  subjects would have gone on from half of what they read. The job names its
  shell now. A test runs the step that takes the applications in without each
  of them in turn, and with a program in each that is not the one built here
  (`test/doctrine`).
- **Intel's service not answering is told from a report that is not genuine**
  (`internal/shared/tee`). AMD's was already: a verifier that could not ask
  marks its refusal so, and a custodian then asks again and sets no generation
  aside for it (ADR 0042, decision 6). No connection to Intel's service, an
  answer cut off, and its statuses 429 and 5xx are marked the same way now,
  and the Return Path's daemons refuse as they did. So it was in v0.15.0.
- **The dashboards draw what the daemons count** (`deploy/grafana`). Three
  panels of the daemon's overview, sessions opened, handshake failures and
  jobs submitted, asked for names that no daemon gives, and stayed empty; so
  did two of the TEE overview, for sealing, which nothing in the product
  counted: those two are gone, with their numbers. The page's command for
  Grafana's API sent an empty dashboard, and its alert on the rate of
  attestation errors fired on any error. A test holds every number that a
  dashboard or an operator's page names, with its labels, to the daemons'
  code, and the operator's list of them (`docs/operator/04_observability.md`)
  to all that they count. So it was in v0.15.0.
- **`vg` on a button's host reads the audit log as its page says**
  (`deploy/{gcp,aws,azure}/guest.sh`). `vg events` printed the first events of
  the log and prints the last ones now, `vg events 0` all of them;
  `vg verify`, `vg audit` and `vg events` started both services after the
  read, also where somebody had stopped them, and start again what ran.
  `acpctl audit query` says how many matching events it did not print: asked
  for every key release, it gave the oldest hundred and no word of the rest.
  `acpctl provision` says, once the key files are sealed, that the authority's
  keys have no other copy, and how to keep one (`--skip-seal`). A test runs
  `vg` itself and holds it to the first two. So it was in v0.15.0.
- **Two servers may hand each other a model at one time** (`cmd/sagvd`, the
  console's moves). Each held its door for the whole of its own move, and the
  two waited for each other until the move's limit of six hours. No arrival
  waits for a move now; a server hands over one model at a time, and says so
  to whoever orders another. What a transfer left when the daemon was cut off
  is removed at the next start, and a server whose configuration names no
  `genome.bundle_dir` takes no model in, where it wrote it into its working
  directory. A move whose end could not be put on the record was answered as
  one that had failed, with the model and its key on the new server: it is
  answered as done, and says what is not recorded. So it was in v0.15.0.
- **A move may take the time it is given** (`cmd/vgconsole`, `cmd/sagvd`; ADR
  0039, amended). The target let the source in for one hour, and the model's
  key goes last: a model that was longer on its way arrived, and its key was
  refused. The source is let in for seven hours now, as a move may take six,
  and a new code gives it a new time where an older place of it still holds.
  So it was in v0.15.0.
- **A move goes on without its page** (`cmd/vgconsole`; ADR 0039, amended). A
  page waited for the whole move in one request and asked nothing meanwhile,
  and the application goes after twenty minutes in which no page has asked
  anything: in a browser it left in the middle of a move that took longer, and
  the move ended there (0.15.0). A page that was closed or loaded anew ended
  it as well, and until it was over every button was shut, the emergency
  stop's among them. The application carries the move out now, with the
  restore check on the new server, and does not leave before it is over. A
  page asks how it goes, one that is opened later goes on from there, and the
  stop can be pressed at any time. How the move ended stays on the page until
  the person closes the note, and a move that the application did not live to
  see the end of is told as cut off when it is started again. A page whose
  application has ended says so. A window that has a fleet and single servers
  leads from each of its two pages to the other, and marks what waits for the
  person there. When a move is over the application takes this one source off
  the new server's list, and no longer every server on it.
- **One damaged file keeps nobody from the other servers** (`cmd/vgconsole`).
  A server's file in the application's directory that did not read, or did not
  suit it, ended the application before it had opened a page. That server is
  named on the page now and the others are there as ever; its pass, opened
  again, brings it back. A copy of a server's file, left beside it under
  another name, could take that server's place, with the address and the
  people of another day, and is not read. `vgconsole check` says what it could
  not open, and exits 1. So it was in v0.15.0.
- **The page's line on the last restore check is of that check**
  (`cmd/vgconsole`). It was put together from the last sixty-four records of
  the server's journal, whatever jobs they were of. Where several ran at once
  it could show the comparison of another job, and say that the check had
  taken no time: so for 24 of the 72 checks in this repository's journals of
  six parallel runs. It goes by the request and the session of the check
  itself now, back to its first record, and what the journal does not say is
  left out. So it was in v0.15.0.
- **The window and a move tell a silent service from a false server**
  (`cmd/vgconsole`, `cmd/sagvd`; ADR 0039, amended). Where the service of the
  chip's maker did not answer, the page said that the server had not proved
  itself and was not to be trusted, and a move was refused as to a server that
  is not genuine. The page says that the server cannot be checked now, and the
  source answers `target_unverified`. A refusal by the server is told as one,
  and no longer as a server that does not answer. So it was in v0.15.0.
- **A machine of the reserve is silent by the rounds it left unanswered**
  (`internal/vault/failover`; ADR 0042, amended). A custodian that replaces
  another counted the silence of the machine that comes in by the clock, over
  a time in which nobody asked it: after a stop, a failover or a pause longer
  than the policy's `lost_seconds` a machine that was there was gone past, and
  the next one of the reserve was used up. Silent are three rounds in a row or
  more now, the last of them more than that time after the first. So it was in
  v0.15.0.
- **The weekly mutation run asks the tests something** (`scripts/mutation.sh`,
  `scripts/mutation_floors.txt`, `make mutation`,
  `.github/workflows/mutation.yml`). It changes one small place in the code of
  the packages that signatures, keys and the audit log rest on, asks their
  tests whether they notice, and does the same with the next place. Its tool
  refused an argument that the make target gave it, a pipe hid that, and every
  run from 20 September to 27 December 2026 was green within a minute, over
  nothing. A package whose tests were asked nothing now fails the run, and so
  does one that notices less than its floor. The operator's stop is asked
  about too, and the four files that every verdict on an AMD chip goes
  through. What went unnoticed was gone through, change by change. In the first
  true run that was 190 in five packages: 116 have a test now, 12 stood on
  lines that have been written anew since, and 62 change nothing that a test
  could see (`docs/testing/mutation_testing.md`). A second run found 15 more
  there, and 14 have a test. A program of our own asked about each number and
  each sign in the code of the operator's stop and of the person's
  application: of 349 changes 102 had gone unnoticed, and 74 have a test now.
- **A verdict that the receiving side does not know is no pass**
  (`internal/recvvalidator`). Beside a fail and a conditional fail it took
  every other operational verdict for a pass. None of our programs has this
  package in it.
- **The button for Azure says what is wrong with a host it cannot use**
  (`deploy/azure`). Azure chooses the host of a confidential VM. With firmware
  so old that the chip's report is below version 3, a host does not say which
  chip it has, and the verifier refuses such a report. The guest stopped there
  and said only that the chip's product could not be read. It says what the
  host is now, and to deploy again, as it does for a host that lacks a fix of
  AMD's.
- **The lab starts by the steps of its own page** (`deploy/compose`,
  `Makefile`). `make demo-up` had the keys made each time, and `acp-keygen`
  writes over none: after `make demo-certs`, and at every second start, it
  stopped there. They are made once now. On Linux the containers ran as a user
  who could neither read the genome's key nor write the audit log; they run as
  whoever starts them. A new workflow, `images`, goes through the page's steps
  whenever an image, its base, the lab or the worker's runtime changes, and
  then once more with the images that a release makes.
- **What cannot be read is not told as something that is not there.** A job
  whose bundle, key file or escrow envelope was closed to `sagvd` was refused
  with "is not in genome.bundle_dir". A person whose pass the server could not
  read on its side was told that it was used already, and to ask for a new
  one. A server that could not read where it keeps its sealed models said that
  it had none. `acpctl tee cache-status` called a cache that it could not read
  empty. A custodian whose own copy of a bundle did not read held the restore to
  the seal record alone, and said nothing of it. Each says now that it could not
  read it, and the reason stands in the daemon's log or in the command's answer.
- **What a server could not do for a person at its console is in its log, with
  the reason.** The page told them to ask their IT department, and the log had
  nothing for IT to go by: where the disk did not take the list of people or a
  new pass, where a used pass could not be removed, where the audit log took no
  record, and where the journal could not be read. So it was between custodians:
  one whose TEE made no report for another's question had nothing of it in its
  log, while the others came to hold it lost, and one that could not make the
  key it was asked for told the other that the question was not taken. And a
  sealed model that did not fit on the new server's disk was told as a file that
  had not arrived whole. A list that was in its place, and that the disk did
  not say to keep, was told as one not written: it counts now, and the log says
  that a power cut may undo it. Where the disk did not take the list, a pass
  was used up though nobody had come in by it: it stays good now. In 0.15.0, the
  first release with a console.
- **What cannot be looked at is not written over.** A look that failed was
  taken for nothing there. A console that could not look at its certificate, as
  where that was a link to a disk not mounted yet, made itself another and
  wrote over the key of the one it had: no pass that was made before would have
  let anybody in again (0.15.0). `acpctl genome seal` and `acpctl recover`
  refuse to overwrite a file without `--force`, and went on where they could
  not tell whether one was there, or found a link that leads nowhere;
  `acpctl provision` took a directory that it could not list for an empty one,
  and `acpctl sentinel arm` an outbox for one that no sentinel had run in. So it
  was at the closing of a segment of the audit log, with the keys of a custodian
  and the records of a sentinel. A name is free now only where the system says
  that nothing is there. A server whose key of the emergency stop was a link that
  led nowhere gave the stop to the next owner who joined (0.15.0): it is
  somebody's now.
- **A destination looks again at a bundle that it could not read.**
  `acp-bootstrap` took a bundle in `genome.bundle_dir` that it could not open
  (a file closed to the daemon, too many files open at that moment) for a file
  of another kind. It said "not a v3 genome bundle; ignored" and did not look
  at it again until its size or time changed: with the file's mode put right
  the genome went on waiting until the daemon was started again. Of a
  directory that it could not read it said nothing. It names what it cannot
  read with the reason, once, and looks again at every scan. It looks when it
  starts, and once a minute while no key waits, so that this is known before a
  failover. In every release from 0.1.0. A bundle that comes over the API is
  not taken while a stored one cannot be read, for that may be of the same key.
- **A restored genome is not removed because its receipt was not found.** An
  `acp-bootstrap` that was started again removed every restored genome without a
  receipt, as what a restore that did not end had left. It looked for the
  receipts by a pattern. Where the path of `genome.restore_dir` had a part in
  brackets, or the directory could not be listed at that moment, it found none,
  and removed them all. The directory is listed once now, for both, and a daemon
  that cannot list it does not start. In 0.15.0.
- **The hardware records do not name the address that a run was made from**
  (`scripts/hardware-test/redact-record.py`, `scripts/check-records.sh`), as
  they name no account of whoever ran it.
- **What a hardware record's list of sums names is in the record.** 51 files
  were not: `.gitignore` had kept signatures of vTPM quotes and what commands
  printed out of the repository, and seven tests that hold the verifier to the
  genuine evidence of a confidential GPU machine on Azure passed themselves
  over for want of one of them. 45 are back, each as its list says. Six are
  gone; `test/doctrine/records_test.go` names them with the reason, and holds
  every record to its list. A test may pass itself over only for a reason that
  `test/doctrine/skipped_tests_test.go` knows, and never for a file that the
  repository should have.
- **A refusal says why a document that is kept did not do.** Where AMD,
  Intel or NVIDIA gave no answer, a verifier named the vendor alone, also
  where the certificate or document lay in its cache and was past its time,
  did not verify, or was closed to the daemon's user, or where a kept answer
  of NVIDIA's says that a certificate is revoked. It names the file now, and
  the reason. Whoever is at the other end of the handshake is told neither:
  a path of this host stands in no refusal that goes out. What a worker's door
  wrote of its failure still goes to the authority that asked for the job,
  without where the worker keeps the door and the base model.
- **An answer does not say where a host keeps its files.** A custodian whose own
  disk failed it told whoever had asked, and anybody may ask, what was wrong and
  at which path (0.15.0). It says that its log has the reason. A person at a
  console, and whoever reads a job, one that failed under an earlier release too,
  is told what is wrong and with which file, and not where that is. The log has
  the whole, and so have the records of the audit log, which the journal of a
  console shows as they were signed.
- **What a person is told to take to their IT department is in the log.** Why the
  stop at a console cannot be read stood on the screen alone (0.15.0).
- **A worker says why its door failed, however much that wrote.** Of a door that
  wrote more than 64 KiB before it failed the worker kept the beginning, and the
  reason stands at the end. In every release from 0.2.0. The authority was told
  the first 256 bytes of the worker's message. It is told up to 1024, and what is
  longer loses its middle and not its end. So does a refusal that a door holds to
  a length, and its reason on a receipt.
- **A custodian's word is taken whatever characters its reason has.** A custodian
  that could not take its share of a genome's key says why in its word, in no more
  than 256 bytes, and the sentinel seals the model's state anew for it. Where that
  length fell inside a character that is not ASCII, the sentinel took no word of
  that custodian, and sealed nothing anew (0.15.0).
- **`lineage_refused` goes once it is over.** A destination's view of the custody
  (`/v1/crosscloud/custody`) went on to say why it did not take a lineage when
  nothing was wrong with that any more, until it took another (0.15.0). Of the
  lineage that its own copy keeps the log says when that begins, and when it is
  over.
- **A manifest of NVIDIA's that is kept and does not hold is asked for
  anew.** The verifier's own evaluation of a GPU took what lay in
  `gpu_policy.rim_cache_dir` and refused the machine where its signature did
  not verify, at every handshake until somebody deleted the file. In every
  release from 0.2.0. An empty file for a root of the operator's own
  (`nvidia_device_root_path`, `nvidia_rim_root_path`) is refused; NVIDIA's
  root was taken in its place without a word.
- **`acpctl tee cache-status` tells of a document that a verifier would not
  take.** It looked at the dates alone. Intel's documents and NVIDIA's
  manifests are held to their signatures.
- **A custodian's share that was not needed is named in the receipt.** Where
  the shares of all three custodians lay at the destination before the key was
  assembled from two of them, the receipt named the third neither among those
  that gave the key, nor as late, nor as refused. Its custodian looks there
  for its own release, and waited its decision out, up to 15 minutes, for a
  restore that was done. The receipt names it as late now. A share refused
  while the receipt was being signed was not in it either; the receipt is
  signed again then. In v0.15.0, the first release with custodians.
- **An error in the log of a daemon is one, and says what is so.** A segment of
  the audit log that was due and could not be moved into `audit.archive_dir` was
  told as a log that "refuses every append until the daemon is started again",
  and at each event anew, while the log went on in it (0.6.0). It is told once,
  with the reason, and the segment is closed as soon as it can be. A job that
  the store could not read was answered 404, "no job with id" (0.4.3): the
  answer is 500 `job_unreadable`, and the log has why. A bundle whose sender
  hung up in the middle was "cannot store" (0.10.0), and a page of `/metrics`
  whose reader did was an error too (0.1.0): the first is answered 400 and is
  not in the log, the second is a warning. A custodian told as an error that it
  could not tend its shares where another machine of its set had not answered,
  and at each look anew where that one had broken the connection (0.15.0): what
  another does not give is said once, at `INFO`.
- **A custodian asks again for what its own disk did not take.** One that takes a
  place in the set copies the chains that the others keep. It asked no more for a
  file that its disk did not take, until it was started again (0.15.0).
- **What our own rules of the code scanner find stops a change**
  (`.github/workflows/semgrep.yml`, `scripts/semgrep`). Semgrep's step let
  every change through, whatever it had found, and its version was of
  September 2024 and read nine Go files only in part. Of our nine rules two
  found nothing in code that broke them: the one on an error that is printed
  with `%s`, and the one on a quote asked for with a nonce of unchecked
  length. Two more missed a part of what they name: a shell started under a
  context, and two of the calls that write a file. Nothing in the tree broke
  the mended ones. The check asks them first about a file that breaks each of
  them. The rule on nonces is gone: every family's producer and verifier
  refuse a short one themselves, and `internal/shared/tee/short_nonce_test.go`
  asks each. The rule on the system's clock covers the three daemons'
  commands too, and the fourteen lines that ask it say why. What the
  registry's rules find goes to the Security tab, as before.
- **The documents agree with the tree.** The gate is described the same
  way everywhere — 22 checks, the 19 numbered sub-checks of `vault-gate.yml`
  and 05b, 14a and 14b, of which `make vault-gate` runs 17 — and `make
  vault-gate` now also builds the FIPS binaries, as the workflow's check 03
  does. The README, `SECURITY.md` and the operator overview name every
  binary; seven links that led nowhere lead where they meant to, or are
  links no more; the counts of ADRs, operator guides and direct
  dependencies no longer lag the tree; `go.mod`, `CONTRIBUTING.md` and the
  pull request template point at the allowlist and the DCO sign-off the
  gate checks; the dependency records of testify, bbolt and x/crypto say
  what the pinned versions pull in and where they are used.
- **The README names no hour for the proof clock** (`README.md`). Its runs
  are scheduled twice a day, and GitHub starts a scheduled run when it has
  room, minutes or hours later: a record's stamp says when it ran. The entry
  of 0.14.0 states the schedule as it stood at that release.
- **The operator's pages say what the daemons do** (`docs/operator`, its
  runbooks, `deploy/*/README.md`). Held line by line to the code and the
  records by a reader who had not written them, 63 places were behind, eleven
  of them grave for whoever goes by them in an accident: that the host has the
  only copy of the authority's keys once they are sealed, and how to keep one;
  that on EC2 a sealed key file opens on every guest of the same launch
  measurement; that a daemon which runs goes on over an audit log that no
  longer verifies; that an alarm on `ERROR` alone hears of no peer refused.
  The runbooks of the day after on AWS and Azure are written anew.
- **The front page shows the product as it is** (`README.md`,
  `docs/diagrams`). Its drawing was of May: five TEE backends, one simulated
  and two that the product refuses, and a page that is gone. It shows a
  person's window, the servers of a fleet, the custodians and the log now, and
  the words under it tell of the custodians and of a fleet.
  `docs/doctrine/README.md` says where the rules stand that comments name by
  two papers which were never in this repository. The pages on bbolt, on
  determinism across machines and on setting up a workstation say what is so
  today, and the three reference designs of May, of which no run was made, say
  so at their top.

## [0.15.0] — 2026-11-29

The release in which no one machine holds what opens a genome, and a model
goes on after its machine is lost. The key of each generation is dealt in
shares to custodians, a threshold of which — more than half of them — give
it back to the standby the policy pins; a lost custodian is replaced by
those that stay and a machine of the reserve, with no person; and the
sentinel's arming is on the record and named by the policy (ADR 0042, ADR
0043; C63: three custodians in three clouds — Compute Engine, EC2, Azure
—, the primary and a custodian lost at once, twice in a row, the key given
back each time, EXACT). A genome carries the state training stood in, and
training goes on from it on the standby to the recipe's own bits (ADR
0040, C61); a standby goes on by itself after a gated restore — it trains,
seals under its own sentinel and answers — and the authority records the
chain it continues (ADR 0041, C62). The console puts the stop and the move
in a person's hands, the chip verified on their own computer (ADR 0039,
C60). Security: every integer of the canonical form is written whole, a
document ends where it ends, Go 1.27.4.

Compatibility. The bundle format (v4) and the genome's schema
(`lora-genome/v1`) are unchanged; a genome that carries the state of
training (`genome.json`'s `training` section) is read by an earlier
release as before, and only this one continues it. The audit schema is
v11: v9 (`CONSOLE_ACTION`), v10 (`CHAIN_CONTINUED`) and v11 (nine kinds of
a custodian's log and a host's start under a policy) add kinds and change
no field — a reader of this release verifies every earlier event, and one
of an earlier release refuses the new kinds. The failover policy is v4 at
most: v2 names the standby's sentinel, v3 custodians, a threshold and a
reserve, v4 the sentinel's arming; a policy without those sections is the
v1 it was, to the byte, and an authority of an earlier release refuses v2
to v4. Under custodians a token of shares is key release token schema 3
and the receipt of an assembled key `restore-receipt/v2`; a single
authority's tokens and receipts are the same bytes as before. **A sentinel
of this build names its arming in every heartbeat (`heartbeat/v3`) and
compromise report (`compromise/v2`), which an authority of an earlier
release does not read: upgrade the authority and the custodians before the
primary. An outbox of an earlier release holds no arming record, and the
sentinel of this build does not start in it: stop it, install this build,
`acpctl sentinel rearm`, name the digest in the next policy, start**
(`08_upgrading.md`).

### Security

- Go 1.27.4. GO-2026-6859 (CVE-2026-97054): an HTTP/1 server that bounds
  a request body with `http.MaxBytesReader` can crash when its handler
  reads the body while the response header is being written. `sagvd`
  bounds request bodies that way on its REST and console listeners; none
  of those handlers reads the body while it answers: each reads first
  and answers afterwards. `govulncheck` reports `net/http` as reachable,
  and the gate stops on it. `go.mod`, the seven workflows and the three
  builder images move together; the next release's binaries are built
  with it.
- **The canonical form writes an integer whole, of any size** (finding
  N3). `crypto.CanonicalJSON`, whose bytes every contract's signature and
  every audit event's hash cover, wrote an integer that an `int64` cannot
  hold — every `uint64` at or past 2^63 — through `float64`, so its low
  bits were not under the signature. An AMD TCB whose microcode is 0x80 or
  more is such a value, and its low bytes are the boot loader's and the
  TEE's versions: a console's move order (`console.MoveOrder`, signed
  over the canonical form) with the floor of its target's TCB lowered in
  them still verified. Now an integer is written as JSON gives it, its
  exact digits; a number with a fraction or an exponent is a float, and
  is written as before. No record of a release changes: in v0.9.0 to
  v0.14.0 no contract or record signed over the canonical form holds an
  integer past `int64` (their numbers are sizes, generations, indices,
  serials, scores and tolerances), and the TCBs past 2^63 that the audit
  logs on record hold are in events' payloads, which an event's hash
  covers as bytes; the six logs on record verify as before under
  `acpctl audit verify` and under the auditor's own tool, which wrote an
  integer whole already. The move order is not in a release. A payload
  the canonical form writes holds such a TCB exactly from now on: the
  peer's detail in the compute flow's `TRUST_EVALUATED`, which held it in
  exponent form, its low bytes lost; a payload written before stays as
  it was written.
- **The end of a document is its end** (`internal/shared/safejson`). The
  27 readers that hold a document to its end — the contracts' own
  decoders, a sentinel's records, a bundle's header, the restore
  receipt, a gate job's descriptor, a request body to `sagvd`'s REST API,
  an answer of AWS KMS, a secret the Nitro sealer sealed — asked the
  decoder whether there was more, and a decoder says there is no more
  before a `}` or a `]`: a document with one of them after it was read
  as the document alone. Each now takes only the end of what it was
  given for the end (`safejson.Ended`). A contract read through
  `json.Unmarshal` was refused all the same, as that function checks the
  whole input before the contract's reader sees it. Found by an
  independent reading.

### Added

- **The custodians' record on hardware** (C63, Drill X; ADR 0042, step 14).
  At the tree of #235, `scripts/hardware-test/authority-quorum` ran on real
  chips. In three clouds — custodian 1 on Compute Engine, custodian 2 on
  EC2, custodian 3 on Azure, the reserve on Compute Engine — the primary and
  custodian 1 were lost at once and the key was given back by the two that
  stay, 41.8 s from the sentinel's last word to the restore confirmed,
  EXACT; the set was made whole with no person, the re-dealing standing for
  all three 173.5 s after the loss; and a second loss in a row — the standby
  that went on and custodian 2 — was survived under the operator's next
  policy, the key given to the next standby by the machine that came in and
  a custodian that stayed, EXACT: 125 checks of 125. Part one in three
  clouds (the preflight and eight modes) and part two's refusals in one
  cloud (one alone brings no machine in; a machine no policy names is not
  heard) passed too, and the thief with the sentinel's seed (N6) was
  refused by the chip. The records are in the tree, with those of the runs
  Azure placed on a host under AMD's floor, refused before anything was
  made. ADR 0042 and ADR 0043 are accepted.

- **Part two of the custody kit begins: the set made whole again, with no
  person** (`scripts/hardware-test/authority-quorum`, mode `replace`; ADR
  0042, decision 8). Part one of the kit was the release by two
  custodians; the replacement of a lost custodian was not in it. Now the
  acceptance runs under a policy that names a reserve of one machine, R4,
  provisioned and run as a custodian is: once the two that stay hold the
  custodian lost with the primary lost, the replacement they open by
  themselves brings R4 into its place, every generation they hold is put
  in force in one new sharing by all three, the keys of the old shares
  are destroyed, and no key is assembled anywhere; the standby's sentinel
  then deals to the set the re-dealing left. Then the operator signs the
  next policy — the standby that went on its primary, a new standby C,
  the set in force its custodians —, the three are started again under
  it, the standby that went on seals under it, and it and one custodian
  are lost at once: the machine that came in and the custodian that
  stays give the key to C, on par, and C restores it, EXACT. `check.sh`
  holds the record to each of these, part one's checks to the log before
  the re-dealing and under the first policy, and reads the times off the
  record. On a workstation (`dry-run.sh replace`, in one cloud and in
  three) and, by `run.sh`, on servers (below).

- **What part two refuses: one custodian alone brings no machine in and
  gives no key** (`scripts/hardware-test/authority-quorum`, mode
  `replace-alone`; ADR 0042, decisions 5 and 8). Under the policy of
  `replace`, with a life of its own for a decision, the primary and two
  custodians are lost at once. The one left releases its share: the
  standby holds it alone, its key collecting, and restores nothing; the
  decision runs out its life and the custodian decides again, a custodian
  still. Between its decisions it holds the two lost and finds neither
  decided lost — held lost by it and none of the others, under a
  threshold of two —, and opens no replacement; the machine of the
  reserve has nothing of a re-dealing. `check.sh` holds the record to
  each of these. On a workstation (`dry-run.sh replace-alone`) and on
  servers (`run.sh <project> replace-alone`).

- **What part two refuses: a machine no policy names is not heard**
  (`scripts/hardware-test/authority-quorum`, mode `replace-stranger`;
  ADR 0042, decision 8). Machine X — a seventh machine with keys and a
  chip of its own, which no policy names, running the kit's program
  `stranger/` — stands where the policy says the machine of the reserve
  answers, the run's path to that machine (`relay.py`) leading there to
  it, while the two custodians that stay open the replacement. Off the
  loopback it holds the certificate and key the reserve answers under,
  as whoever took them off its disk would; not its signing key, nor its
  chip. Each custodian asks X for a key and refuses what it answers,
  saying why; X asks each for its parcel and gets nothing of the
  re-dealing; each says the reserve's agreement has not come. Then the
  path leads to the reserve, and the replacement brings it in as in
  `replace`. `check.sh` holds the record to each of these. On a
  workstation (`dry-run.sh replace-stranger`) and on servers (`run.sh
  <project> replace-stranger`).

- **Part two on servers** (`scripts/hardware-test/authority-quorum/run.sh`).
  `run.sh` runs `replace`, `replace-alone` and `replace-stranger`: the
  machine of the reserve, R4, booted with the custodians in a region where
  no custodian stands; the next standby, C, or machine X booted once the
  primary is deleted — six machines at once at the most; the second loss
  of B and a custodian, each seen dead in its cloud's API and deleted, on
  the record. In three clouds (`replace`) R4 is on Compute Engine, asked
  from outside as custodian 1 is, and the rules of the other two clouds
  take its address. The two refusals run in the rehearsal's layout: what
  they show is what the program refuses.

- **Ten losses in a row on the release binaries** (ADR 0042, step 12;
  `test/integration`). The primary and a custodian are lost at once ten
  times over, the place lost going round, so that from the fourth loss on
  every custodian lost came in by a replacement: each time the two that
  stay give the key to the standby, EXACT, replace the lost one with the
  next machine of the reserve, and the operator signs the next policy
  once the three hold the newest generation by one sharing. At the end
  the primary alone is lost, and each of the three in force — machines
  that came in by replacements — gives its share, EXACT. About 250 s on
  the release binaries; 2 breaks of the repeat, each caught by the test.

- **A replacement held back is said** (ADR 0042, decision 8;
  `internal/vault/redeal/replace`, `internal/vault/failover`,
  `cmd/sagvd`). A member that answers and takes no part in a replacement
  holds it back, and until it comes in force each custodian holds its
  share of the generations it deals anew by the sharing it replaces,
  which the share of the machine replaced opens with it. Once the
  policy's `lost_after` has passed since its first round in a
  replacement, each machine says, at `WARN` and once for each change,
  which generations it holds are not in force for it by it and what holds
  each back — the machines whose opening, whose acceptance of the
  openings, whose dealing or whose acceptance of the generation it has
  not seen, by name and place —, so that the operator removes such a
  machine with its stop list. Tests: package tests; on the release
  binaries the two custodians that stay say it of machine X, which
  answers in the place of the reserve; 15 breaks, each caught by a test.

- **A custodian gives its copy of the chains it tends** (ADR 0042,
  decision 11; `internal/vault/failover`, `cmd/sagvd`). On its listener:
  `GET /v1/custody/chains` names each chain it keeps a copy of, by its
  sentinel, and the files of it given — the operator's policies, the
  sentinel's records and its latest heartbeat, each of which
  authenticates itself; not the shares files, each sealed to its
  custodians —, and `GET /v1/custody/chain?sentinel=SENTINEL&name=FILE`
  gives one as the copy holds it (400 for a name that is none of those,
  404 for a file the copy holds none of). A machine that comes into its
  place under a later policy takes from them the chains before it, of
  whose sets it was in none.

- **The replacement on the release binaries: the second loss under the
  next policy, and what is refused** (ADR 0042, step 12;
  `test/integration`). After a replacement and the operator's next
  policy, the primary and a custodian are lost at once, and the key goes
  to the next standby, EXACT: with the machine that came in releasing on
  par with a custodian that stayed, when the primary has sealed under the
  next policy, and of the generation sealed under the policy before,
  which the next one inherits, when it has not (`custody_hops_test.go`).
  Refused, each on the custodians' own record: one custodian alone
  brings no machine of the reserve in; a machine no policy names, one on
  a chip not its own, and one on another image than the policy pins are
  not heard (`custody_refusals_test.go`). `make test-integration` gives
  the package 25 minutes (`INTEGRATION_TIMEOUT`): it took 475 s on four
  cores, the size of a CI runner.

- **A kit for the release by two custodians, and its dry run**
  ([ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md),
  step 9; `scripts/hardware-test/authority-quorum`). Five machines — the
  primary, three custodians and the standby — and three runs: the
  primary and a custodian lost at once, two custodians each deciding and
  each releasing a share, the restore under its gate; one custodian
  alone, which gives no key; and a standby two generations behind with
  a custodian whose copy of the outbox has lost its oldest record, where
  nothing that opens what the standby holds is destroyed and that
  generation comes back. In the first of the three the standby then goes
  on by itself (decision 11): its own sentinel, named in the policy,
  deals what training makes there to the same custodians, and each
  custodian records the chain it continues and holds its share.
  `dry-run.sh` runs the machines' own scripts as processes of one
  workstation, with a simulated TEE, and holds the record to the kit's
  checks. `run.sh <project> <mode> three-clouds` puts the custodians in
  three clouds, on three families of chip — Compute Engine with its vTPM,
  EC2 and Azure — with a plain machine, the postman, carrying the run's
  store to the two that cannot read its bucket; the operator says, in one
  document beside the policy, what verifies a report of each family of
  chip the policy names, and every machine that verifies builds its
  registry of verifiers from it. `run.sh <project> preflight
  three-clouds` brings up the three custodians and the postman alone,
  each custodian as far as its keys on its own chip. Every machine of the
  kit first holds its own chip to the release's verifier — `acpctl
  provision`, the release's two daemons, one session — so a host whose
  chip firmware is below AMD's floor (ADR 0033) ends a run within
  minutes, with the verifier's reason, before the two large machines are
  booted. `run.sh <project> word` is the run of the sentinel's last word
  (decision 6): two custodians away while the newest generation is
  sealed, back with copies of the outbox that end a generation earlier,
  and between them and the standby a process with the transport's key
  (`path.py`) that carries everything but the sentinel's word the standby
  names — neither custodian refuses, each comes again, and once the word
  is carried the newest generation comes back, with no step back.
  The records of its runs on real chips are C63's (step 14).
- **The release of a genome key by two of three custodians, modelled
  before it is built**
  ([ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md),
  step 2): eight ProVerif models and eighty recorded verdicts beside the
  twenty-three models of ADR 0032 (`formal/README.md`, part four; the
  recorded run was then of thirty-one models and 265 verdicts). With one
  custodian's keys in the attacker's hands the genome key stays secret
  and no key is opened without the decision of an honest custodian; with
  two, the threshold, the key is the attacker's; the whole key escrowed
  to each custodian — the alternative the ADR refuses — is lost to one;
  the operator's stop holds a release once it has reached two of the
  three.
- **The word of a custodian, modelled before it is built** (ADR 0042,
  step 6, decisions 4 and 9): eight more models and forty verdicts
  (`formal/README.md`, part five; the recorded run is now of thirty-nine
  models and 305 verdicts). A custodian names, in a word it signs and
  its chip quotes, the key its next share goes to, and destroys a key
  when the policy no longer has it keep the shares dealt to it. Taken
  whole later, it gives the share whose key it still holds and none
  whose key it has destroyed; the escrow key of the policy has to go the
  same way, or the first generations stay open. The signature and the
  chip's report each hold when the other is broken. The first draft
  failed one query — a word of another machine of the same image, signed
  again under a stolen key, was taken — and the word names its signing
  key since.
- **A custodian holds its shares, says so, and destroys the keys it no
  longer needs**
  ([ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md),
  step 6, decisions 4, 9 and 10). The sentinel deals under the
  operator's policy — `acpctl sentinel watch --policy FILE --operator-pub
  KEY --operator-kid ID` in place of `--custodian-key` and `--threshold`
  there — and asks each custodian, at the endpoint the policy gives, for
  its word (`vault-genome/custody-word/v1`): the shares it holds, those
  it could not take, and the key its next share is to go to, under the
  custodian's signature and its chip's report. It verifies that report
  with the custodians' own verifier registry (`--custodian-verifiers`,
  the file their `crosscloud.verifier_registry_path` names; one reader
  for both, `tee.LoadRegistrySpecs`), so a word the sentinel takes is
  one the custodians take. A custodian stands on `gcp-sev-snp`,
  `gcp-sev-snp-vtpm`, `aws-sev-snp` or `azure-sev-snp`: the
  policy pins its launch measurement, and the registry's entry
  of its kind gives what else that family's verifier asks for
  (`tee.VerifierSpec.Pinned`). Each share is dealt to
  the key of its custodian's newest word, and to the custodian's escrow
  key of the policy while the sentinel holds none; the word stands
  beside the share. The heartbeat (`vault-genome/heartbeat/v2`) names
  what each custodian holds, and a custodian that could not take a share
  has the state sealed anew, once. `sagvd failover` on a custodian's
  host, with the new `crosscloud.custody` section (`keys_dir`,
  `listen_address`, `tls`), takes its shares between failovers
  (`KEY_SHARE_HELD`), answers the sentinel (`GET /v1/custody/word`), and
  destroys a key (`KEY_SHARE_DESTROYED`) when four things hold: the
  generations it may open are past the policy's `retain_generations`
  (`acpctl failover issue --retain-generations`, two by default) and its
  quarantine by the sentinel's records; the sentinel has dealt to a
  later key; a generation that followed has been on the custodian's
  own log for the quarantine, by its own clock; and the standby has
  said, under its chip's report, that it holds a late enough generation
  whole. For that the custodian asks the standby (`POST
  /v1/crosscloud/holding`, no more often than `-ask-standby-every`), and
  a standby that is behind, or silent, destroys nothing: no key goes
  without its word. Each record is dated when it is made — a share's
  once it is checked, a destruction's once that word is in hand, the
  standby's answer once it has read what it holds. The custodian's
  watch waits on none of this: it looks for the primary's failure at
  every `-poll` whatever the tending of its shares is waiting for, and
  once it has seen it the tending begins nothing more; nor does its
  decision wait for whoever is connected to its listener. What a key may
  open is not read from the custodian's copy of the outbox alone — its
  own log says which shares it holds under which key — so a copy that
  has lost its oldest records destroys nothing, and while a copy shows
  no generation older than the quarantine every key is kept. No key is
  destroyed while the operator's
  stop stands. The custodian's escrow key
  of the policy is destroyed with the others; `sagvd identity` then
  prints `"key_escrow_storage": "destroyed"`. Seen on the release
  binaries: three generations, a key for each share, the key of the
  first destroyed on the record and on the disk; a standby two
  generations behind when the primary is lost, restored from the one
  generation it holds; and the same standby caught up, after which the
  key goes. **The directory of a custodian's keys must not be
  snapshotted or backed up:** a destroyed key is overwritten and
  removed, and a copy taken before still holds it.
- **A destination under custody holds a generation whole only with its
  bundle's digest** (ADR 0042, decisions 6 and 9;
  `internal/bootstrap/restorer`). Until now the bundle's header was
  enough; now the bundle is read once and held to the digest its seal
  record names, so a bundle that arrived in part, or damaged, is not
  named to the custodians, and the generation before it is. A bundle is
  read only when it is as long as its record says — one still arriving
  is not read at every question — once however many ask at a time, and
  not under the lock the restore loop takes.
- **A failover policy's threshold is more than half its custodians** (ADR
  0042, decision 7): 2 of 3, 3 of 4, 3 of 5 — and not 2 of 4, which
  `acpctl failover issue` now refuses, as does every reader of a policy.
  Custodians decide by themselves, each on what it sees. With a threshold
  of half or less, two sets of them that share no custodian could each
  give a key: one set moves the genome to the standby and goes on with
  it there, while another, which still sees the primary, goes on with the
  primary — two chains, each with custodians enough. Two sets of k among
  n share a member exactly when 2k is more than n. Found while the life
  of a decision was built; no policy of a release named custodians.
- **The standby steps back from a generation the custodians refuse**
  (ADR 0042, decision 6; step 9c). Under custodians the standby named the
  newest generation it held whole and nothing else. When the custodians
  did not vouch for that one, nothing was restored, though an older
  generation they would have released was there: under any policy with a
  quarantine, where the newest generation is sealed within it by design;
  and when a generation sealed under a stolen sentinel key after the
  sentinel's last word reached the standby's copy of the outbox. One
  authority chooses the newest generation that passes; custodians now do
  too:
  - A custodian that found the generation named wanting tells the
    standby so: a refusal (the contract `release_refusal`, schema version
    1) under its signing key, given in its own handshake — it names the request, the
    key the standby made for it, the generation, the reason and how long
    its decision stays open — and on its own log first
    (`KEY_RELEASE_DENIED` with a `refusal_id`). `POST
    /v1/crosscloud/refusal` on the standby.
  - The standby counts a refusal as it keeps a share: one for a
    custodian, for the life of that custodian's decision; a custodian has
    one word on a generation, a share or a refusal. On the refusals of
    n − k + 1 custodians — two of three — it erases what it holds of that
    generation and names the newest it holds whole before it. One
    custodian sends it nowhere. The key of the generation it stepped
    back to is assembled only while those refusals stand; it steps back
    from eight generations at most.
  - The receipt names every generation stepped back from, with the
    refusals (`custody.stepped_back`; a receipt of a standby that stepped
    back from nothing is to the byte what it was). A custodian that
    confirms it holds that account to its policy and to its own record,
    and its report says what was left out of the restore.
  - `GET /v1/crosscloud/custody` shows the refusals that stand and what
    was stepped back from. A custodian whose refusal a restarted standby
    no longer counts gives it again.
  - A reason in a receipt is cut between two characters. Until now one
    longer than a receipt carries could be cut inside a character, and
    the receipt was then refused when it was read back.

  Seen on the release binaries (`test/integration`): under a quarantine
  two custodians refuse the newest generation and the standby restores
  the one before. Found by reading the code of step 9a; no release named
  custodians.
- **The sentinel's arming is on the record**
  ([ADR 0043](docs/adr/0043-the-sentinels-arming-is-on-the-record.md)).
  The sentinel armed its tripwires at every start, on what it found. One
  that was down — a crash, a reboot, a hand that stopped it — came back
  blind to what was changed meanwhile: the canary that was rewritten and
  the binary that was replaced became the new baseline, no wire fired,
  and the heartbeat went on. Found by reading the code, and shown by a
  test before the change: the changed state was sealed as the next
  generation.
  - The tripwires are armed once. What they were armed with is written
    to the outbox (`arming.json`, `vault-genome/sentinel-arming/v1`):
    every wire, and for a path the digest it had, under the sentinel's
    key and, with `--tee`, its chip's report. `acpctl sentinel arm` does
    it before the watch, and prints the record's digest; a watch started
    in an outbox that was never armed does the same.
  - A start holds the wires to that record. What was changed while the
    sentinel was down fires at its first tick: a compromise report that
    names the wire, and nothing sealed after it. A probe that no longer
    passes is a trip then too, not a start that fails. Run the watch as
    a service that restarts by itself.
  - A start changes nothing of it: the sentinel does not start with
    other wires than those of the record, or in an outbox it has run in
    whose record is gone or does not verify. `acpctl sentinel rearm`
    replaces the record — the operator's act, with the sentinel stopped;
    the record replaced is kept, and the new one names it. `watch` has
    no flag for it.
  - Every heartbeat (`vault-genome/heartbeat/v3`) and compromise report
    (`vault-genome/compromise/v2`) names the arming the sentinel stands
    on. A policy may pin it: `acpctl failover issue --sentinel-arming`,
    `vault-genome/failover-policy/v4`. The authority's watch, a
    custodian's keeper and a custodian's failover then count a word of
    the sentinel only on that arming. Tripwires armed anew without a new
    policy are a sentinel gone silent after its last word on the arming
    the operator signed for; what it seals afterwards is set aside, and
    under custodians the standby steps back from it. `acpctl failover
    verify` prints the pin.
  - The kit `scripts/hardware-test/authority-quorum` arms the tripwire
    before the policy is signed in every mode, and has two modes more in
    which the primary is not lost and its sentinel is taken down:
    `restart` — killed, its canary written over while it is down, and
    started again: it reports, seals nothing, and the custodians fail
    over on its report — and `rearmed` — stopped, and its tripwire armed
    again with no policy: what it seals from then on the custodians
    refuse, the standby steps back, and the generation before comes
    back.

  A sentinel of this build writes heartbeats and compromise reports that
  an authority of an earlier release does not read: upgrade the
  authority and the custodians before the primary. An outbox of an
  earlier release holds no arming record, and the sentinel of this build
  does not start in it: stop the sentinel, install this build, `acpctl
  sentinel rearm`, name the digest in the next policy, start. A policy without the
  pin is the v1, v2 or v3 it was, to the byte. An authority of an
  earlier release refuses a v4 policy. Not closed here, and said in the
  ADR: an authority that is started when the outbox holds only a word
  that does not count has seen no heartbeat, and waits for a first one.
- **A custodian that releases nothing, and has no word on the generation,
  says in its log what it waits for.** What it could not find out — the
  standby not reached, a record or the sentinel's word the standby named
  not had, the maker of a chip not answering — it put on its audit record
  (`KEY_RELEASE_DENIED`) and came again, up to every thirty seconds, and
  its log said nothing meanwhile: whoever ran it saw a decision, and then
  silence. Each such attempt is now a line of its log, with the reason:
  `no share released, and no word on the generation: this custodian comes
  again`. Found by the first run of the built programs with the path to
  the standby closed for the sentinel's words.
- **A custodian whose copy of the outbox is behind the sentinel's last
  word takes that word as the standby names it, under the standby's
  chip** (ADR 0042, decision 6; step 9d). A custodian vouches for
  nothing sealed after the sentinel's last word. It asked the standby
  for a later word by a way no chip vouches for, and took no answer for
  no word: two custodians whose copies were behind, with their reading
  of the word at the standby cut for a moment — or by whoever stood
  between them — refused the newest generation, and the standby stepped
  back to an older one. Now the standby's answer to a handshake names,
  under its chip's quote, the words of the sentinel's that its copy
  holds (`RecipientChallengeV3` commits to them; `GET
  /v1/genome/outbox?name=FILE&sha256=DIGEST` gives the file named), and
  the custodian takes the word named and no other. A word it could not
  read — or whose report the chip's maker did not answer for — is no
  finding: nothing is refused, and it comes again. A word that does not
  pass the custodian's own checks does not count, as before. The answer
  to a handshake of an earlier build of this release line carries no
  words, and a custodian of this build does not take it: custodians and
  the standby move together. What is left is said in the ADR: a word
  kept from the standby as well is one nobody can go by.
- **A custodian's report counts what the restored state does not hold
  from the sentinel's last word as that custodian knew it.** Its
  `timing.rpo_seconds` was counted from the word its own trigger fired
  on. A custodian whose copy of the outbox was behind, and that went by
  the later word the standby named (decision 6), restored a generation
  sealed after its own word, and reported a negative number: −297 s in
  the first run of that case on real machines. It is counted from the
  word the custodian vouched by.
- **A custodian that released nothing of the generation restored follows
  the others** (ADR 0042, decision 11; step 9e). A custodian went on
  with the standby's chain only from a restore it had confirmed, and
  only one that released a share confirms. One whose share did not
  open, or that refused the generation the others released, stayed
  with a primary that was gone: its decision ran out, it decided
  again, and the chain that went on had two custodians of three. Now
  it looks, in its copy of the standby's outbox, for the record that
  continues the chain — under the standby sentinel's key and chip, on
  a generation of the primary's chain whose record it holds itself —
  with the words of as many custodians as the threshold beside its
  shares: each under this policy, under its custodian's signing key
  and chip, addressed to the standby's sentinel, which a custodian
  does only after a restore it confirmed. Then it records the chain
  once, with whose words it went by (`CHAIN_CONTINUED` with
  `followed_by`), closes a decision of its own that was open, and
  reports `"status": "followed"`; it decides nothing more under
  that policy, answers the standby's sentinel for its word, and holds
  a share from the next generation sealed. It follows also while it
  still sees the primary. What is left is said in the ADR: its share
  of the standby's first generation was dealt before its word, and a
  standby that is the attacker's altogether names the parent.
- **A run of the kit where a custodian follows the others**
  (`scripts/hardware-test/authority-quorum`, mode `follows`; ADR 0042,
  decision 11, step 9e). The primary is lost alone, and all three
  custodians are left; the share of one of them, of the newest
  generation, was spoiled in its copy of the outbox. It decides, finds
  that its share does not open, says so on its record and to the standby,
  and releases nothing. The two others give the key, and the standby
  goes on. The third follows them — by the record with which the
  standby's sentinel continues the chain and their two words beside its
  shares — closes its own decision on its record, and records the chain
  once. Its share of that generation went to a key it had destroyed; it
  says so in its word, the standby's sentinel seals the same state anew,
  and all three hold their shares of that: the set is whole again with
  no person and no new machine, and `check.sh` holds the time that took,
  by the record, to the hour of NIST SP 800-152 (PF 10.1). The dry run
  passes in both layouts; the record was spoiled in sixty ways, and each
  is caught.
- **The kit loses its custodian before the primary does its part**
  (`scripts/hardware-test/authority-quorum`). The custodian that is lost
  with the primary was told so at the moment the primary was, and went
  when its machine's power did, a few seconds later. In the run where
  the primary's sentinel is killed and started again, the sentinel's
  report is out within those seconds, and a custodian acts on a report
  at once. On real servers on 20 November the custodian that was to be
  lost was still running when the report came: it decided and released
  its share, as a custodian should, and the record held three releases
  where the run is of two (51 checks held, 3 did not). The product was
  right; the run did not order its own events. Now that custodian's
  `sagvd failover` is killed first and its record leaves, the primary
  waits for that record before its own part, in every run, and two new
  checks hold the order to the primary's own record. Where the
  primary's power goes, thirty seconds of silence stood between the
  loss and any decision, and what those runs show is unchanged.
- **The kit's run of the sentinel armed again kills the custodians and
  starts them again** (`scripts/hardware-test/authority-quorum`, mode
  `rearmed`; ADR 0042, step 9g). While the sentinel speaks on, on the
  arming no policy names, the two custodians that are left each get
  SIGKILL — once the heartbeat in their copy of the outbox is one on that
  arming, and before they have seen a trigger — and are started again.
  Each goes on from the sentinel's `stopped`, which it kept beside its
  audit log, gives the policy's grace again from its own start, and
  decides; the rest of the run is as it was. `check.sh` holds the record
  to it: what the custodian had kept when it was killed, what its log says
  it took up, that it never waited for a first heartbeat, that its
  trigger stands on a heartbeat it kept, and that the trigger came no
  sooner than the grace after its start. In every mode a custodian's
  record now holds what it kept (`last-word/`), and `check.sh` holds it
  to the heartbeat its trigger stands on; in `word` the two custodians
  that come back are held to the heartbeat they kept when they went away.
  With the line that keeps the heartbeat taken out of `sagvd failover`,
  the mode's dry run ends in a timeout: the custodians started again wait
  for a first heartbeat.
- **A release authority started again goes on from the sentinel's last
  word that it counted** (ADR 0012; ADR 0042, decision 5, step 9g; closes
  the limit "The watch's memory" of ADR 0043). An authority — the one
  release authority, or a custodian — decides by silence, counted from the
  last heartbeat it counted, and held that heartbeat in memory alone.
  Started again while its copy of the outbox held something that does not
  count — a word on an arming no policy names, a word of another chip, a
  file spoiled by whoever can write to the copy — it waited for a first
  heartbeat without a term: two custodians of three started again at such
  a moment, and no failover came. And an older heartbeat of the
  sentinel's, put back into the copy, was that first heartbeat: the
  generation it named was the newest those custodians vouched for.
  `sagvd failover` now writes each heartbeat it counts, as the sentinel
  signed it, beside its audit log
  (`<crosscloud.audit_log_path>.last-word/<the sentinel's key ID>/heartbeat.json`),
  for the primary's sentinel and, after a failover, the standby's. Started
  again, it holds the heartbeat kept to the policy as it holds any — the
  sentinel's key, the arming, the chip — counts the silence and the grace
  of a `stopped` from its start, and counts nothing with a lower sequence
  number. One that does not count under the policy is not taken, and the
  log and the report say why. The report's `trigger.kept` says that the
  trigger stands on a heartbeat taken up from the record;
  `detect_seconds` is then counted from the heartbeat's own time. A
  heartbeat that cannot be written is counted all the same, and said in
  the log; a record that cannot be read is an error at the start. Three
  tests on the release binaries, each failing before the change; every
  rule of the code has a break that a test catches. No model is touched:
  the watch and its clock are outside the symbolic model.
- **The operator removes a custodian that answers, modelled before it is
  built** (ADR 0042, decision 8; step 11): seven more models and
  forty-nine verdicts (`formal/README.md`, part eight, the `remove-`
  family; the recorded run is now of 119 models and 782 verdicts, the 112
  before it with the same verdicts). A custodian an attacker holds whole
  answers as it always did, so silence never takes it out of the set; the
  operator's signature does. A removal, in the operator's stop list,
  names a policy, a place and the signing key of the machine there, and
  nothing else; a custodian holds that machine lost only on a removal
  under the operator's key, of its own policy, of the machine its set has
  in that place, and the replacement goes on from there as after a
  silence. With custodian one the attacker's whole, and custodian three
  too, a custodian deals only on the operator's removal; a removal of the
  same machine under the policy before, or of another machine of its
  place, removes nothing. Take a removal under whatever key comes with
  it, whatever policy it names, or whatever machine it names in that
  place, and the attacker removes whom it likes, the removal under the
  policy before takes the machine out of the next, and the removal of the
  machine replaced takes out the one that came in. The front of
  `formal/README.md` counts the recorded run again: it had been left at
  the run before the models of the next policy.
- **The operator's stop list removes custodians** (ADR 0042, decision 8;
  ADR 0010; step 11; `internal/vault/revocation`). A list may remove
  custodians from the set of a failover policy: each removal names the
  policy — its serial and digest —, a place in its set and the signing
  key ID of the machine there, and nothing else. A list that removes
  custodians is of schema `vault-genome/revocation/v2`; one that removes
  none is of `vault-genome/revocation/v1`, byte for byte as before, and
  each of the lists the kits recorded is read and written back to the
  bytes it has. A reader refuses removals in a list of version 1, a list
  of version 2 that removes nobody, a removal with no policy serial, a
  policy digest that is not 64 lowercase hex digits, a place outside 1 to
  255, a signing key ID empty or longer than 128 bytes, one machine of a
  policy removed twice, more removals than a set has places, and
  removals out of their one order, which the operator's signing gives
  them. A list's digest is of the list as signed, its signature with it.
  Tests: a list of version 1 against a vector taken from the code before
  the change, the fifteen lists the kits recorded, each refusal by name;
  24 breaks, each caught by a test.
- **A custodian holds lost a custodian that the operator's stop list
  removes** (ADR 0042, decision 8; step 11;
  `internal/vault/redeal/hearing`). A custodian an attacker holds whole
  answers as it always did, and its silence never comes. A custodian that
  reads the operator's removal of a member of its set — under its own
  policy, the machine in that place by its signing key ID — records that
  it holds that machine lost on it (`CUSTODIAN_LOST`, ground `operator`,
  the list named by serial and digest and none of the fields of silence;
  a holding on silence is recorded as before), and the decision goes on
  as after a silence. Such a holding is not ended by an answer, and it
  outlives a restart: it is read back from the log, and goes on with the
  list read at the next round. It ends when a newer list no longer
  removes the machine (`CUSTODIAN_HEARD`, ground `withdrawn`, naming that
  list) or when a re-dealing replaced the machine. A list older than the
  one a custodian went by, or another list of that serial, is not taken,
  after a restart too, nor is a list that cannot be read: what is held
  stays as it is, and the log says why once. A custodian the operator
  removed is not asked in a decision about another, and nothing it says
  counts in one. A custodian held lost on its silence when the removal
  comes is held so until it answers, and on the removal from that round;
  a removal and a silence at one round make one holding. The description
  of `CUSTODIAN_HEARD` names every ground of an end. Tests: twelve cases,
  by name, and the package under the race detector and `fips140=only`;
  24 breaks, each caught by a test.
- **The hosts replace a custodian the operator removes, while it
  answers** (ADR 0042, decision 8; step 11; `cmd/sagvd`). A custodian's
  host hands its hearing the operator's stop list, read and verified
  under the pinned operator key at every round, as the list's serial,
  digest and removals; a list it cannot read is an error, on which the
  hearing keeps what it holds. In the drill, four hosts — three
  custodians and a machine of the reserve — and the primary's sentinel:
  custodian 3 goes on answering, the operator's next list removes it,
  and custodians 1 and 2 hold it lost on the removal and never on its
  silence, decide that it is lost, and replace it by the machine of the
  reserve, generation 0 held by the set the replacement left. ADR 0042
  says it in decision 8 (*Removed by the operator*), and asks it of the
  review. Tests: the host's reading of the list, and the drill; 6
  breaks, each caught by a test.
- **The operator signs the removal of a custodian** (ADR 0042, decision
  8; step 11; `cmd/acpctl`, `docs/operator/07_failover.md`). `acpctl stop
  issue --policy <failover policy> --policy-pubkey --policy-kid
  --remove-custodian <place>:<signing key ID>` puts in the stop list the
  removal of a custodian of the policy, which it reads verified under the
  operator key given: named by the policy's serial and digest, a place of
  its set, and the machine there — a custodian the policy names in that
  place, or a machine of its reserve, which a replacement may have
  brought into any place. A place outside the set, a custodian named in
  another place, a machine the policy does not name, a policy that does
  not verify, and the flags of a removal given apart are refused, and no
  list is written. `acpctl stop verify` prints every removal and the
  list's digest, by which a custodian's record names it. The operator's
  guide says how to remove a custodian that answers, and that a list is
  the whole of what the operator stops, revokes and removes: a newer list
  that leaves a removal out withdraws it. Tests: the removal of a
  custodian and of a machine of the reserve, each refusal by name; 10
  breaks, each caught by a test.
- **The console's stop keeps what the list in force revokes and
  removes** (ADR 0010; ADR 0042, decision 8; `cmd/vgconsole`,
  `cmd/sagvd`, `internal/console`). Setting or lifting the stop, the
  holder's application signed a list of the stop and the reason alone:
  the destinations the list in force revoked were dropped, and so would
  be its removals of custodians — and a removal a list leaves out is
  withdrawn. The server now gives the list in force byte for byte with
  its state (`StopState.List`); the application holds it to the holder's
  own key and to the serial the server names, and carries what it revokes
  and removes into the next list. A server that has a list in force and
  does not give it, or gives one the holder did not sign, gets nothing
  signed. Before the first list there is nothing to carry, as before.
  The console's drill checks that a viewer's own computer signs nothing,
  and sends a list in a viewer's hands to the server itself, which
  refuses it for the viewer's role. Tests: the next list, case by case;
  the server's state; the page against the daemon; 7 breaks, each caught
  by a test.
- **A re-dealing under the operator's next policy, modelled before it is
  built** (ADR 0042, decisions 4 and 8; step 11): three more models and
  nine verdicts (`formal/README.md`, part eight; the recorded run is now
  of 112 models and 733 verdicts, the 109 before it with the same
  verdicts). After a failover the operator signs the next policy, and
  what a re-dealing made under the policy before — the shares of each
  generation it dealt anew — is what a failover under the next must be
  able to release. A custodian holds such a sharing to the policy in
  force by its certificate: the acceptance of every member of the set the
  re-dealing left, each held to the machine the policy in force names in
  that place, its signing key and its chip, and not to the serial it was
  given under. With that set named by the next policy, the sharing is
  taken; with another machine in a place, nothing the first machine
  accepted is; take an acceptance under the key it names itself, and a
  machine of the same image, or the one replaced, makes a sharing look
  the set's.
- **What a re-dealing made outlives its policy for the operator's next**
  (ADR 0042, decisions 4 and 8; step 11; `internal/vault/redeal/replace`,
  `internal/vault/failover`, `cmd/sagvd`). Under the operator's next
  policy a custodian's keeper read no record of a re-dealing made under
  the policy before, so a failover under it could neither hold a
  generation dealt to the set that re-dealing left nor release the shares
  it made. The next policy now inherits a re-dealing that stood under
  the one before when the set it left is the next policy's custodians,
  each in its place, and the re-dealing stands to the next policy's
  machines — each acceptance and record held to the signing key and the
  chip the next policy names there (`replace.Named.Inherited`). A
  custodian's host finds what it inherits when it starts
  (`failover.InheritedRedealings`), and its keeper takes those records as
  of its policy's own set: the set they left is that set, and their
  shares are its shares. Under a policy that names no reserve the host
  opens where it keeps the re-dealings all the same, when it is set, and
  takes part in no re-dealing. A next policy that names another machine
  in a place, another key, or another measurement inherits nothing. Of a
  lineage of more than one step under the policy before, the step whose
  set the next policy names is inherited; a generation whose record names
  a set before it is not released under the next policy. Tests: what the
  next policy inherits, case by case (`internal/vault/redeal/replace`);
  a keeper under the next policy after a replacement holds the set it
  left and gives the shares it made, and not without it, and not under
  another machine or measurement (`internal/vault/failover`); in a
  failover under the next policy after a replacement, two of the set the
  replacement left release their shares of the generation the sentinel
  dealt to it, and the standby under the next policy assembles the key
  and restores it, where a custodian given nothing it inherits holds no
  record that names the replacement (`internal/vault/failover`); in the
  drill of the hosts' second replacement, each machine of the set in
  force, its host made under the next policy on what it keeps, inherits
  the second replacement and not the first, and takes part in no
  re-dealing (`cmd/sagvd`). 17 breaks, each caught by a test.
- **The standby bounds a handshake's body in time, and how many long ones
  it reads at once** (ADR 0042, decision 9; step 11;
  `internal/bootstrap/crosscloud`, `cmd/acp-bootstrap`). A handshake's
  body may carry a lineage of up to 16 MiB, and the standby's server
  bounded neither how long a body took to arrive nor how many it read at
  once: a machine the policy names, lost and maybe in other hands, could
  hold its memory with bodies that came slowly or many at once. Now a
  handshake's body is read within the time the server gives its answer
  (`http.write_timeout_seconds`, 30 s by default), and no more than two of
  more than 4 MiB at once; a third is answered `503` with `Retry-After`,
  as one to come again, before more of it is read, and the custodian comes
  again by itself. A handshake answered after its body's time is out keeps
  its request's context, and its connection serves the next request.
  Tests on the handler and on `acp-bootstrap` with a body that never comes,
  with the places taken, and with an answer slower than the body's time.
  8 breaks, each caught by a test.
- **A custodian carries the lineage of its set in its handshake with the
  standby** (ADR 0042, decision 9; step 11; `internal/bootstrap/crosscloud`,
  `internal/vault/kms`, `internal/vault/failover`, `cmd/sagvd`,
  `cmd/acp-bootstrap`). After the primary is lost the copying of its outbox
  stops, and the standby's copy could hold the record of a generation dealt
  to the set a replacement left while it did not hold that set's lineage:
  the standby heard the set before, refused the machine that came in, and
  the key of that generation could not be assembled. A custodian whose set
  a re-dealing made now carries its lineage in each handshake, under its
  signature (`custody_lineage`), as an endpoint in TLS conveys its
  certificate chain to the peer (RFC 9846, Section 4.5.1). A handshake
  request that carries a lineage is of schema 3; one that carries none —
  a single authority's, a custodian's of the policy's own set — is written
  as schema 2, to the byte, so a standby that has not moved reads it as it
  did. The standby reads the lineage once the signature verifies — the
  signer a machine the policy names —, holds it to the policy as it holds
  its copy's, keeps it in its copy before it hears the set it shows
  (`custody-lineage-<serial>.json`, so that a restart hears the set still)
  and hears the machine that came in in that same handshake; one that shows
  the set heard has nothing to take, and one that does not hold is logged
  and named in `lineage_refused`. A standby that follows no set in force
  refuses a handshake that carries a lineage; `acp-bootstrap` gives it a
  way to keep one with the way to read one. What the standby knows of a
  lineage — the lineage it holds, the last bytes each machine carried that
  had nothing to take, the last its copy kept that held and did not carry
  it further — it does not hold to the policy again, and no handshake,
  token or question waits for a following under way because of it: a
  machine the policy names, which may be lost and in other hands, can
  neither have the standby verify the same lineage over and over nor hold
  the custodians up while it has another verified. Other bytes of the
  lineage held, kept in the copy — the sentinel's over a custodian's —,
  are no fault. The handshake body is read up
  to what a lineage of the bound takes (16 MiB, the bound of a lineage
  everywhere). Under a policy that names a reserve `sagvd failover` gives
  its executor the lineage its machine gives; a host whose policy names
  none gives none, and its custodian says nothing of it. The runbook says
  to copy the outbox without deleting at the destination and without
  putting an older file over a newer one. Tests: a failover after a
  replacement with the standby's copy short of the lineage — the key is
  assembled by the machine that came in and custodian two, and the copy
  keeps the lineage again; in the drill of the hosts' second replacement,
  once the primary is lost each of the three machines of the set in force
  comes to the standby with a request of schema 3 that carries, under its
  own key, the lineage of both replacements; a request without a lineage
  signs the bytes it signed before; while a following holds a lineage to
  the policy, a custodian that carries what the standby knows releases
  its share without waiting, and bytes known are held once. 38 breaks,
  each caught by a test.
- **A machine gives the part of its lineage it can show** (ADR 0042,
  decision 9; step 11; `internal/vault/failover`). A machine put each
  re-dealing that stands for it in the lineage it gives as soon as the
  re-dealing stood on its own record; whoever is given a lineage takes a
  step only with the records of as many members of the new set as the
  threshold, and takes none of the lineage for a step short of them. So
  while a second replacement stood for a machine on its own record
  alone, its lineage was refused, the first replacement's step with it:
  a sentinel that asked it then was refused the set the first left — and
  the standby, which reads the lineage the sentinel keeps, with it —,
  and a sentinel asks a custodian again only for another word. Now a
  machine gives its lineage up to the last step it can show, the step
  `Replacements.Shows` names for its word. Tests: while the second
  replacement stands for a machine on its own record alone, the machine
  gives the lineage of the first, which shows the set the first left, and
  `Shows` names the first; once the second stands for all, each gives
  both, and `Shows` names the second; the first machine for which a first
  replacement stands gives a lineage that shows the policy's set. Three
  breaks are caught.
- **Every point of failure of a machine of three, in a replacement** (ADR
  0042, decision 8; step 11; `internal/vault/failover`). A test carries
  out the first replacement of a set of three, from the policy's own set,
  and the second, from the set the first left — whose machine that comes
  in asks how that set came to be —, each by the machines' own rounds,
  one machine at a time. At every point of it, before the first round and
  after each until the last, one of the three fails: it is started again
  from what it keeps, or it is cut off, reaching nobody and reached by
  nobody, for two rounds of each of the others, and comes back. Whatever
  the replacement, the machine, the point and the failure — 174 cases —,
  the replacement comes to stand for all three as it does with no
  failure: one new sharing, any two of its shares give the key and the
  lost machine's share goes with none, each machine keeps the shares of
  this re-dealing alone, the custodians that stay destroy the key of their
  old share's envelope, the lineage each gives holds to the policy, and no
  log records a fault. Under the race detector the point halfway is run,
  for each machine and each failure. Two breaks are caught; one of them —
  a keeper started again that reads only what is logged after its start —
  by this test and by no other test of the replacement.
- **The hosts replace a second lost custodian by themselves** (ADR 0042,
  decision 8; step 11; `cmd/sagvd`). A drill of five `sagvd failover`
  hosts and the primary's sentinel: custodian 3 is lost and replaced by
  the first machine of the reserve, and the sentinel deals generation 1
  to that set; then custodian 1 is lost, custodian 2 and the machine that
  came in decide that it is, and the second machine of the reserve comes
  into place 1, shown first how its set came to be. Generations 0 and 1
  are in force in the sharings the second replacement made, each machine
  gives the lineage of the two replacements, and generation 2 goes to the
  set the second left and stays by the sentinel's sharing. On the logs
  each holding of a custodian lost ends as replaced, and nobody else is
  held lost. The drills hold a custodian lost after 20 s, much longer
  than a replacement takes to stand for every member, as the protocol
  takes `lost_seconds` to be; the runbook says so to the operator. Two
  rules that only a second loss reaches have each a break the drill
  catches.
- **A custodian's watch returns once the tending beside it is over**
  (step 11; `cmd/sagvd`). The tending of a custodian's shares — its
  keeper's passes and, since the replacements, its rounds, its decisions
  and its dealings — goes on beside its watch, in a goroutine of its own.
  The watch stopped it and returned without waiting, the command then let
  go of its keys, and a pass or a round under way could still sign with
  them: the race detector found a decision's question signed while the
  command zeroed the signing key. Now the watch returns once the pass and
  the rounds under way are over, as the tending after a failover already
  did. Test: the rounds wait on the stop list until they are let go, and
  the watch, stopped meanwhile, does not return before. Two breaks, each
  caught; the test the race detector failed on passes four times under
  it.
- **A custodian hears the set in force for it** (ADR 0042, decision 8;
  step 11; `cmd/sagvd`, `internal/vault/failover`). After a replacement
  the custodians still heard the custodians the policy names, and the
  machine that came in heard nobody: the replaced machine was asked for
  ever, the new one never, and a second loss could not be decided. Now a
  custodian's host hears the set in force for it — the last of its
  keeper's lineage —, every member verified as the policy names it; when
  a replacement has changed the set, the hearing of the set before is
  stopped and one of the new set goes on from it: the machine that came
  in is asked and answered, the one it replaced is not, and that one's
  holding ends as replaced. A machine of the reserve hears the set once
  the replacement stands for it. `Policy.Hearing` takes the set. Tests:
  in the drill of four hosts, the machine that came in and the two that
  stay ask each other whether they are there, and on their logs the two
  that stay held custodian 3 lost and ended that as replaced, and nobody
  else was held lost. Six rules of the code have each a break that the
  drill catches.
- **A custodian's hearing of a new set goes on from the hearing before
  it** (ADR 0042, decision 8; step 11; `internal/vault/redeal/hearing`).
  A hearing is of one set, and stays so; a custodian whose set a
  re-dealing changed is to hear the new one. Now a hearing can be made of
  the new set from the one before it in the same run (`Config.Before`):
  of each member that stays, in its place and by its signing key ID, what
  the hearing before knew goes on — when it last answered, the count of
  its silence, its holding of it lost —; the holding of a machine that is
  no member any more ends on the log as `replaced`; what the hearing
  before owed the log is owed here, and the log is not read again. A
  hearing under another policy, or another custodian's, is not gone on
  from. Test: of four, 1 and 3 held lost and 4 silent for less; 1 answers
  while the log is not free; the set changes, 3 replaced, and the new
  hearing records the end it was owed and 3's as replaced, and holds 4
  lost at the round the hearing before would have, its silence counted
  from then. Eight rules of the code have each a break that the test
  catches.
- **The machines of a re-dealing wait for each other no longer than the
  policy's time for an answer** (ADR 0042, decision 8; step 11;
  `internal/vault/failover`). A round asked the other members one after
  another and waited for each as long as the carrier let it, and the
  host's carrier set no bound: a member that took a question and never
  answered could hold the round — and the host's tending with it, which
  takes the rounds after each pass — for good. Now a round asks every
  member at once and waits for each, for all it asks of it together, no
  longer than a custodian's hearing waits for an answer: a sixth of the
  policy's `lost_seconds` (`hearing.AnswerWait`, `Custody.AnswerWait`); a
  machine asked into a set it was not shown waits for its lineage as
  long. What did not come comes with the next round. Tests: two members
  that do not answer cost a round that time once; one that does not
  answer keeps nothing of the other back; one that answers each thing
  late costs no more; the lineage asked of a member that does not answer.
  Five rules of the code have each a break that a test catches.
- **The hosts replace a lost custodian by themselves, a machine of the
  reserve among them** (ADR 0042, decision 8; step 11; `cmd/sagvd`).
  `sagvd failover` refused a machine the policy names in its reserve. Now
  it arms it as one: until a replacement asks it in it holds nothing, has
  no word, hears no custodian and watches no primary, and answers the
  custodians that deal at the endpoint the policy gives it; asked in, it
  keeps shares in the place the replacement gives it — read again from
  where it keeps the replacement when it is started again — and takes its
  rounds; once the replacement stands for it, it is a custodian of the
  set. Stopped before that, it ends as a stopped custodian does. The
  runbook (`docs/operator/07_failover.md`) says that the custodians
  replace a lost one themselves, and how a machine of the reserve is
  configured and run. Tests: four hosts and the primary's sentinel over
  HTTP — custodian three stops, the two that stay decide it is lost, each
  only until it has opened its replacement, the machine of the reserve
  comes into place three, generation 0 is held by all three in the new
  sharing, the sentinel comes to deal to the set the replacement left, and
  generation 1 is held by all three by the sentinel's sharing and stays
  so; and a machine of the reserve before it comes in, asked in, stopped
  and started again. Twelve rules have each a break that a test catches;
  a failover after a replacement, in which the machine that came in
  releases in its place, waits for the built programs (step 12).
- **A custodian's word names only a re-dealing it can show** (ADR 0042,
  decision 9; step 11; `internal/vault/failover`). A custodian's word
  named the re-dealing its set came by as soon as the re-dealing stood for
  it on its own log; but whoever asks how its set came to be takes a step
  of the lineage only with the records of as many members as the
  threshold, and the sentinel asks a custodian once for each word. Two
  custodians for which the replacement stood at one moment, each with its
  own record alone, could each be asked once and refused, and nothing
  after a replacement changes their words: in a drill of four hosts the
  sentinel still dealt to the set as it was a minute after the replacement
  stood. Now the word names the last re-dealing that stands for the
  custodian whose step it can show (`Replacements.Shows`), and changes
  when it can show more; what a newcomer was shown of the sets before it
  is none of its own. A keeper of re-dealings starts only with that given.
  Tests: the first machine for which a replacement stands names the
  policy's set, and its lineage shows that set, until it keeps another's
  record; the newcomer shown its set names nothing; a keeper told it can
  show what stands for none names none. Four rules of the code have each a
  break that a test catches.
- **A re-dealing deals nothing of a generation the sentinel dealt to the
  set it deals to** (ADR 0042, decision 8; step 11;
  `internal/vault/redeal/replace`, `internal/vault/failover`). The rounds
  of a re-dealing go on after it stands, and they dealt anew a generation
  the sentinel had dealt to the set the re-dealing left — which every
  member held by the sentinel's sharing already —, put another sharing in
  its place and destroyed the one the record names. Now the sentinel's
  record decides (`in_force`): a dealer leaves such a generation out and
  asks no key for it, and a member dealt it finds the dealer wrong, by the
  dealing and the record alone. Tests: two generations the sentinel deals
  to the set a replacement left, each taken first by another machine while
  the rounds go on, with nothing re-dealt, destroyed or held against
  anyone (it failed before the change); the dealer's and the member's
  acts. Four rules of the code have each a break that a test catches.
- **A custodian takes its rounds in the re-dealings of its set by itself**
  (ADR 0042, decision 8; step 11; `cmd/sagvd`). After each pass of its
  keeper — never beside one — and while the operator's stop does not
  stand (a stop list that cannot be read stops them too), the custodian
  opens the replacement of a custodian it holds lost once as many
  custodians as the threshold have decided with it that it is
  (`hearing.Decide`): by the next machine of the reserve, of the machine
  in that place of the set in force. It takes its rounds in each
  re-dealing it takes part in: one it opened, or, as the machine that
  comes in, one it was asked into; asked a key in a replacement it did not
  decide on, it answers and deals nothing. A round's records go on the
  log when nothing else has it, and the keeper is told what a round put
  in force. Tests: a custodian that holds custodian three lost with
  custodian one opens its replacement and asks custodian one and the
  machine of the reserve for a key; alone, under the stop, or asked into
  a replacement it did not decide on, it asks nobody. Seven rules of the
  code have each a break that a test catches.
- **What a machine takes its rounds in, and what it opens** (ADR 0042,
  decision 8; step 11; `internal/vault/failover`). `Replacements.Next`
  is the replacement of the machine held lost in a place of the set in
  force by the next machine of the reserve — every custodian that stays
  comes to the same one; none when that machine was replaced already —;
  `Opened` says whether this machine has opened a re-dealing
  (its opening is kept; asking keeps nothing); `Taking` are the
  re-dealings it takes its rounds in: of this policy, the newest of each
  line, none behind a re-dealing that stands for it. Tests: through two
  replacements, a rival re-dealing of the policy's set, a machine not
  shown its set, and the next policy. Nine rules of the code have each a
  break that a test catches.
- **A custodian under a policy that names a reserve takes part in the
  re-dealings of its set** (ADR 0042, decision 8; step 11; `cmd/sagvd`).
  Its host answered nothing of a re-dealing. Now it keeps them in
  `crosscloud.custody.redealings_dir` (required under such a policy;
  sealed to the TEE, and off snapshots and backups as `keys_dir`),
  verifies every machine the policy names, and answers at its listener
  the other machines — a question for a key, what its parcel holds and a
  statement of it — and the sentinel, how its set came to be. Its rounds
  are the next commit. Tests: it answers custodian one's question for a
  key with its offer and keeps the re-dealing, gives the lineage of the
  policy's own set, and without the directory does not start. Eight rules
  of the code have each a break that a test catches.
- **The machines of a re-dealing carry their statements over HTTP**
  (ADR 0042, decision 8; step 11; `internal/vault/failover`). They gave
  each other what they have from hand to hand, in tests. Now
  `HTTPCarrier` carries a question for a key (`OfferPath`), what a parcel
  holds and a statement of it (`ContentsPath`, `StatementPath`) and the
  lineage of a set (`sentinel.LineagePath`) to the endpoint the
  operator's policy gives for each machine, and reads no answer past what
  the protocol lets it take; a machine answers there
  (`Replacements.ServeOffer`, `ServeContents`, `ServeStatement`,
  `ServeLineage`), each only to its own method, with a question it does
  not take 403, one of a re-dealing it takes no part in 404, and one of a
  set it does not know yet 409. Tests: a lost custodian replaced by the
  machines' rounds over HTTP, each at its own server; what each handler
  refuses; what the carrier does not read. Eighteen rules of the code
  have each a break that a test catches.
- **A round fetches a member's parcel by its contents** (ADR 0042,
  decision 8; step 11; `internal/vault/failover`). A machine's round in a
  re-dealing fetched each other member's whole parcel, every round
  (`Carrier.Parcel`). Now it fetches the contents of the parcel, read as
  the protocol bounds them, and then only the statements it does not
  keep, each by its digest and held to the contents (`Carrier.Contents`,
  `Carrier.Statement`; `Replacements.Contents`, `Replacements.Statement`,
  `ErrNoStatement`); a carrier reads no more than the length it is given.
  What did not come or did not hold is said, and comes again with the
  next round. Tests: the rig's carrier from hand to hand holds what it
  carries to the protocol's bounds, so every replacement test carries
  lawful parcels within them; a round once a replacement stands fetches
  the contents and no statement; what is given for contents and is none,
  or for a statement and is another, is said. Twelve rules of the code
  have each a break that a test catches.
- **The contents of a parcel, by which it is fetched** (ADR 0042,
  decision 8; step 11; `internal/vault/redeal/replace`). A machine's
  parcel of a re-dealing — its dealings, acceptances, records that
  something is in force, and accusations, each with the dealing it
  accuses — had no bound on what it weighs, and a carrier over a network
  could only cut off a lawful parcel or read whatever another machine
  sends. Now a parcel has contents (`Contents`): each statement by kind,
  digest and length. They are read as the protocol bounds them
  (`ParseContents`): of the re-dealing, each item of a kind a parcel
  holds, of a length its kind allows, nothing named twice, and no more
  of a kind than one machine's parcel holds — a dealer opens once and
  deals each generation once, a member accepts and records each set once,
  and accuses, of each other member, no more dealings than that member
  deals —, at most `MaxContentsBytes` of the re-dealing. A member fetches
  the statements it does not keep (`Member.Missing`), each by its digest
  and held to its item (`Item.Admit`), and takes them as a parcel
  (`Contents.Fetch`). Twenty-eight rules of the code have each a break
  that a test catches.
- **`sagvd failover` gives a custodian's failover what the custodian
  holds** (ADR 0042, decision 9; step 11; `cmd/sagvd`). Under a policy
  that names a reserve the failover's executor is given what the
  custodian holds between failovers; `sagvd` gave it nothing, and a
  custodian under such a policy did not start. Now the run builds, each
  time it opens the audit log, a keeper of the primary's chain of its own
  — as the host's keeper that tends the shares was last made, on the
  host's keys — and gives it to the executor, which has it read the
  run's log on before each thing it asks. The keeper that tends the
  shares is not touched: a pass of it may still be on its way when the
  watch ends. Test: a custodian that sees the primary fail while the
  standby keeps it waiting, under a policy that names a reserve, decides
  and goes to the standby. Four rules of the code have each a break that
  a test catches.
- **A failover after a replacement** (ADR 0042, decision 9; step 11;
  `internal/vault/failover`). A custodian's failover held every
  generation to the policy's own set and released the one share the
  sentinel dealt it: after a replacement the record of a generation names
  the set the replacement left, and the key of the envelope of a
  generation dealt anew is destroyed — the failover would have found a
  fault and refused where the custodian holds the generation. Now the
  executor is given what the custodian holds between failovers, as its
  keeper knows it (`Config.Held`, required under a policy that names a
  reserve: `Keeper.ReadOn`, `SetIn`, `Redealt`), and a machine of the
  reserve its place (`Config.Place`). The record is held to the set it
  names, as the custodian's log has it when the standby asks — the keeper
  reads on first: a keeper behind its log would have the custodian say
  it holds no share of what a re-dealing made it —; every share of the
  generation the custodian holds checked is released, the sentinel's in
  its own place and each a re-dealing made, the newest four; an envelope
  whose key went as a re-dealing's shares came in force is no fault; a
  set it does not know is no word; and holding no share of the
  generation is a word the standby counts, which can never keep a
  generation from being restored and lets the standby step back from one
  that can no longer be. Tests: a custodian that stayed and the machine
  that came in fail over after a replacement, and the standby restores
  from their shares — a generation dealt to the set the replacement left,
  and one dealt before it and dealt anew, the custodian's keeper last
  read before the replacement —; each rule of the release; the wiring.
  Thirty-four rules of the code have each a break that a test catches.
- **A custodian's release carries a share of each sharing of the key
  named** (ADR 0042, decisions 6 and 8; step 11; `internal/vault/kms`). The
  release side took one share of a key from a custodian, and refused a
  second as "a custodian has one". During a re-dealing a custodian holds a
  checked share of more than one sharing of a generation, and the standby
  takes one of each. Now `CoordinationRequest.Share` gives the custodian's
  shares of the key the destination named — one of each sharing, no more
  than `MaxSharesOfAKey` (four, as the standby takes) — and the token
  carries each; at least one, each of the key named, all of one place (a
  custodian's shares are at its place in each sharing) and of a sharing
  once, on both ways a release names its shares. A restore is confirmed
  by the receipt of whichever sharing the key came of: held to the
  custodian's share of that sharing when it released one, and — when it
  released none of it — confirmed as not needed while the receipt names
  no release of its own, refused when it does. Thirteen rules of the code
  have each a break that a test catches.
- **The standby hears the set of custodians in force** (ADR 0042, decision
  9; step 11; `internal/bootstrap/crosscloud`, `acp-bootstrap`,
  `internal/vault/failover`). After a custodian was replaced the standby
  took shares, refusals and questions from the custodians the policy names
  still: the machine that came in was nobody there, and the machine that
  was replaced — lost, and maybe in other hands — could still refuse a
  generation and, with one more machine, send the standby back. Now the
  standby reads the lineage its copy of the outbox keeps beside the
  sentinel's records (the operator copies the whole outbox), holds it to
  the policy as the sentinel does (`Policy.HoldLineage`, shared by both),
  takes it only when it carries the lineage held further, and hears the
  machines of the set it shows, place by place: what the machine before
  released or refused in a place whose machine changed is dropped, and a
  lineage that is not taken changes nothing and is named in the custody
  view (`lineage_refused`, beside `in_force`). Under a policy that names a
  reserve, `acp-bootstrap` takes the signatures of the machines of the
  reserve and is given the registry their TEEs and the custodians' are
  verified with (`custody.custodian_verifiers`,
  `custody.insecure_simulated_custodians` for tests); without it, it does
  not start. Thirty-one rules of the code have each a break that a test
  catches.
- **The standby takes from a custodian a share of each sharing of a key**
  (ADR 0042, decisions 6 and 8; step 11; `internal/bootstrap/crosscloud`,
  `internal/contracts/key_release_token`). During a re-dealing a custodian
  holds a share of the old sharing of a generation and of the new, and in
  a failover then, its share of one sharing may be the one that gives the
  key with the others' while the other gives nothing. The standby held one
  share of a key for each custodian — a later release took the place of
  the earlier whatever its sharing —, and a token of shares could carry
  one share of a key. Now the standby holds, from each custodian, one
  share of each sharing of a key, no more than a re-dealing's opening may
  name (`MaxSharingsPerCustodian`, four, as `statement.MaxHeld`); a later
  release of a sharing takes the place of the custodian's earlier one of
  that sharing, and a share of a further sharing is refused; a key is
  assembled from as many shares of one sharing, each from another
  custodian, as the threshold, whichever sharing that is, and the
  custodian's shares of the others are named in the receipt as not taken
  into the key. A token of shares may carry a share of each sharing of a
  key, and is no token when it carries one sharing twice. A custodian's
  refusal of a generation takes the place of every share of it it
  released. Fourteen rules of the code have each a break that a test
  catches.
- **A custodian records a fault only on what it found** (ADR 0042,
  decision 4; step 11; `internal/vault/failover`). A keeper recorded
  `CUSTODY_FAULT` on any error of its check of a share: the maker of
  another custodian's chip that did not answer for the word beside that
  custodian's share, a shares file of its copy or a key of its own that it
  could not read — none of which says anything of what it was dealt —,
  and its word reported it, and a fault on the newest generation has the
  sentinel seal the state anew. In a failover, a key of its own it could
  not read had it refuse the generation under its signature and record a
  fault. Now what a custodian finds against what it was dealt is marked
  as found — a shares file that is not what the record says, a dealing
  that is not what the set the record names is, an envelope dealt to a key
  it destroyed or never had, a share that does not open or does not check
  — and is a fault, as before; what it could not find out records
  nothing, is said in its own log, whole, when the reason changes, and is
  held again at its next pass; in a failover it is no word on the
  generation, and the custodian comes again. Twelve rules of the code
  have each a break that a test catches.
- **A keeper holds a dealing to the set its record names, and a set it
  does not know yet is no fault** (ADR 0042, decision 9; step 11;
  `internal/vault/failover`). A keeper held a dealing of the sentinel's
  to every set it knew of and took one that matched none for a fault: it
  recorded `CUSTODY_FAULT` and its word said so. But the sentinel can know
  a set before a member does — it moves to the set a re-dealing left once
  as many members as the threshold say the re-dealing stands for them —,
  and a machine that comes in by the second re-dealing of a set sees
  generations dealt to the set the first left before it is shown how its
  set came to be. Each recorded a fault that was none, the record stayed
  on its log, and a fault on the newest generation has the sentinel seal
  the state anew. Now a keeper holds the dealing to the set the record
  names (`custody.in_force`) and to no other: the policy's, or the one
  the named re-dealing left, as its own log or the lineage its machine was
  shown has it. A dealing that is not what that set is, is a fault; one
  in which another machine has this machine's place is nobody's; one to a
  set the machine does not know yet records nothing, is said once for that
  re-dealing, and is held to the set once the machine knows it. So for the
  machine that was replaced, should it still run. Ten rules of the
  code have each a break that a test catches.
- **The sentinel deals to the set of custodians in force** (ADR 0042,
  decision 9; step 11; `internal/genome/sentinel`,
  `internal/vault/failover`, `acpctl`). After a custodian was replaced
  the sentinel dealt every generation to the set the operator's policy
  names still: the share of the lost custodian's place went to that
  custodian, and the machine that came in got none. Now a word that names
  a re-dealing the sentinel does not know has it ask that custodian how
  its set came to be (`GET <endpoint>/v1/custody/lineage`). It holds the
  lineage it is given to the policy as anybody does
  (`Policy.SentinelCustody` gives it the way, `CustodyConfig.SetOf`),
  takes it only when it carries the lineage it deals by further, keeps it
  in its outbox before anything else
  (`custody-lineage-<policy serial>.json`), and from then on asks the
  machines of the set it shows for their words and deals to them. A
  machine that came into a place starts over: its shares go to its escrow
  key in the policy until it gives its word, and neither the word nor the
  faults of the custodian before it count for it. Started again, the
  sentinel holds the lineage it keeps to the policy again; one that does
  not hold stops it from starting, and it does not go back to the
  policy's own set by itself. The record of every generation names the
  set its shares were dealt to, by the re-dealing that set came by
  (`custody.in_force`), under the sentinel's signature and its chip's
  report with the rest of the record; so does the heartbeat. A custodian
  that gave a lineage is not asked for one again until it says another
  word, however often the sentinel asks; two askings run one after the
  other. The sentinel `acpctl` starts verifies the TEEs of the machines
  of the reserve with those of the custodians. Thirty-eight rules of the
  code have each a break that a test catches.
- **A machine that comes into a set a re-dealing left knows the sets it
  was shown** (ADR 0042, decision 9; step 11; `internal/vault/failover`).
  A keeper held a dealing of the sentinel's to the sets of its machine's
  own log: the policy's, and those the re-dealings that stand for it left.
  A machine that came in by the second re-dealing of a set, or a later
  one, was no member of the re-dealings before: a dealing to a set one of
  them left had the share of its place go to the machine it replaces —
  nobody's fault, and nothing for it to take —, and its keeper took it
  for a share it could not take, and its word said so. Now a keeper reads
  the lineage its machine was shown when it came in, as it keeps it
  (`KeeperConfig.Shown`, `kept.Store.Lineage`), whenever that changes,
  holds it to the policy as anybody does, and to the set the first
  re-dealing on its own log deals anew; and holds a dealing to the sets
  it shows as it holds one to the policy's. A lineage that does not hold,
  that ends in another set, that was kept and is no longer, or that
  cannot be read, is said. Nine rules of the code have each a break that
  a test catches.
- **A custodian's word names its set in force** (ADR 0042, decision 9;
  step 11; `internal/genome/sentinel`, `internal/vault/failover`). The
  sentinel is to deal to the set of custodians in force, and a custodian's
  word said nothing of which set that is for it. Now it names the
  re-dealing by which the set in force for it came to be, as its own log
  has it, and none while the set is the policy's (`Word.InForce`): under
  the custodian's signature and its chip's report with the rest of the
  word, and what is no re-dealing's ID is no word. A keeper names the last
  re-dealing that stands for its machine. Nothing reads it yet: the
  sentinel's part is the step after next. Three rules of the code have
  each a break that a test catches.
- **Ten custodians lost one after another, by the machines; and every
  moment at which the certificate of the replacement before may come**
  (ADR 0042, decision 8; step 11; `internal/vault/failover`,
  `internal/vault/redeal/replace`). Tests, and no change to what a
  machine does. By the machines themselves, each with its keeper and its
  store: ten custodians are lost one after another and each is replaced
  by the two that remain and the next machine of the reserve — once each
  when the replacement before has put every generation in force, and
  once as soon as every member holds its share of the new sharing, in
  an order of rounds the test draws, the two that remain going on with
  the replacement before while the next one runs. After the third loss
  no custodian of the policy is left, and each machine that comes in is
  shown the set by one that was shown the beginning of its lineage in
  its turn. After the tenth, any two shares give the keys the sentinel
  sealed, each machine gives the ten re-dealings and they hold to the
  policy, and nobody has recorded a fault. By the acts of the members:
  the certificate of a generation, of the first replacement, reaches
  each of the two custodians that remain at one of six moments of the
  second — before it opens, once opened, once dealt, once accepted, once
  in force, never —, thirty-six orders, and each comes to the same: the
  generation is dealt anew from the sharing both hold a share of, is in
  force for all three machines by the second replacement, and the first
  puts nothing in force after that.
- **A second custodian that is lost is replaced by the machines, as the
  first was** (ADR 0042, decisions 8 and 9; step 11;
  `internal/vault/failover`). A machine took part in re-dealings of the
  policy's own custodians and of no other set: under one policy a second
  custodian that was lost stayed lost. Now a machine takes part in a
  re-dealing of any set it knows to have been in force — the policy's
  own, a set that a re-dealing which stands for it left, by its own
  log, or a set it was shown the lineage of — at a later rank of the
  reserve than the replacement that made that set
  (`Replacements.Refresh`, `ErrNotShown`). A custodian that stays knows
  its set by its log. The machine that comes in was no part of the
  re-dealings that made the set: asked for a key, it answers nothing,
  and asks the custodian whose question it was — one under the key the
  policy names for that custodian, and no other — how the set came to
  be (`Replacements.Learn`, `Carrier.Lineage`). It holds the lineage it
  is given to the policy, holds the set it ends in to the set it is
  asked into, keeps it where a restart finds it, and answers from then
  on. Every machine gives the lineage of its set to whoever asks: what
  it was shown of the re-dealings before it came in, and the
  re-dealings that stand for it as it keeps them
  (`Replacements.Lineage`). The acts of a machine are given by its
  keeper every sharing it holds a checked share of and its share of the
  one dealt anew (`Replacing.Holds`, `Replacing.Share` by the sharing),
  and what it keeps of the re-dealings of its lineage before this one,
  so that a generation in force in the second replacement has what was
  kept of it in the first destroyed. Tests: a second custodian lost and
  replaced by the two that remain — one of them the machine that came
  in for the first — and the next machine of the reserve, with the same
  keys before and after, the lineage of two re-dealings held to the
  policy, and the machine that came in started again; what is given
  for a lineage and is none; a question that is nobody's; a re-dealing
  back in the order of the reserve; a custodian that stays asked into a
  set it does not know. Thirty rules of the code have each a break
  that a test catches, three of them rules that were there, in the code
  as it reads now.
- **A keeper names every sharing its custodian holds a checked share
  of** (ADR 0042, decision 8; step 11; `internal/vault/failover`). A
  keeper named what a re-dealing had put in force for its custodian, one
  sharing of a generation. An opening now says every sharing its dealer
  holds a checked share of, and the keeper gives that
  (`Keeper.Holdings`, in the place of `Keeper.Redealt`): for each
  generation of which the custodian holds a share of a sharing that a
  re-dealing made, the sharing in force for it — what the sentinel
  dealt, until a re-dealing put the generation in force; what that
  re-dealing made, from then on — and after it the sharings the
  custodian joined a share of, and keeps, in the re-dealings that stand
  for it after that one, in the order of its lineage, whatever order
  its store lists them in. Each is named with the commitments its share
  is kept with, the newest `MaxHeld` of a generation. A generation held
  by the sentinel's sharing alone is not named; nor is what the
  custodian keeps of a re-dealing that does not stand for it, what it
  keeps of a re-dealing before the one by which it holds the
  generation, or a sharing whose share does not open or is of another
  sharing than the one named. And the keeper gives the custodian's
  share of any of them, or of the sentinel's sharing, by the sharing
  (`Keeper.ShareOf`). The generations a custodian deals when its set is
  dealt anew are all those it holds a checked share of, the ones it has
  only joined among them (`Keeper.Held`). A store of re-dealings that
  cannot say what it keeps is said, and nothing is named: an opening
  that named less than its dealer holds would have a generation dealt
  anew from an older sharing. Nothing gives this to the acts of a
  member yet. Twenty-one rules of the code have each a break that a
  test catches.
- **A re-dealing deals a generation anew from the newest sharing every
  dealer holds a share of** (ADR 0042, decision 8; step 11;
  `internal/vault/redeal/statement`, `internal/vault/redeal/replace`).
  An opening named one sharing of a generation, the one in force for its
  dealer, and a generation was dealt anew when every dealer named the
  same. A sharing comes in force for one custodian before another. A
  custodian lost when every member had signed for its share of a new
  sharing, with the certificate at one of the two that remained and not
  yet at the other, left the two naming different sharings: the
  generation was not dealt anew, and after the replacement two machines
  of three held it. The loss of either would have lost it. A share that
  a machine has joined and checked is its share whether the sharing is
  in force for it or not — in force says that the shares it replaces
  may go, and no more. So an opening now names every sharing its dealer
  holds a checked share of, each with its commitments (`Dealing.Holds`,
  `Dealing.Held`; at most `MaxHeld` of a generation), and a generation
  is dealt anew from the newest that every dealer names, the order
  being that of the dealer in the lowest place (`Member.Holds`, and
  `Member.Held` by the sharing). A dealer deals its share of that
  sharing, in force for it or not. A member takes a dealing by the
  opening of its own dealer, and holds the first commitment of the
  sharing dealt anew to the sentinel's record; a generation is joined
  when every dealer dealt it from one sharing, and what two dealers
  deal from different sharings is joined into nothing, keeps nothing
  else from being joined, and shows nobody wrong. A dealer is on the
  record as wrong when its dealing names a sharing that is none of
  those its opening names, and when it deals a sharing its opening
  names that is of another key than the sentinel sealed. Dealers that
  hold no sharing of a generation in common deal nothing of it: that is
  two custodians lost within one replacement. The limit "One custodian
  at a time" of ADR 0042 says what the code needs: both that remain
  work correctly until every member holds its share, not until a
  certificate has reached anyone. Tests: a custodian lost with the
  certificate at each of the two that remain, at neither, and at
  nobody; dealers with no sharing in common; ten custodians lost one
  after another, each as soon as every member holds its share, the
  machines of the replacements before still giving each other what
  they hold. Forty-one rules of the code have each a break that a test
  catches, among them the rule as it was. No machine takes part in a
  re-dealing of a set that an earlier one left yet.
- **An opening carries the commitments of each sharing it names** (ADR
  0042, decision 8; step 11; `internal/vault/redeal/statement`,
  `internal/vault/redeal/replace`, `internal/vault/failover`). An
  opening named the sharing a re-dealing made by its ID, and a member
  that was no part of that re-dealing — the machine that comes in — had
  to be shown the commitments some other way before it could take a
  share dealt anew from it. Now the opening gives them (`Holding`
  carries `Commitments`): the ID is a digest of the commitments, an
  opening whose two do not agree is none, and one its dealer signed all
  the same shows the dealer wrong by itself. A member holds what it is
  dealt of such a sharing to what the openings carry, and so does
  whoever judges an accusation over it; a machine is shown nothing
  beside the openings (`Member.Made` and `Keeper.Made` are gone). A
  keeper names what it holds by re-dealings with the commitments kept
  with its share, and does not name a generation whose share is not
  where it keeps the re-dealing (`Keeper.Redealt`). The rule for what a
  re-dealing deals anew is what it was. No statement of this kind has
  left a machine yet. Thirteen rules of the code have each a break that
  a test catches: ten that are new, and three that were there, in the
  code as it reads now.
- **The store of re-dealings keeps the lineage a machine was shown**
  (ADR 0042, decision 9; step 11; `internal/vault/redeal/kept`). A
  machine that comes into a set is shown how that set came to be, and is
  asked for it in its turn — by the sentinel, by the standby, by the next
  machine that comes in. When the custodians that were there from the
  first are gone, nobody else has the beginning of it. `Store.PutLineage`
  keeps what the machine was shown, as it came, in place of the one kept
  before, where a restart finds it; `Store.Lineage` gives it back, or
  none. A lineage is of 1 to `MaxLineageBytes` bytes, and what the store
  cannot read of it is said and is not "none". Nothing shows a machine a
  lineage yet. Seven rules of the code have each a break that a test
  catches.
- **A round does not hold the machine while it waits for another**
  (ADR 0042, decision 8; step 11; `internal/vault/failover`). A round
  of a machine in a re-dealing made its questions, asked each member
  for a key and for its parcel, took what came and took its turn — with
  the machine held from the first to the last. A machine that is held
  answers nobody: two machines whose rounds fell at one moment would
  each have waited for the other's answer for as long as the carrier
  let them, and done so again at their next rounds. Now a round makes
  what it asks, asks with the machine free for what reaches it — a
  question for a key, a request for its parcel —, and takes what came
  and its turn when the asking is over. No program ran rounds over a
  network yet. Each question has a number drawn for it, a source that
  gives nothing is said, and what is given for an offer and is none is
  said and opens nothing. Twenty-three rules of the round have each a
  break that a test catches, the fourteen that were there in the code
  as it reads now.
- **A keeper counts every share it keeps of a re-dealing, and says what
  it holds by re-dealings** (ADR 0042, decisions 8 and 9; step 11;
  `internal/vault/failover`). The policy's count of generations was held
  over the shares by which a custodian holds a generation. A share it
  made in a re-dealing that never put it in force — the re-dealing did
  not come to stand, or a later one overtook the generation — lay where
  the re-dealing is kept for good: it opens the generation as much as
  the other does, with enough of its kind, and nothing had it destroyed.
  The keeper now lists what its custodian keeps of re-dealings
  (`RedealtShares.Kept`, `KeptShare`) and destroys each such share by
  the conditions of the others — the generation past what the policy
  keeps, a later one held for the quarantine, the standby's word, the
  operator's stop —, under the generation its genome key names, with
  the same record. A destruction of the keeper's own that is on the log
  and was not carried out is carried out at its next pass, of whichever
  share it is; what a re-dealing records of another share is that
  re-dealing's to finish. A store that cannot say what it keeps fails
  the pass, and destroys nothing. And a keeper gives what a re-dealing
  of its set needs of it: the generations it holds by sharings that
  re-dealings made, oldest first (`Keeper.Redealt`, what its opening
  says), the commitments of such a sharing by its ID (`Keeper.Made`),
  and the sets of its lineage with the re-dealings that stand for it
  (`Keeper.Lineage`). Thirty-two rules of the code have each a break
  that a test catches: eighteen that are new, and fourteen of the
  keeper's that were there, in the code as it reads now.
- **What a re-dealing deals anew is one thing for every member** (ADR
  0042, decision 8; step 11; `internal/vault/redeal/replace`). A member
  records a dealer wrong whose dealing names another sharing than the
  one dealt anew, and went by the one sharing it was given for a
  generation. That is right while every sharing is the sentinel's. A
  sharing that a re-dealing made comes in force for one custodian
  before another, and a second re-dealing begun in between would have a
  member hold an honest dealer's share to a sharing the dealer did not
  hold yet, or no longer. Now the acts of a member go by what the
  openings say (`Member.Holds`, `Member.Made`): a re-dealing deals anew,
  by the sentinel's sharing, every generation that its dealer's opening
  does not name, and by a sharing that a re-dealing made, every
  generation that the opening of every dealer names by it. A dealer
  deals the second kind once it holds the other dealers' openings, and
  deals generation by generation: what cannot be dealt now is said, and
  the rest is dealt all the same. A generation the dealers do not hold
  alike is not dealt anew (`ErrNotHere`); it stays with those who hold
  it, and nobody is at fault. A dealer is recorded wrong for the sharing
  its dealing names only where every reader finds the same: against its
  own opening, whichever of the two came first, or — where the opening
  does not name the generation — against the sentinel's record, and the
  record of the fault names the opening. Until a dealer's opening is
  here, a dealing of it that names anything but the sentinel's sharing
  is not taken and shows nothing. An accusation over a share of a
  sharing that a re-dealing made is judged by that sharing. And when a
  generation comes in force, a member destroys what it keeps of it in
  the re-dealings before: its share of the sharing replaced, and now
  also a share it made there that never came in force — which an
  earlier re-dealing could otherwise have put in force after a later
  one. Ten custodians lost one after another are replaced this way, each
  opening naming what the replacement before made. Twenty-seven rules of
  the code have each a break that a test catches.
- **An opening says what its dealer holds** (ADR 0042, decision 8;
  step 11; `internal/vault/redeal/statement`). The dealing by which a
  custodian opens a re-dealing — the one that deals no generation — can
  now name the generations its dealer holds by sharings that
  re-dealings made, each by its genome key and the ID of that sharing
  (`Dealing.Holds`, `Maker.Open`): once each, oldest first, as many as
  a re-dealing deals, under the dealer's signature and its TEE's report
  with the rest. Only an opening says it. A dealing of a generation is
  held to the opening of its dealer (`Opened`): of a generation the
  opening names, it deals the sharing named, or the two statements
  together show the dealer wrong, whoever reads them. This is what a
  re-dealing of a set that an earlier one left will go by — the sharing
  such a one replaces is not the same for every member at every moment,
  and so is said before anything is dealt. Nothing reads it yet, and an
  opening that names nothing has the form it had. Fourteen rules of the
  code have each a break that a test catches.
- **A machine carries a replacement out by its own rounds** (ADR 0042,
  decision 8; step 11; `internal/vault/failover`). What one machine
  does in a re-dealing was acts of a package, given their parts by the
  tests. `Replacing` now gives a machine those parts from what it has:
  the policy (the re-dealing is one the policy lets its own custodians
  make — the machine the reserve has at that rank, into one place —, to
  a set the machine is of; nothing takes part in a renewal), the signing
  key and the chip the policy names for each member, its own store of
  re-dealings (the other re-dealings of the same set, at most one of
  which stands), and its keeper (`Keeper.Share`, and `Keeper.Sealed` in
  place of `Keeper.Sharing`). `Replacements` carries a re-dealing out
  round by round over a `Carrier`: a custodian that deals asks each
  member for a key, once; the machine fetches every other member's
  parcel and takes it, each statement as its maker's or not at all; and
  it takes its turn. Its own parcel is there for whoever asks. A member
  that does not answer delays a replacement and loses nothing of it,
  and a machine started again in the middle goes on with what it keeps.
  In the tests three machines replace a lost custodian this way, from
  hand to hand: the new shares give the key the old ones gave, the
  share of the lost custodian fits none of them, the keys of the
  replaced shares' envelopes are destroyed, a generation the sentinel
  deals to the old set afterwards is dealt anew, and the lineage any
  member gives shows the new set to whoever holds the policy. Three
  things hold for whatever reaches a machine. Nothing is kept on what
  is under no signature: a machine comes to keep a re-dealing by its
  own first round or by the question of a custodian that deals in it,
  held to that custodian's key first, and nothing that arrives waits to
  be looked at later. A rank of the reserve names one machine, which
  comes into one place: a machine takes part in one re-dealing of the
  set to it. And a statement that says of itself that it is of a place
  the set has not is nobody's, and brings nothing down. A re-dealing of
  a set that an earlier one left is not carried out yet: a member
  records a dealer wrong whose dealing names another sharing than the
  one replaced, and of such a set that sharing is not the same for
  every member at every moment — the custodians that deal are to say
  what they hold, in their openings, before anything is dealt. Until
  then a second custodian lost under one policy is not replaced.
  Fifty-seven rules of the code have each a break that a test catches.
- **The machine that came in has a keeper, and a keeper gives its share
  of the sharing in force** (ADR 0042, decisions 8 and 9; step 11;
  `internal/vault/failover`). A keeper was of a custodian the policy
  names, and held every dealing of the sentinel's to the policy's
  custodians. A machine of the reserve now has one in the place it
  takes (`KeeperConfig.Place`), and a keeper holds a dealing to the
  sets of its machine's lineage — the policy's, and the set each
  re-dealing that stands for it left in force, read from its own log —
  the newest first, each machine to the signing key and the chip the
  policy names for it (`KeeperConfig.Machines`). The machine that came
  in takes what is dealt to its own keys; a generation dealt to the set
  as it was before, with the share of its place at a key of the machine
  it replaced, it neither takes nor reports — that is found once, and
  not checked again at every pass. A custodian with a re-dealing on its
  log and no verifier for a machine of the new set is not started. And
  a keeper gives what its custodian deals when the set is dealt anew:
  its share of a generation in the sharing in force, with the
  commitments of that sharing (`Keeper.Share`) — the share a re-dealing
  made, or the sentinel's, opened from its envelope and held to the
  seal record —, and the generations it holds (`Keeper.Held`).
  Twenty-seven rules of the code have each a break that a test
  catches.
- **The policy's side of a set in force, and a keeper's way to its
  custodian's store of re-dealings** (ADR 0042, decisions 8 and 9; step
  11; `internal/vault/failover`). A lineage is held to the operator's
  policy, and the policy now gives what it is held to: the set it
  names (`Policy.Set`); its custodians, its reserve in the operator's
  order, its threshold, and what the statements of each machine are
  held to in whatever place a set gives it — that machine's own signing
  key and its own chip (`Policy.Named`, with `Policy.MachineVerifiers`
  for the custodians and the reserve alike); the custodians of a set as
  the policy names each machine (`Policy.InForce`); and the re-dealing
  it lets a set make — the machine the reserve has at a rank into one
  place (`Policy.Replacement`). A machine the policy does not name is
  held to nothing, whatever verifier is given under its name. `KeptShares` is
  the keeper's `RedealtShares` over the store of re-dealings: the share
  of a genome key in the re-dealing with that ID, opened with its
  commitments, or destroyed there once; a share that is destroyed
  already or was never kept is nothing to destroy, and what the store
  refuses is not passed over. Thirty-three rules of the code have each
  a break that a test catches. Nothing calls these yet.
- **The policy's count of generations is of the shares re-dealings
  made too** (ADR 0042, decision 9; step 11; `internal/vault/failover`).
  After a re-dealing, what opens a generation is the share the
  re-dealing made, where the custodian keeps the re-dealing; nothing
  destroyed it, so custodians taken whole long after a replacement
  would have given every generation that was in force at it. A
  custodian now destroys such a share as it destroys a key: when its
  generation is past what the sentinel's records and the policy's
  quarantine have it keep, it has itself held a later generation for
  the quarantine — taken, or put in force by a re-dealing —, the
  standby holds whole a generation late enough, and no stop of the
  operator's stands. `KEY_SHARE_DESTROYED` is on the log first, and
  names the re-dealing, the sharing and the standby's word; a
  destruction on the record that was not carried out is carried out at
  the next pass. The custodian's way to what it keeps of re-dealings is
  one interface (`RedealtShares`: open a share, destroy one), in place
  of the function of the entry below. Twenty-nine rules of the code
  have each a break that a test catches.
- **The key of an envelope whose shares a re-dealing replaced is
  destroyed** (ADR 0042, decisions 8, 9 and 10; step 11;
  `internal/vault/failover`). A re-dealing ends with the old shares
  destroyed: until then the share of the machine that was lost can
  still be put together with them. Of a share the sentinel dealt, what
  there is to destroy is the key of its envelope, and a custodian's key
  went by the policy's count of generations, its quarantine and the
  standby's word alone. Now a key that opens nothing but shares of
  sharings a re-dealing replaced goes for that, without the standby's
  word: every generation it opens is held still, by the re-dealing. It
  goes when the custodian's copy of the outbox shows everything the
  sentinel dealt to the key — where that began, and that it is over: a
  later generation went to a later key, or the sentinel's heartbeat
  names a word of the custodian's that offers a later key, with the
  chain held up to the heartbeat's last link —, when every generation
  among that is in force by a re-dealing on the custodian's own log
  with the share it made where the custodian keeps it, and when the
  operator's stop does not stop everything. It does not go at the
  moment the new share comes in force: a sentinel that still held the
  word that offered the key would deal the next generation to it, and
  the custodians that stay would have destroyed their keys at one
  moment. Nor does it wait for the next generation to be sealed: the
  heartbeat is read for the word the sentinel holds. The record
  (`KEY_SHARE_DESTROYED`) names, for each generation, the re-dealing
  and the new sharing (`replaced`) in place of a standby's word. A copy
  that records were taken out of destroys nothing, and a keeper of the
  chain a standby continues destroys no key, as before; the decision's
  limits say what a silent sentinel and a failover leave. What a keeper
  puts on its custodian's log it has read, when nothing was put there
  beside it. Thirty-nine rules of the code have each a break that a
  test catches.
- **A custodian's keeper reads the records of a re-dealing, and its word
  names the sharing in force** (ADR 0042, decisions 4, 8 and 9; step 11;
  `internal/vault/failover`). A custodian between failovers says to the
  sentinel which generations it holds, each by its key and its sharing.
  Once a re-dealing has put new shares of a generation in force for it —
  the `CUSTODY_SET_CHANGED` record on its own log, under this policy and
  of its own place — the keeper holds, of that generation, its share of
  the new sharing, where the custodian keeps the re-dealing
  (`KeeperConfig.Redealt`), and the word names that sharing. It names
  the generation only while the share is there, of that sharing: one
  that cannot be opened, another sharing kept in its place, or a
  custodian with no way to what it keeps is not a share held — and a
  fault recorded of the sentinel's dealing of that generation is not
  said of it either. What a re-dealing put in force is held apart from
  what the sentinel dealt: the destruction of a key of the custodian's
  store takes the share of the envelope and leaves the share of the
  re-dealing; a keeper of the chain a standby continues still offers a
  key no word offered before; and a generation in force by a re-dealing
  is not taken from the sentinel's record — so the machine that came
  in, to whose place the record deals a share at a key of the machine
  it replaced, records no fault there. A keeper that is running is told
  that something was put on the custodian's log beside it
  (`Keeper.Changed`) and reads the log on before its next pass, by its
  host's leave; until then it goes by what it had read. A share
  destroyed where a re-dealing is kept (`KEY_SHARE_DESTROYED` that
  names a re-dealing) is not read as a key of the custodian's store
  destroyed. Twenty-four rules of the code have each a break that a
  test catches. The sentinel does not read a word's new sharing as held
  yet: that, and a release after a replacement, are the next parts of
  this step.
- **The lineage of a set in force** (ADR 0042, decision 9; step 11;
  `internal/vault/redeal/replace`). When a custodian is replaced nobody
  signs a new policy: what says that the set changed is the re-dealing
  that stands. A `Lineage` is the re-dealings that have come to stand
  since the policy, each with the acceptances of its openings by every
  member of its new set and with the records, by as many of those
  members as the policy's threshold, that it stands for them
  (`Member.Standing` gives a machine's step of it, with its own record
  and those of the other members that it keeps). The acceptances alone
  show nothing: an acceptance binds nobody, a custodian that stays
  accepts the openings of every re-dealing of its set, and at most one
  of them comes to stand — so two re-dealings of one set, to the first
  machine of the reserve and to the second, would each have passed for
  the one that stands. `Named.Set` holds a lineage to the policy as whoever was no part
  of its re-dealings does — the standby that is given a share, the
  sentinel that deals the next generation, a custodian that was no
  member — and returns the set it ends in: each re-dealing is under this
  policy and of the set the one before it left, changes one place and no
  more, brings in the machine the policy's reserve has at its rank, the
  reserve gone through in the operator's order, and stands on the
  acceptances of every member, each under the key and the TEE the
  policy names for that machine. `Named.Sharing` holds the certificate
  of a generation's new sharing (`Member.Certificate`) to the lineage
  and to the sharing in force before it: the new one is of the same
  key, or it is none. A renewal — every custodian deals, the set stays —
  is a step that changes no place and takes no machine of the reserve;
  it runs in the tests by the acts that run a replacement, and any two
  of the renewed shares give each key. Forty-three rules of the code
  have each a break that a test catches. Nothing calls these acts yet.
- **The share a replacement replaces is destroyed when its generation is
  in force, and one replacement follows another** (ADR 0042, decision 8,
  *More than one re-dealing of a set* and *What it gives*; step 11;
  `internal/vault/redeal/replace`). A custodian that stayed through a
  replacement holds its share of the new sharing where it keeps that
  re-dealing. When a later replacement of the set puts the generation in
  force, that share — of the sharing replaced, and of no other — is
  destroyed: the destruction is on the audit log first
  (`KEY_SHARE_DESTROYED`: the re-dealing whose share it was, and the one
  in which the generation is in force), once, and is finished after a
  restart that fell between. A share the sentinel dealt lies in an
  envelope to a key of the custodian's and goes with that key, by the
  custodian's keeper, as before. In the tests ten custodians are lost
  one after another — whichever place they held, the machines that came
  in before among them — and each is replaced by the next machine of the
  reserve, while the sentinel seals new generations for the set in
  force. After each replacement any two shares of the set in force give
  every key, and what a custodian that stayed held of the sharing
  replaced is destroyed where it was kept; after the last no machine of
  the first set is a custodian, and nothing the first set held is a
  share of anything in force. Eight rules of the code have each a break
  that a test catches. Nothing calls these acts yet.
- **What the machines of a re-dealing give each other, and a machine's
  turn** (ADR 0042, decision 8, *How the statements travel*; step 11;
  `internal/vault/redeal/replace`). A `Parcel` is one machine's own
  statements of a re-dealing as it keeps them: its dealings, its
  acceptances, its records that something is in force, and its
  accusations, each with the dealing accused. It carries nothing that
  is not on its machine's log. `Take` takes a parcel statement by
  statement, each as its maker's or not at all, says what it did not
  take, and takes the rest all the same. `Turn` is everything a machine
  does in a re-dealing without being asked: it finishes what a restart
  cut off, opens and deals when it is a custodian that stays, joins and
  accepts, has the re-dealing stand and puts its generations in force —
  each as far as the rules and what it has heard let it —, makes up its
  parcel, and says whether a fault is on its record or another
  re-dealing stands for it, and what could not be done yet. In the
  tests the three machines of a replacement give each other parcels
  under twelve schedules drawn at random — two in five questions and
  parcels lost, a custodian started again with no offer in its memory
  one turn in five, the turns in any order — and under each the
  re-dealing comes to stand for all three, every generation comes in
  force, any two of the new shares give each key, and every record is
  on its log once. Two things came with it. A machine with a fault on
  its record finishes what it put in force before the fault: its
  record, and the shares destroyed for it. And a custodian with nothing
  left to deal is asked for no offers. Thirty-one rules of the code have each
  a break that a test catches. Nothing calls these acts yet.
- **Every member names whoever an accusation shows wrong** (ADR 0042,
  decision 8, *A sub-share that does not check*; step 11;
  `internal/vault/redeal/replace`). A member that is dealt a sub-share
  which does not open or does not check accuses its dealer and gives up
  the key it offered; that was in the tree. `Accused` is what every
  other member does with that accusation and the dealing it is of — the
  dealer accused among them: it judges by the two statements alone
  (`statement.Dispute`), each taken as its maker's, and comes to the
  dealer, to the member that accused, or to nothing. Nothing is shown,
  and nothing taken, by an accusation of another dealing, by one that
  gives up another key than that of the accuser's offer, on a sharing
  this machine has no record of, or by a statement that is not its
  maker's. What is shown is kept — the accusation, and the dealing
  unless the machine took or made it — and then on the audit log
  (`CUSTODY_FAULT`: who is wrong, as the dealer or as the member that
  accused, the dealing, the accusation, and why). From the keeping on
  the machine accepts nothing of the re-dealing, deals nothing in it
  and has nothing of it stand, whichever of the two is wrong. An
  accusation that comes again comes to the verdict on the log, and is
  not judged a second time; each accusation has its own verdict there,
  and a verdict of another re-dealing is none of this one's. `Judge`
  finishes what a restart cut off between the keeping and the record;
  a machine's own accusations stay `Resume`'s. Thirty rules of the code
  have each a break that a test catches. Nothing calls these acts yet.
- **A custodian that stays deals: it asks, opens the re-dealing and
  deals its shares** (ADR 0042, decision 8, *Who comes in* and
  *Re-dealing*; step 11; `internal/vault/redeal/replace`). `Ask` makes
  the custodian's question to another member of the new set for a key,
  under its signing key and with a number of its own. `Bid` takes the
  answer: the question is held to this machine's own key first, and the
  offer to that question — the member asked, under its signature and
  its TEE's report, to that number, in this re-dealing, of a key of the
  family of its escrow key in the policy. An offer made to another
  custodian, in another re-dealing or to no question is none. `Open`
  makes the dealing that deals no generation, once: opened before, it
  gives the opening the machine keeps. `Deal` deals the machine's share
  of each genome key named that it has not dealt in this re-dealing —
  the share is its host's to give, the commitments are those of the
  sentinel's record and of nothing else —, to every member of the new
  set and to itself, each of the others' sub-shares in an envelope to
  the key of that member's offer; oldest first, each key once, in as
  many dealings as it takes: a dealing names at most 64 generations and
  is of at most 4 MiB with what every dealing of its dealer carries.
  Each dealing is kept with the sub-shares the machine dealt itself,
  then on the audit log (`KEY_SHARES_REDEALT`, act `opened` or `dealt`:
  the dealing, and each generation with the sharing replaced and the ID
  of the fresh dealing), and only then has the caller it to send;
  `Dealings` gives all of them again, and finishes the record of one
  that a restart cut off from it. The rules for more than one
  re-dealing of a set are asked before each act: with a fault on its
  record a machine asks nothing, opens nothing and deals nothing
  (`ErrStopped`), nor does one for which another re-dealing stands
  (`ErrElsewhere`), and it deals only in a re-dealing it has opened
  (`ErrUnopened`). The whole replacement runs in the tests by the acts
  of the three machines alone, seventy generations in two dealings
  among them. Fifty-one rules of the code have each a break that a test
  catches. Nothing calls these acts yet.
- **A dry run of the authority-quorum kit ends its machines whole, and
  leaves nothing running**
  (`scripts/hardware-test/authority-quorum/dry-run.sh`). A machine of
  the dry run starts loops of its own and ends them at its own end; a
  dry run that was over before that — it did not pass, or was
  interrupted — killed the machine and not its loops, which ran on for
  good on a directory that was gone: thirty-two of them were found on
  the workstation these runs are made on, the oldest two days old. Each
  machine now leads a process group of its own, and the run ends the
  group; a group is a machine of the run only while a process of this
  kit or of this run is in it; a run that is killed outright is cleaned
  up after by a guard it started; and a run that leaves a process
  running has not passed. Shown by a dry run sent SIGTERM while its
  machines work, one sent SIGKILL and one left to end: 8 processes left
  of 26, 28 of 28 and none before; none, none and none now. `run.sh` and
  the machines' scripts are as they were.
- **A re-dealing comes to stand for a member, and its generations come
  in force** (ADR 0042, decision 8, *When the new shares stand* and
  *More than one re-dealing of a set*; step 11;
  `internal/vault/redeal/replace`). A member takes the acceptances of
  the others, and their records that something is in force, each as its
  member's — under its signature and its TEE's report, of this
  re-dealing — and keeps them; one it keeps is not held to its chip's
  report a second time. `Stand` then does what the rules for more than
  one re-dealing let the machine do. The re-dealing comes to stand for
  it on the acceptances of the dealers' openings by every member of the
  new set, when none of the set stands for it yet, and behind another
  dealer when it has opened a later one. Once it stands, every
  generation the machine holds the acceptances of every member for is
  put in force. Of each the machine signs a record that names the
  acceptances it went by; the certificate is held once more as whoever
  reads the record will hold it, so that an acceptance which lies under
  a member's place and is another machine's makes none. The record is
  kept, then on the audit log (`CUSTODY_SET_CHANGED`: the re-dealing,
  the set that held the shares and the set in force, the certificate,
  and the generations with the sharing replaced and the new one), and
  only then are the machine's shares of that generation in the other
  re-dealings of the set destroyed — each destruction on the log first
  (`KEY_SHARE_DESTROYED`). Done again, after a restart at any of these,
  nothing is signed, recorded or destroyed twice, and what was begun is
  finished. What a machine has done in the re-dealings of a set is read
  from where it is kept each time, into the rules of
  `internal/vault/redeal`; a machine for which a re-dealing stands
  offers no key in another, joins nothing of it and has it not stand
  (`ErrElsewhere`), and one with a fault on its record has nothing
  stand (`ErrStopped`). A re-dealing of another set among those of this
  one, and two re-dealings of one rank, stop the machine. The share of
  the sharing a generation replaces is not destroyed here: it lies
  under a key that may open other generations, and goes with that key,
  by the custodian's keeper, when every generation the key opens is in
  force or past what the policy keeps — the record on the log is what
  the keeper goes by. Seventy-seven rules of this, forty-nine of the joining and
  fifty-five of a member's other acts have each a break that a test catches.
  Nothing calls these acts yet.
- **The kit's check names the custodians' certificates among what the
  postman carries** (`scripts/hardware-test/authority-quorum`). In three
  clouds the custodians answer each other under certificates of their
  own, and the operator hands each the certificates of the others
  (`word-cas.pem`); the postman carried the file to the two custodians
  outside the run's cloud, as it must, and the check that holds a record
  to what `custodian.sh` reads of the store did not name it. The
  acceptance on real machines in three clouds said so: 95 checks of 97,
  the two that failed being that one for each custodian — the custodians
  had heard each other across the three clouds, and the standby had
  restored. A dry run has no such certificates and could not show it.
  The check names the file now. The list is in `postman.sh` and in
  `check.sh` in the same words, read by the same reader, and `run.sh`
  and `dry-run.sh` begin no run on two lists that differ.
- **The rules for more than one re-dealing are of the set, and hold for
  every generation** (ADR 0042, decision 8, *More than one re-dealing of
  a set*; step 11; `internal/vault/redeal`). The rules were of one
  sharing: a holder puts a re-dealing in force unless it has dealt in a
  later one. A set holds a sharing for each generation, and a dealer
  deals its generations in several dealings. Held to each generation
  apart, the rules would let one generation come to stand in the
  re-dealing to the first machine of the reserve and another in that to
  the second: custodians of no one set. And a re-dealing in which one
  dealer holds a generation that another never received would have no
  acceptance at all, and never end. So a re-dealing is of the set
  first. Every dealer opens it with a dealing that deals no generation,
  and it stands for a member on the acceptances of those openings by all
  members of the new set — the same when the set holds no share yet.
  The rules between re-dealings are kept there: a machine for which one
  stands takes part in no other, and one that has opened a later
  re-dealing has an earlier one stand only behind another dealer of the
  later one. A generation is put in force only in the re-dealing that
  stands, on the acceptances of all members for it; its old share and
  its shares in other re-dealings are destroyed then and not before. The
  walk over every order of acts holds that in eight deployments — of one
  generation, of two dealt apart, of a set with no share yet; with a
  renewal under way, two replacements that name different holders lost,
  three machines of the reserve, three of four —: of every generation
  the custodians that work hold k shares of one sharing; no machine has
  two re-dealings stand for it, and no two dealers of a re-dealing stand
  in two; a generation is in force only where the re-dealing stands; and
  from every state a re-dealing can still come to stand whole. What a
  loose machine may sign is taken as signed when it may be, and of the
  states that differ only in which of two like machines or generations
  is which, one is walked: 45 to 165,111 states a deployment. Thirty-seven
  rules have each a break that the walk or the test of the rules
  catches. Found before the code that puts a re-dealing in force was
  written: nothing in the tree used the rules yet.
- **A member joins what it was dealt, and accepts** (ADR 0042, decision
  8, *When the new shares stand*; step 11;
  `internal/vault/redeal/replace`). For every generation that each
  dealer of the re-dealing has dealt, in a dealing the machine took, a
  member joins the sub-shares — a dealer its own among them, from where
  it kept it — into its share of the new sharing, keeps the share sealed
  to its TEE, and signs its acceptance of the dealings the shares are
  joined from: one of each dealer, and the generations they all deal. A
  dealer with many generations deals them in several dealings, so a
  member accepts as often as there is such a set; when every dealer says
  that it deals no generation, those dealings are accepted too, and the
  acceptance names none. The share is kept before the acceptance is
  made, the acceptance before it is on the audit log
  (`KEY_SHARES_REDEALT`: the acceptance, what it says, the dealings, and
  for each generation the sharing replaced and the new one), and it is
  on the log before the caller has it to send; done again, after a
  restart at any of these, the same acceptance is found and nothing is
  joined, signed or recorded twice. What a dealer dealt itself is wiped
  when every generation of that dealing is in a share that is kept and
  accepted. The key a member offered a dealer is not destroyed when a
  dealing by it is joined: a dealer deals generations it comes to hold
  later by an offer that names the same key, and a member that had
  destroyed it could never be dealt them — the key is held until the
  re-dealing is over for the machine, or given up in an accusation
  (review question 25). With a
  fault on its record of the re-dealing — a dealing it did not take, or
  an accusation — a machine accepts nothing of it. Which kept dealing
  counts as taken is now held to the place it is kept under as well as
  to its digest. A test has the three members of a replacement join and
  accept: their acceptances are the certificate, any two of the new
  shares give the key that was shared, and a share of the sharing
  replaced gives nothing with a new one. Fifty-three rules have each a
  break that a test catches. Nothing is put in force yet, and nothing
  calls these acts.
- **A generation dealt twice shows its dealer wrong** (ADR 0042,
  decision 8; step 11; `internal/vault/redeal/statement`,
  `internal/vault/redeal/kept`, `internal/vault/redeal/replace`). A
  custodian deals its share of a generation once in a re-dealing; a
  dealer with more generations than one dealing holds deals them in
  several, each generation in one. Two dealings of one dealer that both
  deal a generation — or both say that it deals none — show the dealer
  wrong together, whichever of them a member took (`statement.Twice`;
  `DealingCheck.Twice` for whoever reads the two as they came). A member
  holds every dealing that comes to those of the same dealer it keeps,
  and records the second with the first it names; what it took before is
  as it was. For that, what a dealing came to lies with it where it is
  kept: the dealings a machine took, and those it keeps as what shows a
  fault or as what it accused, are kept apart (`kept.Refused`). A
  dealing that was taken is taken when it comes again, whatever came
  after it, and is read again without being verified again
  (`statement.ReadDealing`): a report of a TEE is checked against its
  chip maker's certificates as they are at that moment. A fault that is
  on the log and whose dealing the machine no longer keeps is not put
  there twice. Seventy-six rules of a re-dealing's statements,
  seventy-four of the store and fifty-five of a member's acts have each
  a break that a test catches.
- **A member of a re-dealing: the key it offers, and what it does with
  a dealing** (ADR 0042, decision 8; step 11;
  `internal/vault/redeal/replace`). The first acts of a machine in a
  replacement, on what it keeps where a restart finds it. Asked by a
  dealer for a key, it answers with the one it holds for that dealer in
  this re-dealing, sealed and kept before the answer exists. Of a
  dealing it comes to one of four things, and to no fifth. It takes it:
  the dealing is its dealer's, the envelope opens with the key the
  machine offered, every sub-share checks against the dealer's
  commitments and the sharing the machine holds for that generation
  under the sentinel's record; the dealing is kept. It accuses: an
  envelope does not open or a sub-share does not check; the dealing and
  the accusation are kept, the fault is on the audit log
  (`CUSTODY_FAULT`), and the key it gave up is destroyed — in that
  order, and a restart between is finished when the machine starts
  again. It records that the dealing shows its dealer wrong by itself,
  or names another sharing of a generation than the sentinel's record
  has; the dealing is kept as what shows it, and no key is given up. Or
  it takes nothing and says why, with nobody shown wrong: the dealing is
  not its dealer's or could not be checked here and now, it is dealt by
  an offer whose key the machine does not hold, or it names a
  generation the machine has no record of yet. A dealing that comes
  again comes to what it came to before, and to nothing more: a fault is
  on the log once, an accusation is made once, and a dealing whose
  sub-shares are joined is the one that was taken. A test has whoever
  reads the dealing and the accusation find the dealer wrong: the
  member's word is not what it rests on. Forty-six rules have each a
  break that a test catches. Nothing calls these acts yet.
- **What a machine keeps of a re-dealing, where a restart finds it**
  (ADR 0042, decision 8; step 11; `internal/vault/redeal/kept`). A
  directory of the machine alone, with one in it for each re-dealing,
  named by the re-dealing's ID. The keys it offered: one for a dealer at
  a time, made when the dealer first asks, sealed to the machine's TEE
  and seen to open there before it is named; destroyed — the record of
  its public half first, then the file — when the re-dealing is over
  for the machine or it is given up in an accusation, and the next is
  another key. What was said, as it came: the dealings, the acceptances, the
  records in force, the accusations, each under its maker's place and
  its digest; nothing is taken on the word of a file's name. And what is
  secret and the machine's own: the sub-shares it dealt itself, sealed
  at their dealing, and its shares of the new sharings, sealed at their
  key and their sharing — a share only when it checks against the
  commitments it lies with, when it is kept and again when it is read.
  The store holds the rule that a custodian deals its share of a
  generation once in a re-dealing: a dealing of its own that names a
  generation an earlier one named is refused, and so is a second dealing
  of no generation. A destruction that a restart interrupted is finished
  when the re-dealing is opened again, and the sub-shares of a dealing
  whose statement was never written are wiped: that dealing never left.
  Seventy-three rules of the store have each a break that a test
  catches. Nothing uses the store yet.
- **A sub-share that does not check: the accusation, and who it shows
  wrong** (ADR 0042, decision 8; step 11;
  `internal/vault/redeal/statement`). A member that is dealt a sub-share
  which does not open, or does not check, says so in one statement
  (`vault-genome/custody-accusation/v1`): the dealing, by its digest,
  and the private half of the key of its offer in that dealing, given
  up, under its signing key and its chip's report. Whoever holds the
  dealing and the accusation judges from the two as they came
  (`Dispute.Judge`): it takes each as its maker's, opens with that key
  the envelope the dealing carries for the accuser in every generation,
  and holds each sub-share to the dealer's commitments and to the
  sharing the dealing replaces. An envelope that does not open, a
  sub-share that does not check, and a dealing that shows its dealer
  wrong by itself name the dealer; when everything opens and checks, the
  accuser. Nobody is named when a statement is not its maker's or cannot
  be checked here and now, when the accusation is of another dealing or
  gives up another key than that of the accuser's offer, or when whoever
  judges does not hold the commitments of a sharing the dealing
  replaces. The key decides nothing by being given: under ML-KEM a
  member can give up a key that names its offer's public half and is
  another key — the second half of the seed is not in the public half —,
  and it opens what the offered key opens; a test says so. Thirty rules
  of the accusation and of the judgment have each a break that a test
  catches. The models of part eight (`accuse-*`) name the accuser when
  the sub-share checks, the dealer when it does not or the envelope does
  not open, and nobody otherwise; the code does the same, and adds the
  dealing that is wrong by itself. Nothing sends, records or acts on a
  verdict yet.
- **What one process cannot check, it holds against nobody** (ADR 0042,
  decision 8; step 11; `internal/genome/escrow`,
  `internal/vault/redeal/statement`). Whether a sub-share's envelope
  opens, and whether a dealing shows its dealer wrong, is the same
  wherever it is found. An envelope is under the suite this build writes
  for the family of its key, and under no earlier one of that family: an
  envelope under the suite of an earlier release opens in one process
  and not in another under fips140=only, and a member that said, truly,
  that it does not open would have been shown wrong by whoever opened it
  again. And a reader of a dealing first finds that its own process can
  hold an offer of every member to what the policy names for it — verify
  under that signature suite, read a key of that KEM family — and
  refuses the dealing otherwise, saying nothing of the dealer: under
  fips140=only a process reads no key of the X25519 families, and to it
  an offer of one is no offer, where every other reader finds the
  dealing right. The tests run in both modes. Nineteen rules of the
  envelope and sixty-five of a re-dealing's statements have each a break
  that a test catches — one of them only under fips140=only, where it is
  run.
- **An offer is made in one re-dealing, and a dealing carries the
  offers it is dealt by** (ADR 0042, decision 8; step 11;
  `internal/vault/redeal/statement`). A question for an offer names the
  re-dealing the offer is for — the policy, the set whose shares are
  dealt anew and the set they are dealt to — and is signed only by a
  custodian that deals in it, to another member of its new set; the
  offer names that re-dealing, and a machine offers a key only in the
  seat the re-dealing gives it. Until now both named the place of the
  custodian replaced, which the next machine of the reserve fills as
  the first would have: an offer made in one re-dealing could be dealt
  by in another. A dealing carries the offers as they came, where it
  named them by digest, and whoever reads it holds each to its form, to
  the re-dealing and the dealer it is made for, and to its member's
  signature under the key the policy names, and every envelope to the
  key of its member's offer. The reports of the TEEs over the offers
  are not checked again by a reader: the dealer checked each when it
  took the offer, and a report is checked against its chip maker's
  certificates as they are at that moment. A dealing that is its
  dealer's — under its signature and its chip's report — and that no
  dealer which keeps to the rules makes is told apart from one refused
  for another reason (`ErrDealerFault`): the dealing itself, as it
  came, shows its dealer wrong to every reader under the same policy,
  whenever it is read. With the offers named by digest, a member dealt
  to by an offer that is not its own could have said so and shown
  nothing. Thirty-five checks of the question and the answers, and
  sixty-one rules of a re-dealing's statements, have each a break that
  a test catches. Nothing sends or stores these yet.
- **What the members of a re-dealing say of it: the dealing, the
  acceptance, the record that it is in force** (ADR 0042, decision 8;
  step 11; `internal/vault/redeal/statement`). A re-dealing has a name:
  the policy, the set whose shares are dealt anew and the set they are
  dealt to — the same set for a renewal, the set with one seat changed,
  by the machine of the reserve at its rank, for a replacement. A dealer
  says its dealing in one statement (`vault-genome/custody-dealing/v1`):
  the offers it deals by, one of each other member, and for every
  generation its commitments and each sub-share in its envelope, to the
  key of that member's offer. A member says that it holds its share of
  every new sharing, checked (`custody-acceptance/v1`), naming the
  dealings by digest and the new commitments; it binds nobody. The
  acceptances of all the members, saying the same, are the certificate;
  and a member that puts the new shares in force records it
  (`custody-in-force/v1`), naming that certificate. Each is under its
  machine's signing key and its chip's report, as an answer is; a
  statement of the custodian that is lost, made in the name of the
  machine in its place, is not that machine's. The test says a
  re-dealing from its dealings to the record that it is in force, and
  any two of the new set then give each generation's key. Forty-five
  rules of the code have each a break that a test catches. Nothing
  sends or stores these yet.
- **A sub-share travels in an envelope of its own** (ADR 0042, decision
  8; step 11; `internal/genome/escrow`). When the holders of a sharing
  deal it anew, each dealer sends every other member of the new set a
  sub-share of its own share, encapsulated to a key that member made for
  that dealer's sub-shares and offered it (`escrow-sub-share`, a purpose
  of its own: a share sealed as a share opens nothing here). The
  envelope is bound to where it belongs — the re-dealing, the
  generation, the sharing being replaced, the dealer, the member and the
  dealer's dealing, which now has a name (`keyshare.Dealing.ID`) — and
  an envelope moved to any other of these does not open. What opens is
  held to its place: a sub-share of another dealer or for another member
  inside it is the dealer's fault, found by the member. On every KEM
  suite: two dealers' sub-shares, through envelopes, give each member of
  the new set its share, and any two of them the key. Sixteen rules of
  the code have each a break that a test catches. Nothing deals yet.
- **The kit `scripts/hardware-test/authority-quorum`: its custodians hear
  each other, and its checks know what a loss adds to a custodian's
  log.** The operator's policy says how long a custodian goes unheard
  before the others hold it lost: two minutes on real machines, twelve
  seconds in the dry run. Each custodian is given the certificates the
  custodians answer under (`crosscloud.custody.peer_ca`); in three clouds
  the policy names, for the custodian on Compute Engine, the one address
  the custodians in the other clouds reach too, and port 8444 of each
  custodian is open to the two others. Nothing is sealed, and nobody is
  lost, before each of the three has said that it hears the two others;
  and in the acceptance the run waits until each of the two custodians
  that are left has recorded, by itself, that it holds lost the one that
  went with the primary. `check.sh` leaves `CUSTODIAN_LOST` and
  `CUSTODIAN_HEARD` out of what it holds to an order — when a loss is
  recorded is another custodian's silence to say — and holds every
  custodian's log to this: it heard both the others; it held lost nobody
  that was there all along; every holding is its own, under the policy,
  on questions unanswered for longer than the policy says, and ended
  once at the most; no custodian lost for good answered again; and, in
  the acceptance, the loss was recorded after the restore was confirmed.
  Seventeen dry runs pass; every check of the new section has a
  spoiling of a kept record that it catches. Not yet on real chips.
- **`sagvd failover` as a custodian hears the other custodians, and
  answers them** (ADR 0042, decision 8; step 11). At the listener where
  it answers a sentinel for its word, a custodian now answers the other
  custodians of its policy too (`POST /v1/custody/question`), and it
  asks each of them, at the endpoint the policy gives, whether it is
  there: from the moment it listens, through a failover, and after one.
  `crosscloud.custody.peer_ca` names the CA bundle their endpoints are
  verified under; the system's roots when it is absent. A custodian that
  has had no answer of another for longer than the policy's
  `--lost-after` records `CUSTODIAN_LOST`, and `CUSTODIAN_HEARD` when
  that one answers again or when the command is started again. The pace
  of the questions and of the answers is the policy's, with no setting
  of its own: every custodian of a policy asks and answers at one. A
  failover now holds the custodian's audit log as one thing among the
  things that change it, for as long as it is carried out; what the
  custodian hears of the others meanwhile is recorded when the failover
  has let the log go, and is not kept waiting at the file. On the
  release binaries: three custodians hear each other for twice the
  policy's time and hold nobody lost; one is killed, and the two others
  record that they hold it lost; it is started again, and both record
  that they hear it (`test/integration`). Nothing follows from a loss
  yet: the replacement is the rest of step 11.
- **The custodians of a policy hear each other, and as many of them as
  the threshold decide that one is lost** (ADR 0042, decision 8; step
  11; `internal/vault/redeal/hearing`). Each custodian asks every other
  whether it is there, with a number of its own, and takes for an answer
  only that custodian's: its signing key, the report of its TEE at a
  pinned measurement, that number. It counts its own questions. A silence
  begins at the first one unanswered, and is a loss at one, still
  unanswered, asked longer after it than `lost_seconds`; a pause of the
  custodian's own of more than half that time begins the count again,
  and so does an answer it could not check because the maker of a chip
  was not reached — or one outage there would have every custodian hold
  every other lost. A holding is on the custodian's audit log
  (`CUSTODIAN_LOST`) before it says so to anyone, and so is its end
  (`CUSTODIAN_HEARD`, a kind added to audit schema v11): the other
  answered again, or the custodian was started again and counts from its
  start. One holding starts nothing. The decision is as many holdings as
  the threshold, the custodian's own among them, on the others'
  statements to numbers it made for that decision, and on none kept from
  before. Custodians under the operator's next policy and under the one
  before it go on hearing each other while the policy reaches them one
  after another, and decide nothing together until they are under one.
  A custodian answers a custodian of its set and no other, at a pace.
  The five models of a custodian's hearing hold an answer to what the
  code holds it to — the machine and the number, whatever policy it
  names — and their verdicts are the ones they were
  ([`proofs/proverif-20261120T150510Z.txt`](https://github.com/vault-genome/evidence/blob/main/proofs/proverif-20261120T150510Z.txt): 109 models, 724
  verdicts, each as recorded before). Sixty-four rules of the code have
  each a break that a test catches.
- **A failover policy says how long a custodian goes unheard before the
  others hold it lost** (ADR 0042, decisions 7 and 8; step 11):
  `custody.lost_seconds`, set by `acpctl failover issue --lost-after`,
  five minutes when the policy does not say, a day at the most. Shorter,
  and a break in the network between two custodians is taken for a loss;
  longer, and the set stands a custodian short for that much longer.
  `acpctl failover verify` prints it. A policy that does not say is the
  policy it was, to the byte. Nothing counts by it yet.
- **What the machines of a policy say to each other when a custodian is
  replaced: a question, and three answers** (ADR 0042, decision 8; step
  11; `internal/vault/redeal/statement`). A machine asks another under
  its signing key, with a number of its own
  (`vault-genome/custody-question/v1`), and the machine asked answers a
  machine of its policy and no other: that it is there
  (`custody-here/v1`), that it holds a custodian lost
  (`custody-lost/v1`), or with a key it made for the asker's sub-shares
  (`custody-offer/v1`). An answer is taken only under the signing key the
  policy names for that machine, under the report of its TEE at a
  measurement the policy pins, and to the asker's own number: the three
  things the models of part eight hold an answer to. An answer names the
  key it is signed under, so that one made by another machine of the
  same image and signed again under a stolen key is not that machine's.
  A report that could not be checked, because the chip's maker did not
  answer, is told apart from one that does not check. Twenty-four checks
  of the code have each a break that a test catches. Nothing sends or
  serves these yet.
- **The rule for more than one re-dealing, walked over every order of
  acts** (ADR 0042, decision 8; step 11; `internal/vault/redeal`). What
  a set holds may be dealt anew more than once before any re-dealing
  stands — to the next machine of the reserve when the first does not
  answer, or as a renewal while a custodian is being lost — and
  custodians that destroyed their old shares for two different
  re-dealings would leave a key with nobody. The package holds the
  rules as code with no input or output in it, and a test walks every
  order in which the machines can act, with the machines of the reserve
  and a custodian held lost doing whatever they like. The rules as they
  stand, and what the walk holds them to, are in the entry "The rules
  for more than one re-dealing are of the set" above: they were written
  for one sharing first, and are of the set and its generations now.
  Decision 8 says the rule, and no longer has the machine that
  comes in accept first: nothing rests on that order. The models of the
  shares are written without it and give the verdicts they gave
  (`formal/README.md`, part eight): the recorded run
  ([`proofs/proverif-20261120T133517Z.txt`](https://github.com/vault-genome/evidence/blob/main/proofs/proverif-20261120T133517Z.txt)) has the 724 verdicts
  of the run before it, line for line.
- **A sharing of a genome key can be dealt anew by its holders**
  (ADR 0042, decision 8; step 11, the arithmetic;
  `internal/genome/keyshare`). `Deal` deals a holder's own share to the
  members of a new set, by two fresh polynomials whose constant terms
  are the two halves of that share. `Dealing.Check` holds a sub-share to
  the dealer's commitments and to the commitment the old sharing has for
  the dealer's share, which is computed and not taken from the dealer.
  `Redealt` computes the commitments of the new sharing from the
  dealings and holds their first to the old first, and `Join` gives a
  member its new share. The key is assembled nowhere. Tests: every k of
  the new set give the key, whichever holder is lost, for 2 of 3, 3 of 4
  and 3 of 5; a share of the old sharing is refused by the new
  commitments, and a new one by the old; and, by exhaustion on small
  fields, what an adversary of ADR 0042 holds — the lost share with a
  new share, with all a newcomer was dealt, with a sub-share shown in an
  accusation — leaves every key equally likely. Fourteen rules of the
  code have each a break that a test catches. The vectors file holds six
  re-dealings beside its six sharings, and the second reader
  (`tools/keyshare/reader.py`) deals them again and agrees. Nothing
  calls these functions yet: the replacement itself is the next changes.
- **The tables of the formal models' README are held to the recorded
  run** (`formal/check_readme.py`, in `make formal-check` and the
  `formal` workflow): every row that names a model, cell by cell, against
  the tool's verdicts for that model, in order. A cell that says another
  verdict, a row too many or too few, a model without a row: each fails
  the check. The 109 rows of today's tables are the run's.
- **A lost custodian replaced by the rest, modelled before it is built**
  (ADR 0042, decision 8; step 10): twenty-eight models and 178 verdicts
  (`formal/README.md`, part eight), in four families. A custodian hears
  another on an answer to a number of its own, under that custodian's
  signing key and its chip's report, so that one which is gone is not
  heard again by what it said before. A custodian deals nothing on what
  it holds alone, or on another's statement alone, and deals only to the
  machine the operator's policy names as the next of its reserve, to a
  key that machine made on its chip. The shares made anew: with the lost
  machine's share in the attacker's hands from the start, and a custodian
  taken whole after the replacement, the key stays secret; what the
  standby assembles in the middle of a replacement is the key of the
  generation; and a custodian destroys its old share only when all three
  hold their shares of one new sharing. And a sub-share that does not
  check: the member shows what it was dealt, and whoever reads the record
  names the one that is wrong.
  Three things the models settled, and decision 8 now says. A custodian
  gives the standby every share it has checked, and not only the one it
  has in force: with the other rule a failover in the middle of a
  replacement waits for the acceptances to reach a second member. The
  machine that comes in accepts first, and an acceptance names the
  dealings and the new commitments: without them a dealer in the
  attacker's hands has two custodians destroy their old shares for two
  sharings that give nothing. And in a dispute the accuser shows the key
  it offered: the naming waits for no answer of the party accused.
  Each check has a model without it, and each falls. The tool does not
  count how often a process that runs once takes a step, so that a
  custodian accepts one re-dealing of a sharing is told to it, and is
  the code's to show (step 11). The recorded run
  ([`proofs/proverif-20261120T114847Z.txt`](https://github.com/vault-genome/evidence/blob/main/proofs/proverif-20261120T114847Z.txt)) is of 109 models and
  724 verdicts; the 546 of the eighty-one models before are in it line
  for line. The code is steps 11 to 13.
- **A custodian that released nothing follows the others, modelled
  before it is built** (ADR 0042, decision 11; step 9e): nine models,
  seventy-two verdicts (`formal/README.md`, part seven, continued). A
  custodian went on with the standby's chain only from a restore it had
  confirmed, and only one that released a share confirms: a custodian
  whose share did not open, or that refused what the two others
  released, stayed with a primary that was gone, and the chain that went
  on had two custodians of three. In the models it holds the record that
  continues the chain as the two did, holds its parent to a generation
  of the primary's chain whose record it holds, and holds the words of
  two custodians of the policy that stand beside the record's shares,
  each addressed to the standby's sentinel — which a custodian gives
  only after a restore it confirmed. With the standby as the policy pins
  it, the follower follows the generation the standby's sentinel sealed
  on the bundle those two confirmed the restore of, and nothing else. A
  standby that is the attacker's altogether can show it another record,
  and is the bound: it leads the follower nowhere before two custodians
  of the policy have each confirmed a restore. Each check has a model
  without it — no word asked, a word to any sentinel, the parent not
  held, one word in place of two — and each falls. The recorded run
  ([`proofs/proverif-20261120T061122Z.txt`](https://github.com/vault-genome/evidence/blob/main/proofs/proverif-20261120T061122Z.txt)) is of eighty-one
  models and 546 verdicts; the 474 of the seventy-two models before are
  in it line for line. The code is the next change.
- **The sentinel's last word, as the standby names it, modelled before
  it is built** (ADR 0042, decision 6; step 9d): six more models and
  thirty-six verdicts (`formal/README.md`, part four; the recorded run
  of 2026-11-20 04:44Z is of seventy-two models and 474 verdicts). A
  custodian does not vouch for what was sealed after the sentinel's last
  word, and its own copy of the outbox may be behind that word. While
  the standby names the later word under its chip's quote and the
  custodian takes that word and no other, nobody who stands between
  them turns a failover back to an older generation; under the rule
  before, by which a later word was asked by a way no chip vouches for,
  an attacker with no key does. A word that reached neither the
  custodians nor the standby is the bound, and is said. A named word
  that is not under the sentinel's key is not taken: taken on the
  standby's chip alone, a leaked chip key would open what was sealed
  after the sentinel's last word.
- **The life of a custodian's decision, and the standby that steps back,
  modelled before they are built** (ADR 0042, decisions 5 and 6; steps 9b
  and 9c): seven more models and forty-one verdicts (`formal/README.md`,
  part four; the recorded run is now of sixty-six models and 438 verdicts).
  A key is assembled only from the decisions of custodians that are open
  at one time; a share the standby kept from an earlier decision, and a
  share released late under an old one, each give a key that two
  custodians never decided on together. The standby steps back from a
  generation only on the refusals of two custodians, each bound to its own
  handshake: one custodian in the attacker's hands cannot send it back to
  an older generation, where one refusal that is enough, or a refusal bound
  to no handshake, can. The last of these models is a smaller one than its
  base — the whole does not finish in the tool — and says so.
- **A custodian's decision has a life, and no decision takes a custodian
  out of service** (ADR 0042, decisions 5 and 6). Until now a custodian
  that had decided was spent for its policy whatever came of the decision.
  One that saw a failure alone, or whose process was restarted in the
  seconds between its decision and the standby's receipt, refused to
  start again until the operator signed a new policy. And a share
  released under a decision that came to nothing waited at the standby
  without end: two custodians who each lost sight of the primary once,
  days apart, gave the key. Now the policy says how long a decision is
  open (`acpctl failover issue --decision-life`, `custody.decision_seconds`;
  fifteen minutes unless it says otherwise), and:
  - A custodian carries its decision out for that long. One that is
    started again goes on with the decision its own log holds: it
    confirms the standby's receipt by the release that log records, and
    releases its share again only on a failure it sees then. Stopped
    while its decision is open, `sagvd failover` exits 0 with
    `"status": "stopped"`.
  - A decision that runs out with no restore confirmed is closed on the
    record (`FAILOVER_NOT_COMPLETED`; `"status": "not_completed"` in the
    report). The command does not end: the custodian tends its shares
    and watches again, and a failure it still sees is a new decision.
    What spends the policy for a custodian is a restore it confirmed.
  - The standby keeps a share only while its decision is open. A token
    of shares says how much of the decision is left (`decision_open_ms`,
    under the custodian's signature), and the standby counts that from
    its own answer to the handshake, by its own clock, for no longer
    than the policy's life. A key is assembled only while the decisions
    of as many custodians as give it are open at once. A later release
    of the same custodian takes the place of its earlier one.
  - A receipt may name an earlier release of the same custodian: it
    released again after a restart, or the standby had the key and took
    longer to restore than a decision lives. It is confirmed by that
    release when both decisions are about one alarm, by the sentinel's
    own clock, and recorded under the decision that is open. A restore
    the standby made on an earlier alarm is refused, and moving to that
    standby takes a new policy.
  - A standby that was started again is brought the share anew, at a
    pace that doubles: what says the share is not there is not attested.
    One that was killed in the middle of a restore names no key when it
    is back, and the custodians whose shares gave the key have all
    released: each sees that nothing is named, comes again, and answers
    for whichever key the standby then names. Until now they waited out
    the rest of the decision.
  - What a custodian could not check it has not refused. Bytes that
    came by the way to the standby's copy of the outbox and are not the
    sentinel's, a file that could not be read, the maker of a chip that
    did not answer: the custodian has found nothing of the generation,
    releases nothing, records that and why, and comes again, each time
    after twice the wait. Until now any such failure but an unreachable
    standby was taken for the custodian's word on the generation, and
    it did not come again while the standby named that generation. A
    verifier marks an AMD KDS that gave no answer (`tee.ErrUnreachable`)
    apart from one that answered that there is no such certificate; its
    refusal is of the class it was.
  - `sagvd failover` as a custodian takes no `-confirm-wait`, and says
    so: how long it waits is the policy's.

  Seen on the release binaries (`test/integration`): one custodian alone,
  whose decision runs out, and then two; a custodian killed between its
  decision and the receipt and started again; the standby killed in the
  middle of a restore and started again. Found by reading the code of
  steps 9a and 9b; no release carried the defects.
- **What was sealed under one policy is released under the operator's
  next** (ADR 0042, decision 4). Until now a custodian held the word
  beside a share to the policy it was itself running under, so once the
  operator signed a policy with a higher serial, no generation whose
  shares had gone to the keys of words could be released: a failover under
  the new policy, before the sentinel had sealed anything under it,
  restored nothing. A custodian now holds such a word to the custodian the
  policy in force names in that place — its signing key, its TEE at a
  pinned measurement, the sentinel — under whichever earlier policy the
  word was given (`sentinel.WordCheck.Earlier`). A sentinel that asks a
  custodian takes a word under its own policy only, as before. A policy
  that names another machine in a custodian's place does not inherit the
  first machine's words: that machine reports the shares it cannot take,
  and the sentinel seals the state anew for the new set — one generation,
  and no person. Three more models, written before the change
  (`formal/README.md`, part five; the recorded run is now of fifty-nine
  models and 397 verdicts). Found by a test of a failover under the next
  policy; no release carried the defect.
- **A standby goes on by itself under custodians** (ADR 0042, decision 11
  and step 9a; ADR 0041). A policy may now name custodians and the
  standby's own sentinel together (`acpctl failover issue --custodian …
  --standby-sentinel-pub …`); until now a custodian refused such a policy.
  After a restore the standby's `after_restore` starts that sentinel under
  the same policy — `acpctl sentinel watch --policy … --tee … --parent
  {bundle}` — and it deals every new key to the policy's custodians. It
  starts only on the standby's TEE at a measurement the policy pins for
  it, on an outbox that holds none of its generations only with
  `--parent`, and seals no generation before it holds the words of as many
  custodians as give a key back: by then the custodians have left the
  escrow keys of the policy. Each custodian (`sagvd failover
  -standby-outbox DIR`) goes on after the restore it confirmed. By itself,
  on its own log, it records `CHAIN_CONTINUED` for the generation after
  the one restored: the record under the standby sentinel's key, with the
  standby chip's report, naming the restored bundle as its parent, and
  dealt to the policy's custodians. It takes its share of every generation
  the standby seals, answers the standby's sentinel for its word, and
  watches the standby as it watched the primary; a trigger there is
  declined on the record (exit code 3). After a failover a custodian
  destroys no key of the standby's chain: no standby is left whose word a
  destruction could rest on, until the next policy names one. A custodian
  started again after the confirmed restore takes all of this up from its
  own log. Seen on the release binaries (`test/integration`), with the
  chain moved a second time under the operator's next policy.
- **The chain a standby continues under custodians, modelled before it
  is built** (ADR 0042, step 9a; ADR 0041): eleven more models and
  fifty-five verdicts (`formal/README.md`, part seven; the recorded run
  was then of fifty-six models and 385 verdicts). After a failover the
  standby's own sentinel deals each new key to the custodians, and each
  custodian records the generation that continues the chain. That record
  is the standby sentinel's on two things together — the signature under
  the key the policy names for it, and the standby chip's report over
  the record — and its parent ties it to the failover the custodian
  carried out. A primary in an attacker's hands continues nothing, also
  when the standby is a machine of its own image. The models show each
  of the three checks to be needed; the code is the entry above.
- **The word of the standby, modelled before it is built** (ADR 0042,
  step 6, decision 9): six more models and twenty-five verdicts
  (`formal/README.md`, part six; the recorded run was then of forty-five
  models and 330 verdicts). A custodian destroys the key a share was
  dealt to only when the standby holds a later generation whole; it asks
  the standby under its own signature and with a number of its own, and
  the standby's chip quotes over the answer. Which program answered, and
  that it answered this question and not an earlier one, rest on the
  report and the number, and hold with the endpoint's certificate in an
  attacker's hands. Which machine answered rests on that certificate
  alone: a machine of the standby's image answers truly for its own
  disk. The ADR says so as a limit.

- **A genome key can be dealt to custodians in shares**
  ([ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md),
  steps 3 and 4). `acpctl genome seal` takes `--custodian-key KEY.pem`,
  once for each custodian, and `--threshold K` in place of `--escrow-to`
  (a sentinel deals by the operator's policy: `acpctl sentinel watch
  --policy`, below): the key is split so that any K of the
  custodians give it back and fewer learn nothing of it (Shamir's scheme
  over the scalars of P-384 with Pedersen's commitments,
  `internal/genome/keyshare`), and one share is encapsulated to each
  custodian's escrow key. Beside the bundle stands `<bundle>.shares`
  (`vault-genome/key-shares/v1`) in place of the one escrow envelope, and
  the sentinel's record of such a generation is
  `vault-genome/seal-record/v2`: it carries the commitments every share
  is checked against and names the custodians, under the sentinel's
  signature and the chip's report. Without the flags everything is
  written as it was, to the byte, and a chain may pass from one to the
  other. A one-authority `sagvd failover` sets such a generation aside
  and says why; custodians release its shares (below).

- **A failover policy can name custodians, their threshold and their
  reserve**
  ([ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md),
  step 5): `acpctl failover issue --custodian
  identity=FILE,endpoint=URL,place=NAME` (once for each, in the order of
  their shares' indices), `--threshold K` and `--reserve …` (in the order
  the machines are taken) sign a `vault-genome/failover-policy/v3`. Each
  machine is read from the file `sagvd identity` printed on it — its
  signing key, its escrow key, its TEE and measurement — so no key is
  copied by hand; `acpctl failover verify` prints the set. The policy is
  refused when it is signed, and again when it is read, if two machines
  share a signing key, an escrow key or an address; if as many machines
  as the threshold stand in one place; or if as many as the threshold are
  of a family whose sealed keys open on more than one machine
  (`aws-sev-snp`, `aws-nitro`) — the reserve counted with the custodians
  in both, so that every set a replacement can make keeps the rules; or
  if it names a reserve for exactly as many custodians as the threshold.
  A policy without custodians is the v1 or v2 it was, to the byte.
  Under a v3 policy `sagvd failover` runs as one of its custodians, and
  does not start without `crosscloud.custody` (below).

- **Key release token schema 3: a token of shares**
  ([ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md),
  step 6). A wrapped entry may be one custodian's share of a genome key
  in place of the key: its purpose says so, and a `share` section names
  the scheme, the share's index and the commitments every share of that
  sharing is checked against, all under the custodian's signature. A
  token holds keys or shares, never both. A token of whole keys is still
  schema 2 and the same bytes as before; a destination of an earlier
  release refuses a schema-3 token.

- **A release authority can release its share of a genome key, and
  confirm the restore the share was for**
  ([ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md),
  step 6; `internal/vault/kms`). The release is the attested release as
  it is — the same handshake, the same verification of the destination's
  Evidence, the same release policy and stop list, the same three audit
  events — and what travels is a schema-3 token: the share encapsulated
  under a label of its own (`xcc-share`) and bound to the token, the
  destination's measurement, the key, the scheme, the share's index and
  the ID of the sharing's commitments. A share that does not check
  against the commitments it travels with is not released.
  `KEY_RELEASE_AUTHORIZED` then also says which share of which sharing
  it was. The restore is confirmed by a v2 receipt: the sharing must be
  the one the share was of, and a release the receipt names under this
  authority's index or key must be its own in every part. A key needs
  only as many shares as its threshold, so a receipt that names other
  custodians' releases confirms the restore too, and the record says the
  share was not needed (`share_used`). A release of a whole key, and its
  confirmation, are what they were. **No command releases a share yet.**

- **A destination can take a genome key in custodians' shares and
  assemble it itself**
  ([ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md),
  step 7; `internal/bootstrap/crosscloud`). Given the custodians of the
  operator's policy — each one's signing key, its index, the threshold —
  the receiver takes a share only under the signature of one of them,
  under that custodian's own handshake and with that custodian's index;
  opens it only as a share, bound to its token, this TEE, its key, its
  index and the sharing it names; and holds it to the commitments its
  token names. Shares count together only when their tokens name the same
  commitments. With shares from as many custodians as the threshold it
  combines the key, holds it to the sharing's first commitment and to the
  tag in the key's own ID, registers it, and names the releases it used.
  One custodian's share gives nothing, a second share from the same
  custodian is refused, and a share that fails its check is put on record
  with the custodian that signed it while the others still give the key.
  A sharing whose shares check and give another key than the ID names is
  put on record as one that gives no key. `GET /v1/crosscloud/custody`
  shows where each key stands: the shares held, the releases it was
  assembled from, the shares refused; nothing in it is secret. Such a
  destination takes no whole key, and a destination of one authority no
  share; a token under another key than its handshake's no longer uses
  the handshake up. The restore of a key assembled so is signed for with
  receipt v2, which names the releases and the shares refused up to the
  moment of signing, and `GET /v1/genome/restores` shows the same.
  **`acp-bootstrap` is not given a policy yet.**

- **A release authority can be one of a policy's custodians**
  ([ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md),
  decisions 5 and 6; `internal/vault/failover`). Under a policy that names
  custodians the executor finds its own place among them by its escrow
  key, and is refused when it is none of them or signs under another's
  key. It watches the primary and decides as one authority does — the
  trigger, the policy's window, the operator's stop — and records
  `FAILOVER_DECIDED` before anything moves. What it then releases is its
  share of the key the standby says, under its chip's quote, that it is
  assembling, after that generation has passed the custodian's own
  checks: the seal record in the verified chain of its copy of the
  outbox, no newer than the sentinel's last word, sealed before the
  cutoff and within the policy's bound, under the primary's chip when the
  policy pins it, dealt to the policy's custodians, and its own share
  valid. A copy that is behind, or that has lost its oldest records,
  takes the seal records and the shares it lacks from the standby, and a
  later word of the sentinel if the standby holds one, each held to the
  sentinel's key and to the custodian's own chain first; a file of the
  copy that does not verify gives way to the standby's that does; no
  bundle travels to a custodian. A share that does not check is not released and is put on
  the custodian's record (`CUSTODY_FAULT`). The custodian then confirms
  the standby's receipt against its own release, and its report says
  which releases the key was assembled from and whether its share was
  one of them. One policy serial performs one failover for a custodian as
  for one authority. Proven in one process: the primary and a custodian
  lost, the two that remain give the key and the standby restores the
  last generation sealed before the intrusion, EXACT; one custodian alone
  gives nothing; with three alive one share is not needed; a copy a
  generation behind catches up; the operator's stop at two of three stops
  the release.

- **`sagvd failover` runs as one of a policy's custodians, and
  `acp-bootstrap` takes the policy in place of one authority's key**
  ([ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md);
  `docs/operator/07_failover.md`, "Under a policy that names
  custodians"). The same command, under a `failover-policy/v3`: it finds
  its place among the custodians by its escrow key and refuses to start
  when it is none of them, or when that custodian signs under another
  key. `acp-bootstrap` gains a `custody` section — `policy_path`,
  `operator_kid`, `operator_public_key_path` — in place of
  `source_authority`: it starts only under a policy the operator signed
  that names custodians and names this destination, by TEE family and
  measurement, as its standby; the operator's, the sentinel's and every
  custodian's key is held to the cryptographic profile first. It needs
  the `genome` section, whose `bundle_dir` is then a copy of the whole
  outbox. Not yet: a policy that names custodians and the standby's own
  sentinel together is refused at start.

  On the release binaries (`test/integration/custody_test.go`, ADR 0042,
  step 8): a sentinel dealing to three custodians, three `sagvd` each
  with keys of its own, and an `acp-bootstrap` under the policy. The
  primary and one custodian lost: the two that remain give the key, the
  standby restores the generation sealed before the intrusion, gates it
  EXACT and signs a v2 receipt that names both releases; each custodian's
  own audit log verifies with five events; the custodian thought lost,
  coming later, finds the restore done and its share not needed. One
  custodian alone gives nothing however often it releases, and the
  standby names the share it refused. A custodian whose own share is
  spoiled puts the fault on its record and releases nothing, and the
  other two restore.

- **Which generation: the destination says which key it is assembling,
  under its chip's quote, and a custodian releases its share of that
  key**
  ([ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md),
  decision 6; `internal/vault/kms`, `internal/bootstrap/crosscloud`).
  Custodians and the standby each hold a copy of the primary's outbox,
  and the copies can differ by a generation when the primary is lost. So
  that two custodians do not release shares of two keys, the destination
  names the key in its answer to every handshake, and its TEE quotes over
  a challenge that commits to the name with the handshake key
  (`RecipientChallengeV3`); a name changed in transit does not verify.
  The custodian is asked for its share of that key only after the
  Evidence has verified, and releases it or records why it releases none
  (`KEY_RELEASE_DENIED`, stage `custody`). The destination takes shares
  of the key it named in that token's handshake and of no other. When a
  newer generation comes to be held whole before the key is assembled,
  it names that one from then on and drops what it held of the older
  key, so that a share sent long before cannot hold a restore to an old
  generation; once a key is assembled the name stays with it. The key
  named is that of the newest generation the destination holds whole:
  the bundle, the seal record under the policy's sentinel key, and the
  shares the record commits to (`restorer.Assembling`). A custodian whose
  own copy of the outbox is behind is given the records and the shares
  files the destination holds, as they stand, by
  `GET /v1/genome/outbox?name=FILE`; they authenticate themselves, and no
  bundle is served. A custodian needs no bundle (`sentinel.CheckShares`).

- **Restore receipt v2: a receipt that names the releases a key was
  assembled from**
  ([ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md),
  step 7). A destination that assembled a genome key from custodians'
  shares signs for the restore as `vault-genome/restore-receipt/v2`: in
  place of the one decision, request and token it names, under `custody`,
  the sharing — scheme, threshold and the ID of its commitments — and
  every release whose share gave the key, by the custodian's index and
  signing key ID and that custodian's own decision, request and token;
  and any share that reached it for that key and failed its check, with
  the custodian that signed it. The chip signs the list with the rest. A
  restore from one authority's release is signed for as v1, to the byte
  as before: every receipt recorded on hardware reads and is written
  again to the bytes its chip signed.

- **Audit schema v11:** nine kinds added, a custodian's log and a host's
  start under a policy
  ([ADR 0042](docs/adr/0042-the-authority-is-a-set-of-custodians.md)):
  `KEY_SHARE_HELD`, `KEY_SHARE_DESTROYED`, `CUSTODY_FAULT`,
  `CUSTODIAN_LOST`, `CUSTODIAN_HEARD`, `KEY_SHARES_REDEALT`,
  `CUSTODY_SET_CHANGED`, `FAILOVER_NOT_COMPLETED` and `POLICY_IN_FORCE`.
  No field changed. A v10 reader refuses a v11 event; a v11 reader
  verifies every earlier event as it did.

- **A failover policy can name the standby's own sentinel, and the
  authority then records the chain the standby continues**
  ([ADR 0041](docs/adr/0041-a-standby-goes-on-by-itself.md), decision 4):
  `acpctl failover issue --standby-sentinel-pub KEY
  --standby-sentinel-measurement HEX` signs a
  `vault-genome/failover-policy/v2`, which is v1 with one section more,
  `standby.sentinel` — the key the standby's sentinel signs under and the
  measurements its records must be attested at; `acpctl failover verify`
  prints it. A policy without the section is the v1 it was, to the byte.
  An authority of an earlier release refuses a v2 policy.

  Under such a policy `sagvd failover` (with `-standby-outbox DIR`, the
  standby's own outbox replicated to the authority) does not exit when the
  restore is confirmed. It records the generation after the one released,
  once the standby's sentinel has sealed it and the record, its chip's
  report, its parent, its bundle and its escrow envelope check out
  (`CHAIN_CONTINUED`; the report gains `continued`); and it watches the
  standby as it watched the primary. A trigger there is declined on the
  record — one serial performs one failover — and ends the run with exit
  code 3 (`standby_trigger`). Started again after the failover, it takes
  it up from the audit log (`resumed`) and records nothing twice. Under a
  v1 policy nothing changes.

  On real hardware (`scripts/hardware-test/closed-turn/`, C62), three
  SEV-SNP machines in two regions, the authority on one of its own: a
  primary switched off while it trained; generation 1 failed over on 30 s
  of silence under a gate required to be EXACT, RTO 40.85 s; the standby
  started its sentinel, the model's answers and the training by itself in
  5.1 s, answered with the tokens the primary gave, trained to the
  recipe's own bits and sealed generation 2 under its own key; the
  authority recorded the chain and went on watching; an answer was
  recomputed, token for token, from the sealed generation. A standby whose
  gate could not be run started nothing and kept nothing.
- **The model answers on the machine it lives on**
  ([ADR 0041](docs/adr/0041-a-standby-goes-on-by-itself.md), decision 3):
  `vg-genome answer` opens a genome directory under the door's checks and
  answers a prompt — once (`--prompt`) or as a listener (`--listen`,
  `POST /v1/answer`). An answer carries the adapter's SHA-256 and the step
  training stood at, and on one pinned runtime the same prompt and genome
  give the same tokens. The listener takes the next genome training puts
  in the directory, and does not serve one that fails its checks. `sagvd`
  still serves no inference. The command's idle threads sleep instead of
  spin (`OMP_WAIT_POLICY=PASSIVE` unless the operator sets the variable):
  it runs beside the training on the same cores, and two processes that
  both spin take them from each other.
- **A destination can go on by itself after a restore**
  ([ADR 0041](docs/adr/0041-a-standby-goes-on-by-itself.md), decision 1):
  `genome.after_restore` in `acp-bootstrap`'s configuration names one
  command, run once after a restore whose required gate passed, with the
  restored tree, the bundle it came from and its generation in its
  arguments. A restore that failed, or whose gate said FAIL, runs nothing,
  and a restarted daemon does not run it again. What the command did is on
  the restore's record (`GET /v1/genome/restores`); the processes it leaves
  running are not waited for.
- **Training goes on from a genome** ([ADR 0040](docs/adr/0040-a-genome-carries-the-state-training-stood-in.md)):
  a genome now carries the state training stood in — `state/optimizer.safetensors`
  (AdamW's moments and step count for every adapter tensor), `state/cursor.json`
  (the step and the place in the data) and `state/rng.json` (the generators the
  runtime pins) — each named in `genome.json`'s new `training` section by its
  SHA-256. `vg-genome finetune --continue GENOME --base BASE --steps N --out OUT`
  takes the steps from where the genome stands to `N`; everything else is the
  genome's, and a flag that would set it is refused. The genome it writes is
  the recipe taken to `N`: on one pinned runtime its adapter, fixtures and
  state are, byte for byte, those of the recipe run in one go, and `replay`,
  unchanged, holds it to that. `training.continued_from` names the genomes it
  was continued from. Until now training could only start a recipe: after a
  failover the restored model was proven and at rest. On real hardware
  (`scripts/hardware-test/training-continuity/`, C61): a primary switched off
  while it trained, its last sealed generation failed over on 30 s of silence
  under a gate required to be EXACT, and training continued on the standby to
  the recipe's own bits — twice on Compute Engine SEV-SNP, and to the same
  bits on EC2 SEV-SNP.

- **The console** ([ADR 0039](docs/adr/0039-the-console-a-persons-hands-verified-on-their-computer.md)):
  `vgconsole`, an application for macOS, Windows and Linux that a person
  without a terminal opens to see that the model is safe and to act on it.
  It serves one page to their own browser on loopback and verifies
  everything it shows on their computer: the chip's answer to a challenge it
  made, the journal's signatures. A restore check and the emergency stop are
  buttons; the stop list is signed with a key that was made on that computer
  and has never left it. People get in with a single-use pass
  (`acpctl console invite`, or an owner from their console), under a role the
  listener enforces, and everything they change is on the audit chain under
  their name before it takes effect.
- **Moving a model from the console:** the holder of the stop signs an order on
  their computer; the old server verifies the new server's chip itself, wraps the
  model's key so that it opens only there, and sends the sealed model; the new
  server brings it back under its own gate and on its own record. Both journals
  say so. `POST /v1/console/move`, `PUT /v1/console/incoming/{name}`. On real
  hardware from Ohio to Ireland, EXACT on the new server (C60).
- `sagvd`: `console.listen_address` and `console.dir`, the listener the
  consoles reach (mutual TLS 1.3, its certificate pinned by the pass, its key
  sealed to the host); off by default, and a deployment that does not set it
  behaves as before. `acpctl provision --console-listen`.

### Changed

- **The gate holds the deploy buttons' templates to their guests**
  (`make deploy-templates`, step 14b of `vault-gate.yml`).
  `deploy/azure/azuredeploy.json` and `deploy/aws/template.json` embed
  `guest.sh`, and each `make-template.sh --check` says when one is stale;
  only the kits ran it, and from 2026-11-05 until these release notes both
  buttons ran the guest of before that day's change (under Fixed). A pull
  request that changes a guest without its template now fails the gate,
  which names the template and the command that writes it. The AWS
  template is GNU gzip's stream of its guest, the gzip of the gate's
  runner: `deploy/aws/make-template.sh` refuses another — Apple's writes
  another stream for the same bytes, which the check would call stale.
  `docs/operator/01_preflight.md` lists `make vault-gate`'s targets as the
  Makefile has them, and with `05_release_procedure.md` counts the gate's
  steps by the CI policy's §1.

- **A destination's account of its restores names no path of its host**
  (`internal/bootstrap/restorer`; `GET /v1/genome/restores`, and the
  record beside a receipt there is none of). It named the bundle's path
  (`bundle`) and the restored tree's (`result.target`), and what the
  after-restore command said, with the paths it was given and its own —
  behind the token both sides of a release hold, and read by every
  custodian that asks for a receipt. Now the bundle is named by its file
  name, beside its digest and its key; the tree by the restore (its
  directory's name under `restore_dir`); the command by how it ended
  (did not start or ended by a signal, its exit code, out of time). The
  record the destination keeps, and its log, keep the paths and the
  command's words. Finding A8-6 of the pre-release reading.

- **The gate builds the tools the release ships for every platform**
  (`.github/workflows/vault-gate.yml`, `Makefile`,
  `docs/doctrine/ci-security-policy.md` §1). The gate built the binaries
  for Linux on amd64, and the FIPS build; `acpctl`, `acp-keygen` and
  `vgconsole` for macOS, Windows and Linux on arm64 were built at the
  release alone: a change that did not build `acpctl` for Windows passed
  the gate, and only the release would have found it (finding N8 of the
  pre-release reading). The build step runs `make build-cross` too, and
  so does `make vault-gate`.

- **A package of the unit tests is given 25 minutes** (`Makefile`,
  `.github/workflows/vault-gate.yml`). `make test`, `make test-race`,
  `make test-fips140-only` and `make coverage` gave `go test` no time, so
  a package ran under go test's own ten minutes. The largest,
  `internal/vault/failover`, takes 283 s on four cores, the size of a CI
  runner, and 362 s under the race detector: past half of the ten
  minutes, on a machine faster than a runner. `UNIT_TIMEOUT` gives a
  package 25 minutes, under the 45 of the job that runs each of those
  targets, so that a test that hangs ends with go test's stacks of every
  goroutine, and not with the job cut off.
- **The gate runs its tests in parallel jobs** (`.github/workflows/vault-gate.yml`,
  `docs/doctrine/ci-security-policy.md` §1). The gate was one job of 30
  minutes, and the tests ran in it four times over — unit, the race
  detector, `fips140=only`, coverage —, each the whole suite; with the
  tests of the replacement of a custodian they came, on four cores of
  Linux, to about 34 minutes. The checks that read the tree and build it
  are one job now, and each way the tests run a job of its own; the job
  named `vault-gate`, the check main requires, joins them: it runs
  whatever they came to, and is green only when every one is, so a job
  that fails, or never runs, is no green gate. Every step is the step it
  was, under the same pins.
- **An X25519 key of low order is found by its encoding, not by a
  probe** (`internal/vault/kms`). `ValidateRecipientPublicKey` held an
  X25519 key to a probe: it made a key of its own and an exchange with
  the one given, and took an all-zero secret for a point of low order —
  two multiplications on the curve and a draw of randomness for each key
  held. Every machine of a re-dealing holds the keys of the offers it
  reads on each of its rounds, and on Linux a third of the time of the
  failover package's tests went there. Now the key's u-coordinate, its
  top bit cleared as RFC 7748 decodes it, is compared in constant time
  with the seven encodings of the points of order dividing 8 on the
  curve and its twist (libsodium's list): what is refused is what was
  refused before, and nothing else. A test holds the check to X25519
  itself on each of the seven, with and without the top bit, on the
  values about p = 2^255−19, on small values, on random bytes and on keys
  made on the curve; four breaks are caught.
- **A hang-up at the TLS handshake is on the record as a hang-up**
  (`cmd/sagvd`, `internal/compute/returnpath/transport`). Since 0.9.0
  the Return Path handshake tells a peer that closed or lost its
  connection (`peer_disconnected`) and a deadline that passed
  (`deadline_exceeded`) from a refusal, on the authority's audit as in
  its log. The TLS handshake before it did not: whatever ended it went
  on the record as `tls_handshake_failed` under category `authority` —
  a probe of the port, and a worker stopped in the middle of its dial,
  read as refusals by the authority. They are classified now as the
  Return Path handshake classifies them (`transport.Interrupted`), on
  the `TRUST_EVALUATED` record of phase `tls` and in the log line, which
  names the code. What the TLS layer says of the peer — no certificate,
  one that does not verify, a peer that does not speak TLS 1.3 — is
  `tls_handshake_failed` and `authority`, as it was, and
  `sagvd_handshake_failures_total{phase="tls"}` counts all of them, as
  it did. Whoever counted `tls_handshake_failed` records as refusals
  counted hang-ups among them, and no longer does
  (`docs/operator/triage_table.md`). An integration test found it: it
  holds every refusal on the record to carry the delegated Verifier's
  word, lets hang-ups pass, and under load a worker's hang-up fell in
  the TLS handshake.
- `genome.json` gains the `training` section and a genome directory gains
  `state/` (twice the adapter's size, sealed with it). The schema stays
  `vault-genome/lora-genome/v1`: the section is an addition, the gate reads
  what it read, and the gate job still ships the worker `genome.json`, the
  adapter and the prompts only. A genome written by an earlier release has no
  section; it restores and passes its gate as before and cannot be continued.
- `vg-genome finetune`: its summary gains `adapter_sha256`, `step` and
  `continued_from`. The flags' defaults are unchanged.
- **Audit schema v9:** one kind added, `CONSOLE_ACTION`. A v8 reader refuses a
  v9 event; a v9 reader verifies every earlier event as it did. A log that
  never had a console on it holds v9 events from the upgrade on, as any bump.
- **Audit schema v10:** one kind added, `CHAIN_CONTINUED`
  ([ADR 0041](docs/adr/0041-a-standby-goes-on-by-itself.md)): the release
  authority's record that the standby of a failover sealed the generation
  after the one released. A v9 reader refuses a v10 event; a v10 reader
  verifies every earlier event as it did.
- **The button's downloads wait out GitHub's release storage:** in
  `deploy/lib/verify-release.sh`, in the three guests and in the
  `releases/latest` lookup, curl now backs off 1, 2, 4 … seconds between
  tries, up to ten minutes, instead of four tries in seven seconds. On
  2026-11-05 the release storage answered 504 four times in seven seconds and
  the proof clock lost the day's proof on AMD SEV-SNP before any VM existed
  (vault-genome/proof-clock run 42046284880).

- **The tests of a replacement give it the time the protocol takes**
  (`cmd/sagvd`). Three tests hold that nobody is held lost but the
  machine that is, on the premise the protocol takes `lost_seconds` on:
  much longer than a replacement takes to stand for every member of the
  new set. Under the race detector on GitHub's runner a replacement stood
  for its members 36.2 s apart, past the tests' 20 s, and one of them
  failed; under the race detector they give 90 s now, and the wait for a
  replacement to stand is `lost_seconds` and two minutes. No assertion
  changed.

- **A custodian's tests hold what it did while its decision was open**
  (`internal/vault/failover`). A drill passes a decision's life at once,
  and a custodian may then be between its look at the decision and its
  word to the standby: it sees the standby forget the key at the
  decision's end and comes again, and the coordinator refuses it under a
  decision that has run out, releasing and refusing nothing. Two tests
  held the custodian's log to its exact end and could fail on such a
  come-again; one did on GitHub's runner. They hold what it did while its
  decision was open now — a come-again just before the close, refused as
  run out, is taken out of the log they read, and one anywhere else still
  fails them —, and a new test makes the come-again happen every time and
  holds the coordinator's refusal of it.

- **The drill of a step back gives its quarantine room under the race
  detector** (`internal/vault/failover`). It held generation 3 within a
  quarantine of a second: dealt to the set, and the intruder seen, within
  it. Under the race detector on GitHub's runner that took longer;
  generation 3 fell before the cutoff and was restored. Under the race
  detector the quarantine is five seconds now, generation 2 is sealed a
  segment of the quarantine after the generation before it, and the drill
  holds its premise — generation 2 by the cutoff, generation 3 after it —
  and names the times when it does not hold.

### Fixed

- **The Azure and AWS buttons' templates carry the guests' backoff**
  (`deploy/azure/azuredeploy.json`, `deploy/aws/template.json`). The
  change of 2026-11-05 by which each download waits out GitHub's release
  storage (under Changed, "The button's downloads wait out GitHub's
  release storage") changed `guest.sh` on both clouds, and the templates
  that embed it — what *Deploy to Azure* and *Launch Stack* run — were not
  written again: they still tried four times in seven seconds.
  `make-template.sh` writes them from the guests as they are, and
  `--check` holds them to it.

- **The release names its assets from the build's lists, and a rehearsal
  is never the latest release** (`.github/workflows/release.yml`). The
  rehearsal `v0.15.0-rc1` uploaded 236 assets where the workflow expected
  188: the count was written in it, and the console's builds for six
  platforms had joined the Makefile's list. The upload names each asset
  from the lists the build used — each artifact with its SBOM, the
  signature, certificate and bundle of each, the checksums list with its
  three —, refuses an asset that was not built, or a file the build
  signed or described that is not among them, before the release exists,
  and holds the release to every name once they are uploaded. The
  rehearsal's release was also GitHub's latest for five minutes — what
  `deploy/*/deploy.sh` without `--tag` and the proof clock deploy;
  0.13.0-rc1 had found it, and it was written down, not fixed. A
  rehearsal's release is a pre-release and never the latest now, a final
  tag's the latest. `TestInvariant_11` holds the workflow to the mark, and
  `TestInvariant_11b_EveryCrossBuildIsNamed` holds the release notes and
  the README to every file the Makefile builds for the other platforms —
  the README did not name the console's.

- **The release-deploy kit takes the artifacts from the signed list**
  (`scripts/hardware-test/release-deploy`). It named `acpctl` and
  `acp-keygen` for five platforms itself, and against 0.15.0's list of 29
  artifacts it would have stopped on its own count and left the console's
  builds unverified. From 0.12.0 it verifies the signed checksums list
  first and takes the artifacts from it — a name it does not know stops
  the run —, and holds the list's tools for the other platforms to those
  the tag's Makefile builds (`make -s cross-binaries`). And a run in which
  no signature, bundle or provenance verified stopped without saying why:
  `grep -c` finds none with status 1, which under `pipefail` ended the run
  at the line that reports the count. The count is said now, and the check
  after it names the failure. The rebuild's record names the Go the tag's
  `go.mod` selects, which rebuilt it, not the Go of the folder the kit is
  run from.

- **An accusation gives up the key of one envelope, and the keys of a
  generation go with its share** (`internal/vault/redeal/statement`,
  `internal/vault/redeal/kept`, `internal/vault/redeal/replace`,
  `internal/vault/failover`, `scripts/hardware-test/authority-quorum`;
  ADR 0042, decision 8). A member offered a dealer one key for a whole
  re-dealing, and the dealer sealed every generation's sub-share to it. An
  accusation, which gives that key up, opened the accuser's sub-share of
  every generation the dealer dealt it: at a threshold of two, a member
  that held its own sub-share of the same dealing and an old share of its
  own held two old shares — the key of the sharing in force — on one
  custodian compromised and one machine at fault. And the key stayed as
  long as the re-dealing lasted for the member, so the share of a
  generation it destroyed as past its count could be made again from the
  key and the dealing kept. Now a dealer asks each member for a key for
  each envelope — its opening, which seals nothing, and each generation it
  deals, which the question names by its genome key's ID
  (`custody-question/v1`, `custody-offer/v1`: `key_id`) —, seals each
  generation's sub-share to that generation's key, and carries the offers
  of each generation with it (`custody-dealing/v1`:
  `generations[].offers`; the top-level `offers` are the opening's); a
  generation is dealt as soon as the offers of its keys are all there. An
  accusation names the generation (`custody-accusation/v1`: `key_id`) and
  gives up that one key; the judgment opens that one envelope, and names
  the accuser of a generation the dealing does not deal. A member makes
  one key for an envelope and none again once it is destroyed, and for one
  dealer no more than its opening and `statement.MaxGenerations`
  generations (`kept.MaxOffersOf`): with a key for each key ID named, a
  compromised custodian could otherwise have a member make and keep keys
  without end. The keys of a generation go once its share made there is
  destroyed, or the generation is in force for the member by another
  re-dealing (`replace.SpendGeneration`, `replace.SpendGone`,
  `failover.RedealtShares.SpendGone`), and the record of a key destroyed
  names the envelope, its reason the envelope's (`KEY_SHARES_REDEALT`, act
  `spent`: `key_id`). A round whose keys it cannot tell now says so and
  takes its turn; a file of a dealer's keys that is not one stops the
  machine whatever the order of the names. What an accusation still shows
  is the accuser's sub-share of one generation, a point of the dealer's
  share of it: the limit "What an accusation shows", and the review's
  question 29. The statements are not released, and change in place.
  Finding A1-5 of the pre-release reading.

- **A custodian whose share was not needed confirms only a restore of its
  own alarm** (`internal/genome/receipt`, `internal/bootstrap/crosscloud`,
  `internal/bootstrap/restorer`, `internal/vault/kms`; ADR 0042,
  decision 5). The receipt of a key assembled from other custodians'
  shares named none of that custodian's releases, and it confirmed the
  restore by any receipt of the key on the same chip: an earlier one of
  the same generation, given again by whoever stands on the way to the
  standby, passed. Now the standby names in the receipt the releases of
  the key's sharing that came after it was assembled (`custody.late`:
  the latest of each custodian whose share did not give the key), and
  signs the receipt again as one comes; the custodian confirms by the
  receipt that names its own release — among those that gave the key,
  as late, or among the shares refused — by its decision, request and
  token, and by no other; one that names none is no word yet, and it
  asks again. Freshness is held by the standby's signature: no clock is
  compared. Finding A6-9 of the pre-release reading.

- **A shares file is read as long as a writer can make it**
  (`internal/genome/escrow`, `internal/genome/sentinel`,
  `internal/vault/kms`, `internal/vault/failover`; ADR 0042, decision 4).
  A policy may name 255 custodians, each word beside a share 64 KiB; the
  sentinel wrote a shares file with no bound, every reader read one of at
  most 1 MiB, and a custodian took one from the standby within the 4 MiB
  of any answer: with sixteen custodians whose words are at the bound,
  or about a hundred with words of the usual size, nobody could read the
  generation its writer wrote. And the file was indented, which indented
  the words too, and wrote each `<`, `>` and `&` of a word in six bytes:
  how long it was turned on more than its bounds. Now the document is
  written compact, with each word as it came, and
  `escrow.MaxSharesBytes(n)` is the most a document of n shares can be,
  each field at the most the policy's bounds let it be; the writer
  writes nothing longer, and the outbox's readers, the routes that give
  its files and the transport that takes them from the standby hold a
  shares file to it — to the record's custodians where the record is at
  hand. A record is held to 1 MiB, as before. Finding A1-7 of the
  pre-release reading.

- **A key a destination assembled from custodians' shares goes when the
  decisions it was released under are closed** (`internal/bootstrap/
  crosscloud`; ADR 0042, decision 5). A restore that failed left the key
  assembled in the destination's keystore, so a later release could try
  again; under custodians a later release found the key assembled and
  did not assemble it again, and the key stayed for good. Now it stays
  while one of the decisions its shares came under is open — the
  standby restores it, and tries a restore that failed again, while one
  of them can still take the receipt — and is erased, with what was
  assembled of it, when the last closes, whether anything comes for it
  or not; a later release, under decisions open then, assembles it anew.
  `crosscloud.KeyRegistrar` gains `EraseSealing`, which
  `keys.InMemoryStore` has. Finding A8-10 of the pre-release reading.

- **A generation sealed long before its failover is not lost to its
  chip's maker** (`internal/vault/failover`, `internal/genome/sentinel`,
  `cmd/sagvd`; ADR 0042, "What a later reader cannot check"). At a
  failover a custodian checked the report of the primary's chip on the
  record of the generation anew, against the maker's certificates as they
  were then: a generation sealed weeks before — the state unchanged since
  — met a certificate of the chip's key that had run out, or a TCB raised
  since, and the true record was refused as found; a maker that did not
  answer left the custodian with no word. The record cannot be read on
  its claim alone: a thief of the sentinel's key could sign one, though
  not the chip's report. Now the custodian names on `KEY_SHARE_HELD` the
  record it took its share by (`record_sha256`: the record whole,
  signature and report and all) where its keeper held the record's
  report to the chip as it read it; at the failover that record is held
  to that line of its log and to what its report claims — a measurement
  the policy pins —, and any other record to its report as the failover
  finds it. So is the record a custodian follows the standby's chain from
  (`failover.FindFollowing`). Finding N10 of the pre-release reading.

- **A machine of the reserve no longer holds a replacement back for
  good** (`internal/vault/redeal`, `internal/vault/redeal/replace`,
  `internal/vault/failover`, `cmd/sagvd`; ADR 0042, decision 8). A
  machine bound a rank of the reserve to the first re-dealing of it that
  it knew: a machine of the reserve that was dead, re-dealings one
  custodian began alone, or a loss after a replacement that never stood
  kept every later replacement out. Now a machine knows and takes part
  in more than one re-dealing of a rank, by these rules, walked over
  every order of acts: of the re-dealings that leave different
  custodians out, a custodian accepts the openings of those that leave
  one custodian out, and of no other, for good — one it can accept no
  more it does not open, and one it opened holds nothing back —; the
  machine that comes in accepts the openings after every custodian that
  deals, and so follows them where two re-dealings would bring it into
  two places. A custodian says once, at `INFO`, of a re-dealing of the
  other side that it takes no part in it. Where the custodians that stay
  chose two sides, none stands and nothing is destroyed: the set opens
  its generations by its old sharing, and the operator's next policy
  carries it on (the limit the walk reaches). A machine of the reserve
  that has kept silent to a custodian that stays for longer than
  `lost_after` — no offer, no contents of a parcel — is gone past: the
  custodian says so, naming it, and opens the replacement into the same
  place by the machine after it. A live test runs it on the release
  binaries with the first machine of the reserve never started. Finding
  A4-1 of the pre-release reading.

- **A re-dealing stands on what of the machine's own is on its log**
  (`internal/vault/redeal/replace`). A member kept its acceptance while
  its audit log took no record of it, and stood on it all the same: the
  record that the re-dealing stands, or that a generation is in force
  (`CUSTODY_SET_CHANGED`), went on the log before the
  `KEY_SHARES_REDEALT` of the acceptance it names. Now the machine's own
  acceptances go on its log first, as its parcel has them before it
  gives them; while the log takes no record nothing stands.

- **The stolen-seed leg of the GCP failover kit shows what it says**
  (`scripts/hardware-test/gcp-failover`). Since the sentinel's arming is
  on the record (ADR 0043), the thief's sentinel did not start on the copy
  of the primary's outbox — the primary's last heartbeat says compromised,
  and its arming names tripwires the thief does not have —, so nothing of
  the thief's was written, and the leg was declined on the primary's
  silence alone. Now the thief does what a thief holding the seed can:
  arms a sentinel of their own on the standby's chip, puts that arming
  record in the place of the primary's, and signs the next heartbeat on it
  (`thief/`, built with the kit, in no release); the sentinel's program
  then goes on with the stolen chain. The leg's hard checks are that the
  thief's arming, heartbeat and generation 2 were written, and that the
  executor refused them by the chip. Finding N6.

- **A fault the log did not take is put there at the next turn**
  (`internal/vault/redeal/replace`, `internal/vault/redeal/kept`). A
  member that found a dealing showing its dealer wrong kept the dealing
  as refused and then put the fault on its log; one that accused kept
  the dealing, then the accusation, then the record, and then destroyed
  the key it gave up. When the log did not take the record, or a stop
  fell between, the dealing stayed kept, and a dealing kept as refused
  is not fetched again: the fault was never on the log; a stop before
  the accusation was kept left it never kept nor sent, and the key never
  destroyed. Now what the member found is kept first — the record, and
  the accusation when it makes one —, then the dealing, then the rest,
  and it is taken off once all of it is done. The next turn, or the
  dealing that comes again, finishes what was left: the fault as it was
  found, when it was found, once. What was found of a dealing not kept
  yet is taken off, and the dealing is checked anew when it comes. And
  a fault is on the log as the record of that finding: a verdict on
  another member's accusation of the same dealing, naming that member
  wrong, no longer stands in the place of the member's own record, which
  names the dealer. Finding A2-5 of the pre-release reading (A3-9 the
  same).

- **The shares a sentinel deals, and the copies of a private key a KEM is
  given, are cleared once used** (`internal/genome/escrow`). The shares
  of a key that `SealSharesTo` splits stayed in memory after each was in
  its envelope, and every copy of a private key lent to an unwrap or a
  seal (`PrivateKey.Bytes`) stayed after the call. Now the shares are
  wiped when the shares document is made, and each copy is cleared when
  the call it was lent to returns. What is cleared is memory: no test
  tells it, and the tests show that nothing else changed. Finding A1-3
  of the pre-release reading.

- **The second reader of key shares holds the form too**
  (`tools/keyshare`, `internal/genome/keyshare`, `internal/genome/escrow`).
  It dealt the vectors' sharings again and agreed on the arithmetic, and
  read nothing of the form: not the bytes of a share or a sub-share, not a
  dealing's ID, not the AAD a sub-share's envelope is bound under, and not
  the bounds — a threshold of two at the least, at most 255 shares,
  indices 1 to 255. The vectors now carry the bytes of every share and
  sub-share and every dealing's ID, escrow writes down the AAD of four
  envelopes' contexts, and the reader writes each again, parses it back,
  refuses another length, an index out of bounds and a value at the
  group's order, and holds every sharing to the bounds; the differential
  test has it refuse each spoiled. Finding A1-9 of the pre-release
  reading.

- **What a destination says on the wire names no path of its own**
  (`internal/bootstrap/restorer`). A handshake that found nothing whole was
  refused with the bundle directory's path, to every custodian that asked;
  and a restore that failed — on a file, or on a bundle that came to carry
  another key — had its error, the paths of the bundle directory and of
  the restore directory in it, in the restore's record and in the failure
  the TEE signs for every source. Now what the destination says names its
  directories by what they are, the one inside the other too; its log
  keeps the error as it was. Finding A8-6 of the
  pre-release reading, part (d).

- **What a peer sends a destination is bounded before it is checked: in
  time, in work, and in its names** (`internal/contracts`,
  `internal/bootstrap`, `internal/genome/bundle`, `internal/shared/ids`,
  `cmd/acp-bootstrap`). A token's check for a second share of one sharing
  compared each share's commitments with every earlier one's, before its
  signature was checked: a token of N shares of one key cost N² — 100 000
  of them took nine seconds. Of the bodies a destination reads only a
  handshake's had a deadline: a token, a refusal or a holding that
  trickled held its reader for as long as it liked, and a bundle's upload
  took the upload lock first and then read its body, so one slow upload
  held every other — the bundle a restore waited for among them. And the
  IDs a peer names — of a handshake, a token, a refusal — were kept,
  logged and recorded of any length and with any characters. Now a second
  share of one sharing is found in one look (each sharing named by its
  commitments, each with its length); every body is read within the time
  the server gives its answer, an upload's before anything is ordered —
  only the look for another bundle of the key and the rename are under
  the lock (`bundle.Stage` and `Commit`); and an ID off the wire is 1 to
  256 bytes of UTF-8 with no control character (`ids.CheckWire`), or the
  document is refused. Finding A8-6 of the pre-release reading, parts
  (a) to (c).

- **A round holds no more than one statement's worth of each member
  before it checks a signature** (`internal/vault/redeal/replace`). A
  custodian's round asks every other member at once and fetches, of each,
  every statement of its parcel it does not keep, and checks a signature
  only once all have answered. Only the dealings of other dealers were
  bounded by bytes; of one member a round would fetch 65 dealings and 65
  acceptances of up to 4 MiB, and every accusation with the dealing it
  accuses — about a gibibyte of one member of a set of three, and as much
  of each other, held unchecked, at every round, for whoever answered at
  the member's address. Now a fetch of one parcel brings the first
  statement missing and no more in all than the largest statement may be
  (`MaxFetchBytes`: an accusation with the dealing it accuses); the rest
  comes at the rounds after, as the dealings of other dealers did. ADR
  0042, decision 8, says the bound. Finding A4-10 of the pre-release
  reading.

- **A set of dealings whose share a member destroyed keeps no other from
  being accepted** (`internal/vault/redeal/replace`). A member joins and
  keeps its share of each generation of a set of dealings, and then
  accepts the set. One that stopped between the two — or whose chip did
  not sign the acceptance — held the shares and no acceptance, and when its
  share of one of those generations was destroyed since, on purpose — the
  generation in force by another re-dealing, or no longer kept —, every
  Join after came to that set first, could not keep the share again, and
  stopped there: no other set of the re-dealing was accepted by it, ever.
  An acceptance that left the generation out would say another thing than
  the others' and stand no certificate, so the set is dead for that
  member. Now a set with a generation whose share the member has destroyed
  in that re-dealing is accepted no more, nothing more of it is joined, and
  the other sets are accepted as before. Finding A3-10 of the pre-release
  reading.

- **A trigger is not held behind the custodians' rounds, and no round
  records after it** (`cmd/sagvd`, `internal/vault/redeal/hearing`). When
  a custodian's watch saw the primary fail, it waited for the rounds of
  its re-dealings under way, and a decision in them waited for the
  hearing's round of questions to end — up to the time an answer is
  waited for, a sixth of the policy's lost-after, whatever the trigger
  said: the failover began that much later. And the rounds went on after
  the tending had ended: what a round recorded — an opening, a dealing,
  a record that a sharing is in force, a destruction — went on the log
  though the custodian had left the shares it tends. Now the rounds begin
  nothing once the tending has ended, a round records nothing once the
  custodian has left the tending it was taken in (as the keeper's acts),
  and a decision waits for a round of questions no longer than its own
  context lasts. Finding A9-4 of the pre-release reading.

- **A destruction that stops on the way is finished at the next start, and
  is a destruction from its record on** (`internal/genome/sharekeys`,
  `internal/vault/redeal/kept`, `cmd/sagvd`). A destroyed secret's file was
  overwritten with zeros under its own name and then removed. A machine
  that stopped in between left zeros where a key's offer had been, and the
  re-dealing it was in did not open at any start after: the store read the
  file to tell it from the dealer's next key. The sub-shares a dealer
  dealt itself were left as zeros the same way. And when the directory
  could not be synced, the bytes of a key were overwritten before the
  record of its destruction was known to be on the disk — a crash could
  keep the zeros and lose the record. Now a destruction moves the file out
  of its name first; only when that is on the disk — and the record with
  it, in the same directory — is the file overwritten and removed, under
  the name it was moved to. A file a store reads is never half destroyed,
  and the next start finishes every destruction it finds moved. The
  standing key is wiped before its record takes its place, so its bytes
  are overwritten and not only unlinked. In the store of re-dealings a
  record written is a destruction: the key or share it names opens nothing
  and is listed once, as destroyed, whatever is left of its file; a second
  destruction finishes the wipe and leaves the record as it was. And a
  custodian's `sagvd failover` no longer holds a copy of its escrow key's
  private half besides its store: the copy opened at start is cleared once
  the custodian's keys are open, so nothing of the key is left in the
  process after the store destroys it. Findings A9-6 and A2-6 of the
  pre-release reading.

- **A custodian says nothing to a destination its policy does not release
  to** (`internal/vault/kms`). A custodian held the generation a
  destination named to its checks, and on a finding signed its refusal —
  its reason under its signature — and sent it, before its policy looked
  at the destination: one that is not the policy's standby, or under the
  operator's stop, was told. And what a destination named as the key it is
  assembling went onto the custodian's log of any length. Named by a
  reading (A8-9, 24.11); shown by tests that fail without the change. The
  policy is asked first, of the key the destination names; a destination
  it does not release to gets no share and no refusal, and nothing is held
  to the checks for it. The key it names is a genome key's ID, or the
  handshake is refused before anything of it is recorded.

- **A handshake's key is erased when its life ends, and a share's values
  once a key is combined** (`internal/bootstrap/crosscloud`,
  `internal/genome/keyshare`). A destination erased the key of a handshake
  past its life only at the next handshake, or when it was counted: with
  none to come, it stayed — and a token taken on its way, with that key,
  would open the genome's key. The shares a destination combined a key
  from kept their values after the combining. Named by a reading (A8-10,
  24.11); the first shown by a test that fails without the change. A
  handshake's key is now erased at the end of its life whatever comes,
  and `keyshare.Share.Wipe` erases the values of the shares once the key
  is combined. The key a failed restore leaves in the keystore stays, as
  before, so that a later release can try again: that is a question of
  design, put for review.

- **A question of the hearing is answered once, and in its round**
  (`internal/vault/redeal/hearing`). The custodian asked took a question
  under its asker's signature whatever its date, and as often as it came:
  whoever once recorded a question of one custodian's to another could
  present it again from anywhere, and each time it was charged to the
  asker's pace — whose own question of the round was then refused, and
  the custodian asked counted silent to it, and in time held lost. Named
  by a reading (A4-6, 24.11); shown by a test that fails without the
  change. A question dated more than a round from the clock of the
  custodian asked is not taken, nor one of a number it answered, and
  neither is charged to the pace. A refusal over HTTP stays silence: it is
  signed by nobody, and taken for a sign of life it would let whoever
  stands between keep a machine that is gone from being held lost.

- **A later word that says the sentinel was stopped stands a custodian
  down** (`internal/vault/failover`). A custodian whose copy of the outbox
  was behind took a later heartbeat the standby named for the generation
  and the time it gave, whatever it said: one that said the sentinel was
  stopped by its operator — a word that there is no failover — and the
  custodian went on with the failover its own watch would not have
  started. Named by a reading (A6-6, 24.11); shown by a test that fails
  without the change. Such a word stands the custodian down as its own
  watch would — under `stopped_grace_seconds` 0 for as long as it is
  named, under a grace until the grace has passed since the custodian
  first learned of it —, unless a report of a compromise is the last word
  beside it.

- **A signed policy and a stop list read the same to every reader**
  (`internal/vault/failover`, `internal/vault/revocation`,
  `internal/shared/safejson`). Both were taken with anything after the
  document, with a name given twice in one object — or twice but for its
  case —, and with a name that matched a field only by folding its case:
  the signature holds what the host read, and the file could show another
  meaning to whoever inspected it with a reader that takes the first of two
  names, or matches names exactly. And the four durations of a policy in
  seconds were refused only when negative: past what `time.Duration` holds
  they wrapped, and a quarantine of 10^10 seconds quarantined nothing.
  Named by a reading (A6-10, 24.11); shown by tests that fail without the
  change. Each document is now one, with nothing after it, and held by
  `safejson.Exact` to reading the same to every reader; a duration is at
  most what `time.Duration` holds.

- **A receipt of a restore is held in every part a custodian records**
  (`internal/vault/kms`). A custodian whose share was not needed — the
  key came of a sharing it released none of — recorded the restore
  without holding what the receipt said of the generations the
  destination stepped back from; and what generation the receipt said it
  restored went on every custodian's record held to nothing. Named by a
  reading (A6-9, 24.11); shown by tests that fail without the change.
  The step back is held whatever sharing the key came of, before a share
  is said not to have been needed, and the generation is the one the
  genome key's ID names.

- **An older signed policy file does not take a host back**
  (`internal/vault/failover`). A host refused a policy of a lower serial
  than one on its log only where it had decided a failover under the
  higher: a host that had run under a newer policy — held shares,
  destroyed keys, or only watched — and was started again with an older
  signed file ran the older one, its set, its standby and its pins. Named
  by a reading (A6-8, 24.11); shown by tests that fail without the
  change. A host now records its start under a policy the first time
  (`POLICY_IN_FORCE`), and refuses a lower serial than any record of its
  own shows it ran under.

- **A record of the sentinel's key alone does not go into a custodian's
  copy** (`internal/vault/failover`). Under a policy that pins the
  primary's chip, a custodian whose copy of the outbox was behind took
  the records it lacked from the standby under the sentinel's key alone:
  a record made by whoever holds the key outside the primary went into
  the copy and stayed, and the sentinel's record of that generation,
  when it came, did not take its place. Named by a reading (A6-7, 24.11);
  shown by tests that fail without the change. A record from the standby
  now goes into the copy only under the chip and only after every one
  before it on the way, with its shares; the custodian vouches only for
  a generation whose record its copy holds, and has no word on one
  reached past a record that did not go in. Every refusal is as it was.

- **A key no longer held is offered to nobody** (`internal/vault/failover`).
  A custodian's word offers the newest key of its store for its next
  share, and did not ask whether that key was still held: a newest key
  destroyed — the record of its destruction written — was offered again,
  and a share dealt to it would have opened nowhere. Named by a reading
  (A5-6, 24.11); shown by a test that fails without the change. A key no
  longer held is as one already used: the custodian makes a new one.

- **A file of the outbox is read as the file at its name**
  (`internal/genome/sentinel`). A reader of an outbox looked at a file —
  a regular file, within its bound — and then read it by its name: a link
  put in its place between the two was followed, and the outbox route of
  a destination served what it pointed to, unverified — any file of the
  host the process may read. Named by a reading (A8-8, 24.11); shown by a
  test that fails without the change. The file at the name is opened as
  it is there — a link is not followed (`O_NOFOLLOW`; on Windows the
  reparse point itself), a FIFO does not hold the reader (`O_NONBLOCK`) —
  and every check is made on the file opened: a regular file, within its
  bound, read through it and not grown past it. A file its writer renamed
  into place as it was read is read whole, the old or the new.

- **A file in its place with its directory unsynced is in its place**
  (`internal/genome/sharekeys`). When a key's file had gone into its
  place and the directory could not be synced after it, the key was not
  among the store's, and every key made after it was refused — its file
  "already exists" — until a restart; a record of a destruction in its
  place so left the key held. Named by a reading (A1-6, 24.11); shown by
  a test that fails without the change. Such a key is given to nobody —
  its file may not outlive a crash — and the next is numbered after it;
  such a record is a destruction.

- **A key is destroyed once the record of its destruction is written**
  (`internal/genome/sharekeys`, `internal/vault/failover`). When the
  record was written and the key's file could not then be wiped, the
  key stayed held in the running process and still opened its shares,
  and the keeper still held the generations it opens and named them in
  its word — while the custodian's log had the destruction, and a
  restart found the key destroyed. Named by a reading (A1-4, 24.11);
  shown by tests that fail without the change. The key gives nothing
  from the moment its record is written; what is left of its file is
  said, and the next start wipes it, as it did.

- **The lineage a custodian gives is read with its rounds free**
  (`internal/vault/failover`). A custodian gives the lineage of its set to
  whoever asks (`GET /v1/custody/lineage`), and read it from its store —
  every re-dealing that stands for it, with its records, up to sixteen
  megabytes — under the lock every round of a re-dealing and the keeper's
  pass take: whoever asked often enough held the re-dealings back. Named
  by a reading (A4-8, 24.11); shown by a test that fails without the
  change. What the lineage is made of is taken under that lock, and the
  store, which has a lock of its own, is read with it free.

- **The word beside a share is held to what its report claims, not to
  the report again** (ADR 0042, "What a later reader cannot check";
  `internal/genome/sentinel`, `internal/vault/failover`). A custodian held
  the word beside each share — whose key the share went to — to the
  report of its custodian's TEE again, against its chip maker's
  certificates as they are at the moment of the read: in a failover, as
  it followed the standby, as it took its share. A failover may come long
  after the sentinel took the word: with AMD's service silent the
  custodian said nothing of the generation and the failover waited, and
  with a certificate past its validity or a TCB floor raised since it
  refused a generation the custodians hold, and the standby stepped back
  from it. Named by a reading (N9, 26.11); shown by tests that fail
  without the change. The word is now held to its custodian's signature
  and to what its report claims — the measurement it names, over the
  word, one the policy pins (`sentinel.WordCheck.Later`, `tee.Claimer`)
  —; a verifier that reads no claims has not checked it
  (`tee.ErrUnreachable`), and neither has a later reader of a statement
  whose verifier reads none.

- **A record dealt to a set a custodian does not know is held in its own
  place** (ADR 0042, decisions 8 and 9; `internal/vault/failover`). A
  custodian said nothing in a failover of a generation whose record named
  a set no re-dealing it knew left in force, and came again. Two records
  are such for every custodian, and for good: one that names a set no
  re-dealing left — a sentinel's, by the hand of whoever holds its key —,
  and the newest under the operator's next policy when that policy pins
  another measurement for a machine of the set under the same key and so
  inherits nothing of the re-dealing (the sentinel seals nothing anew
  for that: the machines are the same). Nobody refused, and the standby
  had nothing to step back by: the failover waited on that generation.
  Named by a reading (N7, 24.11); shown by tests that fail without the
  change. Such a record is now held in the custodian's own place in the
  set in force for it, as a record of a policy after its own is: the
  dealing to it there, its place its own, and it releases its share; its
  place another's, or the share not what the record says, it refuses.

- **A lineage is asked for again only when the outbox could not keep
  it** (ADR 0042, decision 9; `internal/genome/sentinel`,
  `docs/operator/07_failover.md`). The sentinel asked a custodian for
  its lineage again a minute later when the refusal said that a chip's
  maker did not answer, and the operator's guide said so, and that a
  lineage in the outbox the heartbeat does not name is held with every
  machine's TEE verified. Holding a lineage asks no chip's maker: its
  statements are held to their makers' signatures and to what their
  reports claim (the two entries below), and that path of the sentinel
  could not be taken. A lineage refused is refused for what it is, and
  the custodian is asked again under its next word, as for any other
  refusal; one that held and that the outbox could not keep is asked
  for again a minute later, as before. The guide says what is held.

- **What the operator's next policy inherits is held to what each report
  claims, not to the report again** (ADR 0042, decision 8 and "What a
  later reader cannot check"; `internal/shared/tee`,
  `internal/vault/redeal/statement`, `internal/vault/redeal/replace`,
  `internal/vault/failover`). The next policy held each statement of a
  re-dealing it inherits — made under the policy before, long before —
  to the report of its machine's TEE again, against its chip maker's
  certificates as they are at the moment of the read: an outage of AMD's
  service, a certificate past its validity or a floor raised since, and
  the next policy inherited nothing of the re-dealing, and released
  nothing of the generations it dealt anew. Named by a reading (A4-5,
  24.11); shown by a test that fails without the change. A verifier now
  reads what a report claims of its machine with nothing that turns on
  the moment of the read (`tee.Claimer`): its launch measurement, and
  that it is over the statement — by the first half of REPORT_DATA for
  gcp-sev-snp, gcp-sev-snp-vtpm and aws-sev-snp, by the vTPM's quote
  under the key the report names for azure-sev-snp, and by the
  attestor's signature, which the policy pins, for the simulated TEE. A
  later reader holds the measurement claimed to those the policy pins for
  the machine (`statement.Check.Later`), and the next policy reads what
  it inherits so: one that pins another measurement there inherits
  nothing, as before. A lineage, read as a record, holds each statement
  to what its report claims as well.

- **A lineage is held to the signatures of its statements, not to their
  reports again** (ADR 0042, "What a later reader cannot check";
  `internal/vault/redeal/replace`, `internal/vault/redeal/statement`).
  Every read of a lineage held each acceptance and each record that a
  re-dealing stands to the report of its machine's TEE again, against its
  chip maker's certificates as they are at the moment of the read: an
  SEV-SNP report is held to the certificate of its chip's key in that
  certificate's validity then, to the TCB the verifier accepts then, and,
  where the certificate is not at hand, to an answer of AMD's service. An
  outage of that service, a certificate past its validity, or a floor
  raised since, and a lineage that held is refused: the machine that came
  in by a second replacement could not hold the lineage of the first, the
  standby could not hold the lineage a handshake carries, a sentinel could
  not learn its set, and a machine that came in could not be started
  again. Named by a reading (A4-5,
  24.11); shown by a test that fails without the change. A lineage, read
  as a record, now holds each statement to the policy, the machine the
  policy names in its place and that machine's signature, which covers the
  report; the report is to be there, and is not checked again. What a
  re-dealing under way takes is checked in full, as before. What the
  operator's next policy inherits is held as it was, until its rule of
  measurements is held to what each machine attested under its own
  signature (the entry above).

- **A dealer that tells two members different things is shown wrong**
  (ADR 0042, decision 8; `internal/vault/redeal/replace`). A dealer that
  gave one member one dealing and another a second — two openings, or two
  dealings of one generation — was never shown wrong: a machine's parcel
  carried its own statements alone, no member held both, the members'
  acceptances said different things and the re-dealing did not stand, and
  what waited named an honest member, not the dealer. A dealer shown wrong
  by two dealings that reached one member was shown wrong there alone.
  Named by a reading (A3-7, 24.11); shown by tests that fail without the
  change. A parcel now carries the dealings of the other dealers its
  machine keeps, taken or kept apart, each taken as its dealer's: every
  member comes to hold both dealings under the dealer's signature and names
  the dealer at fault by them, as a custodian opens a re-dealing once and
  deals its share of a generation once. The contents of a parcel name
  them as a kind of their own, as many as a machine keeps of each dealer;
  what a machine keeps of them is not fetched again, and of the rest no
  more bytes of one parcel at a time than one dealing may be, so that a
  machine that names what nobody dealt costs a round no more than that.

- **The sentinel seals the state anew for the set a re-dealing left, and
  for a set of other machines the operator's next policy names** (ADR
  0042, decisions 4 and 8; `internal/genome/sentinel`). When a re-dealing
  came to stand, the sentinel dealt to the set it left from its next seal
  on, and sealed nothing until the state changed. A generation dealt to
  the set before could then be held by fewer machines of one sharing
  than the threshold: one still being dealt anew in a re-dealing when a
  dealer of it was lost has, in the next re-dealing, no sharing every
  dealer holds, and is dealt anew nowhere. Until the state changed, a
  failover restored the generation before it. Started under the
  operator's next policy that names another machine in a place, the
  sentinel likewise left the newest generation with the machines of the
  policy before, which the custodians do not release it for, until the
  state changed. Named by a reading (A3-4, 24.11); shown by tests that
  fail without the change. The sentinel now seals the state anew for the
  set in force once its newest generation was dealt to another set —
  under the policy in force, by another re-dealing; under the policy
  before, to other machines in its places —: after it has asked the set
  once since a machine came in, answered or not, so that a machine that
  answers has its share on the key its word offers; once for a set; a
  state that changed is sealed when it settles, to the set in force. It
  costs one generation of the state as it was for each replacement, and
  for each next policy of other machines.

- **A custodian believes a restore failed on the standby's TEE's word
  alone** (ADR 0042, decision 6; `internal/genome/receipt`,
  `internal/bootstrap/restorer`, `internal/vault/kms`). A custodian took
  the category of what the standby answered in place of a receipt from
  the answer itself, which nobody signed: one 422, 403 or 400 for the
  receipt — from a node on the way with no mutual TLS, or a host of the
  standby — ended the custodian's run and its process, and a failover
  that was decided and did not complete spends its policy. Named by a
  reading (A8-5, 24.11); shown by a test that fails without the change.
  The standby now signs under its TEE that a restore failed — a
  `vault-genome/restore-failure/v1` statement, under a challenge of its
  own so that it is never taken for a receipt — and gives it beside its
  422. A custodian believes the failure at once when that word verifies
  under the standby's TEE, by the measurement the key was released to, of
  the key it asked of; anything else the standby answers without a
  receipt is no word, an operational error, and the custodian asks again
  until its decision closes.

- **The custodian's transport reads an answer within a bound, and
  follows no redirect** (ADR 0042, decision 6; `internal/vault/kms`). It
  read whatever the standby's endpoint answered, without bound, and
  followed a redirect wherever it sent the custodian. Named by a reading
  (A8-5, 24.11, with A4-7); shown by tests that fail without the change.
  An answer of more than 4 MiB — the most the standby takes of what it is
  sent, and more than any answer it gives — is now no answer, and the
  custodian asks again; the transport uses a copy of the client it is
  given that follows no redirect, and the client itself is not changed.

- **A share whose decision closed is not chosen to assemble a key**
  (ADR 0042, decision 6; `internal/bootstrap/crosscloud`). The standby
  chose the shares to combine, and only then erased those whose
  custodians' decisions were closed: a share chosen and erased in that
  moment was combined as zeros, the combination failed, its sharing was
  put on record as failed for the life of the assembly, and the honest
  shares of it were refused. A custodian could bring it about by the
  life it said was left of its decision. Named by a reading (A8-4,
  24.11); shown by a test that fails without the change. What is
  expired now goes before the shares are chosen.

- **A key the standby assembled keeps the name** (ADR 0042, decision 6;
  `internal/bootstrap/crosscloud`). The standby read its chain for the
  key to name with its lock let go, and when the chain came back with
  another key, dropped everything held of the key named before — without
  looking again whether that key had been assembled meanwhile, or was
  being combined. A key assembled then was dropped, the next handshakes
  named the newer generation, and a second key was assembled and
  restored too: two trees, two receipts, the command after a restore run
  twice. It happened with nobody faulty whenever a newer generation came
  to be held whole during an assembly. Named by a reading (A8-3, 24.11);
  shown by a test that fails without the change. A key assembled keeps
  the name however it comes to be, and the shares are now combined and
  the key registered as one step under the lock, so that no moment of
  "being combined" is left for a handshake or a refusal to meet.

- **One signer keeps no other from a handshake with the standby, and a
  request is answered once** (ADR 0042, decision 6;
  `internal/bootstrap/crosscloud`). The standby kept every signer's
  handshakes outstanding in one table of 64, for five minutes each: one
  signer — faulty, or whose key was another's — filled it, and every
  other custodian was told that 64 were waiting: no token, no refusal,
  no failover while it went on. And a request was remembered only while
  its handshake was outstanding, held to no time: a captured request,
  sent again after its handshake was used, was answered again, as often
  as it came. Named by a reading (A8-2, 24.11); shown by tests that fail
  without the change. Each signer now has a part of the table of its own
  (`MaxPending`, 64), past which its own oldest handshake gives way to
  its newest; a request answered before is refused; one made, by its
  signer's clock, further than the life of a handshake from the
  standby's is not answered (an operational refusal: the signer asks
  again); and what is remembered of each signer's requests, twice that
  life, is bounded (`MaxAnswered`, 1024). A handshake the standby could
  not answer — its TEE did not quote — burns no request ID, as before.

- **The standby takes only what its receipt can name** (ADR 0042,
  decision 6; `internal/bootstrap/crosscloud`,
  `internal/contracts/release_refusal`). A custodian could give the
  standby a token under the ID of another custodian's release of the
  key, a refusal under the ID of another's refusal of the generation, or
  a refusal whose reason was spaces alone, which the standby made empty:
  each was taken, and the receipt — one token to a release, one ID to a
  refusal, a reason that says something — could not be signed. The key
  was assembled and the state restored, the restore then failed, and the
  key, assembled, took no more shares and stepped back from nothing: one
  custodian stopped the failover, again after a restart. Named by a
  reading (A8-1, 24.11); shown by tests that fail without the change.
  Such a token is now taken for nothing and on record against its
  custodian, such a refusal is not counted, and a reason of spaces alone
  is no refusal (`release_refusal`). Nothing a custodian gives can keep
  the receipt from being signed.

- **A custodian under the policy before holds a generation of the next
  policy to its own place** (ADR 0042, decision 6;
  `internal/vault/failover`). The operator's next policy reaches the
  custodians one after another, and the sentinel may hold it first. A
  custodian still under the policy before held a generation the sentinel
  dealt under the next one to its own policy's set, every place of it:
  where the next policy put another machine, it refused the generation
  under its signature, though its own share was dealt to it, and enough
  such refusals sent the standby back from generations as many as the
  threshold held, to the last one dealt under the policy before. Named by
  a reading (A6-4, 24.11); shown by a test that fails without the change.
  It now holds such a generation to its own place alone: it gives its
  share when that place is dealt to a key of its own, and refuses,
  naming the later policy, when it is not or the record has no such
  place. It does not say nothing of it: that would leave the standby
  nothing to step back by when a sentinel put a later serial on a record.

- **The keys a member offered in a re-dealing go when it is over for it**
  (ADR 0042, decision 8; `internal/vault/redeal`,
  `internal/vault/failover`). A member keeps the one key it offered each
  dealer of a re-dealing, by which the dealer deals it every generation,
  until the re-dealing is over for it; and it never was: a key was
  destroyed only when given up in an accusation. With the key and the
  dealings it keeps, a share the member had destroyed — of a sharing a
  later re-dealing replaced, or past its count — could be made again.
  Named by three independent readings (24.11); shown by a test that
  fails without the change. A re-dealing is over for a member when no
  share it made there is kept and nothing it is to keep can come to it
  there: another re-dealing of the set has come to stand for it, whether
  it made a share in this one or not; a re-dealing of a later set has,
  and it made a share here; or every generation the set this one dealt
  anew held is past what it keeps. While no re-dealing stands for it,
  none is over for it but by the count. The member then destroys every
  key it offered there, each on its log first (`KEY_SHARES_REDEALT`, act
  `spent`, why `joined` or `over` by whether an acceptance of its own
  joins that dealer's dealing), once; a dealing that comes there later it
  takes nothing of, and nobody is shown wrong. While a share of it is
  kept the key stays, and so the oldest generations of a re-dealing could
  be made again until it is over, and of one that may stand for the
  member yet: a limit of one key a dealer, recorded for the review of the
  protocol.

- **The chains a machine takes from the dealers of a re-dealing are asked
  for within the time for an answer** (ADR 0042, decision 11;
  `internal/vault/failover`, `cmd/sagvd`). A machine that takes part in a
  re-dealing takes, from its dealers, the copies of the chains before its
  policy that it holds what it is dealt of to. The dealers were asked one
  after another, with no deadline, on the goroutine that has the
  custodian's keeper pass: a dealer that took the connection and answered
  nothing held every pass up for good, and a machine of the reserve
  started again did not come in while it did. Named by two independent readings
  (24.11); shown by a test that fails without the change. The copy now
  takes them itself (`ChainCopy.TakeFrom`): every dealer at once, each
  waited for no longer than the policy's time for an answer, all its
  questions together, as a round of a re-dealing waits on its members;
  one whose time ran out is asked nothing more; and what did not come is
  asked for at the next round, and only what is still missing — the
  policies, the records the copy does not hold, and the heartbeat —, so
  that a chain of thousands of records comes in a few rounds.

- **A custodian's word to the standby's sentinel names the restore it
  confirmed** (ADR 0042, decision 11 and question 21;
  `internal/genome/sentinel`, `internal/vault/failover`, `cmd/sagvd`,
  `cmd/acpctl`). A custodian that released nothing follows the standby's
  chain by the words beside the shares of its first record, and a word
  did not say which restore its custodian confirmed: a standby that is
  the attacker's altogether — its sentinel's key and its chip — could
  seal a chain that goes on from another generation of the primary's
  chain than the one the custodians released, and the follower went by
  it. Found while the pre-release readings were checked (question 21);
  shown by a test that fails without the change. A word to the standby's
  sentinel now names the generation that sentinel's chain goes on from
  (`restored`: its number and its bundle's SHA-256, under the
  custodian's signature) — the restore the custodian confirmed, or the
  parent of the record it followed; the standby's sentinel takes no word
  that names another than its own parent; and a follower counts only the
  words that name the record's parent. The field comes with this branch:
  no release has written a word to a standby's sentinel without it.

- **Under a quarantine `retain_generations` is at most 30**
  (`internal/vault/failover`). Under a quarantine a custodian names the
  newest `retain_generations`, the standby's window of as many, and the
  first of a run for every segment the quarantine's window touches:
  62 − 2 × `retain_generations` segments and two more, of the 64
  generations a word names. With more than 30 no segment would be left.
  A policy
  with a quarantine and a larger `retain_generations` is refused at
  signing and at reading.

- **Under a quarantine a failover restores the generation the
  quarantine names, however many were sealed within it** (ADR 0042,
  decision 6; `internal/bootstrap/restorer`, `cmd/acp-bootstrap`). The
  custodians refuse every generation sealed within the quarantine, and
  the standby named them one by one, the newest first: with more than
  eight within it — whoever can change the state the primary watches
  has it seal as many, without its key — it stepped back no further and
  nothing was restored. Found while the quarantine's count was checked;
  shown by a test that fails without the change. The standby now names,
  of what a failover may restore — the first of every run, the newest,
  its own window —, the newest it holds whole that was sealed by the
  cutoff (its copy's last word of the sentinel, less the quarantine):
  the anchor, less than a segment of time older than what one authority
  restores, which every custodian keeps and a machine a re-dealing
  brought in holds; or its own window when it is behind. It steps back
  for the other refusals as before. The kit's `quarantine` mode shows
  it so, and so does a burst of more generations than a word names,
  then a replacement, then a failover, on the release binaries.

- **A custodian names what a failover under a quarantine restores, and
  never more than a word names** (ADR 0042, decision 9;
  `internal/vault/failover`, `cmd/sagvd`). A custodian that held more
  than 64 generations — while the standby is behind or silent nothing is
  destroyed — named the newest 64 in its word, leaving out the one a
  failover under the quarantine restores; and a re-dealing dealt all it
  held, so that the opening of the next re-dealing named more than 64,
  which every reader refuses, and that replacement stood for nobody.
  Found while the
  quarantine's count was checked; shown by a test that fails without
  the change. A custodian now keeps everything from the anchor on — the
  first of the run, sealed one after another within one segment of time
  (the quarantine's 62 − 2 × `retain_generations`-th part, rounded up),
  that the newest generation older than the quarantine is in —, and
  when it holds more than a word names it names the generations of one
  rule, never more than 64 while the sentinel's clock runs on: the
  newest, the standby's window, and under the quarantine the anchor and
  the first of every later run (of every run, while nothing is older
  than the quarantine) — every generation a failover may come to
  restore. Two chains after a failover fit one opening.

- **A sentinel writes nothing over what stands where its next record
  goes, and runs alone in its outbox** (ADR 0043, decision 6;
  `internal/genome/sentinel`). A seal whose record was renamed into
  place and whose directory could not be synced said an error; the
  next attempt wrote another bundle and another key's file of that
  generation over those the record named, and then could not write its
  record: the newest genome no longer checked out, and the sentinel did
  not start again. A file of another hand at the name of the next record
  had every seal fail while the heartbeats went on — an authority saw a
  primary alive that sealed nothing more. And nothing kept a second
  sentinel out of an outbox. Named by an independent reading; shown by
  three tests that fail without the change. A seal now looks at its
  record's name first: its own record of that generation, following the
  one it goes on from with the genome whole, is taken as sealed and
  nothing of it is written again; anything else stops the sentinel, with
  no more heartbeats. A run takes its outbox by a lock (`flock`) for as
  long as it runs.

- **The record of a generation has one name** (`internal/genome/sentinel`,
  `internal/vault/failover`). A file named for a generation's record in
  another spelling of its number — `gen-0000001.seal.json` beside
  `gen-000001.seal.json` — was read as a second record of that
  generation, and the chain ended there for whoever read it: one file
  put into a copy of an outbox cut every later generation off, and a
  custodian's copy of a chain took a record under any such name.
  Named by an independent reading; shown by a test that fails without
  the change. A reader now sets such a file aside as no record of the
  chain, and a copy takes a record under its one name only.

- **The sentinel and the custodians follow no redirect** (ADR 0042,
  decisions 4 and 8; `cmd/acpctl`, `cmd/sagvd`). The client the sentinel
  asks custodians with, and the client a custodian asks the machines of
  its set with, followed redirects: an endpoint's server, or whoever
  answered in its place, could have the primary or a custodian make
  requests to an address of its choosing inside their networks. Named
  by two independent readings; shown by two tests that fail without the
  change. Both clients now take a redirect for the endpoint's answer,
  with its status, and ask nothing of the address it names.

- **On Linux a path tripwire sees a path's capabilities and its
  access-control lists** (ADR 0043, decision 1;
  `internal/genome/sentinel`). What a file may do as another user, and
  who may change it, is said on Linux by extended attributes as well as
  by its mode and its owner: `setcap` on a watched binary and `setfacl`
  on a watched credential changed neither, and fired nothing. Found
  while the mode was put right. A file and a directory are now hashed
  with `security.capability`, `system.posix_acl_access` and
  `system.posix_acl_default`; no attribute is read through a symlink;
  a path whose attributes cannot be read is not armed. Other attributes
  are a probe's to watch.

- **A path tripwire sees the whole mode and the owner** (ADR 0043,
  decision 1; `internal/genome/sentinel`). The digest a path tripwire
  is armed with took a path's nine permission bits, and neither the
  setuid, setgid and sticky bits nor who the path belongs to: a watched
  binary made setuid, or a watched credential given to another user,
  fired nothing. Noted by an independent reading; shown by a test that
  fails without the change. The digest now takes the mode with those
  three bits and the user and group of every entry. An arming record
  comes with this release, so no arming made before has to be made
  again for it.

- **A lineage that could not be judged is asked for again** (ADR 0042,
  decision 9; `internal/genome/sentinel`). The sentinel asked a
  custodian for the lineage of its set once for each word, whatever
  became of the answer. When a chip's maker did not answer while the
  lineage was held to the policy, or the outbox could not be written,
  nothing was judged and nothing asked again: the sentinel went on
  dealing to the set it had left, the machine that was replaced among
  it, until a custodian said another word. Named by an independent
  reading; shown by a test that fails without the change. Such an
  answer is now asked for again a minute later; a lineage refused for
  what it is, is asked for once for a word, as before.

- **The heartbeat names its policy by its digest too** (ADR 0042,
  decision 9; `internal/genome/sentinel`, `internal/vault/failover`).
  The decision has the heartbeat name the operator's policy as the
  record of every generation does, by serial and digest; it named the
  serial alone, and its readers held it by that. The custody section
  now carries `policy_sha256` beside `policy_serial`, a heartbeat
  without it is none, and a custodian's keeper and the sentinel's own
  start hold a heartbeat to their policy by the digest: nothing said
  under another policy of the same serial counts. Noted by an
  independent reading.

- **A start is held to the sentinel's last word** (ADR 0043, decision
  6; `internal/genome/sentinel`). A sentinel that was started again took
  what it found in its outbox for the state. With the compromise report
  removed a closed outbox opened again; with its newest records removed
  it sealed the next state under a number it had used; with its lineage
  removed it went back to the custodians the policy names, the machine
  that was replaced among them; an arming the operator had replaced was
  stood on again when it was put back. Named by an independent reading;
  shown by six tests that fail without the change. A start now holds
  the outbox to the sentinel's own newest heartbeat and newest record,
  under its signature, and does not start where the outbox is behind
  them — nor where it holds generations and no heartbeat of the
  sentinel's own, or another's heartbeat. Nothing is sealed before the
  first heartbeat is in the outbox. Each refusal says what was found
  and what to do. The whole outbox put back as it was earlier is not
  seen from the outbox; its readers see it: they count no heartbeat
  whose number does not rise.

- **A sentinel started again deals to the set of the lineage it took**
  (ADR 0042, decision 9; `internal/genome/sentinel`,
  `internal/vault/redeal/replace`, `internal/vault/failover`). Once a
  custodian was replaced, a sentinel held the lineage in its outbox to
  the policy again at every start, with every machine's TEE verified,
  and did not start when it could not. A chip's maker that did not
  answer at that moment, or a certificate that had run out since the
  lineage was taken, made a restart of the primary its loss: no
  heartbeat, and the custodians failed over on the silence. Named by an
  independent reading; shown by a test that fails without the change.
  The heartbeat now names the lineage the sentinel deals by, by the
  digest of its bytes (`custody.lineage_sha256`, with `in_force`: both
  or neither). A sentinel that is started again reads the lineage its
  own last heartbeat names for the set it shows — each re-dealing under
  the policy, of the set the one before it left, the reserve in its
  order (`replace.Named.Shown`, `failover.Policy.ShownLineage`) — and
  holds no statement of it to its maker a second time. Any other
  lineage found in the outbox is held as one a custodian gives, and a
  sentinel that cannot hold it does not start, as before.

- **A sentinel started again deals to the keys of the words it took**
  (ADR 0042, decision 4; `internal/genome/sentinel`). At a start a
  sentinel held every word of its outbox to its custodian's chip again.
  When the chip's maker did not answer at that moment the word was
  dropped, and the next generation's share went to the custodian's
  escrow key of the policy — which custodians destroy once their shares
  have moved off it: with every maker silent, a generation nobody could
  open. And the first seal after a start could come before the first
  asking, by whatever the outbox happened to hold. Named by an
  independent reading; shown by two tests that fail without the change.
  The heartbeat now names each word the sentinel holds by the digest of
  its bytes beside its number (`custody.holders[].word_sha256`). A
  sentinel that is started again holds the word its own last heartbeat
  names as it was taken — to its custodian's signature and the policy,
  and not to the chip's maker a second time —, and any other word of the
  outbox to all a word is held to. And one that continues a chain seals
  nothing, a state sealed anew for a fault among it, until its first
  asking of the custodians has ended: a word said while it was down is
  taken before a share is dealt.

- **A key a suite accepts is one it wraps to** (ADR 0030; ADR 0042,
  decision 4; `internal/vault/kms`). The hybrid of ML-KEM-768 and X25519
  (`hpke-xwing`) carries an X25519 point in the last 32 bytes of its
  public key. A point of low order there fails every encapsulation, as
  in a bare X25519 key — and `ValidateRecipientPublicKey` refused it for
  the bare key only. Whoever takes a key from another party holds it to
  that check once and wraps to it later: under a policy with keys of
  that suite, a custodian's word that offered such a key was taken, and
  the sentinel sealed nothing from then on, since every generation's
  key is dealt to every custodian. One custodian, with one word, stopped
  the primary sealing. Named as plausible by an independent reading;
  shown by tests that fail without the change, in `kms` and at the
  sentinel. The check now refuses a hybrid key whose X25519 point is of
  low order, and a test holds every suite to the rule that a key it
  accepts is one it wraps to.

- **A custodian cannot keep the primary sealing** (ADR 0042, decision 4;
  `internal/genome/sentinel`). A custodian that could not take its
  share has the sentinel seal the state anew, and a second fault of its
  own sealed nothing until it had held a generation again. But what a
  custodian holds is what its word says, and a word costs it nothing:
  one that said a fault, then that it held the generation sealed anew
  for it, then a fault on that one, had the sentinel seal the whole
  state again at every second asking — six times in thirty-six seconds
  in the test that shows it — until the outbox was full. Named by an
  independent reading. Once the state was sealed anew for a fault of
  its own, a custodian's next fault now waits: a minute from then,
  twice as long after each one that follows, a day at the most
  (`MinResealWait`, `MaxResealWait`); after two days with none it
  starts over. Its first fault is answered at once, as before, and
  another custodian's fault is its own first. The heartbeat names a
  fault while it waits, and the log says once for each wait that it
  does.

- **A word is held to its chip outside the lock of the heartbeat** (ADR
  0042, decision 4; `internal/genome/sentinel`). A sentinel took a
  custodian's word under the lock that its heartbeat and every seal
  take to read what it holds of the custodians, and held the lock while
  the word was held to its chip: for as long as the chip's maker took
  to answer, forty seconds a try for a certificate it had not fetched
  yet. Whoever held one custodian's signing key could name such a chip;
  the heartbeat then stood still, and the other custodians took the
  silence for the loss of the primary. Named by an independent reading;
  shown by a test that fails without the change. The signature and the
  report are now verified under no lock, and the word goes into the
  outbox and into what the sentinel holds once they are; only an asking
  changes what is held, and askings run one after the other.

- **A machine keeps of another no more than a machine makes** (ADR
  0042, decision 8; `internal/vault/redeal/kept`,
  `internal/vault/redeal/replace`). A parcel of a re-dealing was held to
  as many statements of each kind as one machine makes there; what a
  machine kept across parcels was held to nothing. A dealer with its key
  that dealt a generation again and again had every member keep each
  dealing — up to four mebibytes — as what shows it wrong, with a fault
  on its log for each, for as long as it went on; a dealer and an
  accuser together did the same with accusations; and a member read
  every one of them again at each of its acts. Named by two independent
  readings; shown by a test that fails without the change. The store now
  keeps of one machine, of one kind, as many statements as a machine
  makes of that kind in one re-dealing — the numbers a parcel is held
  to, now in one place for both (`kept.Kind.Most`) — and no more
  (`kept.ErrMost`): what comes past that is not kept, not judged and not
  put on the log, and its sender is told which bound it met. A
  statement is kept under its maker's signature, so only that machine
  fills its count. And a member that has a fault on its record of a
  re-dealing reads one of the statements that show it to say that it
  accepts nothing more, not all of them.

- **A share whose key is gone is a fault** (ADR 0042, decision 4;
  `internal/vault/failover`, the `authority-quorum` kit). A custodian
  reads its keys when it starts. One started again without the key it
  had taken a share with — the key's file gone from its keys, and no
  destruction of it on its log — dropped the generation from its word
  and reported nothing: the sentinel sealed nothing anew, and the newest
  generation stood on two custodians of three with nothing on any log to
  say so. Found by reading; shown by a test that fails without the
  change. The custodian's keeper now finds at its pass that the share
  is one it can give no more, records the fault once (`CUSTODY_FAULT`;
  `this custodian can give a share it held no more`, `ERROR`) and says
  it in its word in the place of the holding; the sentinel seals the
  state anew on that word, as it does for a share a custodian could not
  take, and the custodian holds its share of it under a key it has. Of
  a closed chain no fault is recorded, as of any finding there; the log
  says it. And a fault is on a custodian's log once: one its keeper
  recorded at a pass is not recorded again when the custodian finds it
  opening the envelope at a failover. The kit's `follows` run shows
  both on R2: the fault at its start, before its decision, and no
  second record of it at the failover.

- **A seal record names its shares file by digest** (ADR 0042, decision
  1; `internal/genome/sentinel`, `internal/vault/failover`, the
  `authority-quorum` kit). A sentinel's record of a generation named the
  file of its shares by name, and a holder of a copy held the file to
  what both say: the key, the commitments, the custodians and their
  keys. The envelopes were under nothing: whoever carries a custodian's
  copy of the outbox could put another envelope in the place of one, to
  the same key, and the custodian then found that its share does not
  open — a fault on its record against a sentinel that had dealt
  rightly, and in its word, on which the sentinel sealed the state anew.
  Found by two independent readings, shown by a test that fails without
  the change. The record now names the file by its SHA-256, under the
  sentinel's signature and its chip's report. A file that is another is
  not read, and is no dealing of the sentinel's: a custodian's keeper
  finds no fault by it, says once that it could not hold its share to
  the record (`WARN`, with both digests), and takes the share once its
  copy holds the file as the sentinel wrote it; at a failover a
  custodian whose copy holds another file takes the one the record names
  from the standby, says so, and gives its share. What is wrong in the
  file the record does name is the sentinel's, and found as before. A
  standby whose copy holds another file under that name does not hold
  the generation whole and names the one before it, as before for a file
  that did not parse; it now says why (`the shares file here is not what
  its generation's record names`, `WARN`, once for as long as the file
  stays what it is). The kit's `follows` run is built on that: R2
  follows the others because the key of its share is gone from its keys,
  and R3, whose share is spoiled in its copy, mends the copy from the
  standby and gives the key. R2 is started again once the primary is
  lost and decides a little after the two others, so the run orders one
  thing: training on the standby waits for R2's word that it decided by
  itself and was refused, and R2 has an open decision when there is a
  chain for it to follow. No release has written a custody section
  without the digest.

- **The end of a document is its end** (`internal/shared/safejson`,
  `internal/genome/sentinel`, `internal/genome/escrow`,
  `internal/vault/redeal`). The readers of a sentinel's records and of
  the words and answers of its layer, of a shares file, of the contents
  of a parcel and of what a machine keeps of a re-dealing held a
  document to its end by asking the decoder whether there was more — and
  a decoder says there is no more before a `}` or a `]`. A record with
  one of them after it was read as the record alone. Each now takes only
  the end of what it was given for the end (`safejson.Ended`). Found by
  an independent reading. Tests: package tests at each reader; 6 breaks,
  each caught by a test.

- **A lineage with a list longer than one's is not decoded** (ADR 0042,
  decisions 8 and 9; `internal/vault/redeal/replace`,
  `internal/vault/failover`). A lineage — how the set in force came to
  be — is given by one machine to another, and may be of sixteen
  megabytes. Its four readers decoded it as it came and found afterwards
  that it held more re-dealings than a lineage may: one of that length
  made of re-dealings that say nothing had its reader lay out three and
  a half gigabytes first, for whoever sent it, with nothing in it
  signed. A lineage is now decoded in one place (`replace.ParseLineage`),
  and what came with a list of more than 255 — its re-dealings, the
  custodians of a set, the acceptances and the records beside a
  re-dealing — is not decoded. Tests: package tests, a case at each of
  the four readers; 6 breaks, each caught by a test.

- **A statement of a re-dealing is written in one form and named by what
  was signed** (ADR 0042, decision 8; `internal/vault/redeal/statement`,
  `internal/shared/safejson`). A statement was signed over its canonical
  form and written, and read, in another: any bytes that decoded to the
  same were taken. It was named by the digest of its bytes, and the rule
  that a custodian deals its share of a generation once went by that
  name. So whoever carried a dealing could make a second one of it with
  no key of anyone's — a line feed after it, or, under ECDSA P-384, the
  same dealing under the other signature that verifies —, and a member
  given both recorded its honest dealer as wrong; members that had each
  taken another of the two named different dealings in what they
  accepted, and the re-dealing never stood. Found by three independent
  readings, shown by tests that fail without the change. A statement is
  now written in one form, the canonical form its signature is over, and
  what is written otherwise is no statement; it is named by what its
  maker signed, so that the same words under another signature are the
  same statement, wherever it is kept, accepted or accused. And what
  came is held to how long a list of a statement may be — 256 things —
  before it is decoded: a "dealing" of the greatest length made of lists
  of nothing cost whoever was sent it two seconds and two to three
  gigabytes, under nobody's signature, to find that it was none. No
  release writes or reads a statement of a re-dealing yet. Tests:
  package tests; 14 breaks, each caught by a test.

- **A stop reaches a release in progress** (ADR 0042, decision 10;
  `internal/vault/revocation`, `cmd/sagvd`). `sagvd failover` read the
  operator's stop list when it opened its log for a failover, and went
  by that list for as long as the log stayed open: the life of a
  custodian's decision, fifteen minutes as the policy has it by default.
  A stop the operator issued in that time did not stop the custodian's
  next release, though the decision record and the operator's guide say
  it does. And a custodian's keepers and the rounds of its re-dealings
  each read the list for themselves, with no memory of the newest one:
  an earlier list put back was taken by them, and a stop of
  destructions lifted by it. Found by an independent reading, shown by
  a test on the release binaries that fails without the change. The gate of a failover now reads the list
  anew before every release (`revocation.NewLiveGate`); a list that
  cannot be read, or is older than one already gone by, releases
  nothing, and the custodian comes again. A custodian's host has one
  reader of the list for everything it does by it, which remembers the
  newest serial it has given out. Tests: package tests; on the release
  binaries, three custodians whose decisions are open while the standby
  is down each refuse their next release under a stop issued in the
  meantime, on the record under that list's serial, and nothing reaches
  the standby; 13 breaks, each caught by a test, one of them on the
  release binaries.

- **A step back after a replacement is confirmed** (ADR 0042, decisions
  6 and 8; `internal/vault/failover`). A custodian that confirms a
  restore holds the receipt's account of the generations the standby
  stepped back from to what it knows: who refused each. It held the
  refusers to the policy's own custodians, and the standby counts the
  refusals of the set in force — after a replacement, of the machine of
  the reserve in the lost custodian's place. So after any replacement no
  custodian confirmed a restore that had stepped back: under a
  quarantine, or with a share that did not open, the failover was never
  completed. Found by an independent reading, shown by a test that fails
  without the change. The refusers are now held to the set in force for
  the custodian, as its own log has it when it confirms. Tests: package
  tests; 7 breaks, each caught by a test.

- **A closed chain ends at the generation the standby went on from**
  (ADR 0042, decision 11; `internal/vault/failover`). A
  custodian's keeper of the primary's chain, closed by the failover,
  took nothing more of it and held what the sentinel dealt to every key
  for over. But a custodian may release its share of the newest
  generation from a record that reached it by the standby, its keeper
  never having taken it: the primary sealed it and was lost. That
  generation — the one restored — was then held by no keeper, so no
  replacement dealt it anew, and the lost machine's share of it went on
  opening it with another's; and a key that opened it together with an
  older generation was destroyed once a re-dealing had replaced the
  older share, by a copy that did not show the newer one. Found by an
  independent reading, shown by tests that fail without the change. The
  chain's end is now on the custodian's own log: its record of the
  continuation names the generation the standby went on from. Up to it
  the copy's records are the sentinel's, whatever heartbeat the copy
  holds, and a share of them that reaches the custodian late is taken;
  nothing sealed after it is. And what the sentinel dealt to a key is
  over only by a copy that reaches that generation. The same holds of a
  chain before the policy in force that the failover of its own policy
  closed. Tests: package tests; on the release binaries, two custodians
  whose copies were behind at the failover each take the share of the
  generation restored once the continuation is on record; 17 breaks,
  each caught by a test.

- **A custodian started again after its failover is the custodian it
  was** (ADR 0042, decisions 8 and 11; `cmd/sagvd`). `sagvd failover`
  on a custodian whose log has the failover carried out came up with the
  standby's chain alone: no keeper of the primary's chain, closed — so
  what it held of that chain no replacement dealt anew, and nothing
  counted or destroyed its keys —; no part in the re-dealings of its
  set, and no answer to the machines that asked it; a hearing of the
  policy's own set, whatever set was in force; and for a machine of the
  reserve that had come into a place, no place. A restart after a
  failover — a reboot, an upgrade — left the set unable to replace a
  lost custodian with two that stay. Found by an independent reading,
  shown by a test on the release binaries that fails without the change.
  Such a host is now made as it was made before the failover, but for
  the primary's chain, which it keeps closed without a pass of an open
  keeper; then the keeper of the standby's chain, the re-dealings, the
  listener and the hearing of the set in force. Tests: on the release
  binaries, a custodian stopped and started after the failover deals in
  the replacement that follows, puts the generations of both chains in
  force and destroys the keys of its old shares of all of them.

- **The failover's keeper takes what its policy came to inherit** (ADR
  0042, decision 8, under the operator's next policy;
  `internal/vault/failover`). A replacement the policy before had not
  finished is this policy's own once it stands for the machine under
  this policy. The keeper that tends a custodian's shares asks at each
  pass whether it does; the keeper a failover holds the custodian's
  generations by takes no pass, and never asked. When the replacement
  came to stand after the custodian was started, a failover found no
  share it had made, and the custodian refused its generations under its
  signature — with no restart since, every custodian of the set. Found
  by an independent reading, shown by a test that fails without the
  change. That keeper now asks what the policy inherits each time it
  reads the log on. Tests: package tests; 2 breaks, each caught by a
  test.

- **A key that opens shares of two chains goes only when every one of
  them may, and nothing is destroyed on a log read short** (ADR 0042,
  decisions 9 and 11; `internal/vault/failover`, `cmd/sagvd`). A
  custodian's escrow key of the policy takes a share from every sentinel
  that holds no word of the custodian yet: the primary's first
  generation, and after a failover the standby's, for a custodian that
  had not answered its sentinel. Each keeper judged a key by its own
  chain alone. The keeper of the closed chain destroyed that key on the
  policy's count, or once a re-dealing had replaced the primary's share
  under it, and the custodian's share of the first generation of the
  chain the standby continues went with it: that generation then rested
  on the custodians whose word the standby's sentinel had held, as few
  as the threshold. Found by an independent reading, shown by four tests
  that fail without the change. A keeper now goes by what the
  custodian's own log has it take with each key, of whichever chain. A
  key that took a share of the chain the standby continues goes on no
  count of the closed chain. A key of more than one chain goes as
  replaced only when every share under it is in force by a re-dealing,
  by the keeper of the chain the custodian tends; the record
  (`KEY_SHARE_DESTROYED`) names every generation the key opened, each by
  its key — two of one number, of two chains, in the order the
  statements of a re-dealing name them. And a destruction is recorded
  only on a log read to its end: the log is every keeper's of the
  custodian, so the keeper that is to destroy looks, with the log open,
  whether another has put something there since it last read it — when
  one has, it reads the log on, destroys nothing, and decides again at
  its next pass; the custodian tells its keepers when one of them put
  something on the log. Tests: package tests; on the release binaries,
  every machine of every custody test is held, when the test ends, to
  the rule that the record of a key's destruction names every share its
  log has it take with that key, and that rule to a log that breaks it;
  27 breaks, each caught by a test.

- **Two generations of one number are both dealt anew** (ADR 0042,
  decisions 8 and 11; `internal/vault/redeal/statement`,
  `internal/vault/redeal/replace`, `internal/vault/failover`). When the
  standby restored a generation older than the newest the custodians
  hold — it was behind, or the policy's quarantine set the newest aside
  —, the set holds two genome keys of one generation number: the
  primary's, of the chain now closed, and the standby's, of the chain it
  continues. A dealing, an opening and an acceptance each held their
  generations to rising numbers, each number once: a dealer with two
  such keys made no dealing, a machine that held both by re-dealings made
  no opening, and the replacement of a custodian lost after such a
  failover never began — the lost machine's share went on opening every
  generation with another. Found by four independent readings, shown by
  a test. The statements of a re-dealing now name generations in one
  order — by the number, the older first, and two of one number by the
  key's ID (`statement.Order`) —, each key once; a dealer deals in that
  order, a machine's opening names both keys, and what waits is said in
  it. Tests: package tests; on the release binaries, a failover that
  stepped back under a quarantine and the replacement after it, which
  puts the primary's two generations and the standby's first — of one
  number with the primary's second — in force for all three machines
  (without the change it never does); 14 breaks, each caught by a test.

- **The count of a chain is of that chain's generations** (ADR 0042,
  decisions 9 and 11; `internal/vault/failover`,
  `internal/vault/redeal/replace`, `internal/vault/redeal/statement`,
  `internal/genome/sentinel`, `cmd/sagvd`). After a failover a custodian
  tends two chains: the primary's, closed, and the one the standby
  continues from the generation after the one restored — a number the
  primary's chain may have reached. One re-dealing deals the generations
  of both, and the keeper of the closed chain counted every share a
  re-dealing made by the number in its key's ID: on the standby's word
  that it holds a later generation of the primary's whole it destroyed
  the share of a generation of the standby's chain with a lower number,
  at every custodian — the shares of the chain in use. Found by an
  independent reading of the keeper, shown by a test. Which chain a
  generation is of is now on each machine's own log, by the ID of the
  sentinel that sealed it: the record of a share taken names the
  sentinel already; a dealer names the chain of each generation in its
  dealing (`generations[].sentinel`, under its signature); and a
  machine's records of a re-dealing name it for each generation
  (`generations[].sentinel` of `KEY_SHARES_REDEALT` and
  `CUSTODY_SET_CHANGED`) — by its own log, or, of a generation it comes
  to hold by the re-dealing, the chain every dealing its share is joined
  from names. A keeper counts a share when its custodian's log has the
  generation of its chain or of a chain before its policy; one of the
  chain the standby continues is kept until the operator's next policy
  names a standby, and one the log gives no chain, or two, stays. A
  sentinel's record that names the key of another generation than its
  own is refused. Tests: package tests; on the release binaries, after
  the failover each machine's records of the replacement name the
  primary's chain and the standby's; 39 breaks, each caught by a test.

- **A custodian's copy of the chains gives nothing by a link out of it**
  (ADR 0042, decision 11; `internal/vault/failover`,
  `internal/bootstrap/restorer`, `internal/bootstrap/crosscloud`,
  `cmd/sagvd`). `GET /v1/custody/chain?sentinel=SENTINEL&name=FILE` read
  a file of the copy by its path, so a file there that was a link out of
  the copy's directory was followed, and what it pointed at was given.
  The two names
  are held to their forms as before, and the file is now opened under the
  copy's directory and under the chain's inside it (`os.Root`): no link
  leads out. Three log lines carried what another machine or a request
  gave as it came — a standby's refusal as a custodian logs it, why a
  machine of the reserve has not come in, a name asked of a standby's
  outbox —, and now keep it on one line. The read deadline of a handshake
  is set from the system's clock through the one place the code reads
  that clock. Found by the code scanning a pull request runs (CodeQL, and
  the project's Semgrep rules), run here against `main` before the branch
  is sent; the Semgrep rule that keeps raw writes out of `internal/` now
  names the package of a custodian's keys, as the doctrine test already
  did. Tests: package tests; 3 breaks, each caught by a test.

- **A machine's opening is what all its keepers hold, in one order**
  (ADR 0042, decision 8; `internal/vault/failover`, `cmd/sagvd`). A
  machine after a failover, and under a policy after the one a chain was
  dealt under, has more than one keeper, and its opening of a re-dealing
  was one keeper's list after another's: at the third of ten losses in a
  row on the release binaries the machine in place 1 named generations
  2, 3 and 2 again, made no opening, and the replacement never stood.
  Each keeper now orders what its machine holds of a generation by where
  each re-dealing stands for the machine — the serial of the policy it
  was made under, then the place of its record on the machine's log —,
  one order for every keeper; the machine names what they hold together,
  the sentinel's sharing first. The keeper of a chain before the policy
  in force no longer names a sharing a later policy's re-dealing replaced
  as joined since, and the keeper of the policy in force names what a
  re-dealing it inherits made and has not put in force. Tests: package
  tests; 17 breaks, each caught by a test.

- **Under the next policy, what a replacement made of a generation of
  the policy before is released** (ADR 0042, decision 8;
  `internal/vault/failover`). A generation the sentinel sealed under the
  policy before, to that policy's own set, went in the place replaced to
  the machine that was lost; under the next policy, which names the set
  the replacement left, no custodian released it, though the replacement
  had dealt it anew: at the second of ten losses in a row on the release
  binaries the key was not given. The record is still held to the set of
  the policy in force — of a policy that names another machine by itself
  nothing of the old is released —, place by place: where the record
  names another machine than that set has there, what was dealt there is
  none of the set's, and in every other place a dealing that does not
  hold is refused, as any record's is. A custodian that holds a share of
  the generation that a re-dealing its policy counts made it releases
  that, and nothing of the sentinel's dealing. Tests: package tests; 8
  breaks, and 6 more of the place-by-place check, each caught by a test.

- **A re-dealing holds a generation to the set the sentinel's record
  names, machine by machine** (ADR 0042, decision 8;
  `internal/genome/sentinel`, `internal/vault/redeal/replace`,
  `internal/vault/failover`). A re-dealing deals nothing anew of a
  generation the sentinel dealt to the set it deals to, and knew that set
  by the ID of the re-dealing the record names: under the operator's next
  policy the sentinel deals to the set a re-dealing of the policy before
  left as the policy's own, naming none, and the members of that
  re-dealing dealt such a generation anew and waited on a dealer lost
  since. Each custodian of a record now names the machine the set has in
  its place, by its signing key ID (`custody.custodians[].custodian`,
  under the sentinel's signature; a record without it is refused), and a
  re-dealing holds a generation to those machines and to how the record
  names their set: by that re-dealing, under its policy, or as the own
  set of a policy after it. A record of those machines made before the
  re-dealing is dealt anew: a re-dealing may have put another sharing in
  force for them since. Tests: package tests; 10 breaks, and 11 more of
  the re-dealing and the policy, each caught by a test.

- **A record of the policy before is held to that policy's set, and
  costs no generation** (ADR 0042, decisions 4, 8 and 9;
  `internal/genome/sentinel`, `internal/vault/failover`). The sentinel's
  record named the set its shares were dealt to and not the policy it
  dealt them under, and a custodian under the operator's next policy held
  a record of the policy before to the set of its own: a machine a
  replacement of the policy before had brought into a place found the
  share of that place, dealt to the machine it replaced, at fault, said
  so, and the sentinel sealed the same state anew — a generation that
  took the place of an older one in what the policy keeps, so that the
  older one, the last distinct state before, went by the count. Each
  record now names the operator's policy it was dealt under, by serial
  and digest (`custody.policy_serial`, `custody.policy_sha256`, under the
  sentinel's signature; a record without them is refused); a custodian
  holds a record of a policy before its own by its own place alone — its
  share, at a key of its own, opened and checked —, the share of a
  machine it replaced as nothing of its own and no fault when a
  re-dealing brought it into the place, and a fault, as before, when the
  operator's policy alone named it there; a record of a later policy it
  holds to no set yet. Tests: package tests, with the order the gate ran
  into; 8 breaks, each caught by a test.

- **The operator's next policy finishes a replacement it finds under
  way, and nothing of it gives a generation again** (ADR 0042, decisions
  8, 9 and 11; `internal/vault/redeal/replace`, `internal/vault/failover`,
  `cmd/sagvd`). The operator signed the next policy right after a
  replacement stood, before the two custodians that stayed put its new
  shares in force; under it no machine went on with the replacement, and
  the share of the machine that was lost gave the chain's generations
  again with either custodian's. Three things stood in the way, each
  closed. A machine went on only with re-dealings of its own policy: it
  now goes on with one of the policy before that left the next policy's
  own set, when it took part in it. No keeper under the next policy knew
  the chain before, whose generations the replacement deals anew: each
  custodian now keeps its own copy of every chain it tends
  (`crosscloud.custody.keys_dir/chains` — records and shares held again
  where they are read as they are copied, the heartbeat forward only,
  the policies it tended them under) and tends a chain before closed
  from it. And the policy's count, back under the next policy, took the
  replacement's share of a generation that policy no longer keeps before
  its certificate came, so that certificate — of that generation and of
  the others dealt with it — came in force never: a generation now comes
  in force on its own certificate, as the ADR and the models have it,
  and the count takes the key of the old share of such a generation with
  its new ones, knowing from the copy of the chain before what the key
  opens. A replacement under the next policy deals the chain before anew
  with that policy's own, and the keys of its old shares go: the machine
  that comes in — in no set the chain before was dealt to — takes that
  chain from its dealers' copies, each file held to the operator's key or
  the sentinel's, and holds what it is dealt of it to those records; the
  keeper of the chain before takes what a re-dealing under a later policy
  put in force for its machine. The count of a chain before is the next
  policy's, on its standby's word, by the keeper of that policy's chain —
  after its failover, by the keeper of that chain closed —: the keeper of
  the chain before counts nothing and is given no standby, and the
  standby of the policy before is asked nothing of it. Tests: package
  tests; on the release binaries the next policy signed before the
  replacement's shares were in force for the two that stayed, and after;
  and the primary lost alone, the next policy signed, a custodian lost
  under it and replaced by a machine of its reserve, and the key then
  given to the next standby, EXACT; 67 breaks, each caught by a test.

- **After a failover the lost custodian's share opens nothing, of either
  chain** (ADR 0042, decisions 8, 9 and 11; `internal/vault/failover`,
  `cmd/sagvd`). A replacement opened after a failover dealt the
  standby's generations alone, and nothing destroyed the keys of the
  old shares: the keeper of the standby's chain destroyed no key at all,
  and the keeper of the primary's chain was let go, with the generations
  of that chain the custodian keeps by the policy's count. So the share
  of the machine that was lost could still be put together with an old
  share of a custodian that stayed. The keeper of the standby's chain
  now destroys the key of a share a re-dealing replaced, as every
  keeper does — on no standby's word, under the operator's stop —, and
  finds where what its sentinel dealt to a key began by the custodian's
  own record of the chain it continues; it still destroys nothing on
  the policy's count. The keeper of the primary's chain is kept, closed
  (`KeeperConfig.Closed`): it takes nothing and says nothing, destroys
  by the rules it had, and its generations are dealt anew with the
  standby's. Tests: package tests of both keepers; on the release
  binaries, the plan's acceptance with the set made whole after it,
  every old key of the two that stayed destroyed; 24 breaks, each caught
  by a test.

- **The console takes no stop list over one it cannot read** (ADR 0010;
  `cmd/sagvd`, `cmd/vgconsole`). When the list in force could not be read
  — a file spoiled, or gone —, the console's server took it for no list:
  its state named serial 0, it took a new list of any serial, and the
  holder's computer signed serial 1. A list so taken is older than one its
  readers went by, and they refuse it as a rollback: the stop the person
  saw set was not in force anywhere, and the list left out what the one
  before revoked and removed. The server now keeps the highest serial of
  a list it put in force — read back from its audit log when it starts,
  and from each list since —, names it in its state when the list cannot
  be read, and takes no list over one it cannot read, nor over one gone
  that its record names (`list_unreadable`); a next list is held to that
  serial as well, so that an older list put back in place does not make
  an older next one newer. The holder's computer says the list cannot be
  read, that nothing is released while it cannot, and how to go on, and
  signs nothing. Tests: the server's stop, spoiled, gone, started again
  and put back; the next list; 8 breaks, each caught by a test.

- **The auditor's verifier gives no tip for a log of no event, as
  `acpctl audit verify` gives none** (ADR 0034, part three: the tool is
  held equal to acpctl). `tools/auditor/verify_audit.py` wrote as the tip
  what the first event would link to — zeros, or a segment's
  `prev_tip_hex` — when no event was there to verify; acpctl's tip is the
  hash of the last event, and a log of no event has none. A log of no
  event is what a machine given nothing to do keeps: the reserve of a
  custodian set in a run where no re-dealing stands for it. The
  differential test held every genuine log on record to have an event,
  and the two verifiers were never asked of one: it now holds a log of
  no event under each suite, and any genuine one on record, to both —
  whole, of no event, with no tip. On the tool before, the logs of no
  event under Ed25519 and ECDSA P-384 differed in their tips.

- **The console says a server that is gone does not answer, whatever the
  socket said.** The page chose its words by the text of the network
  error: "refused" read as "the server does not answer", but a connection
  that was open when the daemon died ends in a reset or an end of file,
  and those read as "the server's answer failed the check on your
  computer". Which of the two a person saw depended on the instant. A
  request that got no answer is now marked where it is made
  (`cmd/vgconsole`, `call`), and the page says so.
- **A sentinel started with `--parent` on the state as it was restored no
  longer seals that state a second time.** It compared a new state with
  the last generation of its own outbox only, and a new outbox has none:
  the parent's own content went out again as the next generation. It is
  now held to the parent's payload as well, and the first generation of
  the new outbox is the first state that differs from it.
- **A restore that fails leaves nothing behind.** A bundle that did not
  open left nothing under `restore_dir`, but a restore that failed after
  its files were written did: with a required gate whose backend could
  not be run, or a receipt the TEE could not sign, the decrypted genome
  stayed on the destination's disk without a receipt. So did the part of
  a tree a restore had put in place before it stopped, and the tree of a
  restore the daemon did not live to end. Once a restore has ended, a
  tree now stands under `restore_dir` only beside its signed receipt: a
  restore that fails leaves nothing of its key there — after a key is
  released again, not the receipt of its earlier restore either — and at
  its start `acp-bootstrap` removes a tree that has no receipt beside it,
  one left by an earlier release included. A restore that is signed for
  stays, whatever its gate said. The key is kept as before, so a later
  release can try again.
- **A restore that failed on the destination is reported as a failed
  restore, not as an invalid signature.** Asked for a receipt it does not
  have, `acp-bootstrap` answered with a bare message, and the source
  classified the answer by its HTTP status alone: a restore whose required
  gate could not be run came back to `sagvd failover` and `sagvd
  crosscloud-confirm` as `integrity[signature_invalid]`, with the true
  reason only in the text after it. The receipt endpoint now answers with
  the classified envelope of the destination's other endpoints:
  `integrity/restore_failed` for a restore that failed (final: the source
  stops asking), `operational/restore_in_progress` for one that has not
  finished, `operational/key_not_released` for a key no release brought
  there; the restore's record still goes beside it. A source of this
  release that asks a destination of an earlier one classifies its answer
  by status, as before.

## [0.14.0] — 2026-10-29

The release that runs on a fourth cloud and is proven twice a day without
a person. An EC2 instance on AMD SEV-SNP signs its reports with the key
AMD issues to the provider — a VLEK — names no chip, and hands the
certificate out beside the report; the `aws-sev-snp` family takes that
as its evidence, holds the VLEK to the report and to AMD's root, pins the
provider's CSP_ID where no chip can be pinned, and seals with the
firmware's derived key, which on EC2 is the fleet's, as the record says
(ADR 0038, C58). The proof clock runs the Google Cloud button from the
latest release on a real Confidential VM at 06:00 and 18:00 UTC and
publishes each record, the counter and a badge. The Azure button
(`deploy/azure/`, C57 on 0.13.0) is in a release's tree for the first
time. Every SEV-SNP admission record now says what signed the report and
which boot it was (`signing_key`, `report_id_hex`; additive, v8
unchanged). The daemons' wire, the bundle format (v4), the audit schema
(v8) and the policy schema are unchanged; a running deployment on any
cloud is not asked to do anything (`08_upgrading.md`).

### Added

- **EC2 on AMD SEV-SNP: the `aws-sev-snp` family** (ADR 0038). An EC2
  instance with `AmdSevSnp` enabled signs its reports with a VLEK — the
  key AMD issues to the cloud provider for a product line and a TCB — not
  with the chip's VCEK, names no chip (CHIP_ID is zero), and shows the VLEK
  in the certificate table beside the report, which no key server serves.
  The family's evidence is an envelope of the report and that VLEK
  (`application/vnd.vault-genome.aws-sev-snp-evidence`); its verifier holds
  the VLEK to the report (subject, issuer per product, the AMD extensions:
  product name, the four SPLs equal to REPORTED_TCB, no hardware id, a
  CSP_ID, the validity), chains it VLEK ← ASVK ← ARK to the pinned root,
  checks the signature, then holds the report to everything `gcp-sev-snp`
  holds one to. The policy pins the provider (`tee.peer.csp_ids`, the
  VLEK's CSP_ID — `CN=cc-us-east-2.amazonaws.com` on the first capture) and
  refuses `chip_ids`; every SEV-SNP record now carries `signing_key` and
  `report_id_hex`, and this family's the VLEK's facts. `tee.provider: auto`
  tells EC2 from Compute Engine by the machine's DMI vendor. `acpctl tee
  fetch-amd-chain --signer vlek` fetches the ASVK+ARK chain; `acpctl
  provision --provider auto` sets a host up and pins each side's CSP_ID
  from its identity (`aws_sev_snp.csp_id`). The sealer is the firmware's
  derived key, which on EC2 is the fleet's: a sealed file opens on any EC2
  SEV-SNP guest of the same launch measurement and guest policy (the
  record and the runbook say so; `tee.sealer tpm2`/`both` are refused —
  no vTPM on EC2 in this build). The launch measurement is AWS's published
  UEFI (release 20260814) measured for the vCPU count with sev-snp-measure,
  computable from the binary. The first capture — three m6a instances in
  two zones, their reports, certificate tables, the VLEK, AMD's VLEK and
  VCEK chains, the derived keys across a reboot and two stop/starts — is
  [`runs/aws-sev-snp/capture/20261029T155800Z`](https://github.com/vault-genome/evidence/tree/main/runs/aws-sev-snp/capture/20261029T155800Z); the
  verifier's real cryptography runs on it offline (`aws_sev_snp_test.go`),
  go-sev-guest verifies the same report under the same chain through the
  oracle and refuses it under the VCEK chain, and the corpus of ADR 0034
  takes VLEK-signed reports (a `signer` column; nine rows). The kit
  `scripts/hardware-test/aws-sev-snp/` runs the daemons on a fresh
  instance and holds the measurement against the published UEFI — one run
  on the record, an `m6a.xlarge` in us-east-2 (claim C58). Runbook:
  `docs/operator/runbooks/real-tee-aws-sev-snp.md`.
- **One button on AWS** (`deploy/aws/`). `template.json`, behind the
  Launch Stack button and `deploy.sh`, deploys one EC2 instance with AMD
  SEV-SNP enabled (shared tenancy, `m6a.xlarge` by default; Canonical's
  current Ubuntu 24.04 AMI from AWS's public SSM parameter; a key pair
  from the deployer's public key, port 22 to the deployer's address, a
  32 GB encrypted disk) whose user-data script `guest.sh` verifies the
  release itself — the signed checksums list under the release
  workflow's identity for the tag, with cosign at a pinned hash, and the
  same list `deploy.sh` verified when it ran — reads the chip's first
  report through configfs-tsm (a VLEK's signature, no CHIP_ID; a
  VCEK-signed host, a Dedicated Host, is refused by name), installs the
  runtime, provisions with `acpctl provision --provider auto` (the
  family `aws-sev-snp`, the product's VLEK chain from AMD KDS, the launch
  measurement and the provider's CSP_ID pinned on both sides, every key
  file sealed with the firmware's derived key — the fleet's on EC2, so
  no reboot before sealing), makes and seals a first genome, starts both
  daemons as services, gates a genome and verifies the audit log.
  `deploy.sh` verifies the release on the deployer's machine too
  (`deploy/lib/verify-release.sh`), waits on the serial console and over
  ssh, fetches the record and prints the summary; `destroy.sh` deletes
  the stack; `make-template.sh` keeps the template equal to `guest.sh`;
  `publish-template.sh` puts the committed template where the console's
  quick-create link can read it (Amazon S3) and checks it byte for byte;
  `deployer-policy.json` names what the deployer's identity needs. The
  kit `scripts/hardware-test/aws-deploy` runs it into a stack of its own,
  stops and starts the instance — a move to another host — shows the
  services back and the sealed key files opened again under the fleet's
  key, submits a second job over ssh, verifies the chain across the
  move, holds the measurement against AWS's published UEFI measured for
  the vCPU count, checks that the record names no account, and deletes
  the stack. Rehearsed on `v0.14.0-rc1` (2026-10-29,
  [`runs/aws-deploy/20261029T201000Z`](https://github.com/vault-genome/evidence/tree/main/runs/aws-deploy/20261029T201000Z)): `PROVEN`
  290 s after the command, 160.1 s on the guest; stopped in 32 s, back on
  another host with the key files opened and the session on the new boot
  87 s after the stop; a second job EXACT 6/6; one chain of 32 events; a
  new REPORT_ID, the same VLEK, the same measurement, equal to AWS's UEFI
  20260814 measured for 4 vCPUs.
- **The proof clock** ([`vault-genome/proof-clock`](https://github.com/vault-genome/proof-clock)):
  GitHub Actions runs `deploy/gcp/deploy.sh` against the latest release
  twice a day on a real Confidential VM — AMD SEV-SNP at 06:00 UTC, Intel
  TDX at 18:00 UTC — under Workload Identity Federation (no key anywhere),
  decides the status from the guest's own record (proven only when the
  gate came back EXACT and the audit log replayed ok; deploy.sh asserts
  neither), removes the VM and commits the record, the counter
  (`latest.json`) and a badge as a commit GitHub signs for the run. A
  stranger checks a record with `tools/check-record.py`: offline (the
  guest's bytes, the verdict's Ed25519 signature, one launch measurement
  in five places), against AMD's key server, against GitHub Releases. The
  README carries the badge and the row. First records, 29.10.2026: v0.13.0
  proven on AMD Milan in 262 s and on Intel TDX in 264 s from the button
  to the record.
- **One button on Azure** (`deploy/azure/`). `azuredeploy.json`, behind
  the Deploy to Azure button and `deploy.sh`, deploys one Azure
  Confidential VM (AMD SEV-SNP, `Standard_DC4as_v5`, secure boot, vTPM,
  the OS disk encrypted with the VM guest state) whose cloud-init script
  `guest.sh` verifies the release itself — the signed checksums list
  under the release workflow's identity for the tag, with cosign at a
  pinned hash, and the same list `deploy.sh` verified when it ran —
  reads the chip's product from the SEV-SNP report in the vTPM's HCL
  report, installs the runtime and `tpm2-tools`, reboots once so the key
  files are sealed on a settled boot, and on that boot provisions with
  `acpctl provision --provider auto` (both launch measurements and both
  boots pinned, the AMD chain from KDS, every key file sealed to the
  vTPM), makes and seals a first genome, starts both daemons as
  services, gates a genome and verifies the audit log. `deploy.sh`
  verifies the release on the deployer's machine too
  (`deploy/lib/verify-release.sh`, now shared with the Google Cloud
  button), fetches the record over ssh (the serial console carries a
  copy, and a `PROVEN` block for the portal's boot diagnostics) and
  prints the summary; `destroy.sh` removes the VM and its resources;
  `make-template.sh` keeps the template equal to `guest.sh`. The kit
  `scripts/hardware-test/azure-deploy` runs it into a resource group of
  its own, restarts the VM, submits a second job over ssh, verifies the
  chain across the restart and deletes the group.
  Claim C57 on `v0.13.0`: 293 s from the command to `PROVEN` (the host
  Azure chose first ran chip firmware under AMD's floor and was refused
  by name; the kit deployed again on another), both sides quoting and
  sealing under `sha256:0-9,11-14`, after `az vm restart` the services
  back on their own, the key files opened again, a second job EXACT, one
  chain of 32 events — only PCR 10 moved across the restart.

### Fixed

- **The `gcp-deploy` kit logs a failed `deploy.sh`.** Its pipeline
  `deploy.sh … | tee deploy.out` ran as a statement under `set -e` with
  `pipefail`, so a failing `deploy.sh` ended the kit at that line and the
  `PIPESTATUS` test after it never ran — the cleanup still removed the VM,
  but the log carried no reason. The pipeline is a condition now, as in
  the `azure-deploy` kit since 0.13.0.

### Changed

- Actions: `codeql-action` 4.39.1, `setup-python` 7.1.0,
  `docker/login-action` 4.7.0 (the five pins Dependabot proposed in #194,
  committed by hand so that each commit carries its sign-off). Two of them
  are in `release.yml`, so the next release rehearses on an `-rc1` tag
  first (release procedure §4.1).

## [0.13.0] — 2026-10-28

The release a person deploys with one button, and the one whose Azure
deployment survives a restart. `deploy/gcp/deploy.sh` — or the Cloud
Shell button in the release notes — verifies this release where it runs,
stands up a Confidential VM (AMD SEV-SNP, or Intel TDX with `--platform
tdx`), provisions it with `acpctl provision`, runs a gate job over the
Return Path, verifies the audit log, and leaves the VM running with its
record (C55, C56). On Azure the boot pin and the sealed key files were
taken over PCR 10, IMA's runtime log, which the Ubuntu 24.04 image moves
within a boot, so neither held across a restart; the Azure families now
quote and seal under the operator's selection, and `acpctl provision`
writes `sha256:0-9,11-14` (ADR 0037, amended). The daemons' wire, the
bundle format (v4), the audit schema (v8) and the policy schema are
unchanged; an Azure host provisioned by an earlier release keeps its pins
and its seals, and is re-provisioned to gain the fix (`08_upgrading.md`).

### Added

- **One button on Google Cloud** (`deploy/gcp/`). `deploy.sh` verifies
  the signed release where it runs — the checksums list against the
  release workflow's identity for the tag, the five files against the
  list, their SLSA provenance against the source tag, the tag's signature
  against the keys pinned on `main` — creates an `n2d-standard-4`
  Confidential VM (AMD Milan, SEV-SNP) with the verified list in its
  metadata, and the guest (`guest.sh`) fetches the release and runs only
  what is on the list: the worker runtime from the hash-pinned locks,
  `acpctl provision`, a first genome made and sealed, `sagvd.service` and
  `acp-compute.service`, a gate job over the Return Path, the audit log
  verified under the operator's key. The record comes back over the
  serial console into `records/<stamp>/` and the summary begins with
  `PROVEN`; the VM stays, with `vg` on it. `tutorial.md` runs it from
  the Cloud Shell button; `destroy.sh` removes the VM; `--attach`
  collects the record of a VM whose session dropped. The kit
  `scripts/hardware-test/gcp-deploy` runs it on the record and then
  resets the VM, submits a second job over ssh and verifies the chain
  across the reboot (claim C55: 251 s from the command to `PROVEN`; after
  the reset the services back on their own, a second job EXACT, one
  chain of 32 events). `--platform tdx` deploys the same on a
  `c3-standard-4` Intel TDX Trust Domain: the measurement is MRTD and
  RTMR0–3, the key files are sealed to the guest's vTPM under this
  boot's PCRs, and the guest reboots once before it provisions so they
  are sealed on a settled boot (the image's first boot moves a PCR)
  — claim C56: 287 s to `PROVEN`, the vTPM opening the files again
  after a hard reset, a second job EXACT, one chain of 32 events.
### Fixed

- **The Azure families' boot pin and seal survive a restart.** Their
  quote and seal selection was `sha256:0-14`, and PCR 10 is IMA's runtime
  log, which the Ubuntu 24.04 Confidential VM image extends as files are
  first read: the digest `identity` printed named one moment of one boot,
  and after `az vm restart` neither the pinned boot nor the sealed key
  files held — both daemons died in a restart loop. `tee.vtpm_quote_pcrs`
  now applies to `azure-sev-snp` and `azure-cgpu` in `sagvd`,
  `acp-compute` and `acp-bootstrap` (its form checked under `auto` too;
  `ak_intermediates_path` stays `gcp-sev-snp-vtpm`'s), the default is
  unchanged, and `acpctl provision` writes `tee.vtpm_quote_pcrs` and
  `tee.vtpm_seal_pcrs` as `sha256:0-9,11-14` for the Azure families
  before the identities are taken, prints the selection, records what
  each vTPM quoted (`vtpm_pcrs` in `provision.json`) and refuses a daemon
  whose identity says it quoted another selection than its configuration
  names; `pin-worker` holds the worker's identity to the same. ADR 0037
  and ADR 0022 amended; the Azure runbooks name the selection and the
  PCR-phase rule (seal and start after `systemd-pcrphase.service`).

## [0.12.0] — 2026-10-28

The release a person installs. `acpctl` and `acp-keygen` come for macOS
(Apple silicon and Intel), Windows (x64 and Arm) and Linux arm64 beside
the Linux x86-64 binaries; `pip install vaultgenome` brings the auditor's
own verifier of the audit log and, with `[genome]`, the model side of a
genome; `brew install vault-genome/tap/vaultgenome` installs the tools from
the release's signed hashes; and one signed list, `checksums-<tag>.txt`,
names every artifact's SHA-256. All of it from the same reproducible
build — twenty-two binaries, the worker package, the wheel and the sdist
byte-identical across two builds, each signed, with its SBOM and in the
provenance — rehearsed as `v0.12.0-rc1` and verified by the release-deploy
kit on SEV-SNP: 197 assets, every rebuilt artifact equal to the released
file, the Return Path from release assets alone. The daemons are
unchanged, as are the bundle format (v4), the audit schema (v8) and the
policy schema.

### Added

- **`brew install vault-genome/tap/vaultgenome`** — the tap
  [vault-genome/homebrew-tap](https://github.com/vault-genome/homebrew-tap):
  a formula a script writes from the release's signed `checksums-<tag>.txt`
  after verifying the list under the release workflow's identity, for
  macOS and Linux on both architectures; `brew test` runs the installed
  `acpctl version`.
- **`acpctl` and `acp-keygen` for macOS, Windows and Linux arm64.** The
  release carries the two tools a person runs on their own machine for
  `linux-arm64`, `darwin-amd64`, `darwin-arm64`, `windows-amd64` and
  `windows-arm64` (`<tool>-<os>-<arch>`, `.exe` on Windows; `make
  build-cross`), built by the same reproducible flags as the rest, each
  with its signature, certificate, Sigstore bundle and SBOM, in the SLSA
  provenance and in `verify-reproducible`; the release job refuses a
  build whose settings do not name the platform in its file name. The
  daemons stay Linux x86-64: they attest with hardware the other
  platforms do not have.
- **`checksums-<tag>.txt`**: every artifact's SHA-256 in `sha256sum`'s
  format, signed like the others and in the provenance, so `sha256sum -c`
  checks a whole download at once and a package manager's formula pins
  what the list says. The release's notes say which file is for which
  machine.
- **`pip install vaultgenome`.** The Python distribution of
  `pyproject.toml`: `vaultgenome-audit`, the auditor's own verifier of the
  audit log (`tools/auditor`; no dependencies), and, with the extra
  `[genome]`, `vg-genome` — the model side of a genome on the worker's
  pinned runtime. Built twice from hash-pinned tools and compared
  (`scripts/build_python_dist.sh`; the sdist repacked like the worker
  package, so that its bytes reproduce), the wheel and the sdist are
  release assets with signatures, SBOMs and provenance like the binaries
  and in the checksums list, and the `pypi` job publishes them to PyPI
  under the release workflow's own identity (trusted publishing, no
  stored token) with PyPI's attestations; a rehearsal tag builds and signs
  them and does not publish. `genome-worker` CI builds the distribution,
  installs it from the wheel and from the sdist in clean environments and
  holds the installed command to the script in the tree on a recorded
  log.
- The release-deploy kit verifies, rebuilds and compares the new tools and
  the Python distribution, and checks the signed list against the
  downloaded files before any single check.

## [0.11.0] — 2026-10-24

The release that holds the boot where the chip's measurement does not
reach it (ADR 0037). On a Compute Engine SEV-SNP guest the launch
measurement is Google's UEFI and says nothing of the kernel: the new
family `gcp-sev-snp-vtpm` carries the vTPM's quote of the boot beside the
chip's report, which names the quote's attestation key, holds that key to
Google's EK/AK root, which the binary pins, and seals key files to the
chip and the boot together (`tee.sealer: both`). On four boots of one
instance the chip's seal alone opened under another kernel and the
measurement did not change; the shipping verifier, one boot pinned,
accepted it and the same boot after a reboot and refused the other
kernel, and the file sealed to both opened after the reboot and not under
the other kernel (C53). Under Azure's paravisor the launch measurement is
the paravisor's and the firmware's: both Azure families now require the
boot, `acpctl provision` pins it from each host's identity, and on a real
Confidential VM a worker on a boot the policy does not name was refused at
the handshake while the pinned one was admitted (C54); two VMs of one
image measured different boots, so the pin is a host's. The SEV-SNP corpus
holds 65 reports from 27 chips, read alike by the product, Google's
go-sev-guest and VirTEE's snpguest (C47). The bundle format (v4), the
audit schema (v8) and the policy schema are unchanged.

### Added

- **`gcp-sev-snp-vtpm`: a Compute Engine SEV-SNP guest attests with its chip
  and its vTPM under one challenge (ADR 0037, C53).** On Compute Engine the
  chip's launch measurement is Google's UEFI and does not see the kernel; the
  new family carries the vTPM's quote of the boot (GRUB, the kernel, its
  command line and initrd, `sha256:0-9`) beside the chip's report, which names
  the quote's attestation key. The verifier holds the key to Google's EK/AK
  root, which the binary pins, and to the instance's project, and the boot to
  `pcr_digests`, which a `gcp-sev-snp-vtpm` peer or destination entry requires.
- **`tee.sealer: both`**: the chip's derived key nested inside the vTPM's
  sealed object under the boot's PCR policy — the default of
  `gcp-sev-snp-vtpm`. A key file opens on this chip and on the boot the
  policy names; another kernel on the same chip opens nothing.
- `scripts/hardware-test/gcp-sev-snp/boot-chain`: four boots of one
  instance, the chip's and the vTPM's evidence of each, the shipping
  producer, verifier and sealer on the guest; the second boot pinned, a
  reboot accepted, another kernel refused.
- `docs/operator/runbooks/real-tee-gcp-sev-snp-vtpm.md`.
- `acpctl provision` pins each side's boot on Azure: the configurations
  start on a placeholder no boot measures; the one-host form writes each
  side's boot from its identity, the worker's bundle names the
  authority's, and `pin-worker` pins the worker's beside its measurement.
- `scripts/hardware-test/azure-sev-snp/returnpath-e2e`: a worker whose
  boot is not the one pinned is refused at the handshake.

### Changed

- **An Azure peer or destination names its boot (ADR 0037, C54).** `pcr_digests`
  is required for an `azure-sev-snp` and an `azure-cgpu` peer and registry
  entry, and the verifiers refuse a policy without it: under Azure's
  paravisor the launch measurement is the paravisor's and the firmware's,
  and only the vTPM measures the OS. A configuration without it no longer
  starts; the peer's `identity` prints the digest as
  `vtpm.pcr_digest_hex`.

- The SEV-SNP corpus of ADR 0034 holds 65 reports from 27 chips: the ten
  the boot-chain kit kept joined it, read alike by the product and by
  Google's go-sev-guest, every mutant refused (C47).

- The threat model's SEV-SNP section, ADR 0016 and 0023, the cross-cloud
  restore guide, KNOWN_ISSUES and the banking map state what each
  platform's measurement holds: on Compute Engine the launch measurement is
  Google's firmware; the boot is held by `gcp-sev-snp-vtpm`.

- The threat model's AWS Nitro section describes the destination that
  ships — the boundary `acp-bootstrap` runs in and what the shipped
  verifier, sealer and receipt hold, each row citing the code, ADR 0035/0036
  or C50–C52 — its header names the families that ship, its table of
  contents reaches every section, and control VG-001 names
  `gcp-sev-snp-vtpm` and says what Nitro is.

## [0.10.0] — 2026-10-23

The release that makes AWS Nitro Enclaves a key-release destination
(ADR 0035, 0036) and holds the verifier to readings nobody here wrote
(ADR 0034). A genome key has gone across clouds into a production-mode
enclave: `sagvd` on a SEV-SNP chip released it only after the enclave's
document verified — PCR0 the measurement, further PCRs pinned, the AWS
root pinned, debug mode refused — the genome was restored in the
enclave's memory, and the restore was confirmed from the NSM-signed
receipt; the allow-list, a pinned PCR, the operator stop and a debug-mode
enclave given its key files in the clear were refused on the record
(C52). The enclave's own secrets open through KMS only for its image,
with Signature Version 4, KMS's CMS and the NSM spoken from their
specifications, each held to the vendor's own suite or to KMS itself
(C50, C51). The SEV-SNP reading is held to Google's and VirTEE's on
every genuine report on record and on 1184 mutants of each — which found
the reserved bytes of the signature block unchecked, now refused (C47) —
and an auditor verifies the audit log with a pure-Python tool of their
own, equal to `acpctl audit verify` on every log on record (C48); the
corpus, its harness and the conformance package are Apache-2.0. A chip's
report is read whole onto the record and held to the floors AMD's
bulletins set, component by component over all four TCBs (ADR 0033,
C46): a chip the floor table does not name is refused until the operator
sets its floor. The three protocols — the cross-cloud release, the
Return Path handshake, the sentinel and the failover — are in ProVerif,
twenty-three models and 185 recorded verdicts (ADR 0032, C45). Every
refusal prints its cause once. The bundle format (v4), the audit schema
(v8) and the policy schema are unchanged.

### Added

- **The AWS Nitro verifier is real (ADR 0035).** `internal/shared/tee`
  parses the COSE_Sign1 envelope and the attestation document with a
  CBOR codec written from RFC 8949 (definite and indefinite lengths, the
  document's subset and nothing else), verifies the certificate chain to
  the pinned AWS Nitro Enclaves Root G1 (fingerprint `64:1A:03:21…BB:5B`,
  held by a test) at the verifier's clock without revocation, and checks
  the ES384 signature over the Sig_structure of RFC 9052. A document
  without a nonce, with a `crit` header, a detached payload, a field
  outside AWS's specification, a debug-mode PCR0 or a chain that does not
  reach the pinned root is refused. Proven offline on the four
  production-mode documents of the May 2026 cohort at their capture time
  (`07-go-verifier-audit.json` of each machine in [`runs/aws-nitro`](https://github.com/vault-genome/evidence/tree/main/runs/aws-nitro));
  VM1's raw document is in the repository
  (`internal/shared/tee/testdata/aws-nitro/`) and verified in CI
  (VERIFIABLE-CLAIMS C49).
  `AWSNitroVerifierConfig.Now` sets the clock; `AuditAWSNitroDocument`
  audits a capture without a challenge.
- `acpctl attest nitro --doc FILE [--at capture|now|RFC3339] [--expected-pcr0 HEX] [--root PEM] [--json]`:
  the offline audit of a captured Nitro attestation document with the
  daemons' own verifier; exit 0 when it verifies, 5 when it does not.
- Fuzz targets for the CBOR decoder and the whole Nitro verifier.
- The AWS Nitro integration tests sign genuine CBOR/COSE_Sign1 documents
  with a synthetic five-certificate P-384 chain instead of a JSON fake, so
  the production codec runs in CI. The KMS sealer and the registry's
  refusal of the `aws-nitro` family are unchanged: no enclave has attested
  to this code live (KNOWN_ISSUES #1).
- The Nitro enclave as a key-release destination (ADR 0036, proposed;
  part one). The NSM producer speaks the device from its interface —
  `NSM_IOCTL_RAW` (`0xC0200A00`) through the `syscall` package, the
  request encoded byte for byte as AWS's NSM API sends it (held by a test
  vector written out per RFC 8949), the answer decoded by the attestation
  document's own strict decoder, every NSM error code named, the device's
  limits enforced before the call — and attests itself at start: a
  document over a random nonce, verified whole against the pinned AWS
  root, PCR0 taken from it. `DescribePCR` is not used: its answer carries
  a boolean the document's decoder does not take. The family stays
  refused until an enclave has taken a release on hardware.
- `acp-bootstrap` inside a Nitro enclave (ADR 0036, part two). An enclave
  has no network interface — not even loopback — so the daemon serves
  over vsock: `http.listen_vsock_port`, held to the rules of a
  non-loopback address (TLS, and mTLS or a bearer token), over
  `internal/shared/vsock` — `AF_VSOCK` with the `syscall` package and the
  runtime's poller. An enclave has no disk anyone else can write either,
  so the bundle travels in over the API: `POST /v1/genome/bundles`
  (`genome.max_bundle_bytes`, default 1 GiB) stages it under a name the
  scan ignores, checks the v3 header, stores it as `<sha256>.genome` by a
  rename and refuses a second bundle for the same key; the receipt's
  digest remains the source's check.
- The Nitro enclave's sealer (ADR 0036, part three). A Nitro enclave has
  no key of its own, so a secret is sealed in an envelope — AES-256-GCM
  under a data key KMS generates — and opened in the enclave by asking
  KMS to decrypt the data key for a Recipient: the enclave's attestation
  document, carrying a fresh RSA-3072 key. KMS answers with CMS only that
  key opens, and only when the key's policy admits the document's PCR0
  and the encryption context matches the one the data key was made under,
  which names the image (`vault-genome:pcr0`) and the secret
  (`vault-genome:aad-sha256`): a file sealed for one image does not open
  in another, nor as another secret. Sealing needs no enclave; opening is
  only in one (sealer kind `aws-kms-attested`; `tee.sealer=tpm2` is
  refused on Nitro, which has no TPM). The parts, each with the standard
  library: `internal/shared/awssigv4`, Signature Version 4 from AWS's
  specification, held to AWS's own test suite (aws-c-auth, 38 of 38
  cases byte for byte); `internal/shared/cms`, BER from X.690 and
  EnvelopedData in exactly KMS's profile (RSAES-OAEP-SHA-256, AES-256-CBC),
  held to vectors OpenSSL 3 made and fuzzed; `internal/shared/awskms`,
  GenerateDataKey, Decrypt and GenerateRandom over TLS 1.3 verified
  against Amazon Trust Services' four roots only, with credentials handed
  in by the caller (a command's `main` reads the operator's at startup;
  the library reads no environment) or from the instance metadata
  service (version 2, through the parent from an enclave). Run against KMS itself
  (`scripts/hardware-test/aws-nitro/kms-live`, us-east-2): a correct
  signature is accepted, a wrong secret, a stale date and an unknown key
  are refused by the service, an empty root pool fails the handshake
  (VERIFIABLE-CLAIMS C50). `acpctl recover` refuses a Nitro vault by
  name: only the enclave opens it.
- A genome key released across clouds into a Nitro enclave (ADR 0036,
  part four; VERIFIABLE-CLAIMS C52). The source's verifier registry takes
  an `aws-nitro` destination: PCR0 as the measurement and, under `nitro`,
  PCRs pinned by index and the clock skew; the verifier holds the
  document to the pins — never in place of PCR0, since a debug-mode
  enclave keeps its parent's PCR3 and PCR4 — and the release record names
  the enclave's module, timestamp, PCRs and pins. `acp-bootstrap` runs in
  the enclave: the API on a vsock port and no health listener, its key
  files from the parent at start (exactly the paths the config names,
  all or none) and opened through KMS with the enclave's own document,
  the log to the parent; `acp-bootstrap seal-keys -pcr0 -root` seals the
  files for the image outside it; the listen addresses' defaults yield to
  an enclave's file. On hardware (`scripts/hardware-test/aws-nitro/crosscloud-e2e`,
  run `20261023T182103Z`): `sagvd` on a GCP SEV-SNP Confidential VM, its key files
  sealed to the chip, released a genome key over the Internet to the
  enclave on an m5.xlarge after its document verified; the genome was
  restored in the enclave's memory and the restore confirmed from the
  NSM-signed receipt; an image the allow-list does not name, PCR2 pinned
  to another value, the operator stop and the same image in debug mode
  with its key files in the clear were refused on the record; the audit
  log verified by `acpctl` and by the auditor's own verifier; CloudTrail
  recorded the enclave's two Decrypts and no other. The family's refusal
  in the registry and in `acp-bootstrap` is lifted.
- The Nitro sealer on hardware, against KMS itself (ADR 0036, part four,
  stage one; VERIFIABLE-CLAIMS C51). `scripts/hardware-test/aws-nitro/sealer-e2e`
  works under the kit's role (`../iam/`, a CloudFormation stack the
  operator creates, with no `kms:Decrypt`): two KMS keys for the run, an
  m5.xlarge whose role has no permissions of its own, and a
  production-mode enclave whose probe program attests itself with the
  shipping producer and opens sealed files with the shipping sealer. The
  secret sealed to the image opens; another image's file, another
  secret's, a key whose policy admits another image, a debug-mode enclave
  and the parent's and the kit's roles without an enclave are refused;
  CloudTrail's seven records are checked call by call, the granted one's
  Recipient against the enclave's own document. In debug mode PCR3 and
  PCR4 keep the parent's measurements, though AWS's guide says a debug
  document's PCRs are all zero — a key policy that pins only the parent
  admits a debug-mode enclave. The evidence withholds PCR3 and every IAM unique identifier,
  both of which name the account.
- The verifier held to readings nobody here wrote (ADR 0034, part one).
  Every genuine SEV-SNP report on record — 41 on 2026-10-22, 25 chips,
  Milan and Genoa — is a corpus (`test/corpus/sev-snp`, `build.py`, the
  VCEKs from AMD KDS by chip id and TCB), and one test (`make
  differential`) runs the product's reading and Google's go-sev-guest
  (`tools/oracle`, a module of its own) on each: both must verify,
  nineteen fields must be equal, and of the 1184 single-byte mutants of
  each report neither may verify one; VirTEE's `snpguest` is the third
  reading on Linux. The first run found the product verifying 416 mutants
  per report that Google's library refused — the reserved bytes of the
  signature block, not under the signature — and the parser now refuses
  any non-zero byte there (`TestSEVSNPParse_RefusesANonZeroSignatureReserve`).
  Part two, the same day: the `differential` workflow's first green run,
  with VirTEE's `snpguest` built from crates.io — 41 of 41 verified by
  all three readings, on the record (C47, VG-040); ADR 0034 Accepted.
  Part three: the auditor's own verifier of the audit log
  (`tools/auditor/verify_audit.py` — pure Python, the bbolt file read as
  bytes, Ed25519 and ECDSA P-384 written out), held equal to `acpctl
  audit verify` on every genuine log on record, on logs under each suite
  and on mutants by one test (C48, VG-041). Part four: the corpus
  published whole — every report and VCEK in `test/corpus/sev-snp/`,
  `expected.tsv` with what every verifier must read, a harness that runs
  any verifier through a command (`tools/corpus-harness`, adapters for
  the Google and VirTEE tools), and `teeconformance.RunSEVSNPCorpus` for
  Go verifiers, the product's own reading its first user in the gate.
- The published conformance corpus, its harness and the public
  conformance package (`test/corpus/sev-snp`, `tools/corpus-harness`,
  `pkg/teeconformance`) are licensed Apache-2.0, by the decision of both
  copyright holders (ADR 0003, amendment of 2026-10-23): the licence of
  the ecosystem's own tools, with its patent grant, so that any verifier
  can take the corpus into its own tests. The product stays
  AGPL-3.0-or-later with the commercial licence beside it; the header
  check requires Apache-2.0 in those three directories and AGPL
  everywhere else.
- The attack record in the verifier's policy (ADR 0033, part one). A
  SEV-SNP report is read whole and put on the record — the chip's family,
  model and stepping, the guest policy and PLATFORM_INFO bit by bit, the
  current, reported, committed and launch TCB versions by component, the
  firmware version, both mitigation vectors, the chip id — in
  `AttestationDetail.sev_snp` on every admission and release record; the
  `gcp-sev-snp` verifier gains `VerifyDetailed`. The report is held to
  floors per chip variant, component by component over all four TCBs:
  the SNP firmware and microcode levels AMD's bulletins printed when they
  were read (2026-10-22; RMPocalypse, StackWarp; `docs/compliance/sev-snp-tcb-floors.md`,
  held to the code by a test), the alias check of BadRAM, the mitigation
  vector bit, no migration agent; a chip the table does not name is
  refused until the operator sets `tee.peer.sev_snp.tcb_floor`, a floor
  below the bulletins' needs `accept_below_bulletin` on the record, and
  `chip_ids` names the machines a peer may be. `tee.peer.sev_snp` in
  `sagvd` and `acp-compute`, `sev_snp` on a `verifier_registry`
  destination; `identity` prints `sev_snp_policy`. The chips on record —
  a GCP Milan at SNP 0x1d and microcode 0xde, the Azure Genoa of the
  confidential-GPU record at 0x1b and 0x58 — pass the default policy.
  The GCP kits (`keyrelease-e2e`, `returnpath-e2e`) print the chip as
  the record saw it and refuse a fourth release under a floor one above
  the chip. Part two, the same day: both kits on GCP Milan hosts on the
  tree of the change, under `fips` on the certified module — the chip on
  the `CROSS_CLOUD_ATTESTATION_VERIFIED` record at SNP 0x1d and
  microcode 0xde with the alias check complete and mitigation vector
  0xb, the release refused under a floor of 0x1e with the
  `KEY_RELEASE_DENIED` record naming it, the Return Path's admitted
  worker with its chip on the `TRUST_EVALUATED` record and the policy on
  `sagvd identity` (C46). ADR 0033 Accepted.
- The protocols in ProVerif (ADR 0032, Accepted; claim C45). Part one,
  the cross-cloud key release: eight models under `formal/`, written by `gen.py` from one
  template — the release as the daemons run it, and seven variants that
  each remove one protection or leak one key (the key binding, the suite
  in the binding, a shared recipient key, the stop list's no-rollback
  rule, the decision in the receipt, the chips' attestation key, the
  authority's signing key) — with seven queries each: the released key's
  secrecy, the authenticity of what the destination opens, the binding of
  the authorization to the key the destination generated, one opening per
  release, no release after the operator's stop, one confirmation per
  chip-vouched restore, no release to an unlisted chip. The recorded run
  ([`proofs`](https://github.com/vault-genome/evidence/tree/main/proofs)) reproduces query by query under ProVerif 2.05
  (`make formal-check`; the `formal` workflow builds the tool from the
  official tarball by digest). Part two, the Return Path handshake (ADR
  0014, 0025): nine models — the handshake over mutual TLS as the daemons
  run it, the same on an open channel, without the nonces in the chips'
  challenges, and with the session sealing key, the worker's registry
  key, the vault's TLS key or the chips' key leaked — with eight queries
  each: the sealed material's and the candidate's secrecy, the frame MAC
  keys not the attacker's, one admission per quote the worker's chip
  made over the session, no admission of an unlisted chip, one acceptance
  per quote the vault's chip made, one verdict per candidate the worker
  produced, one candidate per job issued. Part three, the sentinel and
  the failover (ADR 0012, 0017): six models — as the daemons run them,
  the sentinel's seed leaked and used off the chip, the same without
  the primary's chip pinned, the primary itself in the attacker's hands,
  the same with the executor taking the standby from the report instead
  of the policy, and the chips' key leaked — with seven queries each: the
  genome key's secrecy, a policy behind every failover, the key released
  only to the measurement the policy names, the trigger and the chosen
  generation the sentinel's word on its chip, a decision behind every
  opening, no release after the stop. Twenty-three models, 185 recorded
  verdicts; the two rules the symbolic model does not establish — one
  failover per policy serial, an older serial refused — are named as the
  authority's record.

### Fixed

- A refusal that wraps a cause prints it once. Forty-one refusals across
  the tree — the sealed-secret frame every family opens its key files
  through, the SEV-SNP, TDX, Azure, SGX, NVIDIA and Nitro verifiers and
  sealers, the ML-DSA suite, the worker's door, the Return Path client and
  the reconstruction backends — carried their cause in the message as
  well (formatted into it, through its Error(), or in a message built from
  it), and the error printed it again after it. A test walks the module and
  holds every caller to leaving the cause to the error, and is itself held
  to each form it exists to catch; Semgrep rule `vg-error-cause-twice`
  marks a new one in review. A reconstruction backend that wrote nothing
  no longer leaves an empty ": " in its refusal, and KMS's refusals without
  a message (InvalidCiphertextException among them) end at the request's
  ID.

## [0.9.0] — 2026-10-22

The release that names the signature suite on every record and lets
the profile decide it (ADR 0031), and that brings the confidential-GPU
path under the certified module's claim (ADR 0030, part four). Every
signed record carries `alg`, the suite it was signed under — absent for
`ed25519`, so every byte written so far is unchanged — and the keys
follow the suite: `acp-keygen -signature-suite`, `keys.<name>.suite`,
the suite beside every PEM `identity` prints. The profile decides:
`general` and `fips` sign with Ed25519, `cnsa` with ECDSA P-384, and
`crypto.signature_suite` picks within what the profile accepts — `fips`
with `ecdsa-p384-sha384` is the deployment a bank held to X9 SD-34
runs. Measured, not asserted: on real SEV-SNP under `cnsa` and under
`fips` with ECDSA on the module with enforcement on (C43), and on a
real NCC H100 v5 the confidential-GPU path under the same enforcement
with both suites, neither SHA-1 use ADR 0030 had named invoked (C44).
The audit schema is v8 and readers go first: a reader of an earlier
release refuses a record signed under another suite than Ed25519, and a
`cnsa` deployment re-keys under ECDSA P-384 and moves both daemons
together. Finding F2b of the banking map is closed.

### Added

- The signature suite on every record (ADR 0031, part one). The `keys`
  package signs and verifies under a named suite — `ed25519`,
  `ecdsa-p384-sha384`, `ml-dsa-87` — and every signed contract carries
  `alg` beside `signing_key_id` and `signature`: absent for ed25519, so
  the bytes of every record written so far are unchanged, and named for
  the other two. A verifier checks the suite a record names against the
  key it resolves before any signature is checked. `acpctl audit verify`
  reads the suite from the key's PEM (Ed25519, ECDSA P-384 or ML-DSA-87,
  as `sagvd identity` prints it) and reports it as `signature_suite`.
  Audit chains and release decisions signed under each suite are kept as
  fixtures and verified from the file in every test run; the doctrine
  suite checks that every signed contract carries `alg`.
- The keys follow the suite (ADR 0031, part two). `acp-keygen
  -signature-suite` makes the authority, audit and worker signing keys
  under one suite in the suite's file form — the 32-byte seed of an
  ed25519 or ml-dsa-87 key, the PKCS#8 PEM of an ecdsa-p384-sha384 key —
  under the same file names; `keys.<name>.suite` in the sagvd and
  acp-compute configs names the suite the file is read under (ed25519
  when absent; never guessed from its length), and `seal-keys` seals the
  file whatever its form. `sagvd identity` and `acp-compute identity`
  print `*_signature_suite` beside each PEM; the worker registry names
  each worker's `suite` beside its raw key; acp-bootstrap pins the source
  authority's key from a PEM of any suite. The sentinel's records, the
  failover policy (which pins the sentinel key with `sentinel_alg`), the
  operator's stop list and the signed gate verdict carry `alg` and are
  signed through the same key type: `acpctl sentinel keygen`, `stop
  keygen` and `failover issue` take `--signature-suite`, and every
  verifier reads the suite from the PEM.
- The profile decides the suite (ADR 0031, part three; the ADR is
  Accepted). `general` signs with `ed25519` and accepts every suite the
  build has; `fips` signs with `ed25519` and accepts `ed25519` and
  `ecdsa-p384-sha384`, the two on the certificate of the Go
  Cryptographic Module v1.0.0; `cnsa` signs with `ecdsa-p384-sha384` and
  accepts `ml-dsa-87` beside it. `crypto.signature_suite` picks the
  signing suite within the profile's list — `fips` with
  `ecdsa-p384-sha384` is the deployment a bank held to X9 runs — and
  never widens it. A signing key of another suite than the profile signs
  with stops the daemon at validation; a key the profile does not accept
  is refused where it is pinned, with the reason: a worker registry
  entry, the operator's stop key, the sentinel key a failover policy
  pins, the source authority key acp-bootstrap pins. `sagvd identity`
  prints `signature_suite` and `signature_suites`, `acp-bootstrap
  identity` `signature_suites`. The kits `keyrelease-e2e` and
  `reference-design-01` take `VG_SIGSUITE` (the profile's own by
  default), make every key under it and refuse a record that does not
  show it on the authority, the destination and the audit logs; proven
  on SEV-SNP under `cnsa` and under `fips` with ECDSA P-384 on the
  certified module (C43). Finding F2b of the banking map is closed.

- `VG_FIPS=1`, `VG_PROFILE` and `VG_SIGSUITE` in the `azure-cgpu` kit
  (ADR 0030, part four: the confidential-GPU measurement). The four
  binaries are built on the certified Go Cryptographic Module v1.0.0
  from a clean checkout of HEAD before anything is written to the tree —
  the stamps say `vcs.modified=false` whatever the tree holds untracked —
  and every Go process on the confidential GPU VM runs under
  `GODEBUG=fips140=only` in both stages; the record says so (`build.txt`,
  `versions.txt`, `steps.txt`, `run.txt`) and the verdict requires it,
  with the profile and the suite on every party. Two runs on an NCC
  H100 v5 under `fips`, with Ed25519 and with ECDSA P-384 (C44): neither
  SHA-1 use ADR 0030 had named on this path is invoked — the quote is
  over the `sha256` bank, the OCSP exchange is SHA-256 end to end — and
  the path is under the module claim on the same terms as SEV-SNP;
  `banking.md` §6 and §9 and `controls.md` VG-038 say so.

- ADR 0031 (accepted; parts one to three in this release): the signature
  suite — `ed25519`, `ecdsa-p384-sha384` and `ml-dsa-87` named, the
  profile naming what a daemon signs with and accepts
  (`crypto.signature_suite` within it), `alg` beside every signature on
  the record (audit schema v8), key material by suite under the same
  sealed files, the `-fips` build's availability reported; finding F2b
  of the banking map is closed; with the measurement of 2026-10-22
  (ML-DSA-87 in the default build, unavailable in the certified module
  v1.0.0). Part four — ML-DSA-87 as the `cnsa` default — waits for a
  certified module that carries it.

### Changed

- Audit event schema v8: the optional `alg` field (ADR 0031). A v7 reader
  refuses a v8 event; a v8 reader verifies every earlier event as it did.
  The text line of `acpctl audit verify` names the suite
  (`… events verified under ed25519, tip …`).
- ML-DSA-87 is the standard library's and unavailable on the `-fips`
  build (the Go Cryptographic Module v1.0.0): a key of that suite is
  refused there with the module's reason, and a record signed under it
  cannot be verified there — reported, never assumed. Zeroize wipes the
  Ed25519 private key and the seeds; the ECDSA scalar and the expanded
  ML-DSA key live in representations the standard library does not
  expose for wiping and are dropped for the collector.
- The Return Path handshake classifies its I/O errors: a peer that
  closes or loses its connection mid-handshake is `peer_disconnected`
  (Operational — nothing was evaluated, the retry is the peer's), a
  deadline that passed is `deadline_exceeded`, any other failure of the
  connection is `transport_failure`; no raw socket error leaves the
  handshake. On the authority's audit a hang-up is a `TRUST_EVALUATED`
  deny with that code and category instead of `write: broken pipe` under
  category `unknown`, so a refusal and a disconnect are told apart on the
  record (`docs/operator/triage_table.md`).

## [0.8.0] — 2026-10-21

The release that puts the product on the certified cryptographic
module and proves it. Every build is approved-mode clean — AES-GCM with
the module's own nonces, the module's HKDF, the KEM suites v2 (HPKE
export-only, the module's AES-256-GCM), the genome bundle v4 — and the
release carries a `-fips` variant of the five binaries and both images,
built on the Go Cryptographic Module v1.0.0 (CMVP #5247) from the same
commit by the same reproducible build; `version` and `identity` name
the module. The claim is measured, not asserted: under `fips140=only`,
the module's enforcement, the three hardware kits pass on real SEV-SNP
under the `fips` and `cnsa` profiles (C42), and reference design 01 — a
bank, a standby in another region, a third party — plays end to end by
one command under each profile (C41). Both daemons move together: the
suites are v2 and the bundle is v4, and what 0.7.0 wrote still opens;
a 0.7.0 reader cannot open a v4 bundle, so readers upgrade before
writers. Finding F2 of the banking map is closed.

### Added

- **The `-fips` release variant** (ADR 0030, part three): `make build-fips`
  builds the five binaries on the certified Go Cryptographic Module v1.0.0
  (`GOFIPS140=v1.0.0`, CMVP #5247; the version named, never an alias) as
  `bin/<name>-fips`; `verify-reproducible` covers both builds; the gate
  builds both. `release.yml` ships them beside the default ones — each with
  its SBOM, signature, certificate and Sigstore bundle, in the SLSA
  provenance (88 build assets), and as the images `sagvd-fips` and
  `acp-compute-fips` (signed by digest, SBOM-attested, a provenance each;
  `images-<tag>.txt` names four) — and refuses a `-fips` binary whose
  build settings do not name the module. The `-fips` binaries run the
  module in its approved mode: `version` ends `fips140=on module=v1.0.0`.
  The §5 kits verify the `-fips` assets and images too. `banking.md`
  closes finding F2 and names what remains (F2b); `controls.md` gains
  VG-038.
- `VG_FIPS=1` in the hardware kits `keyrelease-e2e`, `returnpath-e2e` and
  `reference-design-01` (ADR 0030, part two): the binaries built on the
  certified Go Cryptographic Module v1.0.0 (`GOFIPS140=v1.0.0`), every Go
  process on the guests — and design 01's third party — under
  `GODEBUG=fips140=only`, in which a non-approved service fails instead of
  succeeding; the record says so on every party and the verdict requires
  it; `returnpath-e2e` takes the profile as its third argument and has a
  verdict. Runs under `fips` and `cnsa` on SEV-SNP (C42). The guests of
  `keyrelease-e2e` and `returnpath-e2e` name their record by the runner's
  stamp (`vg-stamp`), unique per run: two guests booted in the same
  second shared a name and the later decode overwrote the earlier record.
- `scripts/hardware-test/reference-design-01`: reference design 01 played
  end to end on real SEV-SNP in two regions by one command — the bank's
  job EXACT, the genome's key released to the attested standby under the
  profile's suite, the restore gated EXACT on the standby's chip, four
  refusals with their reasons, both audit logs verified by a third party
  with acpctl alone; the design's figures table written from the run;
  on record under `general`, `fips` and `cnsa` (C41; design 01, "Prove
  it").
- ADR 0030 (accepted; all three parts in this release): the FIPS 140-3 build —
  the certified Go Cryptographic Module v1.0.0 (CMVP #5247) as a release
  variant, approved-mode discipline in every build (AES-GCM nonces
  generated by the module, bundle format v4, the module's HKDF), and
  `fips140=only` as the assessment on the record; with the measurement
  of 2026-10-21.
- `identity` and `version` of every daemon and of `acpctl` report the
  cryptographic module (`fips140`: enabled, enforced, the module version,
  the build setting); `make test-fips140-only` runs the unit tests on the
  certified module with enforcement on, in the vault gate.

### Changed

- ADR 0030, part one — approved-mode discipline in every build: AES-GCM
  is constructed with the module's own nonce generation
  (`cipher.NewGCMWithRandomNonce`) everywhere, with every sealed thing —
  key files, session material, tokens, escrow documents, continuity
  proofs — byte-identical on disk and on the wire; HKDF is the module's
  `crypto/hkdf` (the same RFC 5869 output). Under `fips140=only` a
  configuration that names the `general` profile is refused at startup
  with the reason (its first suite is X25519), one that names no profile
  runs as `fips`, and the legacy `x25519-kem-v1` wrapper and the v1
  suites name their refusal instead of failing inside the module.
- **The KEM suites are v2** (`hpke-x25519-v2`, `hpke-p384-v2`,
  `hpke-mlkem768-v2`, `hpke-mlkem1024-p384-v2`, `hpke-xwing-v2`): HPKE
  opened export-only derives the key and the cryptographic module's
  AES-256-GCM seals under it with the nonce it generates — the
  assessment found Go's HPKE AEAD takes its nonce from outside the module,
  which the module's approved mode does not allow (ADR 0030, 3f). The
  recipient keys are unchanged: a 0.7.0 escrow key writes and opens v2 as
  it is, and 0.7.0's escrow documents and sealed key files open by the
  suite they record. The v1 suites are read-only, refused by name under
  `fips140=only`. The profiles list v2 only, so a 0.7.0 peer and a 0.8
  peer release nothing to each other (both daemons move together);
  `acpctl escrow keygen --suite` and `sagvd escrow-provision -suite` take
  the v2 names; `identity`, the handshake answer, the token, the audit
  chain and the restore report name the v2 suite.
- **The genome bundle is `vault-genome-v4`:** the 12-byte nonce the
  module generated is stored before each segment's ciphertext, and the
  segment's index and last flag move from the nonce into the additional
  data; v3 bundles (every release before this one) still open everywhere;
  every writer writes v4. A reader of 0.7.0 cannot open a v4 bundle — a
  deployment upgrades its readers (`acpctl`, `sagvd`, the sentinel,
  `acp-bootstrap`) before its writers (`docs/operator/08_upgrading.md`).

## [0.7.0] — 2026-10-21

The release that lets a deployment choose its cryptography and says so in
every record. Every key encapsulation across clouds and in escrow is RFC
9180 HPKE under a named KEM suite — X25519, P-384, ML-KEM-768, the
ML-KEM-1024 + P-384 hybrid, X-Wing — and a profile on both daemons,
`general`, `fips` or `cnsa`, pins what each writes and accepts, with no
negotiation below either side's list. The suite is in the handshake
answer and in the key-binding challenge, beside each wrapped key in the
token, in the escrow documents, in the audit chain and in `identity`.
The three profiles are on record on real SEV-SNP: a key released across
clouds and restored under each, an escrow key carried through the
recovery ceremony under X25519 and P-384 (C40). Both daemons move
together: the cross-cloud wire is schema 2 and the escrow documents are
v2, and what earlier releases wrote still opens.

### Added

- KEM suites and the cryptographic profile (ADR 0029). Every key
  encapsulation across clouds is RFC 9180 HPKE through `crypto/hpke` of
  the standard library, under a named suite: `hpke-x25519-v1`,
  `hpke-p384-v1`, `hpke-mlkem768-v1`, `hpke-mlkem1024-p384-v1` (the
  PQ/T hybrid) or `hpke-xwing-v1`. A new configuration section on both
  daemons, `crypto`, names the profile — `general` (the default: X25519
  written, every suite accepted), `fips` (P-384 written; P-384,
  ML-KEM-768 and the hybrid accepted — the primitives the Go
  Cryptographic Module lists as approved) or `cnsa` (the hybrid only) —
  and may narrow it with `kem_suites`. The source offers its list in
  the handshake request, the destination generates its key under the
  first it accepts and names it in its answer, the source refuses an
  answer outside its list, and the suite is in the key-binding
  challenge, in the token beside each wrapped key, in the audit chain
  (`delivery_mode`, `crypto_profile`), in both daemons' `identity`
  output and in `sagvd crosscloud-restore`'s report.

- Escrow under the suites (ADR 0029, part two). The authority's escrow
  key and the operator's recovery key are KEM keys of a suite:
  `sagvd escrow-provision` makes the escrow key under the suite the
  profile writes (or `-suite`), `acpctl escrow keygen` and
  `recovery-keygen` take `--suite`, and the documents name it — the
  escrow envelope beside a bundle (`vault-genome/key-escrow/v2`), the
  sealed key file (`sealed-escrow-key/v2`), the recovery envelope
  (`escrow-recovery/v2`). A P-384 key travels as PKIX PEM like an X25519
  key; an ML-KEM or hybrid key as the product's own PEM block, which
  names its suite; a private key file is that PEM too, and `acpctl
  escrow recover` prints it for the pipe. `sagvd identity` prints
  `key_escrow_suite`. Every v1 document — the X25519 envelopes, sealed
  keys and recovery envelopes of 0.1.0 to 0.6.1 — still opens with the
  same X25519 key, and the raw 32-byte key files still read.

### Changed

- The cross-cloud wire moves to schema 2: `CrossCloudHandshakeRequest`
  carries `kem_suites`, `KeyReleaseToken` carries `suite` beside each
  wrapped key, the handshake answer carries `recipient_key_suite`. Both
  daemons move together: a request or an answer that names no suite is
  refused, on the record, and the ECIES of ADR 0009 (`x25519-kem-v1`)
  is no longer written across clouds. The hardware kits
  `gcp-sev-snp/keyrelease-e2e` and `authority-loss` take the profile as
  their third argument.

Doctrine and invariants are unchanged since 0.6.1: nothing under
`docs/doctrine/` or `test/doctrine/` changed. No dependency changed:
`go.mod` and `go.sum` are those of 0.6.1 (the suites come from the
standard library's `crypto/hpke`), the workflows and their actions too.
The compliance map's cryptography rows and finding F2 record where the
suites stand (`docs/compliance/banking.md` §6, §9).

## [0.6.1] — 2026-10-21

The release built with Go 1.27.3 and shipped as container images too. A
security release first: `crypto/x509` refuses the known compromised
intermediate certificates (GO-2026-6809), on a path the product reaches
when it verifies NVIDIA's RIM chains. The same release is the first to
carry its two container images, built from its own signed binaries and
signed by digest — and the first whose pipeline was rehearsed on two tags
and proven by two hardware kits on SEV-SNP before the real tag, which
found what no green job shows: the packages a first push creates are
private, and `cosign verify` prints a different line than `verify-blob`.
On record with it: the acceptance trial of October 2026 (22 of 22), the
control catalogue and the banking map, the first reference design, and
the operator REST API reference checked against a run.

### Security

- Go 1.27.3. GO-2026-6809 (CVE-2026-111943): `crypto/x509` now refuses
  the known compromised intermediate certificates when verifying a
  chain; `govulncheck` finds the call reachable from the verification of
  NVIDIA's RIM certificate chains (`tee.VerifyRIMCertChain`). The
  toolchain, the six workflows and the two builder images move together;
  the next release's binaries are built with it.

### Added

- `tee.provider: "auto"` on an Azure confidential VM: where the kernel has
  no configfs-tsm — under Azure's paravisor — the family is read from the
  vTPM's HCL report (`azure-sev-snp`; a report of another type is refused
  by its number). `acpctl provision join --provider auto` works there too.

- The release carries its two container images: `ghcr.io/vault-genome/sagvd`
  (distroless static) and `ghcr.io/vault-genome/acp-compute` (python-slim
  with the worker's hash-locked runtime), built from the release's own
  signed binaries — nothing compiled in the image build — pushed by
  digest, signed keyless by digest, each with an SBOM attestation and a
  SLSA provenance of its own; `images-<tag>.txt` among the release assets
  names both by digest, with its Sigstore bundle. `deploy/image/` holds
  the two Dockerfiles; `deploy/compose/` keeps the lab images that
  compile from source.

- `docs/TRIAL-2026-10.md`: the acceptance trial of the whole stand on the
  released code — twenty-two results on real hardware (GCP SEV-SNP and
  TDX, the confidential GPU, Azure SEV-SNP), each with its evidence
  directory under `scripts/hardware-test/`.

- `docs/compliance/`: the control catalogue (`controls.md`, VG-001 to
  VG-037) and the banking map (`banking.md`: DORA and its RTS 2024/1774,
  NYDFS Part 500, PCI DSS 4.0.1 by requirement number, FFIEC, X9 SD-34
  against FIPS 186-5 and CMVP #5247, BCBS d516), each requirement mapped
  to what the software contributes and to its evidence; and
  `docs/reference-designs/01-tier1-bank-model-continuity.md`, the first
  reference design, re-based on what is measured.

- `docs/reference/api.md`: the operator REST API for an integrator — the
  two endpoints, the bearer token, the error envelope, the health
  listener — checked against the code by `scripts/check-api-reference.py`
  and against a run on SEV-SNP.

- `scripts/hardware-test/release-deploy-images`: the kit that deploys the
  Return Path on SEV-SNP from the release's container images, after
  verifying them by digest on the runner (signature, SBOM attestation,
  SLSA provenance, the binary inside equal to the release asset) and
  tying the guest's loaded images to the signed manifests.

### Changed

- `release.yml`: the images job builds each image from a staged context
  under `dist/image-context/` (the repository's `.dockerignore` excludes
  `bin/`); a release is 55 assets — 48 from the build job, the SLSA
  provenance, 6 from the images job. The release procedure (§4.1)
  records the two rehearsals, `v0.6.1-rc1` and `v0.6.1-rc2`, and the
  one-time step that makes the packages public.

- Actions: `codeql-action` 4.39.0, `osv-scanner-action` 2.7.0; the six
  workflows and the two compose builder images on Go 1.27.3.

- `TestDaemon_ServesSessionsInParallelUpToTheLimit` waits for the
  sessions gauge instead of reading it once (a flake under the race
  detector).

- `docs/operator/01_preflight.md`: the host clock row names the commands
  and what they must show; `docs/security/assurance_case.md` §4 says
  what keeps secrets out of the logs as the code has it — the counter
  to log injection is `logSafe`, identifiers reach the log through
  `fmt.Stringer`.

### Fixed

- The client that calls a RATS Verifier (`tee.peer.verifier.mode: rats`)
  speaks TLS 1.3 only, as every listener of the product does; it accepted
  TLS 1.2 before. A Verifier that offers no more than 1.2 gets no session
  (`verifier_unavailable`).
- `vg_tee_attestation_total` and `vg_tee_attestation_duration_seconds`
  label the `verify` role with the peer's family, not the daemon's own —
  an authority on SEV-SNP verifying an Azure worker counted it under
  `gcp-sev-snp`.

Doctrine and invariants are unchanged since 0.6.0: nothing under `docs/doctrine/` or `test/doctrine/` changed. Dependencies: the Go toolchain
1.27.2 → 1.27.3 in `go.mod`; no module dependency changed (`go.sum` is
the same); in CI, `codeql-action` 4.38.3 → 4.39.0 and
`osv-scanner-action` 2.6.0 → 2.7.0; the release images are built on
`gcr.io/distroless/static-debian12:nonroot` and
`python:3.12-slim-bookworm`, pinned by digest.

## [0.6.0] — 2026-10-17

The release that keeps its record for years and stands up across two
hosts. The audit log is written in closed segments (ADR 0027): at a count
or an age the live file moves into the archive directory under the
indices of its events, its closing is the next segment's first event with
the archive's SHA-256, and nothing in the daemon deletes an archive —
retention of the record is archival, a file whose hash is on the chain;
finished jobs expire from the job store after the window the operator
sets; `acpctl audit verify` walks the archives and the live file as one
chain, in constant memory, and names an archive that is not the file the
chain recorded. Measured on real SEV-SNP: an hour of 1609 jobs at the
rate of C33 closed five segments, kept the live file within 16 MiB and
the views flat at 16 MiB, and verified across six files in 2.5 s; a
shipped archive was refused without the operator's word and accepted
with it (C38). A deployment across two hosts is three commands (ADR
0028): `acpctl provision authority` writes everything but the worker's
pin and a bundle of the worker's side under a manifest of hashes, and
keeps none of the worker's secrets; `provision join` on the worker's host
refuses a bundle that does not match and reads the worker's identity from
its chip; `provision pin-worker` completes it. Run across two clouds and
two chips — the authority on GCP SEV-SNP (Milan), the worker on Azure
SEV-SNP (Genoa) — the session opened across the Internet 5 s after the
authority was ready and the gate job came back EXACT in 6 s (C39). The
audit schema is v7, the first change since 0.1.0: one kind added
(`AUDIT_SEGMENT_CLOSED`), no field changed; a chain written by any
earlier release verifies under 0.6.0, and a chain 0.6.0 wrote verifies
under an earlier `acpctl` too — hashes and signatures do not depend on
the kind, which it reports as a name it does not know. Bundle, policy and
the Return Path wire (1.1) unchanged; every new configuration key is
optional and off, so a 0.5.0 deployment behaves as before until it sets
them — `acpctl provision` sets them for a new one.

### Added

- The audit log in closed segments (ADR 0027): `audit.segment_events` and
  `audit.segment_max_age_seconds` close the live file into
  `audit.archive_dir` under the indices of its events, the closing on the
  record as the next segment's first event (`AUDIT_SEGMENT_CLOSED`, audit
  schema v7) with the archive's SHA-256 and length; a start finishes a
  rotation a crash interrupted, and verifies the live segment only.
  Nothing in the daemon deletes an archive. `sagvd_audit_segments_closed_total`,
  `sagvd_audit_segment_events`. Measured under load on real SEV-SNP (C38).
- Finished jobs expire from the job store after
  `queue.retain_finished_seconds`: record and view, in batches, at most once
  a minute, through an index by completion time (a store from before it is
  indexed when opened); `GET` answers 404 for them, and the audit log keeps
  the decision under the request id. `sagvd_jobs_swept_total`.
- `acpctl audit verify --archive-dir`, `--from-tip`: the archives and the
  live file verified as one chain, each archive against the record that
  closed it, in constant memory; `query`, `status` and `lineage` read the
  archives too, and `query --request` filters by request id.
- `acpctl provision` writes a bounded deployment: segments of 100 000
  events or a day, finished jobs kept thirty days.
- Provisioning across two hosts (ADR 0028): `acpctl provision authority`
  on the authority's host writes everything but the worker's pin and
  `worker-bundle.tar` — the worker's secrets, the CA, the authority's
  measurement and, for a SEV-SNP authority, its product's AMD chain,
  under a manifest of SHA-256s; the worker's secrets then leave the
  authority's host. `acpctl provision join --bundle` on the worker's host
  refuses a bundle that does not match its manifest or a host of another
  family, writes `acp-compute.json` for the authority the bundle names,
  reads the worker's identity and seals its key files. `acpctl provision
  pin-worker --identity` on the authority's host pins the worker and
  completes the deployment; `provision.json` carries the role and the
  phase. The one-host `acpctl provision` is unchanged. Run across GCP
  SEV-SNP (Milan) and Azure SEV-SNP (Genoa): C39.

### Changed

- `acpctl` opens audit logs read-only, so verifying an archive leaves its
  hash as the chain recorded it; a mistyped `--audit` path is refused
  rather than created empty.

## [0.5.0] — 2026-10-16

The release that is proven under load and stood up in one command. One
authority served three workers for an hour on real TDX and on real
SEV-SNP — 2429 and 1607 jobs, every one EXACT — and the soak found the
authority keeping about 110 KB of every job it had ever served; the three
retentions are gone, and two more hours on each chip show its private
memory flat at 9–15 MB (C33, C34, KNOWN_ISSUES #18). Sessions run in
parallel (`runtime.max_sessions`), measured on both chips, and the
measurement found the SEV-SNP host's own limit: a burst of attestation
requests waits about 10 s (C32, KNOWN_ISSUES #17). The Return Path wire
is 1.1 — Evidence names its format on the wire as a RATS record — and
either daemon can delegate the appraisal to a RATS Verifier, proven
against a live Veraison with a real SEV-SNP report and with the Verifier
on its own VM over mutual TLS (C30, C31). A new family: an Azure SEV-SNP
Confidential VM without a GPU attests with the chip and the vTPM
(`azure-sev-snp`, C36). The region-loss drill is on record twice — a
primary that goes dark without a word, the model back on an attested H100
in 26 s on silence alone (C35, Drill VII). And `acpctl provision` stands
a deployment up in one command, proven on real SEV-SNP in 10.6 s (C37).
Bundle, audit and policy schemas unchanged; the Return Path wire is 1.1,
so both daemons move together — a 1.0 peer is refused at the first frame,
naming both versions; every new configuration key is optional, and files
sealed by 0.4.x open as before.

### Added

- **`acpctl provision`: one command stands up a deployment.** The
  first-deployment procedure's steps 2 and 3
  (`docs/operator/09_first_deployment.md`) done by the release's own
  binaries from one place: `acp-keygen` writes the key material, both
  daemons' configurations are written for the family named
  (`gcp-sev-snp`, `gcp-tdx`, `azure-sev-snp`, `auto`, or `simulated` for
  development), the AMD chain of the chip's product fetched and verified
  on request, each daemon's `identity` read from the hardware and pinned
  on the other side, the operator's copy of the REST token and the audit
  public key kept under `operator/`, each daemon's key files sealed by its
  own `seal-keys` (the worker seals its own copy of the session sealing
  key, as a worker on another host would), and `provision.json` recording
  what was written and learned — never a secret. Proven in process with a
  stub release and live with the real binaries: the daemons start on what
  it wrote, a job comes back EXACT, the audit log verifies under the key
  it kept. Proven on hardware
  (`scripts/hardware-test/gcp-sev-snp/provision-e2e`, run
  `20261016T222951Z`, C37): on an n2d-standard-4 the command took 10.6 s
  — the Milan chain from KDS, both identities from the chip, eight key
  files sealed to its derived key — and the deployment it wrote served a
  gate job EXACT six seconds after submission, sixteen audit events
  verified under the key it kept.

- **The `azure-sev-snp` provider: an Azure SEV-SNP Confidential VM without
  a GPU attests with the chip and the vTPM (ADR 0025, plan item 4).** The
  paravisor gives an Azure guest no `/dev/sev-guest`: the SNP report is
  issued at boot and kept in the vTPM's NV index as the HCL report, whose
  REPORT_DATA names the vTPM's attestation key, and a TPM quote by that
  key binds a challenger's nonce to it. `azure-cgpu` carried this and
  NVIDIA's tokens; `azure-sev-snp` is this alone, for DCasv5, ECasv5 and
  their kin, and the chip-and-vTPM half is one piece of code for both
  families (`internal/shared/tee/azure_vtpm.go`). One row of every table:
  the factory, the media type
  `application/vnd.vault-genome.azure-sev-snp-evidence` on the wire, the
  vTPM as the sealer (`tpm2`), the capability check; `sagvd`,
  `acp-compute` and `acp-bootstrap` accept it as `tee.provider` and as
  `tee.peer.provider` (the AMD chain of the chip's product, the VCEK
  cache, the TCB floor, `pcr_digests`; no GPU fields), and the cross-cloud
  verifier registry takes it. Runbook:
  `docs/operator/runbooks/real-tee-azure-sev-snp.md`. Proven on hardware
  (`scripts/hardware-test/azure-sev-snp/returnpath-e2e`, run
  `20261016T215807Z` on a `Standard_DC4as_v5` in West Europe, Genoa;
  C36): the handshake 104 ms with 4515 bytes of evidence, the gate job
  EXACT seven seconds after submission, every key file sealed to the
  vTPM, a thief's copy of the sealed files refused off this vTPM, a
  worker of another attestation refused at the handshake by evidence
  type, seventeen audit events verified.

- **A delegated Verifier: `tee.peer.verifier.mode: rats` (ADR 0025, step
  2b).** Either daemon can send the peer's Evidence record to a RATS
  Verifier over Veraison's challenge-response API instead of appraising
  it itself: the session is opened with what the Evidence carries for the
  challenge (the 64-byte REPORT_DATA for SEV-SNP and TDX), the record is
  posted under its media type, the attestation result (an EAR, a compact
  JWS signed ES256) is verified under the Verifier's key on file and
  judged by the policy here — `accept` (affirming; warning on purpose),
  `policy_id`, `submod`. The pin stays the daemon's: the launch
  measurement is read from the message it posted, by its own parser, and
  held against `measurement_path`; the family stays its policy too. The
  admission on the record carries the EAR (`peer_detail.verifier`),
  re-verifiable offline; a refusal carries the Verifier's word, and a
  Verifier that cannot be asked refuses the peer (`verifier_unavailable`).
  The family's own inputs (the AMD chain, Intel's PCS) are not required in
  this mode. `internal/shared/tee/ratstest` is the API as a test double;
  the integration suite runs both daemons against it with the simulated
  family, the rogue contraindicated and the unreachable Verifier refused
  on the record. Runbook: `docs/operator/runbooks/delegated-verifier.md`.
  A Verifier that takes only known callers is answered with a client
  certificate (`client_cert_path`, `client_key_path`). Proven against a
  live Veraison with a real GCP SEV-SNP report — the bench's deployment,
  the `sevsnp` scheme, the report's REPORT_DATA as the session nonce, the
  EAR `affirming` under Veraison's published key, the pin read from the
  report: run `20261016T024628Z`
  ([`runs/veraison-live`](https://github.com/vault-genome/evidence/tree/main/runs/veraison-live), kit `veraison-live`,
  claim C30). And on real SEV-SNP with the Verifier on another VM — the
  bank's topology: Veraison built and deployed natively on a VM of its
  own under the kit's root CA, its verification API on mutual TLS, the
  operator provisioning it with AMD's root and the chip's launch before
  the session; both daemons delegating by name; handshake 145/146 ms
  delegated beside 219/220 ms builtin on the same chip; the job EXACT; the
  EAR on the admission, re-verified offline; a worker of another family,
  a policy naming another appraisal and an unreachable Verifier refused
  on the record: run `20261016T033936Z`
  ([`runs/gcp-sev-snp/returnpath-rats`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp/returnpath-rats), kit
  `returnpath-rats`, claim C31). Both daemons log `handshake_ms` on the
  session-opened line.

- **Sessions in parallel: `runtime.max_sessions`.** The authority
  serves that many Return Path sessions at once (one by default, the
  behaviour until now): every accepted connection takes a session slot
  in its own goroutine; the queue hands each job to exactly one session,
  the audit chain appends under its own lock, each job's flow is its own
  object, and shutdown waits for the sessions in flight. A worker that
  connects while every slot is taken waits up to
  `handshake_timeout_seconds` for one, then is closed before any
  handshake — counted as `sagvd_sessions_refused_total{reason="busy"}`,
  not a trust decision — and dials again after its backoff. New gauges
  `sagvd_sessions_active` and `sagvd_sessions_limit`. Proven in process
  (two sessions inside their jobs while a third waits; the busy refusal
  with the job unaffected) and live (two workers attested at once, two
  jobs EXACT on one verified chain). Measured on real SEV-SNP
  (`scripts/hardware-test/gcp-sev-snp/returnpath-parallel`, run
  `20261016T122044Z`, C32): three workers on one n2d-standard-8, six
  jobs per round, all EXACT — 28.7 s at one session at a time, 17.2 s
  at three (`docs/operator/limits.md`). The run found the chip's own
  limit: a burst of attestation requests on one GCP SEV-SNP guest is
  rate-limited by the host, all but the first answered about 10 s later
  (KNOWN_ISSUES #17). The TDX twin (`gcp-tdx/returnpath-parallel`, run
  `20261016T123114Z`, c3-standard-8): 23.7 s at one, 9.6 s at three,
  no throttling — three sessions at once at 90–165 ms each.

- **The soak: one authority and three workers for an hour on real TDX
  and SEV-SNP** (`scripts/hardware-test/gcp-tdx/returnpath-soak`, run
  `20261016T130106Z`; `gcp-sev-snp/returnpath-soak`, run
  `20261016T130128Z`; C33). 2429 jobs on the c3-standard-8 Trust Domain
  — 40 a minute, steady from the first minute to the last, p50 8.6 s and
  p99 9.3 s from submission to verdict, handshakes p50 94 ms and none
  above half a second — and 1607 on the n2d-standard-8 SEV-SNP guest —
  27 a minute, p50 11.3 s and p99 17.7 s, half of the handshakes held
  1–7 s by the host's throttle (KNOWN_ISSUES #17, now measured over an
  hour). Every job EXACT, no refusal, no handshake failure, no warning in
  any log; 38,864 and 25,712 audit events on one chain each, verified at
  the end in 3.2 s and 2.4 s. The soak found that the authority's memory
  grows about 110 KB for every job served — the in-memory job map keeps
  every finished job's flow and the persistent audit chain keeps every
  sealed event in memory — 16 → 280 MB over the hour, while the workers'
  memory and the authority's descriptors stayed flat (KNOWN_ISSUES #18).
  `docs/operator/limits.md` has the tables; the kit's `summarize.py`
  derives every number from the evidence.

- `scripts/hardware-test/failover-region-loss`: the continuity drill with
  the failure that gives no warning. The primary (GCP SEV-SNP, us-central1)
  switches itself off while it trains — no shutdown, no report, no
  `stopped` — and the operator deletes it; the authority (europe-west4)
  acts on a policy whose only trigger is 15 s without a heartbeat and
  releases the key to the attested Azure H100. The orchestrator records
  Google's status, `lastStopTimestamp`, the deletion and Google's audit log
  for the primary; the authority keeps the audit log file, its public key
  and the primary's last heartbeat for an offline check; `timeline.py`
  merges a run's evidence into one timeline; `VERIFY.md` says how to check
  a run without us. Run `20260930T194321Z`: RTO 25.97 s, RPO 21.01 s, the
  gate EQUIVALENT on the H100; run `20261016T210544Z` on the tree of 16
  October: RTO 26.24 s, RPO 21.00 s, EQUIVALENT again, the model confirmed
  back 5.4 s before Google logged the guest's termination
  (VERIFIABLE-CLAIMS C35, CONTINUITY-DRILL Drill VII).

### Changed

- **Return Path wire 1.1: Evidence names its format (ADR 0025, step
  2a).** The two evidence fields of the handshake (`server_evidence`,
  `client_evidence`) are RATS Conceptual Message Wrapper records
  (RFC 9999 §3.1, the json-record): the media type of the family's
  Evidence, its bytes as base64url, the indicator saying Evidence. The
  configfs-tsm families (SEV-SNP, TDX) send the TSM report ratsd defines
  and Veraison accepts — the kernel's outblob, the auxblob it shows
  beside the report (on SEV-SNP the certificate table the host wrote,
  the VCEK among them; the producers now read it) and the provider's
  name — as `application/vnd.veraison.tsm-report+json`; the other
  families send their bytes under a provisional
  `application/vnd.vault-genome.*` type. A record whose type is not the
  configured peer family's, or a TSM report of another provider, is
  refused by name before any verifier runs; the builtin verifiers read
  the outblob as before. A 1.0 peer is refused at the first frame with
  both versions in the reason. Each side's family is required in the
  handshake configuration (`auto` resolves before it). `sagvd` logs what
  the peer's record carried (`peer_evidence_type`, `peer_evidence_bytes`).
  Proven on hardware, outcome unchanged: SEV-SNP run `20261016T011546Z` (n2d,
  `sev_guest`; the worker's record a TSM report of 7980 bytes — the
  1184-byte report and the host's 4763-byte certificate table inside; session
  opened, gate job EXACT, the rogue simulated worker refused by name
  before any verifier ran: «evidence type
  application/vnd.vault-genome.simulated-evidence, this peer verifier is
  gcp-sev-snp and reads application/vnd.veraison.tsm-report+json»), TDX
  run `20261016T011514Z` (c3, `tdx_guest`; a TSM report of 10704 bytes around the
  8000-byte quote, no auxblob; same outcome) — [`runs/gcp-sev-snp/returnpath-e2e/20261016T011546Z`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp/returnpath-e2e/20261016T011546Z),
  [`runs/gcp-tdx/returnpath-e2e/20261016T011514Z`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-tdx/returnpath-e2e/20261016T011514Z).

### Fixed

- **The authority's memory no longer grows with every job it has served
  (KNOWN_ISSUES #18).** The soak (C33) found about 110 KB retained a
  job. Three things kept every job and are fixed: a finished job leaves
  the queue's memory as soon as the store has its view (`GET
  /v1/jobs/{id}` reads it from disk; a view the store refuses keeps the
  job in memory; without `queue.path` nothing changes and the daemon's
  warning at start says so); the persistent audit chain keeps its tip
  and its length instead of every event — the store gained `Walk` and
  `At`, opening and `Verify` walk the store one event at a time,
  `EventAt` and `Events` read it; the session issuer forgets a session
  once it has been expired for as long as it lived. Proven by the soak
  run for two hours on both chips (C34): the authority's anonymous
  memory 9–15 MB through 4901 jobs on TDX and 3223 on SEV-SNP, every
  one EXACT, where the first soak's rate would have put 540 MB; what
  still grows is the two bbolt files on disk, 48–52 KB a job, which
  nothing rotates yet. The soak kit now snapshots the resident set by
  kind (anonymous, file-backed) and the files' sizes.

- **The metrics wrapper around sagvd's producer dropped the certificate
  table.** `teemetrics.WrapProducer` had no `QuoteWithAux`, so the vault's
  record went on the wire as the report alone; the builtin verifier
  never needed the table (it fetches the VCEK), a delegated Verifier
  does — Veraison answered «evidence missing certificate chain» and the
  worker refused the vault. Found on hardware, fixed with a test; the
  wire now carries the table both ways (7980 bytes each, measured).

## [0.4.3] — 2026-10-16

The release that runs with no route. A host that will be air-gapped
fills its verifiers' caches with `acpctl tee prefetch` while it still has
one and reads their expiry with `acpctl tee cache-status`; the Return
Path then verifies its peers from the cache alone, and refuses, naming
the vendor, when the cache is gone — proven on SEV-SNP and on TDX behind
an egress-deny rule. The release verifies itself without a route too:
every signed file carries a Sigstore bundle in the new format, checked
with a trusted-root file (`--offline` is not that; measured). The job
queue is on disk: a restarted authority admits again what it had
accepted, and a fresh host resumes the job the lost one had in flight,
from the replica (ADR 0026). The daemons take their TEE family from the
kernel (`tee.provider: "auto"`) and seal their key files by what the host
has (`tee.sealer`): the first two steps of ADR 0025, any hardware. Bundle,
audit and policy schemas unchanged; every new configuration key is
optional, and files sealed by earlier releases open as before.

### Added

- The release workflow writes a Sigstore bundle in the new bundle format
  (`<asset>.sigstore.json`) beside each asset's `.sig` + `.cert` pair —
  the signature, the certificate and the Rekor entry in one file — for
  `cosign verify-blob --new-bundle-format --bundle … --trusted-root
  trusted_root.json` on a host with no route at all; 48 signed assets and
  the provenance per release. Rehearsed as `v0.4.3-rc1` and `v0.4.3-rc2`:
  the first showed that `--offline` on cosign 2.6.5 still reaches for the
  TUF mirror and fails without a route; the second's twelve bundles
  verified with the network denied, and on the air-gap drill's guest with
  egress denied. The README, the first-deployment guide, the release
  procedure, the supply-chain page, the disaster-recovery runbook and the
  release-deploy kit give the bundle check beside the pair
  (KNOWN_ISSUES #15 resolved).
- `acpctl tee prefetch --config <daemon config>`: a host that will have no
  route to the hardware vendors fills its peer verifier's caches while it
  has one — the VCEK of its chip from AMD KDS into `tee.peer.vcek_cache_dir`,
  the TCB info of its platform and the QE identity from Intel PCS into
  `tee.peer.pcs_cache_dir` — by verifying its own report as that verifier
  would, pinned to its own measurement; `acpctl tee cache-status --config`
  lists every cached document (VCEKs, PCS documents, the NRAS key set, RIM
  manifests, OCSP answers) with its validity and the earliest expiry, exit
  1 when anything is expired or missing. The air-gap runbook
  (`docs/operator/runbooks/air_gap.md`) says what reaches out, how to fill
  the caches before the route goes, and what the daemons do without them
  (they refuse, naming the vendor); the air-gap drill
  (`scripts/hardware-test/air-gap/`) does it on a SEV-SNP host behind an
  egress-deny rule.
- `tee.sealer` (ADR 0025, step 1b): how a daemon seals its key files to
  its host — `auto` (the TEE's own key where it has one, SEV-SNP's derived
  key; else the host's TPM 2.0; else the simulated key), `tee` (the TEE's
  own key only, refused on TDX and Azure, which have none) or `tpm2` (the
  host's TPM 2.0 through tpm2-tools, whatever the TEE — a vTPM or a
  discrete TPM). Every file `seal-keys` writes names the sealer it was
  made with, bound into the seal, and a file sealed one way is refused as
  another before the sealer is asked; files from before open as they did.
  `seal-keys` and `identity` print the sealer; `acpctl sentinel seal-key`
  names it in the sealed seed. Proven on hardware: the SEV-SNP Return Path
  kit with `VG_SEALER=tpm2` (the guest's vTPM beside the chip's key) and
  the TDX kit with no sealer named (`auto` chose the vTPM); both kits now
  seal both daemons' key files and show a thief with the sealed files
  refused off the TEE, and the unpinned worker refused at the handshake.
- The authority-loss drill replicates the job store (ADR 0026) beside the
  audit log and the genomes, the moment a job is accepted and again when
  it is done, and the runner takes the host away only once the replica
  has the job in flight. Run `20261015T204339Z` on SEV-SNP: the new
  host's `sagvd` admitted the lost job again by itself — the same job id
  and request id, `resumed` on its audit record — and signed it EXACT
  49.1 s after its runtime was ready, 233.5 s from the deletion with the
  host created on demand; the chain ran on from the replica's 81 events
  to 113, verified offline; nothing was resubmitted. The runbook's
  scenario 4, KNOWN_ISSUES #16, C28 and Drill VI say so.
- `tee.provider: "auto"` (ADR 0025, step 1): a daemon on a Linux
  confidential VM takes its family from the kernel's configfs-tsm
  `provider` attribute when the configuration is loaded — `sev_guest`
  runs as `gcp-sev-snp`, `tdx_guest` as `gcp-tdx`, `arm_cca_guest` is
  recognised and refused by name until a producer exists — and names the
  family in its identity, logs and audit records; the start log names the
  kernel's answer. The family names `sev-snp`, `tdx`, `nitro` and
  `sgx-dcap` are accepted wherever a provider is named, beside the names
  this tree has used, which stay the canonical values until the wire
  names the family. A peer's provider cannot be `auto`.
- The authority-loss drill (`scripts/hardware-test/authority-loss`): the
  release authority's host is deleted in the middle of a job on real
  SEV-SNP, and a fresh host becomes the same authority — its key material
  from the operator's safe sealed to the new chip, its escrow key through
  the recovery ceremony, its audit chain continued from the replica — and
  signs the next verdict. Three runs measured: 49–50 s from the host's
  runtime being ready to the first verdict; 236 s, 237 s and 489 s from
  the deletion with the host created on demand (the third on a slow
  package mirror); the job in flight is lost and resubmitted. The
  disaster-recovery runbook's scenario 4 carries the procedure and the
  numbers; KNOWN_ISSUES #16 states what the in-memory queue loses.
- ADR 0025: any hardware. Providers will name evidence formats and
  attestation families — `sev-snp`, `tdx`, `cca`, `nitro`, `sgx-dcap`,
  `azure-sev-snp`, `azure-cgpu`, `tpm2` — not clouds; `tee.provider:
  "auto"` will take the family from the kernel's configfs-tsm; the
  Verifier becomes a RATS role with a built-in and a delegated
  implementation (a CMW on the wire, an EAR appraised against the
  operator's policy, Veraison first); sealing follows what the host has
  (the TEE's key, else a TPM 2.0). The decision and its plan; the first
  step is the next code change.
- The job queue is on disk (ADR 0026): `queue.path` names a bbolt file of
  the daemon's own in which every accepted job is recorded with its
  status, and every finished job with its view. At start, what a previous
  process left queued or in flight is admitted again under the same job
  id and request id — `REQUEST_RECEIVED` on the record with a `resumed`
  detail — and runs; what cannot be admitted again (the bundle gone, the
  request not recorded, `queue.max_resume_attempts` reached) is failed on
  the record with the reason; a job finished before the restart still
  answers `GET /v1/jobs/{id}`. `sagvd_jobs_resumed_total` and
  `sagvd_jobs_resume_failed_total` count it. Proven by an integration
  test that kills `sagvd` with SIGKILL in the middle of a job and
  restarts it. Without `queue.path` the queue is in memory as before, and
  the daemon says so at start.

### Changed

- The package rebuild of the release procedure (§5.4) and of the
  reference-deployment kit names GNU gzip beside GNU tar, and the kit
  stops before the rebuild when the gzip it finds is not GNU's. The
  rehearsal of 0.4.2 repacked the worker package on macOS with Apple's
  gzip and got an identical tar inside a different file: the deflate
  stream is the compressor's, not the archive's.

## [0.4.2] — 2026-10-15

The release that is enough on its own, on the runtime of 0.4.1. A first
deployment needs nothing from the source tree: the key-material helper
`acp-keygen` is the fifth signed, attested binary, the worker package is a
reproducible, signed release asset, and the AMD chain a verifier needs is
fetched by `acpctl tee fetch-amd-chain` and checked against the roots the
binary now pins — ARK-Milan, ARK-Genoa, ARK-Turin (ADR 0024); a chain
that ends anywhere else is refused at start. The reference deployment
takes everything from the release. The hardware kits install every Python
package from hash-pinned locks (the security review's F10 closed), the
Azure kits bind the workload manifest through the vTPM and validate the
SGX chain with Intel's own verifier, branch coverage of the wire contracts
is reported in CI, the first-deployment guide walks an operator through
the reference's numbers, and a Return Path cancellation is reported in the
phase the worker was in.

### Security

- The AMD roots are pinned in the binary (ADR 0024): ARK-Milan, ARK-Genoa
  and ARK-Turin, byte for byte as AMD KDS serves them, with fingerprints
  read from three independent sources. The SEV-SNP and confidential-GPU
  verifiers accepted any self-signed root at the end of the operator's
  `amd_cert_chain_path`; now the chain must end in a pinned root, a wrong
  file is refused when a verifier is constructed and at every
  verification, and `acpctl tee fetch-amd-chain` fetches a product line's
  chain from KDS or a mirror and verifies it the same way before writing
  it. Every recorded run had used AMD's chain from KDS or THIM
  (`docs/security/review-2026-10.md`, F12).

### Added

- `acp-keygen` (`cmd/acp-keygen`): the key-material helper is a release
  binary, built reproducibly, signed and attested like the four daemons —
  the former `deploy/compose/keygen` module, with `-out` required, a
  `-private` mode (0600 files, 0700 directories) and `-version`. The
  worker package ships as a release asset too: `genome-worker-<tag>.tar.gz`
  (`workers/genome`, packed reproducibly with GNU tar from the tagged
  commit's time, packed twice and compared), with its SBOM, its keyless
  signature and its hash in the SLSA provenance. A release has 36 assets.
- `.github/workflows/branch-coverage.yml` (`make branch-coverage`,
  `scripts/branch_coverage.sh`): branch coverage of the wire contracts
  (`internal/contracts/...`), measured by gobco — installed at a commit,
  v1.3.4 — and reported per package and in total in the job summary and as
  an artifact, with the conditions never seen on one side listed. A reading,
  not a gate: no threshold yet (1365 of 1402 branches, 97.4%, on
  2026-10-15). Closes #68; `docs/doctrine/ci-security-policy.md` §8.
- `docs/operator/09_first_deployment.md`: the first deployment of a
  release, step by step against the reference deployment's record
  ([`runs/release-deploy/20261015T014459Z`](https://github.com/vault-genome/evidence/tree/main/runs/release-deploy/20261015T014459Z)) —
  the release verified before it runs, the host chosen among the attested
  ones, the keys sealed in place, the pins from the chips, the refusal of
  an unpinned worker, the gate job and the verified audit log, each with
  the number the reference produced.
- `workers/genome/requirements-cuda.lock` and `requirements-torch-cu126.lock`:
  the CUDA 12.6 libraries the torch cu126 wheel needs, hash-pinned from
  PyPI (the same files NVIDIA publishes on its own index, sha256 equal), and
  the torch cu126 wheel with its triton from the PyTorch cu126 index —
  resolved on Linux x86_64 / CPython 3.12 with pip's `--report`.
- `scripts/hardware-test/release-deploy/`: the reference deployment. One
  command downloads a release's assets, verifies every signature, the SLSA
  provenance and the tag's signature, rebuilds the binaries from the tag
  and requires the hashes to match the released files, then runs the
  Return Path on a fresh SEV-SNP Confidential VM with the released
  daemons — the same guest script as `gcp-sev-snp/returnpath-e2e` — and
  records the verification and the guest's results next to each other.

### Fixed

- `internal/compute/returnpath/server`: cancellation of the job context
  is noticed at each Heartbeat between frames, after a frame the worker
  already sent has been read — a JobAccept that arrived ahead of the
  cancellation is an accept, not a cancelled wait. Before, the check ran
  before every read, so the phase a cancellation was reported in depended
  on scheduling, and `TestServeOneJob_ContextCancelledWhileWaiting` failed
  now and then in CI; the two cases pass 200 times under the race
  detector.

### Changed

- `scripts/hardware-test/release-deploy`: everything the guest runs comes
  from the release — the five binaries and the worker package, every one
  verified (twelve signatures, six provenances, the tag) and rebuilt from
  the tag to the released hashes — and nothing from the source tree; the
  guest fetches the AMD Milan chain from KDS with the released `acpctl`,
  which verifies it against the pinned roots (ADR 0024). The shared guest
  script (`gcp-sev-snp/returnpath-e2e/cvm-returnpath.sh`) provisions with
  `acp-keygen -private`; the kits build `./cmd/acp-keygen`.
- `scripts/hardware-test/azure-sev-snp`: the workload manifest is bound
  through the vTPM — the attestation key the chip's report names (through
  the runtime data in its REPORT_DATA) quotes PCRs 0–14 with SHA-256 of the
  manifest as the qualifying data, and the kit verifies the quote with that
  key; the TPM tools run with sudo and hand their files to the user. Run on
  a DC4as_v5 (Genoa) on 2026-10-15 ([`runs/azure-sev-snp/20261015T042715Z`](https://github.com/vault-genome/evidence/tree/main/runs/azure-sev-snp/20261015T042715Z)): the key
  found at `0x81000003`, the quote `VERIFIED`, both chains PASSED.
- The ten hardware drills ran again on the tree of 0.4.1 (main after #81,
  #82 and #84; 2026-10-15 01:23Z–03:43Z), every one passing with its
  record committed beside the earlier ones and cited by the claims it
  supports: `gpu-exact` (CPU against the L4: float32 1.48e-4, float64
  9.99e-6, top-1 16/16), `integer-door` (0.5B and 7B byte-identical on
  both devices, EXACT at zero tolerance), `gpu-7b` (EXACT on the L4 and
  on the CPU through the integer door), `gcp-failover` (14.26 s, gate
  EXACT, the negatives refused), `failover-negatives` (the eight runs as
  before), `failover-tdx` (11.76 s, EQUIVALENT), `failover-tdx-authority`
  (13.51 s, EQUIVALENT), `azure-cgpu` (capture and Return Path on the H100,
  gate EXACT 16/16), `failover-cgpu` (15.06 s to the H100, EQUIVALENT) and
  `gcp-drill` (the fine-tune sealed inside the SEV-SNP guest, EXACT on the sealing CPU, restored byte-exact on the L4 VM and gated EQUIVALENT there, 1.61e-4).
- `scripts/hardware-test/azure-sgx`: the kit's binding enclave is a release
  enclave (`Debug=0`, created without the debug flag) and `02f` checks the
  MAA token's MRENCLAVE, MRSIGNER, REPORT_DATA and debug flag against the
  quote's own bytes; the kit's QVL caller tries the quote provider's
  collateral before fetching its own. Run on a DC4s_v3 on 2026-10-15
  ([`runs/azure-sgx/20261015T035830Z`](https://github.com/vault-genome/evidence/tree/main/runs/azure-sgx/20261015T035830Z)): attributes `INIT | MODE64BIT`, MAA
  `x-ms-sgx-is-debuggable: false`, five claims OK, `oeverify` two of two;
  the QVL caller still `0xE03A` with the Azure DCAP client. Then the kit's
  quote provider is Intel's QPL configured as Microsoft documents it for
  Azure (the PCK certificate from THIM, the rest of the collateral from
  Intel PCS) and the Azure DCAP client is not installed: in the run of
  04:36Z ([`runs/azure-sgx/20261015T043607Z`](https://github.com/vault-genome/evidence/tree/main/runs/azure-sgx/20261015T043607Z)) the kit's QVL caller validates the
  chain (`SW_HARDENING_NEEDED`, within the collateral's validity) next to
  `oeverify` and MAA; `qpl-selection.txt` there measures five provider
  configurations on one quote.

- The hardware kits install every Python package from the hash-pinned
  locks, each from its own index with `--require-hashes
  --only-binary=:all:`: the drills (`gcp-drill`, `gcp-failover`, `gpu-7b`,
  `gpu-exact`, `integer-door`), the confidential-GPU scripts (`azure-cgpu`,
  `failover-cgpu`) and the Return Path guests (`gcp-sev-snp`, `gcp-tdx`)
  take `requirements-ci.lock` from PyPI, a GPU host adds
  `requirements-cuda.lock`, then the torch wheel for the host alone from
  the PyTorch index that carries it; the runners pack the locks with the
  worker; the Return Path guests log what pip installed. The three
  inference tests and the demo script save Ollama's reply to a file and
  parse it; the AWS Nitro kit's unpinned Python fallback is an error
  (`acpctl` is the verifier). On hardware, 2026-10-15: `gcp-drill`
  ([`runs/gcp-drill/20261015T043402Z`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-drill/20261015T043402Z): EXACT on the SEV-SNP source, EQUIVALENT on
  the L4 and on its CPU), `gcp-sev-snp/returnpath-e2e`
  ([`runs/gcp-sev-snp/returnpath-e2e/20261015T043703Z`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp/returnpath-e2e/20261015T043703Z), `20261015T044521Z`: EXACT 6/6, the audit
  log verified) and `azure-cgpu` ([`runs/azure-cgpu/20261015T043702Z`](https://github.com/vault-genome/evidence/tree/main/runs/azure-cgpu/20261015T043702Z) and
  `-returnpath`: the 7B genome EXACT on the H100 in the capture and over
  the Return Path, the audit log verified). Closes F10 of the security
  review.

## [0.4.1] — 2026-10-15

A hardening and evidence release on the runtime of 0.4.0. Two findings of
the new refusal tables are fixed: the disclosure flow wipes every plaintext
on every exit, and an equivalence verdict is always finite and signable.
The product's statement coverage is 95.5% behind a 90% floor; every commit
certifies the Developer Certificate of Origin; the governance, assurance
case, upgrading guide and a security review are written down. The hardware
kits check every download before it runs, the Azure SEV-SNP kit captures
the report the way Azure exposes it (the vTPM), and the GCP SEV-SNP (Milan),
Azure SEV-SNP (Genoa) and Azure SGX kits each ran end to end on a fresh VM
with the evidence committed; the AWS Nitro kit ran on the release toolchain.

### Security

- The AWS Nitro kit's toolchain is the release's: the parent host installs
  Go 1.27.2 with the tarball checked against its go.dev sha256, the enclave
  image builder (golang 1.27.2-alpine) and runtime (alpine 3.24.2) are
  pinned by digest, and `vsock-attest` builds on current dependencies from
  a committed `go.sum` with `-mod=readonly` (the host's Go environment is
  no longer rewritten with `go env -w`). The helper's indirect
  `golang.org/x/net` 0.10.0 and `golang.org/x/sys` 0.8.0 had carried the 23
  OSV advisories Scorecard reported for the tree — none reachable from the
  helper's code (govulncheck, symbol and binary mode); on `x/net` 0.61.0,
  `x/sys` 0.49.0, `mdlayher/vsock` 1.3.0 and `hf/nsm` 2022-09-30 the module
  carries none. An enclave image built from this tree measures differently
  (PCR0–PCR2) from the May 2026 cohort; the recorded documents stand for
  the tree they name (`scripts/hardware-test/aws-nitro/README.md`).
- The GCP SEV-SNP, Azure SEV-SNP and Azure SGX kits check every download
  before it runs: Go 1.27.2 against its go.dev sha256; the Ollama installer
  against a recorded sha256, no longer piped into a shell; rustup-init
  1.29.1 against its published sha256 with the Rust toolchain at 1.99.0;
  snpguest v0.10.0 by commit, built `--locked`; the Intel SGX and Microsoft
  apt signing keys by fingerprint; Open Enclave 0.19.19 against its package
  sha256; and the MAA verifier's Python from the image's own packages or
  from wheels pinned by hash (`requirements-maa.txt`). The Azure CLI is no
  longer installed on the VMs: the MAA token comes from the managed
  identity through the instance metadata service. The one-command runners
  authenticate Terraform from the signed-in gcloud or az account, honour
  the provider lock instead of upgrading it on every run, and the GCP
  runner moves to the next zone when one has no capacity for the machine
  type. Of review item F10's twenty-one unpinned installs
  (`docs/security/review-2026-10.md`), the ones left are the drills'
  PyTorch wheels and the demo script's Ollama installer.
- The Azure SEV-SNP kit captures the report the way Azure exposes it. Its
  scripts asked `/dev/sev-guest`, which an Azure Confidential VM does not
  have (the kit's README said so; the scripts had never run there). The
  kit now reads the HCL report from the vTPM (NV index 0x1400001), parses
  the layout read on the live VM, refuses a report whose REPORT_DATA is
  not SHA-256(runtime data), records the VCEK Azure THIM serves and
  requires it to equal AMD KDS's, sends MAA the SevSnpVm request the API
  defines, and checks the token's claims against the report. Findings of
  the first end-to-end runs, fixed in both SEV-SNP kits: snpguest reads
  `--report-data` as hex only with a `0x` prefix (the binding check had
  compared characters); the Ollama installer leaves the model store
  unreadable to the login user; Demo 2 selected two "middle" generations;
  a non-interactive ssh session does not read `~/.bashrc`, so the runners
  put the bootstrap's tools on PATH; the Ubuntu 24.04 kernel log is not
  readable without root; checks that piped a multi-line writer into
  `grep -q` could be failed by SIGPIPE under `pipefail`; the GCP evidence
  archive now carries the chain validation; the GCP runner tries the next
  zone when one has no capacity and stops on a chain failure instead of
  calling it a KDS outage.
- The hardware kits' workload manifest names what Demo 1 sealed, as acpctl
  measured it (#83). The GCP SEV-SNP, Azure SEV-SNP and Azure SGX kits wrote
  a manifest whose payload digest was a built-in constant for the Llama 3.2
  3B GGUF — two different constants between kits, and neither the digest of
  what the run sealed — and, on GCP and SGX, bound that manifest into the
  hardware report. Demo 1 now runs before the chain step and writes
  `demo1-inspect.json` (`acpctl genome inspect --json`); the chain step
  takes the payload digest, the sizes, the bundle digest and the sealing
  time from it, names the measurement method in the manifest, and refuses
  to run without the record. On GCP the report's REPORT_DATA binds the
  measured manifest; on Azure SGX the quote's REPORT_DATA and the MAA token
  do; on Azure SEV-SNP the manifest is recorded next to the report, which
  cannot carry a caller's REPORT_DATA.
- A security review (`docs/security/review-2026-10.md`): eleven findings,
  eight closed on the day (the tag-object pin, the Nitro kit's root check,
  the helper module's dependencies, the release token, the site's CSP, the
  threat model's missing backends, the missed quarterly review, the single
  reviewer), three open as tracked items. The threat model now covers
  `gcp-tdx` and `azure-cgpu` with their trust boundaries and threat tables,
  the control-plane decisions since May, marks the kit-only backends, and
  names the next review (2027-01-14).
- The release workflow's token is read-only at the workflow level; the
  build-and-sign job names the write permissions it needs (contents,
  id-token). Rehearsed as `v0.4.1-rc1`: 25 assets, signatures, SBOMs and
  provenance verified, the rehearsal's release deleted and the tag kept;
  the rehearsal rule is §4.1 of the release procedure.

### Added

- Refusal tables for every product package: each validator, decoder, signer,
  state machine, backend seam and command now has a test that walks what it
  must refuse, with the error category and code the doctrine assigns, on the
  captured evidence in the repository (Azure confidential-GPU, TDX and SEV-SNP
  reports) and on generated keys and certificate chains, with the network
  replaced by local test servers. Statement coverage of the product rose from
  83.2% to 95.5% (`make coverage`, 18 109 statements in 78 packages); the
  Phase-2 hardware seams are shown to fail closed until they are wired.

- Every commit certifies the Developer Certificate of Origin 1.1
  (`CONTRIBUTING.md`): a `Signed-off-by` trailer with the author's email,
  checked on every pull request by `scripts/dco_check.sh` in the gate
  (`make dco`); commits before 2026-10-14 are covered by the founders'
  copyright and assignment agreements.
- `GOVERNANCE.md`: the roles and their responsibilities, how decisions are
  made (ADRs, review by both maintainers on governed paths, doctrine tests,
  design documents), who may sign a release, and how the project continues
  within a week without either maintainer. Both founders are organisation
  owners since 2026-10-14.
- `docs/security/assurance_case.md`: why the security requirements are met,
  with the requirements, the five trust boundaries, the design principles
  and where each is applied, the weakness classes and their counters, and
  what the argument does not cover.
- `docs/operator/08_upgrading.md`: what is supported, the compatibility
  ledger release by release, how to move a deployment and how to go back.

### Changed

- The benchmark workflow writes its comparison report to the job summary and
  the run's artifact for every pull request, and posts the sticky comment only
  for pull requests from this repository: a pull request from a fork runs with
  a read-only token, and the comment step used to fail the required `bench`
  check there.

- Every Go, Python and shell file carries the copyright statement of
  `NOTICE` beside its SPDX identifier, and `scripts/license_header_check.sh`
  requires both in all three languages (four scripts had carried no SPDX
  line).
- `make build DEBUG=1` keeps the symbol table and DWARF (no `-s -w`) for a
  debugger or profiler; `-trimpath` and the stamped version stay, so the
  debug build is reproducible like the stripped one, which remains the
  default and the release build.
- The AWS Nitro kit ran on this tree (2026-10-14, one m5.xlarge in
  us-east-2a, EC2-only rights): a production-mode attestation document over
  vsock with PCR0–PCR2 equal to the built image's, the five-certificate chain
  to AWS Nitro Root CA G1, the seal/open/verify round trip, the tamper
  refusal, the chain of six and byte-identical inference; the records are in
  [`runs/aws-nitro/2026-10-14`](https://github.com/vault-genome/evidence/tree/main/runs/aws-nitro/2026-10-14). The kit was made to
  run on this tree: the runner uploads the tree once and calls the scripts
  from it (their paths had resolved to the filesystem root), the instance
  role is optional, the standard Amazon Linux 2023 image is named, the root
  CA is checked by the archive's SHA-256 and the certificate's fingerprint
  (the earlier check compared one with the other and only warned), cbor2 is
  installed by hash, the production capture ends when the enclave does and
  writes the VM identity, and the laptop step derives that identity from
  the instance's records when a capture predates it. The cohort recorded in
  `evidence/` is May 2026; 0.4.0's notes had dated it September.

- The coverage gate's floors rose: the product total from 83% to 90%, and the
  class targets to 90% for wire contracts, operational validation and
  orchestration and 80% for every other product package
  (`scripts/coverage_check.sh`, `scripts/coverage_floors.txt`, policy §8).

## [0.4.0] — 2026-10-14

The runtime underneath the measurements was raised and every measurement
was taken again. Go 1.27.2 closes ten standard-library advisories that
were reachable from this code; the worker's Python runtime goes from torch
2.7.1 / transformers 4.53.2 to 2.14.1 / 5.19.0 and is installed by hash
from two locks, each from its own index; every tool and image CI depends on
is pinned, and the gate's lint and scanners run on builds that can read Go
1.27's export data. Then the hardware kits ran again on the new runtime —
eleven runs on GCP L4s, SEV-SNP and TDX guests and the Azure confidential
H100 — and every record is in the tree beside its September one, every
claim citing both. One defect came out of that and not out of any test:
under transformers 5 the integer door read a config's rotary base with a
silent default and computed the wrong model, exactly, on every device;
the fidelity record showed it, the reader now has no default and the door
checks its tables against the model's own. Bundle format, audit schema and
policy schema: unchanged.

### Security

- Go toolchain raised to 1.27.2 (`go.mod`, every workflow). `govulncheck`
  reported ten vulnerabilities in the standard library reachable from this
  code on go 1.27.0 — GO-2026-6603, 6604, 6605, 6607, 6608, 6610, 6611,
  6612, 6613, 6617 (`net/http`, `net/http/internal/http2`, `net/textproto`,
  `crypto/tls`, `os`) — and three more in the standard library not reached
  (GO-2026-6599, 6600, 6609). All are fixed in go1.27.2; the scan on this
  tree now reports none reachable. `golang.org/x/crypto` v0.57.0 → v0.58.0
  and `github.com/beevik/etree` v1.8.0 → v1.8.1 (`golang.org/x/sys`
  indirect, v0.48.0 → v0.49.0). The one advisory left in the module graph,
  GO-2026-5932 (`golang.org/x/crypto/openpgp`, no fix planned), names a
  package this module does not import (`go mod why` confirms); see
  `docs/dependencies/x-crypto.md`. The gate's osv-scanner step is
  presence-based, as the doctrine's §5 says (`--no-call-analysis=go`: the
  action's container carries a Go older than `go.mod` names and its call
  analysis cannot run there), and ignores that one advisory by id
  (`osv-scanner.toml`, reason on the record, expiring 2027-01-31) under
  the exception §5 now spells out; `make vuln` on the tree's own toolchain
  does the call analysis.
- The worker's Python runtime raised: `torch` 2.7.1 → 2.14.1, `transformers`
  4.53.2 → 5.19.0, `tokenizers` 0.21.2 → 0.23.3, `safetensors` 0.5.3 →
  0.8.0, `numpy` 2.3.1 → 2.5.4 (OSV: 28 advisories against the old pins,
  none against the new; KNOWN_ISSUES #14 records which of them the worker
  could reach, and which measurements still name the old runtime;
  re-measured on it so far: C19, `integer-door` run `20261014T020420Z`,
  and C16, `gpu-7b` run `20261014T022551Z` — the 7B recipe replays bit
  for bit on the L4, and the gate on the host CPU opens at rung 2 through
  the integer door; C6, `gpu-exact` run `20261014T032040Z`, the same
  divergence at the first block and the same integer bytes; and C1–C5,
  `gcp-drill` run `20261014T032714Z`, bit for bit on the SEV-SNP source
  and equivalent on the L4 and the Intel CPU; and C8, C14, C24–C25,
  `gcp-failover` run `20261014T034337Z`, generation 1 restored and gated
  EXACT in 18.69 s with both negatives refused; and C22,
  `failover-negatives` run `20261014T035731Z`, the same seven refusals and
  the one move; and C21, `failover-tdx` run `20261014T041150Z`, the key
  released on Intel's word to a Trust Domain on the current image,
  EQUIVALENT in 20.42 s; and C23, `failover-tdx-authority` run
  `20261014T042457Z`, the authority itself a Trust Domain with its escrow
  key in the vTPM, EQUIVALENT in 20.42 s; and C17, C20 and C26,
  `azure-cgpu` run `20261014T113334Z`, the confidential H100 on the day's
  driver 595.91.07, the 32B genome restored and gated EXACT over the Return
  Path in 238 s; and C18, `failover-cgpu` run `20261014T121030Z`, the
  cross-cloud failover to the H100 under that driver, EQUIVALENT in
  19.86 s — every hardware record now taken on the raised runtime). CI now
  installs the runtime from the hash-pinned locks with `pip
  --require-hashes` — `workers/genome/requirements-ci.lock` from PyPI and
  the torch wheel in `requirements-torch-cpu.lock` from the PyTorch CPU
  index, each from its own `--index-url` (no `--extra-index-url`: no index
  can stand in for another) — every wheel checked against its sha256.
- Workflows: every tool installed in CI is pinned — `govulncheck` v1.9.0,
  `benchstat` and `go-mutesting` by commit, `syft` v1.54.1 through the
  `anchore/sbom-action/download-syft` action pinned by commit (the
  `curl … | sh` of an unversioned install script is gone from the release
  and gate workflows), the Semgrep container by image digest. The
  `security-events: write` permission moved from workflow level to the one
  job that uploads SARIF (CodeQL, Semgrep).

### Fixed

- The integer door read the rotary base as `getattr(cfg, "rope_theta",
  10000.0)`; under transformers 5 the base lives in `rope_parameters`, and
  the door computed Qwen2.5 (base 1 000 000) with the tables of base
  10 000 — the same bytes on every device, so every exactness check
  passed while its fidelity to the float model fell (the integer-door kit
  on the raised runtime, run `20261014T012445Z`: top-1 the same on 13 of
  16 fixtures at 0.5B for 16, max abs err 7.29 for 2.72). The base is now
  read from where the config keeps it and never assumed; a config that
  names none, and scaled, partial or per-layer rotary embeddings, are
  refused; and the door refuses a model whose own rotary module does not
  hold the default tables over that base, one whose projections do not
  have the shape its head counts imply, or one with any layer type but
  full attention. The tests' tiny model carries Qwen2.5's base, and the
  door's tables are checked against the model's. The kit on the raised
  runtime with the fix (run `20261014T020420Z`): the same bytes on the
  Xeon and the L4 at 0.5B and 7B, top-1 16/16 at both sizes, max abs err
  2.70 at 0.5B (September: 2.72) and 0.79 at 7B.

### Added

- `docs/reference/cli.md`: every command and flag of the five binaries,
  generated from their own usage text by `make cli-reference`
  (`scripts/gen_cli_reference.sh`), so the reference cannot drift from
  the code.
- `docs/compliance/openssf-best-practices.md`: where each criterion of the
  OpenSSF Best Practices badge (passing level) is met in this repository.

## [0.3.2] — 2026-09-17

A binary can say which build it is, however it was built. Against 0.3.1,
`go install github.com/vault-genome/vaultgenome-core/cmd/acpctl@v0.3.1`
produces a working binary that answers `acpctl 0.0.0-dev (commit none)` —
the wrong answer from a project whose claim is that you can tell what you
are running and check it against a signed release, and the answer every
reader who follows the README's own install line was given. Behaviour is
otherwise unchanged from 0.3.1; bundle format, audit schema and policy
schema: unchanged.

### Added

- `internal/shared/buildinfo`: the version and commit a binary prints fall
  back to the module version and VCS revision Go already embeds, **only**
  when the Makefile's `-X` stamps are absent. A stamped value always wins,
  so `make build` and the release workflow print exactly what they printed
  before. A pseudo-version or `(devel)` is not surfaced as a version,
  because neither says more than the placeholder; a dirty tree is marked
  `-dirty` rather than hidden. 96.9% covered.

### Changed

- **Dockerfile** takes `VERSION` and `COMMIT` as build arguments, because
  `.dockerignore` excludes `.git` and Go can therefore embed no revision in
  an image build. It still builds without them, and its header documents
  both forms.

  | build path | 0.3.1 | 0.3.2 |
  | - | - | - |
  | `go install …/cmd/acpctl@<tag>` | `0.0.0-dev (commit none)` | `<tag> (commit <sha>)` |
  | `docker build --build-arg VERSION=… --build-arg COMMIT=… .` | `0.0.0-dev (commit none)` | `<tag> (commit <sha>)` |
  | `make build` | `0.0.0-dev (commit <sha>)` | unchanged |

## [0.3.1] — 2026-09-17

The release pipeline's signing step, and nothing else. 0.3.0 is tagged and
the module is served at that version, but its release run stopped at *Sign
binaries*: the actions bump of #33 moved `cosign-installer` to v4, which
installs cosign 3, and cosign 3 writes the Sigstore bundle format by default
and ignores `--output-signature` / `--output-certificate`. 0.3.0 therefore
has no release assets. This release pins cosign 2.6.5, so the assets and the
verification commands documented in README, `docs/security/supply_chain.md`
and the runbooks stay what they were; the move to bundles is tracked in
KNOWN_ISSUES #15 and changes the documented verification commands with it.
The code is 0.3.0's.

### Changed

- `release.yml`: `cosign-release: v2.6.5` pinned on the installer.

### Added

- KNOWN_ISSUES #15: release signatures on cosign 2.x, and the bundle-format
  migration as one release together with the documents.

## [0.3.0] — 2026-09-17

The module moves to the path it is published at. Against 0.2.1,
`go install github.com/vault-genome/vaultgenome-core/cmd/acpctl@v0.2.1`
stops with *module declares its path as: github.com/ai-continuity-platform/core*;
from this release the declared path is the repository's, so `go install` and
`go get` work from the public repository. Import paths change with it, which
under a major version of `0` is a minor version. No behaviour changes: the
binaries are the code of 0.2.1 under the new path. Bundle format, audit schema
and policy schema: unchanged from 0.2.1.

### Changed

- **Module path** `github.com/ai-continuity-platform/core` →
  `github.com/vault-genome/vaultgenome-core`, in `go.mod` and every import;
  the standalone demo keygen module → `…/deploy/compose/keygen`.
- **Every link into the repository that still named the pre-publication
  organisation names this one:** SECURITY.md's private-advisory URL and
  release link, the issue template's contact links, the setup guide's
  `git clone`, the supply-chain download examples, the TAP draft's
  references, `pkg/teeconformance`'s import example, `docs/STATUS.md`.
  The old organisation does not exist on GitHub; each of these was a 404.
- The issue template's discussion links point at this repository's
  Discussions (now enabled), categories *Ideas* and *Q&A*.
- CODE_OF_CONDUCT.md names an enforcement contact instead of the
  placeholder it carried since before the first public release.
- ADR 0003 records the rename beside the module path it names.

### Added

- KNOWN_ISSUES.md: the worker's pinned Python runtime and the advisories
  OSV reports against those pins, why the pins stay until the runtime is
  re-measured, and what `govulncheck` reports for the Go tree.
- `scorecard.yml` accepts an optional `SCORECARD_TOKEN` so the
  Branch-Protection check can read the rules that are set (the default
  token cannot read classic rules); without the secret it uses the default
  token as before.

## [0.2.1] — 2026-09-17

The reference release: the code of 0.2.0 with static binaries that anyone
rebuilds byte for byte from any host with the pinned Go, the post-release
check run from macOS against these artifacts, and the Go modules Dependabot
bumped after 0.2.0.

### Changed

- **Dependencies:** `github.com/beevik/etree` 1.7.0 → 1.8.0,
  `github.com/stretchr/testify` 1.11.1 → 1.12.1, `go.etcd.io/bbolt` 1.3.10
  → 1.5.0 (Dependabot, #26; the gate green); the dependency justifications
  under `docs/dependencies/` no longer carry a version (the version is
  `go.mod`'s). Dependabot opens no pull requests against the worker's
  measured Python runtime.
- **Release binaries are static** (`CGO_ENABLED=0` in the build): they run
  on any linux/amd64 without a libc to match, and anyone rebuilds them byte
  for byte from any host with the pinned Go — the post-release check of
  `docs/operator/05_release_procedure.md` §5 now names the exact command,
  from a git checkout of the tag. Found verifying v0.2.0 from macOS: its
  binaries were built with cgo on the runner, so their rebuild needs
  linux/amd64 with a C toolchain.

## [0.2.0] — 2026-09-17

Two days of hardware, on the record. Since 0.1.0 the worker restores a real
fine-tuned model and the authority judges it (ADR 0013); the nine governed
stages run for every job, each decision on the audit log before it takes
effect (ADR 0014, 0015); the authority's escrow key is made in its own
process and lives only sealed to the chip or, on TDX and the Azure
confidential GPU host, to the guest's vTPM (ADR 0016, 0022), and every
other secret file the daemons read — seeds, the session sealing key, TLS
keys, tokens, the sentinel's seed — is sealed to the host in place
(ADR 0023); the primary's word is bounded by its chip's report (ADR 0017);
Intel TDX and the Azure confidential GPU VM attest on the Return Path
(ADR 0018, 0019); the integer door gives the same bytes on a Xeon and an
L4 (ADR 0020); the H100's attestation report is evaluated by this verifier
— signature, chain, firmware id, every measurement against NVIDIA's signed
manifests, revocation asked of NVIDIA's responder — and what it checked is
on the audit record (ADR 0021). Five continuity drills ran on live
confidential hardware in two clouds (SEV-SNP → SEV-SNP, → Azure H100,
→ Intel TDX; the authority on TDX; eight policies against one attack), and
a 32B model went through the genome path on a confidential H100, gated
EXACT. Claims C13–C26 in VERIFIABLE-CLAIMS.md carry the evidence.

**Compatibility.** The genome v3 bundle format and the audit event
schemas are unchanged; new audit payload fields (`peer_detail`,
`destination_detail`) are optional. New config fields are optional
(`tee.sev_guest_device`, `tee.vtpm_seal_pcrs`, `gpu_policy.revocation`,
`gpu_policy.ocsp_url`, `runtime.max_payload_bytes` as before), and
`gpu_policy.evaluation: "own"` is admitted. Key files may now be sealed
(`vault-genome/sealed-secret/v1`); bare files still load. The Return Path
wire format is unchanged, but its frame cap moved from 16 MiB to 128 MiB:
both ends of a Return Path must run this release or later for a genome
over 16 MiB. The `go` directive is 1.26. Two dependencies were added
(`golang.org/x/crypto`, `github.com/beevik/etree`), both justified under
`docs/dependencies/`.

### Added

- **A 32B model through the genome path on the confidential H100**
  ([C26](VERIFIABLE-CLAIMS.md#c26)) — the Azure kit takes the base model
  from `VG_BASE_REPO` / `VG_BASE_REV`; Qwen/Qwen2.5-32B-Instruct fine-tuned in bfloat16 on the
  H100 NVL, sealed, restored and gated EXACT over the Return Path on the
  same confidential VM ([`runs/azure-cgpu/20260917T020218Z`](https://github.com/vault-genome/evidence/tree/main/runs/azure-cgpu/20260917T020218Z)).
- **The verifier's word on live records from the H100** — the cross-cloud
  drill [`runs/failover-cgpu/20260916T233717Z`](https://github.com/vault-genome/evidence/tree/main/runs/failover-cgpu/20260916T233717Z)
  (GCP SEV-SNP → Azure H100; every secret file sealed on the three
  machines; generation 1 restored on the H100, gate EQUIVALENT, RTO
  25.74 s) carries `destination_detail` on the
  `CROSS_CLOUD_ATTESTATION_VERIFIED` record; the Return Path run
  [`runs/azure-cgpu/20260917T012834Z-returnpath`](https://github.com/vault-genome/evidence/tree/main/runs/azure-cgpu/20260917T012834Z-returnpath)
  carries `peer_detail` on the `TRUST_EVALUATED` record that admitted the
  worker, with the verifier's own evaluation and revocation asked of
  NVIDIA's responder in the handshake (the BROM certificate, the
  Provisioner ICA and the GH100 Identity CA good; the per-GPU leaf not
  served). The cross-cloud kit's
  registry entry now asks for `both`, with revocation, at key release
  (VERIFIABLE-CLAIMS C20).
- **Revocation of the GPU's certificate chain checked with NVIDIA's OCSP
  responder** ([ADR-0021](docs/adr/0021-the-verifiers-own-evaluation-of-the-gpu.md),
  amended) — under `gpu_policy.evaluation` `both` or `own`, the
  verifier's own evaluation asks `http://ocsp.ndis.nvidia.com` (or
  `gpu_policy.ocsp_url`) about each certificate between the GPU's leaf
  and the pinned root, by its issuer, with a nonce; the answer's
  delegated responder certificate is verified under the issuer and its
  OCSP-signing use, the nonce echoed, the answer inside its validity; a
  good answer is cached a day under `rim_cache_dir`. `gpu_policy.revocation:
  "off"` leaves it unchecked, on the record (`revocation_checked`,
  `revocation_good`, `revocation` per certificate in the evaluation).
  NVIDIA's answers for the captured H100 chain are stored as test
  material. `gpu_policy.evaluation: "own"` is admitted by `sagvd`'s
  config validation, as the verifier has admitted it since the
  manifests' signatures were verified. New dependency
  `golang.org/x/crypto` (the `ocsp` package; `docs/dependencies/x-crypto.md`);
  `github.com/beevik/etree`, imported directly since the manifest
  signatures, is recorded on the allowlist (`docs/dependencies/etree.md`).
- **The daemons' TLS keys and tokens sealed to the host too**
  ([ADR-0023](docs/adr/0023-the-daemons-key-files-sealed-to-the-host.md),
  amended) — `sagvd seal-keys` also seals the vault's mTLS server key, the
  cross-cloud transport's client key and the REST API token;
  `acp-compute seal-keys` the worker's mTLS client key; the new
  `acp-bootstrap seal-keys -config` the destination's TLS server key and
  bearer token (with `tee.sev_guest_device` and `tee.vtpm_seal_pcrs` for
  its sealer). Every loader takes the bare file or the sealed one. The
  hardware kits seal all of them before the first start, giving a
  destination on a shared host its own copies first.
- **The sentinel's seed sealed to the primary's chip**
  ([ADR-0023](docs/adr/0023-the-daemons-key-files-sealed-to-the-host.md),
  amended) — `acpctl sentinel seal-key --key SEED --tee gcp-sev-snp` seals
  the sentinel's seed file in place to the primary's TEE under the name
  `sentinel.seed`; `acpctl sentinel identity` and `watch` open the sealed
  file with `--tee`, and refuse it without the TEE or on another host.
  The failover kit seals the seed before the sentinel starts and adds a
  negative: the sealed file taken to the standby's chip does not open.
  Proven in the failover drill (`scripts/hardware-test/gcp-failover`,
  `20260916T231442Z`, VERIFIABLE-CLAIMS C25).
- **The verifier's evaluation of a confidential GPU host is on the audit
  record** ([ADR-0021](docs/adr/0021-the-verifiers-own-evaluation-of-the-gpu.md),
  amended) — a verifier that can say more than a measurement
  (`tee.DetailedVerifier`; the `azure-cgpu` verifier does) puts its detail
  — the chip's product and id, the reported TCB, the vTPM quote's PCR
  selection and digest, each GPU with who vouched for it, the verifier's
  own evaluations check by check — on `TRUST_EVALUATED` as `peer_detail`
  when `sagvd` admits the worker and on `CROSS_CLOUD_ATTESTATION_VERIFIED`
  as `destination_detail` when the authority releases a key to it. Absent
  for verifiers with only a measurement, so other providers' records are
  unchanged. The session-opened log line carries the operator's glance
  (provider, product, PCRs, GPUs, evaluations complete).
- **The daemons' key files sealed to the host**
  ([ADR-0023](docs/adr/0023-the-daemons-key-files-sealed-to-the-host.md))
  — `sagvd seal-keys` and `acp-compute seal-keys` seal, in place, every
  key file the config names (the authority's signing seed, the audit
  seed, the worker's signing seed, the session sealing key) to the host's
  TEE — the chip's derived key on SEV-SNP, the vTPM on TDX and the Azure
  confidential GPU host — as `vault-genome/sealed-secret/v1`, with the
  key's name bound into the AEAD so a file sealed as one key does not open
  as another; the daemons open sealed files at start through the same
  paths. The hardware kits seal before the first start; proven on a SEV-SNP
  host running the failover drill from sealed files
  (`scripts/hardware-test/gcp-failover`, `20260916T212752Z`, VERIFIABLE-CLAIMS C24).
- **The escrow key sealed to the guest's vTPM where the TEE gives no
  sealing key** ([ADR-0022](docs/adr/0022-the-escrow-key-sealed-to-the-vtpm.md))
  — `sagvd` on `gcp-tdx` and `azure-cgpu` seals the escrow key to the
  vTPM: a fresh AES-256 key per seal held by the TPM as a sealed object
  under a policy of this boot's PCRs (`tee.vtpm_seal_pcrs`, default
  sha256:0-14), the plaintext under it with AES-256-GCM; tpm2-tools as
  processes, no TPM library; the recovery ceremony unchanged. Proven on a
  GCP `c3` Trust Domain as the release authority of a failover
  (`scripts/hardware-test/failover-tdx-authority`, `20260916T200841Z`,
  VERIFIABLE-CLAIMS C23): sealed, opened, re-sealed through the ceremony,
  unsealed at start, the model moved (RTO 20.27 s).
- **The manifests' XML signatures verified, and `own` admitted**
  ([ADR-0021](docs/adr/0021-the-verifiers-own-evaluation-of-the-gpu.md),
  amended) — `VerifyRIMSignature` verifies each NVIDIA reference
  manifest's enveloped XML signature (Canonical XML 1.1, ECDSA-SHA384,
  nothing else admitted) under the certificate chained to the pinned
  CoRIM root, with goxmldsig as the canonicaliser
  (`docs/dependencies/goxmldsig.md`); a complete evaluation now includes
  both signatures. `gpu_policy.evaluation: "own"` rests the verdict on
  this verifier's evaluation alone — NVIDIA's tokens not required — and
  holds the policy's model and version pins against the report; the
  secure-boot and debug claims stay NVIDIA-token claims (`both`). The
  GPU's model is named as NVIDIA's tokens name it (`GH100`), from the
  chain's per-model identity CA.
- **The negatives drill** (`scripts/hardware-test/failover-negatives`,
  VERIFIABLE-CLAIMS C22, CONTINUITY-DRILL Drill V) — the failover drill's
  two SEV-SNP machines, one attack, eight operator-signed policies against
  the same compromise report: an expired policy, an RPO bound, a
  quarantine, an operator stop, a foreign standby, a corrupted replica
  bundle, the spent policy again and a stranger's signature. Measured
  (`20260916T191033Z`): seven refusals, each for its own reason — two of them after
  the standby's chip verified — six on one 16-event audit log; the one move
  restores generation 0 EXACT with generation 1 set aside on the record.
- **The continuity drill's TDX leg**
  (`scripts/hardware-test/failover-tdx`, VERIFIABLE-CLAIMS C21) — the
  failover of the drill with the standby a GCP `c3` Intel TDX Trust
  Domain: `acp-bootstrap` as `gcp-tdx`, the authority's registry with the
  `gcp-tdx` destination (Intel PCS cached) beside the primary's SEV-SNP
  anchors, the policy pinning the Trust Domain's measurement. Measured
  (`20260916T181528Z`): RTO 24.09 s, RPO 12.00 s, the clean generation gated
  EQUIVALENT on Intel CPUs against references sealed on AMD (max abs err
  1.45e-4) — float32 is not byte-identical across CPU vendors either.
- **The verifier's own evaluation of the GPU's report**
  ([ADR-0021](docs/adr/0021-the-verifiers-own-evaluation-of-the-gpu.md)) —
  an `azure-cgpu` peer or registry entry with `gpu_policy.evaluation:
  "both"` is accepted only when, beside NVIDIA's signed tokens, this
  verifier's evaluation of the GPU's attestation report is complete: the
  SPDM 1.1 report's structure, nonce and ECDSA P-384 signature under the
  GPU's certificate, the chain to the NVIDIA Device Identity CA pinned in
  the binary, the firmware id in the certificate's DICE extension, and
  every runtime measurement against the driver and VBIOS reference
  manifests fetched from NVIDIA's RIM service (`rim_service_url`,
  `rim_cache_dir`; their chains to the pinned NVIDIA CoRIM signing root,
  their bytes to the service's SHA-256). The evidence envelope carries the
  report and chain (`gpu_evidence`), which the kit's `gpu-token.py` now
  prints beside NRAS's response. `own` is refused: the manifests' XML
  signatures are not verified in this build (KNOWN_ISSUES #1). Proven
  offline on the captured H100 report and manifests
  (`internal/shared/tee/testdata/nvidia`, VERIFIABLE-CLAIMS C20).
- **The integer door for the LoRA worker**
  ([ADR-0020](docs/adr/0020-the-integer-door-for-the-lora-worker.md)) —
  `vg_genome/integer.py` computes the restored model's forward pass in
  integer arithmetic (int8 weights with the delta merged, 14-bit
  activations, `torch._int_mm`, an integer RMSNorm, rotary tables from
  big integers in `fixedmath.py`, an integer exponential for softmax and
  SiLU; every division exact by a device self-test or by long division),
  so the same genome gives the same bytes on any CPU or GPU. `finetune`
  records that door's logits beside the float references
  (`expected_integer`, `fixtures.integer` with the scheme and the
  measured fidelity; `--no-integer-door` leaves them out); `measure
  --door integer [--limit N]` holds the door to them; the door answers a
  request naming `"door": "integer"`, and the in-memory door adds
  `integer_outputs` when the prompts say `"integer": true`. The gate's
  ladder has a third rung for a genome that carries the references —
  `fixed-point`, name `integer`, tolerance zero against its own
  references — in `acp-bootstrap`, `acpctl genome gate` (a second run of
  the door, only when the float doors did not open) and `sagvd`'s gate
  job (the worker is asked for the integer outputs, the budget counts
  them, rung 2 judges them). `scripts/hardware-test/integer-door/` proves
  it on an L4 and its host CPU (run `20260916T164511Z`): byte-identical
  logits CPU↔GPU at 0.5B (16/16) and 7B (16/16 on the GPU, 3/3 on the
  CPU against the GPU's references), the gate EXACT at rung 2 where both
  float doors failed at zero tolerance — VERIFIABLE-CLAIMS C19,
  KNOWN_ISSUES #13.
- **The GPU leg of the failover drill** —
  `scripts/hardware-test/failover-cgpu/`: a model fine-tuned on a GCP
  SEV-SNP primary fails over, under the operator's signed policy, to an
  Azure NCC H100 v5 standby attesting as `azure-cgpu` across the Internet
  (run `20260916T150456Z`): the authority — GCP SEV-SNP, its escrow key
  sealed to its chip — took the primary's attested compromise report,
  verified the standby's chip to AMD's Genoa root, its vTPM's quote against
  the pinned boot (`pcr_digests`) and NVIDIA's tokens for the H100, released
  the key for the last generation sealed before the attack, and confirmed
  the standby's receipt: the genome restored and gated **EQUIVALENT** on the
  H100 (max abs err 1.5e-4), RTO 24.99 s, RPO 12.0 s, five audit events
  verified. VERIFIABLE-CLAIMS C18, `docs/CONTINUITY-DRILL.md` Drill III,
  KNOWN_ISSUES #1 and #12 updated. The kit reuses the failover drill's
  primary; its authority's registry holds both the `azure-cgpu` destination
  and the primary's `gcp-sev-snp` anchors, as runbook 07 requires.
- **A bfloat16 tolerance the operator signs for.** `sagvd`'s
  `genome.gate.bfloat16 {atol, rtol}` is the tolerance a genome whose
  recipe computed in bfloat16 is held to — chosen by the genome's
  `recipe.dtype`, part of the policy version every session is pinned to,
  absent by default (a bfloat16 genome is then held to the float32
  tolerance, as before). `internal/genome/lora` reads the recipe's
  `device` and `dtype`.
- **The vTPM's boot, pinned; a destination by IP, named.** An `azure-cgpu`
  peer or registry entry takes `pcr_digests` — the digest over the quoted
  PCRs, printed by `identity` as `vtpm.pcr_digest_hex` — so what the vTPM
  measured of the boot is policed and not only recorded; the transport TLS
  client takes `server_name` for a destination whose certificate does not
  name the host of its URL.
- **A confidential GPU worker on Azure**
  ([ADR-0019](docs/adr/0019-a-confidential-gpu-worker-on-azure.md)) —
  `tee.provider: "azure-cgpu"` for `sagvd`, `acp-compute` and
  `acp-bootstrap`, `azure-cgpu` peers and verifier-registry entries. On an
  Azure NCC H100 v5 (AMD SEV-SNP under the paravisor, an H100 in
  confidential-computing mode) the producer reads the SEV-SNP report from
  the vTPM's HCL report, quotes the PCRs with the vTPM's attestation key
  and `SHA-256(nonce)` in `extraData` (tpm2-tools), and runs
  `gpu_attest_command` for NVIDIA's signed attestation tokens under the same
  value; the verifier takes the report to AMD for the chip's product
  (Genoa), checks `REPORT_DATA` names the runtime data and the quote
  verifies under the key it carries, verifies NVIDIA's tokens ES384 under
  NVIDIA's key set (`nras_jwks_url`, `nras_cache_dir`) and applies
  `gpu_policy` (secure boot, no debug, signed manifests, matched
  measurements, pinned model/driver/VBIOS). No sealer.
  `scripts/hardware-test/azure-cgpu/` captures a genuine machine and runs
  the Return Path on it with the 7B genome on the H100 (VERIFIABLE-CLAIMS
  C17). AMD KDS fetches are product-aware (`realAMDKDSGetVCEKFor`).
- **The recipe names its device and dtype** — `python -m vg_genome finetune
  --device cuda --dtype bfloat16` trains the adapter on a GPU with the base
  in bfloat16 (the adapter stays float32, and so does every measurement);
  the genome's recipe records `device` and `dtype`, the fixtures are recorded
  on the device that trained, and the door, `measure` and `replay` restore the
  base in the recipe's dtype (`--dtype` overrides it for a measurement off
  the pinned runtime). A genome that predates the fields restores in float32.
  `scripts/hardware-test/gpu-7b/` takes Qwen2.5-7B-Instruct through the
  genome path on one NVIDIA L4 (run `20260916T043622Z`: a 10 MB genome,
  EXACT on the pinned GPU, the recipe replaying bit for bit, and the float
  door failing closed across devices in bfloat16 while the answers stay the
  same — VERIFIABLE-CLAIMS C16, KNOWN_ISSUES #13).
- **Intel TDX on the Return Path**
  ([ADR-0018](docs/adr/0018-intel-tdx-on-the-return-path.md)) —
  `tee.provider: "gcp-tdx"` for `sagvd`, `acp-compute` and `acp-bootstrap`,
  `tee.peer.provider: "gcp-tdx"` and `gcp-tdx` entries in the cross-cloud
  verifier registry. The producer quotes through configfs-tsm (`tdx_guest`)
  with the challenge in REPORTDATA and reports as its 48-byte measurement the
  SHA-384 of MRTD and RTMR0..3. The verifier chains the quote's PCK
  certificates to the pinned Intel SGX Root CA, checks the attestation key's
  and the PCK leaf's signatures and the QE report's binding of the key,
  fetches Intel's TCB info and QE identity from Intel PCS (`pcs_url`;
  `pcs_cache_dir` keeps them between runs) and verifies their signatures
  before reading them, evaluates the platform, TDX-module and QE TCB
  statuses (`acceptable_tcb_statuses`: `UpToDate` by default, hardening
  statuses by choice, `OutOfDate` and `Revoked` never), refuses a debuggable
  TD, binds the nonce and pins the measurement. No TDX sealer: an escrow key
  cannot be sealed to a TDX host. `sagvd identity` and `acp-compute
  identity` print the MRTD and RTMRs a TDX measurement is made of.
  `scripts/hardware-test/gcp-tdx/capture/` holds a genuine c3 quote with
  Intel's documents, which the verifier's tests run against;
  `scripts/hardware-test/gcp-tdx/returnpath-e2e/` runs both daemons on one
  Trust Domain.
- **The escrow key is sealed to the release host's TEE**
  ([ADR-0016](docs/adr/0016-escrow-key-sealed-to-the-release-host.md)) —
  the SEV-SNP sealer is real: a key the firmware derives for this chip,
  launch measurement and guest policy (`SNP_GET_DERIVED_KEY` on
  `/dev/sev-guest`, pure Go), expanded with a label of its own, AES-256-GCM,
  derived for every call and never stored. `sagvd escrow-provision` makes
  the authority's escrow key inside its own process and writes it only
  sealed (`vault-genome/sealed-escrow-key/v1`), with `-recovery-to` wrapped
  to the operator's recovery key (`vault-genome/escrow-recovery/v1`); `-stdin`
  re-seals a recovered key on a new host. `acpctl escrow recovery-keygen`
  and `acpctl escrow recover` are the operator's side. `sagvd` unseals the
  key in memory at start and refuses a plaintext `key_escrow_path` on a
  hardware TEE; `sagvd identity` prints `key_escrow_storage`. Config:
  `tee.sev_guest_device`.
- **Limits on the primary's word**
  ([ADR-0017](docs/adr/0017-limits-on-the-primarys-word.md)) — the sentinel
  attests every record it writes with the primary's TEE
  (`acpctl sentinel watch --tee`, records carry `attestation`), and
  `acpctl sentinel identity` prints what the operator pins. The failover
  policy pins the primary (`primary.kind`, `primary.measurements`,
  `primary.attestor_public_key` for a simulated one; `acpctl failover issue
  --primary-kind --primary-measurement --primary-attestor-pub`): a record
  without a verifying report at a pinned measurement is ignored, so a stolen
  seed off the chip is silence. `triggers.stopped_grace_seconds`
  (`--stopped-grace`) bounds how long `stopped` stands the authority down;
  overdue, it is the trigger `stopped-overdue`. The executor restores
  nothing past the generation the trigger's record names and declines an
  outbox that contradicts it. `FAILOVER_DECIDED` and the report carry
  `primary_measurement_hex`; the report lists `ignored` records.
- The failover drill kit (`scripts/hardware-test/gcp-failover`) runs the
  authority on SEV-SNP with its escrow key sealed to the chip, the recovery
  ceremony, the primary attesting with its chip, and a rogue sentinel with
  the stolen seed on the standby's chip, declined.
- **One binary drives the nine stages**
  ([ADR-0015](docs/adr/0015-one-binary-drives-the-nine-stages.md)) — `sagvd`
  takes every gate job through the flow with the library's own
  decision-makers: `intake` (a RecoveryRequest, admitted once), `trust`
  (the operator's stop list, the policy profile, the attested worker →
  a signed `AttestationResult`), the session issuer, the staged disclosure
  sequencer (the genome's model side sealed to the session, one signed
  envelope per component), a signed `ReconstructionJobManifest`, the
  candidate, the validation service (six operational sub-checks over the
  job's own artifacts, plus the gate on two dimensions — top-1 agreement
  and the determinism ladder), and a signed `ReleaseDecision` citing its
  `RELEASE_DECIDED` event; a refusal closes the session through the
  incident service. `orchestration.Authority`/`Flow`/`Machine` drive it;
  every transition is the table's. `GET /v1/jobs/{id}` shows the flow's
  state, transitions and signed artifacts; `POST /v1/jobs` accepts
  `request_id`, `policy_profile`, `requester_identity`, `contour` and
  returns `request_id` and `state`. Config: `operator_stop` (the stop list
  trust consults for gate jobs), `runtime.evidence_max_age_seconds`;
  `sagvd identity` prints `policy_version` and `policy_profiles`; metric
  `sagvd_release_decisions_total{decision}`.
- `internal/validation/equivalence.Top1Agreement` — the semantic question
  a restored model can answer: the same top-1 at every reference position.
- **The Return Path on the record, and on hardware**
  ([ADR-0014](docs/adr/0014-return-path-on-the-record-and-on-hardware.md)) —
  `sagvd` keeps a Return Path audit log (`audit.log_path`, signed with
  `keys.audit_signing`, verified end to end at start, required with gate
  jobs): a job accepted, a peer refused or a worker admitted, a candidate
  received, the gate's dimensions, findings and verdict, a session ended —
  each on the record **before** it takes effect, and a log that cannot take
  the record stops the decision (`audit_unavailable`). Existing audit kinds,
  no schema bump; payloads `vault-genome/returnpath-audit/v1`;
  `acpctl audit verify` checks the log under the key `sagvd identity`
  prints; `sagvd_audit_events_total{kind}`. `sagvd` and `acp-compute` attest
  with AMD SEV-SNP (`tee.provider: "gcp-sev-snp"`, reports through
  configfs-tsm) and pin a SEV-SNP peer by its 48-byte launch measurement and
  the AMD chain (`tee.peer.provider`, `amd_cert_chain_path`, `vcek_cache_dir`,
  `amd_kds_url`, `min_reported_tcb`); the simulated backend stays, explicit.
  `acp-compute identity` prints the worker's signing key, provider and
  measurement. Run on a GCP SEV-SNP Confidential VM with the shipping
  binaries and the real `vg_genome` door
  (`scripts/hardware-test/gcp-sev-snp/returnpath-e2e/`).
- **The worker restores the genome** ([ADR-0013](docs/adr/0013-worker-restores-the-genome.md))
  — a job on `sagvd`'s REST API names a sealed model genome in
  `genome.bundle_dir`; `sagvd` opens it (key file, or escrow envelope opened
  with `genome.key_escrow_path`), keeps the fixtures' references, and ships
  the model side — `genome.json`, the LoRA adapter, the fixtures' prompts —
  sealed component by component over the Return Path behind a descriptor
  (`internal/genome/gatejob`). `acp-compute` restores the model in memory
  through the `vg_genome` door (`python -m vg_genome door --stdin-genome`) and
  answers the prompts; `sagvd` holds the answers to the references through the
  determinism ladder and records the verdict on the job, signed by the
  authority (`gate` on `GET /v1/jobs/{id}`; `sagvd_gate_verdicts_total{level}`).
  Live over mutual TLS in `test/integration`; with the real fine-tune and real
  torch in the `genome-worker` workflow.
- `acp-compute` configuration section `genome.door` (`command`, `env`,
  `timeout_seconds`); `sagvd` configuration section `genome` (`bundle_dir`,
  `key_escrow_path`, `gate`).
- **[VERIFIABLE-CLAIMS.md](VERIFIABLE-CLAIMS.md)** — every public claim mapped
  to the evidence file that proves it and the command that reproduces it,
  including an explicit *What we do not claim* section.
- **[docs/CONTINUITY-DRILL.md](docs/CONTINUITY-DRILL.md)** — the two hardware
  drills as one narrative, with the measured numbers.
- **[NOTICE](NOTICE)** — copyright, licence scope and third-party attribution.
- **[COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)** — the dual-licensing offer,
  with a public commitment that the AGPL build and the commercial build are the
  same code, and that the ADR-0012 safety invariants are not negotiable for any
  customer.
- **[MAINTAINERS.md](MAINTAINERS.md)** — both founders, their roles, and where
  release authority is pinned.
- This changelog.

### Fixed

- The failover drills' scripts no longer mark a good run as failed: the
  primary waited for the sentinel's expected exit 3 under `set +e`, which
  does not silence bash's ERR trap, so the trap wrote a FAILED marker
  beside the DONE one (`scripts/hardware-test/gcp-failover/primary.sh`;
  the same for the standby's negative check in `standby.sh`, and the
  primary's outbox push loop no longer inherits the trap). Seen in the
  TDX leg's first two runs, whose failovers had succeeded.
- **The Azure onboarding kits pinned the wrong NVIDIA userspace.**
  `scripts/hardware-test/azure-cgpu/run.sh` (and the new
  `failover-cgpu/run.sh`) read the signed modules' version bound with
  `apt-cache depends`, which prints no versions; the bound came back empty
  and the newer userspace in noble-updates got pinned, which the modules
  refuse. The bound is now read from `apt-cache show`.
- **`sagvd`'s verifier registry takes `azure-cgpu` entries.** ADR 0019 and
  its runbook said it did; the loader had no case and refused the
  provider. It takes the AMD fields (the Genoa chain), `nras_jwks_url`,
  `nras_cache_dir`, `gpu_policy` and `pcr_digests` now.

- **No test is skipped.** The eight `t.Skip("KNOWN: …")` tests run again,
  each for its real reason (KNOWN_ISSUES, "The eight that were skipped"):
  the in-memory witness log stamped every signed tree head with its clock,
  so a log whose entries carried timestamps ahead of the clock issued heads
  that predated what they covered and its own receipts failed the receipt
  contract — a head is now stamped no earlier than the newest entry it
  covers; `ContinuityProof.Verify(nil)` dereferenced the nil resolver — every
  contract's `VerifySignature` now refuses a nil resolver as Structural;
  the witness fixtures stamped heads before the entries they covered; and
  the tampered-STH test tampers as an adversary would, with the all-zero
  hash named as the Structural refusal the shape rules make it.

### Changed

- **Every GitHub Action pinned by commit SHA**, the version kept as a comment
  and Dependabot keeping both current; the SLSA generator stays on its tag by
  design (`slsa-verifier` checks the builder id against the tag). The
  OpenSSF Scorecard workflow and Dependabot were added in this release.
- **Every product package meets its coverage target** — `cmd/acp-compute`
  (58% → 82%: the daemon's entry point run to a signalled stop, TLS to the
  vault verified and refused under another CA, the metric outcome of each
  error category), the Return Path client and server (69% and 65% → 87%
  and 81%: the refusals of both sessions driven from a raw peer —
  heartbeats out of turn, error envelopes, shutdowns before the job,
  frames of the wrong type, a reject, an accept for another manifest, an
  output bound to another session — and the worker's own reject on the
  wire for material it cannot open or a door that does not open), and the
  five contracts packages below 80% (every shape rule of their validators,
  what their signature verifiers refuse, the validation result's canonical
  bytes). `scripts/coverage_floors.txt` keeps only the total: no package
  is below its class target any more.
- **The documents say what is shipped.** Where the operator runbooks, the
  threat model, the positioning matrix, the supply-chain and compliance
  documents and the reference designs still said "Phase 2", "scaffolding"
  or "simulated only" of things that have since run on hardware — the
  SEV-SNP sealer, the three hardware backends, SBOM and cosign in the
  release, CodeQL and Semgrep in CI, `acpctl lineage` — they now say what
  is, with pointers to the evidence; what is still not done (Nitro, SGX,
  hermetic builds, two-party review, a pen-test, fuzzing) says so.

- `key_escrow_path` (`genome`, `crosscloud`) names the sealed escrow key
  `sagvd escrow-provision` writes; a raw 32-byte key from
  `acpctl escrow keygen` is accepted under `tee.insecure_simulation` only.
- `sagvd failover` loads the authority's keys, the escrow key among them,
  before it watches, so a key that will not open on this host is known
  before any trigger.
- The executor's choice of genome is bounded by the trigger record's last
  word (ADR 0017): generations after it are set aside.
- `acpctl recover` takes the 48-byte SEV-SNP launch measurement for a
  `gcp-sev-snp` envelope, as the chip reports it (it demanded 32 bytes).

- **`release_decision` is schema v2:** `ReasonTrustDenied` and an
  `attestation_id` field, so a denial at Trust Admission is a signed,
  recorded decision without a session. A v1 decision is a valid v2 decision.
- **`validation/service` records evaluated dimensions:**
  `ValidateInputs.Evaluated` carries semantic and behavioral verdicts from an
  evaluator that ran the model, with its name and detail in the
  `VALIDATION_DIMENSION_EVALUATED` payload.
- **`POST /v1/jobs` returns `request_id` and `state`, not
  `manifest_id`/`session_id`:** the session and the manifest are issued when a
  worker is admitted, and the job view carries them then. The Return Path
  audit payloads of a gate job are the flow's (`vault-genome/orchestration-audit/v1`)
  and the services'; the daemon's own `returnpath-audit/v1` payloads remain
  for refusals before a flow exists.
- **`acpctl audit query --json` embeds each event's payload** (`payload`, or
  `payload_base64` when it is not JSON), so a reader sees the decision's
  fields without a second tool.
- **`sagvd` and `acp-compute` name their TEE.** `tee.provider` and
  `tee.peer.provider` default to `simulated`, which still needs
  `tee.insecure_simulation: true`; a SEV-SNP pin without the AMD chain, or a
  simulated pin with one, is refused at start.
- **`POST /v1/jobs` names a genome instead of carrying a payload.** The body is
  `{"genome": {"bundle", "key_file"}, "deadline_seconds_from_now"}`;
  `manifest_id`, `session_id`, `expected_output_kind`,
  `expected_output_max_bytes` and `payload_base64` are gone from the request
  and the first three come back in the response, named by the authority. A
  job's output kind is always `bytes/fixed-length` and its size budget the
  exact size of the answer.
- `acp-compute` refuses to start without `genome.door.command`; there is no
  backend to fall back to.
- **[LICENSE](LICENSE) now carries the verbatim GNU AGPL-3.0 text.** It
  previously held only a short-form notice plus a scaffold note, so licence
  detection reported `NOASSERTION` and the repository appeared unlicensed to
  automated tooling. The licence itself is unchanged: AGPL-3.0-or-later, as it
  has been since [ADR-0003](docs/adr/0003-agpl-commercial-dual-licensing.md).
- **[`.github/CODEOWNERS`](.github/CODEOWNERS) now binds.** It previously listed
  placeholder handles that do not exist on GitHub, and prefixed every path with
  `/core/` although the repository root *is* `core` — so every rule was silently
  ignored and no file had an owner. Real handles, repository-relative paths, and
  the governance surfaces added since (failover, revocation, reconstruction,
  the claims documents).
- The repository description no longer says *"byte-exact regeneration of AI
  models across hardware"*. Our own measurement
  ([C6](VERIFIABLE-CLAIMS.md#c6)) shows byte-identical float inference across
  CPU and GPU is not achievable; the accurate ladder is EXACT on the pinned
  runtime, EQUIVALENT across devices with the error measured.

### Removed

- **The 40-probe byte-statistics library** (`internal/validation/behavioral/probes`)
  — it computed statistics on a raw blob, nothing imported it, and it could
  be mistaken for a behavioral evaluation of the model; the equivalence
  gate over a genome's fixtures is that evaluation (ADR 0011, 0013, 0015).
  KNOWN_ISSUES #3 is resolved by its removal.
- The placeholder reconstruction backends: the byte-level order-3 Markov
  chain (`internal/compute/worker/generative.go`) is deleted, and the SHA-256
  expansion (`reconstruction.go`) is no longer built into any binary — it
  remains a test fixture behind the frozen R-11 interface. KNOWN_ISSUES #2 is
  resolved; the skipped `TestGenerative_PartialGenomeDegradation` is gone with
  its backend.

## [0.1.0] — 2026-09-14

First public release. Four signed binaries (`sagvd`, `acpctl`,
`acp-bootstrap`, `acp-compute`) with cosign signatures and certificates, SPDX
SBOMs and SLSA provenance. Stage E, MVP maturity.

### Added

- **Genome v3 bundle format** — `magic ‖ header ‖ nonce prefix ‖ AES-256-GCM
  segments`, sealed under a fresh key that is not in the file, escrowed to the
  release authority at seal time. `acpctl genome seal / rewind / chain / verify`.
- **Attested self-restore across clouds** ([ADR-0011](docs/adr/0011-genome-v3-and-attested-self-restore.md))
  — the authority releases a genome's key only to an attested, allow-listed
  destination TEE; the destination restores the genome itself and signs a
  receipt with its TEE; the source verifies the receipt before recording the
  restore (`sagvd crosscloud-confirm`).
- **Sentinel and policy-driven failover** ([ADR-0012](docs/adr/0012-sentinel-and-policy-driven-failover.md))
  — `acpctl sentinel watch` checks tripwires before sealing each new generation
  with its key escrowed, and signs heartbeats; `sagvd failover` moves the last
  clean genome to the one standby an operator signed for in advance. One policy
  serial authorises at most one move; the operator stop list overrides any
  policy. Audit schema v6 adds `FAILOVER_DECIDED`, emitted before any key moves.
- **Equivalence gate and determinism ladder** ([ADR-0008](docs/adr/0008-equivalence-gate.md))
  — a signed EXACT / EQUIVALENT / FAIL verdict over sealed reference fixtures,
  trying `pinned-replay` first and falling through to `native-float` with the
  error measured, or failing closed.
- **Operator stop and recorded refusals** ([ADR-0010](docs/adr/0010-operator-stop-and-recorded-refusals.md))
  — a global halt that overrides every policy, with refusals written to the
  audit chain.
- **Real AMD SEV-SNP attestation**, verified to AMD ARK-Milan, on GCP and Azure.
- **Hardware drills** — [`gcp-drill`](scripts/hardware-test/gcp-drill) (fine-tune
  in a TEE, restore on L4 and Intel CPU),
  [`gcp-failover`](scripts/hardware-test/gcp-failover) (two SEV-SNP VMs,
  intrusion → failover), [`gpu-exact`](scripts/hardware-test/gpu-exact)
  (where CPU↔GPU float divergence enters a real model). Each boots its own VMs
  and deletes them on exit, including on failure.
- **Supply chain** — reproducible builds, syft SBOM, cosign keyless signing,
  SLSA generic provenance, and a release workflow that refuses any tag not
  signed by a key pinned on the default branch.
- **`vault-gate`** — 18 CI sub-checks, eleven doctrine invariants asserted as
  tests, and a coverage ratchet whose floors only rise.
- `acp-demo` — the cross-hardware regeneration demonstration in one command, no
  cloud and no TEE hardware required.

### Known limits at 0.1.0

Measured at 0.5B scale on CPU TEEs only; no attested GPU destinations; SEV-SNP
only (no TDX, Nitro or SGX verifier); `acp-compute`'s reconstruction backend is
a labelled placeholder; receive-side self-bootstrapping deferred to V2; no
external security review. See [KNOWN_ISSUES.md](KNOWN_ISSUES.md) and
[What we do not claim](VERIFIABLE-CLAIMS.md#what-we-do-not-claim).

[Unreleased]: https://github.com/vault-genome/vaultgenome-core/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/vault-genome/vaultgenome-core/releases/tag/v0.1.0
