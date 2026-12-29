# Failover: sentinel, policy, executor

This page sets up the failover path. When the machine that runs a model is
attacked, or dies, the model comes back on a standby chosen in advance, from the
last genome sealed while that machine could still be trusted. It builds on
[06 — cross-cloud restore](06_cross_cloud_restore.md). A model that goes from
server to server with no signature between is [11 — a fleet](11_fleet.md), with
the same custodians. The limits:
[one standby](../../KNOWN_ISSUES.md#one-standby),
[custodians](../../KNOWN_ISSUES.md#custodians).

| Machine | Runs | Holds |
| - | - | - |
| Primary | the workload, `acpctl sentinel watch --tee …` | the sentinel seed; its TEE; the model's state; no genome key |
| Release authority | `sagvd failover` | the escrow key sealed to its TEE, the audit log, the operator's public key, the failover policy |
| Standby | `acp-bootstrap` with `genome` configured | a replica of the primary's outbox (ciphertext) |
| Operator's machine | `acpctl stop … / failover … / escrow recovery-keygen` | the operator seed and the escrow recovery seed (never on the release host) |

Sections 1 to 4 come before a failover, 5 during it, 6 to 8 after. Design: ADRs
[0012](../adr/0012-sentinel-and-policy-driven-failover.md),
[0016](../adr/0016-escrow-key-sealed-to-the-release-host.md),
[0017](../adr/0017-limits-on-the-primarys-word.md),
[0041](../adr/0041-a-standby-goes-on-by-itself.md),
[0042](../adr/0042-the-authority-is-a-set-of-custodians.md),
[0043](../adr/0043-the-sentinels-arming-is-on-the-record.md).

## 1. Keys

```bash
# Operator, once; the same key signs stop lists (06):
acpctl stop keygen --out operator.seed --pub operator.pem
acpctl escrow recovery-keygen --out recovery.seed --pub recovery.pem   # --suite for a fips or cnsa deployment
# Release authority, once; sealers pin the public half of its escrow key:
sagvd escrow-provision -config sagvd.json -out /etc/acp/secrets/sagvd/escrow.sealed -pub escrow.pem \
  -recovery-to recovery.pem -recovery-out /etc/acp/secrets/sagvd/escrow.recovery
# Now name escrow.sealed in sagvd.json, as crosscloud.key_escrow_path. Give escrow.pem to the primary.
sagvd identity -config sagvd.json      # key_escrow_public_key_pem is the same key
sagvd seal-keys -config sagvd.json     # its seeds, TLS keys and REST token, sealed in place
# Primary; the operator pins both:
acpctl sentinel keygen --out /etc/acp/secrets/sentinel.seed --pub sentinel.pem
acpctl sentinel identity --tee gcp-sev-snp --key /etc/acp/secrets/sentinel.seed   # measurement_hex: pin it in the policy
acpctl sentinel seal-key --key /etc/acp/secrets/sentinel.seed --tee gcp-sev-snp
# A standby that goes on by itself (§2), on the standby:
acpctl sentinel keygen --out /etc/acp/secrets/sentinel.seed --pub standby-sentinel.pem
acpctl sentinel identity --tee gcp-sev-snp --key /etc/acp/secrets/sentinel.seed   # for --standby-sentinel-measurement
acpctl sentinel seal-key --key /etc/acp/secrets/sentinel.seed --tee gcp-sev-snp
```

After `seal-key` the seed opens only with the same `--tee` on this chip. Seal it
once the operator has pinned the public key and the measurement; a new chip or a
new image needs a new key.

`sagvd failover` refuses to run without `crosscloud.key_escrow_path`, and
unseals the key at start. After a move to another chip, re-seal from the
recovery envelope first (06).

## 2. The standby

Configure `acp-bootstrap` as in [06](06_cross_cloud_restore.md), with a required
gate and `bundle_dir` at the replica of the primary's outbox:

```json
"genome": {
  "bundle_dir": "/var/lib/acp/outbox-replica",
  "restore_dir": "/var/lib/acp/restored",
  "rescan_seconds": 2,
  "gate": { "command": ["/opt/vg/bin/python", "-m", "vg_genome", "door", "--genome", "{genome}", "--base", "/opt/base", "--device", "auto"],
            "env": ["PYTHONPATH=/opt/worker"], "atol": 0.01, "rtol": 0.001, "required": true }
}
```

Print its identity (`acp-bootstrap identity -config …`), seal its TLS key and
token (`acp-bootstrap seal-keys -config …`; give it its own copies first on a
host shared with the authority), and allow-list its measurement on the
authority.

### A standby that goes on by itself

One section more in `genome` starts what runs there after a restore
([ADR 0041](../adr/0041-a-standby-goes-on-by-itself.md)):

```json
"after_restore": { "command": ["/usr/local/bin/go-on", "{genome}", "{bundle}", "{generation}"],
                   "env": ["KEY=VALUE"], "timeout_seconds": 60 }
```

Once the gate has passed and the receipt is signed, `acp-bootstrap` runs this
command of yours once, with the restored tree, its bundle and its generation. It
typically starts:

- training from the restored genome (`vg-genome finetune --continue`, §6);
- the standby's own sentinel on the directory training writes, with the key of
  §1 and an outbox of its own that you replicate to the authority:
  `acpctl sentinel watch … --parent {bundle} --tee gcp-sev-snp`;
- the model's answers (`vg-genome answer`, `workers/genome/README.md`).

It needs `gate.required`. A restore that failed, or whose gate said FAIL, runs
nothing. One that failed leaves nothing of its key under `restore_dir` either;
one whose gate said FAIL is signed for as such, and its tree stays. At start the
daemon removes a tree whose restore did not end. A restart does not run the
command again. `GET /v1/genome/restores` shows it under `after_restore` (exit status,
seconds, `left_running`, how it ended); its own words are in the daemon's log.
It is not waited for past its own end: start services through your service
manager, or send their output elsewhere.

Leave `OMP_WAIT_POLICY` unset for `vg-genome answer`, or set it to `PASSIVE`, so
that its idle threads leave the cores to the training. Where answers must be
quick, give them cores of their own ([C62](../../VERIFIABLE-CLAIMS.md#c62)).

## 3. The primary's sentinel

```bash
acpctl sentinel watch --content-dir /var/lib/model/genome \
  --outbox /var/lib/acp/outbox --escrow-to escrow.pem --key /etc/acp/secrets/sentinel.seed \
  --tee gcp-sev-snp \
  --tripwire /etc/acp/canary --tripwire /usr/local/bin/acpctl --tripwire /root/.ssh \
  --probe "systemctl is-active --quiet acp-workload" --interval 5s --settle 3s
```

`--content-dir` is the directory the training process writes: a LoRA adapter,
genome.json and fixtures (`workers/genome`), or a checkpoint. `--model` seals an
Ollama model instead.

With `--tee gcp-sev-snp` (the sev-guest driver loaded, configfs-tsm mounted)
every record carries the primary TEE's report, and a policy that pins the
primary accepts nothing without one. A chip that stops answering reads as
silence. Start with `--tee` before the policy pins the primary: generations
sealed without the report are set aside under a pinning policy.

### Tripwires

Choose paths nothing legitimate changes: a canary file no process reads,
credentials, the sentinel's own binary, directories an intruder would write to.
A path wire fires on a change of type, permissions (setuid, setgid and sticky
bits too), owner, group, on Linux capabilities and access-control lists (what
`getcap` and `getfacl` show), a file's content, a symlink's target, and for a
directory anything beneath it. It does not read other extended attributes, such
as a SELinux label: give those to a probe, any command that exits 0 while the
machine is sound. Every wire must pass at arming.

### Arming

The tripwires are armed once, before you sign the policy, with the tripwires and
probes the watch will get
([ADR 0043](../adr/0043-the-sentinels-arming-is-on-the-record.md)):

```bash
acpctl sentinel arm --outbox /var/lib/acp/outbox --key /etc/acp/secrets/sentinel.seed \
  --tee gcp-sev-snp \
  --tripwire /etc/acp/canary --tripwire /usr/local/bin/acpctl --tripwire /root/.ssh \
  --probe "systemctl is-active --quiet acp-workload"
```

It writes `arming.json` into the outbox (every wire, and for a path its digest)
under the sentinel's key and the chip's report, and prints its digest
(`"arming"`) for the policy (`--sentinel-arming`, §4). A watch in an outbox that
was never armed arms it the same way. Every later start holds the wires to that
record. Run the watch as a service that restarts by itself: what was changed
while it was down fires at its first tick, with a report that names the wire.

The sentinel refuses to start in these cases and names what it found; to the
authority it did not come back, and it fails over:

| Refused | What to do |
| - | - |
| other wires than those of the record | give the record's wires, or `rearm` |
| an outbox it ran in without `arming.json` | look at what changed on the machine, then `rearm` |
| an outbox behind its newest heartbeat: `compromise.json` or a generation it names is gone, the lineage of the custodians' set (§5) is gone or an earlier one, `arming.json` is one you had replaced, or there are generations and no `heartbeat.json` of this sentinel | put back the right lineage (a custodian's, `GET /v1/custody/lineage`, as `custody-lineage-<serial>.json`), or start an outbox of its own (`--parent`, §6) |

Do not remove single files from an outbox or put them back from a copy, the
lineage apart. An outbox restored whole from an earlier copy is silent to the
authority, since its heartbeats begin below the number counted: start an outbox
of its own there.

When you change something a wire watches (update `acpctl`, rotate a credential,
add or drop a wire), stop the sentinel, then:

```bash
acpctl sentinel rearm --outbox /var/lib/acp/outbox --key /etc/acp/secrets/sentinel.seed \
  --tee gcp-sev-snp --tripwire … --probe …
```

sign a policy that names the new digest, give it to the authority, and start the
sentinel. `rearm` is refused while the newest heartbeat does not say `stopped`,
after a compromise report, and in an outbox that holds neither an arming record
nor a word of the sentinel (there, `arm`). The replaced record stays beside the new one as `arming-<digest>.json`,
by the first 16 hex digits of its digest. Until the authority has the new policy
the sentinel is silent to it; `--stopped-grace` (§4) is how long you have.

An outbox of a release without arming records is armed the same way: stop,
install this release, `rearm`, name the digest in your next policy, start. A
sentinel whose last heartbeat still says `watching` is not armed again: the
authority has failed over, and what runs there next starts an outbox of its own.

### Replication

Copy the outbox continuously to where the authority and the standby read it, for
example with `gcloud storage rsync` or `rclone` in a loop, each file under a
temporary name renamed into place, so that no half-written file appears as
`*.genome`. Everything in it is ciphertext or a public record. Copy without
deleting at the destination and without putting an older file over a newer one
(`rclone copy --update`): under a policy that names a reserve the standby writes
into its copy too, and a custodian whose copy loses old records keeps keys for
longer.

### Exit codes

| Code | Meaning |
| - | - |
| 3 | a tripwire fired: the outbox is closed and holds `compromise.json` |
| 0 | stopped by SIGINT or SIGTERM: its last heartbeat says `stopped` |
| 2 | a flag, a key or the policy it was given is wrong: it did not start |
| 1 | an error: a start refused as above; `another sentinel runs in <outbox>` (a start waits ten seconds for one that is stopping); or `… stands in <outbox>, where this sentinel writes the record of generation N`, a file it did not write and left as it is: look at what changed, and start the next in an outbox of its own |

## 4. The failover policy

On the operator's machine, then copy the signed policy to the release host:

```bash
acpctl failover issue --key operator.seed --kid operator-1 --serial 1 \
  --sentinel-pub sentinel.pem \
  --primary-kind gcp-sev-snp --primary-measurement <measurement_hex from acpctl sentinel identity> \
  --sentinel-arming <arming from acpctl sentinel arm> \
  --standby-kind gcp-sev-snp --standby-endpoint https://standby.internal:8443 \
  --standby-measurement <measurement_hex from the standby's identity> \
  --heartbeat-timeout 60s --stopped-grace 30m --quarantine 0s --max-rpo 1h --require-gate EQUIVALENT \
  --valid-for 720h --reason "primary us-central1 → standby us-east4" --out failover-1.json
acpctl failover verify --in failover-1.json --pubkey operator.pem --kid operator-1
```

| Flag | What it sets |
| - | - |
| `--serial` | a number higher than any policy signed before it (§7) |
| `--primary-kind`, `--primary-measurement` | the primary's TEE: a record counts only with a chip's report of that measurement on it, so a stolen sentinel seed used on a machine of another one is silence, a trigger. The authority verifies with its registry's entry for that kind: give it one, and fill `vcek_cache_dir` before arming, since a report it cannot verify is silence too. A simulated primary needs `--primary-attestor-pub` as well |
| `--sentinel-arming` | the digest `acpctl sentinel arm` printed: heartbeats and reports count only on that arming. Schema `v4`, which an older authority refuses. Without it a sentinel armed anew in an emptied outbox passes for the one you armed. The standby's sentinel is armed on the standby, after the restore |
| `--standby-kind`, `--standby-endpoint`, `--standby-measurement` | the standby |
| `--standby-sentinel-pub`, `--standby-sentinel-measurement` | the standby's own sentinel: its key (§1; never the primary's, since only the key tells machines of one image apart) and the measurement `acpctl sentinel identity` prints there. Schema `v2`; without them the run ends with the restore (§5). A simulated standby needs `--standby-sentinel-attestor-pub` as well |
| `--heartbeat-timeout` | fail over when no heartbeat comes for this long; 0 is no trigger. Keep it well above the sentinel's `--interval` plus the replication delay |
| `--no-compromise-trigger` | act on lost heartbeats only |
| `--stopped-grace` | how long a sentinel that said `stopped` stands the authority down; not back within it, the primary fails over (`stopped-overdue`). Without it the primary's word can disarm the authority for good |
| `--quarantine` | distrust genomes sealed this long before the trigger |
| `--max-rpo` | decline rather than restore an older genome |
| `--require-gate` | the verdict the standby's receipt must carry: `EQUIVALENT` by default, `EXACT`, or none |
| `--valid-for`, `--reason` | how long the policy stands (720h by default), and why |

A standby of another family needs its own registry entry beside the primary's:
`--standby-kind azure-cgpu` for an Azure confidential GPU
([ADR 0019](../adr/0019-a-confidential-gpu-worker-on-azure.md)),
`--standby-kind gcp-tdx` for an Intel TDX Trust Domain
([ADR 0018](../adr/0018-intel-tdx-on-the-return-path.md)).

Custodians in place of the one authority make the policy schema `v3` and carry
it out themselves ([below](#under-a-policy-that-names-custodians)):

| Flag | What it sets |
| - | - |
| `--custodian identity=FILE,endpoint=URL,place=NAME` | one machine, repeated in the order of the indices of their shares: the file `sagvd identity` printed on it, where it is reached, and the place it stands in |
| `--reserve` | a machine that takes the place of a lost custodian, written the same way, in the order they are taken |
| `--threshold` | how many custodians give a genome key back, more than half of them: 2 of 3, 3 of 4, 3 of 5 |
| `--decision-life` | how long a custodian's decision is open, and a share it released waits at the standby for the others': fifteen minutes by default. Longer than your standby takes to restore and gate, but not much: two custodians that see a failure so far apart are counted as seeing one. Under a fleet the whole move must fit in it on the slowest server, its first seal included; a server that has not sealed by then closes what it restored, and the turn is decided anew |
| `--lost-after` | how long a custodian goes without an answer of another before it holds it lost: five minutes by default. Shorter, and a network break is a loss; longer, and the set stands short for longer. Keep it well above the seconds a replacement takes |
| `--retain-generations` | how many of the newest generations a custodian keeps the keys of: two by default, at most 30 under a quarantine |

Such a policy is refused at signing when the threshold is not more than half the
custodians; two machines share a signing key, an escrow key or an address; as
many machines as the threshold, the reserve counted, stand in one place or are
of a family whose sealed keys open on more than one machine (`aws-sev-snp`,
`aws-nitro`); or it names a reserve and only as many custodians as the
threshold, who could not replace one of their own.

## 5. The executor

```bash
sagvd failover -config sagvd.json -policy failover-1.json -outbox /var/lib/acp/outbox-replica \
  -poll 2s -confirm-wait 15m -report /var/lib/acp/failover-1.report.json
```

Under a policy that names the standby's sentinel, add
`-standby-outbox /var/lib/acp/standby-outbox-replica`, the standby's own outbox
replicated here: required with such a policy, refused without one. Run the
command as a service that restarts on failure.

1. At start it verifies the policy under `crosscloud.operator_stop`'s key,
   unseals the escrow key on this host's TEE, checks on the audit log that the
   policy stands and is unspent, and closes the log while it watches.
2. It logs `failover watch` with its state: waiting for the first heartbeat,
   watching, or standing down. It counts the silence from when a heartbeat
   comes, by its own clock. Records that do not count (unsigned, foreign, or,
   under a pinning policy, without the primary chip's report) go to the report's
   `ignored`.
3. On a trigger it chooses the newest genome the trigger's own record vouches
   for, sealed before the trigger minus the quarantine, that checks out. It
   records `FAILOVER_DECIDED`, releases the escrowed key to the standby under
   the stop list and the allow-list, and confirms the receipt with the required
   gate. An outbox that holds the named generation as another bundle is
   declined.
4. Under a policy that names the standby's sentinel it goes on. In the standby's
   outbox it waits for the seal record of the generation after the one released:
   signed by the standby sentinel's key, with the released bundle as its parent,
   the standby chip's report at a pinned measurement, its bundle and escrow
   envelope in place, and the key escrowed to this authority. It records
   `CHAIN_CONTINUED`, once, and writes the report again with `continued`; a
   record that fails a check is noted once. A trigger on the standby is recorded
   as `FAILOVER_DECIDED`, declined, since one serial performs one failover, and
   ends the run.

| Code | When |
| - | - |
| 0 | restored and confirmed; or stopped by a signal before any trigger or after the restore |
| 3 | declined, with the reason in the report and on the log: a trigger before the failover, or one on the standby after it (`standby_trigger`). Final: the next step is a new policy |
| 1 | failed: an operator stop refused the release, or the standby did not restore, for example |

A standby whose TEE signs that its restore failed is believed at once. An answer
its TEE did not sign is no word on the restore: the run asks again until
`-confirm-wait` runs out.

A policy performs one failover, one that did not complete included: sign a new
one to try again. Under a policy that names the standby's sentinel, a restart
after a confirmed restore goes on from the audit log with a report marked
`resumed`, records the chain if it is not on record yet, and watches the
standby. Give it the first run's `-report` file to keep what that run said of
the trigger, the release and the timing.

### What it keeps of the watch

Each heartbeat it counts it writes, as the sentinel signed it, beside its audit
log:
`<crosscloud.audit_log_path>.last-word/<the sentinel's key ID>/heartbeat.json`.
The file is no secret; keep it with the audit log. Started again, the executor
goes on from it
(`the sentinel's last word is taken up from this authority's record`): it counts
the silence and a `stopped` grace from its start, and no heartbeat with a lower
sequence number. A file there that cannot be read, or a directory that cannot be
made, stops the start.

| Line | Level | Meaning |
| - | - | - |
| `the heartbeat on this authority's record is not taken` | WARN | it does not count under this policy, for the reason named; the executor waits for a first one |
| `the sentinel's last word could not be written to this authority's record` | ERROR | a full disk, for example: a restart goes on from the heartbeat kept before, until `… is on this authority's record again` |
| state `holding the heartbeat this authority kept to the primary's chip` | INFO | the chip's certificate could not be fetched at the start, and no heartbeat counts until the chip's maker answers; a `vcek_cache_dir` avoids it |
| `the sentinel's word came far from the time it gives` | WARN | a heartbeat came further from its own time than the heartbeat timeout (30 s without one), by `behind`: the copy of the outbox runs late, and a loss is seen later by as much; or the clocks are apart, the primary's ahead where `behind` is below zero. Nothing moves for it. It ends with `the sentinel's words come in their time again` |

### Under a policy that names custodians

No one machine holds a genome's key
([ADR 0042](../adr/0042-the-authority-is-a-set-of-custodians.md)). The sentinel
splits the key of every generation into shares, one for each custodian; any
`--threshold` of them give it back, and fewer learn nothing of it. When the
primary fails, each custodian decides by itself and releases its share, and the
standby assembles the key inside its TEE.

#### Setting up

Each custodian is a release host as in §1, with a signing key and an escrow key
made on it, and runs the same command under the same policy:

```bash
sagvd failover -config sagvd.json -policy failover-2.json -outbox /var/lib/acp/outbox-replica \
  -poll 2s -report /var/lib/acp/failover-2.report.json
```

It finds its place among the custodians by its escrow key, and refuses to start
when it is none of them. Its copy of the outbox needs the records and the shares
files, not the bundles. It takes no `-confirm-wait`; `--decision-life` in the
policy says how long it waits. Its config has one section more:

```json
"crosscloud": {
  "key_escrow_path": "/etc/sagvd/escrow.sealed",
  "custody": { "keys_dir": "/var/lib/sagvd/share-keys", "redealings_dir": "/var/lib/sagvd/re-dealings",
               "listen_address": "0.0.0.0:9446",
               "tls": { "enabled": true, "server_cert": "/etc/sagvd/tls/custodian.crt",
                        "server_key": "/etc/sagvd/tls/custodian.key" },
               "peer_ca": "/etc/sagvd/tls/custodians-ca.pem" }
}
```

| `crosscloud.custody` | What it is |
| - | - |
| `keys_dir` | the keys its shares are dealt to, one for each share, sealed to this host's chip |
| `redealings_dir` | required under a policy that names a reserve: what this machine says and is dealt when the set is dealt anew, sealed the same way |
| `listen_address` | where it answers, at the endpoint the policy gives: the sentinel (`GET /v1/custody/word`), the other custodians (`POST /v1/custody/question`), and the machines that deal the set anew (`POST /v1/custody/offer`, `GET /v1/custody/parcel`, `/v1/custody/parcel/statement`; `423` under the operator's stop, `503` while the stop list cannot be read) |
| `tls` | needed off the loopback; its key file may be sealed (`sagvd seal-keys`) |
| `peer_ca` | the CA bundle of the others' endpoints, by default the system's roots; the sentinel's `--custodian-ca` bundle serves |

It answers under its signing key with its chip's report; its word stands as it
was while a failover is carried out, and is `404` while it has none. Its
verifier registry (`crosscloud.verifier_registry_path`) needs an entry of each
kind of TEE among the custodians and the reserve of every policy whose chain it
tends, the one before the present included (§6).

The sentinel gets the policy in place of `--escrow-to` (§3):
`acpctl sentinel watch … --policy failover-2.json --operator-pub operator.pem --operator-kid operator-1`.
It starts only under a policy the operator signed that names its key and, when
the policy pins the primary, its TEE. Give it the custodians' own verifier
registry as `--custodian-verifiers`, so that both take the same words (chain,
floor (`min_reported_tcb`, `sev_snp`), certificate cache), and the CA bundle of
their endpoints as `--custodian-ca` when it is not under the system's roots.

A custodian stands on `gcp-sev-snp`, `gcp-sev-snp-vtpm`, `aws-sev-snp` or
`azure-sev-snp`. The policy pins its launch measurement; the registry's entry of
its kind gives the AMD chain, for `aws-sev-snp` the VLEK chain and the provider
(`csp_ids`), for `gcp-sev-snp-vtpm` and `azure-sev-snp` the boot
(`pcr_digests`), which the launch measurement does not cover there
([ADR 0037](../adr/0037-the-boot-chain-on-sev-snp-without-a-paravisor.md)), and
for `azure-sev-snp` the AMD bulletins Azure's hosts do not show as fixed
(`sev_snp.accept_without`,
[the chip Azure gives](../../deploy/azure/README.md#the-chip-azure-gives)). Give
the policy each machine's own address; one that redirects is asked again at the
next round.

The standby gets the policy in place of one authority's key, with no
`source_authority`:

```json
"custody": { "policy_path": "/etc/vg/failover-2.json", "operator_kid": "operator-1",
             "operator_public_key_path": "/etc/vg/operator.pem",
             "custodian_verifiers": "/etc/vg/verifiers.json" },
"genome":  { "bundle_dir": "/var/lib/acp/outbox-replica", "restore_dir": "/var/lib/acp/restored" }
```

It starts only under a policy the operator signed that names custodians and
names it (its family and measurement) as the standby. `bundle_dir` is a copy of
the whole outbox. It takes a share only from a custodian of the policy, and no
whole key from anyone. `custodian_verifiers`, the file the custodians'
`crosscloud.verifier_registry_path` names, is required under a policy that names
a reserve, whose set the standby follows by the lineage in its copy
(`custody-lineage-<serial>.json`). `custody.insecure_simulated_custodians`
accepts simulated machines, for tests.

Before arming, fill `vcek_cache_dir` on each machine with the certificate of
every chip whose report it verifies: the primary's, the standby's, each
custodian's (`acpctl tee prefetch` on that chip's own machine,
[air_gap.md](runbooks/air_gap.md#2-before-the-route-goes-fill-the-caches)). A
missing one is asked of AMD, which answers bursts with a wait; until it comes a
custodian takes no share and destroys no key on that chip's report.

#### A decision

A custodian records its decision (`FAILOVER_DECIDED`), releases its share and
waits for the standby's receipt for `--decision-life`, by its own clock; the
standby keeps the share as long. So a key is assembled only while the decisions
of `--threshold` custodians are open at once.

The standby tells every custodian, under its TEE's report, which generation it
is assembling: the newest it holds whole, with the bundle and the shares file
its seal record names. Each custodian holds that generation to its own checks
before it releases: the sentinel's record under the policy's key and its pin of
the primary, the quarantine, `--max-rpo`, the operator's stop. What its copy
lacks it takes from the standby and checks too. What it could not check it does
not refuse: it releases nothing, records `KEY_RELEASE_DENIED`, and comes again
after 2 × `-poll`, then 4 ×, up to 30 s.

A decision that runs out with no restore confirmed is closed
(`FAILOVER_NOT_COMPLETED`, `"status": "not_completed"`), and the custodian
watches again: a failure it still sees is a new decision. Stopped while its
decision is open, the command exits 0 with `"status": "stopped"`; started again,
it goes on with that decision first. A standby killed while it restores gets the
shares again once it is started.

One refusal needs a person: the standby restored, nobody confirmed it in time,
and the primary then proved alive. A custodian whose share gave that key does
not confirm that restore for a later failure
(`the two are about two alarms … moving to it takes a new policy`): sign one,
with a standby that has restored nothing.

#### Stepping back

A custodian that finds the generation named wanting (within `--quarantine`,
after the sentinel's last word, past `--max-rpo`, not dealt as the policy says,
or with a share of its own that does not check) refuses it to the standby,
signed, and records it first (`KEY_RELEASE_DENIED`, with a `refusal_id`). When
so many have refused a generation that `--threshold` of them can not release it,
two of three, the standby erases what it holds of it and names the newest whole
one before it. Under a quarantine it names at once the newest generation sealed
before the cutoff that every custodian keeps: one of the newest
`--retain-generations` or of the standby's own window, else the oldest of the
segment of time that holds its newest one from before the cutoff. A segment is
the quarantine's 62 − 2 × `--retain-generations`-th part, about 25 minutes of a
day by default.

A refusal counts while that custodian's decision is open; then the newest
generation is named again. The standby steps back from eight generations at
most; from the ninth the reports end `not_completed` with
`it has stepped back from 9 generations`, and it is yours to look at. What was
left out is in the receipt and each report under `custody.stepped_back`, and the
log says
`the standby stepped back: the generation restored is not the newest it held whole`.

`GET /v1/crosscloud/custody` on the standby shows the shares it holds, the
releases a key was assembled from, each refusal (`refused`: who, why, until
when, `stepped_back`), the set it hears (`custodians`, `in_force`) and why a
lineage is not taken (`lineage_refused`).

#### Keeping and destroying keys

A custodian takes each share the sentinel deals it, holds it to the seal record
and records `KEY_SHARE_HELD` (with `record_sha256` where it checked the record's
report). The sentinel deals to the key a custodian's newest word names, and to
its escrow key of the policy while it holds no word of it. Its `heartbeat.json`
names the policy (`custody.policy_serial`, `custody.policy_sha256`), each
custodian's newest word and what it holds (`custody.holders`, `word_sha256`),
and, after a replacement, the set (`custody.in_force`,
`custody.lineage_sha256`).

A custodian keeps what opens its shares of every generation a failover could
still choose: the one the standby holds whole, the `--retain-generations` − 1
before it, every later one, and under a quarantine what a failover could go back
to. Its word and a re-dealing name 64 of them at most. Older keys it destroys,
recording `KEY_SHARE_DESTROYED` first, once the standby has said, under its TEE's report, which generation it holds
whole (`POST /v1/crosscloud/holding`, answered once a second at most to each).
While the standby does not answer or holds no later generation whole, no key
goes: the log says `no key is destroyed yet`, once, and the custodian asks again
every `-ask-standby-every` (30 s) at most. The escrow key goes the same way:
`sagvd identity` then prints `"key_escrow_storage": "destroyed"`, and the policy
goes on naming the custodian by it.

So:

- Keep `keys_dir`, `redealings_dir` and the escrow key file off snapshots and
  backups: a copy opens on the same chip after the key is destroyed. A lost
  custodian is replaced, not restored. Leave a file `.<name>.wipe` where it is:
  a key on its way out.
- Set `--quarantine` if what was sealed before an intrusion must stay
  recoverable: without one, whoever can change the watched state
  `--retain-generations` times has the keys of every earlier generation
  destroyed. It costs the training since the generation the standby goes back
  to.
- Watch how far the standby is behind: `no key is destroyed yet` with no
  `this custodian destroyed a key` after it points at the replication of the
  bundles, or the way to the standby.
- A custodian whose measurement changes, by a new image or new firmware, is
  lost: its keys do not open.
- Sign the next policy after a failover: until then, no key of a generation
  sealed after it is destroyed.

#### Replacing a lost custodian

A custodian that answered none of another's questions for longer than
`--lost-after` is recorded `CUSTODIAN_LOST`, and `CUSTODIAN_HEARD` when it
answers again (an answer that could not be checked is not silence). Two
custodians that hold the third lost each open its replacement by the next
machine of the reserve, into its place. The custodians that stay deal their
shares anew to the new set, and on every member's acceptance it stands: the new
shares are in force and the old ones destroyed (`KEY_SHARES_REDEALT`,
`CUSTODY_SET_CHANGED`, `KEY_SHARE_DESTROYED`), and the sentinel deals the next
generation to it. Nothing is opened while the operator's stop stands or the stop
list cannot be read.

One custodian at a time: until every member of the new set holds its share of
the newest generation, both custodians that stay must work. After a second loss
before that, start the one lost second again on its disk, and the failover goes
on. A larger set survives two at once.

A machine of the reserve runs `sagvd failover` with a custodian's config, under
the keys the policy names for it. Until a replacement asks it in it holds
nothing and watches no primary; then it is a custodian in that place, also when
started again. One silent for longer than `--lost-after` after it was asked in
is gone past, and the next is asked into the same place.

A machine an attacker holds whole can answer as it always did and hold a
replacement back. Remove it with the operator stop of
[06](06_cross_cloud_restore.md#the-operator-stop), under the same operator key:

```bash
acpctl stop issue --key operator.seed --kid operator-1 --serial 9 --out stop.json \
  --policy failover-policy.json --policy-pubkey operator.pem --policy-kid operator-1 \
  --remove-custodian 3:custodian-3
acpctl stop verify --in stop.json --pubkey operator.pem --kid operator-1   # prints the list's digest
```

A removal names the policy by serial and digest, a place in its set and the
machine there. Put the list where every custodian reads its stop list: each
records `CUSTODIAN_LOST` with the ground `operator`, which the machine's answers
do not end. A list is the whole of what the operator stops, revokes and removes:
keep a removal in every new list, with a higher serial, until the replacement
stands for every custodian. A list without it withdraws it (`CUSTODIAN_HEARD`,
ground `withdrawn`); under the next policy it removes nobody.

A measurement the list revokes (`--revoke`) keeps shares from a standby of that
image, and moves from a fleet's server of it. It takes out no custodian and no
machine of the reserve: remove the one by name, as above, and leave the other
out of the next policy.

If as many custodians as `--threshold` were in an attacker's hands together,
the keys they held shares of are disclosed. Press the stop, and sign a policy
with a new set: what is sealed from then on is under new keys.

A custodian astray, or two losses that overlap, can open replacements of two
different custodians. Each custodian accepts the openings of one side only;
where they chose different sides neither stands, nothing is destroyed, a
failover gives the key as before, and the set does not heal by itself. A removal
does not help: sign the next policy with the set you want (§6).

#### After the restore, with the standby's sentinel named

`after_restore` starts the standby's own sentinel (§2) under the same policy,
with `--custodian-verifiers`, the key the policy names for it, and
`--parent {bundle}` where its outbox holds none of its generations. It seals
nothing until it holds the words of `--threshold` custodians. The share of one
that does not answer goes to its escrow key of the policy.

Each custodian is started with `-standby-outbox`, its copy of the standby's own
outbox (records and shares files). From the confirmed restore on it gives that
sentinel its word and tends the standby's chain, whose keys it keeps until the
next policy names a standby. It records `CHAIN_CONTINUED` by itself, once, when
that sentinel's first record passes the checks one authority makes. The
primary's chain, closed, it goes on tending from the copy `-outbox` names: leave
that copy in place, and give the same `-outbox` when you start it again (it goes
on from its log, `resumed`).
A trigger on the standby is declined and ends the run with exit code 3.

A custodian that released nothing of the generation restored follows the others,
by the words of `--threshold` custodians beside the record that continues the
chain: it closes its own open decision, records `CHAIN_CONTINUED` with
`followed_by`, reports `"status": "followed"`, and holds a share from the next
generation on. Look at its log for why (`CUSTODY_FAULT`, or its refusal).

#### What the machines say

| Line | Level | Who | What it means and what to do |
| - | - | - | - |
| `no generation is sealed yet` | INFO | standby's sentinel | it waits for the words of `--threshold` custodians |
| `nothing is sealed yet: the sentinel was started again` | INFO | sentinel | it asks every custodian once first, ten seconds at most |
| `the lineage of the custodians' set in <outbox> does not hold` | — | sentinel | it does not start: put back a custodian's (`GET /v1/custody/lineage`) |
| `a custodian's lineage was not taken` | WARN | sentinel | for the reason named; it deals on to the set it has |
| `a custodian's fault waits` | WARN | sentinel | a custodian keeps saying it could not take its share: the state is sealed anew for it after a minute, then after twice as long each time, a day at most. Look at that custodian |
| `this custodian can give a share it held no more` | ERROR | custodian | a key's file is gone from `keys_dir` with no destruction on the log: look at its disk. It records `CUSTODY_FAULT`, and the state is sealed anew for it |
| `this custodian could not hold its share to the record` | WARN | custodian | the shares file in its copy is not the one the record names: look at what carries its copy |
| `no share released, and no word on the generation: this custodian comes again` | WARN | custodian | for the reason named, a stop list it cannot use among them |
| `this custodian released its share, and the standby did not say that it took it: this custodian comes again` | WARN | custodian | the release is on its audit log, and the standby may hold the share. Nothing to do: it goes on under the same decision |
| `this custodian released nothing of the generation restored, and follows the others` | WARN | custodian | above |
| "generations this custodian holds have not come in force for it by a re-dealing it takes part in" | WARN | custodian | after `lost_after` in a replacement: `waiting` names each generation and the machines it waits for (`no_opening_from`, `no_agreement_from`, `no_dealing_from`, `no_acceptance_from`). Alert on it; remove a machine that takes no part |
| "this custodian accepted the openings of a re-dealing of the set that leaves another custodian out …" | INFO | custodian | two replacements were opened, and it is on the other side |
| "the machine of the reserve a replacement brings in has kept silent …" | INFO | custodian | the next machine of the reserve is asked in; look at the one named |
| "a custodian held lost has no replacement to open" | INFO | custodian | the reserve is used up: provision a machine and sign the next policy with it |
| `no re-dealing goes on while the operator's stop stands` | INFO | custodian | once, with the list's serial and reason; it goes on after the lift |
| `a bundle here is not the one its generation's record names` | WARN | standby | the bundle arrived in part: look at its replication |
| `the shares file here is not what its generation's record names` | WARN | standby | it names the generation before; look at what carries its copy |
| `the lineage the custodian carried is taken` | INFO | standby | the set in force came with a handshake |
| `the lineage the custodian carried is not taken` | WARN | standby | for the reason named, also in `lineage_refused` |
| `read body failed`; `503` with `Retry-After: 1` and `come again` | — | standby | a body that did not arrive within `http.write_timeout_seconds` (30 s by default); a third handshake of more than 4 MiB at once, after which the custodian comes again by itself |

### Reading the report

| Field | Meaning |
| - | - |
| `status`, `error` | `restored`, `declined` or `failed`, and for `failed` why: `integrity[restore_failed]` is the standby's own word that its restore failed; `operational[restore_in_progress]` is the last answer before `-confirm-wait` ran out. On a custodian also `stopped`, `not_completed` (with what it last waited for) and `followed`. Under a fleet a decision is also closed when the move came to nothing on its server ([11 §10](11_fleet.md#10-when-the-model-does-not-move-or-does-not-come-back)) |
| `trigger.kind`, `trigger.at` | `compromise-report` (when the sentinel detected it), `heartbeat-timeout` (the last heartbeat) or `stopped-overdue` (the stop that was not lifted in time), by the primary's clock |
| `trigger.kept` | `true` when the trigger stands on a heartbeat kept from before a restart; `timing.detect_seconds` then counts from that heartbeat's own time |
| `trigger.primary_measurement_hex` | what the trigger record's TEE report attests, under a pinning policy |
| `trigger.tripped` | the wires that fired |
| `decision` | `failover` or `declined`, the reason, and the decision ID the release carries; under a fleet, what bound a declined one ([11 §11](11_fleet.md#11-the-record)) |
| `genome` | the generation restored, its bundle digest, key ID and seal time; `chain_end` is the newest verified generation in the outbox |
| `ignored`, `set_aside` | records that did not count, and genomes not chosen, with why: after the sentinel's last word, after the cutoff, unattested, damaged, outside the chain |
| `release.policy_version` | `…;failover=<serial>;revocation=<serial>` |
| `restore.gate` | the standby's gate verdict, signed by its TEE |
| `timing` | `detect_seconds`, `release_seconds`, `restore_seconds`, `gate_seconds`, `failover_seconds`, `rto_seconds`, `rpo_seconds` |
| `continued` | the generation the standby continued the chain with: its sentinel, the measurement attested, its bundle and its parent's, `sealed_after_restore_seconds` by the standby's clock, `set_aside`; on a custodian that follows, `followed_by` |
| `standby_trigger` | a trigger on the standby after the failover, `declined`; its `primary_measurement_hex` is the standby's |
| `custody` | a custodian's `index`, the `threshold` and number of `custodians`; `taken_up`, when it went on with a decision open on its log; `released`, the keys it released its share of; `share_used`, `false` for one of three when all are alive; `releases` and `refused`, from the receipt; `stepped_back`, newest first. A run started again that released nothing shows under `release` the one its log confirmed the restore by, without `trigger` or `timing` |
| `ring` | under a fleet, the ring as this custodian's log has it ([11 §11](11_fleet.md#11-the-record)) |
| `resumed` | taken up from the audit log; the trigger, the release and the timing are of the run that carried it out, kept when `-report` names its file |
| `audit_tip` | the log's tip after the last thing recorded; verify with `acpctl audit verify` |

## 6. After a failover

The standby is now the primary.

With `after_restore` configured and its sentinel named in the policy it has gone
on by itself: it trains, seals the chain's next generations and answers, and the
authority or each custodian has recorded the chain and watches it
([C62](../../VERIFIABLE-CLAIMS.md#c62)). What is left is the next hop: sign a
policy with a higher serial, with this machine's sentinel as the primary's
(`--sentinel-pub`), the next standby and its sentinel.

Without them, protect it by hand:

1. Start a sentinel there on a new outbox, continuing the chain:
   `--parent <the restored genome's bundle>`.
2. Choose the next standby and sign a new policy with a higher serial, pinning
   the new sentinel's key.

Until the next policy is signed nobody watches this machine: every hop takes an
operator signature.

### Under custodians

Name in the next policy the set in force: after a replacement, the set it left,
each machine in its place. Then:

- Give the policy to the custodians before the sentinel. The first share dealt
  to an escrow key a custodian has destroyed costs one generation: the custodian
  says so, and the sentinel seals the state anew.
- Put a new machine in a custodian's place only with the primary alive, one at a
  time. It cannot take shares dealt to the first one's keys and says so
  (`CUSTODY_FAULT`); the sentinel seals anew, and until then a failover under
  the new policy releases nothing sealed before.
- Custodians under two policies hear each other, decide nothing together until
  they are under one, and restore what they hold if the primary fails in
  between.
- Each custodian keeps its own copy of every chain it tends in
  `keys_dir/chains`, none of it secret, and tends the chain before from it under
  the next policy. Its verifier registry needs an entry of each kind of TEE that
  policy pins, or it does not start: "the policy pins a … custodian …, and
  nothing was given to verify a … report with".
- The copy of the old primary's outbox (`-outbox` before) may be cleared once
  every custodian runs under the next policy.
- An authority that held the genome's keys in escrow before the chain went over
  to custodians still holds those of the earlier generations: retire its policy
  then.
- A machine of the next policy's reserve takes the chain before from the
  custodians that deal to it, by itself (`GET /v1/custody/chains`,
  `GET /v1/custody/chain`).

### Training goes on

From the restored genome, on the destination's runtime and base
([ADR 0040](../adr/0040-a-genome-carries-the-state-training-stood-in.md)):

```bash
python -m vg_genome finetune --continue /path/to/restored/<key id> --base /opt/base \
    --steps <the total to reach> --out /path/to/next
python -m vg_genome replay --genome /path/to/next --base /opt/base   # "exact": true — the whole recipe, on this machine
```

The recipe, the data and the fixtures' prompts are the genome's; only the number
of steps is yours. What the old primary trained after its last genome was sealed
is lost (`rpo_seconds`) and taken again here. `replay` answers `"exact": true`
when the continued adapter is, to the bit, the whole recipe computed on this
machine: expect it where the gate judged the restore EXACT, and read
`max_rel_l2` where it did not ([C61](../../VERIFIABLE-CLAIMS.md#c61)). The
sentinel seals the result as the next generation.

The old primary's outbox is closed by its compromise report. Keep it for the
incident review; `acpctl genome chain --dir` walks it offline.

## 7. Stopping a failover

| To stop it | What happens |
| - | - |
| an operator stop list with `--all`, or one that revokes the standby's measurement | the release is refused at the next attempt, including one in progress: a custodian whose decision is open reads the list before every release, and its run ends as failed. The refusal is recorded (`KEY_RELEASE_DENIED`, with the list's serial and digest) |
| a policy with a higher serial | retires the older ones: the executor refuses a serial below the highest it was started under (`POLICY_IN_FORCE`) or acted under. Putting an older signed file back does not bring that policy back |
| the policy's end (`not_after`), or stopping `sagvd failover` | nothing moves |

Under custodians the stop also keeps every custodian it has reached from
destroying a key, so what it finds is still there when it is lifted, and no
custodian replaces another. A list that cannot be read, one with a lower serial
than one gone by, another of the same serial, or one another key signed under
the same key ID, releases and destroys nothing until a valid list is in place.
Write the list under another name and rename it into place.

Under a fleet the stop halts the ring and ends no custodian's run: see
[11 — Stop everything](11_fleet.md#stop-everything).

## 8. The drill

The drill runs locally with the real binaries, for one authority in
`test/integration/failover_test.go` and for custodians in
`test/integration/custody_test.go`. On hardware the kits are
`scripts/hardware-test/gcp-failover` (two SEV-SNP confidential VMs),
`scripts/hardware-test/closed-turn` (three, with a standby that goes on by
itself, [C62](../../VERIFIABLE-CLAIMS.md#c62)) and
`scripts/hardware-test/authority-quorum` (custodians in three clouds,
[C63](../../VERIFIABLE-CLAIMS.md#c63)).
