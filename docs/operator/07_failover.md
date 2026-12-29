# Failover: sentinel, policy, executor

**Audience:** the operator of a primary running a model, its standby, and the release authority.
**Design:** [ADR 0012](../adr/0012-sentinel-and-policy-driven-failover.md); the limits on the primary's word, [ADR 0017](../adr/0017-limits-on-the-primarys-word.md); the sealed escrow key, [ADR 0016](../adr/0016-escrow-key-sealed-to-the-release-host.md); the standby that goes on by itself, [ADR 0041](../adr/0041-a-standby-goes-on-by-itself.md).
**Builds on:** [06 — cross-cloud restore](06_cross_cloud_restore.md) (attested release, escrow, gate, receipts).

This runbook sets up the failover path. When the machine running a model is
attacked, or dies, the model comes back on a standby you chose in advance, from
the last genome sealed while that machine could still be trusted. Where the model is
to go on from server to server by itself, with no signature between, see
[11 — a fleet](11_fleet.md): it has the same custodians.

| Machine | Runs | Holds |
| - | - | - |
| Primary | the workload, `acpctl sentinel watch --tee …` | the sentinel seed; its TEE; the model's state; **no genome key** |
| Release authority | `sagvd failover` | the escrow key sealed to its TEE (unsealed in memory), the audit log, the operator's public key, the failover policy |
| Standby | `acp-bootstrap` with `genome` configured | a replica of the primary's outbox (ciphertext) |
| Operator's machine | `acpctl stop … / failover … / escrow recovery-keygen` | the operator seed and the escrow recovery seed (never on the release host) |

## 1. Keys

```bash
# Operator (once; the same key signs stop lists — see 06), and the escrow recovery key:
acpctl stop keygen --out operator.seed --pub operator.pem
acpctl escrow recovery-keygen --out recovery.seed --pub recovery.pem   # --suite for a fips or cnsa deployment (ADR 0029)
# Release authority (once): its escrow key, made in its own process and sealed to its TEE;
# sealers pin the public half (06, ADR 0016).
sagvd escrow-provision -config sagvd.json -out /etc/acp/secrets/sagvd/escrow.sealed -pub escrow-local.pem \
  -recovery-to recovery.pem -recovery-out /etc/acp/secrets/sagvd/escrow.recovery
sagvd identity -config sagvd.json      # prints key_escrow_public_key_pem: give it to the primary
sagvd seal-keys -config sagvd.json     # the authority's seeds, TLS keys and REST token sealed in place to this host (ADR 0023)
# Primary: the sentinel's signing key, and its TEE's identity; the operator pins both.
acpctl sentinel keygen --out /etc/acp/secrets/sentinel.seed --pub sentinel.pem
acpctl sentinel identity --tee gcp-sev-snp --key /etc/acp/secrets/sentinel.seed   # measurement_hex: pin it in the policy
acpctl sentinel seal-key --key /etc/acp/secrets/sentinel.seed --tee gcp-sev-snp    # the seed sealed in place to this chip (ADR 0023)
# Standby, when it is to go on by itself after a failover (ADR 0041): a sentinel key of its
# own, made and sealed on the standby's chip the same way; the operator names it in the policy.
acpctl sentinel keygen --out /etc/acp/secrets/sentinel.seed --pub standby-sentinel.pem
acpctl sentinel identity --tee gcp-sev-snp --key /etc/acp/secrets/sentinel.seed   # measurement_hex: for --standby-sentinel-measurement
acpctl sentinel seal-key --key /etc/acp/secrets/sentinel.seed --tee gcp-sev-snp
```

After `seal-key` the seed file is a sealed secret: `identity` and `watch`
open it with the same `--tee`; on any other machine, or without `--tee`,
it is no seed. Seal it after the operator has the public key and the
measurement pinned; a new chip or image needs a new key (nothing
re-provisions itself).

Set `crosscloud.key_escrow_path` in the authority's config to the sealed file.
`sagvd failover` refuses to run without it, because genome keys reach the
authority only through escrow; it unseals the key at start, so a key that will
not open on this host is known before any trigger. If the host moved to another
chip, re-seal from the recovery envelope first (06).

## 2. The standby

Configure `acp-bootstrap` as in [06](06_cross_cloud_restore.md), with the genome
restorer and a **required** gate. Point `bundle_dir` at the replica of the
primary's outbox:

```json
"genome": {
  "bundle_dir": "/var/lib/acp/outbox-replica",
  "restore_dir": "/var/lib/acp/restored",
  "rescan_seconds": 2,
  "gate": { "command": ["/opt/vg/bin/python", "-m", "vg_genome", "door", "--genome", "{genome}", "--base", "/opt/base", "--device", "auto"],
            "env": ["PYTHONPATH=/opt/worker"], "atol": 0.01, "rtol": 0.001, "required": true }
}
```

Print its identity (`acp-bootstrap identity -config …`), then seal its
TLS key and token in place (`acp-bootstrap seal-keys -config …`, ADR
0023; on a host shared with the authority, give it its own copies
first). Allow-list its
measurement on the authority, as for any destination.

**A standby that goes on by itself** ([ADR 0041](../adr/0041-a-standby-goes-on-by-itself.md))
has one section more in `genome`:

```json
"after_restore": { "command": ["/usr/local/bin/go-on", "{genome}", "{bundle}", "{generation}"],
                   "env": ["KEY=VALUE"], "timeout_seconds": 60 }
```

Once a restore's gate has passed and its receipt is signed, `acp-bootstrap`
runs that one command, once, with the restored tree, the bundle it came
from and its generation. The command is yours. It starts what goes on
there, typically three services:

- training from the restored genome (`vg-genome finetune --continue`, §6);
- the standby's own sentinel on the directory training writes, continuing
  the chain: `acpctl sentinel watch … --parent {bundle} --tee gcp-sev-snp`,
  with the key of §1, on an outbox of its own that you replicate to the
  authority;
- the model's answers (`vg-genome answer`, `workers/genome/README.md`).

Training and the answers share the machine's cores. `vg-genome answer` has
its idle threads sleep rather than spin, so questions do not take the cores
from the training; leave `OMP_WAIT_POLICY` unset for it, or set it to
`PASSIVE`. On record ([C62](../../VERIFIABLE-CLAIMS.md#c62)), on an
eight-vCPU standby asked again two seconds after each answer: eighty
training steps in 51.0 s against 38.9 s alone, the training command
as a whole in 323 s against 261 s, and an answer in 10.9 s against
3.2 s; the results were the same to the bit. Where answers must be
quick while training runs, give them cores of their own.

The section needs `gate.required`: nothing starts on a model that was not
proven on this machine, and a restore that failed, or whose gate said
FAIL, runs nothing. A restore that failed also leaves nothing of its key
under `restore_dir`, and the daemon removes at its start a tree whose
restore it did not live to end: there is nothing to start from by hand
either. The command moves no key. A daemon that restarts does not run it
again. What it did is on `GET /v1/genome/restores` (`after_restore`: exit
status, seconds, `left_running`, and how it ended — its own words, which
carry the paths it was given, are in the daemon's log). Start the
services through your service manager, or send their output elsewhere:
the command is not waited for past its own end.

## 3. The primary's sentinel

```bash
acpctl sentinel watch --content-dir /var/lib/model/genome \
  --outbox /var/lib/acp/outbox --escrow-to escrow.pem --key /etc/acp/secrets/sentinel.seed \
  --tee gcp-sev-snp \
  --tripwire /etc/acp/canary --tripwire /usr/local/bin/acpctl --tripwire /root/.ssh \
  --probe "systemctl is-active --quiet acp-workload" --interval 5s --settle 3s
```

- **The chip's word.** With `--tee gcp-sev-snp` (the sev-guest driver loaded
  and configfs-tsm mounted, as for any SEV-SNP daemon) every record the
  sentinel writes carries the primary TEE's report over its content; a
  policy that pins the primary accepts nothing without one. The sentinel
  writes no heartbeat and commits no seal its chip will not vouch for, so a
  chip that stops answering reads as silence at the authority. Start the
  sentinel with `--tee` before the policy pins it: generations sealed
  without the chip's word are set aside under a pinning policy.
- **What to seal.** Give `--content-dir` the directory the training process
  writes: a LoRA adapter, genome.json and fixtures (`workers/genome`), or a
  checkpoint. Give `--model` an Ollama model instead.
- **Tripwires.** Choose paths nothing legitimate changes:
  - a canary file no process reads;
  - credentials;
  - the sentinel's own binary;
  - directories an intruder would write to.

  A path wire fires on any change of what the path is: its type, its
  permissions with the setuid, setgid and sticky bits, its owner and
  group, on Linux its capabilities and its access-control lists (what
  `getcap` and `getfacl` show), a file's content, a symlink's target, and
  for a directory everything beneath it. It does not read other extended
  attributes — a SELinux label, an application's own —: give those to a
  probe where they matter. Probes can be any command that exits 0 while the
  machine is sound. Every wire must pass when the sentinel is armed, or it
  is not armed.
- **The arming.** The tripwires are armed once
  ([ADR 0043](../adr/0043-the-sentinels-arming-is-on-the-record.md)). Arm them
  before you sign the policy, with the tripwires and probes you will give the
  watch:

  ```bash
  acpctl sentinel arm --outbox /var/lib/acp/outbox --key /etc/acp/secrets/sentinel.seed \
    --tee gcp-sev-snp \
    --tripwire /etc/acp/canary --tripwire /usr/local/bin/acpctl --tripwire /root/.ssh \
    --probe "systemctl is-active --quiet acp-workload"
  ```

  It writes `arming.json` into the outbox — every wire, and for a path the
  digest it had — under the sentinel's key and the chip's report, and prints
  its digest (`"arming"`). Give that digest to the policy
  (`--sentinel-arming`, §4). A watch started in an outbox that was never armed
  arms it the same way, and says the digest when it starts.

  From then on every start holds the wires to that record and not to what it
  finds. So run the watch as a service that restarts by itself: what was
  changed while it was down — by a crash, a reboot or another hand — fires at
  its first tick, with a report that names the wire. The sentinel does not
  start with other wires than those of the record, or in an outbox it has run
  in whose record is gone. To the authority that is a sentinel that did not
  come back, and it fails over; that is the intended end where the baseline
  can no longer be known.

  A start is held to what the sentinel said last, too. It reads its own
  newest heartbeat and its newest record in the outbox, and does not start
  where the outbox is behind them: the heartbeat says a tripwire fired and
  `compromise.json` is gone; the generation the heartbeat names is not
  there; the lineage of the custodians' set (§5) is gone, or is an earlier
  one; `arming.json` is one you had replaced; or the outbox holds
  generations and no `heartbeat.json` of this sentinel. Each refusal names
  what it found. So do not remove single files from an outbox, and do not
  put single files back into it from a copy. A lineage is the one thing
  you may put back: take it from a custodian of the set
  (`GET /v1/custody/lineage`) and write it as
  `custody-lineage-<serial>.json`; the sentinel holds it to the policy
  before it goes by it. An outbox restored whole from an earlier copy
  starts, and is silent to the authority all the same — its heartbeats
  begin below the number the authority has counted —: what you run on
  that machine after a restore starts an outbox of its own (`--parent`,
  §6).

  When you change something a wire watches yourself — you update `acpctl`,
  rotate a credential, add or drop a wire — stop the sentinel, then:

  ```bash
  acpctl sentinel rearm --outbox /var/lib/acp/outbox --key /etc/acp/secrets/sentinel.seed \
    --tee gcp-sev-snp --tripwire … --probe …
  ```

  sign a policy that names the new digest, give it to the authority, and
  start the sentinel. `rearm` is refused while the newest heartbeat does not
  say `stopped`. The record it replaces is kept beside the new one
  (`arming-<digest>.json`), which names it. Until the authority holds the
  new policy the sentinel is silent to it, and `--stopped-grace` (§4) is how
  long you have. The watch has no flag that does this.

  `rearm` is also what you run in an outbox the sentinel has run in and
  that holds no `arming.json`: one that a release before this one wrote —
  stop the sentinel, install this release, `rearm`, name the digest in your
  next policy, start — or one whose record is gone. In the second case
  look first at what changed on the machine: the sentinel refused to start
  because it could not tell. A sentinel that died without a word, its last
  heartbeat still `watching`, is not armed again in its outbox: the
  authority has failed over on its silence, and what you run on that
  machine next starts an outbox of its own (`--parent`, §6).
- **Replication.** Copy the outbox to where the authority and the standby read
  it, and keep it copying, for example with `gcloud storage rsync` or `rclone` in
  a loop. Copy under a temporary name and rename, so no half-written file ever
  appears as `*.genome`. Everything in the outbox is ciphertext or a public
  record. Under a policy that names a reserve the standby writes into its
  copy too — the lineage a custodian carries to it (§5) —: copy without
  deleting at the destination and without putting an older file over a newer
  one (`rclone copy --update`).
- **Exit codes.** 3 means a tripwire fired: the outbox is closed and holds
  `compromise.json`. 0 means it was stopped by SIGINT/SIGTERM, and its last
  heartbeat says `stopped`, so there is no failover. 1 means an error — among
  them a start that the arming record does not allow; another sentinel that
  runs in the same outbox (`another sentinel runs in <outbox>`: one at a
  time, and one started while the last is still stopping waits ten seconds
  for it); and a file the sentinel did not write where its next record goes
  (`… stands in <outbox>, where this sentinel writes the record of
  generation N`). In the last case it has written nothing over the file and
  is silent from its last heartbeat: look at what changed, and start what
  runs there next in an outbox of its own.

## 4. The failover policy

On the operator's machine:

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

- `--primary-kind` and `--primary-measurement` pin the primary's TEE
  ([ADR 0017](../adr/0017-limits-on-the-primarys-word.md)): a record from
  the outbox counts only with that chip's report on it. A stolen sentinel
  seed used anywhere else is silence, and silence is a trigger. The
  authority verifies the primary's reports with the anchors its verifier
  registry holds for that kind (the AMD chain, the VCEK cache), so the
  registry needs an entry for the primary's kind; fill `vcek_cache_dir`
  before arming, because a report the authority cannot verify is silence
  too. A simulated primary is pinned by its attestation key as well
  (`--primary-attestor-pub`).
- `--sentinel-arming` pins what the sentinel's tripwires were armed with
  ([ADR 0043](../adr/0043-the-sentinels-arming-is-on-the-record.md)): the
  digest `acpctl sentinel arm` printed (§3). A heartbeat or a compromise
  report then counts only on that arming. Tripwires armed anew without a
  new policy — in an outbox that was emptied, or by `rearm` in the hands of
  whoever holds the sentinel's key — are, to the authority, a sentinel that
  fell silent after its last word on the arming you signed for; what it
  seals afterwards comes after that word and is not restored. The policy is
  then `vault-genome/failover-policy/v4`, and an authority of an earlier
  release refuses it. Without the flag the policy is what it was, and a
  sentinel that armed itself anew in an emptied outbox is not told from the
  one you armed: name the arming. It is the primary sentinel's; the
  standby's own sentinel is armed on the standby after the restore.
- `--standby-sentinel-pub` and `--standby-sentinel-measurement` name the
  standby's own sentinel ([ADR 0041](../adr/0041-a-standby-goes-on-by-itself.md)):
  its key (§1), and the measurement its records must be attested at — the
  standby's own, as `acpctl sentinel identity` prints it there. The policy
  is then `vault-genome/failover-policy/v2`, and after the failover the
  authority goes on: it records the chain the standby continues and
  watches the standby (§5). The key must not be the primary's: machines of
  one image attest one measurement, and only the key says which of them
  sealed a record. A simulated standby is pinned by its attestation key as
  well (`--standby-sentinel-attestor-pub`). Without these flags the policy
  is v1, as before, and the run ends with the restore. An authority of an
  earlier release refuses a v2 policy.
- `--custodian`, `--reserve` and `--threshold` name custodians in place of
  the one release authority
  ([ADR 0042](../adr/0042-the-authority-is-a-set-of-custodians.md)): each
  `--custodian identity=FILE,endpoint=URL,place=NAME` is one machine — the
  file `sagvd identity` printed on it (its signing key, its escrow key, its
  TEE and measurement), where it is reached, and the place it stands in —
  in the order of the indices of their shares; `--threshold` is how many
  of them give a genome key back, and is more than half of them (2 of 3,
  3 of 4, 3 of 5): each decides by itself, and two sets that can each
  give a key must share a custodian, or one set could go with the standby
  while another stays with the primary; each `--reserve`, written the same way,
  is a machine that takes the place of a lost custodian, in the order
  given. The policy is then `vault-genome/failover-policy/v3`. It is
  refused when it is signed if the threshold is not more than half the
  custodians; if two machines share a signing key, an
  escrow key or an address; if as many machines as the threshold, the
  reserve counted with the custodians, stand in one place; or if as many
  as the threshold are of a family whose sealed keys open on more than one
  machine (`aws-sev-snp`, `aws-nitro`); or if it names a reserve for
  exactly as many custodians as the threshold, who could not replace one
  of their own. `--decision-life` is how long a custodian's decision is
  open, and so how long a share it released waits at the standby for
  the others': fifteen minutes unless the policy says otherwise ("A
  decision has a life", in §5). Under a policy that names a fleet the
  whole move must fit in it, on the slowest server of the list: the
  restore, its gate, and the sealing of what was restored as the first
  generation of the turn. A server that has not sealed by then closes
  what it restored, and the turn is decided anew. `--lost-after` is how
  long a custodian goes without an answer of another before it holds it
  lost: five minutes unless the policy says otherwise. Shorter, and a
  break in the network between two custodians is taken for a loss;
  longer, and the set stands a custodian short for that much longer. Such
  a policy is carried out by the custodians themselves: "Under a policy
  that names custodians", in §5.
- `--stopped-grace` bounds how long a sentinel that said `stopped` stands
  the authority down; not back watching within it, the primary fails over
  (`stopped-overdue`). Without it `stopped` is honoured indefinitely, and the
  primary's word can disarm the authority for good.
- `--heartbeat-timeout` must be well above the sentinel's `--interval` plus the
  replication delay.
- `--no-compromise-trigger` acts on lost heartbeats only.
- `--quarantine` distrusts genomes sealed this long before the trigger.
- `--max-rpo` declines rather than restore an old genome.
  A standby of another family — `--standby-kind azure-cgpu` for an Azure
  confidential GPU (ADR 0019), `--standby-kind gcp-tdx` for an Intel TDX
  Trust Domain (ADR 0018) — needs its own registry entry beside the
  primary's; `scripts/hardware-test/failover-cgpu` and
  `scripts/hardware-test/failover-tdx` run exactly that.

Copy the signed policy to the release host.

## 5. The executor

```bash
sagvd failover -config sagvd.json -policy failover-1.json -outbox /var/lib/acp/outbox-replica \
  -poll 2s -confirm-wait 15m -report /var/lib/acp/failover-1.report.json
```

Under a policy that names the standby's sentinel, add `-standby-outbox
/var/lib/acp/standby-outbox-replica`: the standby's own outbox, replicated
here. It is required with such a policy and refused without one.

- **At start.** It verifies the policy under `crosscloud.operator_stop`'s key.
  It unseals the escrow key on this host's TEE, checks that the policy stands
  and that the audit log shows it unspent, builds the primary's verifier when
  the policy pins one, then closes the audit log while it watches.
- **While watching.** It logs `failover watch` states: waiting for the first
  heartbeat, watching, standing down (for how much longer, under a grace). It
  ignores unsigned or foreign records — and, under a pinning policy, records
  without the primary chip's report, or with another chip's — and lists them
  in the report.
  It counts the silence from when a heartbeat comes, by its own clock. One
  that comes further from the time it gives than the heartbeat timeout (30 s
  under a policy without one) it says once, with how far, in `behind`: `the
  sentinel's word came far from the time it gives`. Either its copy of the
  outbox runs late, and a loss of the primary, or its report of a compromise,
  is seen later by as much; or the two machines' clocks are apart, the
  primary's ahead where `behind` is below zero. Nothing moves for it. When it
  is over, the log says `the sentinel's words come in their time again`.
- **What it keeps of the watch.** Each time it counts a heartbeat it writes
  that heartbeat, as the sentinel signed it, beside its audit log:
  `<crosscloud.audit_log_path>.last-word/<the sentinel's key ID>/heartbeat.json`,
  one small file for each sentinel it watches — the primary's and, after a
  failover under a policy that names it, the standby's. The file is no
  secret. It is this host's own: keep it where the audit log is kept, and
  under the same care. Started again, the executor goes on from it and logs
  `the sentinel's last word is taken up from this authority's record`. It
  holds that heartbeat to the policy it is started with as it holds any —
  the sentinel's key, the arming, the chip — counts the silence, and the
  grace of a `stopped`, from its start, and counts no heartbeat with a lower
  sequence number. So an executor that is started again while its copy of
  the outbox holds something that does not count — a word on an arming no
  policy names, a word of another chip, a spoiled file — fails over on the
  sentinel's silence as one that was never stopped does, and an older
  heartbeat put back into its copy is not taken for the sentinel's last word.
  - A heartbeat kept that does not count under the policy is not taken; the
    log says `the heartbeat on this authority's record is not taken`, with
    the reason, and the report lists it. The executor then waits for a first
    heartbeat, as one that has seen none.
  - A file there that cannot be read is an error at the start, and so is a
    directory that cannot be made.
  - A heartbeat that cannot be written — a full disk — is counted all the
    same. The log says `the sentinel's last word could not be written to
    this authority's record`, once, and `… is on this authority's record
    again` when it is: until then an executor started again would go on from
    the heartbeat kept before.
  - Under a pinning policy, a heartbeat kept whose chip's certificate cannot
    be fetched at the start is neither taken nor set aside: the state reads
    `holding the heartbeat this authority kept to the primary's chip`, and
    no heartbeat of the outbox is counted until the chip's maker answers.
    A `vcek_cache_dir` on the verifier makes the start independent of it.
- **On a trigger.** It chooses the newest genome the trigger's own record
  vouches for — nothing sealed after the generation that record names — that
  was sealed before the trigger, minus the quarantine, and checks out (with
  the chip's report on it, under a pinning policy), and records
  `FAILOVER_DECIDED`, naming the primary's measurement when pinned. It then
  releases the escrowed key to the standby, under the stop list and allow-list,
  and confirms the receipt with the required gate. An outbox that holds the
  named generation as another bundle contradicts the sentinel: declined.
- **After the restore, under a policy that names the standby's sentinel.**
  The run does not end. With the audit log closed, it reads the standby's
  outbox for the one record that can continue the chain: the seal record
  of the generation after the one released. It accepts that record only
  signed by the standby sentinel's key, naming the released bundle as its
  parent, carrying the standby chip's report at a pinned measurement, with
  its bundle and escrow envelope in place and the key escrowed to this
  authority. Then it records `CHAIN_CONTINUED`, once, and writes the report
  again with `continued`. A record that fails a check is noted once and
  waited past; nothing else in that outbox is looked at. From the restore
  on it also watches the standby's sentinel as it watched the primary's,
  for the same triggers. A trigger there is recorded as `FAILOVER_DECIDED`,
  declined: one serial performs one failover, and this policy names nowhere
  further to go. That ends the run; sign the next policy (§6).
- **Exit codes.** 0: restored and confirmed, or stopped by a signal — before
  any trigger, or after the restore while it watches the standby. 3:
  declined, with the reason in the report and on the log — a trigger before
  the failover, or one on the standby after it (`standby_trigger`). 1:
  failed, for example an operator stop refused the release, or the standby
  did not restore. A standby whose TEE signs that its restore failed is
  believed at once: the run does not wait out `-confirm-wait` for a receipt
  that will not come. An answer it gives with nothing its TEE signed — a
  status, an error it names — is no word on the restore: the run asks again
  until `-confirm-wait` runs out, and reports that answer as the last.

Run it as a service that restarts on failure. A restart re-reads the policy and
the audit log, so a spent policy never runs twice. A failover that was decided
and then did not complete also spent its policy: for example, the standby was
down, or a stop refused the release. Sign a new policy to try again; this way no
key is ever released twice on one signature.

Under a policy that names the standby's sentinel, a restart after a confirmed
restore does not refuse: it takes the failover up from the audit log, prints a
report marked `resumed`, records the chain if it is not on record yet, and goes
on watching the standby. Give it the `-report` file of the first run, and what
that run said of the trigger, the release and the timing stays in it. Nothing
is decided or recorded a second time: a trigger on the standby that is already
on record is reported again and not appended. Treat exit code 3 as final
there: the next step is a new policy.

### Under a policy that names custodians

No one machine holds a genome's key
([ADR 0042](../adr/0042-the-authority-is-a-set-of-custodians.md)). The
primary's sentinel splits the key of every generation into shares, one for
each custodian; any `--threshold` of them give it back, and fewer learn
nothing of it. When the primary fails, each custodian decides by itself and
releases its own share, and the standby assembles the key inside its TEE.

- **Each custodian** is a release host as in §1, with a signing key and an
  escrow key of its own, made on it. `sagvd identity` there prints the file
  `acpctl failover issue --custodian identity=FILE,…` reads (§4). It runs
  the same command as one authority does, under the same policy:

  ```bash
  sagvd failover -config sagvd.json -policy failover-2.json -outbox /var/lib/acp/outbox-replica \
    -poll 2s -report /var/lib/acp/failover-2.report.json
  ```

  It finds its own place among the policy's custodians by its escrow key,
  and refuses to start when it is none of them. Its copy of the outbox
  needs the sentinel's records and the shares files; it needs no bundle.
  It takes no `-confirm-wait`: how long a custodian waits for the standby
  is the policy's to say (`--decision-life`, §4), the same for all of
  them, and the command refuses the flag.

  What makes the host a custodian's is one section more of its config:

  ```json
  "crosscloud": {
    "key_escrow_path": "/etc/sagvd/escrow.sealed",
    "custody": { "keys_dir": "/var/lib/sagvd/share-keys", "listen_address": "0.0.0.0:9446",
                 "tls": { "enabled": true, "server_cert": "/etc/sagvd/tls/custodian.crt",
                          "server_key": "/etc/sagvd/tls/custodian.key" },
                 "peer_ca": "/etc/sagvd/tls/custodians-ca.pem" }
  }
  ```

  `keys_dir` holds the keys its shares are dealt to: one for each share,
  made on this host and sealed to its chip as the escrow key is.
  `listen_address` is where it answers the sentinel that asks what it
  holds — `GET /v1/custody/word`, at the endpoint the policy gives for it
  (`--custodian …,endpoint=URL`, §4). Off the loopback the listener needs
  `tls`; its key file may be sealed (`sagvd seal-keys`). The word it
  serves is signed under its signing key and carries its chip's report:
  it is believed for that, not for the address it came from. It answers
  for as long as the command runs — through a failover too, with its
  word as it stood when the failover began — and its decision waits for
  no one who is connected there.

  Under a policy that names a reserve (`--reserve`, §4) the set can be
  dealt anew (ADR 0042, decision 8), and a custodian keeps the
  re-dealings of its set — what it says and is dealt in them — in one
  directory more:

  ```json
    "custody": { …, "redealings_dir": "/var/lib/sagvd/re-dealings" }
  ```

  It is required under such a policy, sealed to the chip, and kept as
  `keys_dir` is: off snapshots and backups, for what a re-dealing
  replaces is destroyed there. At its listener the custodian then
  answers the other machines of the policy — `POST /v1/custody/offer`, a
  question for a key; `GET /v1/custody/parcel` and
  `/v1/custody/parcel/statement`, what its parcel of a re-dealing holds
  and each statement of it; all three with `423` while the operator's
  stop stands, and with `503` while it cannot read the stop list — and
  the sentinel, `GET /v1/custody/lineage`: how its set came to be. Each of these is
  under its maker's signature and its chip's report, and is believed for
  that alone. It asks the other machines of a re-dealing the same
  way, all of them at once, and waits for each a sixth of the
  policy's `--lost-after` at most, as its hearing waits for an answer: a
  machine that answers slowly, or not at all, costs a round that long
  and keeps nothing of the others from coming in it, and what did not
  come comes with the next round. The registry of verifiers
  (`crosscloud.verifier_registry_path`) needs an entry of each kind of
  TEE among the custodians and the reserve of every policy whose chain
  the custodian tends: under the next policy, those of the policy before
  as well (§6).

  **The custodians hear each other** (ADR 0042, decision 8). At the same
  listener a custodian answers the other custodians of the set in force
  for it — the policy's own, until a replacement stands for it —, and it
  asks each of them, at the endpoint the policy gives:
  `POST /v1/custody/question`, a question under the asker's signing key
  with a number of its own. `peer_ca` is the CA bundle the others'
  endpoints are verified under — here, and when it asks them in the
  re-dealings of its set; the bundle the sentinel is given as
  `--custodian-ca` serves — and the system's roots when it is absent. An
  answer is taken for the answering custodian's signature, its chip's
  report and the asker's number, not for the address it came from. A
  custodian follows no redirect: give the policy the address a machine
  answers at itself, and not one that sends the asker on. A
  custodian counts its own questions: when another has answered none of
  them for longer than the policy's `--lost-after` (five minutes unless
  the policy says otherwise), it records `CUSTODIAN_LOST`; when that one
  answers again, `CUSTODIAN_HEARD`. A holding does not outlive the run
  that made it: started again, the command records `CUSTODIAN_HEARD` for
  what the run before held lost, and counts from its start. Once a
  replacement stands for the custodian it hears the set the replacement
  left: the machine that came in is asked and answered, the one it
  replaced is not, and the holding of that one ends with
  `CUSTODIAN_HEARD` as replaced; of each custodian that stays it counts
  on as it counted. Until the replacement stands for every member, those
  it does not stand for yet refuse the machine that came in, and it
  counts that as their silence: `--lost-after` is to be well above the
  time a replacement takes to stand everywhere — seconds, on a network
  that answers —, as the policy's five minutes are. What it could not
  ask, and an answer it could not check because the maker of a chip was
  not reached, it does not count as the other's silence. While a
  failover is carried out the audit log is the failover's: what the
  custodian hears of the others meanwhile it records when the failover
  has let the log go. Two custodians that hold the third lost are the
  decision that it is, and each of the two opens its replacement (ADR
  0042, decision 8): by the next machine of the reserve — `--reserve`,
  in the order the policy names them — to the place the lost one had.
  One custodian alone opens nothing, and nothing is opened while the
  operator's stop stands, or while the stop list cannot be read. The
  machines of the new set carry the replacement out by themselves: the
  custodians that stay deal their shares anew to every member of the new
  set, the machine that comes in among them, and each member joins what
  it is dealt into a share of its own and accepts it. On the acceptances
  of every member of the new set the replacement stands, the new shares
  are in force, and the shares they replace are destroyed
  (`CUSTODY_SET_CHANGED`, after the `KEY_SHARES_REDEALT` of each
  acceptance of the custodian's own it names; then
  `KEY_SHARE_DESTROYED`). The sentinel learns the set from a custodian's
  word, takes the lineage that shows it, and deals the next generation
  to it.

  **One custodian at a time, until the replacement is whole.** From a
  loss until every member of the new set holds its share of every
  generation the replacement deals anew — the newest too, which the
  sentinel may have sealed to the set as it was after the loss, and which
  the replacement deals in its later rounds —, both custodians that stay
  must work (ADR 0042, "One custodian at a time"). The replacement is
  whole once the words of the three name its sharing of the newest
  generation; until then, of a generation the machine that came in holds
  nothing of, the two old shares are all there is. A second loss inside
  that window is two at once, beyond 2 of 3: the standby cannot assemble
  such a generation, and it does not step back from it on the one
  refusal of the machine that came in — n − k + 1 refusals send it back,
  two of three, so that no one custodian can have an older state
  restored in place of a newer one. It waits for the release of the
  custodian it no longer hears: start that custodian again on its disk,
  and the failover goes on with it, as with any custodian started again
  in the middle of a failover. A larger set — more custodians, the same
  formats — is what survives two at once.

  **The operator removes a custodian that answers.** A custodian an
  attacker holds whole answers as it always did, and its silence never
  comes. One that answers and takes no part in a replacement — it does
  not open or deal, or does not accept — holds the replacement back, and
  until the replacement comes in force each custodian holds its share of
  the generations it deals anew by the sharing it replaces, which the
  share of the machine replaced opens with it. Each machine says so in
  its log, at `WARN`: once the policy's `lost_after` has passed since its
  first round in the replacement, "generations this custodian holds have
  not come in force for it by a re-dealing it takes part in", with
  `waiting` naming each generation and the machines that hold it back,
  by name and place (`no_opening_from`, `no_agreement_from`, and of each
  generation `no_dealing_from` and `no_acceptance_from`). Alert on it.
  Remove such a machine, as one an attacker holds, with the operator stop
  of runbook 06, under the same operator key:

  ```bash
  acpctl stop issue --key operator.seed --kid operator-1 --serial 9 --out stop.json \
    --policy failover-policy.json --policy-pubkey operator.pem --policy-kid operator-1 \
    --remove-custodian 3:custodian-3
  acpctl stop verify --in stop.json --pubkey operator.pem --kid operator-1   # prints the list's digest
  ```

  A removal names the policy by its serial and digest, a place in its set
  and the machine there: a custodian the policy names in that place, or a
  machine of its reserve that a replacement brought into it. Put the list
  where every custodian reads its stop list. Each custodian reads it at
  every round of its hearing and records `CUSTODIAN_LOST` with the ground
  `operator`, naming the list by its serial and digest; the machine's
  answers do not end that holding, and a restart does not. Two such
  holdings are the decision, and the replacement goes on as after a
  silence. The custodian removed is asked nothing in a decision about
  another, and nothing it says counts in one. A list is the whole of what
  the operator stops, revokes and removes: a newer list that leaves a
  removal out withdraws it (`CUSTODIAN_HEARD`, ground `withdrawn`), so
  name in each new list every removal you keep, until the replacement
  stands for every custodian; once it stands the removal names no member
  any more, and can be left out. A list older than one a custodian went
  by is not taken, nor another list of the same serial: each new list
  takes a higher serial. Under the operator's next policy, a removal of
  the policy before removes nobody.

  **When two replacements name different custodians lost.** A custodian
  astray, or two losses that overlap, can open the replacements of two
  different custodians. Each custodian accepts the openings of the
  replacements that leave one custodian out, and of no other: of a
  replacement of the other side it says once, at `INFO`, "this custodian
  accepted the openings of a re-dealing of the set that leaves another
  custodian out, and takes no part in this one", naming it. Where the
  custodians that stay accepted the openings of different sides — each
  of three named lost by the two others, or two custodians of four that
  stay in both and chose two sides —, no replacement comes to stand.
  Nothing is destroyed: the set opens every generation by its old
  sharing, and a failover gives the key as before; but the set is not
  made whole by itself, and the `WARN` above names the agreements that
  have not come. Sign the operator's next policy with the set you want
  (§6): a removal by the stop list does not help here, because a
  custodian that accepted the openings of one side takes no part in a
  replacement of the other (ADR 0042, decision 8, "What the rules do not
  give").

  **A machine of the reserve that does not answer is gone past.** Once
  the machine a replacement brings in has kept silent to a custodian
  that stays for longer than `lost_after` — three rounds in a row or
  more that brought neither its offer nor the contents of its parcel,
  the last more than that time after the first; a machine that answers
  only that it has nothing yet is silent, one that says that the
  operator's stop stands there is not —, the custodian says once, at
  `INFO`, "the machine of the reserve a replacement brings in has kept
  silent to this custodian longer than the policy's time to hold a
  custodian lost, and is gone past", naming the machine, the re-dealing,
  its rank and place, and since when; and it opens the replacement into
  the same place by the next machine of the reserve — its "opens its
  replacement" line names that rank. Of the two, one comes to stand.
  Past the last machine of the reserve there is none to open: the
  custodian says "a custodian held lost has no replacement to open", and
  why; provision a machine and sign the operator's next policy with it
  (§6).

  **A machine of the reserve runs `sagvd failover` too**, under the same
  policy and stop list, on a config of its own made as a custodian's:
  `key_escrow_path` is the escrow key the policy names for it, its
  signing key is the one named with it (`--reserve`, §4), and its
  `custody` section has `keys_dir`, `listen_address` at the endpoint the
  policy gives it, `tls` off the loopback, `peer_ca` and
  `redealings_dir`. The command says it is armed as a machine of the
  reserve. Until a replacement asks it in it holds nothing, has no word,
  hears no custodian and watches no primary; at its listener it answers
  the custodians that deal — for a key, for what its parcel holds, for
  how its set came to be. Asked in, it keeps shares in the place the
  replacement gives it — the same place when it is started again, read
  from where it keeps the replacement —, and takes its rounds. Once the
  replacement stands for it, it is a custodian of the set: it tends its
  shares, hears the others and is heard by them, and watches the primary
  as the others do. A machine of the reserve comes into one place — a
  replacement may ask it into another as well, and it follows the side
  the custodians accept —; the reserve is taken in the order the policy
  names it, and a machine of it that keeps silent is gone past.

  Between failovers the custodian takes each share the sentinel deals it,
  holds it to the seal record, records `KEY_SHARE_HELD` — naming the
  record whole by its digest, `record_sha256`, where it held the record's
  report to a chip as it read it: under a policy that pins the primary's
  chip, and on the standby's chain —, and says in its word what it holds
  and which key its next share is to go to. At a failover,
  however long after, the record a share was taken by is held to that
  line of the custodian's log and to the measurement the policy pins,
  not to the chip's maker again: a certificate that ran out since, a TCB
  raised since, or a maker that does not answer leaves it as it was. A
  record the custodian did not take is held to its report as the
  failover finds it. It keeps
  what opens its shares of every generation a failover could still
  choose: the generation the standby holds whole, the
  `--retain-generations` − 1 before it (two generations in all unless
  the policy says otherwise) and every later one; and whatever the
  policy's `--quarantine` could have a failover go back to — from the
  first of the run the newest generation older than the quarantine is
  in: what the sentinel sealed one after another within one segment of
  time (the quarantine's 62 − 2 × `--retain-generations`-th part, about
  25 minutes of a day with the default). A custodian that holds more
  than 64 generations — while the standby is behind or silent it
  destroys nothing — names in its word and its re-dealings at most 64,
  by one rule (ADR 0042, decision 9). Under a
  quarantine `--retain-generations` is at most 30. The keys of
  older shares it destroys, and records `KEY_SHARE_DESTROYED` before it
  does: from then on nothing on that host opens those envelopes.

  **A decision has a life.** When the primary fails, the custodian
  records its decision (`FAILOVER_DECIDED`), releases its share, and
  waits for the standby's receipt for as long as the decision is open:
  the policy's `--decision-life`, by the custodian's own clock. Its
  token tells the standby how long that still is, and the standby keeps
  the share for that long and no longer. So a key is assembled only
  while the decisions of `--threshold` custodians are open at once: one
  custodian alone gives nothing, and two that decide a life apart give
  nothing either — theirs are decisions about two events.

  A decision that runs out with no restore confirmed is closed on the
  custodian's log (`FAILOVER_NOT_COMPLETED`) and reported
  (`"status": "not_completed"`, with what it was last waiting for). The
  command does not end. The custodian tends its shares and watches
  again, and a failure it still sees is a new decision, on what it sees
  then. A custodian is taken out of service by no false alarm and by no
  restart.

  Stop a custodian while its decision is open and it exits 0 with
  `"status": "stopped"`: it has failed at nothing. Started again, it
  finds the decision on its own log and goes on with it before anything
  else: it confirms the standby's receipt by the release its log
  records, and releases its share again only if it sees the failure
  then. While it does that it tends no share and has no word to give
  (`GET /v1/custody/word` answers 404), as during any failover. A
  decision that ran out while the host was down is closed on the log at
  the next start.

  A standby that is killed while it restores loses the key: it was in
  memory. Started again, it names nothing until a custodian comes, and
  the custodians whose decisions are open see that: each comes again,
  brings its share again, and the standby assembles the key and
  restores. Nothing is asked of the operator, and no decision is spent
  on it.

  A custodian releases its share of a generation it has checked, and
  refuses one it has found wanting. What it could not check — the
  standby did not give it a record, what came was not the sentinel's,
  the maker of a chip did not answer — it has not found wanting: it
  releases nothing, records `KEY_RELEASE_DENIED` with the reason, and
  comes again, after 2 × `-poll`, then 4 ×, up to thirty seconds.

  Give a decision a life longer than your standby takes to restore and
  gate. A standby that has the key and takes longer loses nothing: the
  custodians' decisions run out, the primary is still silent, they
  decide again, and they confirm the restore under the second decision
  — but that is one round more, and a `not_completed` on each log. Do
  not make it much longer than that either: it is also how far apart
  two custodians may see a failure and still be counted as seeing one.

  One refusal needs a person. If the custodians decided, the standby
  restored, nobody confirmed it in time, and the primary then proved
  alive — the custodians had lost sight of it, not it its life — the
  standby holds a restore of an alarm that is over. A custodian whose
  share gave that key will not confirm it for a later failure: `the two
  are about two alarms … moving to it takes a new policy`. Issue a new
  policy, with a standby that has restored nothing.

  None of this stands in the way of its watch. The custodian looks at
  its copy of the outbox for the primary's failure at every `-poll`,
  whatever the tending of its shares is waiting for — the standby's
  answer, or the certificate of a chip it sees for the first time — and
  from the moment it sees the failure the tending begins nothing more:
  no record, no key, no word. Fill `vcek_cache_dir` all the same, before
  arming, with the certificate of every chip whose report this custodian
  verifies — the primary's (§4), the standby's and each custodian's:
  `acpctl tee prefetch` on each machine, and the files copied over
  ([air_gap.md](runbooks/air_gap.md)). A certificate that is not there
  is asked of AMD at first sight, AMD answers bursts with a wait, and
  until the answer the custodian takes no share and destroys no key on
  that chip's report.

  What the standby holds is the standby's to say. Before it destroys a
  key, the custodian asks the standby, under its own signature, which is
  the newest generation it holds whole
  (`POST /v1/crosscloud/holding` at the standby's endpoint, by the
  transport and the verifier registry a release uses), and takes the
  answer only under the report of the standby's TEE at a measurement the
  policy pins. A standby that does not answer, or holds no later
  generation whole, destroys nothing: the keys stay, the custodian logs
  why once (`no key is destroyed yet`), and it asks again no more often
  than `-ask-standby-every` (30 s). The record of a destruction names
  the standby's word it rests on, with two times: the standby's, when
  it gave the answer, and the custodian's, once it had it. And no key
  is destroyed while the operator's stop list stops everything or
  refuses that standby (§7).

  What a key opens the custodian does not read from its copy of the
  outbox alone: its own audit log says which shares it holds under
  which key, and a copy that has lost its oldest records destroys
  nothing. A key the custodian has no record of a share under is held
  to open the last generation before the copy begins. A destruction
  that is on its log and was not carried out — the host stopped between
  the two — is carried out first at the next start.

  The custodian's escrow key goes the same way once the sentinel deals to
  the keys of its words: the file at `key_escrow_path` then holds the
  record of the destroyed key's public half, `sagvd identity` prints
  `"key_escrow_storage": "destroyed"`, and the policy goes on naming the
  custodian by that key. A key that took shares of two chains goes only
  when every share under it may. The escrow key is such a key when, after
  a failover, the standby's sentinel dealt to it while it held no word of
  this custodian: it then stays on the policy's count, whatever the
  primary's generations under it, and it goes once a re-dealing has put
  every share under it in force.
- **The sentinel** deals to the custodians the policy names: `acpctl
  sentinel watch … --policy failover-2.json --operator-pub operator.pem
  --operator-kid operator-1`, in place of `--escrow-to` (§3). It starts
  only under a policy the operator signed that names its own key and,
  when the policy pins the primary, the TEE it attests with. It asks each
  custodian for its word at the endpoint the policy gives, and verifies
  the report of each custodian's chip with `--custodian-verifiers`: the
  verifier registry file the custodians verify one another's words with
  (`crosscloud.verifier_registry_path` on their hosts). Give the
  sentinel that same file, so that a word it takes is one the custodians
  take: the same chain, the same floor (`min_reported_tcb`, `sev_snp`),
  the same cache of certificates. A custodian stands on an SEV-SNP
  family: `gcp-sev-snp`, `gcp-sev-snp-vtpm`, `aws-sev-snp` or
  `azure-sev-snp`. The policy pins its launch measurement, and the
  file's entry of its kind gives what else that family's verifier
  asks for: the AMD chain; for `aws-sev-snp` the VLEK chain and the
  provider (`csp_ids`); for `gcp-sev-snp-vtpm` and `azure-sev-snp`
  the boot (`pcr_digests`), since on those two the vTPM measures
  the system the custodian runs, which the launch measurement does
  not (ADR 0037); and for `azure-sev-snp` the AMD bulletins whose fixes
  Azure's hosts do not show yet (`sev_snp.accept_without`,
  [the chip Azure gives](../../deploy/azure/README.md#the-chip-azure-gives)).
  `--custodian-ca` names the CA bundle
  of the custodians' endpoints when their certificates are not under the
  system's roots. The sentinel follows no redirect either: an endpoint
  that answers with one has answered, and is asked again at the next
  round. A custodian's share goes to the key its newest word
  names, and to its escrow key of the policy while the sentinel holds no
  word of it. `heartbeat.json` in the outbox names the policy the
  sentinel deals under (`custody.policy_serial`, `custody.policy_sha256`:
  the same two as in the record of every generation) and says under `custody.holders`,
  for each custodian, the number of the newest word the sentinel holds of
  it, the digest of that word (`word_sha256`: the bytes of
  `custodian-<n>.word.json`), and the newest generation that word says
  it holds — or the fault it reports. A sentinel that is started again
  takes up the words its last heartbeat names without asking a chip's
  maker again, and seals nothing until it has asked every custodian
  once (`nothing is sealed yet: the sentinel was started again`, at
  `INFO`). They are asked beside one another: custodians that do not
  answer delay that first seal by the bound of an answer, ten seconds,
  however many they are. Once a custodian was replaced
  the heartbeat names, beside the re-dealing its set came by
  (`custody.in_force`), the lineage the sentinel deals by
  (`custody.lineage_sha256`: the bytes of `custody-lineage-<serial>.json`
  in the outbox). A sentinel that is started again reads that lineage
  for its set as it took it; a lineage in the outbox that its last
  heartbeat does not name it holds to the policy again — each statement
  to its maker's signature and to what its report claims, which asks no
  chip's maker — and does not start when it cannot (`the lineage of the
  custodians' set in <outbox> does not hold`). While it runs, a lineage
  a custodian gives that it cannot take is said once (`a custodian's
  lineage was not taken`, `WARN`, with the reason). When the outbox
  could not keep it, the sentinel asks for it again a minute later and
  goes on dealing to the set it has until then; any other reason is the
  lineage's own, and that custodian is asked again when it says another
  word. A custodian that could not take its share (`CUSTODY_FAULT` on
  its log) has the sentinel seal the state anew, once, as the next
  generation under a new key: the key of the one it could not take is
  erased by then. A custodian whose faults keep coming is answered less
  and less often — a minute after the first, twice as long after each,
  a day at the most — and the sentinel's log says `a custodian's fault
  waits` (`WARN`) once for each wait, with the custodian and how long;
  the heartbeat names the fault all the while. Look at that custodian:
  one that says in turn that it holds its share and that it could not
  take it is not doing what a custodian does. So has a custodian that is started again without a key
  it took a share with: when the key's file is gone from its
  `keys_dir` and its log holds no destruction of that key, it logs
  `this custodian can give a share it held no more` (`ERROR`), records
  the `CUSTODY_FAULT` once, and holds its share of the state sealed anew
  under a key it has. Look at the custodian's disk: a key's file leaves
  that directory only by a destruction, which leaves a record in its
  place. A shares file in a custodian's copy that is not the
  file the sentinel's record names is no such fault: the record names
  its shares file by digest, and what carries a copy can damage it. The
  custodian's log says `this custodian could not hold its share to the
  record` with the two digests, at `WARN`, once for each change, and the
  custodian takes its share at the pass after its copy holds the file as
  the sentinel wrote it. Look at what carries its copy of the outbox.
- **The standby** is given the policy in place of one authority's key:

  ```json
  "custody": { "policy_path": "/etc/vg/failover-2.json", "operator_kid": "operator-1",
               "operator_public_key_path": "/etc/vg/operator.pem" },
  "genome":  { "bundle_dir": "/var/lib/acp/outbox-replica", "restore_dir": "/var/lib/acp/restored" }
  ```

  with no `source_authority`. It starts only under a policy the operator
  signed that names custodians and names it — its TEE family and its
  measurement — as the standby. Its `bundle_dir` is a copy of the whole
  outbox: the records and the shares files with the bundles. It takes a
  share only from a custodian of the policy, and no whole key from anyone.
  It holds a generation whole only when the bundle's digest is the one
  the generation's seal record names — it reads each bundle once for
  that — so a bundle that arrived in part is not restored from, and is
  logged (`a bundle here is not the one its generation's record names`).
  So with the generation's shares: a file in its copy that is not the one
  the record names by digest leaves the generation not held whole, and is
  logged once for as long as it stays so (`the shares file here is not
  what its generation's record names`, at `WARN`, with why). The standby
  then names the generation before it; look at what carries its copy.
  It tells a custodian of the policy that asks, under its TEE's report,
  which is the newest generation it holds whole; each custodian is
  answered once a second at most.

  Under a policy that names a reserve, the set of custodians changes when
  one is replaced, and nobody signs a new policy for it: the standby
  follows the set in force by the lineage its copy of the outbox keeps
  beside the sentinel's records (`custody-lineage-<serial>.json` — the
  whole outbox is copied, so it comes with the rest). It holds that
  lineage to the policy with every machine's TEE verified, and needs the
  registry those reports are verified with — the file the custodians'
  own `crosscloud.verifier_registry_path` names:

  ```json
  "custody": { "policy_path": "/etc/vg/failover-2.json", "operator_kid": "operator-1",
               "operator_public_key_path": "/etc/vg/operator.pem",
               "custodian_verifiers": "/etc/vg/verifiers.json" }
  ```

  Without it, it does not start under such a policy
  (`custody.insecure_simulated_custodians` accepts simulated machines, for
  tests). From the lineage on it takes shares, refusals and questions from
  the machines of the set in force, place by place, and from no other: the
  machine that was replaced is no custodian there, and what it released or
  refused there is dropped. `/v1/crosscloud/custody` names the set it
  hears (`custodians`, `in_force`), and why the lineage that its copy
  keeps, or one that a custodian carried there, is not taken, for as long
  as it is not (`lineage_refused`).

  The copy may be short of the lineage: once the primary is lost the
  copying stops, and the record of a generation dealt to the set in force
  can have arrived while the lineage did not. Nothing is asked of the
  operator for it. A custodian whose set a replacement made carries its
  lineage in each handshake with the standby, under its signature; the
  standby holds it to the policy, writes it into its copy
  (`custody-lineage-<serial>.json`) before it hears the set it shows, and
  logs `the lineage the custodian carried is taken`. The machine that came
  in is heard in that same handshake. One that is not taken is logged
  with the reason (`the lineage the custodian carried is not taken`) and
  named in `lineage_refused`. Copy so that the copying neither deletes
  what the standby wrote there nor puts an older file over a newer one
  (`rclone copy --update`, not `rclone sync`): an older lineage would not
  be taken, but after a restart the standby would hear the set it shows
  until the next handshake brings the later lineage again.

  A handshake's body — and a token's, a refusal's, a holding's — must
  arrive within `http.write_timeout_seconds` (the time the standby gives
  its answer, 30 s by default), or the standby stops reading it and
  answers `read body failed`. A handshake of more than
  4 MiB — one that carries a long lineage — is read two at a time: a third
  is answered `503` with `Retry-After: 1` and `come again`, and the
  custodian comes again by itself.

Which generation is restored is not for one custodian to choose: their
copies of the outbox come by different ways and can differ when the primary
is lost. The standby tells every custodian, under its TEE's quote, which
key it is assembling — that of the newest generation it holds whole — and
each custodian holds that generation to its own checks before it releases
its share: the sentinel's record under the policy's key and chip, the
quarantine and `--max-rpo`, the operator's stop. A custodian whose copy is
behind, or has lost its oldest records, takes the records it lacks from
the standby and checks them the same way; a file of its copy that does
not verify gives way to the standby's that does. The sentinel's last word
it takes the same way, with one thing more: the standby names, in that
same answer and under the same quote, the words of the sentinel's that
its copy holds — its latest heartbeat and its report of a compromise, by
file and digest — and a custodian whose own copy is behind takes the word
named, and no other. A word it was named and could not read is no reason
to refuse: it records that it could not hold the generation to its checks
(`KEY_RELEASE_DENIED`), releases nothing, and comes again; each time, its
log says what it waits for (`no share released, and no word on the
generation: this custodian comes again`, with the reason). A stop that has reached all but `threshold − 1` of the
custodians stops every release (§7).

**The standby steps back.** A custodian that finds the generation named
wanting — sealed within `--quarantine`, after the sentinel's last word,
past `--max-rpo`, not dealt as the policy says, or with a share of its own
that does not check — tells the standby so: a refusal under its signing
key, given in its own handshake, with the reason, and on its own log first
(`KEY_RELEASE_DENIED`, with a `refusal_id`). When so many custodians have
refused a generation that `--threshold` of them can no longer release it —
two of three — the standby erases what it holds of that generation and
names the newest it holds whole before it. The custodians come again, and
those that vouch for that one release. Under a quarantine the standby
names the first of the run the newest generation it holds whole older than
the quarantine at the sentinel's last word in its copy of the outbox is in
— less than a segment of time older than what one authority restores (§5,
above) — or, when it is behind, the generation it holds whole: what every
custodian keeps, and a machine that came in by a replacement holds. It does
not step back through the quarantine,
however many generations were sealed within it; it steps back from what a
custodian refuses for another reason, or when its copy knows a later last
word than a custodian's. A generation sealed under a stolen sentinel key
after the sentinel's last word does not hold the failover up.

What was stepped back from is not in the restore, and every party says so:

- the standby's receipt, under `custody.stepped_back`: each generation,
  the newest first, with the refusals — custodian, decision, request,
  refusal, reason;
- each custodian's report, under `custody.stepped_back`, and its log:
  `the standby stepped back: the generation restored is not the newest it
  held whole`, with how many generations;
- each custodian's audit log: its own refusal, and the receipt's account
  with the restore it confirmed.

A refusal is counted as a share is kept: for one custodian once, for as
long as that custodian's decision is open. One custodian alone sends the
standby nowhere. When the refusals have run out — the failover was not
completed in the life of those decisions — the newest generation is named
again, and the custodians decide on it anew. The standby steps back from
eight generations at most. From the ninth it names nothing, the
custodians' reports end `not_completed` with `it has stepped back from 9
generations`, and it is yours to look at: eight generations in a row that
your own custodians refuse are not a failover to wait out.

`GET /v1/crosscloud/custody` on the standby shows where each key stands:
the shares it holds, the releases a key was assembled from, and any share
it refused, with the custodian that signed it; and under `refused` every
generation custodians have refused — who, why, until when the refusal is
counted, and whether the standby has stepped back from it
(`stepped_back`). Right after a step back it names no key (`assembling`
is absent) until the next custodian comes.

**After the restore, under a policy that also names the standby's
sentinel** (`--standby-sentinel-pub`, §4), the standby goes on by itself as
it does under one authority (§2, §6), and the custodians go on with it:

- **The standby's own sentinel** is one of the services its
  `after_restore` starts (§2), under the same policy: `acpctl sentinel
  watch … --policy failover-2.json --operator-pub operator.pem
  --operator-kid operator-1 --custodian-verifiers … --tee gcp-sev-snp
  --parent {bundle}`, with the key the policy names for it. It starts
  only on the standby's TEE at a measurement the policy pins for that
  sentinel, and on an outbox that holds none of its generations only with
  `--parent`. It deals to the same custodians, and seals nothing until it
  holds the words of `--threshold` of them: by then the custodians have
  left the escrow keys of the policy and may have destroyed them, and a
  generation dealt to those keys is one nobody could open. Until then it
  logs `no generation is sealed yet`, once, and its heartbeats go on. The
  share of a custodian that does not answer — one lost with the primary —
  goes to that custodian's escrow key of the policy, where nobody takes
  it; the others' give the key back.
- **Each custodian** is started with `-standby-outbox`: its copy of the
  standby's own outbox, the records and the shares files. Its run does
  not end with the restore. By itself, on its own log, it records
  `CHAIN_CONTINUED` for the generation after the one restored, once, and
  writes the report again with `continued`. It accepts for that only the
  seal record signed by the standby sentinel's key, naming the restored
  bundle as its parent, carrying the standby chip's report at a pinned
  measurement, and dealing the key to the policy's custodians: the
  policy's threshold, and each share to a key that is its custodian's.
  A record that fails a check is noted once and waited past. Whether its
  own share of that generation is good is a record of its own, as for
  every generation: `KEY_SHARE_HELD`, or `CUSTODY_FAULT`, and the
  sentinel seals anew.
- **A custodian that released nothing** of the generation restored — its
  share did not open, or it refused the generation and the others did
  not — confirmed no restore, and follows the others. In its copy of the
  standby's outbox it holds the record that continues the chain as they
  did, holds its parent to a generation of the primary's chain whose
  record it holds itself, and holds the words that stand beside the
  record's shares: of as many custodians as the policy's threshold,
  each under this policy, under its custodian's signing key and chip,
  addressed to the standby's sentinel, and naming the record's parent as
  the generation restored. Every word to the standby's sentinel names
  that generation (`restored`), and the standby's sentinel takes no word
  that names another: a record whose parent is not what the words beside
  it name is set aside, and the log says so. Then its log says `this custodian
  released nothing of the generation restored, and follows the others`,
  with the custodians whose words it went by; a decision of its own
  that was open is closed (`FAILOVER_NOT_COMPLETED`), `CHAIN_CONTINUED`
  is recorded once with `followed_by`, and its report says `"status":
  "followed"`. From there it does what the others do: it decides
  nothing more under that policy, answers the standby's sentinel for
  its word, and holds a share from the next generation sealed. It does
  so also while it still sees the primary: the two that left give the
  key, and the one that stayed gives none. Look at its record for why
  it released nothing — `CUSTODY_FAULT`, or its refusal. Nothing is to
  be done for it to come back.

  From the restore on the custodian tends the standby's chain as it
  tended the primary's. It answers the standby's sentinel for its word
  and takes each share that sentinel deals it. A word is addressed to
  one sentinel. Until the restore is confirmed on its log, the
  custodian's answer is the word it has for the primary's sentinel; the
  standby's sentinel does not take that word, and asks again. The
  custodian destroys no key of the standby's chain on the policy's
  count: no standby is left to say that it holds a later generation
  whole, so those keys are kept until the next policy names one. The key
  of a share a replacement replaced it destroys as it did before the
  failover: that rests on no standby's word. What it holds of the
  primary's chain it keeps, closed: it takes nothing the primary's
  sentinel signs after the generation the standby went on from, takes
  what was sealed up to it when that reaches its copy late
  (`KEY_SHARE_HELD` after `CHAIN_CONTINUED`, naming the primary's
  sentinel), destroys by the rules it had, and a replacement deals those
  generations with the standby's. Keep the copy `-outbox` names where it
  is after a failover. And it watches the standby's sentinel
  as it watched the primary's; a trigger there is recorded as
  `FAILOVER_DECIDED`, declined, and ends the run with exit code 3: sign
  the next policy (§6).
- **A custodian started again** after the restore was confirmed on its
  log takes the failover up from there, as one authority does: it
  prints a report marked `resumed`, answers for its word, tends the
  standby's chain from what its log says it holds, records the chain if
  it is not on record yet, and goes on watching the standby. Nothing is
  decided, released or recorded a second time. It is the custodian it
  was before it was stopped: it keeps the primary's chain, closed, from
  the copy `-outbox` names — give it the same `-outbox` as before —,
  takes its part in the replacement of a lost custodian, and hears the
  set in force for it. A machine of the reserve that had come into a
  custodian's place is started the same way, and keeps that place.

Six things about a custodian's keys are the operator's to decide:

- **Keep `keys_dir` and the escrow key file off snapshots and backups.** A
  destroyed key is overwritten and removed. A copy of the disk taken
  before still holds it, and it opens on the same chip at the same
  measurement. A custodian is not restored from a backup: one that is
  lost is replaced. A key on its way out is moved to a hidden name beside
  its file (`.<name>.wipe`) before it is overwritten; a custodian stopped
  in the middle finishes it when it next starts. Leave such a file where
  it is.
- **Set a quarantine if what was sealed before an intrusion must stay
  recoverable after it.** With `--quarantine 0s` a custodian keeps what
  opens the newest `--retain-generations` generations and nothing older,
  so whoever can change the state the sentinel watches that many times
  has the keys of every earlier generation destroyed. With a quarantine a
  custodian destroys a key only that long after it first saw the
  generation that followed — by its own clock and its own log, whatever
  dates the primary writes. At a failover the custodians refuse what was
  sealed within the quarantine, and the standby steps back to the newest
  generation before it: the cost of a quarantine is the training since
  that generation, and the report names what was left out
  (`custody.stepped_back`).
- **Watch how far the standby is behind.** While the standby does not
  hold a later generation whole, or cannot be asked, the custodians
  destroy no key. That is right — it is what the standby could
  still need — and it is also keys kept longer than the policy meant. A
  custodian that logs `no key is destroyed yet`, and no `this custodian
  destroyed a key` after it, is the sign; the cause is the replication of
  the bundles, or the way from the custodians to the standby.
- **Keep a custodian's copy of the outbox whole.** A copy needs the
  sentinel's records and the shares files, not the bundles; what
  replicates it should add files and not remove them. A copy that has
  lost its oldest records is safe: the custodian keeps the keys of the
  generations before it for longer, and under `--quarantine` keeps every
  key until the copy shows a generation older than the quarantine. It
  is also keys kept longer than the policy meant.
- **A new policy keeps what was sealed, and begins at the escrow keys.**
  What the sentinel sealed under the policy before stays the custodians'
  to release under the new one, for as long as the new policy names the
  same machines: the word beside each share is held to the custodian the
  new policy names in that place, whichever of your policies it was
  given under. Put another machine in a custodian's place and that
  machine cannot take the shares dealt to the first one's keys. It says
  so (`CUSTODY_FAULT`), and the sentinel seals the state anew for the
  set the policy names now. That costs one generation and needs no
  person; until that generation is dealt, a failover under the new
  policy releases nothing sealed before. So change a custodian with the
  primary alive, and one at a time.

  A custodian's word to a sentinel is given under one policy, so a
  sentinel started under the next holds none at first. A share it deals
  to an escrow key the custodian has destroyed cannot be taken; the
  custodian says so in its word, and the sentinel seals the state anew
  to the key that word names. That costs one generation too. Start the
  custodians under the new policy before the sentinel and it does not
  happen.
- **A new policy reaches the custodians one after another, and they go
  on hearing each other.** A custodian tells another that it is there
  whatever policy that one is under, and says in its log when one
  answers under another policy than its own. What it holds lost it says
  only to a custodian under the same policy, so custodians under two
  policies decide nothing together until they are under one. A failover
  in the middle of the change restores what the custodians hold: a
  custodian still under the policy before holds a generation the
  sentinel dealt under the next one to its own place, gives its share
  when that place is dealt to it, and refuses it only when it is not
  (its log names the later policy) — not for a machine the next policy
  put in another place.
- **A custodian whose measurement changes is a lost custodian.** Its
  keys were sealed at the measurement before and do not open at another
  — its image was changed, or the cloud changed the firmware under it —
  and the others do not hear it at a measurement the policy does not pin
  for it: after `--lost-after` they hold it lost. It is replaced, by a
  machine with keys of its own; it is not brought back.
- **After a failover, sign the next policy.** Until a policy names the
  next standby, the custodians destroy no key of the generations sealed
  after the failover on the policy's count. That is right — there is no
  standby whose word a destruction could rest on — and it is keys kept
  for as long as the next policy is not signed. A custodian lost in that
  time is replaced all the same, and the keys of the old shares its
  replacement replaced are destroyed: the lost machine's share opens
  nothing with another.

What this build does not do yet: a machine the policy pins is
verified on an SEV-SNP
family alone (`gcp-sev-snp`, `gcp-sev-snp-vtpm`, `aws-sev-snp`,
`azure-sev-snp`): a policy that puts a custodian on another family
is refused when the sentinel and the custodians start, and a
sentinel itself attests on `gcp-sev-snp` (§3). An authority that
held genome keys in escrow before a chain moved to custodians still holds
the keys of the earlier generations: retire its policy when the chain
moves.

### Reading the report

| Field | Meaning |
| - | - |
| `status`, `error` | `restored`, `declined` or `failed`, and for `failed` why. `integrity[restore_failed]` is the standby's own word that its restore failed, with its reason after it — a bundle that did not open, a required gate that could not be run; nothing was started there (§2). `operational[restore_in_progress]` is the last answer before `-confirm-wait` ran out. On a custodian also `not_completed` — its decision ran out its life with no restore confirmed; `error` says what it was last waiting for, and the command goes on; under a fleet also one it closed before that, the move having come to nothing on the server it went to: the turn is decided anew at once, and `server_fault` of that `FAILOVER_NOT_COMPLETED` on the log names what it came to. Signed by the server's TEE: `restore_failed`, `restore_refused` (it restored something else than was released), `release_refused` (a machine the policy releases nothing to, or one the stop list revoked). Found by time alone: `not_taken` (it took no share), `not_restored` (it had the key, and no restore was confirmed), `not_gone_on` (it was confirmed, and the server did not go on). That server is left out of the choice for as long as a decision lives (ADR 0044, decision 5) — `stopped`, when it was stopped while its decision is open (§5) — and `followed`: it released nothing of the generation restored and follows the others by their words (§5, under a policy that names custodians), with `continued` and no restore of its own |
| `trigger.kind`, `trigger.at` | `compromise-report` (when the sentinel detected it), `heartbeat-timeout` (the last heartbeat) or `stopped-overdue` (the stop that was not lifted in time), by the primary's clock |
| `trigger.kept` | `true` when the heartbeat the trigger stands on is one this executor counted before it was started again, and took up from its own record: in this run it saw no heartbeat rise, and `timing.detect_seconds` is counted from that heartbeat's own time |
| `trigger.primary_measurement_hex` | what the trigger record's TEE report attests, under a pinning policy |
| `ignored` | records that did not count: unsigned, foreign, or — under a pinning policy — without the primary chip's report |
| `trigger.tripped` | the wires that fired |
| `decision` | `failover` or `declined`, the reason, and the decision ID the release carries; under a fleet, of a trigger that was declined, `stop_serial` and `stop_sha256` — the operator's stop list it was declined under, by its number and by the digest that `acpctl stop verify` prints —, with the name and the key it is signed under (`stop_key_id`, `stop_key_sha256`), or `bound_until` — until when a decision that was closed early binds this custodian (ADR 0044, decision 5) |
| `genome` | the generation restored, its bundle digest, key ID and seal time; `chain_end` is the newest verified generation in the outbox |
| `set_aside` | records not chosen, and why (after the sentinel's last word, after the cutoff, unattested, damaged, outside the chain) |
| `release.policy_version` | `…;failover=<serial>;revocation=<serial>` |
| `restore.gate` | the standby's gate verdict, signed by its TEE |
| `timing` | `detect_seconds`, `release_seconds`, `restore_seconds`, `gate_seconds`, `failover_seconds`, `rto_seconds`, `rpo_seconds` |
| `continued` | the generation with which the standby continued the chain: its sentinel, the measurement its record was attested at, the generation, its bundle and its parent's, `sealed_after_restore_seconds` by the standby's clock, and `set_aside` — what the standby's outbox held as that generation and did not count; on a custodian that follows the others, `followed_by` — the custodians whose words it went by, each with the digest of the word |
| `standby_trigger` | a trigger on the standby after the failover and the decision recorded for it (`declined`); its `primary_measurement_hex` is the standby's, the primary by then |
| `custody` | on a custodian: its `index`, the policy's `threshold` and number of `custodians`; `taken_up` — this run went on with a decision it found open on its log; `released` — the keys this run released its share of; `share_used` — whether its share was among those the key was assembled from (with every custodian alive one of them is told `false`: a key needs only `threshold` shares, and the restore is confirmed all the same); `releases` and `refused` — what the standby's receipt names; `stepped_back` — the generations the standby stepped back from, the newest first, each with the custodians that refused it and why: what was sealed after the generation restored is not in the restore. A run that was started again and released nothing reports under `release` the release of its log that the restore was confirmed by, and no `trigger` or `timing` of its own |
| `ring` | under a policy that names a fleet ([ADR 0044](../adr/0044-a-fleet-and-a-rule-the-ring.md)): `turn` and `primary`, the turn the ring is in and the number of the server it is on — what the operator signs the fleet's next policy with (`acpctl failover issue --after`) —; `since`, the turn this policy took the ring up in; and `moves`, the moves done under it, each with its `turn`, the servers it went `from` and `to`, the generation the new server `continued` with, this custodian's `decision_id` when it carried the move out itself, and the alarm it was made on (`cause`) |
| `resumed` | this run took the failover up from the audit log; the trigger, the release and the timing are those of the run that carried it out — kept when `-report` names the file that run wrote, absent otherwise |
| `audit_tip` | the log's tip after the last thing recorded; verify with `acpctl audit verify` |

## 6. After a failover

The standby is now the primary.

**With `after_restore` configured and its sentinel named in the policy**
([ADR 0041](../adr/0041-a-standby-goes-on-by-itself.md)) it has gone on by
itself: training continues from the restored genome, its own sentinel seals
what training produces as the chain's next generations, the model answers,
and the authority has recorded the chain it continues and watches it.
Under custodians each of them has recorded it by itself, and holds its
share of every generation sealed since (§5). What
is left for a person is the next hop: choose the next standby and sign a
new policy with a higher serial — this machine's sentinel as the primary's
(`--sentinel-pub`), the next standby and its sentinel.
On record ([C62](../../VERIFIABLE-CLAIMS.md#c62)), on three SEV-SNP hosts
on Compute Engine: the standby's command had its sentinel, the answers and
the training started 5.1 s after the receipt was signed; the first
generation it sealed, 346 s after the restore, was on the authority's
log as `CHAIN_CONTINUED` 4 s after it was sealed.

**Without them**, protect it by hand:

1. Start a sentinel there on a new outbox, continuing the chain:
   `--parent <the restored genome's bundle>`.
2. Choose the next standby and sign a new policy with a higher serial, pinning
   the new sentinel's key.

Either way, until the next policy is signed nothing moves again: a trigger
on this machine is declined on the record. That is deliberate: every hop
takes an operator signature.

**Under custodians, the next policy.** Name in it the set in force: when
a replacement has dealt the set anew since the policy before (§5), the
set it left, each machine in its place — the next policy then goes on
with that replacement where it stands, even if the operator signs it
before every custodian has put the replacement's shares in force, and
releases what it dealt: of a generation sealed before the replacement
stood, to the set before it, the custodians release their shares of the
sharing the replacement made, and nothing of the sentinel's dealing to
that set. Each custodian keeps its own copy of every chain
it tends, in `keys_dir/chains`: the records and shares of each
generation as it read them, the sentinel's latest heartbeat, and each
policy it tended the chain under. Under the next policy it tends the
chain before from that copy, closed, held to the policy it was tended
under: give each custodian's verifier registry an entry of each kind of
TEE that policy pins too, where the next pins it no more — the family
of a custodian the replacement took the place of. A custodian whose
registry has none does not start under the next policy, and says which
("the policy pins a … custodian …, and nothing was given to verify a …
report with"). A replacement deals that chain's
generations anew with the rest, the keys of their old shares go once the
new shares are in force, and what opens a generation the next policy no
longer keeps goes by that policy's count, on its standby's word — the
standby of the policy before is asked nothing of it. So the copy of the
old primary's outbox the custodians read under the policy before
(`-outbox`) is not read under the next one, and may be cleared once
every custodian runs under it. Nothing in `keys_dir/chains` is secret;
it is kept with `keys_dir`. Each custodian gives that copy on its
listener (`GET /v1/custody/chains`, `GET /v1/custody/chain`): the
policies, the records and the sentinel's heartbeat, each signed by you
or by the sentinel — not the shares files. A machine of the next
policy's reserve that comes in by a replacement was in no set the chain
before was dealt to: it takes that chain from the custodians that deal
to it, each file held to your key or to the sentinel's, and needs
nothing from you for it. It asks them all at once and waits for each no
longer than the policy's time for an answer (a sixth of
`--lost-after`); what one did not give comes at the next round, which
asks only for what is still missing.

Training goes on there from the restored genome (ADR 0040), on the
destination's runtime and base:

```bash
python -m vg_genome finetune --continue /path/to/restored/<key id> --base /opt/base \
    --steps <the total to reach> --out /path/to/next
python -m vg_genome replay --genome /path/to/next --base /opt/base   # "exact": true — the whole recipe, on this machine
```

The recipe, the data and the fixtures' prompts are the genome's; only the
number of steps is yours. What the old primary trained after the genome that
failed over was sealed is lost with it (the report's `rpo_seconds`); the
steps are taken again here. Whether they are the steps the old primary would
have taken is `replay`'s to say: `"exact": true` means the continued adapter
is the whole recipe computed on this machine, to the bit — expect it where
the gate judged the restore EXACT, and read `max_rel_l2` where it did not.
On record ([C61](../../VERIFIABLE-CLAIMS.md#c61)): between AMD Milan hosts on
Compute Engine and EC2 it was exact.
The sentinel of step 1 seals the result as the chain's next generation.

The old primary's outbox is closed by its compromise report. Keep it for the
incident review. `acpctl genome chain --dir` walks it offline.

## 7. Stopping a failover

- An operator stop list with `--all`, or revoking the standby's measurement,
  refuses the release at the next attempt, including one in progress: a
  custodian whose decision is open reads the list anew before every
  release, and its run ends as failed. The refusal is recorded
  (`KEY_RELEASE_DENIED`, with the serial and the digest of the list that
  refused).
  Under a policy that names custodians it also stops every custodian it
  has reached from destroying a key: what the stop finds is still there
  when it is lifted. A custodian reads the list anew before every
  destruction, with its log open. A list it cannot read, one with a lower
  serial than a list it has gone by, another of the same serial, and one
  that another key signed under the same key ID, releases and destroys
  nothing: its log says so
  (`no share released, and no word on the generation: this custodian
  comes again`, with the reason), and it goes on once a valid list is
  in place. Write the list under another name and rename it into place.
  No custodian replaces another under the stop: none is decided lost, no
  round of a replacement is taken, and one under way ends (`no re-dealing
  goes on while the operator's stop stands`, once, with the list's serial
  and reason). It goes on from there when the stop is lifted.
  Under a policy that names a fleet no custodian's run ends by the list.
  With `--all` an open decision is closed as not completed, and after the
  lift the turn is decided anew. A stop that comes while a custodian waits
  for the servers' answers keeps it from deciding, whatever they answer. A
  custodian that trusts no record of the server the turn is on destroys no
  key, with or without a stop: it cannot tell whether the list revokes that
  server. A list that revokes the server a move is
  going to takes the move away from it: no restore there is confirmed, its
  sentinel is given no word, and the turn goes to another server (ADR
  0045, decision 7).
- A newer policy serial retires older ones: the executor refuses a serial below
  the highest on record — the highest it was started under
  (`POLICY_IN_FORCE`, written at the first start under each policy) or
  acted under. Putting an older signed policy file back on a host does not
  bring that policy back: issue a new one with a higher serial.
- Let the policy expire (`not_after`), or stop `sagvd failover`.

## 8. The drill

`test/integration/failover_test.go` runs the drill locally with the real
binaries: an intrusion (canary touched, model tampered), a primary killed
with SIGKILL, a primary attested by its (simulated) TEE and pinned in the
policy followed by a rogue sentinel with the stolen seed on another TEE
(ignored, declined), a sentinel stopped and not back within the grace, and
the standby that goes on by itself: its command starts its own sentinel on
the restored tree, the authority records the chain, the generation the
standby sealed is released again beside the run that watches it, the
authority is restarted, and declines when the standby is lost in its turn;
and a standby whose gate cannot be run, which starts nothing while the
authority reports the failed restore at once, under its own code.
On hardware, `scripts/hardware-test/gcp-failover` runs the same across two
SEV-SNP confidential VMs, the authority's escrow key sealed to its chip;
`scripts/hardware-test/closed-turn` runs the standby that goes on by itself
across three, the authority on a machine of its own, and once more with a
standby whose gate cannot be passed (C62).

`test/integration/custody_test.go` runs the drill under custodians (§5),
with the real binaries: the primary lost and a custodian with it, and the
key given by the two that remain; one custodian alone, whose decision
runs out and is closed and who gives the key with a second custodian
afterwards; a custodian killed between its decision and the receipt, which
goes on with that decision when it is started again and confirms the
restore by its own record; a spoiled share, named, while the others
restore; a key for each share and the old keys destroyed; a standby that
is behind, which loses nothing, and one that catches up and lets the keys
go. And the standby that goes on by itself under custodians: its own
sentinel deals what training produces there to the same custodians, each
custodian records the chain by itself and is started again, and the chain
moves a second time under the next policy — the generation sealed after
the first failover released by the same two custodians before anything is
sealed under the new policy. The kit for real chips is
`scripts/hardware-test/authority-quorum`. On record
([C63](../../VERIFIABLE-CLAIMS.md#c63), Drill X), three custodians in three
clouds: the primary and a custodian lost at once, the key given back by the
two that stay 41.8 s after the sentinel's last word, the set made whole with
no person 173.5 s after the loss, and a second loss in a row survived under
the operator's next policy, gated EXACT each time.

---

_Document history: 2026-09-15 — first version, with ADR 0012. 2026-09-16 — the
sealed escrow key (ADR 0016); the primary's TEE pinned, the `stopped` grace,
the chain trusted only to the sentinel's last word (ADR 0017). 2026-11-10 —
training goes on from the restored genome (ADR 0040). 2026-11-11 — its record
on hardware (C61). 2026-11-17 — the standby goes on by itself: `after_restore`,
its sentinel named in the policy, the authority's record of the chain and its
watch on the standby (ADR 0041). 2026-11-18 — its record on hardware (C62).
2026-11-19 — custodians in place of the one authority (ADR 0042): §4, §5, §6
and the drill under them (§8). 2026-11-28 — their record on hardware (C63)._
