# Operator Runbook 11 — A fleet: the model moves by itself

**Audience:** the operator who sets up a fleet and answers for it.
**Design:** [ADR 0044](../adr/0044-a-fleet-and-a-rule-the-ring.md) (the fleet, the
rule, the moves), [ADR 0045](../adr/0045-the-stop-halts-the-ring.md) (the lease and
the stop), [ADR 0042](../adr/0042-the-authority-is-a-set-of-custodians.md) (the
custodians), [ADR 0046](../adr/0046-a-persons-console-asks-the-fleets-custodians.md)
(the screen).
**Builds on:** runbooks [06](06_cross_cloud_restore.md) (how a key travels),
[07](07_failover.md) (the sentinel, the custodians), [10](10_console.md) (the
console).
**Proven by:** `test/integration/ring_test.go`, `ring_next_policy_test.go` and
`ring_console_test.go`, on the programs as they are shipped; on machines in three
clouds, `scripts/hardware-test/fleet-ring/`.

A fleet keeps one model at work on three servers or more. The model is on one of
them, the *primary*. Every state it reaches is sealed there, and the other servers
keep copies that nobody can open. Machines beside the fleet, the *custodians*, hold
the key of each state in shares: with three of them any two give it back, and one
alone learns nothing. When the primary is lost, or reports an intrusion, the
custodians choose the next server by the rule you signed, and the model goes on
there from its last sealed state. Each move ends a *turn* of the ring and begins the
next one.

You sign two things: a policy, which names the machines and the rule, and a stop
list, which stops everything or lifts the stop. Nobody has to be at a computer for
the model to move.

| Machine | Runs | Keeps |
| - | - | - |
| A server, 3 to 255 of them | `acp-bootstrap -config config.json` | sealed copies; on the primary, the model |
| A custodian, 3 of them here | `sagvd failover -config sagvd.json -policy policy.json` | its share of each key, sealed to its chip, and its audit log |
| The reserve, none or more | the same as a custodian | nothing, until it takes the place of a lost custodian |
| Your computer | `vgconsole`, `acpctl`, `acp-keygen` | the key that signs the policy and the stop |

## 1. Before you begin

**The servers** are virtual machines whose AMD chip encrypts their memory (SEV-SNP):
`gcp-sev-snp` or `gcp-sev-snp-vtpm` on Google Cloud, `aws-sev-snp` on EC2,
`azure-sev-snp` on Azure. A fleet may mix them. Each must be able to run the model
alone: one day it will.

**Places.** A *place* is your name for what can be lost at once: a zone, a region, a
provider. The model never goes to a server in the place of the one it leaves. With
two of three custodians enough for a key, no two of the custodians and the reserve
may stand in one place, and no two of them may be on EC2, whose chips do not tie a
sealed file to one machine: a policy that breaks either rule is refused.

**Clocks** are kept by the cloud's time service. Machines whose clocks are more than
two minutes apart do not take each other's questions.

**The network.** Give each machine an address it answers at itself: nobody here
follows a redirect.

| From | To | Port here | What goes over it |
| - | - | - | - |
| every server, every custodian and the reserve | each server | 8443 | what the servers say of themselves, the sealed copies, the shares |
| every server, every custodian and the reserve | each custodian and the reserve | 9446 | the custodians' words, what they hear of each other |
| the people's computers | each custodian and the reserve | 9447 | the screen and the stop |
| every machine | `kdsintf.amd.com` | 443 | the certificate of a chip met for the first time; EC2's machines bring theirs with them |

**The model** is one or two commands of yours: one that trains, one that answers. §3
says what they keep to.

## 2. Your keys, and what the machines share

On the computer you will press the stop on, with `CONSOLE` set to the console's
directory (runbook 10, "A fleet"):

```bash
vgconsole key > operator.pem
acpctl stop issue --key "$CONSOLE/identity.seed" --kid operator-1 --serial 1 \
  --reason "the first list: nothing stops" --out stop.json
acp-keygen -out shared -quiet
openssl rand -hex 32 > token
```

The console's key signs the policy and the stop, and never leaves this computer.
Every machine gets `operator.pem`. Every custodian and the reserve get `stop.json`:
without a list it can read, a custodian gives nothing out.

Every machine also gets the same client certificate, with which it comes to a
server (`shared/acp-compute/tls/client.crt` and `client.key`), the CA the servers
hold it to (`shared/shared/tls/ca.crt`), and the token. They open a connection and
nothing else: a machine is believed for its chip's report and its signature.
Nothing else of `shared` is used.

## 3. Each server

On the server, as root. Its keys are made on it and never leave it.

```bash
mkdir -p /etc/acp/tls /var/lib/acp && cd /etc/acp
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=server-2" \
  -addext "subjectAltName=IP:203.0.113.2" -keyout tls/server.key -out tls/server.crt && chmod 600 tls/server.key
acpctl sentinel keygen --out sentinel.seed --pub sentinel.pem
printf 'no process reads this\n' > canary && chmod 600 canary
acpctl sentinel arm --outbox /var/lib/acp/armed --key sentinel.seed --tripwire /etc/acp/canary
```

The last command prints `arming`, the digest the policy names. The *sentinel*
watches the model on the primary: it seals the model's states, and reports an
intrusion when a tripwire is touched. Runbook 07, §3 says what makes a good
tripwire; each is named by its absolute path.

`/etc/acp/config.json` of server 2:

```json
{
  "http": {
    "listen_address": "0.0.0.0:8443",
    "bearer_token_file": "/etc/acp/token",
    "tls": {
      "enabled": true,
      "server_cert": "/etc/acp/tls/server.crt",
      "server_key": "/etc/acp/tls/server.key",
      "client_cas": "/etc/acp/tls/clients-ca.crt"
    }
  },
  "tee": { "provider": "gcp-sev-snp", "workload_descriptor": "acp-bootstrap-destination-v1" },
  "custody": {
    "policy_path": "/etc/acp/policy.json",
    "operator_kid": "operator-1",
    "operator_public_key_path": "/etc/acp/operator.pem",
    "custodian_verifiers": "/etc/acp/verifiers.json"
  },
  "genome": {
    "restore_dir": "/var/lib/acp/restored",
    "gate": {
      "command": ["/opt/vg/bin/python", "-m", "vg_genome", "door", "--genome", "{genome}", "--base", "/opt/base", "--device", "cpu"],
      "env": ["PYTHONPATH=/opt/worker"],
      "atol": 0.01,
      "rtol": 0.001,
      "required": true,
      "timeout_seconds": 300
    },
    "ring": {
      "server": 2,
      "sentinel_key": "/etc/acp/sentinel.seed",
      "chains_dir": "/var/lib/acp/chains",
      "model_dir": "/var/lib/model/genome",
      "train": { "command": ["/usr/local/bin/train"] },
      "answer": { "command": ["/usr/local/bin/answer"] },
      "transport": {
        "tls": {
          "enabled": true,
          "client_cert": "/etc/acp/tls/client.crt",
          "client_key": "/etc/acp/tls/client.key",
          "ca_bundle": "/etc/acp/tls/fleet-cas.pem"
        }
      },
      "sentinel": {
        "tripwires": ["/etc/acp/canary"],
        "arming": "/var/lib/acp/armed/arming.json",
        "custodian_ca": "/etc/acp/tls/custodians-cas.pem"
      }
    }
  },
  "health": { "listen_address": "127.0.0.1:8080" },
  "log": { "level": "info", "format": "json" }
}
```

- `clients-ca.crt` is the CA of §2. `fleet-cas.pem` is the `server.crt` of every
  server, one after another; `custodians-cas.pem` the `custodian.crt` of every
  custodian and the reserve (§4). You put them together once the machines have made
  them, and give both to every machine.
- `server` is the server's number: its place among the policy's `--fleet-server`
  flags. A machine under another server's number does not start.
- `gate` proves a restored model before the server goes on with it: the command
  answers the model's own test questions, and the answers are held to the ones
  sealed with the state (`workers/genome/README.md`).
- `restore_dir`, `chains_dir` and `model_dir` are three directories, none inside
  another; the daemon makes the first two. On the server the model starts on,
  `model_dir` holds it as you made it; on the others nothing is there yet. A restored
  model is put together beside it and takes its place by a rename. So `model_dir` is a
  directory below a mounted disk, and not the mount itself, nor a link. In a container
  it is a directory inside a volume. For the service's `ReadWritePaths` name the
  directory above it: systemd mounts what stands there. The daemon tries the rename
  when it starts, and does not start where the system refuses it.
- `model_dir`, all that is in it and the directory around it belong to the daemon's
  user. A model that root laid there cannot be removed once another took its place: it
  stays beside, and the log says so until you remove it.
- On `azure-sev-snp` add to `tee` the registers of the boot, without number 10,
  which moves as files are read: `"vtpm_quote_pcrs"` and `"vtpm_seal_pcrs"`, both
  `"sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14"`.

Seal the key files to the chip, and print what the policy names the server by:

```bash
acp-bootstrap seal-keys -config /etc/acp/config.json
acp-bootstrap identity -config /etc/acp/config.json -fleet > server-2.json
```

**What the model's commands keep to.**

- The command is the model's program itself, or a launcher that starts it below
  itself, and runs as the daemon's user. One that asks another service to run the
  model, a container engine or the service manager, starts something the stop does
  not end.
- A stop is SIGTERM to the command and everything it started. What is left after the
  grace is killed. The grace is what the policy leaves between the lease and the
  heartbeat timeout, 30 seconds at most: `grace_seconds` makes it shorter.
- A command that ends with status 0 has finished and is not started again. One that
  fails is started again after a pause.
- Training puts a new state into `model_dir` whole, by renames that a SIGTERM does
  not part. The names `<model_dir>.ring-next`, `<model_dir>.ring-was`,
  `<model_dir>.ring-was-2` and so on are the daemon's: it removes what has one, and its
  log names each model from before a move that it removes. `<model_dir>.ring-try` is
  the daemon's too, while it starts.
- The commands run on the primary alone, for as long as enough custodians say so.
  When the daemon ends, however it ends, the model ends with it.

Run the daemon as a service that starts with the machine and is started again when
it ends.

## 4. Each custodian, and the reserve

On the machine, as root. A reserve machine is made ready the same way.

```bash
mkdir -p /etc/sagvd/tls && mkdir -m 700 -p /var/lib/sagvd /var/lib/sagvd/share-keys /var/lib/sagvd/re-dealings && cd /etc/sagvd
acp-keygen -out keys -private -quiet
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=custodian-1" \
  -addext "subjectAltName=IP:203.0.113.11" -keyout tls/custodian.key -out tls/custodian.crt && chmod 600 tls/custodian.key
head -c 48 /dev/zero > no-worker
```

`/etc/sagvd/sagvd.json`:

```json
{
  "crosscloud": {
    "enabled": true,
    "audit_log_path": "/var/lib/sagvd/crosscloud-audit.db",
    "operator_stop": {
      "kid": "operator-1",
      "public_key_path": "/etc/sagvd/operator.pem",
      "list_path": "/etc/sagvd/stop.json"
    },
    "policy_version": "fleet-1",
    "policy_allow_list_path": "/etc/sagvd/allow.json",
    "verifier_registry_path": "/etc/sagvd/verifiers.json",
    "transport_bearer_token": "THE TOKEN OF SECTION 2",
    "transport_tls": {
      "enabled": true,
      "client_cert": "/etc/sagvd/tls/client.crt",
      "client_key": "/etc/sagvd/tls/client.key",
      "ca_bundle": "/etc/sagvd/tls/fleet-cas.pem"
    },
    "key_escrow_path": "/etc/sagvd/escrow.sealed",
    "custody": {
      "keys_dir": "/var/lib/sagvd/share-keys",
      "redealings_dir": "/var/lib/sagvd/re-dealings",
      "listen_address": "0.0.0.0:9446",
      "tls": {
        "enabled": true,
        "server_cert": "/etc/sagvd/tls/custodian.crt",
        "server_key": "/etc/sagvd/tls/custodian.key"
      },
      "peer_ca": "/etc/sagvd/tls/custodians-cas.pem",
      "console": { "listen_address": "0.0.0.0:9447", "dir": "/etc/sagvd/console" }
    }
  },
  "keys": {
    "authority_signing": { "kid": "custodian-1", "seed_path": "/etc/sagvd/keys/sagvd/authority_signing_seed" },
    "audit_signing": { "kid": "custodian-1-audit", "seed_path": "/etc/sagvd/keys/sagvd/audit_signing_seed" },
    "session_sealing": { "kid": "session-sealing", "material_path": "/etc/sagvd/keys/shared/sealing.key" }
  },
  "tee": {
    "provider": "gcp-sev-snp",
    "workload_descriptor": "sagvd-custodian-v1",
    "peer": {
      "provider": "gcp-sev-snp",
      "measurement_path": "/etc/sagvd/no-worker",
      "amd_cert_chain_path": "/etc/sagvd/amd-milan.pem",
      "vcek_cache_dir": "/var/lib/sagvd/vcek"
    }
  },
  "vault": { "listen_address": "127.0.0.1:9443" },
  "workers": { "registry_path": "/etc/sagvd/keys/shared/workers.json" },
  "health": { "listen_address": "127.0.0.1:9081" },
  "log": { "level": "info", "format": "json" }
}
```

`sagvd` also serves workers on other deployments, and asks every machine for that
part of its configuration. A custodian has no worker: `vault`, `workers` and
`tee.peer` stand as above, and `no-worker` is a measurement no machine has.

The escrow key is made on the machine before the configuration names it. So write
the file first without `key_escrow_path` and without `custody`, and then:

```bash
sagvd seal-keys -config sagvd.json
sagvd escrow-provision -config sagvd.json -out escrow.sealed -pub escrow.pem
# now put key_escrow_path and custody into sagvd.json
sagvd seal-keys -config sagvd.json
sagvd identity -config sagvd.json > custodian-1.json
```

Keep `/var/lib/sagvd` off snapshots and backups. What a custodian destroys must be
gone, and a log put back from a copy is behind what the machine has done: the other
custodians replace a lost machine (§9), nobody restores one.

## 5. Whom each machine believes

Every machine verifies the reports of the others by a registry you write from what
they printed, with one entry for each family among them: `custodian_verifiers` on a
server, `verifier_registry_path` on a custodian. A server or a custodian does not start
while the family of one of the servers is missing there.

```json
{
  "verifiers": [
    {
      "provider": "gcp-sev-snp",
      "expected_measurement_hex": "THE MEASUREMENT OF ONE OF THEM",
      "amd_cert_chain_path": "/etc/acp/amd-milan.pem",
      "vcek_cache_dir": "/var/lib/acp/vcek"
    },
    {
      "provider": "aws-sev-snp",
      "expected_measurement_hex": "THE MEASUREMENT OF ONE OF THEM",
      "amd_cert_chain_path": "/etc/acp/amd-milan-vlek.pem",
      "csp_ids": ["CN=cc-us-east-2.amazonaws.com"]
    }
  ]
}
```

- The policy pins each machine to its own measurement and chip, whichever one the
  entry names.
- `gcp-sev-snp-vtpm` and `azure-sev-snp` also take `pcr_digests`: the boot of every
  machine of that family, as `acp-bootstrap identity` (without `-fleet`) and `sagvd
  identity` print it in `vtpm.pcr_digest_hex`.
- `acpctl tee fetch-amd-chain` writes the chain of certificates of a processor
  line. Where the machines of a family have processors of several lines, one file
  holds all their chains.

A custodian also has a list of the measurements it releases a share to: those of
every server of the fleet.

```json
{
  "version": "fleet-1",
  "allowed": {
    "gcp-sev-snp": ["A MEASUREMENT", "ANOTHER"],
    "aws-sev-snp": ["A MEASUREMENT"]
  }
}
```

## 6. The policy

On your computer, with what the machines printed:

```bash
acpctl failover issue --key "$CONSOLE/identity.seed" --kid operator-1 --serial 1 \
  --fleet-server identity=server-1.json,endpoint=https://203.0.113.1:8443,place=gcp-europe-west4,label="Amsterdam",arming=DIGEST,chip=CHIP \
  --fleet-server identity=server-2.json,endpoint=https://203.0.113.2:8443,place=gcp-us-central1,label="Iowa",arming=DIGEST,chip=CHIP \
  --fleet-server identity=server-3.json,endpoint=https://203.0.113.3:8443,place=aws-us-east-2,label="Ohio",arming=DIGEST,csp=CN=cc-us-east-2.amazonaws.com \
  --threshold 2 \
  --custodian identity=custodian-1.json,endpoint=https://203.0.113.11:9446,place=gcp-europe-west1 \
  --custodian identity=custodian-2.json,endpoint=https://203.0.113.12:9446,place=aws-us-west-2 \
  --custodian identity=custodian-3.json,endpoint=https://203.0.113.13:9446,place=azure-westeurope \
  --reserve identity=reserve-1.json,endpoint=https://203.0.113.14:9446,place=gcp-us-east4 \
  --heartbeat-timeout 60s --fleet-lag 10m --require-gate EQUIVALENT \
  --reason "the first policy of the fleet" --out policy.json
acpctl failover verify --in policy.json --pubkey operator.pem --kid operator-1
```

`label` is the name people see on the screen, `arming` the digest of §3, `chip` the
`chip_id_hex` a server printed. A report on EC2 names no chip: there `csp` is the
`csp_id` the server printed. The model starts on server 1, or on the one
`--fleet-primary` names. Give `policy.json` to every machine.

| Flag | Unless you say | What it decides |
| - | - | - |
| `--heartbeat-timeout` | you must | How long the custodians hear nothing of the primary before they move the model. At least one and a half times the lease. With 60s the model's commands have 30 seconds to end when they must; with 30s, 6. |
| `--fleet-lease` | 20s | How long the primary works on without the custodians' word. Then it stops the model by itself. |
| `--fleet-lag` | 2m | How far behind the newest state a server's copy may be for the model to go there. Give it more than the longest time between two states. |
| `--fleet-fresh`, `--fleet-answer` | 1m, 5s | How old a server's last answer may be; how long it has to answer when a move is decided. |
| `--fleet-min-memory-bytes`, `--fleet-min-processors`, `--fleet-min-accelerators` | nothing | What a server must have for the model. Set the memory your model takes: without it, a server too small for the model can be chosen. |
| `--fleet-min-bundle-room-bytes` | nothing | The room a server must have on its disk. Set it to a few states' worth: the screen then says **Not enough room** before the disk is full. |
| `--fleet-weights` | 40,20,20,20 | What a server's score is made of: how fresh its copy is, how fast it answers, what it has to spare, whether its processor is the one the state was sealed on. |
| `--decision-life` | 15m | How long a move may take on its server: the restore, its gate, the first sealed state. |
| `--lost-after` | 5m | How long a custodian is not heard before the others replace it from the reserve. |
| `--valid-for` | 720h | When the policy ends (§9). |

No machine starts under a policy that stands longer than a certificate it presents:
it names the certificate, and both days. Make another (§9), or sign the policy for a
shorter time.

## 7. The start

On each server, and on each custodian and the reserve, in any order:

```bash
acp-bootstrap -config /etc/acp/config.json
sagvd failover -config /etc/sagvd/sagvd.json -policy /etc/sagvd/policy.json -report /var/lib/sagvd/failover.report.json
```

The model starts on the primary once two custodians have heard its sentinel and
given it their words. On your computer make the pass, and open the screen with it
(runbook 10, "A fleet"):

```bash
acpctl console fleet-pass --policy policy.json --pubkey operator.pem --kid operator-1 --port 9447 --out fleet.vgpass
vgconsole fleet.vgpass
```

It says **Running**, and under each other server stands its score, or why it is not
ready to take over. From a terminal `vgconsole check` prints the same.

Before you rely on the fleet, take the primary away once: stop the machine, and
watch the model come back on another. Then start the machine again: it takes its
copies and waits with the others.

## 8. What goes by itself

| What happens | What the fleet does |
| - | - |
| The primary is lost | After the heartbeat timeout the custodians choose a server, and the model goes on there from its last sealed state. |
| The primary is cut off | Its lease ends, and it stops the model itself, before anybody moves it. If it is heard again before the move, it goes on where it was. |
| The primary's sentinel reports an intrusion | The model goes to another server at once. This one is not chosen again (§9). |
| The restore fails on the server chosen, or it takes no key | The model goes to the next server in the order. This one counts again after a decision's life. |
| No server is ready | The custodians wait, and move the model as soon as one is. |
| A server that was the primary comes back | It learns that the ring went on, starts no model, and takes copies. |
| One custodian is lost | Nothing stops: two are enough. After `--lost-after` the first machine of the reserve takes its place, and the others deal it a share of every key they keep. |
| A daemon is started again | It takes up what its disk and its log have. A primary back within the heartbeat timeout goes on with the model. |

## 9. What a person does

### Stop everything

Press **Stop everything** (runbook 10). The primary seals the model's state and
stops it; until you press **Resume** no key goes out, nothing is moved and nothing
is destroyed. Without the console, bring every custodian a list signed with `acpctl
stop issue --all`, at `list_path`, its serial above every one before it. A stop in
the middle of a move can delay the next move by a decision's life after the lift.

Each custodian holds the list to the newest one that its own signed log names. An
older one put in its place undoes nothing: the custodian gives nothing out until the
newest is there again (§10).

### Sign the next policy, before this one ends

A policy ends after `--valid-for`, 30 days unless you said otherwise; the screen
names the day from two weeks before. After that day the model works on, but the
custodians move it nowhere, and one that is started again does not start: with two
of them so, the primary loses its lease and the model stands. So sign the next
policy in time. The same signature changes anything else: a server, a custodian, the
rule.

The ring goes on under the next policy in the turn it is in, with everything the
machines hold.

```bash
vgconsole check          # prints "turn" and "primary"
acpctl failover issue --key "$CONSOLE/identity.seed" --kid operator-1 --serial 2 \
  --after policy.json --after-turn TURN --fleet-primary PRIMARY \
  --out policy-2.json …  # the servers, the custodians and the rule, as in section 6
acpctl failover verify --in policy-2.json --pubkey operator.pem --kid operator-1
```

Verify says in which turn, and on which server, the ring goes on. On the machines
the new file takes the place of the old one; you keep both, for the next one is
signed after this one.

`--fleet-primary` is the primary's number among the servers of the *new* policy.
Where a custodian was replaced, name the machine that came in in its place, and no
longer in the reserve. A policy is refused by the machines if the ring has moved
since you asked: nothing is lost, ask again and sign the next serial. And no
custodian goes back: once started under a policy, it refuses every one before it. If
something is wrong with the new one, sign the next serial.

**In quiet.** Press the stop. Put the policy on every machine and start its daemon
again, in any order. Make the new pass, open it, and press **Resume**.

**While the model works.** Put the policy on every machine. Then start the daemons
again one after another, in this order:

1. a server that waits, one the old policy names too;
2. the first custodian;
3. the second custodian, at once after it the primary, whose lease ends without their
   words, and after that the third custodian, which hears the primary no more;
4. the other servers that wait, a new one last, and the reserve.

Take the time you need between the first three steps. The machines hear each other
under either policy, and in this order the fleet can still move the model by itself
if the primary is lost while you are at it. If it does so under the old policy, the
new one is refused: ask for the turn and the primary again, and sign the next serial.
The model stands for the seconds its server takes to start. At the end make the new
pass: everybody who watches the fleet opens it once.

Choose the first way when the policy names another arming or another measurement for
the primary, and when you change certificates.

**The certificates** of §2, §3 and §4 stand for a year. `openssl x509 -noout -enddate
-in FILE` says when one ends. Make all of them anew at one time, under the stop, by
the same commands: put the two bundles together again, bring them to every machine
with the shared certificate and its CA, and seal the new key files (`seal-keys`)
before you start the daemons.

### Take a server out, put one in

The next policy names the primary among its servers. So a server that waits is taken
out by signing without it. The primary is switched off first; when the model is at
work on another, sign without it. A fleet has three servers at least.

Make a new machine ready as in §3 before you sign, and name it where the old one
stood: the others keep their numbers. Where the numbers change, so does `server` in
each machine's configuration.

### A new image, a new kernel

A machine's sealed files open on the image they were sealed on, and with a vTPM on
the boot. After either changes, the machine is a new one: make it ready again with
new keys (§3 or §4) and name it in the next policy in place of the old, one machine
at a time, a server while it waits. Its new measurement or boot goes into the
registry and the allow list first. Turn off the system's own kernel updates: a
machine they restart on a new boot is lost to the fleet until then.

### After an intrusion

`compromise.json` on every custodian, below `/var/lib/sagvd/share-keys/fleet/`, names
the tripwire that fired. The model is on another server by then. The server that
reported is not chosen again, whatever policy names it, as long as it has the same
sentinel key: also not on a new image. Take it apart as an incident
([03](03_incident_response.md)), make the machine anew with a new sentinel key, and
name it with that in the next policy.

### A custodian is lost

The reserve takes its place by itself; name another machine for the reserve in the
next policy. Without a reserve, start the machine again on its own disk, or make
another one ready and name it in the next policy. Change one custodian at a time,
and only while the primary is at work: two of three must be there.

### Room on the disks

Every server keeps the sealed file of each state it copied, and the primary of each
it sealed. Once the custodians have destroyed the shares of a state, no one can open
its file, and it can go. The newest two of a chain are what a move needs
(`--retain-generations`); this leaves five:

```bash
for chain in /var/lib/acp/chains/*/; do
  ls "$chain" | grep '^gen-[0-9]*\.genome$' | sort -rV | tail -n +6 | while read -r old; do rm -- "$chain$old"; done
done
```

It may run at any time, on any server. Remove nothing else there: the small files
beside are the record of every state. Do not run it under a policy with a
`--quarantine`, whose moves go back to older states.

## 10. When the model does not move, or does not come back

The screen says most of it (runbook 10). For the rest, `sagvd failover` logs
`failover declined` with a `reason`, and records the same as `FAILOVER_DECIDED`:

| The reason | What to do |
| - | - |
| `no server of the fleet for the move of turn N to go to: …` | It names what each server lacks. A copy too old: the network between the servers, or `--fleet-lag`. No answer: the server's daemon, the firewall. Too little memory or room: free some. |
| `the operator's stop list serial N is in force` | Lift the stop. |
| `custodian N's share released under decision … may be held by fleet server …` | Wait: at most a decision's life. A move ended in the middle, and that server may hold the key until then. |
| `policy serial N expired at …` | Sign the next policy (§9). |

- **The server is back, and the model is not.** A primary that stood still for longer
  than the heartbeat timeout, as a frozen machine does, does not start the model by
  itself. If no other server could take it, start `acp-bootstrap` there again.
- **A daemon does not start.** Its last line, `terminated with error`, says why.
- **A machine that keeps the keys is shown as Locked.** It finds no stop list that it
  can go by: the file is damaged, gone, or older than one it had. It gives nothing
  out. The console of whoever holds the stop brings it the newest list again, by
  itself, while it is open. Without the console, put the newest signed list at the
  machine's `list_path`.
- **One server never gets a copy.** Its log says who gives it nothing, and why — a
  closed network, a certificate, a full disk: `a fleet server gave this server no
  statement it takes`, `a file of a copy was given by no server`, `a file of a copy
  came and was not kept`. Each is said when it begins, and once more when it is over.
- **A custodian sees the loss later than the others.** Its log says `the sentinel's
  word came far from the time it gives`, and how far in `behind`: what the server at
  work says comes to it late, or the two machines' clocks are apart. Look at the clocks
  first, then at the network between the two. The others decide without it.

## 11. The record

Each custodian's audit log has the whole story: `POLICY_IN_FORCE` for its first
start under each policy, `FAILOVER_DECIDED` with every server's score and the facts
behind it, `KEY_RELEASE_AUTHORIZED` before a share leaves,
`CROSS_CLOUD_RESTORE_COMPLETED` under the server's own signature, `CHAIN_CONTINUED`
when the model went on, `KEY_SHARE_DESTROYED` for what can never be opened again,
and every stop and lift. The daemon holds the file while it runs: to read it, stop
one custodian, copy the file, and start it again. `acpctl audit query` lists it and
`acpctl audit verify` proves it whole ([04](04_observability.md)).

## 12. Limits

- **Two losses in a row.** The model can be moved again once another server holds a
  copy of a state sealed since the last move. A new primary lost before that is
  waited for: the model goes on when it is back.
- **A state that restores on no server** is left to you. No custodian goes back to an
  older one by itself.
- **The model's users.** The fleet moves the model, not the address people ask it at:
  put a balancer in front, which asks the servers which of them answers.
