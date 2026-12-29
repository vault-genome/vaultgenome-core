# Operator Runbook 11 — A fleet: the model moves by itself

A fleet keeps one model at work on three servers or more. One of them, the
primary, runs the model and seals every state it reaches; the others keep copies
that nobody can open. Machines beside the fleet, the custodians, hold the key of
each state in shares: of three, any two give it back, and one alone learns
nothing. When the primary is lost, or reports an intrusion, the custodians
choose the next server by the rule you signed, and the model goes on there from
its last sealed state. Each move begins a new turn of the ring.

You sign two things: a policy, which names the machines and the rule, and a stop
list, which stops everything or lifts the stop.

| Machine | Runs | Keeps |
| - | - | - |
| A server, 3 to 255 of them | `acp-bootstrap -config config.json` | sealed copies; on the primary, the model |
| A custodian, 3 of them here | `sagvd failover -config sagvd.json -policy policy.json` | its share of each key, sealed to its chip, and its audit log |
| The reserve, none or more | the same as a custodian | nothing, until it takes the place of a lost custodian |
| Your computer | `vgconsole`, `acpctl`, `acp-keygen` | the key that signs the policy and the stop |

It builds on [06](06_cross_cloud_restore.md) (how a key travels),
[07](07_failover.md) (the sentinel, the custodians) and [10](10_console.md) (the
console). Design: ADRs
[0042](../adr/0042-the-authority-is-a-set-of-custodians.md),
[0044](../adr/0044-a-fleet-and-a-rule-the-ring.md),
[0045](../adr/0045-the-stop-halts-the-ring.md).

## 1. Before you begin

- The servers are virtual machines whose AMD chip encrypts their memory
  (SEV-SNP): `gcp-sev-snp`, `gcp-sev-snp-vtpm`, `aws-sev-snp` or
  `azure-sev-snp`, in any mix. Each must be able to run the model alone.
- A place is your name for what can be lost at once: a zone, a region, a
  provider. The model never goes to a server in the place of the one it leaves.
  With two of three custodians enough for a key, a policy is refused when two of
  the custodians and the reserve stand in one place, or two of them on EC2,
  whose chips do not tie a sealed file to one machine.
- Clocks are kept by the cloud's time service. Custodians more than a sixth of
  `--lost-after` apart, 50 seconds by default, do not hear each other, and
  machines more than two minutes apart give each other no copies.
- Each machine has an address it answers at itself: nobody here follows a
  redirect.
- The model is one or two commands of yours: one that trains, one that answers
  (§3).

| From | To | Port here | What goes over it |
| - | - | - | - |
| every server, every custodian and the reserve | each server | 8443 | what the servers say of themselves, the sealed copies, the shares |
| the same | each custodian and the reserve | 9446 | the custodians' words |
| the people's computers | each custodian and the reserve | 9447 | the screen and the stop |
| every machine | `kdsintf.amd.com` | 443 | the certificate of a chip met for the first time; EC2's machines bring theirs |

## 2. Your keys, and what the machines share

On the computer you will press the stop on, with `CONSOLE` set to the console's
directory ([10](10_console.md#the-operators-key)):

```bash
vgconsole key > operator.pem
acpctl stop issue --key "$CONSOLE/identity.seed" --kid operator-1 --serial 1 \
  --reason "the first list: nothing stops" --out stop.json
acp-keygen -out shared -quiet
openssl rand -hex 32 > token
```

The console's key signs the policy and the stop, and never leaves this computer.
Every machine gets `operator.pem`. Every custodian and the reserve get
`stop.json`: without a list it can read, a custodian gives nothing out.

Every machine also gets the client certificate with which it comes to a server
(`shared/acp-compute/tls/client.crt` and `client.key`), the CA the servers hold
it to (`shared/shared/tls/ca.crt`), and the token. They only open a connection:
a machine is believed for its chip's report and its signature. Nothing else of
`shared` is used.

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

The last command prints `arming`, the digest the policy names.
[07 §3](07_failover.md#tripwires) says what makes a good tripwire; each is named
by its absolute path.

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

`clients-ca.crt` is the CA of §2. `fleet-cas.pem` is the `server.crt` of every
server, one after another, `custodians-cas.pem` the `custodian.crt` of every
custodian and the reserve (§4): put them together once the machines have made
them, and give both to every machine.

| Setting | What it is |
| - | - |
| `server` | the server's place among the policy's `--fleet-server` flags. A machine under another server's number does not start |
| `gate` | proves a restored model before the server goes on with it: its answers to the model's own test questions are held to those sealed with the state (`workers/genome/README.md`) |
| `restore_dir`, `chains_dir`, `model_dir` | three directories, none inside another; the daemon makes the first two |
| `tee` | on `azure-sev-snp` also the registers of the boot, without number 10, which moves as files are read: `"vtpm_quote_pcrs"` and `"vtpm_seal_pcrs"`, both `"sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14"` |

`model_dir` holds your model on the server it starts on, and nothing yet on the
others. A restored model takes its place by a rename. So it is a directory below
a mount, not the mount itself nor a link; in a container, inside a volume; and
the service's `ReadWritePaths` names the directory above it. The daemon tries
the rename when it starts, and does not start where the system refuses it.
`model_dir`, all that is in it and the directory around it belong to the
daemon's user: a model that root laid there cannot be removed after a move, and
the log says so until you remove it.

Seal the key files to the chip, and print what the policy names the server by:

```bash
acp-bootstrap seal-keys -config /etc/acp/config.json
acp-bootstrap identity -config /etc/acp/config.json -fleet > server-2.json
```

The model's commands, `train` and `answer`, keep to this:

- The command is the model's program, or a launcher that starts it below itself,
  and runs as the daemon's user. What a container engine or the service manager
  starts for it, the stop does not end.
- A stop is SIGTERM to the command and everything it started, and a kill after
  the grace: what the policy leaves between the lease and the heartbeat timeout,
  30 seconds at most. `grace_seconds` sets another; the daemon does not start on
  one longer than the policy leaves.
- A command that ends with status 0 has finished. One that fails is started
  again after a pause.
- Training puts a new state into `model_dir` whole, by renames that a SIGTERM
  does not part.
- The names `<model_dir>.ring-next`, `<model_dir>.ring-was`,
  `<model_dir>.ring-was-2` and so on, and `<model_dir>.ring-try`, are the
  daemon's: it removes what has one, and logs each model from before a move that
  it removes.
- The commands run on the primary alone, for as long as enough custodians say
  so, and end with the daemon, however it ends.

Run the daemon as a service that starts with the machine and is started again
when it ends.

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

The token may stand in a file instead: name it in
`transport_bearer_token_file`, and `sagvd seal-keys` seals it with the others.
A custodian has no worker, and `sagvd` asks for that part of its configuration
all the same: `vault`, `workers` and `tee.peer` stand as above, and `no-worker`
is a measurement no machine has.

The escrow key is made before the configuration names it. So write the file
first without `key_escrow_path` and without `custody`, and then:

```bash
acpctl tee fetch-amd-chain --product milan --out amd-milan.pem   # what tee.peer names
sagvd seal-keys -config sagvd.json
sagvd escrow-provision -config sagvd.json -out escrow.sealed -pub escrow.pem
# now put key_escrow_path and custody into sagvd.json
sagvd seal-keys -config sagvd.json
sagvd identity -config sagvd.json > custodian-1.json
```

Keep `/var/lib/sagvd` off snapshots and backups: what a custodian destroys must
be gone, and a log put back from a copy is behind what the machine has done. A
lost machine is replaced (§9), not restored.

## 5. Whom each machine believes

Every machine verifies the others' reports by a registry you write from what
they printed, with one entry for each family among them: `custodian_verifiers`
on a server, `verifier_registry_path` on a custodian. Neither starts while a
family it has to verify is missing there: that of each server, and on a server
that of each custodian and each machine of the reserve too.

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

- The policy pins each machine to its own measurement and chip, whichever one
  the entry names.
- `gcp-sev-snp-vtpm` and `azure-sev-snp` also take `pcr_digests`: the boot of
  every machine of that family, as `acp-bootstrap identity` (without `-fleet`)
  and `sagvd identity` print it in `vtpm.pcr_digest_hex`.
- `acpctl tee fetch-amd-chain --product milan,genoa --out FILE` writes the
  chains of the processor lines it names into one file; for machines on EC2 add
  `--signer vlek`.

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

`label` is the name people see on the screen, `arming` the digest of §3, `chip`
the `chip_id_hex` a server printed; on EC2, whose reports name no chip, `csp` is
the `csp_id` it printed. The model starts on server 1, or on the one
`--fleet-primary` names. Give `policy.json` to every machine.

| Flag | Unless you say | What it decides |
| - | - | - |
| `--heartbeat-timeout` | you must | how long the primary is silent before the custodians move the model, at least one and a half times the lease. With 60s the model's commands have 30 seconds to end; with 30s, 6 |
| `--fleet-lease` | 20s | how long the primary works on without the custodians' word before it stops the model by itself |
| `--fleet-lag` | 2m | how far behind a server's copy may be for the model to go there: more than the longest time between two states |
| `--fleet-fresh`, `--fleet-answer` | 1m, 5s | how old a server's last answer may be; how long it has to answer when a move is decided |
| `--fleet-min-memory-bytes`, `--fleet-min-processors`, `--fleet-min-accelerators` | nothing | what a server must have. Set the memory your model takes, or a server too small for it can be chosen |
| `--fleet-min-bundle-room-bytes` | nothing | the room a server must have on its disk: a few states' worth, so that the screen says Not enough room before it is full |
| `--fleet-weights` | 40,20,20,20 | a server's score: how fresh its copy is, how fast it answers, what it has to spare, whether its processor is the one the state was sealed on |
| `--decision-life` | 15m | how long a move may take on its server: the restore, its gate, the first sealed state |
| `--lost-after` | 5m | how long a custodian is silent before the others replace it from the reserve |
| `--valid-for` | 720h | when the policy ends (§9) |

No machine starts under a policy that stands longer than a certificate it
presents: it names the certificate, and both days. Make another (§9), or sign
for a shorter time.

## 7. The start

On each server, and on each custodian and the reserve, in any order:

```bash
acp-bootstrap -config /etc/acp/config.json
sagvd failover -config /etc/sagvd/sagvd.json -policy /etc/sagvd/policy.json -report /var/lib/sagvd/failover.report.json
```

The model starts once two custodians have heard the primary's sentinel and given
it their words. On your computer make the pass, and open the screen with it
([10](10_console.md#the-passes)):

```bash
acpctl console fleet-pass --policy policy.json --pubkey operator.pem --kid operator-1 --port 9447 --out fleet.vgpass
vgconsole fleet.vgpass
```

It says Running, and under each other server stands its score, or why it is not
ready to take over. `vgconsole check` prints the same.

Before you rely on the fleet, stop the primary's machine once and watch the
model come back on another. Then start it again: it takes its copies and waits
with the others.

## 8. What goes by itself

| What happens | What the fleet does |
| - | - |
| The primary is lost | after the heartbeat timeout the model goes on, on the server the custodians choose |
| The primary is cut off | its lease ends, and it stops the model before anybody moves it. Heard again before the move, it goes on |
| The primary's sentinel reports an intrusion | the model moves at once; this server is not chosen again (§9) |
| The move fails on the server chosen | the model goes to the next in the order; this one counts again after a decision's life |
| No server is ready | the model moves as soon as one is |
| A server that was the primary comes back | it starts no model, and takes copies |
| One custodian is lost | two are enough. After `--lost-after` the first machine of the reserve takes its place, and is dealt a share of every key they keep |
| A daemon is started again | it goes on from its disk and its log; a primary back within the heartbeat timeout, with the model |

## 9. What a person does

### Stop everything

Press Stop everything ([10](10_console.md#a-fleet)). The primary seals the
model's state and stops it; until you press Resume no key goes out, nothing is
moved and nothing is destroyed. Without the console, put a list signed with
`acpctl stop issue --all` at every custodian's `list_path`, its serial above
every one before it.

A stop in the middle of a move closes the decision, and can delay the next move
by a decision's life after the lift. A list that revokes the server a move goes
to sends the turn to another. A custodian whose list is older than the newest
its own log names gives nothing out until that is there again; the open console
of whoever holds the stop brings it by itself. One started again on an older
list does not start: put the newest at its `list_path` first. One that trusts no
record of the server the turn is on destroys no key, with or without a stop.

### Sign the next policy, before this one ends

A policy ends after `--valid-for`, 30 days unless you said otherwise; the screen
names the day from two weeks before. After it the model works on, but the
custodians move it nowhere, and one that is started again does not start: with
two of them so, the model stands.

A server, a custodian or the rule also changes by the next policy. The ring goes
on under it in the turn it is in.

```bash
vgconsole check          # prints "turn" and "primary"
acpctl failover issue --key "$CONSOLE/identity.seed" --kid operator-1 --serial 2 \
  --after policy.json --after-turn TURN --fleet-primary PRIMARY \
  --out policy-2.json …  # the servers, the custodians and the rule, as in section 6
acpctl failover verify --in policy-2.json --pubkey operator.pem --kid operator-1
```

Verify says in which turn, and on which server, the ring goes on. Keep every
policy: the next one is signed after it.

- `--fleet-primary` is the primary's number among the servers of the new policy.
- Where a custodian was replaced, name the machine that came in in its place,
  and leave it out of the reserve.
- The machines refuse a policy if the ring has moved since you asked: ask again,
  and sign the next serial. A custodian refuses every policy before the one it
  was started under.

In quiet: press the stop, put the policy on every machine in place of the one its
daemon was started with (`policy_path`, `-policy`) and start the daemon again, in
any order, make the new pass, open it, and press Resume. This is the
way when the primary gets another arming or another measurement, and when you
change certificates.

While the model works: put the policy on every machine, then start the daemons
again one after another, in this order:

1. a server that waits, one the old policy names too;
2. the first custodian;
3. the second custodian, at once after it the primary, whose lease ends without
   their words, and after that the third custodian, which hears the primary no
   more;
4. the other servers that wait, a new one last, and the reserve.

Take your time between the first three steps: the machines hear each other under
either policy, and the fleet can still move the model if the primary is lost
meanwhile. The model stands for the seconds its server takes to start. At the
end everybody who watches the fleet opens the new pass once.

### The certificates

The certificates of §2, §3 and §4 stand for a year:
`openssl x509 -noout -enddate -in FILE` says until when. Make all of them anew
at one time, under the stop, by the same commands (`acp-keygen` writes over no
key that is there: give it a new directory). Put the two bundles together again,
bring them to every machine with the shared certificate and its CA, and seal the
new key files (`seal-keys`) before you start the daemons.

### Take a server out, put one in

A server that waits is taken out by signing the next policy without it. The
primary, which that policy must name, is switched off first; when the model is
at work on another, sign without it. A fleet has three servers at least.

Make a new machine ready as in §3 before you sign, and name it where the old one
stood: the others keep their numbers. Where the numbers change, so does `server`
in each machine's configuration.

### A new image, a new kernel

A machine's sealed files open on the image they were sealed on, and with a vTPM
on the boot. After either changes, make it ready again as a new machine, with
new keys (§3 or §4), and name it in the next policy in place of the old: one
machine at a time, a server while it waits. Its new measurement or boot goes
into the registry and the allow list first. Hold the kernel against the system's
own upgrades ([01](01_preflight.md#sealing-the-key-files)): a machine that they
restart on a new boot is lost to the fleet until then.

### After an intrusion

`compromise.json` on every custodian, below `/var/lib/sagvd/share-keys/fleet/`,
names the tripwire that fired. The model is on another server by then. The
server that reported is not chosen again, whatever policy names it and on
whatever image, as long as it has the same sentinel key. Take it apart as an
incident ([03](03_incident_response.md)), make the machine anew with a new
sentinel key, and name it with that in the next policy.

### A custodian is lost

The reserve takes its place by itself; name another machine for the reserve in
the next policy. Without a reserve, start the machine again on its own disk, or
name another one in the next policy. Change one custodian at a time, and only
while the primary is at work: two of three must be there.

### Room on the disks

Every server keeps the sealed file of each state it copied or sealed. Once the
custodians have destroyed the shares of a state, no one can open its file, and
it can go. The newest two of a chain are what a move needs
(`--retain-generations`); this leaves five:

```bash
for chain in /var/lib/acp/chains/*/; do
  ls "$chain" | grep '^gen-[0-9]*\.genome$' | sort -rV | tail -n +6 | while read -r old; do rm -- "$chain$old"; done
done
```

It may run at any time, on any server. Remove nothing else there: the small
files beside are the record of every state. Do not run it under a policy with a
`--quarantine`, whose moves go back to older states.

## 10. When the model does not move, or does not come back

The screen says most of it ([10](10_console.md#what-the-screen-says)). For the
rest, `sagvd failover` logs `failover declined` with a `reason`, and records the
same as `FAILOVER_DECIDED`:

| The reason | What to do |
| - | - |
| `no server of the fleet for the move of turn N to go to: …` | it names what each server lacks. A copy too old: the network between the servers, or `--fleet-lag`. No answer: the server's daemon, the firewall. Too little memory or room: free some |
| `the operator's stop list serial N is in force` | lift the stop |
| `custodian N's share released under decision … may be held by fleet server …` | wait, a decision's life at most: a move ended in the middle, and that server may hold the key until then |
| `policy serial N expired at …` | sign the next policy (§9) |

A move that comes to nothing on its server is closed as `FAILOVER_NOT_COMPLETED`
and decided anew at once, without that server for a decision's life. The log of
`acp-bootstrap` there says why; `server_fault` on the record says what it came
to:

| `server_fault` | Meaning |
| - | - |
| `restore_failed`, `restore_refused` | its TEE signed that the restore failed, or that it restored something else than was released |
| `release_refused` | the policy releases nothing to that machine, or the stop list revoked it |
| `not_taken`, `not_restored`, `not_gone_on` | in the time it had, it took no share; it had the key, and no restore was confirmed; its restore was confirmed, and it did not go on |

| What you see | What to do |
| - | - |
| The server is back, and the model is not | a primary that stood still for longer than the heartbeat timeout does not start the model by itself: if no other server could take it, start `acp-bootstrap` there again |
| A daemon does not start | its last line, `terminated with error`, says why |
| One server never gets a copy | its log says who gives it nothing, and why (the network, a certificate, a full disk): `a fleet server gave this server no statement it takes`, `a file of a copy was given by no server`, `a file of a copy came and was not kept`. Each is said when it begins, and when it is over |
| A custodian sees the loss later than the others | its log says `the sentinel's word came far from the time it gives`, by how much in `behind`. Look at the clocks first, then at the network between it and the server at work. The others decide without it |

## 11. The record

Each custodian's audit log has the whole story: `POLICY_IN_FORCE` at its first
start under each policy, `FAILOVER_DECIDED` with every server's score and the
facts behind it, `KEY_RELEASE_AUTHORIZED` before a share leaves,
`CROSS_CLOUD_RESTORE_COMPLETED` under the server's own signature,
`CHAIN_CONTINUED` when the model went on, `KEY_SHARE_DESTROYED` for what can
never be opened again, and every stop and lift. The daemon holds the file while
it runs: to read it, stop one custodian, copy the file, and start it again.
`acpctl audit query` lists it and `acpctl audit verify` proves it whole
([04](04_observability.md)).

The report (`-report`) has the fields of
[07](07_failover.md#reading-the-report), and under a fleet:

| Field | What it says |
| - | - |
| `ring` | `turn` and `primary`, the turn the ring is in and its server's number: the next policy is signed with them. `since`, the turn this policy took it up in. `moves`, each with its `turn`, the servers `from` and `to`, the generation the new one `continued` with, the alarm (`cause`), and this custodian's `decision_id` when it carried the move out |
| `decision`, declined | the serial of the stop list it was declined under (`stop_serial`), or `bound_until`, until when a decision closed early binds this custodian. `FAILOVER_DECIDED` on the log also has the list's digest, as `acpctl stop verify` prints it (`stop_sha256`), and its key (`stop_key_id`, `stop_key_sha256`) |

## 12. Limits

See [fleets](../../KNOWN_ISSUES.md#fleets) and
[custodians](../../KNOWN_ISSUES.md#custodians). The fleet moves the model, not
the address people ask it at: put a balancer in front, which asks the servers
which of them answers.
