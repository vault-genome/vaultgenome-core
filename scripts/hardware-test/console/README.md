# console: the console against two real servers

A person at their own computer asks two servers' chips over the Internet, stops
a model and moves it from one server to the other, each by the code behind a
button of the console
([ADR 0039](../../../docs/adr/0039-the-console-a-persons-hands-verified-on-their-computer.md)).
The servers are EC2 instances with AMD SEV-SNP in two regions. Nothing on them
is trusted to say how it went: every answer is verified on the computer the kit
runs on.

## What it needs

- `aws`, signed in to an account with EC2 and a default VPC in two regions that
  offer SEV-SNP
- Go, `git`, `python3`, `curl` and `ssh`
- about ten minutes of two `m6a.xlarge`

## Run it

```bash
scripts/hardware-test/console/run.sh [first-region] [second-region] [instance-type]
```

The defaults are `us-east-2`, `eu-west-1` and `m6a.xlarge`. To press the buttons
yourself, have both servers stay up with an owner's pass for each. They cost
about $0.35 an hour until you remove them:

```bash
KEEP_DIR=./kept KEEP_NAME="A Person" scripts/hardware-test/console/run.sh
scripts/hardware-test/console/destroy.sh ./kept/kept.env
```

## What it does

1. `run.sh` builds the programs and starts the two instances. Their security groups
   open ssh and the console's port to this computer's address alone, and the second
   server's console port to the first server too; the kit asks
   `checkip.amazonaws.com` for this computer's address.
2. `guest.sh` sets up a deployment on each with `acpctl provision
   --console-listen`. Only the first server seals a model, and its gate job must
   come back EXACT.
3. `vgconsole drill`, a command that only the kit's build of the console has,
   opens an owner's pass for each server and plays every button, as below.
4. `sagvd` restarts on the first server. The same pass and the same chip still
   prove it: the listener's key opens from its sealed file.
5. The daemons stop, and both audit logs are verified here by `acpctl` and by the
   auditor's own verifier (`tools/auditor`).
6. The instances, their key pairs and their security groups are deleted, after a
   failure too.

`run.sh` says `RESULT: PASS` or `RESULT: FAIL` after its checks. With `KEEP_DIR` set
it ends before the drill and says neither.

What the drill holds each answer to:

| | |
| --- | --- |
| The door | A key on nobody's list and a made-up pass are refused. The owner's pass opens once and is dead for anyone else. |
| The check | The chip's answer verifies here. It does not pass for a new question, for one bit changed in the state, for another listener, or against a pin one bit away. |
| The journal | It verifies here while both services run, and names every person's action. A changed record is caught and named, a removed one is caught. |
| The roles | A viewer's own computer verifies the same chip, and the viewer can neither start a restore nor press stop. A person removed is refused at once. |
| The stop | The chip's next answer says it is on, and a restore is refused on the record. A list from another key and an older list are refused. With the stop lifted the model comes back. |
| The move | An order signed by another key, addressed to another server or out of its time is refused. The first server refuses a target one bit away from the pin, and hands over nothing while the stop is on. Then the model moves and comes back EXACT on the second server, by its own worker. A second move cannot replace it. The old server, stopped, refuses the model on its record. |

On one computer the integration tests play the drill, all but its last step, which
wants a real chip (`test/integration/console_drill_test.go`).

## Evidence files

`evidence/<UTC time>/` holds:

- `drill.out` and `drill/`: each step (`drill.json`), the check's challenge, state
  and evidence, the jobs, `move.json`, and what a person reads
- `after-restart.json`, and for each audit log `audit-verify-*.json`,
  `audit-independent-*.json` and `audit-events-*.jsonl`
- `guest-first/` and `guest-second/`: each deployment's own record
- `binaries.sha256`, `code-rev.txt`, `runner.log`, `vm-deleted.txt`, and
  `sha256sums.txt`, which is written last and names every other file

The addresses are replaced, and a run whose record names the account or an IAM id
fails. No pass, key, seed or token is in it.

The run on record is in
[`runs/console`](https://github.com/vault-genome/evidence/tree/main/runs/console),
and claim [C60](../../../VERIFIABLE-CLAIMS.md#c60) stands on it.
