# Reference design 04: an AI lab whose fine-tune goes on after a server is lost

An AI lab fine-tunes a model for days on servers in several clouds. A lost
server must not end the run, and a stolen one must not give the model away. This
design keeps the model at work in a fleet. Its state is sealed as it trains, the
other servers keep copies they cannot open, and after a loss the next server goes
on from the last sealed state with nobody acting. The lab is an example, not a
customer.

| | |
| --- | --- |
| The model | A LoRA fine-tune that each server can run alone. The lab's own command trains it, and another may answer from it |
| Servers | Three or more in at least two places, each on an AMD SEV-SNP chip: `gcp-sev-snp`, `gcp-sev-snp-vtpm`, `aws-sev-snp` or `azure-sev-snp`, in any mix |
| Custodians | Three machines beside the servers, each in a cloud of its own, and a reserve. Any two give a key back, and one alone learns nothing |
| People | The operator, whose key signs the policy and the stop. Everybody else sees the same screen without the button |

## How the run goes on

1. The primary trains. Its sentinel seals each state the training saves: the
   adapter, the optimizer, the place in the data and the random generators
   ([ADR 0040](../adr/0040-a-genome-carries-the-state-training-stood-in.md)). The
   key of each sealed state is dealt to the custodians in shares, and the other
   servers copy the file.
2. The primary is lost, and the custodians count its silence. Or its sentinel
   reports an intrusion, and they do not wait.
3. They ask the servers what each holds and choose by the rule the operator
   signed: how fresh the copy is, how fast the server answers, what it has to
   spare. A server in the place of the lost one is not chosen
   ([ADR 0044](../adr/0044-a-fleet-and-a-rule-the-ring.md)).
4. Each custodian verifies that server's chip and gives it its share. The server
   restores the state, holds the model to its gate and trains on. It is the
   primary now, and the next loss goes the same way.

One press at the [console](../operator/10_console.md) stops everything: the state
is sealed, no key goes out and nothing moves until the stop is lifted
([ADR 0045](../adr/0045-the-stop-halts-the-ring.md)).

## What the lab asks

| Question | Answer | Claim |
| --- | --- | --- |
| What does a loss cost? | The work since the last sealed state, 123 s at most in three losses, and 45.9 s and 50.3 s until the next server has the model at work | [C64](../../VERIFIABLE-CLAIMS.md#c64) |
| Is it still the model we were training? | On processors with the same arithmetic it is, byte for byte, the recipe run without a break. Elsewhere the worker's [`replay`](../../workers/genome/README.md) says how far it is from that | [C61](../../VERIFIABLE-CLAIMS.md#c61) |
| Can somebody who leaves take the model along? | A copied file opens only with the shares of two custodians, and they release them only to a server the policy names. Each release is on a custodian's signed log. Root on the server where the model is at work is outside this; the tripwires are for that | [C63](../../VERIFIABLE-CLAIMS.md#c63) |
| Where does this model come from? | The genome names its base, data, seed, steps and the machines that took them. Each sealed state names the one before it, and `acpctl genome chain` checks the line | [C2](../../VERIFIABLE-CLAIMS.md#c2) |
| What if a custodian is lost as well? | The other two are enough. The reserve takes its place by itself | [C63](../../VERIFIABLE-CLAIMS.md#c63) |

## Where it ends

- It is for a model that one server runs. It does not carry a training that is
  spread over many machines or GPUs.
- A server of a fleet is one of the four families above. A confidential GPU can be
  the standby of a [single failover](../operator/07_failover.md), not a server of
  a fleet.
- What was measured is a model of 0.5 billion parameters, trained on the
  processor. Two losses at once and a network cut during a move are not measured.
- The fleet moves the model, not the address people reach it at. The other limits
  are in [KNOWN_ISSUES.md](../../KNOWN_ISSUES.md#fleets).

## Prove it

| Kit | What it plays | Time | Claim |
| --- | --- | --- | --- |
| [`fleet-ring`](../../scripts/hardware-test/fleet-ring/README.md), mode `ring` | Three losses in a row among five servers in three clouds, and a stop in the middle of the third move | 65 minutes | [C64](../../VERIFIABLE-CLAIMS.md#c64) |
| [`authority-quorum`](../../scripts/hardware-test/authority-quorum/README.md), mode `replace` | The primary and a custodian lost at once, twice | 51 minutes | [C63](../../VERIFIABLE-CLAIMS.md#c63) |
| [`training-continuity`](../../scripts/hardware-test/training-continuity/README.md) | The run that goes on, compared byte for byte with one that was not interrupted | half an hour | [C61](../../VERIFIABLE-CLAIMS.md#c61) |

The first also runs without a cloud: its
[`dry-run.sh`](../../scripts/hardware-test/fleet-ring/dry-run.sh) plays the same
rules on one computer, on a simulated chip, in half an hour. To build the fleet,
follow [the operator's guide](../operator/11_fleet.md).
