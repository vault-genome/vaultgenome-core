# The console

**Audience:** whoever sets up a deployment for the people who answer for it.
**Design:** [ADR 0039](../adr/0039-the-console-a-persons-hands-verified-on-their-computer.md);
for a fleet, [ADR 0046](../adr/0046-a-persons-console-asks-the-fleets-custodians.md).

`vgconsole` is the application a person opens instead of a terminal. It runs on
their computer and checks everything itself, so it needs only a route to one port
of the authority's host.

## Turn it on

A new deployment:

```bash
acpctl provision ... --console-listen 0.0.0.0:9444
```

An existing one, in `sagvd.json`, then restart `sagvd`:

```json
"console": {"listen_address": "0.0.0.0:9444", "dir": "/etc/vaultgenome/console"},
"operator_stop": {"kid": "console-operator-stop",
                  "public_key_path": "/etc/vaultgenome/console/operator_stop.pem",
                  "list_path": "/etc/vaultgenome/console/stop_list.json"}
```

Let the firewall admit that port from the people's network only. The listener
admits only keys on its list, and it is one more door.

## Give the first person a pass

On the authority's host, after `sagvd` has started once:

```bash
acpctl console invite --sagvd-config /etc/vaultgenome/sagvd.json --worker-config /etc/vaultgenome/acp-compute.json \
  --address 203.0.113.10:9444 --label "Production, Ohio" --name "Anna Kovalenko" --role owner --out anna.vgpass
```

The pass holds the server to what `tee.peer` of the worker's configuration says
of it. The command makes none where a person's console could not hold it to
that — a setting the authority's kind of TEE does not read, a file that is no
chain of AMD's, a Verifier outside that appraises it
([delegated-verifier](runbooks/delegated-verifier.md)) — and says which.

Send `anna.vgpass` to that person. It works once, for three days unless `--valid`
says otherwise. Whoever opens it first is the one the server admits, so if Anna
finds it used, tell her to say so at once. The first `owner` holds the emergency
stop: the key is made on her computer and is never on the server. After that she
invites people herself, from the console.

## What the person does

They open the application, **Vault Genome**, and choose the pass; a double click on
a pass opens it there too. It is a file of the release, checked against the signed
list:

| Their computer | The file | Then |
| - | - | - |
| Mac (macOS 13 and later) | `Vault-Genome-<tag>.dmg` | Open it, and drag Vault Genome into Applications |
| Windows 10 and 11, x64 and Arm | `Vault-Genome-<tag>-setup.exe` | Open it; no administrator is needed |
| Debian 12, Ubuntu 22.04 and later | `vault-genome_<version>_amd64.deb`, or `_arm64.deb` | `sudo apt install ./vault-genome_<version>_amd64.deb` |

Everywhere else, and there too, `vgconsole` alone is enough
(`vgconsole-linux-amd64`, `vgconsole-windows-amd64.exe`, …): it opens the same page
in the browser. The commands on this page are `vgconsole`'s; inside the application
it is `Vault Genome.app/Contents/MacOS/vgconsole` on a Mac, `vgconsole.exe` beside
`Vault Genome.exe` in `%LocalAppData%\Programs\Vault Genome` on Windows, and
`/usr/lib/vault-genome/vgconsole` on Linux.

The page says in one line whether all is well and what was checked. The buttons:

| Button | Who | What happens |
| - | - | - |
| Check now | everyone | A random question to the chip; the answer is verified on their computer. Also every minute while the page is open. |
| Check the model comes back | `operator`, `owner` | A gate job on the newest sealed genome, under their name. The bank's running model is not touched. |
| Emergency stop / Lift the stop | the holder | A stop list signed on their computer. Every gate job and key release is refused until it is lifted; the bank's running model is not switched off. The new list keeps what the list in force revokes and removes, once the computer has held that list to the holder's key; a list it cannot hold so, it signs nothing over. |
| Move to another server | the holder | Below. |
| Invite a person / Close access | `owner` | A pass as a file; a person off the list at once. |

Everything but the look is on the audit chain, under the person's name, before it
takes effect. `acpctl audit verify` and the independent auditor read those records
as any other.

## A second server, and moving the model to it

For a failure known in advance, or to try the model somewhere else first. Deploy a
second server the same way, with the same base model, and let its console port
admit the first server as well as the people's network. Make a pass for the same
person with `--role owner` and send it to them. They open it in the same
application: both servers appear, and the holder of the first server's stop can
press **Move to another server**:

1. their computer asks both chips, and signs the order with their key;
2. the first server asks the second's chip itself and refuses if it does not show
   the pin; it wraps the model's key so that it opens only there, and sends the
   sealed model;
3. the second server brings the model back by its own worker and compares it with
   the original, and the page shows the result and how long it took;
4. the page offers to stop release at the old server. Switching the bank's clients
   to the new server is a separate step that stays with you.

Both journals say all of it. To try without moving, press it and leave the old
server running: the second server has proved the model and nothing else changed.

## A fleet

Under a policy that names a fleet
([ADR 0044](../adr/0044-a-fleet-and-a-rule-the-ring.md)) there is no one server
to ask. The custodians keep the fleet, and each of them answers the console. The
application is the same; its screen shows the fleet in one word, every server
with its score, and one button, **Stop everything**.

**The operator's key** is the key of the operator's own console: it signs the
policy and the stop. On the computer the stop is to be pressed on:

```bash
vgconsole key > operator.pem
```

Sign the policy with that key: `acpctl failover issue --key` takes
`identity.seed` from the console's directory, which is `~/Library/Application
Support/VaultGenome` on macOS, `%AppData%\VaultGenome` on Windows and
`~/.config/VaultGenome` on Linux. Every machine has `operator.pem`: one that keeps
the fleet's keys as `crosscloud.operator_stop.public_key_path` (`sagvd`), a server
of the fleet as `custody.operator_public_key_path` (`acp-bootstrap`). Where the
policy is signed already, put the key file that signed it there as
`identity.seed`, mode 0600, before the first start.

**Every machine that keeps the fleet's keys**, the reserve too, opens a listener
for the consoles, with a port and a directory of its own:

```json
"crosscloud": {
  "custody": {
    "console": {"listen_address": "0.0.0.0:9447", "dir": "/etc/vaultgenome/custody-console"}
  }
}
```

Start `sagvd failover` there again, and let the firewall admit that port from the
people's network only.

**The pass of the fleet:**

```bash
acpctl console fleet-pass --policy policy.json --pubkey operator.pem --kid fleet-operator --port 9447 --out fleet.vgpass
```

`--at SIGNING_KEY_ID=HOST:PORT` names a machine whose console is at another
address. The operator opens `fleet.vgpass` in the application. There is no secret
in it: the machines know the operator by the key.

**Everyone else** is invited from the operator's computer, and sees the same
screen without the button:

```bash
vgconsole invite --name "Anna Kovalenko" --out anna.vgpass
vgconsole people
vgconsole remove --key KEY
```

Each machine keeps its own list of people. The commands ask all of them, and name
one that did not answer: run the command again when it is back. `--role owner`
lets a person invite and remove others; only the operator's key signs a stop.

**From a terminal** the same screen is told once, as JSON:

```bash
vgconsole check
```

It asks every machine that keeps the fleet's keys, and exits 0 only when each
proved itself and the custodians agree on where the model is. It signs no list
and brings none. The operator signs the fleet's next policy with the `turn` and
the `primary` it prints: `--after-turn` and `--fleet-primary` of `acpctl failover
issue`, beside `--after` with the policy before.

When the operator signs the fleet's next policy, make its pass the same way and
send it to everybody. Who is on the lists stays on them. The screen goes on with
the server the model is on; it shows a last move once there is one under that
policy.

| The screen says | What it means | What to do |
| - | - | - |
| Connecting | The custodians are being asked. | Nothing: it takes seconds. |
| Running | As many custodians as give a key back hear the server the model is on, and it is at work. | Nothing. If no server is ready to take over, the line under it says so: open a server to see why. |
| No answer | They do not hear it. The circle counts down to the moment they move the model. After a stop in the middle of a move, once you lift it, that can take 15 minutes: the server the model was moving to may hold the key so long, and no other is given it before. With no server ready to take over, the screen says so, and they move the model as soon as one is. | Nothing; with no server ready, see under each server why it is not. |
| Moving | They have decided. Every step comes with its time. | Nothing. |
| Stopping, Stopped | The stop is signed; the server has said that it stands. The model is sealed and does not answer. If the server was lost and the model was on its way to another, this can stay at Stopping for up to 15 minutes, until the custodians have given that move up: they give out no key meanwhile, and let no server go on. | **Resume** lifts it. |
| Stopped, *Withdrawn by the operator* | The stop list in force revokes the measurement of this one server. The model stands, and no move is decided while that list is in force. | The incident process. The next list, signed without that measurement (`acpctl stop issue`), lets the server go on. |
| Resuming | The lift is signed, and the server has not said yet that it is at work. | Wait; the time counts. |
| Alarm | The server reported an intrusion, and no move is decided yet. | The incident process. |
| Switched off | The sentinel was shut down on its server. | Start `acp-bootstrap` there; past the policy's `stopped_grace_seconds` the custodians move the model. |
| Not started | No custodian has heard the server the policy has the model on. | Start `acp-bootstrap` there. |
| Rules changed | The custodians go by another policy than the pass. | Open the pass of the policy in force. |
| No access | The custodians do not know this person. | Invite them. |
| No connection | Fewer custodians answer than give a key back. | The firewall; whether `sagvd failover` runs on each. |
| No agreement | Enough answer, and they name different servers. | The incident process: each machine's audit log says why. |

A server that is not ready to take over says why under its name:

| Under a server | What it means | What to do |
| - | - | - |
| Copy 5 min behind, No copy yet | It does not hold the model's latest state. | Nothing if it catches up; else the network between the servers, and the room on its disk. |
| Silent 5 min, No answer | The custodians do not hear it. | Start `acp-bootstrap` there; the firewall. |
| Not enough room | It has less memory or disk free than the policy asks. | Free some, or name another machine in the next policy. |
| Beside the live one | It stands in the same place as the server the model is on: one loss could take both. | Nothing. |
| Did not take over | The model was being moved there, and could not go on: its restore failed, or it took no key. The model goes to another server; this one is counted again once a decision's life has passed, 15 minutes unless the policy says otherwise. | The log of `acp-bootstrap` there; `server_fault` on a custodian's audit log says what the move came to. |
| Intrusion reported | Its sentinel reported an intrusion. | The incident process. It is not chosen again, under a later policy of the fleet either, until the machine is made anew with a new sentinel key and the next policy names it with that key. |
| Withdrawn | The stop list in force revokes its measurement. | The next list, signed without that measurement, lets it be chosen again. |

A stop needs nobody's answer: it is signed at once, and brought to every machine
as soon as that answers. The screen says how many of them have it. Closing the
window does not lose it: the program leaves by itself once the stop has arrived.
One that is ended sooner says that the stop is still on its way, and goes on with
it when it is opened again.

## When something is wrong

| The page says | What it means | What to do |
| - | - | - |
| The server did not prove itself | The chip's answer failed on their computer: another firmware than the pass pins, or not that chip. | Treat the host as untrusted. If the firmware was updated on purpose, a new pass carries the new pin. |
| No connection to the server | The port is not reachable, or `sagvd` is down. | The firewall; `systemctl status sagvd`. |
| The journal is damaged | A record failed its signature or its link. | `acpctl audit verify` on the stopped daemon's file, and the incident process. |
| The new server did not prove itself | The first server refused it: another firmware than the pass pins, or not that chip. Nothing was sent. | As above, for the second server. |
| The new server did not let this one in | The first server cannot reach the second's console port, or the code expired. | The firewall between the two. Press it again. |
| The emergency stop cannot be read | The list or its key is unreadable; nothing is released while this lasts (ADR 0010). | Restore the file; or sign the next list with `acpctl stop issue`, its number above the one the server names, naming again what the list revoked and removed. The console signs nothing over a list it cannot read. |
