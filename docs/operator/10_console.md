# The console

`vgconsole` is the application a person opens instead of a terminal. It shows
whether a deployment or a fleet is safe, tests bringing the model back, moves
the model and stops it. It runs on their computer and verifies everything there.

It needs a route to one port of the authority's host. On Google Cloud and Azure
it also needs one to the service of the chip's maker: `kdsintf.amd.com` for
AMD's, until the chip's certificate is kept on that computer, and
`api.trustedservices.intel.com` for Intel's.

Limits: [console](../../KNOWN_ISSUES.md#console). Design: ADRs
[0039](../adr/0039-the-console-a-persons-hands-verified-on-their-computer.md)
and, for a fleet,
[0046](../adr/0046-a-persons-console-asks-the-fleets-custodians.md).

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

A model can be moved to it only when it has an escrow key as well, which
`acpctl provision` makes for a new deployment:
`sagvd escrow-provision -config sagvd.json -out escrow.sealed -pub escrow.pem`, and
the path of the sealed file as `genome.key_escrow_path`.

The listener admits only keys on its list. Let the firewall admit the port from
the people's network only.

## Give the first person a pass

On the authority's host, after `sagvd` has started once:

```bash
acpctl console invite --sagvd-config /etc/vaultgenome/sagvd.json --worker-config /etc/vaultgenome/acp-compute.json \
  --address 203.0.113.10:9444 --label "Production, Ohio" --name "Anna Kovalenko" --role owner --out anna.vgpass
```

Run it as the user that `sagvd` runs as, whose file the invite has to be. Where the
worker is on another host, first bring its `acp-compute.json` here, and the files its
`tee.peer` names, to the same paths. `--audit-pubkey` names the audit key's public
half where `acpctl provision` did not make the deployment.

Send `anna.vgpass` to that person. It works once, for three days unless
`--valid` says otherwise. The server admits whoever opens it first: if Anna
finds it used, she must say so at once.

The first `owner` holds the emergency stop, until it is
[handed on](#handing-the-stop-on). Its key is made on her computer and is never
on the server, which writes the public half down in its journal and takes the
stop from no other. She invites the others herself, from the console.

The pass holds the server to what `tee.peer` of the worker's configuration says
of it. Where a console could not do that (a setting the authority's kind of TEE
does not read, a file that is no chain of AMD's, an
[outside Verifier](runbooks/delegated-verifier.md)), the command makes no pass
and says why.

## What the person does

They install Vault Genome, a file of the release on its signed list, open it and
choose the pass, or double-click the pass.

| Their computer | The file | Then | `vgconsole` in it |
| - | - | - | - |
| Mac (macOS 13 and later) | `Vault-Genome-<tag>.dmg` | open it, drag Vault Genome into Applications | `Vault Genome.app/Contents/MacOS/vgconsole` |
| Windows 10 and 11, x64 and Arm | `Vault-Genome-<tag>-setup.exe` | open it; no administrator is needed | `vgconsole.exe` in `%LocalAppData%\Programs\Vault Genome` |
| Debian 12, Ubuntu 22.04 and later | `vault-genome_<version>_amd64.deb`, or `_arm64.deb` | `sudo apt install ./vault-genome_<version>_amd64.deb` | `/usr/lib/vault-genome/vgconsole` |

`vgconsole` alone (`vgconsole-linux-amd64`, `vgconsole-windows-amd64.exe`, …)
works everywhere: it opens the same page in the browser.

The page says in one line whether all is well. Its buttons:

| Button | Who | What happens |
| - | - | - |
| Check now | everyone | the chip answers a random question, verified on their computer; also every minute while the page is open |
| Test bringing the model back | `operator`, `owner` | a gate job on the newest sealed genome, under their name; the running model is not touched |
| Emergency stop / Lift the stop | the holder | a stop list signed on their computer. Until it is lifted this server refuses gate jobs and moves, from it and to it, those under way among them, and `crosscloud-restore` where that goes by [the same list](06_cross_cloud_restore.md#the-operator-stop). The running model is not switched off |
| Move to another server | the holder | [below](#a-second-server-and-moving-the-model-to-it) |
| Invite a person / Close access | `owner` | a pass as a file; a person off the list at once |

A stop can be pressed as soon as the page is open and needs no proof of the
server; a lift does. To a silent server the stop goes out again for two minutes,
with the page closed too. The new list keeps what the list in force revokes and
removes; over a list that does not verify under the holder's key nothing is
signed.

Whatever a person changes at a server is on its audit chain, under their name,
before it takes effect. Only a custodian's stop takes effect first.

## A second server, and moving the model to it

For a failure known in advance, or to try the model somewhere else first:

1. Deploy a second server the same way, with the same base model. Its console
   port admits the first server too.
2. Make a pass there for the same person with `--role owner`. The same
   application then shows both servers, one at a time: its buttons act on the
   one it shows, and the question before a stop names it.
3. The holder of the first server's stop presses Move to another server.

Their computer asks both chips and signs the order. The first server asks the
second's chip itself, and refuses if it does not show the pin. It sends the
sealed model and last of all its key, wrapped so that it opens only there. A
stop pressed at either server before the key leaves keeps it where it is, and the
next order goes on from there. The second server brings the model back by its own
worker and compares it with the original. The page shows the result and how long
it took, and offers to stop release at the old server; to try without moving,
leave that running. Switching the clients to the new server stays with you.

A move may take up to six hours. The page can be closed meanwhile; the computer
has to stay on, awake and on the network, or the first server stops handing the
model over. An application ended in the middle says so when it is started again.
Both journals have all of it.

A stop is of one server alone: where both hold the model, stop each of them.

## A fleet

Under a policy that names a fleet ([11](11_fleet.md)) each custodian answers the
console. The same application shows the fleet in one word, every server with its
score, and one button, Stop everything.

### The operator's key

The key of the operator's console signs the policy and the stop. On the computer
the stop is to be pressed on:

```bash
vgconsole key > operator.pem
```

Sign the policy with that key: `acpctl failover issue --key` takes
`identity.seed` from the console's directory. Where the policy is signed
already, put the key file that signed it there as `identity.seed`, mode 0600,
before the first start. It has to be an `ed25519` key.

| System | The console's directory |
| - | - |
| macOS | `~/Library/Application Support/VaultGenome` |
| Windows | `%AppData%\VaultGenome` |
| Linux | `~/.config/VaultGenome` |

`operator.pem` goes to every machine: to one that keeps the fleet's keys as
`crosscloud.operator_stop.public_key_path` (`sagvd`), to a server of the fleet
as `custody.operator_public_key_path` (`acp-bootstrap`).

### The listeners

Every machine that keeps the fleet's keys, the reserve too, opens a listener for
the consoles, with a port and a directory of its own:

```json
"crosscloud": {
  "custody": {
    "console": {"listen_address": "0.0.0.0:9447", "dir": "/etc/vaultgenome/custody-console"}
  }
}
```

Start `sagvd failover` there again, and let the firewall admit that port from
the people's network only.

### The passes

The operator's own; it has no secret in it, since the machines know the operator
by the key:

```bash
acpctl console fleet-pass --policy policy.json --pubkey operator.pem --kid fleet-operator --port 9447 --out fleet.vgpass
```

`--at SIGNING_KEY_ID=HOST:PORT` names a machine whose console is at another
address.

Everyone else is invited from the operator's computer, and sees the same screen
without the button:

```bash
vgconsole invite --name "Anna Kovalenko" --out anna.vgpass
vgconsole people
vgconsole remove --key KEY
```

Each machine keeps its own list of people. The commands ask all of them and name
one that did not answer: run the command again when it is back. `--role owner`
lets a person invite and remove others.

For the fleet's next policy make the operator's pass the same way and send it to
everybody. The lists of people stay.

### From a terminal

```bash
vgconsole check
```

It prints the same screen once, as JSON, for the fleet and for every single
server there is a pass for, whose journal it reads to its end. It exits 0 only
when each proved itself and the custodians agree on where the model is; a server
whose file here cannot be read has not. It signs no stop list and brings none.
The operator signs the next policy with the `turn` and the `primary` it prints:
`--after-turn` and `--fleet-primary` of `acpctl failover issue`, beside
`--after` with the policy before.

### What the screen says

Enough custodians, below, are as many as give a key back.

| The screen says | What it means | What to do |
| - | - | - |
| Connecting | the custodians are being asked | wait some seconds |
| Running | enough custodians hear the server the model is on, and it is at work | nothing; if the line under it says that no server is ready to take over, open one to see why |
| No answer | they do not hear it. The circle counts down to the move: after a stop in the middle of a move up to a decision's life, 15 minutes by default, while the server it was going to may hold the key | nothing; with no server ready, see under each why: the model moves as soon as one is |
| Moving | they have decided; every step has its time | nothing |
| Stopping, Stopped | the stop is signed; the server has said that it stands, sealed and silent. With the server lost in the middle of a move, Stopping can last a decision's life, 15 minutes by default, until that move is given up | Resume lifts it |
| Stopped, *Withdrawn by the operator* | the stop list in force revokes this server's measurement: the model stands, and no move is decided | the incident process; then a list without that measurement (`acpctl stop issue`) |
| Resuming | the lift is signed; the server has not said yet that it is at work | wait |
| Alarm | the server reported an intrusion; no move is decided yet | the incident process |
| Switched off | the sentinel was shut down on its server | start `acp-bootstrap` there; past `stopped_grace_seconds` the model moves, and never where that is 0, the default |
| Not started | no custodian has heard the server the policy has the model on | start `acp-bootstrap` there |
| Rules changed | the custodians go by another policy than the pass | open the pass of the policy in force; where the custodians go by the older policy, start them under the new one |
| No access | the custodians do not know this person | invite them |
| Pass not taken | too many custodians cannot take this pass, by a fault of their own | see under each; the pass stays good, and is brought again every minute |
| No connection | not enough custodians answer | see under each |
| No agreement | enough answer, and they name different servers | the incident process; each audit log says why |

A server that is not ready to take over says why under its name:

| Under a server | What it means | What to do |
| - | - | - |
| Copy 5 min behind, No copy yet | it lacks the model's latest state | if it does not catch up: the network between the servers, the room on its disk |
| Silent 5 min, No answer | the custodians do not hear it | start `acp-bootstrap` there; the firewall |
| Not enough room | less memory or disk is free, or fewer processors or accelerators are there, than the policy asks | free some, or name another machine in the next policy |
| Beside the live one | it stands in the same place as the server the model is on | nothing |
| Did not take over | its restore failed, or it took no key. The model goes to another; this one counts again after a decision's life, 15 minutes by default | the log of `acp-bootstrap` there; `server_fault` on a custodian's audit log |
| Intrusion reported | its sentinel reported one, or the custodians cannot read or check a report that is there: then their logs say so | the incident process. It is chosen again only when made anew, with a new sentinel key that the next policy names. Where the custodians cannot tell, put right what their logs name: with nothing reported, it counts again as it is |
| Withdrawn | the stop list in force revokes its measurement | a list without that measurement |

The number of custodians at the foot of the screen opens a word for each; while
the model moves, the time at which each gave its share of the key.

| Under a custodian | What it means | What to do |
| - | - | - |
| Ready | it answers, and tells of the fleet | nothing |
| … | it is being asked | wait some seconds |
| Silent | it does not answer | the firewall; whether `sagvd failover` runs there: it does not start on a stop list older than one it went by |
| Busy | an act has its audit log, and it cannot tell of the fleet | if it stays longer than a move takes, `sagvd`'s log there |
| Policy 8 | it goes by that policy, and the pass by another | give the machine the policy in force, or the person the pass of that one |
| No access | it does not know this person | invite them there |
| Pass not taken | it cannot read or use up the pass, or write the person into its list | `sagvd`'s log there: most often a file's owner or mode, or a full disk |
| Not genuine | what answers there does not prove to be that custodian; nothing of it counts | the incident process |
| Locked | its stop list is damaged, gone, or older than one it had; it gives out no key | nothing while the console of whoever holds the stop is open: it brings the newest list by itself. Else put that at the machine's `list_path` |
| Replaced | a machine of the reserve holds its place | nothing; the next policy can leave it out |
| Stopped, Not yet, Resumed | whether it has the operator's last stop, or the last lift | nothing: it is brought as soon as the machine answers |

A stop is signed at once and brought to every machine as soon as that answers;
the screen says how many have it. A machine under Not recorded yet goes by the
stop, and its audit log has not taken it: if the words stay, `sagvd`'s log there
says why, most often a full disk. Closing the window does not lose a stop: the
program leaves once enough machines have it on record, and one ended sooner goes
on with it when it is opened again.

## When something is wrong

| The page says | What it means | What to do |
| - | - | - |
| The server did not prove itself | another firmware or boot than the pass pins, or not that chip | treat the host as untrusted; if the firmware or the kernel was updated on purpose, a new pass carries the new pin |
| No connection to the server | the port is not reachable, or `sagvd` is down | the firewall; `systemctl status sagvd` |
| The server cannot be checked now | the service of the chip's maker did not answer this computer; it says nothing about the server | let the computer reach the address the page names |
| The server did not let itself be checked | it refused: this person was removed, or its chip did not answer | a new pass; `sagvd`'s log |
| The server did not answer the stop | no answer within two minutes, or its disk did not take the list and it fell silent: the stop may be on | the check on the page shows it; if it is not on, press again; if the server stays silent, its host |
| The journal is damaged | a record failed its signature or its link, or records this computer has verified are missing; it stays after a restart | `acpctl audit verify` on the stopped daemon's file, and the incident process; then a new pass begins the count anew |
| The journal could not be read just now | the connection broke, or a segment was closed just then | the page asks again; if it stays so, the firewall and `sagvd`'s log |
| The new server did not prove to the old one that it is genuine | the same, of the new server; nothing was sent | the same, for the new server |
| The old server could not check the new one's chip | the service of the chip's maker did not answer it; nothing was sent | let it reach that service; press again |
| The new server did not let the old one in | the old one cannot reach its console port, or the code expired | the firewall between the two; press again |
| The model did not reach the new server | its sealed files did not read here, were cut off or were not kept on their way: some may lie there, without a key that opens them. The old server works as before | its `sagvd`'s log says why; press again |
| The connection broke while the model's key was on its way | the key may have reached the new server. The page says the same after a stop that was pressed at that moment | to stop the model, stop both servers; else look at the new one's journal, and press again if the model is not there |
| No worker server has taken it to check | in half an hour no `acp-compute` there took the model | start one, then Test bringing the model back there |
| The emergency stop cannot be read | the list or its key is unreadable, or an older list is in its place; nothing is released | [below](#an-emergency-stop-that-cannot-be-read) |
| There is no decision on the emergency stop | somebody holds the stop, and the list is gone: it may have been a stop, so nothing is released | if release is to go on, the holder presses Lift the stop |
| The server cannot read who holds the emergency stop | the file at `operator_stop.public_key_path` is damaged, is another key than the holder's, or is gone and cannot be put back; nothing is released | remove it: the server puts the holder's key there from its journal. Where the stop was given out before 0.16.0 and its holder has signed no list there since, the journal has no key: put there what `vgconsole key` prints on the holder's computer |
| The server could not do something on its side, *Tell your IT department* | it cannot read or write the sealed models (`genome.bundle_dir`), its journal, or its people and passes (`console.dir`) | `sagvd`'s log names the file: most often its owner or mode, or a disk that is full or not there |

Four sentences say themselves what to do: The stop was NOT switched on (nothing
changed there); Closed. Open Vault Genome again; A server was not opened (its
file on this computer is damaged, or has the name of another; a used pass opens
it again); The program is waiting for servers to answer three other actions
already (passes, invitations and closed accesses; a stop, a check and a move do
not wait for them).

### An emergency stop that cannot be read

Restore the file at `operator_stop.list_path`. If you cannot, the holder presses
the button as ever: the next list is signed over the last one, where the
server's journal has that list whole (one put in force on this page) or the file
has one of the holder's under the configured key ID alone.

Else sign the next list with `acpctl stop issue`: its number above the one the
server names, naming again what the list revoked and removed, and with `--kid`
the server's own name for its lists, made as in step 3
[below](#handing-the-stop-on).

## Handing the stop on

When the holder leaves, or the computer with their key is lost, the stop goes to
another person by the server's configuration. The journal ties the holder's key
to the name of the lists: a new key takes a new name.

1. The new holder opens a pass for this server with `--role owner`, runs
   `vgconsole key > operator.pem`, and sends you the file.
2. On the server put it in the place of `operator_stop.public_key_path`, give
   `operator_stop.kid` a name that this server has not had, such as
   `console-operator-stop-2`, and start `sagvd` again. From here until the last
   step nothing is released: the list in force does not read under the new key.
3. The new holder signs the list that takes its place. Its number is above the
   one in force (`serial` in the file at `operator_stop.list_path`), and it
   names again what that one revoked and removed. `--key` is `identity.seed`
   from their console's directory. The name is the key ID, `@`, and the SHA-256
   of the listener's certificate, `tls.crt` in `console.dir`:

   ```bash
   openssl x509 -in /etc/vaultgenome/console/tls.crt -outform DER | sha256sum   # on the server
   acpctl stop issue --key identity.seed --kid 'console-operator-stop-2@<sha256>' --serial 8 --out stop_list.json
   ```

4. Put `stop_list.json` in the place of `operator_stop.list_path`. With `--all`
   it goes on stopping everything until the new holder lifts it on their page.

From then on the buttons are the new holder's, and an owner can close the access
of the one before.
