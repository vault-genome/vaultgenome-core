# The console

**Audience:** whoever sets up a deployment for the people who answer for it.
**Design:** [ADR 0039](../adr/0039-the-console-a-persons-hands-verified-on-their-computer.md);
for a fleet, [ADR 0046](../adr/0046-a-persons-console-asks-the-fleets-custodians.md).

`vgconsole` is the application a person opens instead of a terminal. It runs on
their computer and checks everything itself. It needs a route to one port of the
authority's host. On Google Cloud and Azure it also needs one to the service of the
chip's maker: `kdsintf.amd.com` for AMD's, until the chip's certificate is kept on
that computer, and `api.trustedservices.intel.com` for Intel's.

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
stop: the key is made on her computer and is never on the server, which writes the
public half down in its journal and takes the stop from no other from then on.
After that she invites people herself, from the console. To give the stop to
somebody else later: [below](#handing-the-stop-on).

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
| Test bringing the model back | `operator`, `owner` | A gate job on the newest sealed genome, under their name. The bank's running model is not touched. |
| Emergency stop / Lift the stop | the holder | A stop list signed on their computer. Every gate job and key release is refused until it is lifted, a job or a move that is under way among them; the bank's running model is not switched off. The stop can be pressed as soon as the page is open, and needs no proof of the server; a lift does. To a server that does not answer the stop goes out again for two minutes, with the page closed too. The new list keeps what the list in force revokes and removes, once the computer has held that list to the holder's key; a list it cannot hold so, it signs nothing over. |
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
application, and both servers appear. The page shows one of them at a time: its
buttons act on the one it shows, and the question before a stop names it. A stop
is of that server alone: where both hold the model, stop each of them. The holder
of the first server's stop can press **Move to another server**:

1. their computer asks both chips, and signs the order with their key;
2. the first server asks the second's chip itself and refuses if it does not show
   the pin; it sends the sealed model, and last of all the model's key, wrapped so
   that it opens only there. A stop pressed meanwhile at either server keeps the key
   where it is, and the next order goes on from there. This may take up to six
   hours. The page can be used and closed meanwhile, and shows how the move goes
   when it is opened again: the application goes on without it. The computer has to
   stay on, awake and on the network: once nobody waits for it, the first server
   stops handing the model over. An application that was ended in the middle says so
   when it is started again;
3. the second server brings the model back by its own worker and compares it with
   the original, and the page shows the result and how long it took;
4. the page offers to stop release at the old server. Switching the bank's clients
   to the new server is a separate step that stays with you.

Both journals say all of it. How a move or a stop ended stays on the page until the
person closes the note. To try without moving, press it and leave the old
server running: the second server has proved the model and nothing else changed.

## A fleet

Under a policy that names a fleet
([ADR 0044](../adr/0044-a-fleet-and-a-rule-the-ring.md)) there is no one server
to ask. The custodians keep the fleet, and each of them answers the console. The
application is the same; its screen shows the fleet in one word, every server
with its score, and one button, **Stop everything**. How a fleet is set up and kept
is in [11](11_fleet.md).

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
proved itself and the custodians agree on where the model is. Single servers it
asks too, and reads the journal of each to its end; one that this computer
cannot open from its file has not proved itself. It signs no list and brings
none. The operator signs the fleet's next policy with the `turn` and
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
| Pass not taken | So many custodians cannot take the pass this person was given, for a fault on their own side. | See under each custodian. The pass stays good, and the window brings it again every minute. |
| No connection | Fewer custodians answer than give a key back. | The word under each says why. Where it is *Silent*: the firewall, and whether `sagvd failover` runs there. |
| No agreement | Enough answer, and they name different servers. | The incident process: each machine's audit log says why. |

A server that is not ready to take over says why under its name:

| Under a server | What it means | What to do |
| - | - | - |
| Copy 5 min behind, No copy yet | It does not hold the model's latest state. | Nothing if it catches up; else the network between the servers, and the room on its disk. |
| Silent 5 min, No answer | The custodians do not hear it. | Start `acp-bootstrap` there; the firewall. |
| Not enough room | It has less memory or disk free than the policy asks. | Free some, or name another machine in the next policy. |
| Beside the live one | It stands in the same place as the server the model is on: one loss could take both. | Nothing. |
| Did not take over | The model was being moved there, and could not go on: its restore failed, or it took no key. The model goes to another server; this one is counted again once a decision's life has passed, 15 minutes unless the policy says otherwise. | The log of `acp-bootstrap` there; `server_fault` on a custodian's audit log says what the move came to. |
| Intrusion reported | Its sentinel reported an intrusion. Or a report of it is there that the custodians cannot read, or cannot check while the maker of its chip does not answer: then their logs say so. | The incident process. It is not chosen again, under a later policy of the fleet either, until the machine is made anew with a new sentinel key and the next policy names it with that key. Where the custodians' logs say that they cannot tell of the report, put right first what they name: once they can, and it reports nothing, the server is counted again as it is. |
| Withdrawn | The stop list in force revokes its measurement. | The next list, signed without that measurement, lets it be chosen again. |

The number of custodians at the foot of the screen opens a word for each. While
the model moves, it is the time at which a custodian gave its share of the key.

| Under a custodian | What it means | What to do |
| - | - | - |
| Ready | It answers, and tells of the fleet. | Nothing. |
| … | It is being asked. | Nothing: it takes seconds. |
| Silent | It does not answer. | The firewall; whether `sagvd failover` runs there. |
| Busy | It answers, and cannot tell of the fleet just now: an act has its audit log. | Nothing; where the word stays longer than the model takes to move, `sagvd`'s log there. |
| Policy 8 | It goes by that policy, and the pass by another. | Give the machine the policy in force, or the person the pass of that one. |
| No access | It does not know this person. | Invite them there. |
| Pass not taken | It cannot read what it keeps of this person's pass, cannot use it up, or cannot write this person into its list of people. | `sagvd`'s log there names the file and the reason: most often its owner or its mode, or a full disk. |
| Not genuine | What answers at its address does not prove to be that custodian, or what it said did not hold. Nothing of it is counted. | The incident process. |
| Locked | It can read no stop list, and gives out no key while that lasts. | On that machine, what is said below of an emergency stop that cannot be read. |
| Replaced | A machine of the reserve holds its place. | Nothing. The next policy can leave it out. |
| Stopped, Not yet, Resumed | Whether it has the operator's last stop, or the last lift. | Nothing: it is brought to each machine as soon as that answers. |

A stop needs nobody's answer: it is signed at once, and brought to every machine
as soon as that answers. The screen says how many of them have it. A machine under
which it says *Not recorded yet* goes by the stop, and its audit log has not taken
it: it goes on trying, and if the words stay `sagvd`'s log there says why, most
often that its disk is full. Closing the window does not lose the stop: the
program leaves by itself once it has arrived, on the record of enough machines.
One that is ended sooner says that the stop is still on its way, and goes on with
it when it is opened again.

## When something is wrong

| The page says | What it means | What to do |
| - | - | - |
| The server did not prove itself | The chip's answer failed on their computer: another firmware than the pass pins, or not that chip. | Treat the host as untrusted. If the firmware was updated on purpose, a new pass carries the new pin. |
| No connection to the server | The port is not reachable, or `sagvd` is down. | The firewall; `systemctl status sagvd`. |
| The server cannot be checked now | The service of the chip's maker did not answer their computer. It says nothing about the server. | Let their computer reach the address that the page names. |
| The server did not let itself be checked | It answered, and refused: a person who was removed, or a chip that did not answer it. The page says which. | A new pass; `sagvd`'s log. |
| The stop was NOT switched on | The server refused it, and nothing changed there. The page says why. | What it says. |
| The server did not answer the stop | It went out, and no answer came within two minutes, or the server could not write it to its disk and then said nothing: it may be on. | The check on the page shows whether it is. If it is not, press again. Where the server stays silent, its host. |
| Closed. Open Vault Genome again. | The application was ended, and the page is what it left. | Open it again. |
| The journal is damaged | A record failed its signature or its link, or records are missing: the journal has fewer than this computer has verified, or another where it verified the last. It goes on saying so, also where the console is started again, and where what the server gives now reads well. | `acpctl audit verify` on the stopped daemon's file, and the incident process. Once that is settled, a new pass for this server begins the count anew. |
| The journal could not be read just now | The connection broke while the journal was read, or a segment of it was closed just then. | Nothing: the page asks again. If it stays so, the firewall and `sagvd`'s log. |
| The new server did not prove itself | The first server refused it: another firmware than the pass pins, or not that chip. Nothing was sent. | As above, for the second server. |
| The old server could not check the new one's chip | The service of the chip's maker did not answer the first server. Nothing was sent. | Let the first server reach that service. Press it again. |
| The new server did not let this one in | The first server cannot reach the second's console port, or the code expired. | The firewall between the two. Press it again. |
| The key may have reached the new server | The connection broke, or a stop was pressed, while the key was on its way. | To stop the model, stop both servers. Else look at the second server's journal, and press it again if the model is not there. |
| No worker server has taken the check | The model is on the second server, and in half an hour no `acp-compute` there took it. | Start it, then press **Test bringing the model back** on the second server. |
| The emergency stop cannot be read | The list or its key is unreadable, or an older list is in its place; nothing is released while this lasts (ADR 0010). | Restore the file. Where the server's journal has the newest list whole, one that a person put in force on this page, or the file has one of the holder's under the configured key ID alone, the holder presses the button as ever: the next list is signed over that one. Else sign it with `acpctl stop issue`, its number above the one the server names, naming again what the list revoked and removed, and with `--kid` the server's own name for its lists: the configured key ID, `@`, and the SHA-256 of the listener's certificate (`openssl x509 -in tls.crt -outform DER | sha256sum`, in the console's directory). |
| There is no decision on the emergency stop | The server has no stop list, though somebody holds its stop, and nothing says that there never was one: the file is gone, and the journal does not name it. It may have been a stop, so nothing is released. | If release was not stopped, or is not to be any more, the holder presses **Lift the stop**. |
| The server cannot read who holds the emergency stop | The operator's key file (`operator_stop.public_key_path`) is damaged, or has another key than the holder's, or is gone and cannot be put back; nothing is released while this lasts. | Remove what is in its place: the server puts the holder's key there itself, as its journal has it. One whose journal does not have it cannot, as where the stop was given out before 0.16.0 and its holder has signed no list there since: put it there by hand, the public half of the holder's key, which `vgconsole key` prints on their computer. |
| The server could not do something on its side, *Tell your IT department* | It cannot read or write a place of its own: where it keeps the sealed models (`genome.bundle_dir`), its journal, or its people and the passes that were not used yet (`console.dir`). | `sagvd`'s log names the file and the reason: most often its owner or its mode, or a disk that is full or not there. |
| A server was not opened | A file that this computer keeps of that server is damaged, or has the name of another one. The other servers are there as ever. | Open its pass again, a used one too. |
| The program is waiting for servers to answer three other actions already | Three passes, invitations or closed accesses are on their way to servers that do not answer. A stop, a check and a move do not wait for them. | Press again in a minute. |

## Handing the stop on

When the holder leaves, or the computer with their key is lost, the stop goes to
another person by the server's configuration. The server's journal ties the
holder's key to the name of the lists, so the new key comes with a new name.

1. The new holder has a pass for this server with `--role owner` and has opened it.
   On their computer they run `vgconsole key > operator.pem`, and send you the
   file.
2. On the server put it in the place of `operator_stop.public_key_path`, give
   `operator_stop.kid` a name that this server has not had, `console-operator-stop-2`
   for one, and start `sagvd` again. From here until the last step nothing is
   released: the list in force does not read under the new key.
3. The new holder signs the list that takes its place. Its number is above the one
   in force (`serial` in the file at `operator_stop.list_path`), and it names again
   what that one revoked and removed. `--key` is `identity.seed` from their
   console's directory, and the name is the new key ID, `@`, and the SHA-256 of the
   listener's certificate:

   ```bash
   openssl x509 -in /etc/vaultgenome/console/tls.crt -outform DER | sha256sum   # on the server
   acpctl stop issue --key identity.seed --kid 'console-operator-stop-2@<sha256>' --serial 8 --out stop_list.json
   ```

   Put `stop_list.json` in the place of `operator_stop.list_path`. With `--all` it
   goes on stopping everything until the new holder lifts it on their page.

From then on the buttons are the new holder's, and an owner can close the access of
the one before.
