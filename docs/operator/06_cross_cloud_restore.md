# Cross-cloud key release and restore

How to bring a sealed genome up on another machine or in another cloud. The
source authority (`sagvd`) releases the genome's key to a destination
(`acp-bootstrap`) once the destination's chip has proved what it is and what it
runs. The destination restores the genome by itself and signs a receipt, which
the source verifies and records.

You need both programs installed with their keys and certificates
([09](09_first_deployment.md)), a destination on a chip of one of the
[families](00_overview.md#0-the-programs), whose runbook has its settings, and
the operator's own machine with `acpctl`. The operator's private keys never go
to the release host.

## How a key travels

```
 source: sagvd crosscloud-restore             destination: acp-bootstrap
 ────────────────────────────────             ──────────────────────────
 signed request, fresh nonce N,   ─────────▶  verify the authority's signature
 the KEM suites it accepts                    take the first suite it accepts too
                                              new key pair (sk, pk) under it
                                  ◀─────────  evidence over C = H(label ‖ suite ‖ pk ‖ N)
 verify the evidence under C                  (sk stays in memory: 5 minutes,
   (genuine TEE, fresh, suite                  one token)
   and pk are the TEE's own)
 the stop list, then the allow-
   list, on the measurement
 encapsulate the keys to pk
 signed key-release token         ─────────▶  open the keys with sk, once,
                                              register them, wipe sk
```

Both directions go over TLS 1.3. A destination gets no token when it presents no
attested key, answers under a suite the source does not accept, sends evidence
that does not verify for that suite and key, or has a measurement that is
revoked or not on the allow-list. There is no fallback path
([ADR 0006](../adr/0006-cross-cloud-kms-mediated-restore.md),
[ADR 0009](../adr/0009-x25519-kem-cross-cloud-key-delivery.md)).

## The cryptographic profile

`crypto.profile` in each daemon's configuration names the algorithms that carry
keys ([ADR 0029](../adr/0029-kem-suites-and-the-cryptographic-profile.md)) and
that sign ([ADR 0031](../adr/0031-the-signature-suite.md)):

| Profile | Sends keys under | Also accepts | Signs with | Also accepts |
| - | - | - | - | - |
| `general`, the default | `hpke-x25519-v2` | `hpke-p384-v2`, `hpke-mlkem768-v2`, `hpke-mlkem1024-p384-v2`, `hpke-xwing-v2` | `ed25519` | `ecdsa-p384-sha384`, `ml-dsa-87` |
| `fips`: what the Go Cryptographic Module (CMVP #5247) lists as approved | `hpke-p384-v2` | `hpke-mlkem768-v2`, `hpke-mlkem1024-p384-v2` | `ed25519` | `ecdsa-p384-sha384` |
| `cnsa` | `hpke-mlkem1024-p384-v2` | nothing else | `ecdsa-p384-sha384` | `ml-dsa-87` |

- The destination takes the first suite of the source's list that it accepts
  too. Where there is none, it refuses the handshake.
- `crypto.kem_suites` narrows the list to the suites named, in that order, and
  the daemon sends under the first. `crypto.signature_suite` picks another
  signing suite of the profile: `ecdsa-p384-sha384` under `fips` for a bank held
  to X9 SD-34.
- `acp-keygen -signature-suite` makes the signing keys of a suite, and
  `keys.<name>.suite` names it ([01](01_preflight.md), §3). A daemon does not
  start with a signing key of another suite than the one it signs with. A key of
  a suite that the profile does not accept is refused where it is pinned: a
  worker's, the operator's, a sentinel's, the authority's.
- `recipient_key_suite` in the source's report and the destination's log,
  `delivery_mode` and `crypto_profile` in the audit log, and `alg` in a signed
  record (absent for `ed25519`) say what was used. `identity` prints what a
  daemon accepts, and `acpctl audit verify` the suite a log verified under.
- `identity` and `version` report `fips140`
  ([ADR 0030](../adr/0030-the-fips-140-3-build.md)): whether the build runs the
  certified module (`enabled`, `version`, `build`), and whether everything
  outside it is refused (`enforced`: the assessment mode `fips140=only`, never a
  production setting). A `-fips` build refuses `ml-dsa-87`. Under enforcement
  `general` does not start, and no profile named means `fips`.

## Certificates and the token

Each side makes its certificate and gives the other the `.crt`; the destination
makes the token. The two configurations below name these files.

```bash
# On the destination, for the address the source reaches it at
mkdir -p /etc/acp/secrets/acp-bootstrap/tls && cd /etc/acp/secrets/acp-bootstrap
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=destination" \
  -addext "subjectAltName=IP:203.0.113.2" -keyout tls/server.key -out tls/server.crt
openssl rand -hex 32 > api_token && chmod 600 tls/server.key api_token

# On the source
cd /etc/acp/secrets/sagvd/tls
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=source" \
  -keyout client.key -out client.crt && chmod 600 client.key
```

- The source's `client.crt` lies at the destination as `tls/source.crt`, its
  `client_cas`. The destination's `server.crt` lies at the source as
  `tls/destination.crt`, its `ca_bundle`.
- Give the source the token before you seal: the sealed file opens at the
  destination alone.
- Certificates of an authority of your own serve as well. Its certificate then
  stands in both places.

## Exchange identities

Each side prints what the other pins. Neither command opens a listener.

```bash
# On the source: the key that every request and token is signed with
sagvd identity -config /etc/acp/sagvd.json > authority.json
jq -r .authority_public_key_pem authority.json > authority.pem   # give it to the destination
jq -r .authority_kid authority.json                              # the kid the destination pins

# On the destination: its measurement
acp-bootstrap identity -config /etc/acp/acp-bootstrap.json > destination.json
jq -r .measurement_hex destination.json                          # for the source's registry and allow-list
acp-bootstrap seal-keys -config /etc/acp/acp-bootstrap.json      # on a hardware TEE: seals its TLS key and token in place
```

Compare the SHA-256 of each file over a second channel before you pin it.

## Configure the destination

```json
{
  "crypto": { "profile": "general" },
  "http": {
    "listen_address": "0.0.0.0:8443",
    "bearer_token_file": "/etc/acp/secrets/acp-bootstrap/api_token",
    "tls": {
      "enabled": true,
      "server_cert": "/etc/acp/secrets/acp-bootstrap/tls/server.crt",
      "server_key": "/etc/acp/secrets/acp-bootstrap/tls/server.key",
      "client_cas": "/etc/acp/secrets/acp-bootstrap/tls/source.crt"
    }
  },
  "tee": { "provider": "gcp-sev-snp", "workload_descriptor": "acp-bootstrap-destination-v1" },
  "source_authority": { "kid": "sagvd-authority", "public_key_path": "/etc/acp/authority.pem" },
  "genome": { "bundle_dir": "/var/lib/acp/bundles", "restore_dir": "/var/lib/acp/restored" },
  "health": { "listen_address": "127.0.0.1:8444" },
  "log": { "level": "info", "format": "json" }
}
```

A configuration that breaks a rule of this table does not start:

| Setting | What it takes |
| - | - |
| `http.listen_address` | Beyond loopback it needs TLS (1.3 only), and a client certificate (`client_cas`) or a bearer token of at least 32 characters from every caller. Configure both |
| `http.bearer_token_file` | The token's file, or the token itself in `bearer_token` |
| `http.write_timeout_seconds` | 30. A bundle that is posted has to arrive within it: raise it for a large one |
| `tee.provider` | The family it attests with, and the only one it answers a request for |
| `source_authority` | The `kid`, and in `public_key_path` the PEM that `sagvd identity` prints or a raw 32-byte key. Under a policy that names custodians `custody` takes its place ([07](07_failover.md#under-a-policy-that-names-custodians)) |
| `genome.bundle_dir`, `genome.restore_dir` | Absolute paths, neither inside the other. Without `genome` nothing is restored |
| `genome.rescan_seconds` | 5: how often it looks for the bundle of a key that has come |
| `genome.max_bundle_bytes` | 1 GiB: the largest bundle that can be posted |
| `genome.gate`, `genome.after_restore` | [The gate](#the-gate-at-the-destination), and what to start once it has passed ([07](07_failover.md#a-standby-that-goes-on-by-itself)) |
| `health.listen_address` | `/healthz` and `/readyz`, and nothing else |

### Bundles and restores

A bundle is opaque without its key, so bring it before any release. Copy it into
`bundle_dir` under another name and rename it to `*.genome`, so that a
half-written one is not picked up. Or post it to `POST /v1/genome/bundles`, with
the same TLS and token: it is stored as `<sha256>.genome`, and refused if it is
larger than `max_bundle_bytes` (`413`), late (`408`), no bundle (`400`), or
another one for a key that has a bundle here (`409`). The same bytes again are
answered as already there.

When the key comes, the daemon restores the genome to `restore_dir/<key id>/`,
writes the signed receipt to `restore_dir/<key id>.receipt.json` and wipes the
key from memory.

- A key that comes before its bundle waits for it.
- A bundle or a directory that cannot be read is named in the log, with the
  reason, and is looked at again: put it right, and no restart is needed. The
  daemon looks at start and once a minute while no key waits, so that you know
  before you need it.
- A restore that fails leaves nothing of its key in `restore_dir`: the bundle
  does not open, its files cannot all be put in place, a required gate cannot be
  run, or the receipt cannot be signed. A tree whose restore was cut short is
  removed at the next start, and a daemon that cannot do that does not start.

### The gate at the destination

`genome.gate` proves that the restored model works before the receipt is signed:

```json
"gate": {
  "command": ["python3", "-m", "vg_genome", "door", "--genome", "{genome}",
              "--base", "/var/lib/acp/base/qwen2.5-0.5b-instruct", "--device", "cuda"],
  "env": ["PYTHONPATH=/opt/vaultgenome/workers/genome"],
  "atol": 0.01, "rtol": 0.001, "required": true
}
```

The command is the `vg_genome` door (`workers/genome`), with `{genome}` for the
restored directory. It recomputes the genome's sealed fixtures on this machine.
The gate holds them to their references, to the byte first and then within
`atol` and `rtol`, and the verdict, EXACT, EQUIVALENT or FAIL, goes into the
receipt. The base model must hash to what the genome's manifest says. With
`required` a genome that cannot be gated, because it has no fixtures or the
command does not run, fails its restore; without it the receipt is signed with
no verdict. `max_outliers` (0) is how many fixtures may miss, never a critical
one, and `timeout_seconds` (1800) bounds the run.

### A Nitro enclave as the destination

An enclave has no disk, no network and, in production mode, no console that
anyone can read. `acp-bootstrap` runs in it from an image that you build, and
the parent instance forwards bytes
([ADR 0036](../adr/0036-the-nitro-enclave-as-a-key-release-destination.md)). The
configuration is in the image, under PCR0:

```json
"http": {
  "listen_vsock_port": 5000,
  "bearer_token_file": "/run/vg/keys/token",
  "tls": { "enabled": true, "server_cert": "/etc/vg/tls/server.crt",
           "server_key": "/run/vg/keys/server.key", "client_cas": "/etc/vg/tls/ca.crt" }
},
"tee": {
  "provider": "aws-nitro",
  "workload_descriptor": "acp-bootstrap-destination-v1",
  "secret_files_vsock_port": 7000,
  "aws_kms": { "key_arn": "arn:aws:kms:us-east-2:<account>:key/<id>",
               "kms_vsock_port": 8000, "imds_vsock_port": 8002 }
},
"source_authority": { "kid": "sagvd-authority", "public_key_path": "/etc/vg/authority.pem" },
"genome": { "bundle_dir": "/run/vg/bundles", "restore_dir": "/run/vg/restored" },
"health": { "listen_address": "" },
"log": { "level": "info", "format": "json", "vsock_port": 7001 }
```

1. Put into the image what is not secret: the daemon, this file, the authority's
   public key, the TLS certificate and the CA. `health.listen_address` is empty,
   because an enclave has no loopback, and the vsock listener is held to the
   rules of a non-loopback address.
2. Seal the TLS server key and the bearer token for the image's PCR0, on the
   operator's machine and under the operator's AWS credentials:

   ```bash
   acp-bootstrap seal-keys -config acp-bootstrap.json -pcr0 <PCR0> -root <staged-files>
   ```

   The KMS key's policy allows `kms:Decrypt` to the parent's role only when
   `kms:RecipientAttestation:ImageSha384` is that PCR0, and denies it to every
   principal without an attestation document: see `key_policy` in
   `scripts/hardware-test/aws-nitro/crosscloud-e2e/run.sh`.
3. When the enclave starts, the parent hands it the sealed files on
   `tee.secret_files_vsock_port`, as `{"files": {"<path>": "<base64>"}}`:
   exactly the paths that the configuration names, or it refuses them all. It
   opens them through KMS with its own attestation document.
4. The parent runs four forwarders
   (`scripts/hardware-test/aws-nitro/crosscloud-e2e/parent`): a TCP port to
   `http.listen_vsock_port`, `kms_vsock_port` to
   `kms.<region>.amazonaws.com:443`, `imds_vsock_port` to the instance metadata
   service, and `log.vsock_port` to where you keep the log. None of the ports is
   9000, where `nitro-cli` takes the enclave's boot heartbeat.
5. Give the enclave memory for the bundle, the restored genome and the daemon:
   they are in `/run`.
6. At the source, pin the PCR0 that `nitro-cli describe-eif` prints.
   `acp-bootstrap identity` does not run outside an enclave.

   ```json
   { "provider": "aws-nitro",
     "expected_measurement_hex": "<PCR0>",
     "nitro": { "pcrs": { "1": "<PCR1>", "2": "<PCR2>" }, "max_clock_skew_seconds": 300 } }
   ```

   Pin PCR1 and PCR2, the kernel and the application, and PCR8 when the image is
   signed. PCR3 and PCR4, the parent's role and instance, narrow it further and
   never stand in for PCR0. An enclave in debug mode is refused whatever is
   pinned. The entry names no certificate: the AWS root is in the program.

## Configure the source

Add the audit key and `crosscloud` to the configuration of `sagvd`:

```json
"keys": {
  "audit_signing": { "kid": "sagvd-audit", "seed_path": "/etc/acp/secrets/sagvd/audit_signing_seed" }
},
"crosscloud": {
  "enabled": true,
  "audit_log_path": "/var/lib/acp/xcc-audit.db",
  "policy_version": "xcc-1",
  "policy_allow_list_path": "/etc/acp/crosscloud/allow.json",
  "verifier_registry_path": "/etc/acp/crosscloud/verifiers.json",
  "operator_stop": {
    "kid": "operator-1",
    "public_key_path": "/etc/acp/crosscloud/operator.pem",
    "list_path": "/etc/acp/crosscloud/stop.json"
  },
  "key_escrow_path": "/etc/acp/secrets/sagvd/escrow.sealed",
  "transport_bearer_token": "<the destination's bearer token>",
  "request_timeout_seconds": 30,
  "transport_tls": {
    "enabled": true,
    "client_cert": "/etc/acp/secrets/sagvd/tls/client.crt",
    "client_key": "/etc/acp/secrets/sagvd/tls/client.key",
    "ca_bundle": "/etc/acp/secrets/sagvd/tls/destination.crt"
  }
}
```

- `audit_log_path` and `keys.audit_signing` are required: no key is released
  without a durable record. The log is verified from end to end each time it is
  opened, and one that does not verify stops every release. One run holds it at
  a time. The audit key stays the same for the life of the log, and
  `sagvd identity` prints its public half for auditors (`audit_public_key_pem`).
- `operator_stop`, the operator's signed [stop list](#the-operator-stop), is
  required.
- `transport_bearer_token` is the destination's token. It may stand in a file
  instead, `transport_bearer_token_file`, which `sagvd seal-keys` seals with the
  others.
- `key_escrow_path` is for
  [escrowed keys](#escrow-no-key-on-the-sealing-machine). Name the file once it
  is there.
- A custodian of a failover policy has `custody` too
  ([07](07_failover.md#under-a-policy-that-names-custodians),
  [C63](../../VERIFIABLE-CLAIMS.md#c63)).

`verifiers.json` says how to check the evidence of each family of destination.
The family's runbook has its entry:

```json
{ "verifiers": [ {
  "provider": "gcp-sev-snp",
  "expected_measurement_hex": "<measurement_hex from acp-bootstrap identity>",
  "amd_cert_chain_path": "/etc/acp/crosscloud/amd-milan-cert_chain.pem",
  "vcek_cache_dir": "/var/lib/acp/vcek-cache"
} ] }
```

`allow.json` is the operator's release policy. Its `version` equals
`policy_version`, or nothing is released. A measurement is written whole: 32, 48
or 64 bytes.

```json
{ "version": "xcc-1",
  "allowed": { "gcp-sev-snp": ["<measurement_hex from acp-bootstrap identity>"] } }
```

### On the simulated TEE

The same steps run on any machine, for development and tests. The evidence is
signed by a key from a file, so it proves the protocol and isolates nothing.

- Destination: `tee.provider` is `simulated`, `tee.insecure_simulation` is
  `true`, and `tee.seed_path` names a file of 32 bytes.
- Source: `crosscloud.insecure_simulated_destinations` is `true`; without it a
  `simulated` entry stops `sagvd` before any handshake. In the entry
  `attestor_pubkey_path` takes the place of the AMD settings, and names the PEM
  that `acp-bootstrap identity` prints as `attestor_public_key_pem`.

## Sealing a genome

On the machine that has the model or the output of the fine-tuning:

```bash
acpctl genome seal --content-dir ./adapter --output gen-1.genome --key-out gen-1.key --json > seal.json
```

The report names the bundle's `key_id`,
`genome-<payload>-g<generation>-<key tag>`. `gen-1.key` has the 32-byte key,
mode 0600. Neither file is written over without `--force`. Keep the key with the
release authority, and send the bundle to the destination.

### Escrow: no key on the sealing machine

The release host makes an escrow key inside its own process and writes it only
sealed to its TEE
([ADR 0016](../adr/0016-escrow-key-sealed-to-the-release-host.md)). Whoever
seals a genome encapsulates its key to the public half and keeps nothing:

```bash
# On the operator's machine, once. --suite is what your profile sends keys under: here general
acpctl escrow recovery-keygen --suite hpke-x25519-v2 --out recovery.seed --pub recovery.pem

# On the release host: the escrow key, sealed to this host and wrapped to the recovery key
sagvd escrow-provision -config /etc/acp/sagvd.json \
  -out /etc/acp/secrets/sagvd/escrow.sealed -pub escrow.pem \
  -recovery-to recovery.pem -recovery-out /etc/acp/secrets/sagvd/escrow.recovery

# On the sealing machine: writes gen-1.genome and gen-1.genome.escrow, and no key file
acpctl genome seal --content-dir ./adapter --output gen-1.genome --escrow-to escrow.pem --json > seal.json
```

- Name the sealed file in `crosscloud.key_escrow_path` now, and not before: a
  command opens the file that the setting names. `sagvd` opens it in
  memory at start, and `sagvd identity` prints the public half
  (`key_escrow_public_key_pem`), its tag and suite (`key_escrow_tag`,
  `key_escrow_suite`) and how the private half is kept (`key_escrow_storage`:
  `sealed:gcp-sev-snp`).
- The key is under the suite that the profile sends keys under, or under
  `-suite`. `escrow.pem` says which: PKIX for X25519 and P-384, a
  `VAULT GENOME HPKE PUBLIC KEY` block for ML-KEM and the hybrids.
- The envelope `gen-1.genome.escrow` travels with the bundle and opens only on
  the release host: `-key-escrow gen-1.genome.escrow` releases it, in place of
  `-key-file`.
- Under the simulated TEE a plaintext key of `acpctl escrow keygen` is accepted
  too, and the daemon logs `PLAINTEXT ESCROW KEY`. On a hardware TEE it is
  refused.

The sealed key opens where the host's other sealed files do
([01](01_preflight.md), §3): on its chip, at its launch measurement and guest
policy and, where a vTPM seals, on that boot. After a move to another host or a
new image `sagvd` refuses to start, and says which measurement the key was
sealed at. Keep `escrow.recovery`, which is useless without `recovery.seed`,
where a new host can reach it. Take `key_escrow_path` out of `sagvd.json` there,
seal the key again through a pipe, so that no disk has it in the clear, and name
the new file:

```bash
acpctl escrow recover --in escrow.recovery --key recovery.seed \
  | ssh release-host sagvd escrow-provision -config /etc/acp/sagvd.json -out /etc/acp/secrets/sagvd/escrow.sealed -pub escrow.pem -stdin
```

The key, its tag and its suite stay the same, so nothing changes for whoever
seals to `escrow.pem`. The new host's profile must accept the suite, and `-out`
must not exist.

## Releasing keys

```bash
sagvd crosscloud-restore \
  -config /etc/acp/sagvd.json \
  -decision-id dec-001 \
  -destination-kind gcp-sev-snp \
  -destination-endpoint https://destination.example.com:8443 \
  -key-file "$(jq -r .key_id seal.json):/etc/acp/keys/gen-1.key"
```

`-key-file KID:PATH` and `-key-escrow ENVELOPE` repeat for several keys. A key
is read from a file only, because a command line shows in process listings and
in the shell's history. A key file that other users can read is refused, and so
is one that does not match the tag in its genome's key ID. The endpoint is
`https`, except on loopback.

The command prints one JSON report. It exits 0 on success and 1 on any refusal:

```json
{
  "status": "ok",
  "handshake_request_id": "…",
  "handshake_audit_id": "…",
  "attestation_audit_id": "…",
  "key_release_audit_id": "…",
  "destination_measurement_hex": "…",
  "recipient_key_sha256": "…",
  "recipient_key_suite": "hpke-x25519-v2",
  "crypto_profile": "general",
  "policy_version": "xcc-1;revocation=1",
  "token_id": "…",
  "dispatched_at": "…",
  "audit_chain_length": 3,
  "audit_tip": "…",
  "operator_stop_serial": 1
}
```

1. See that it arrived. The destination logs `crosscloud handshake answered`,
   whose `recipient_key_sha256` and `recipient_key_suite` equal the report's:
   they name the one key that the genome's was sealed to. Then it logs
   `crosscloud token accepted`, with the same `request_id` and with
   `registered_keys`.
2. Verify the log, as anyone can who has the audit public key:

   ```bash
   acpctl audit verify --audit /var/lib/acp/xcc-audit.db \
     --audit-pubkey sagvd-audit.pem --audit-kid sagvd-audit --json
   ```

3. Keep the report's `audit_tip` outside the host. A log whose tail was cut off
   still verifies, but not to that tip ([04](04_observability.md), §2.2).

The event behind `attestation_audit_id` names the destination by family and
measurement. Its `destination_detail` has what else the verifier read: the
chip's product, ID and reported TCB, the PCR selection and digest of the vTPM's
quote, and each GPU with who vouched for it. A `gcp-tdx` destination has none.

A run whose answer was lost can be repeated: the destination takes the same key
under the same ID once more, and refuses another key under it.

## Confirming the restore

The destination says how its restores stand, over the same TLS and token. The
`state` of each is `waiting_for_bundle`, `restoring`, `gating`, `restored` or
`failed`. The answer names no path of the host; those are in its log.

```bash
curl --cert client.crt --key client.key --cacert ca.crt -H "Authorization: Bearer $TOKEN" \
  https://destination.example.com:8443/v1/genome/restores
```

The source records a restore only from the destination's signed receipt:

```bash
sagvd crosscloud-confirm \
  -config /etc/acp/sagvd.json \
  -decision-id dec-001 \
  -destination-endpoint https://destination.example.com:8443 \
  -bundle gen-1.genome -require-gate EQUIVALENT -wait 2m
```

It reads the release from the verified audit log, never from flags, fetches the
receipt and verifies the evidence over it. The measurement must be the one that
the key was released to, and the decision, request, token and key the recorded
ones. Only then does it append `CROSS_CLOUD_RESTORE_COMPLETED`, with the gate's
verdict.

| Flag | What it asks for |
| - | - |
| `-bundle` | This very genome: the digests of the bundle, the payload and every restored file. Without the bundle, name the key with `-key-id` |
| `-require-gate` | A verdict of at least `EQUIVALENT`, or `EXACT` |
| `-wait` | How long to go on asking while the restore runs |

```json
{
  "status": "ok",
  "key_id": "genome-…-g1-…",
  "tree_sha256": "…",
  "files": 3,
  "bytes": 3158206,
  "restore_seconds": 0.013,
  "key_to_restored_seconds": 0.014,
  "authorized_to_confirmed_seconds": 0.31,
  "matched_operator_bundle": true,
  "audit_chain_length": 4,
  "audit_tip": "…"
}
```

`key_to_restored_seconds` is by the destination's clock,
`authorized_to_confirmed_seconds` by the source's. A receipt that does not check
out is refused with `integrity`, or with `authority` for a key that was not
released under that decision, and nothing is recorded.

## When a release is refused

| `error.category` | On the audit log | What it means | What to do |
| - | - | - | - |
| no report, exit 1 | nothing | A flag, a setting or a file is wrong: `http://` to a remote host, an allow-list of another version, a stop list that is not valid, an audit log that does not verify | Mend what the message names |
| `operational` | the handshake | The destination was not reached, TLS or the bearer token was refused, or the destination refused the request: a family that it does not run, an authority's key that it does not trust, no common suite, or clocks more than five minutes apart. The message has its answer | Check the listener, the certificates, the token, the clocks, and what each side pinned |
| `integrity` | the handshake, `KEY_RELEASE_DENIED` | The evidence does not verify for the key presented: a wrong attestation key or measurement, an answer replayed or replaced, no usable key | Unless you expected it, treat it as an impersonation. Check the pinned identities |
| `authority` | the handshake, the attestation, `KEY_RELEASE_DENIED` | The destination is genuine, and the operator's stop refuses it (the message has the serial and the reason) or its measurement is not on the allow-list | This is meant. Only if you want the release, sign a newer list or write a new version of the allow-list |
| `operational` | the handshake, the attestation, `KEY_RELEASE_AUTHORIZED` | The token did not reach the destination, or was refused there: the handshake has expired or was used, another decision, the signature. The message has its answer | Run the command again: a new handshake makes a new key, and the old one expires. If it goes on, read `crosscloud token rejected` in the destination's log |

## The operator stop

The people who answer for the deployment decide whether keys move at all, not
the release host and not a workload
([ADR 0010](../adr/0010-operator-stop-and-recorded-refusals.md)). On the
operator's own machine:

```bash
# Once. operator.pem goes to the release host, operator.seed never does
acpctl stop keygen --out operator.seed --pub operator.pem
# Nothing stopped
acpctl stop issue --key operator.seed --kid operator-1 --serial 1 --out stop.json
# Everything stopped
acpctl stop issue --key operator.seed --kid operator-1 --serial 2 --all \
  --reason "suspected compromise" --out stop.json
# One destination revoked
acpctl stop issue --key operator.seed --kid operator-1 --serial 3 \
  --revoke gcp-sev-snp:<measurement_hex> --reason "host decommissioned" --out stop.json
# Check a list before you send it
acpctl stop verify --in stop.json --pubkey operator.pem --kid operator-1
```

Copy `stop.json` to `list_path` on the release host. Every run reads it anew,
and the report names the list in force as `operator_stop_serial`.

| The list | What happens |
| - | - |
| stops everything, or revokes this destination | The release is refused with `authority` / `attestation_denied`, the serial and the reason. `KEY_RELEASE_DENIED` is on the log |
| is missing, edited or signed by another key | Nothing is released |
| is older than the newest that the audit log names, or another one of the same serial | Nothing is released (`rollback refused`). To lift a stop, sign a list with a higher serial. `acpctl stop verify` prints the digest that the log has |
| is signed by another key under the same key ID | Nothing is released (`this is not the key that signs the lists under "operator-1" by this host's record`). A new key takes [a new key ID](#rotating-what-you-trust) |

- Hosts that have one key ID go by one sequence of lists, and each takes a list
  that was signed for another. Give a host that is to be stopped by itself a key
  ID of its own.
- A server with a console has one ([10](10_console.md#when-something-is-wrong)).
  `crosscloud-restore` run with that server's configuration takes the lists its
  console signed, where `operator_stop` and `crosscloud.operator_stop` name one
  `kid` and one `list_path`.
- `public_key_path` says whose lists count until the audit log names one, and
  from then on the log does, for the key ID in the configuration. Let only the
  host's administrator write to the configuration, which names that ID and the
  log itself.
- Whoever has the operator's seed decides what moves. Keep it off the release
  host.

## Rotating what you trust

Each run of `crosscloud-restore` reads its files anew. `acp-bootstrap` reads its
own at start.

| What changes | What to do |
| - | - |
| A destination's measurement: an upgrade, a new image | Print its identity, put the measurement in the registry and in an allow-list with a new `version`, and set `policy_version` to that |
| The boot of a `gcp-sev-snp-vtpm`, `azure-sev-snp` or `azure-cgpu` destination | Add its identity's `vtpm.pcr_digest_hex` to `pcr_digests` of its registry entry, which these families require ([ADR 0037](../adr/0037-the-boot-chain-on-sev-snp-without-a-paravisor.md)) |
| A destination that is to get no more keys | Take its measurement off the allow-list, in a new version. The keys it has stay there |
| The authority's key | Replace the seed, seal it on a hardware TEE (`sagvd seal-keys`), run `sagvd identity`, pin `authority.pem` at every destination and restart `acp-bootstrap`. What the old key signs is then refused |
| The operator's key | Put the new public key at `public_key_path`, give `kid` a name that the host has not had, and put at `list_path` a list signed with the new key under the new `kid`, with a higher serial. Until it is there nothing is released. Sign the next failover policy with the new key under the new `kid` as well. For a server with a console see [10](10_console.md#handing-the-stop-on). Custodians keep the key they began with, and read the policies before their own under the key that is configured |
| The bearer token | Replace the file at the destination, seal it on a hardware TEE (`acp-bootstrap seal-keys`), restart `acp-bootstrap`, and change the source's value with it |

## What you can rely on

- A token gives no key to whoever holds it, with or without the measurement it
  names. The destination's key opens one token and dies after five minutes.
- A replayed request does not displace a key that waits for its token, and a
  forged token does not use it up. A suite that was replaced on the way is
  refused before any key is encapsulated.
- Each step of a release is on the signed log before it is taken. A destination
  that its evidence, the stop list or the allow-list refuses is there as
  `KEY_RELEASE_DENIED`.
- The destination puts no file in place before every segment of the bundle has
  authenticated and every file matches the sealed snapshot.

What is not covered is in [KNOWN_ISSUES.md](../../KNOWN_ISSUES.md#keys).
