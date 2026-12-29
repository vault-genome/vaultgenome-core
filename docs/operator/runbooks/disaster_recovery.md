# Disaster recovery

What to do when something has gone badly wrong with a deployment: how it shows,
what to do in the first 15 minutes (Containment), what to find out, and how to
come back to service. Try the procedures in staging once a quarter
([below](#quarterly-dr-exercise)).

1. [Authority signing key compromised](#scenario-1-authority-signing-key-compromised)
2. [Session sealing key compromised](#scenario-2-session-sealing-key-compromised)
3. [TEE attestation root rotated by vendor](#scenario-3-tee-attestation-root-rotated-by-vendor)
4. [Vault Authority (sagvd) unreachable](#scenario-4-vault-authority-sagvd-unreachable),
   or its host gone
5. [TEE hardware unavailable at a destination](#scenario-5-tee-hardware-unavailable-at-a-sev-snp-destination)
6. [Audit log corruption or tampering](#scenario-6-audit-log-corruption-or-tampering-detected)
7. [Sealed genome or key file lost](#scenario-7-sealed-genome-bundle-or-key-file-deleted-or-corrupted)
8. [Worker compromise](#scenario-8-worker-compromise-acp-compute-identity-mismatch)
9. [Operator API credentials leaked](#scenario-9-operator-api-credentials-leaked)
10. [CI/CD pipeline compromise](#scenario-10-cicd-pipeline-compromise)

For a single log line see the [triage table](../triage_table.md); for releases
of keys, [06](../06_cross_cloud_restore.md).

## What holds in every scenario

- `sagvd` and `acp-compute` take a JSON configuration (`-config PATH`) and log
  JSON lines to stderr. They read key files, the worker registry, TLS files and
  the bearer token at startup only.
- On a host that a button set up (`deploy/gcp`, `deploy/aws`, `deploy/azure`):
  `systemctl stop acp-compute sagvd`, `systemctl start sagvd acp-compute`. A
  daemon that fails is started again after 5 seconds; `vg verify`, `vg audit`
  and `vg events` pause both for the read. Under `deploy/compose/`:
  `docker compose -f deploy/compose/docker-compose.yml stop sagvd`,
  `… start sagvd`.
- With `queue.path`, as `acpctl provision` sets it, jobs are on disk: one that
  was queued or running is admitted again at the next start, and a finished one
  answers until `queue.retain_finished_seconds` after it ended (0 or absent:
  always). Without it they are lost with the process.
- Two audit logs are signed under `keys.audit_signing`: the daemon's
  (`audit.log_path`, its closed segments in `audit.archive_dir`), and the
  cross-cloud one (`crosscloud.audit_log_path`), which
  `sagvd crosscloud-restore`, `crosscloud-confirm` and `failover` write.

---

## Scenario 1: Authority signing key compromised

Whoever holds the key at `keys.authority_signing.seed_path` can sign handshake
requests and key-release tokens that every `acp-bootstrap` destination takes (it
verifies them against its `source_authority` key), and gate verdicts and release
decisions that pass for this authority's.

### Detection

- A destination logs `crosscloud token accepted` (`token_id`, `request_id`,
  `decision_id`) for a `request_id` that has no `KEY_RELEASE_AUTHORIZED` event
  in the source's audit log.
  `acpctl audit query --audit <audit log> --kind KEY_RELEASE_AUTHORIZED --limit 0 --json`
  prints every release; without `--limit 0`, the oldest hundred.
- Somebody outside reports a signed artifact you do not recognize.
- The seed file was read outside a maintenance window (file-integrity or
  `auditd` alerts).

### Containment

1. Cut off the destinations: stop each `acp-bootstrap` listener, or block it at
   the network, until it pins a new key. They are what accepts forged tokens,
   and the operator's stop list does not bind them.
2. Stop sagvd's releases. Sign a stop list with `-all`
   (`acpctl stop issue -key operator.seed -kid <kid> -serial <next> -all -reason "authority key compromise" -out stop.json`)
   and put it at `crosscloud.operator_stop.list_path`, for key releases, and at
   `operator_stop.list_path`, for the daemon's gate jobs. A daemon with no
   `operator_stop` goes by no list: stop it. On a server with a console, press
   its emergency stop in place of the second list ([10](../10_console.md)).
3. Page the security on-call, and notify customers within 1 hour, or as your
   agreements require.

### Investigation

- Copy the cross-cloud log off the host and list every release since the last
  known-good rotation:
  `acpctl audit query --audit <copy> --since <RFC 3339 time> --kind KEY_RELEASE_AUTHORIZED --limit 0 --json`.
- Compare the list with every destination's `crosscloud token accepted` lines.
  What a destination accepted and the log does not hold was not released by this
  authority.
- Find the cause: a leaked seed file, a compromised binary or host, or an
  operator's credential that reached the seed.

### Recovery

1. Make a new key, in the form of its suite (`keys.authority_signing.suite`).
   For `ed25519` (the default) and `ml-dsa-87` it is a seed of exactly 32 bytes;
   sagvd does not check the file's mode, so set it:

   ```bash
   head -c 32 /dev/urandom > /etc/acp/secrets/sagvd/authority_signing_seed.NEW
   chmod 0600 /etc/acp/secrets/sagvd/authority_signing_seed.NEW
   ```

   For `ecdsa-p384-sha384` it is a PKCS#8 PEM: take the
   `sagvd/authority_signing_seed` that
   `acp-keygen -signature-suite ecdsa-p384-sha384 -private -out <new directory>`
   writes. Keep a copy off the host.
2. Point sagvd's configuration at it and change the kid:

   ```json
   "keys": {
     "authority_signing": {
       "kid": "<new kid>",
       "seed_path": "/etc/acp/secrets/sagvd/authority_signing_seed.NEW"
     }
   }
   ```

   On a hardware TEE seal it before the start:
   `sagvd seal-keys -config <config>`.
3. Print the new public key: `sagvd identity -config <config>` gives
   `authority_kid` and `authority_public_key_pem`.
4. Pin it at every destination: replace the file at
   `source_authority.public_key_path`, set `source_authority.kid`, and restart
   `acp-bootstrap`. From then on it refuses what the old key signed
   ([06](../06_cross_cloud_restore.md#rotating-what-you-trust)).
5. Restart sagvd. It logs `sagvd authority signing identity` with the new `kid`
   and `pubkey_hex`. A custodian signs with this key too: it takes no part until
   the operator signs a policy that names the new one.
6. When you are ready to release again, lift the stop with a list of a higher
   serial, at both paths; on a server with a console, there.

Keys carry no expiry in the configuration. Put the next rotation in the
calendar: once a year, or once a quarter after a real compromise.

---

## Scenario 2: Session sealing key compromised

The session sealing key (`keys.session_sealing`: `kid`, `material_path`) is an
AES-256 key that sagvd shares with every `acp-compute`. sagvd seals under it
what a gate job carries to the worker: the genome's description, its LoRA
adapter, the fixtures' prompts. Whoever has it and captured the Return Path's
traffic can read the adapters that were shipped.

### Detection

- The key file was changed or read outside a maintenance window.
- The key is found where it should not be.

### Containment

1. Stop sagvd and every acp-compute.
2. Page the security on-call.
3. Do not delete the file: the investigation needs its bytes.

### Investigation

- List the jobs that ran under the key: sagvd logs `sagvd dispatching job`
  (`job_id`, `manifest_id`, `session_id`) for each. The decisions are on the
  audit log for good.
- Find out whether the traffic could have been captured. Off loopback it is
  mutual TLS 1.3, so a capture also means a lost TLS key or a compromised host:
  treat that as the main incident
  ([scenario 8](#scenario-8-worker-compromise-acp-compute-identity-mismatch)).

### Recovery

1. Make a new 32-byte key:

   ```bash
   head -c 32 /dev/urandom > /etc/acp/secrets/shared/sealing.key.NEW
   chmod 0600 /etc/acp/secrets/shared/sealing.key.NEW
   ```

2. In sagvd and in every acp-compute, point `keys.session_sealing.material_path`
   at it and change `keys.session_sealing.kid`. The kid and the bytes must match
   on both sides. On a hardware TEE seal the file on each host before the start:
   `sagvd seal-keys -config <config>`, `acp-compute seal-keys -config <config>`.
3. Start sagvd and the workers. sagvd logs `sagvd session sealing identity` with
   the new kid.
4. Treat every adapter shipped under the old key as suspect, and tell customers
   as your agreements require. The genomes themselves stay sealed under their
   own keys in `genome.bundle_dir`, which this key never opened.

---

## Scenario 3: TEE attestation root rotated by vendor

The vendors' roots are pinned in the binaries
([ADR 0024](../../adr/0024-vendor-trust-anchors-pinned-in-the-binary.md)): a
chain that ends in another root is refused, and a rotated root comes with a
release. For AMD a configuration names the chain under the root,
`amd_cert_chain_path`, in each AMD entry of sagvd's verifier registry and in
`tee.peer` of each daemon whose peer is on SEV-SNP. Each chip's VCEK comes from
AMD KDS, or the mirror in `amd_kds_url`, into `vcek_cache_dir`; an EC2 peer's
VLEK comes with its report. For NVIDIA and Google a configuration can name other
roots (`gpu_policy.nvidia_device_root_path`, `gpu_policy.nvidia_rim_root_path`,
`gce_ek_ak_roots_path`); for Intel and AWS it cannot.

### Detection

- `sagvd crosscloud-restore` refuses every SEV-SNP destination with `integrity`,
  naming `gcp-sev: AMD chain (<product line>):` or `gcp-sev: fetch VCEK:`, and
  the audit log records `KEY_RELEASE_DENIED`.
- AMD announces a change in a security advisory.

### Containment

None is needed. Nothing is released while the pinned chain is out of date; keep
it so until the new chain is checked.

### Recovery

1. Fetch AMD's current chain:
   `acpctl tee fetch-amd-chain --product <milan|genoa|turin> --out <file>`
   (`--signer vlek` for an EC2 peer, `--force` over an existing file). It is
   held to the pinned roots before it is written. If it is refused for its root,
   AMD has rotated the root: upgrade to the release that pins the new one
   ([08](../08_upgrading.md)).
2. Put it at `amd_cert_chain_path` in `verifiers.json` and in the `tee.peer` of
   each daemon with an AMD peer.
3. Leave `vcek_cache_dir` as it is: a cached VCEK that does not hold under the
   chain is asked for anew.
4. Restart `sagvd`, the workers and a running `sagvd failover`: they read the
   chain at start. `sagvd crosscloud-restore` reads `verifiers.json` on every
   run.
5. If a destination still fails, turn to the vendor.

After an AMD bulletin newer than the day `sagvd identity` prints as
`bulletins_read_on`, set `sev_snp.tcb_floor_by_variant` to the firmware the
bulletin asks for on each variant your destinations run on
(`{"Genoa": {"microcode": 92}}`). Reports from older firmware are then refused
before a release knows the bulletin.

---

## Scenario 4: Vault Authority (sagvd) unreachable

### Detection

- Workers log `return-path cycle failed` again and again, with a growing
  `backoff_ms`.
- The health listener (`health.listen_address`, `127.0.0.1:9091` by default)
  does not answer `/healthz`, or answers 503 `unhealthy`, which it does only
  during shutdown.
- `up{job="sagvd"} == 0`, where Prometheus scrapes `/metrics` under the job name
  `deploy/grafana` assumes.

### Triage

| `/healthz` | `/readyz` | What it is |
| --- | --- | --- |
| no answer, the process lives | | It hangs. Take the stacks (below), then restart |
| no answer, no process | | Read stderr. The last line is `sagvd: terminated with error`, and its `err` names the cause: a configuration field, a key file, a port in use or not permitted |
| answers | not `ready` | The Return Path listener is not bound yet, or sagvd is shutting down |
| answers | `ready` | sagvd is up. Look between it and the worker: the network path, the mTLS material, the TEE pins (`sagvd TLS handshake failed`, `sagvd return-path handshake failed`) |

### Recovery

1. The process lives and does not answer: `kill -QUIT <pid>` makes it print
   every goroutine's stack to stderr and exit. Keep that output, then restart.
2. The start fails: put right what `err` names. It is a configuration
   (`sagvd: config validation: …`), a key file of the wrong length
   (`… must be exactly 32 bytes (got N)`), or a port (`sagvd: listen …`,
   `sagvd: HTTP API listen …`, `sagvd: health server: …`).
3. After the restart: with `queue.path` the daemon admits again the jobs that
   were queued or in flight (`REQUEST_RECEIVED` on the record with a `resumed`
   detail; `sagvd_jobs_resumed_total`, `sagvd_jobs_resume_failed_total`), and a
   job it cannot admit fails with its reason. Without `queue.path` the jobs are
   gone: submit them again. Workers reconnect by themselves.

### When the host itself is gone

A host that is deleted, dead, or not to be trusted again is replaced: a fresh
one becomes the same authority. In this order:

1. Take the key material `acp-keygen` made (the seeds, the TLS identities, the
   API token, the worker registry) from the safe it was put in before the old
   host sealed its own copies, with each side's pin of the other. Leave
   `key_escrow_path` out of `sagvd.json` until step 3 has made the new file: a
   command opens the escrow key that the setting names. Seal the rest there:
   `sagvd seal-keys`, `acp-compute seal-keys`.
2. Bring the last replica of the audit log (the live file and the closed
   segments), the genome bundles and the job store. Verify the log before the
   daemon touches it:
   `acpctl audit verify --audit <replica> --audit-pubkey audit.pem --audit-kid <keys.audit_signing.kid>`.
3. Bring the escrow key back through the recovery ceremony:
   `acpctl escrow recover --in <envelope> --key <recovery key> | sagvd escrow-provision -config sagvd.json -out <sealed> -pub <pem> -stdin`.
   The recovery key's file must be `0600`. Then name the new file in
   `key_escrow_path`.
4. Run `sagvd identity` and `acp-compute identity`. The launch measurement is
   the new host's: change the worker's pin of the authority to it, and the
   authority's pin of the worker if that moved too. On `gcp-sev-snp-vtpm` and
   Azure do the same with `vtpm.pcr_digest_hex` and `pcr_digests`.
5. Start `sagvd`, then the worker. sagvd continues the chain from its last event
   (`sagvd audit log open … events=N tip=…`) and admits again what the job store
   holds as queued or in flight (`sagvd job resumed after a restart`).

What is lost is what the old host appended after its last replica. Replicate the
log and the job store as each job is accepted and as it ends, and no job is
lost. The [drill](../../../scripts/hardware-test/authority-loss/README.md) does
this on hardware ([C28](../../../VERIFIABLE-CLAIMS.md#c28)): the first verdict
came in under a minute where the runtime and the binaries were in place, and
within nine minutes of the loss on a host made on demand.

A button's deployment has no copies of its keys, nor has one that
`acpctl provision` made without `--skip-seal`: they were sealed in place and are
gone with the host. (On EC2 the sealed files, from a snapshot of the disk, open
on another instance of the same launch measurement and guest policy.) What comes
back then is a new authority with new keys and a new audit chain, over the same
bundles where their key files are kept; every destination pins it anew
([scenario 1](#scenario-1-authority-signing-key-compromised)).

---

## Scenario 5: TEE hardware unavailable at a SEV-SNP destination

Every daemon with a hardware provider needs that hardware at start. The steps
are for an `acp-bootstrap` destination with `tee.provider: "gcp-sev-snp"`; they
are the same for `sagvd` and `acp-compute`, and for the other families, each
with what it needs:

| Family | What it needs on the guest |
| --- | --- |
| `gcp-sev-snp`, `aws-sev-snp`, `gcp-tdx` | the kernel's configfs-tsm (`tee.tsm_report_dir`, `/sys/kernel/config/tsm/report` by default; Linux 6.7 or later) |
| `gcp-sev-snp-vtpm` | configfs-tsm, the vTPM and tpm2-tools |
| `azure-sev-snp` | the vTPM and tpm2-tools |
| `azure-cgpu` | the vTPM, tpm2-tools and the GPU |

### Detection

- `acp-bootstrap` or `acp-bootstrap identity` ends at startup with
  `gcp-sev: no configfs-tsm report directory at … (this binary must run inside a Confidential VM on Linux 6.7 or later)`
  or `gcp-sev: initial report: …`.
- `crosscloud-restore` to that destination fails with `operational`
  (unreachable).
- The cloud's console reports the VM unhealthy.

### Investigation

| Check | If it fails |
|-------|-------------|
| `ls /sys/kernel/config/tsm/report` on the guest | Not a SEV-SNP guest, a kernel older than 6.7, or configfs not mounted |
| `dmesg \| grep -i sev` shows SEV-SNP active | The VM was not launched as a SEV-SNP Confidential VM |
| `acp-bootstrap identity -config …` prints the expected `measurement_hex` | The image or the firmware changed (below) |

### Recovery

1. The hardware is healthy and the guest is not: rebuild the guest from the
   known-good image ([real-tee-sev-snp.md](real-tee-sev-snp.md) §A, §D).
2. The host is unhealthy: move to another SEV-SNP VM. Its launch measurement can
   differ, since the guest firmware differs between zones. Run
   `acp-bootstrap identity`; put the new measurement in `verifiers.json` and in
   an allow-list with a new `version`, and set `crosscloud.policy_version` to
   the same value; copy the sealed bundles into its `genome.bundle_dir`; release
   the keys again with `crosscloud-restore`
   ([06](../06_cross_cloud_restore.md)).
3. No other SEV-SNP host is to be had: declare the service unavailable.

---

## Scenario 6: Audit log corruption or tampering detected

Each log is a hash chain in a bbolt file. A break shows whenever the chain is
verified.

### Detection

- `sagvd crosscloud-restore` or `crosscloud-confirm` stops with
  `the stored audit log does not verify; refusing to extend it`.
- `sagvd` does not start: `sagvd: terminated with error`, whose `err` names
  `audit.log_path` and the same words. A start verifies the live file. A daemon
  that runs does not verify its log again, and only `acpctl audit verify`
  verifies the closed segments.
- `acpctl audit verify` prints `audit chain BROKEN: …` and exits 4. It names
  `event #N: prev_hash does not link to event #N-1`, or `event #N: …` for a bad
  signature; a segment that does not continue the one before it; an archive that
  `is not the file the chain recorded`; or a history it cannot reach
  (`the segments before it are not in …`).
- The count of events or the tip is not that of the latest kept report. A log
  whose end was cut off still verifies: only this comparison shows it
  ([04](../04_observability.md)).
- The size of the log's file changes with no explanation, or `auditd` reports a
  modification nobody made.

### Containment

1. Stop sagvd and release nothing. A log that does not verify is refused when it
   is opened, but a daemon that runs goes on with its gate jobs until it is
   stopped.
2. Copy the file and the closed segments in its archive directory off the host
   before anything else touches them
   (`scp -r <audit log> <archive dir> forensics-host:/...`). Run acpctl on the
   copy: it opens every file read-only, and `--archive-dir` names the copied
   segments.
3. Do not repair it. No command does, so that the corruption stays visible.

### Investigation

- `acpctl audit verify` on the copy names the first broken event.
- `acpctl audit query --audit <copy> --limit 0 --json` lists every event. It
  checks no hash or signature, so it works on a broken chain. Compare the events
  around the break with the system journal and the kept reports.
- Find out whether it came from outside (a compromised host) or from within (a
  bug).

### Recovery

- From outside: the host is compromised. Go through scenarios 1 and 2 together,
  and rotate every key, `keys.audit_signing` too.
- A bug: keep the file read-only as evidence, and point `audit.log_path` or
  `crosscloud.audit_log_path`, whichever it was, at a new file of another name,
  which starts a new chain. Under the old name the daemon would go on from the
  newest segment in `audit.archive_dir`.
- A new log has no memory of the stop lists that were in force: the check
  against an older list reads the log's history. Before you release again, sign
  and install a list whose serial is above every serial you have used, for
  `operator_stop` or `crosscloud.operator_stop`, whichever log it was.

---

## Scenario 7: Sealed genome bundle or key file deleted or corrupted

A sealed genome is a bundle (`*.genome`) and the key that opens it.
`acpctl genome seal` writes the key to a separate 0600 file (`--key-out`),
encapsulates it to the release authority's escrow key (`--escrow-to`, the
envelope `*.genome.escrow`), or splits it among custodians (`--custodian-key`,
`*.genome.shares`). A bundle is opaque without its key and can be copied
anywhere. A key file cannot be made again.

### Detection

- `acpctl genome verify --bundle X.genome --key-file X.key` fails.
  (`acpctl genome inspect --bundle X.genome` reads the header without the key.)
- The file is missing, or has an unexpected size.
- A destination never restores the bundle, or `crosscloud-confirm -bundle`
  reports that the restored genome is not the operator's bundle.

### Recovery

1. Restore the bundle from any replica, and the key file from its separate,
   access-controlled backup.
2. Check them: `acpctl genome verify --bundle X.genome --key-file X.key`
   (`--restored DIR` holds a restored tree to the seal).
3. If the key file is lost, look for the envelope or the shares beside the
   bundle. A gate job that names no `key_file` opens `<bundle>.escrow` with the
   authority's escrow key; `sagvd crosscloud-restore -key-escrow <envelope>`
   releases the key from it; shares are the custodians' to open
   ([07](../07_failover.md)). With none of them the bundle cannot be opened:
   seal the source again, which gives a new key and key ID.

Keep key files apart from the bundles, off the host, under access control of
their own. Replicate bundles freely.

---

## Scenario 8: Worker compromise (acp-compute identity mismatch)

sagvd pins one worker TEE identity in `tee.peer`: the family and the measurement
(`measurement_path`), with what the family needs besides (the AMD chain, the
boot in `pcr_digests`, the provider in `csp_ids`). For the simulated TEE the
measurement is the SHA-256 of the worker's `tee.workload_descriptor`, and
`public_key_path` names the key of its Evidence. sagvd accepts signatures on a
worker's answers only from the kids in `workers.registry_path`.

### Detection

- `vg_tee_attestation_total{provider="<the worker's family>",result="error",role="verify"}`
  and `sagvd_handshake_failures_total{phase="handshake"}` rise, and sagvd logs
  `sagvd return-path handshake failed`.
- sagvd logs `sagvd worker signature verification failed` with a `worker_kid`:
  an answer signed by a key or kid it does not accept.
- `sagvd release authorized` or `sagvd release refused` shows a
  `worker_signing_kid` you did not expect.

### Containment

1. Remove the worker's entry from `workers.registry_path` and restart sagvd. The
   registry is `{"workers": [{"kid", "signing_pubkey_hex", "suite", "note"}]}`;
   it has no deny list, and unknown fields are refused. With no entry left sagvd
   does not start.
2. If the worker's TEE seed is suspect, keep sagvd stopped, or its Return Path
   unreachable, until the worker is rebuilt.
3. Page the security on-call.

### Investigation

- Rebuild the worker's host from a known-good image, and compare its
  configuration (`tee.workload_descriptor`, key files) with what sagvd pins.
- Look on the old host for changes nobody authorized.

### Recovery

1. Give the rebuilt worker a new signing key (`keys.worker_signing`;
   `acp-keygen` writes one), and for the simulated TEE a new `tee.seed_path` as
   well. On a hardware TEE the chip attests, and there is no seed to change.
2. Pin it at sagvd. `acp-compute identity -config <config>` prints
   `tee_measurement_hex`, whose raw bytes go to `tee.peer.measurement_path`;
   `vtpm.pcr_digest_hex`, for `pcr_digests` where the family pins the boot;
   `aws_sev_snp.csp_id`, for `csp_ids` on EC2. On two hosts
   `acpctl provision pin-worker --force` writes these pins. For the simulated
   TEE the last 32 bytes of the decoded `tee_public_key_pem` go to
   `tee.peer.public_key_path`. The new kid and public
   key, from the worker's line `worker signing identity`, go into
   `workers.registry_path`.
3. Restart sagvd. `sagvd accepted worker signing identity` names the new kid,
   and `sagvd session opened` follows.

---

## Scenario 9: Operator API credentials leaked

`POST /v1/jobs` and `GET /v1/jobs/{id}` are plain HTTP: the `http_api` section
has no TLS settings. A bearer token of at least 32 characters
(`http_api.bearer_token` or `bearer_token_file`) is required where
`http_api.listen_address` is not loopback. Whoever is on the network path can
read it, so keep the API on loopback or behind a TLS terminator of your own.

### Detection

- `sagvd_jobs_submitted_total` or
  `sagvd_http_requests_total{route="/v1/jobs",status="202"}` jumps with no
  workload to match.
- An `auditd` alert on the token file, or the token found in public.

### Containment

1. Collect the job history first. With `queue.path` it is on disk for
   `queue.retain_finished_seconds`; without it a restart clears it. No endpoint
   lists jobs (`GET /v1/jobs` answers 405): take the `job_id` values from the
   lines `sagvd dispatching job` and fetch each with `GET /v1/jobs/{id}`.
2. Write a new token to `bearer_token_file`, on a hardware TEE seal it
   (`sagvd seal-keys`), and restart sagvd. The old one stops working at that
   restart.
3. Close the file that holds the old credentials (`chmod 0000`) until the
   rotation is complete, so that nobody uses it by accident.

### Recovery

1. Give the new token to the operator out of band.
2. Compare the jobs of the time the old one was in use with the expected
   workload. sagvd does not log clients' addresses: use your proxy's or
   network's logs. An unexpected job is an exposure of data: notify as your
   agreements require.

---

## Scenario 10: CI/CD pipeline compromise

### Detection

- A release appears without a signed tag to match.
- `cosign verify-blob` against a released binary fails, with the pair or with
  the bundle (`--trusted-root` on a host without a route).
- The SLSA provenance names a workflow run that is not in the GitHub Actions
  log.

### Containment

1. Disable the `release.yml` workflow.
2. Advise customers who took a binary that does not verify to go back to the
   latest version that does.

### Investigation

- Rebuild the list of releases from Sigstore's Rekor: each real one has an entry
  whose `subject` is a published binary. An entry for a workflow run that is not
  in the Actions history is a forgery: take it to GitHub's support.
- Find out whether the attacker only read the pipeline or changed a workflow.

### Recovery

1. Rotate every secret the workflows can read: repository and organization
   Actions secrets, deploy keys. cosign signs keylessly, so there is no signing
   key to rotate.
2. Build the latest legitimate release again in a fresh workflow run, under a
   new patch version (`vX.Y.Z+1`).
3. Tell the SLSA and Sigstore projects of any abuse of their infrastructure.

---

## Quarterly DR exercise

In staging:

| Scenario | Procedure | Passes when |
|----------|-----------|-----------------|
| 1 | Generate a new seed, change the configuration, run `sagvd identity`, pin it at a destination, restart both | The startup log shows the new kid, and `crosscloud-restore` to that destination succeeds |
| 7 | Delete a copy of a bundle, restore it from its replica, run `acpctl genome verify --bundle … --key-file …` | Exit 0 |
| 4 | Stop the daemon, watch the workers' `return-path cycle failed` lines and your alerts, restart | `/readyz` answers `ready`, and `sagvd session opened` appears within 60 s of the restart |

Keep the results with your incident records, and repeat a failed exercise within
30 days.
