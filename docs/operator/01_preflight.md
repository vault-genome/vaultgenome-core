# Preflight

What to check before you rely on a deployment: when it is new, after an upgrade,
and once a month. The Vault operator runs it, with the administrator within
reach. A failed item is a stop: release no key and submit no work until it
passes.

## 1. Build health

Verify the files of the release first ([09](09_first_deployment.md), §1). Then,
in the source tree at the tag you run:

| Check | Command | Passes when |
| - | - | - |
| The local gate | `make vault-gate` | exit 0; the last line is `vault-gate: PASS` |
| Integration tests, which run the built programs as processes | `make test-integration` | exit 0 |
| Reproducible build | `make verify-reproducible` | ends with `reproducible-build check: PASS` |
| All programs built | `make build`, then `ls bin/` | `sagvd`, `acp-compute`, `acpctl`, `acp-bootstrap`, `acp-keygen`, `vgconsole` and `acp-demo` are there |
| List of components | `make sbom` | writes `dist/sbom.spdx.json` |

`make vault-gate` is 17 of the 22 checks that CI runs
([the list](../doctrine/ci-security-policy.md)). Three of the other five are the
targets above; osv-scanner runs in CI only, and the console's applications are
made on machines of their systems. It needs golangci-lint, govulncheck, gitleaks,
`jq`, `python3` and GNU gzip, and `make sbom` needs syft.

## 2. Doctrine health

These four are part of `make vault-gate`. Alone, each shows its detail.

| Check | Command | Passes when |
| - | - | - |
| The 11 invariants | `make test-doctrine` | every `TestInvariant_NN` passes |
| Terms | `make terminology` | no deprecated name of [terminology.md](../doctrine/terminology.md), §4, is in the tree |
| Direct dependencies | `make dep-allowlist` | each is in `scripts/dep_allowlist.txt` |
| Depth of dependencies | `make dep-depth` | no chain is deeper than 3 |

## 3. Key material

| Key | Setting | What it does |
| - | - | - |
| Authority signing | `keys.authority_signing` of `sagvd` | signs the artifacts of a gate job (attestation, session, disclosures, manifest, the gate's verdict where it passes, release decision), cross-cloud handshake requests, and key-release tokens. A destination checks them against its `source_authority` |
| Session sealing | `keys.session_sealing`, the same key ID and bytes in `sagvd` and every `acp-compute` | a 32-byte AES-256 key. It seals what a gate job discloses, the genome's description, adapter and prompts, to the job's session |
| Audit signing | `keys.audit_signing` of `sagvd` | signs both audit logs, and stays the same for their life. Required with `audit.log_path` and with `crosscloud.enabled` |
| Worker signing | `keys.worker_signing` of `acp-compute` | signs every candidate output. `sagvd` checks it against `workers.registry_path`, which has each worker's raw key and `suite` |
| Simulated TEE | `tee.seed_path` of both daemons, 32 bytes | signs the evidence under `tee.provider: "simulated"`. On a hardware TEE the chip signs |

A signing key has a `kid`, a `seed_path` and a `suite`, `ed25519` when absent.
Its file is the 32-byte seed of an `ed25519` or `ml-dsa-87` key, or the PKCS#8
PEM of an `ecdsa-p384-sha384` key
([ADR 0031](../adr/0031-the-signature-suite.md)). The session key has a `kid`
and a `material_path`.

### Sealing the key files

On a hardware TEE, seal the secret files before the first start (a Nitro enclave:
[06](06_cross_cloud_restore.md#a-nitro-enclave-as-the-destination)):

```bash
sagvd seal-keys -config /etc/acp/sagvd.json
acp-compute seal-keys -config /etc/acp/acp-compute.json
acp-bootstrap seal-keys -config /etc/acp/acp-bootstrap.json
```

Each command rewrites in place every secret file that its configuration names,
bound to the host and to its name: the keys above, the keys of the TLS servers
and clients, and the tokens. The daemon opens them at start by the same paths.
`acpctl sentinel seal-key` does it for a sentinel's seed.

| `tee.sealer` | Sealed to |
| - | - |
| `auto`, the default | the chip's derived key on AMD SEV-SNP; the vTPM on Intel TDX and Azure; both under `gcp-sev-snp-vtpm` |
| `tee` | the chip's derived key. Refused on Intel TDX and Azure, whose guests have none |
| `tpm2` | the host's TPM, by `tpm2-tools`. Refused on EC2 |
| `both` | the chip's derived key inside the TPM's sealed object: this chip and this boot. For AMD SEV-SNP on Google Cloud only |

- A sealed file opens on this host only, and where a vTPM seals, only while the
  machine boots the firmware and the kernel it was sealed under. The firmware is
  the cloud's, and may be another after the machine was stopped. After a new
  image, provision again.
- On EC2 the derived key is the fleet's: the file opens on every SEV-SNP guest
  of the same launch measurement and guest policy, whoever runs it
  ([limits](../../KNOWN_ISSUES.md#chips-and-clouds)). Guard it, its backups and
  the snapshots of its disk as the key itself.
- A sealed file opens for the setting it was sealed for alone. Give each setting a
  file of its own, and a destination on the authority's host its own copies, before
  you seal.
- Where a vTPM seals, seal the files and start the daemons after
  `systemd-pcrphase.service`: it opens a file only in the phase of a boot that the
  file was sealed in.
- Where a vTPM seals, hold the kernel and the boot loader before you seal. The
  system upgrades itself, and after the next reboot onto a newer kernel no file
  would open. The rest of it goes on being upgraded:

  ```bash
  dpkg-query -W -f='${db:Status-Status} ${Package}\n' 'linux-*' 'grub*' 'shim*' 'nullboot*' 'secureboot-db*' 2>/dev/null |
    sed -n 's/^installed //p' | xargs sudo apt-mark hold
  ```

  On the day you choose for a new boot, `apt-mark showhold | xargs sudo apt-mark
  unhold` lets them go. The buttons for Azure and Google do this by themselves.
- Keep a copy from before sealing, off the host ([09](09_first_deployment.md),
  §3, step 2).
- On Azure, widen the TPM's guard against guessing before you seal. A TPM takes a
  power cut or a hard reset for a wrong guess at a password. At the third in a row
  Azure's and Google's lock every key they guard until they have forgotten one. On
  Azure the key of the encrypted system disk is one of those keys, and the machine
  does not start for about 23 minutes. The TPM keeps what you set; these are the
  values of Windows, 32 in a row and one forgotten in ten minutes:

  ```bash
  sudo tpm2_dictionarylockout --setup-parameters --max-tries=32 --recovery-time=600 --lockout-recovery-time=1000
  ```

  The button for Azure does this by itself.
- A file that 0.16.0 or an earlier release sealed to a TPM is under that guard on
  every cloud, and on Compute Engine it does not open for about 17 minutes after
  the third. The same command keeps it from the lock; so does sealing it again
  from its copy.

### Checks

1. Every key file has the form of its suite, or the daemon does not start
   (`… must be exactly 32 bytes`). The daemons do not check the mode of their
   own key files: keep them `0600`. A genome's key file is refused if other
   users can read it.
2. What `sagvd identity -config PATH` prints is what is pinned elsewhere:
   `authority_public_key_pem` with `authority_kid` at every destination,
   `tee_measurement_hex` (and `tee_public_key_pem` of a simulated TEE) at every
   worker, `audit_public_key_pem` with `audit_kid` at your auditors.
3. At start `sagvd` logs `sagvd authority signing identity`,
   `sagvd session sealing identity`, and one
   `sagvd accepted worker signing identity` for each entry of
   `workers.registry_path`. The `kid` and `pubkey_hex` of
   `worker signing identity` in the log of each `acp-compute` are among them.

Where a key fails, do not start the daemon, and call the administrator. A
running Vault with a suspect key is worse than one that did not start.

## 4. TEE identities

`tee.provider` names the TEE that a daemon attests with
([the families](00_overview.md)), and the measurement is read from the hardware.
Compare what one side prints with what the other pins:

| Printed by | Pinned in |
| - | - |
| `sagvd identity`: `tee_provider`, `tee_measurement_hex` | `tee.peer` of every worker |
| `acp-compute identity`: the same | `tee.peer` of `sagvd` |
| `acp-bootstrap identity`: `tee_provider`, `measurement_hex` | the verifier registry and the allow-list of `sagvd` (§5) |

What else each family pins is in [09](09_first_deployment.md), §3, step 3. A
mismatch fails the handshake: `sagvd` logs `sagvd return-path handshake failed`
and counts `sagvd_handshake_failures_total{phase="handshake"}`.

The simulated TEE is for development. Its evidence is signed by the key of
`tee.seed_path`, and its measurement is the SHA-256 of
`tee.workload_descriptor`. A daemon refuses it without
`tee.insecure_simulation`, and `sagvd` refuses such a destination without
`crosscloud.insecure_simulated_destinations`.

Every gate job also has a signed attestation of its own, which must be valid and
in its time when the answer is validated (`op.attestation_valid`,
`op.attestation_ttl`).

## 5. Cross-cloud release policy

`sagvd crosscloud-restore` reads three files anew on every run
([06](06_cross_cloud_restore.md)):

| File | Setting | Refused when |
| - | - | - |
| The allow-list | `crosscloud.policy_allow_list_path` | its `version` is not `crosscloud.policy_version`, or an entry is no whole measurement of 32, 48 or 64 bytes |
| The verifier registry | `crosscloud.verifier_registry_path` | it has no entry, two of one family, one that is none of `gcp-sev-snp`, `gcp-sev-snp-vtpm`, `aws-sev-snp`, `gcp-tdx`, `azure-sev-snp`, `azure-cgpu` and `aws-nitro`, or one that lacks what its family needs (`amd_cert_chain_path`, `pcr_digests`) or sets what its family does not read |
| The operator's stop list | `crosscloud.operator_stop.list_path` | it is missing, edited, wrongly signed, or older than the newest on the audit log. Then nothing is released |

Check a stop list before you put it there:

```bash
acpctl stop verify --in stop.json --pubkey operator.pem --kid operator-1
```

The daemon goes by `operator_stop`: where that names another file, put the list
there too. It asks the list when a gate job is admitted, before the disclosures and
before the release, so a stop holds as soon as it is in the file
([ADR 0010](../adr/0010-operator-stop-and-recorded-refusals.md)).

Review the allow-list and the stop list every 30 days, also when they did not
change.

## 6. Audit log continuity

`sagvd` has two logs under `keys.audit_signing`: that of the Return Path
(`audit.log_path`, required for gate jobs) and that of key releases to other
clouds (`crosscloud.audit_log_path`). Check each, with the daemon stopped or on
a copy:

```bash
acpctl audit verify --audit /etc/acp/audit/returnpath-audit.db \
  --audit-pubkey audit.pem --audit-kid <kid> --json
```

It passes when it reports `"ok": true`, and its `event_count` and `tip` agree
with what you keep off the host ([04](04_observability.md), §2.1 and §2.2, which
also has the closed segments). A break is the sign of a log that is being
replaced. Treat it as critical ([03](03_incident_response.md), §4).

The jobs are in a file of their own, `queue.path`. At start `sagvd` says how
many records it holds, or warns that its queue is in memory
([ADR 0026](../adr/0026-the-job-queue-on-disk.md)).

## 7. Running daemons

| Check | Command | Passes when |
| - | - | - |
| `sagvd` lives | `curl -fsS http://<health.listen_address>/healthz` | `ok` |
| `sagvd` is ready | `curl -fsS http://<health.listen_address>/readyz` | `ready`, once it listens on the Return Path |
| A worker is connected | the log and `/metrics` | `sagvd session opened`; `sagvd_sessions_opened_total` rises |
| The host's clock | `timedatectl show -p NTP -p NTPSynchronized -p TimeUSec`, and `chronyc tracking` | `NTP=yes` and `NTPSynchronized=yes`; chrony's `Reference ID` is the source your records name (`metadata.google.internal` on Google Cloud) |

The chain of the audit log is ordered by its index, not by time. But an auditor
reads its times beside other systems' logs, and the rules for banks ask for
clocks that follow a documented source (the RTS on ICT risk management, Article
12(2)(f); PCI DSS 10.6). Keeping the host's clock is yours.

| Listener | Setting | Default | From `acpctl provision` |
| - | - | - | - |
| Health and metrics of `sagvd` | `health.listen_address` | `127.0.0.1:9091` | `127.0.0.1:9081` |
| The same of `acp-compute` | `health.listen_address` | `127.0.0.1:9091` | `127.0.0.1:9082` |
| REST API of `sagvd` | `http_api.listen_address` | `127.0.0.1:9080` | `127.0.0.1:9080` |

On one host the two health listeners need two addresses. `sagvd` does not start
with `vault.listen_address` open to the network and `vault.tls.enabled` false,
or with `http_api.listen_address` open and no bearer token of at least 32
characters.

## 8. The result

| Result | When | What follows |
| - | - | - |
| Green | every item passes | rely on the deployment |
| Yellow | an item has not failed but is about to, as a review that is due within a day | go on only if the administrator records it in writing |
| Red | an item fails | release no key, submit no work; call the administrator, repair, and run the whole list again |

Record each run outside the system: the day, the release, and the tip that you
compared. The audit log has no event for it.
