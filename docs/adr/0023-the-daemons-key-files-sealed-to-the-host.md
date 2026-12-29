# ADR 0023 — The daemons' key files sealed to the host

**Status:** Accepted, 2026-09-16. Extends ADR 0016
([the escrow key is sealed to the release host](0016-escrow-key-sealed-to-the-release-host.md))
to every key file a daemon reads. Amended by ADR 0037
([the boot chain on SEV-SNP without a paravisor](0037-the-boot-chain-on-sev-snp-without-a-paravisor.md)):
the boot is part of the seal.

## Context

A daemon signs and seals with keys it reads from files: signing seeds, the
session key, TLS keys, tokens. In clear on the disk, any of them goes wherever a
snapshot, a copied disk or a backup goes. The host can seal: by the key its chip
derives, or by its vTPM.

## Decision

Every key file may be a sealed secret, `vault-genome/sealed-secret/v1`
([`sealed_secret.go`](../../internal/shared/tee/sealed_secret.go)). It holds the
bytes sealed to the host, with the TEE, the measurement, the sealer and the name
of the key, which is its field in the configuration. All four are bound into the
seal: a file sealed as the audit seed does not open as the authority's.

The sealer is the host's. The table in ADR 0016 says which, and `tee.sealer`
chooses where there is a choice. A daemon reads a key file by one path,
`readSecret`: bare bytes, or a sealed file that the host's sealer opens.

| Command | What it seals, in place |
| --- | --- |
| `sagvd seal-keys` | `keys.authority_signing.seed_path`, `keys.session_sealing.material_path`, `keys.audit_signing.seed_path`, `vault.tls.server_key`, `crosscloud.transport_tls.client_key`, `crosscloud.custody.tls.server_key`, `crosscloud.transport_bearer_token_file`, `tee.peer.verifier.client_key_path`, `http_api.bearer_token_file` |
| `acp-compute seal-keys` | `keys.worker_signing.seed_path`, `keys.session_sealing.material_path`, `vault.tls.client_key`, `tee.peer.verifier.client_key_path` |
| `acp-bootstrap seal-keys` | `http.tls.server_key`, `http.bearer_token_file`; on a server of a fleet also `genome.ring.sentinel_key`, `genome.ring.transport.tls.client_key`, `genome.ring.transport.bearer_token_file` |
| `acpctl sentinel seal-key` | the sentinel's seed on the primary, under the name `sentinel.seed` |

The three daemons' commands take `-config` and seal the files that the
configuration names; the sentinel's takes `--key` and `--tee`. Each command
opens every sealed file once, to prove that the host can, and only then replaces
the bare one, atomically and with mode 0600. A file that is sealed already is
left as it is. The operator runs the command once, after provisioning and before
the first start; `acpctl provision` has it done.

A daemon's command looks at all its files before it seals the first. It seals none
where one is missing, is not what its setting wants, is sealed for another setting or
another host, or is named by two settings: sealed for the one, it would not open for
the other. Where a path is a link, the file it leads to is sealed.

`acpctl sentinel identity` and `acpctl sentinel watch` take the bare seed or the
sealed file. A sealed one is refused without `--tee`, and on another machine.
The key that `sagvd` makes for a person's console is written sealed when it is
made.

A Nitro enclave has no disk of its own. Its files are sealed outside it, to its
image, by `acp-bootstrap seal-keys` with `-pcr0` (ADR 0036,
[the Nitro enclave as a key-release destination](0036-the-nitro-enclave-as-a-key-release-destination.md)).

## Consequences

- Once `seal-keys` has run, no secret that a daemon's configuration names by a
  file lies in clear on the disk of a hardware host. Three things stay as they are: a
  token written into the configuration itself, a `-key-file` given to
  `crosscloud-restore`, which is the operator's input for one command, and the
  simulated TEE's own `tee.seed_path`.
- The keys are in memory while a daemon runs. `sagvd` and `acp-compute` zero
  their key store on exit.
- The files do not open on another chip, at another measurement or, where the
  vTPM seals, after another boot. The operator provisions the host again:
  nothing does so by itself. On EC2 the seal is weaker: the key is the same for
  every guest of one measurement and guest policy
  ([known limits](../../KNOWN_ISSUES.md#chips-and-clouds)).
- A file that two daemons read under different names has to be two files. The
  session key has one name in both: on one host both open the same file, and on
  two hosts each seals its own copy.
- Measured: a failover from sealed key files
  ([C24](../../VERIFIABLE-CLAIMS.md#c24)), and a stolen sentinel file that does
  not open on another chip ([C25](../../VERIFIABLE-CLAIMS.md#c25)).
