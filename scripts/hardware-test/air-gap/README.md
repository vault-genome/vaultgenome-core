# air-gap: the Return Path on a host with no route to the world

To verify a machine a daemon needs a few documents signed by the maker of its chip:
on AMD SEV-SNP the chip's certificate (VCEK) from AMD KDS, on Intel TDX the TCB info
and the QE identity from Intel PCS. The daemons keep them in caches, and check a
cached document on every use like a fresh one. The kit fills the caches of one real
host, denies the host all egress, and runs the Return Path from the caches alone.
With the caches wiped the handshake is refused, the vendor named in the reason, and
no job goes out; with the caches restored from a copy the next job is EXACT
([C29](../../../VERIFIABLE-CLAIMS.md#c29)).

The operator's procedure is
[Air-gapped operation](../../../docs/operator/runbooks/air_gap.md).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on, the right to create a
  firewall rule on its `default` network, and room for one Confidential VM:
  `n2d-standard-4` (AMD Milan, SEV-SNP) or, for TDX, `c3-standard-4`. A run takes
  about 6 minutes.
- `gcloud`, signed in; Go, `git` and `python3`. With `VG_RELEASE_TAG` also `gh`,
  signed in.

## Run it

```bash
bash scripts/hardware-test/air-gap/run.sh <gcp-project> [zone]                 # one AMD SEV-SNP machine
VG_TEE=tdx bash scripts/hardware-test/air-gap/run.sh <gcp-project>             # one Intel TDX machine
VG_RELEASE_TAG=<tag> bash scripts/hardware-test/air-gap/run.sh <gcp-project>   # a release verified on it too, with no route
```

The zone is `us-central1-c` unless given, for TDX `us-central1-a`.

## What it does

1. `run.sh` creates a firewall rule that denies all egress to instances with a network
   tag of the run's own, and boots the machine without the tag.
2. Connected, the guest ([`cvm-airgap.sh`](cvm-airgap.sh)) installs the worker's
   runtime from the hash-pinned locks, takes AMD's chain (`acpctl tee
   fetch-amd-chain`, SEV-SNP only) and makes the keys. `acpctl tee prefetch --config`
   fills each daemon's cache from that daemon's configuration, and `acpctl tee
   cache-status --config` says what is there and until when. A copy of the caches is
   put aside, as an operator's backup.
3. `run.sh` adds the tag. The guest waits until the vendor stops answering and records
   three routes: the vendor, the bucket and Google's metadata server.
4. With no route, the key files are sealed to the host, a tiny model is fine-tuned and
   sealed, both daemons start, each verifies the other from its cache, and one job is
   gated.
5. The caches are wiped and the daemons started again: the handshake must be refused.
   `handshake_timeout_seconds` is 60 here, above the 40 s the client waits for AMD KDS,
   so that the reason names the vendor.
6. The caches are restored from the copy, and a job is gated again. The audit log is
   verified under the authority's published key.
7. The machine, the bucket and the rule are deleted, also when a step has failed.

With `VG_RELEASE_TAG` the guest takes the release's assets, cosign 2.6.5 and the
Sigstore trust root while it is connected, and with no route verifies twelve signed
files from their bundles: five programs, the worker package and the SBOM of each.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are in
[`runs/air-gap`](https://github.com/vault-genome/evidence/tree/main/runs/air-gap).

| | |
| - | - |
| `steps.txt` | every step with its exit code, the routes, the jobs' verdicts, the refusal's words |
| `firewall-rule.json`, `instance-tags.txt`, `egress.txt` | the rule, the tag, the routes after the cut |
| `cache-files.txt`, `cache-status-wiped.txt`, `cache-status-restored.txt` | what the caches hold |
| `sagvd-airgap.log`, `sagvd-wiped.log`, `sagvd-restored.log` | the authority with no route, without the caches, from the copy; the worker's logs beside them |
| `job-airgap*.json`, `job-restored*.json` | the two jobs with their signed verdicts |
| `audit-verify.json`, `audit-events.jsonl`, `audit-public-key.pem` | the audit log and its check |
| `release-offline.txt`, `release-contrast.txt` | the twelve verdicts, and two forms of the check that need a route |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It asks that
neither the vendor nor the bucket could be reached, that both jobs were EXACT, that
between them the handshake was refused and the reason names the vendor, and that the
audit log verifies and has all three. With `VG_RELEASE_TAG` it asks for the twelve
verdicts of the release too. The record holds no key, seed, token or configuration.

## What to know

- A VCEK is valid for seven years, unless the chip's TCB changes; Intel's documents for
  about a month. `prefetch` has to run again before the date `cache-status` gives.
- cosign's `--offline` still asks the Sigstore mirror. What needs no route is the
  bundle with the trust root as a file, `--trusted-root trusted_root.json`.
- Both daemons run on one machine, so one certificate serves both. A peer on another
  chip needs its own, carried into the cache as the runbook says.
- The cut is a firewall rule, not a physical gap. Google's metadata server stays in
  reach.
