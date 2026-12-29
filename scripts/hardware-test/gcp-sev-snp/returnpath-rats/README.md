# gcp-sev-snp/returnpath-rats: the appraisal delegated to a Verifier on another machine

Two daemons on an AMD SEV-SNP Confidential VM leave the appraisal of each
other's Evidence to a RATS Verifier, Veraison, on a machine of its own. They
call it by name over mutual TLS, judge its result by their own policy and hold
the measurement they pinned themselves. The handshake has taken 125 ms, beside
230 ms with the verifiers built in, and the job gated EXACT
([C31](../../../../VERIFIABLE-CLAIMS.md#c31)). How to configure it is in
[the runbook](../../../../docs/operator/runbooks/delegated-verifier.md).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on, for about twenty
  minutes: one `n2d-standard-4` Confidential VM (AMD Milan, SEV-SNP) and one
  `e2-standard-4`, in the default network with its rule
  `default-allow-internal`.
- `gcloud`, signed in; Go, `git`, `openssl`, `curl` and `python3`.
- A checkout of [`attestation-bench`](https://github.com/TWI-Unified-Model/attestation-bench),
  which brings Veraison's sources with the patches they need, and `mkcorim`. Run
  `third_party/fetch.sh go-gen-ref veraison-services` in it once. `BENCH_REPO`
  names it: `~/dev/attestation-bench` unless set.

## Run it

```bash
scripts/hardware-test/gcp-sev-snp/returnpath-rats/run.sh <project> [zone]
```

The zone is `us-central1-c` unless given.

## What it does

The runner plays the operator.

1. Builds the binaries, makes a root CA that lives seven days and a client
   certificate for each daemon and for itself, and boots both machines. From
   outside, a firewall rule lets this computer alone reach the Verifier; the kit
   asks `api.ipify.org` for its address.
2. The Verifier's host builds Veraison and starts it. Its verification API takes
   only callers with a certificate under that root.
3. Takes the chip's report from the attester's console, makes a CoRIM of it
   (AMD's Milan root as the trust anchor, this launch measurement as the
   reference value) and submits it to Veraison's provisioning API.
4. Hands the attester the key that Veraison signs its results with, and the
   client certificates.
5. The attester runs one session and one gate job with the verifiers built in,
   then the same with `tee.peer.verifier.mode: rats` on both sides.
6. Four refusals are tried, each with its reason, two of them before the delegated
   session: a thief with the sealed key files and no chip; a worker of another
   family, before the Verifier is asked; an appraisal under a policy the daemon
   does not name; a Verifier that cannot be reached.
7. Collects both machines' records and deletes the VMs, the firewall rule and
   the bucket, also when a step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-sev-snp/returnpath-rats`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp/returnpath-rats).

| | |
| - | - |
| `steps.txt` | both handshakes and verdicts, and the refusals with their reasons |
| `trust-decisions.jsonl` | every admission and refusal; the delegated admission carries the Verifier's result, an EAR |
| `audit-events.jsonl`, `audit-verify.json` | the audit log, verified |
| `runner/` | what the Verifier was given and answered: `launch-report.bin`, `corim.cbor`, `corim-submit.json`, `verifier-ear.jwk` |
| `verifier/` | the Verifier's own record: its configuration, logs and store |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It
asks that the Verifier had this launch as its reference value, that both jobs
were EXACT, with the built-in verifiers and with the Verifier asked on both
sides, that the four refusals are there, and that the audit log verifies and
keeps the Verifier's signed answer.

## Scope

- The two machines share one network. A Verifier elsewhere is the same client
  with another `url` and CA.
- The reference value comes from the chip's own report: trust on first use. A
  launch endorsement signed by the vendor of the firmware is the better source.
- Veraison runs as root for the time of the run and is not hardened.
