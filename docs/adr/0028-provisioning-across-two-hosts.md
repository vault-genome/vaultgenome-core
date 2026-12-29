# ADR 0028 — Provisioning across two hosts

**Status:** Accepted, 2026-10-17. Extends ADR 0023
([the daemons' key files sealed to the host](0023-the-daemons-key-files-sealed-to-the-host.md))
and ADR 0025
([any hardware: the daemons are RATS roles, not cloud adapters](0025-any-hardware-rats-roles-not-cloud-adapters.md)).

## Context

`acpctl provision` sets up an authority and a worker on one host: it makes the
keys, writes both configurations, pins each side's identity on the other and
seals every key file. A deployment in service has the two on different machines,
often in different clouds. Then the worker's private keys have to reach the
worker's host and stay on no other, and the worker's measurement is known only
when its own chip has reported it, so the authority pins it last. By hand this
is a key file copied in clear and a pin pasted from one terminal into another. A
mistake in either shows only as a refusal at the first handshake.

## Decision

1. **Three commands, in order, on the two hosts.** `acpctl provision` without
   one of these words does the whole on one host.

   | Command | On the host of | What it does | Phase after it |
   | --- | --- | --- | --- |
   | `acpctl provision authority` | the authority | makes the keys, writes `sagvd.json`, reads the authority's identity, writes `worker-bundle.tar`, seals the authority's key files | `awaiting-worker` |
   | `acpctl provision join` with `--bundle` | the worker | checks and unpacks the bundle, writes `acp-compute.json`, reads the worker's identity from its chip, seals the worker's key files | `joined` |
   | `acpctl provision pin-worker` with `--identity` | the authority | pins the measurement that the worker's identity file names | `complete` |

2. **The bundle carries the worker's side, and only that.** It holds the
   worker's signing seed, its TLS client pair, its copy of the session key, the
   CA's certificate, the authority's measurement as the worker's pin and, for an
   authority on SEV-SNP, the AMD chain of its product line. For the `simulated`
   family it also has the worker's seed and the authority's public key. A
   manifest names the authority (family, measurement, the Return Path's address
   and TLS name) and the worker (family, descriptor), and lists every file with
   its SHA-256. `join` refuses a bundle with a file that differs from the list
   or is not on it. The bundle is written with mode 0600. Once it is there, the
   worker's secrets are removed from the authority's host. The authority's own
   never enter it.
3. **The authority names the worker's family, and the worker's chip confirms
   it.** `--worker-provider` names it; the authority's own family is the
   default. `join` takes the family of its host, given or found by
   `--provider auto`, and refuses to join under another. `pin-worker` refuses
   the identity of another family without `--force`, because the authority would
   refuse that worker at every handshake.
4. **Where both sides are SEV-SNP there are two AMD chains.** The one for the
   worker's chips goes to the authority's verifier (`--amd-cert-chain` or
   `--fetch-amd-chain`). The one for the authority's own chips travels in the
   bundle (`--own-amd-chain` or `--fetch-own-amd-chain`).
5. **Each step says what is complete.** `provision.json` holds the role
   (`authority`, `worker` or `both`), the phase and, in `next`, what to carry
   where and what to run. A daemon reads its pins when it starts, so an
   authority that was started before `pin-worker` has to be started again.

## Consequences

- Two files travel, over a channel the operator trusts: the bundle to the
  worker, the identity back. The bundle is a secret while it exists. The
  operator carries it once and deletes it after `join`, which says so.
- The worker's private keys are made on the authority's host and are there until
  the bundle is written. Where a policy forbids that, `acp-keygen` makes them on
  the worker's host and the public parts go the other way; no command does this.
- The authority's REST API stays on loopback, with its token. Only the Return
  Path listener faces the worker, under mutual TLS 1.3 with the deployment's own
  CA and the pinned measurements.
- Measured: the three commands across two clouds and two chips, and a first job
  that comes back EXACT ([C39](../../VERIFIABLE-CLAIMS.md#c39)); the one command
  on one host ([C37](../../VERIFIABLE-CLAIMS.md#c37)).
