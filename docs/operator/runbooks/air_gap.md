# Air-gapped operation

A release host with no route to the world runs the Return Path as a connected
one does. What it needs of the hardware vendors comes from caches that are
filled while there is a route. This page says what they hold, how to fill them,
how to see when they run out, and what the daemons do without them: they refuse,
and nothing is admitted. A host of the `azure-cgpu` family is the exception: it
needs a route at every handshake.

## 1. What asks for a route

| Need | Who asks, and whom | When | Without a route |
| - | - | - | - |
| The VCEK of a peer's chip at its TCB | the verifier of a `gcp-sev-snp`, `gcp-sev-snp-vtpm`, `azure-sev-snp` or `azure-cgpu` peer, from AMD KDS. An EC2 peer's VLEK comes with its report | at the first handshake with that chip and TCB; then from `tee.peer.vcek_cache_dir` | the handshake is refused, naming KDS |
| The AMD chain of the chip's product line | the operator, with `acpctl tee fetch-amd-chain` | once, before the daemons start (`tee.peer.amd_cert_chain_path`) | the daemons do not start without the file |
| Intel's TCB info for a peer's platform (by FMSPC), and the QE identity | the verifier of a TDX peer, from Intel PCS | at the first handshake; then from `tee.peer.pcs_cache_dir` until each document's `nextUpdate`, about a month | the handshake is refused, naming PCS |
| NVIDIA's NRAS key set, RIM manifests and OCSP answers | the verifier of an `azure-cgpu` peer | at the first handshake; then from `tee.peer.nras_cache_dir` and `tee.peer.gpu_policy.rim_cache_dir`; an OCSP answer until its `nextUpdate`, about a day | the handshake is refused |
| A token of NVIDIA's NRAS for the host's own GPU | an `azure-cgpu` host, by its `gpu_attest_command` | at every handshake: the token carries the handshake's nonce | the host cannot attest |
| Google's intermediate certificate, which signed the key of the host's own vTPM | a `gcp-sev-snp-vtpm` host | at each start, unless `tee.ak_intermediates_path` names it as a PEM file | the daemon does not start |
| The release and its signatures | the operator | once per release | the host verifies it with no route: see below |
| The worker's runtime, from the hash-pinned locks | `pip`, on the host | once | `vg_genome` runs with `HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1` |
| Time | the host's clock | always | certificates and `nextUpdate` are judged by it: give the host a time source it trusts |

Everything else is local: the handshake carries the reports themselves, the
audit log and the job store are files, and the key files are sealed to the chip
or to the host's TPM.

To verify a release with no route, carry in with the assets their Sigstore
bundles, the pinned cosign 2.6.5 and `trusted_root.json`, a file that
`cosign initialize` leaves on a connected machine under
`~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/`. Then use
`cosign verify-blob --new-bundle-format --bundle <asset>.sigstore.json --trusted-root trusted_root.json …`.
Do not use `--offline`: it still asks for the TUF mirror.

## 2. Before the route goes: fill the caches

On each release host, while the vendors can be reached:

1. Install the release, verified
   ([05_release_procedure.md](../05_release_procedure.md) §5), and the worker's
   runtime from the locks ([09_first_deployment.md](../09_first_deployment.md)).
2. Fetch the AMD chain:
   `acpctl tee fetch-amd-chain --product <milan|genoa|turin> --out <file>`. It
   is verified against the roots the binary pins before it is written. Where the
   peers' chips are of several product lines, name them all:
   `--product milan,genoa`. For a peer on EC2 add `--signer vlek`.
3. Make the key material, the identities and the pins as in the
   [first deployment](../09_first_deployment.md), §3.
4. Fill the caches from each daemon's own configuration:

   ```bash
   acpctl tee prefetch --config /etc/acp/sagvd.json
   acpctl tee prefetch --config /etc/acp/acp-compute.json
   ```

   Run each as the user its daemon runs as: a VCEK is a file that nobody else
   may read.
5. See what is there, and until when:

   ```bash
   acpctl tee cache-status --config /etc/acp/sagvd.json
   ```

   It exits 1 when the caches are empty, or when anything in them is expired or
   unusable. It does not know of a document that never came. Put the command
   into the host's periodic checks.
6. Keep a copy of the cache directories in the operator's safe. They hold public
   documents, so the copy needs no secrecy. A host that loses its cache is
   refilled from it with no route.

What `prefetch` does:

- It takes this host's own report and verifies it as the configured verifier
  would, pinned to this host's own measurement (on Azure, and to its boot). The
  caches then hold what this host's evidence needs: on SEV-SNP the VCEK of this
  chip at its present TCB, on TDX the TCB info of this platform and the QE
  identity. Two daemons on one host then have what they need for each other.
- For a peer on another chip, run it on that peer's host and copy the files
  over. A host with no daemon on it, a primary that runs `acpctl sentinel` alone,
  needs a file for that:
  `{"tee": {"provider": "gcp-sev-snp", "peer": {"provider": "gcp-sev-snp", "amd_cert_chain_path": "FILE", "vcek_cache_dir": "DIR"}}}`.
  A VCEK is `<chip id>-<tcb>.der` (on Azure
  `<milan|genoa>-<chip id>-<tcb>.der`), with the report's CHIP_ID in hex and its
  REPORTED_TCB as one decimal number; a PCS document is `<name>.json` with its
  `<name>.issuer-chain.pem`. Every document is checked on use as a fresh one is,
  so whoever carries it is not trusted.
- It covers `gcp-sev-snp`, `azure-sev-snp` and `gcp-tdx`. For another family,
  such as `azure-cgpu`, run the daemon once while the vendors can be reached:
  any attestation fills its caches.
- It refuses, before it touches the hardware: a family it does not cover, a peer
  of another family than this host's, a peer that an outside Verifier appraises
  ([delegated-verifier.md](delegated-verifier.md)), a setting the peer's family
  does not read, a missing AMD chain, and a configuration that names no cache
  directory.

## 3. With the route gone

Start the daemons as always. `sagvd` logs `sagvd session opened`, jobs are
gated, and the verifiers ask no vendor.

Where a cache is missing or expired, the verifier asks the vendor, the request
ends on the dead route, and the handshake is refused with the vendor's error on
the record: `sagvd return-path handshake failed … KDS …` or `… PCS …`. The
worker tries again with backoff, and no job is dispatched. Where a document is
in the cache and was not taken, the same line names the file and why: it is past
its time, does not verify, says that a certificate is revoked, or the daemon's
user may not read it.

Put the cache back from the copy (step 6). The next handshake reads the
directory anew, and no daemon has to be started again.

## 4. Fill them again before they expire

A VCEK is valid for years, and goes stale when a firmware update raises the
chip's reported TCB: it is for the old one. Intel's documents and an OCSP answer
end at their `nextUpdate`.

`cache-status` prints the earliest expiry. Renew before it, on this host or on a
connected one of the same family:

- Intel's documents. `prefetch` asks Intel only for what the directory lacks or
  what is past its time. So run it with a configuration whose `pcs_cache_dir` is
  an empty directory, and copy the files over the old ones. A newer document is
  taken at the next handshake.
- A VCEK. Run `prefetch` on the machine with that chip, once its new firmware
  runs.

For a chip whose machine never has a route, fetch the VCEK from AMD KDS with any
client, by chip id and TCB, and put the DER file into `vcek_cache_dir` under the
name given above. A refusal for want of the file names the file. The verifier
checks it against the pinned chain on use.

Claim [C29](../../../VERIFIABLE-CLAIMS.md#c29) has the measured run; its
[kit](../../../scripts/hardware-test/air-gap/README.md) repeats it on a host of
your own.
